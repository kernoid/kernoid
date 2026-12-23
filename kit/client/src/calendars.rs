// SPDX-License-Identifier: MIT
//! Calendars over JMAP (draft-ietf-jmap-calendars): the calendars of every account the user reaches, the
//! instances of their events in a window of time, as JSCalendar; events made, changed and removed, and invitations
//! answered – with `sendSchedulingMessages`, so participants hear of it (iTIP), if the account has mail. The events of
//! encrypted calendars ([`Calendar::is_encrypted`]) are [`sealed`]'s.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp, civil::DateTime};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    CALENDARS, Client, Error, MAIL, Result, attachments,
    e2e::Object,
    instances::{following, frequency},
};

pub mod sealed;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Calendar {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub is_visible: Option<bool>,
    #[serde(default)]
    pub my_rights: Option<CalendarRights>,
    /// The public key of an encrypted calendar (KPR 0006, 7), whose events `CalendarEvent/get` does not tell.
    #[serde(rename = "kernoid:collectionKey", default)]
    pub collection_key: Option<String>,
    /// The account it belongs to (not from the server).
    #[serde(skip)]
    pub account: String,
    /// The name of the account, for calendars shared with the user (not from the server).
    #[serde(skip)]
    pub shared: Option<String>,
}

impl Calendar {
    /// Whether the server holds the calendar's events end-to-end encrypted: [`instances`] finds none in it, whatever it
    /// holds, and [`sealed`] reads them.
    pub fn is_encrypted(&self) -> bool {
        self.collection_key.is_some()
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CalendarRights {
    pub may_write_all: bool,
    #[serde(rename = "mayRSVP")]
    pub may_rsvp: bool,
}

impl Calendar {
    /// Whether events may be made in it; without rights given, yes.
    pub fn writable(&self) -> bool {
        self.my_rights.is_none_or(|rights| rights.may_write_all)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Participant {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub calendar_address: Option<String>,
    #[serde(default)]
    pub participation_status: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Location {
    #[serde(default)]
    pub name: Option<String>,
}

/// An event, or one instance of a recurring one.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub id: String,
    /// For an instance of a recurring event: the event it is of – changes go there.
    #[serde(default)]
    pub base_event_id: Option<String>,
    /// For an instance: which one of its event's it is – where it would start but for an override.
    #[serde(default)]
    pub recurrence_id: Option<String>,
    /// For a recurring event: its instances changed or left out, by recurrence id (RFC 8984, 4.3.5).
    #[serde(default)]
    pub recurrence_overrides: Option<serde_json::Map<String, Value>>,
    #[serde(default)]
    pub organizer_calendar_address: Option<String>,
    /// `confirmed`, `tentative` or `cancelled` – an invitation the organizer called off stays, cancelled.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub calendar_ids: BTreeMap<String, bool>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub duration: Option<String>,
    #[serde(default)]
    pub show_without_time: bool,
    #[serde(default)]
    pub utc_start: Option<String>,
    #[serde(default)]
    pub utc_end: Option<String>,
    #[serde(default)]
    pub recurrence_rule: Option<Value>,
    #[serde(default)]
    pub locations: Option<BTreeMap<String, Location>>,
    #[serde(default)]
    pub participants: Option<BTreeMap<String, Participant>>,
    /// Links and what is attached, by their ids ([`attachments`]).
    #[serde(default)]
    pub links: Option<BTreeMap<String, attachments::Link>>,
    #[serde(skip)]
    pub account: String,
}

impl Event {
    /// When it starts, in UTC: `utcStart`, or the start of an all-day event.
    pub fn starts(&self) -> Option<Timestamp> {
        if let Some(start) = self.utc_start.as_deref().and_then(|s| s.parse().ok()) {
            return Some(start);
        }
        let start = self.start.as_deref()?;
        DateTime::strptime("%Y-%m-%dT%H:%M:%S", start)
            .ok()
            .and_then(|naive| jiff::tz::Offset::UTC.to_timestamp(naive).ok())
    }

    pub fn ends(&self) -> Option<Timestamp> {
        self.utc_end.as_deref().and_then(|s| s.parse().ok())
    }

    pub fn is_cancelled(&self) -> bool {
        self.status.as_deref() == Some("cancelled")
    }

    /// The id changes go to: the event an instance is of, or the event itself.
    pub fn event_id(&self) -> &str {
        self.base_event_id.as_deref().unwrap_or(&self.id)
    }

    /// The participant that is the user – by one of their addresses –, with its key.
    pub fn me<'a>(&'a self, addresses: &[String]) -> Option<(&'a str, &'a Participant)> {
        self.participants.as_ref()?.iter().map(|(key, p)| (key.as_str(), p)).find(|(_, participant)| {
            let address = participant.calendar_address.as_deref().unwrap_or_default();
            let address = address.strip_prefix("mailto:").unwrap_or(address);
            addresses.iter().any(|own| own.eq_ignore_ascii_case(address))
        })
    }

    /// Whether the user organizes it (or nobody does: an event without participants).
    pub fn organized_by(&self, addresses: &[String]) -> bool {
        match self.organizer_calendar_address.as_deref() {
            None => true,
            Some(organizer) => {
                let organizer = organizer.strip_prefix("mailto:").unwrap_or(organizer);
                addresses.iter().any(|own| own.eq_ignore_ascii_case(organizer))
            }
        }
    }

    pub fn location(&self) -> Option<String> {
        let names: Vec<_> = self.locations.as_ref()?.values().filter_map(|location| location.name.clone()).collect();
        (!names.is_empty()).then(|| names.join(", "))
    }
}

#[derive(Deserialize)]
struct List<T> {
    list: Vec<T>,
}

fn list<T: serde::de::DeserializeOwned>(value: Option<&Value>) -> Result<Vec<T>> {
    let value = value.cloned().unwrap_or(json!({ "list": [] }));
    serde_json::from_value::<List<T>>(value).map(|list| list.list).map_err(|error| Error::Protocol(error.to_string()))
}

/// The user's calendars and those shared with them.
pub async fn calendars(client: &Client) -> Result<Vec<Calendar>> {
    let mut out = Vec::new();
    for (id, account) in client.session.accounts_with(CALENDARS) {
        let result = client.call(&[CALENDARS], "Calendar/get", json!({ "accountId": id })).await?;
        for mut calendar in list::<Calendar>(Some(&result))? {
            calendar.account = id.to_owned();
            calendar.shared = (!account.is_personal).then(|| account.name.clone());
            out.push(calendar);
        }
    }
    Ok(out)
}

fn utc(time: Timestamp) -> String {
    format!("{time:.0}")
}

/// One event as stored – for an instance, the recurring event it is of.
pub async fn event(client: &Client, account: &str, id: &str) -> Result<Option<Event>> {
    let result = client.call(&[CALENDARS], "CalendarEvent/get", json!({ "accountId": account, "ids": [id] })).await?;
    Ok(list::<Event>(Some(&result))?.into_iter().next().map(|mut event| {
        event.account = account.to_owned();
        event
    }))
}

/// The instances of the events of `calendars` between `after` and `before`, by start.
pub async fn instances(
    client: &Client,
    calendars: &[Calendar],
    after: Timestamp,
    before: Timestamp,
) -> Result<Vec<Event>> {
    let mut accounts: Vec<&str> = calendars.iter().map(|calendar| calendar.account.as_str()).collect();
    accounts.sort_unstable();
    accounts.dedup();
    let mut out = Vec::new();
    for account in accounts {
        let visible: Vec<&str> = calendars
            .iter()
            .filter(|calendar| calendar.account == account && calendar.is_visible.unwrap_or(true))
            .map(|calendar| calendar.id.as_str())
            .collect();
        let query = json!({
            "accountId": account, "expandRecurrences": true,
            "filter": { "after": utc(after), "before": utc(before) },
        });
        let found = client.find(&[CALENDARS], "CalendarEvent", query, json!({ "accountId": account })).await?;
        for mut event in list::<Event>(Some(&json!({ "list": found })))? {
            if event.calendar_ids.keys().any(|id| visible.contains(&id.as_str())) {
                event.account = account.to_owned();
                out.push(event);
            }
        }
    }
    out.sort_by_key(Event::starts);
    Ok(out)
}

/// An ISO 8601 duration as JSCalendar writes it (`PT1H30M`, `P1D`, `P2W`, `P1DT2H`), in seconds.
pub fn parse_duration(text: &str) -> Option<i64> {
    let text = text.strip_prefix('P')?;
    let (date, time) = text.split_once('T').unwrap_or((text, ""));
    let mut seconds = 0i64;
    let mut take = |part: &str, units: &[(char, i64)]| -> Option<()> {
        let mut number = String::new();
        for c in part.chars() {
            if c.is_ascii_digit() {
                number.push(c);
            } else {
                let factor = units.iter().find(|(unit, _)| *unit == c)?.1;
                seconds += number.parse::<i64>().ok()? * factor;
                number.clear();
            }
        }
        number.is_empty().then_some(())
    };
    take(date, &[('W', 7 * 86_400), ('D', 86_400)])?;
    take(time, &[('H', 3_600), ('M', 60), ('S', 1)])?;
    Some(seconds)
}

/// Seconds as a JSCalendar duration: `PT1H30M`, `P1D`, `PT0M`.
pub fn format_duration(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (hours, minutes) = (rest / 3_600, rest % 3_600 / 60);
    let mut out = String::from("P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || minutes > 0 || days == 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if minutes > 0 || hours == 0 {
            out.push_str(&format!("{minutes}M"));
        }
    }
    out
}

/// How often an event repeats, as kernoid's apps offer it.
pub const FREQUENCIES: [&str; 4] = ["daily", "weekly", "monthly", "yearly"];

/// An event as the user writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventForm {
    pub title: String,
    pub all_day: bool,
    /// Local times in `time_zone`; for all-day events the days (the end is the last day).
    pub start: DateTime,
    pub end: DateTime,
    pub time_zone: Option<String>,
    pub location: String,
    pub description: String,
    /// Addresses of the people invited, besides the user.
    pub participants: Vec<String>,
    /// `daily`, `weekly`, `monthly`, `yearly` or none.
    pub repeat: Option<String>,
    /// For an event changed: the answers participants gave (address, status) and when it was – the answers stay
    /// while the time does (RFC 5546, 2.1.4: a new time asks again).
    pub answers: Vec<(String, String)>,
    pub was: Option<(DateTime, DateTime, bool)>,
}

impl EventForm {
    /// The form of an event, to change it.
    pub fn of(event: &Event, own: &[String]) -> Option<Self> {
        let start = DateTime::strptime("%Y-%m-%dT%H:%M:%S", event.start.as_deref()?).ok()?;
        let seconds = event.duration.as_deref().and_then(parse_duration).unwrap_or(if event.show_without_time {
            86_400
        } else {
            3_600
        });
        let mut end = start.checked_add(SignedDuration::from_secs(seconds)).ok()?;
        if event.show_without_time {
            end = end.checked_sub(SignedDuration::from_hours(24)).ok()?;
        }
        let participants = event
            .participants
            .iter()
            .flat_map(|map| map.values())
            .filter_map(|p| p.calendar_address.as_deref())
            .map(|address| address.strip_prefix("mailto:").unwrap_or(address).to_owned())
            .filter(|address| !own.iter().any(|o| o.eq_ignore_ascii_case(address)))
            .collect();
        let answers = event
            .participants
            .iter()
            .flat_map(|map| map.values())
            .filter_map(|p| {
                let address = p.calendar_address.as_deref()?;
                let address = address.strip_prefix("mailto:").unwrap_or(address).to_lowercase();
                Some((address, p.participation_status.clone()?))
            })
            .collect();
        let repeat = event
            .recurrence_rule
            .as_ref()
            .and_then(|rule| rule.get("frequency"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        Some(Self {
            title: event.title.clone().unwrap_or_default(),
            all_day: event.show_without_time,
            start,
            end,
            time_zone: event.time_zone.clone(),
            location: event.location().unwrap_or_default(),
            description: event.description.clone().unwrap_or_default(),
            participants,
            repeat,
            answers,
            was: Some((start, end, event.show_without_time)),
        })
    }

    /// How many single changes of `series` – instances changed, removed or added one by one – are lost when it is saved
    /// like this: all if it repeats otherwise, those without an instance if it moves off the days its rule names.
    pub fn loses(&self, series: &Event) -> usize {
        let before = json!({
            "start": series.start, "timeZone": series.time_zone, "recurrenceRule": series.recurrence_rule,
            "recurrenceOverrides": series.recurrence_overrides,
        });
        let before = before.as_object().cloned().unwrap_or_default();
        let mut after = before.clone();
        after.extend(self.object("").as_object().cloned().unwrap_or_default());
        keep_rule(&before, &mut after);
        following(&before, &after, Timestamp::now()).changes
    }

    /// The JSCalendar object (without `calendarIds`); `own` is the organizer's address.
    pub fn object(&self, own: &str) -> Value {
        let (start, seconds) = if self.all_day {
            let days = self.start.date().until(self.end.date()).map_or(0, |span| i64::from(span.get_days())).max(0) + 1;
            (self.start.date().at(0, 0, 0, 0), days * 86_400)
        } else {
            (self.start, self.start.duration_until(self.end).as_secs())
        };
        let mut value = json!({
            "@type": "Event",
            "title": self.title,
            "start": start.strftime("%Y-%m-%dT%H:%M:%S").to_string(),
            "duration": format_duration(seconds),
            "showWithoutTime": self.all_day,
            "timeZone": if self.all_day { Value::Null } else { json!(self.time_zone) },
            "description": if self.description.is_empty() { Value::Null } else { json!(self.description) },
            "locations": if self.location.is_empty() { Value::Null } else {
                json!({ "l1": { "@type": "Location", "name": self.location } })
            },
            "recurrenceRule": match &self.repeat {
                Some(frequency) => json!({ "@type": "RecurrenceRule", "frequency": frequency }),
                None => Value::Null,
            },
            "participants": Value::Null,
            "organizerCalendarAddress": Value::Null,
        });
        let others: Vec<String> = self
            .participants
            .iter()
            .map(|address| address.trim().to_lowercase())
            .filter(|address| !address.is_empty() && !address.eq_ignore_ascii_case(own))
            .collect();
        if !others.is_empty() {
            let mut participants = serde_json::Map::new();
            participants.insert(
                "p0".into(),
                json!({ "calendarAddress": format!("mailto:{own}"), "roles": { "owner": true, "attendee": true },
                        "participationStatus": "accepted" }),
            );
            let same_time = self.was == Some((self.start, self.end, self.all_day));
            for (index, address) in others.iter().enumerate() {
                let status = self
                    .answers
                    .iter()
                    .find(|(known, _)| same_time && known == address)
                    .map_or("needs-action", |(_, status)| status.as_str());
                participants.insert(
                    format!("p{}", index + 1),
                    json!({ "calendarAddress": format!("mailto:{address}"), "roles": { "attendee": true },
                            "participationStatus": status, "expectReply": true }),
                );
            }
            value["participants"] = Value::Object(participants);
            value["organizerCalendarAddress"] = json!(format!("mailto:{own}"));
        }
        value
    }
}

pub(crate) const SCHEDULE: &str = "sendSchedulingMessages";

/// Whether invitations and answers can be sent from the calendars of `account`: they are email, and the user's own account
/// may be without mail. Of an account that shares a calendar the session does not say it; the server refuses then.
pub fn can_invite(client: &Client, account: &str) -> bool {
    let account = client.session.accounts.get(account);
    account.is_none_or(|account| !account.is_personal || account.account_capabilities.contains_key(MAIL))
}

/// Refuses an event naming people nobody can invite: kept in silence, it would look as if they had been.
fn refuse_uninvited(object: &Value, before: Option<&Value>) -> Result<()> {
    let named = |event: &Value| -> BTreeSet<String> {
        let participants = event["participants"].as_object().into_iter().flat_map(|all| all.values());
        participants.filter_map(|one| Some(one["calendarAddress"].as_str()?.to_lowercase())).collect()
    };
    if named(object).is_subset(&before.map(named).unwrap_or_default()) {
        return Ok(());
    }
    Err(Error::Set {
        kind: "noSupportedScheduleMethods".into(),
        description: Some("nobody can be invited from this calendar: its account has no mail".into()),
    })
}

/// Changes events of `account`, telling the participants if it can.
async fn change(client: &Client, account: &str, change: Value) -> Result<Value> {
    let extra = json!({ SCHEDULE: can_invite(client, account) });
    client.set(&[CALENDARS], "CalendarEvent", account, change, extra).await
}

/// Makes an event in a calendar; its id. With participants it needs mail ([`can_invite`]).
pub async fn create(client: &Client, calendar: &Calendar, form: &EventForm, own: &str) -> Result<String> {
    let mut object = form.object(own);
    object["calendarIds"] = json!({ calendar.id.as_str(): true });
    if !can_invite(client, &calendar.account) {
        refuse_uninvited(&object, None)?;
    }
    let result = change(client, &calendar.account, json!({ "create": { "e": object } })).await?;
    result
        .pointer("/created/e/id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Error::Protocol("the event has no id".into()))
}

/// The form says how often an event repeats; while that stays, so does a rule that says more.
fn keep_rule(before: &Object, after: &mut Object) {
    if frequency(before) == frequency(after) {
        after.insert("recurrenceRule".into(), before.get("recurrenceRule").cloned().unwrap_or_default());
    }
}

/// The form shows the names of the places: while they stay, so does what else is known of them.
fn keep_places(before: &Object, after: &mut Object) {
    let names = |event: &Object| {
        let places = event.get("locations").and_then(Value::as_object).cloned().unwrap_or_default();
        let places: BTreeMap<_, _> = places.into_iter().collect();
        places.values().filter_map(|place| Some(place["name"].as_str()?.to_owned())).collect::<Vec<_>>().join(", ")
    };
    if names(before) == names(after) {
        after.insert("locations".into(), before.get("locations").cloned().unwrap_or_default());
    }
}

/// When an event is: another one asks those invited again (RFC 5546, 2.1.4).
fn when(event: &Object) -> (Value, Value, bool, i64) {
    let all_day = event.get("showWithoutTime").and_then(Value::as_bool).unwrap_or_default();
    let seconds = event.get("duration").and_then(Value::as_str).and_then(parse_duration);
    let of = |name: &str| event.get(name).cloned().unwrap_or_default();
    (of("start"), of("timeZone"), all_day, seconds.unwrap_or(if all_day { 86_400 } else { 3_600 }))
}

/// The form lists addresses; answers, names and roles belong to those invited. Who stays keeps theirs as they are
/// stored now – an answer may have come in since the form was opened –, and at another time all are asked anew.
fn keep_people(before: &Object, after: &mut Object) {
    let address = |one: &Value| {
        let address = one["calendarAddress"].as_str().unwrap_or_default().trim().to_lowercase();
        address.strip_prefix("mailto:").map(str::to_owned).unwrap_or(address)
    };
    let (Some(known), Some(wanted)) = (
        before.get("participants").and_then(Value::as_object).filter(|known| !known.is_empty()),
        after.get("participants").and_then(Value::as_object),
    ) else {
        return;
    };
    let moved = when(before) != when(after);
    let organizer = before.get("organizerCalendarAddress").filter(|one| one.is_string());
    let organizer_address = organizer.map(|one| address(&json!({ "calendarAddress": one })));
    let mut people = Object::new();
    let mut fresh = Vec::new();
    for one in wanted.values() {
        // The user organizes it under the address it was sent from.
        let owner = one.pointer("/roles/owner").and_then(Value::as_bool) == Some(true);
        let wanted = organizer_address.clone().filter(|_| owner).unwrap_or_else(|| address(one));
        let Some((id, stored)) = known.iter().find(|(_, stored)| address(stored) == wanted) else {
            if !owner || organizer.is_none() {
                fresh.push(one.clone());
            }
            continue;
        };
        let mut stored = stored.clone();
        let answered = stored["participationStatus"].as_str().is_some_and(|status| status != "needs-action");
        if moved && !owner && answered {
            stored["participationStatus"] = "needs-action".into();
            stored["expectReply"] = true.into();
        }
        people.insert(id.clone(), stored);
    }
    for one in fresh {
        let id = (0..).map(|n| format!("p{n}")).find(|id| !known.contains_key(id) && !people.contains_key(id));
        people.insert(id.unwrap_or_default(), one);
    }
    let organizer = organizer.cloned();
    if &people == known && organizer.is_some() {
        after.remove("participants");
        after.remove("organizerCalendarAddress");
        return;
    }
    after.insert("participants".into(), Value::Object(people));
    if let Some(organizer) = organizer {
        after.insert("organizerCalendarAddress".into(), organizer);
    }
}

/// Changes an event (all instances of a recurring one), and moves it to `calendar`. More participants need mail
/// ([`can_invite`]). What single instances of a series have of their own goes along to another time; a series that repeats
/// otherwise loses it ([`EventForm::loses`]). A rule that says more than how often stays while the frequency does; the one
/// day it names goes along with the start.
pub async fn update(client: &Client, calendar: &Calendar, id: &str, form: &EventForm, own: &str) -> Result<()> {
    let mut object = form.object(own);
    object["calendarIds"] = json!({ calendar.id.as_str(): true });
    let before = stored_event(client, &calendar.account, id).await?;
    if let Some(after) = object.as_object_mut() {
        keep_rule(&before, after);
        keep_places(&before, after);
        keep_people(&before, after);
        following(&before, after, Timestamp::now()).write(after);
    }
    if !can_invite(client, &calendar.account) {
        refuse_uninvited(&object, Some(&Value::Object(before)))?;
    }
    change(client, &calendar.account, json!({ "update": { id: object } })).await?;
    Ok(())
}

/// An event as stored – every property, and what is attached in it –, for writing it to a file or into a space.
pub async fn raw_event(client: &Client, account: &str, id: &str) -> Result<serde_json::Map<String, Value>> {
    attachments::embedded(client, account, stored_event(client, account, id).await?).await
}

async fn stored_event(client: &Client, account: &str, id: &str) -> Result<serde_json::Map<String, Value>> {
    let result = client.call(&[CALENDARS], "CalendarEvent/get", json!({ "accountId": account, "ids": [id] })).await?;
    match result.pointer("/list/0") {
        Some(Value::Object(event)) => Ok(event.clone()),
        _ => Err(Error::Protocol("the event is gone".into())),
    }
}

/// Makes the events read from a file in `calendar`, sending no invitations – importing is not inviting; how many
/// were made, and why the others were not.
pub async fn import(
    client: &Client,
    calendar: &Calendar,
    events: Vec<serde_json::Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    let mut events: Vec<_> = events
        .into_iter()
        .map(|mut event| {
            event.insert("calendarIds".into(), json!({ calendar.id.as_str(): true }));
            event
        })
        .collect();
    let arguments = json!({ "accountId": calendar.account, SCHEDULE: false });
    attachments::uploaded(client, &calendar.account, &mut events).await?;
    make_all(client, CALENDARS, "CalendarEvent", arguments, events).await
}

/// Makes `objects` with as many `*/set` as it takes (`maxObjectsInSet`); how many were made, and why the others were
/// not. Where a later call fails as a whole, what was made before stays made, and is told.
pub(crate) async fn make_all(
    client: &Client,
    capability: &str,
    kind: &str,
    arguments: Value,
    objects: Vec<serde_json::Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    let (mut made, mut refused) = (0, Vec::new());
    for part in objects.chunks(client.objects_in_set()) {
        let create: serde_json::Map<String, Value> =
            part.iter().enumerate().map(|(n, object)| (format!("i{n}"), Value::Object(object.clone()))).collect();
        let mut arguments = arguments.clone();
        arguments["create"] = Value::Object(create);
        match client.call(&[capability], &format!("{kind}/set"), arguments).await {
            Ok(result) => {
                let (more, not) = made_and_refused(&result);
                made += more;
                refused.extend(not);
            }
            Err(error) if made == 0 => return Err(error),
            Err(error) => {
                refused.push(error.to_string());
                break;
            }
        }
    }
    Ok((made, refused))
}

/// How many a `*/set` made, and the descriptions of what it did not.
fn made_and_refused(result: &Value) -> (usize, Vec<String>) {
    let made = result.get("created").and_then(Value::as_object).map_or(0, serde_json::Map::len);
    let refused = result
        .get("notCreated")
        .and_then(Value::as_object)
        .map(|failed| {
            failed
                .values()
                .map(|error| {
                    let kind = error["type"].as_str().unwrap_or("refused");
                    error["description"].as_str().map_or_else(|| kind.to_owned(), |text| format!("{kind}: {text}"))
                })
                .collect()
        })
        .unwrap_or_default();
    (made, refused)
}

/// What an instance of a series may differ in from its series.
pub(crate) const OVERRIDDEN: [&str; 6] = ["title", "start", "duration", "showWithoutTime", "description", "locations"];

/// Changes one instance of `series`: its override in the event's `recurrenceOverrides`, where what else it says – what
/// is attached to that one, reminders of its own – stays.
pub async fn update_instance(
    client: &Client,
    series: &Event,
    recurrence_id: &str,
    form: &EventForm,
    own: &str,
) -> Result<()> {
    let patch = instance_patch(form, own, &series.time_zone);
    let before = series.recurrence_overrides.as_ref().and_then(|all| all.get(recurrence_id));
    override_instance(client, series, recurrence_id, Value::Object(changed_override(before, patch))).await
}

/// The override of an instance, changed: what it said of a property – or of a part of it – goes with it, what else it
/// says stays. The zone is in the patch only where it differs from the series'.
fn changed_override(before: Option<&Value>, patch: serde_json::Map<String, Value>) -> serde_json::Map<String, Value> {
    let mut one = before.and_then(Value::as_object).cloned().unwrap_or_default();
    one.retain(|path, _| {
        let name = path.split('/').next().unwrap_or(path);
        !["excluded", "timeZone"].contains(&name) && !patch.contains_key(name)
    });
    one.extend(patch);
    one
}

/// What a form says of one instance of a series in `zone`.
fn instance_patch(form: &EventForm, own: &str, zone: &Option<String>) -> serde_json::Map<String, Value> {
    let whole = form.object(own);
    let mut patch: serde_json::Map<String, Value> =
        OVERRIDDEN.iter().map(|key| ((*key).to_owned(), whole[*key].clone())).collect();
    if whole["timeZone"] != json!(zone) {
        patch.insert("timeZone".into(), whole["timeZone"].clone());
    }
    patch
}

/// Leaves one instance of `series` out.
pub async fn destroy_instance(client: &Client, series: &Event, recurrence_id: &str) -> Result<()> {
    override_instance(client, series, recurrence_id, json!({ "excluded": true })).await
}

async fn override_instance(client: &Client, series: &Event, recurrence_id: &str, patch: Value) -> Result<()> {
    let mut overrides = series.recurrence_overrides.clone().unwrap_or_default();
    overrides.insert(recurrence_id.to_owned(), patch);
    let update = json!({ "update": { series.id.as_str(): { "recurrenceOverrides": overrides } } });
    change(client, &series.account, update).await?;
    Ok(())
}

/// Removes an event (all instances of a recurring one).
pub async fn destroy(client: &Client, account: &str, id: &str) -> Result<()> {
    change(client, account, json!({ "destroy": [id] })).await?;
    Ok(())
}

/// Answers an invitation: the participant `key` (the user) gets `status` – `accepted`, `tentative` or `declined`. Without
/// mail ([`can_invite`]) the answer is noted, and the organizer is not told.
pub async fn answer(client: &Client, account: &str, id: &str, key: &str, status: &str) -> Result<()> {
    let path = format!("participants/{key}/participationStatus");
    change(client, account, json!({ "update": { id: { path: status } } })).await?;
    Ok(())
}

/// The time zone of this machine (IANA name), for the events the user makes.
/// `None` when it is not known, or known only as a rule without an IANA name (a POSIX `TZ`).
pub fn local_time_zone() -> Option<String> {
    jiff::tz::TimeZone::try_system().ok()?.iana_name().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn those_invited_keep_their_answers_names_and_roles() {
        let stored = json!({
            "start": "2026-10-30T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
            "organizerCalendarAddress": "mailto:Alias@x.example",
            "participants": {
                "me": { "calendarAddress": "mailto:alias@x.example", "roles": { "owner": true, "chair": true } },
                "x": { "calendarAddress": "mailto:Bob@x.example", "name": "Bob", "roles": { "optional": true },
                       "participationStatus": "accepted" },
                "p1": { "calendarAddress": "mailto:carol@x.example", "participationStatus": "declined" },
            },
            "locations": { "l": { "name": "Room 1", "coordinates": "geo:52.5,13.4" } },
        });
        let own = ["me@x.example".to_owned(), "alias@x.example".to_owned()];
        let mut event = stored.clone();
        event["id"] = "e".into();
        let form = EventForm::of(&serde_json::from_value(event).unwrap(), &own).unwrap();
        let stored = stored.as_object().unwrap();
        let saved = |form: &EventForm| {
            let mut after = form.object("me@x.example").as_object().cloned().unwrap();
            keep_places(stored, &mut after);
            keep_people(stored, &mut after);
            after
        };
        // As it was: nobody is written, so an answer that comes in meanwhile is not overwritten.
        let same = saved(&form);
        assert!(!same.contains_key("participants") && !same.contains_key("organizerCalendarAddress"));
        assert_eq!(same["locations"], stored["locations"]);

        // One taken out, one in.
        let mut other = form.clone();
        other.participants = vec!["bob@x.example".into(), "dave@x.example".into()];
        other.location = "Room 2".into();
        let other = saved(&other);
        assert_eq!(other["locations"]["l1"]["name"], "Room 2");
        assert_eq!(other["organizerCalendarAddress"], "mailto:Alias@x.example");
        let people = other["participants"].as_object().unwrap();
        assert_eq!((people.len(), &people["x"]), (3, &stored["participants"]["x"]));
        assert_eq!(people["me"], stored["participants"]["me"]);
        assert_eq!(people["p0"]["calendarAddress"], "mailto:dave@x.example");

        // At another time all are asked again, whatever the form says of before.
        let mut moved = form.clone();
        moved.start = moved.start.checked_add(jiff::Span::new().hours(1)).unwrap();
        moved.end = moved.end.checked_add(jiff::Span::new().hours(1)).unwrap();
        let moved = saved(&moved);
        let bob = &moved["participants"]["x"];
        assert_eq!((&bob["participationStatus"], &bob["name"]), (&json!("needs-action"), &json!("Bob")));
        assert_eq!(moved["participants"]["p1"]["expectReply"], true);

        // Nobody any more.
        let alone = saved(&EventForm { participants: Vec::new(), ..form });
        assert_eq!((&alone["participants"], &alone["organizerCalendarAddress"]), (&Value::Null, &Value::Null));
    }

    #[test]
    fn an_instance_changed_again_keeps_what_else_it_says() {
        let before = json!({
            "title": "Rehearsal", "timeZone": "Asia/Tokyo", "locations/a/name": "Hall", "links": { "a": {} },
            "alerts/x": null, "excluded": false,
        });
        let patch = json!({ "title": "Concert", "locations": null });
        let after = changed_override(Some(&before), patch.as_object().unwrap().clone());
        let kept = json!({ "title": "Concert", "locations": null, "links": { "a": {} }, "alerts/x": null });
        assert_eq!(Value::Object(after), kept);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("PT1H30M"), Some(5_400));
        assert_eq!(parse_duration("P1D"), Some(86_400));
        assert_eq!(parse_duration("P1W"), Some(604_800));
        assert_eq!(parse_duration("P1DT2H"), Some(93_600));
        assert_eq!(parse_duration("1H"), None);
        assert_eq!(parse_duration("PT1X"), None);
        assert_eq!(format_duration(5_400), "PT1H30M");
        assert_eq!(format_duration(3_600), "PT1H");
        assert_eq!(format_duration(172_800), "P2D");
        assert_eq!(format_duration(0), "PT0M");
    }

    #[test]
    fn forms() {
        let at = |s: &str| DateTime::strptime("%Y-%m-%d %H:%M", s).unwrap();
        let form = EventForm {
            title: "Plans".into(),
            all_day: false,
            start: at("2026-10-29 10:00"),
            end: at("2026-10-29 11:30"),
            time_zone: Some("Europe/Berlin".into()),
            location: "Room 1".into(),
            description: String::new(),
            participants: vec!["Bob@x.example".into(), "me@x.example".into()],
            repeat: Some("weekly".into()),
            answers: vec![("bob@x.example".into(), "accepted".into())],
            was: Some((at("2026-10-29 10:00"), at("2026-10-29 11:30"), false)),
        };
        // The time stays: Bob's answer too; a new time asks again.
        assert_eq!(form.object("me@x.example")["participants"]["p1"]["participationStatus"], "accepted");
        let moved = EventForm { start: at("2026-10-29 10:30"), ..form.clone() };
        assert_eq!(moved.object("me@x.example")["participants"]["p1"]["participationStatus"], "needs-action");
        let object = form.object("me@x.example");
        assert_eq!(object["start"], "2026-10-29T10:00:00");
        assert_eq!(object["duration"], "PT1H30M");
        assert_eq!(object["timeZone"], "Europe/Berlin");
        assert_eq!(object["recurrenceRule"]["frequency"], "weekly");
        assert_eq!(object["participants"]["p1"]["calendarAddress"], "mailto:bob@x.example");
        assert!(object["participants"].get("p2").is_none());
        assert_eq!(object["organizerCalendarAddress"], "mailto:me@x.example");
        let all_day = EventForm { all_day: true, end: at("2026-10-30 00:00"), participants: vec![], ..form };
        let object = all_day.object("me@x.example");
        assert_eq!((object["duration"].as_str(), object["timeZone"].clone()), (Some("P2D"), Value::Null));
        assert_eq!(object["participants"], Value::Null);
    }
}
