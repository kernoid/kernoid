// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for Calendars (draft-ietf-jmap-calendars; KPR 0004, 8.2): `Calendar/get`, `/changes`, `/set`;
//! `CalendarEvent/get`, `/changes`, `/query`, `/set`, `/parse`; `CalendarEventNotification/get`, `/changes`, `/set`;
//! `ParticipantIdentity/get`. Events are stored as iCalendar and shown as JSCalendar (`js`).
//!
//! `CalendarEvent/query` with `expandRecurrences` returns one id per instance (`instances`) that `CalendarEvent/get`
//! answers with the instance: the event's properties, its override applied, `recurrenceId` and `baseEventId` set.
//! Instances are read-only: one is changed or left out through its event's `recurrenceOverrides` (RFC 8984, 4.3.5).

use std::collections::HashMap;

use jiff::tz::TimeZone;
use kernoid_groupware::{
    Attempts, CalendarInfo, CalendarUpdate, CollectionAccess, EventChange, EventInfo, Expect, Groupware,
    GroupwareError, Level, NewCalendar, Side, ical,
};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    attached::{Known, Within, show},
    contacts::only_one,
    instances::{self, Named},
    js,
    method::{
        Found, Given, Object, Page, Set, SetError, all_ids, bad, comparators, date_in, filter, unsupported_filter,
        zone_argument,
    },
    request::{Context, MethodError, MethodResult},
    sharing::{Shares, Sharing},
};

const CALENDAR_PROPERTIES: [&str; 13] = [
    "id",
    "name",
    "description",
    "color",
    "sortOrder",
    "isSubscribed",
    "isVisible",
    "isDefault",
    "includeInAvailability",
    "timeZone",
    "shareWith",
    "myRights",
    "kernoid:collectionKey",
];

/// What a level allows in a calendar.
fn calendar_rights(level: Option<Level>, owned: bool) -> Value {
    let at_least = |wanted: Level| level.is_some_and(|level| level >= wanted);
    json!({
        "mayReadFreeBusy": at_least(Level::Freebusy),
        "mayReadItems": at_least(Level::Read),
        "mayWriteAll": at_least(Level::Write),
        "mayWriteOwn": at_least(Level::Write),
        "mayUpdatePrivate": at_least(Level::Write),
        "mayRSVP": at_least(Level::Rsvp),
        "mayAdmin": at_least(Level::Admin),
        "mayDelete": owned,
    })
}

/// The levels a calendar is shared at.
const CALENDAR_LEVELS: [Level; 5] = [Level::Freebusy, Level::Read, Level::Rsvp, Level::Write, Level::Admin];

fn calendar_object(
    calendar: &CalendarInfo,
    access: &CollectionAccess,
    shares: &Shares,
    properties: &[String],
) -> Value {
    let mut out = Map::new();
    for property in properties {
        let value = match property.as_str() {
            "name" => json!(calendar.name),
            "description" => json!(calendar.description),
            "color" => json!(calendar.color),
            "sortOrder" => json!(calendar.sort_order),
            "isSubscribed" => json!(calendar.is_subscribed),
            "isVisible" => json!(calendar.is_visible),
            "isDefault" => json!(calendar.is_default && access.owned),
            "includeInAvailability" => json!(if access.owned { "all" } else { "none" }),
            "timeZone" => json!(calendar.timezone),
            "shareWith" => shares.of(calendar.id, access.allows(calendar.id, Level::Admin)),
            "myRights" => calendar_rights(access.level(calendar.id), access.owned),
            // Encrypted (KPR 0006, 7): the collection's public key; its entries are `SealedItem`s.
            "kernoid:collectionKey" => crate::openpgp::b64_or_null(calendar.collection_key.as_deref()),
            _ => continue,
        };
        out.insert(property.clone(), value);
    }
    out.insert("id".into(), json!(calendar.id.to_string()));
    Value::Object(out)
}

/// A UTC time as JMAP's `UTCDateTime`.
fn utc(timestamp: i64) -> Value {
    jiff::Timestamp::from_second(timestamp)
        .map_or(Value::Null, |time| json!(time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()))
}

/// A date of the filter (draft-ietf-jmap-calendars, `CalendarEvent/query`).
fn parse_date(zone: &TimeZone, value: Option<&Value>) -> Result<Option<i64>, MethodError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => date_in(zone, value)
            .map(Some)
            .ok_or_else(|| MethodError::invalid(format!("{value} is neither a LocalDateTime nor a UTCDateTime"))),
    }
}

/// The time zone floating times of each calendar are in.
type Zones = HashMap<Uuid, Option<String>>;

/// The calendars of an account; its task lists are `TaskList`s (KPR 0004, 13.2).
async fn calendars(groupware: &Groupware, owner: Uuid) -> Result<Vec<CalendarInfo>, GroupwareError> {
    let mut calendars = groupware.calendars(owner).await?;
    calendars.retain(|calendar| calendar.takes(Side::Events));
    Ok(calendars)
}

async fn zones(groupware: &Groupware, owner: Uuid) -> Result<Zones, GroupwareError> {
    Ok(calendars(groupware, owner).await?.into_iter().map(|calendar| (calendar.id, calendar.timezone)).collect())
}

fn is_event(event: &EventInfo) -> bool {
    event.component == Side::Events.component()
}

/// `CalendarEvent/*` takes events, no tasks nor groups.
fn check_type(object: &Object) -> Result<(), SetError> {
    match object.get("@type") {
        Some(kind) if kind != "Event" => Err(SetError::invalid("@type: an Event").with("properties", json!(["@type"]))),
        _ => Ok(()),
    }
}

fn zone_of(zones: &Zones, calendar: Uuid) -> TimeZone {
    ical::time_zone(zones.get(&calendar).and_then(|zone| zone.as_deref()))
}

/// An event, or the instance of it that `named` names, as `CalendarEvent/get` shows it; `None` if there is none.
fn event_object(id: &str, named: &Named, event: &EventInfo, text: &str, zones: &Zones) -> Option<Object> {
    let mut object = js::event_to_json(text)?;
    show(&mut object, Within::Links, Some(event.id));
    let calendar = kernoid_pim::ical::parse(text).ok()?;
    let zone = zone_of(zones, event.calendar);
    let occurrence = match &named.instance {
        None => instances::occurrences(&calendar, &zone, None, None).into_iter().next(),
        Some(key) => {
            let found = instances::find(&calendar, &object, &zone, key)?;
            instances::apply(&mut object, event.id, &found).ok()?;
            Some(found)
        }
    };
    if let Some(occurrence) = occurrence {
        object.insert("utcStart".into(), utc(occurrence.start));
        object.insert("utcEnd".into(), utc(occurrence.end));
    }
    object.insert("id".into(), json!(id));
    object.insert("calendarIds".into(), json!({ event.calendar.to_string(): true }));
    object.insert("isDraft".into(), json!(false));
    // Someone else's private event says neither whether it is a meeting nor what made it (RFC 8984, 4.4.3).
    let alone = !event.reduced && !object.contains_key("participants");
    object.insert("isOrigin".into(), json!(event.organized || alone));
    if event.reduced && object.get("privacy").is_some_and(|privacy| privacy != "public") {
        object.remove("prodId");
    }
    Some(object)
}

const NOT_WRITABLE: &str = "the calendar may not be written";

fn writable(access: &CollectionAccess, calendar: Uuid) -> Result<Uuid, SetError> {
    if access.allows(calendar, Level::Write) { Ok(calendar) } else { Err(SetError::forbidden(NOT_WRITABLE)) }
}

/// The calendar of an event the caller may change; one it may not even read does not exist for it.
fn changeable(access: &CollectionAccess, event: &EventInfo) -> Result<(), SetError> {
    if !access.allows(event.calendar, Level::Read) {
        return Err(SetError::not_found());
    }
    writable(access, event.calendar).map(drop)
}

/// What a client gives for a calendar; `more` are properties it may give besides.
fn calendar_update(object: &Object, more: &[&str]) -> Result<CalendarUpdate, SetError> {
    let known = ["name", "description", "color", "sortOrder", "timeZone", "isSubscribed", "isVisible"];
    SetError::only(object, &[&known, more].concat())?;
    let given = Given(object);
    Ok(CalendarUpdate {
        name: given.name()?,
        description: given.text("description")?,
        color: given.text("color")?,
        sort_order: given.sort_order()?,
        timezone: given.text("timeZone")?,
        is_subscribed: given.flag("isSubscribed", true)?,
        is_visible: given.flag("isVisible", true)?,
        ..CalendarUpdate::default()
    })
}

impl Context<'_> {
    pub async fn calendar_get(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        let get = self.get(&args)?;
        let properties = get.properties_or(&CALENDAR_PROPERTIES);
        let shares = self.collection_shares(owner, &properties, calendar_rights).await;
        let calendars = calendars(groupware, owner).await?;
        get.choose(
            calendars.into_iter().filter(|calendar| access.allows(calendar.id, Level::Freebusy)),
            |calendar| calendar.id.to_string(),
            |calendar| calendar_object(calendar, &access, &shares, &properties),
        )
        .answer("Calendar/get", owner, state)
    }

    pub async fn calendar_set(&mut self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        for (creation, object) in set.creates() {
            let result = self.create_calendar(&groupware, &access, object).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = self.update_calendar(&groupware, &access, &id, patch).await;
            set.updated(id, result);
        }
        let remove = args.get("onDestroyRemoveEvents").and_then(Value::as_bool).unwrap_or(false);
        for id in set.destroys() {
            let result = match self.id(&id) {
                None => Err(SetError::not_found()),
                Some(_) if !access.owned => Err(SetError::forbidden("only the owner destroys calendars")),
                Some(calendar) => groupware
                    .destroy_side(access.viewer(), calendar, Side::Events, remove)
                    .await
                    .map_err(|error| match error {
                        GroupwareError::NotEmpty => SetError::of("calendarHasEvent"),
                        error => error.into(),
                    }),
            };
            set.destroyed(id, result);
        }
        if let Some(target) = args.get("onSuccessSetIsDefault").and_then(Value::as_str)
            && access.owned
            && let Some(calendar) = self.id(target)
        {
            let _ = groupware
                .update_calendar(owner, calendar, CalendarUpdate { is_default: Some(true), ..Default::default() })
                .await;
        }
        set.finish("Calendar/set", groupware.state(owner).await?)
    }

    async fn create_calendar(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        mut object: Object,
    ) -> Result<Value, SetError> {
        let owner = access.owner;
        if !access.owned {
            return Err(SetError::forbidden("only the owner creates calendars"));
        }
        let levels = match Sharing::take(&mut object)? {
            Some(sharing) => {
                Some(self.collection_levels(sharing, owner, &[], calendar_rights, &CALENDAR_LEVELS).await?)
            }
            None => None,
        };
        let given = calendar_update(&object, &["kernoid:newEncrypted"])?;
        let shown = CalendarUpdate {
            is_subscribed: given.is_subscribed,
            is_visible: given.is_visible,
            ..CalendarUpdate::default()
        };
        let new = NewCalendar {
            resource_name: None,
            name: given.name.ok_or_else(|| bad("name", "is required"))?,
            description: given.description.flatten(),
            color: given.color.flatten(),
            sort_order: given.sort_order.unwrap_or(0),
            timezone: given.timezone.flatten(),
            components: vec![Side::Events.component().into()],
            ..NewCalendar::default()
        };
        let keys = crate::openpgp::new_encrypted(&object)?;
        let id = groupware.create_calendar(owner, new).await?;
        let id = crate::openpgp::seal_new(groupware, owner, self.caller.account, id, keys).await?;
        if shown.is_subscribed.is_some() || shown.is_visible.is_some() {
            groupware.update_calendar(owner, id, shown).await?;
        }
        if let Some(levels) = levels {
            self.write_collection_levels(groupware, owner, id, levels).await?;
        }
        Ok(json!({ "id": id.to_string(), "isDefault": false }))
    }

    async fn update_calendar(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        id: &str,
        mut patch: Object,
    ) -> Result<(), SetError> {
        let owner = access.owner;
        let calendar = self.id(id).ok_or_else(SetError::not_found)?;
        if access.allows(calendar, Level::Freebusy)
            && !calendars(groupware, owner).await?.iter().any(|known| known.id == calendar)
        {
            return Err(SetError::not_found());
        }
        if !access.allows(calendar, Level::Admin) {
            return Err(SetError::forbidden("this needs the right to administer the calendar"));
        }
        if let Some(sharing) = Sharing::take(&mut patch)? {
            self.share_collection(groupware, owner, calendar, sharing, calendar_rights, &CALENDAR_LEVELS).await?;
            if patch.is_empty() {
                return Ok(());
            }
        }
        let mut update = calendar_update(&patch, &["isDefault"])?;
        update.is_default = Given(&patch).flag("isDefault", false)?;
        if update.is_default.is_some() && !access.owned {
            return Err(SetError::forbidden("only the owner says which calendar is the default"));
        }
        Ok(groupware.update_calendar(owner, calendar, update).await?)
    }

    pub async fn event_get(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        let zones = zones(groupware, owner).await?;
        let get = self.get(&args)?;
        let wanted = match &get.ids {
            Some(ids) => ids.clone(),
            None => {
                let mut all = Vec::new();
                for calendar in zones.keys().filter(|calendar| access.allows(**calendar, Level::Read)) {
                    let events = groupware.events(access.viewer(), *calendar).await?;
                    all.extend(events.into_iter().filter(is_event).map(|event| event.id));
                }
                all_ids(all)?
            }
        };
        let named: Vec<(String, Option<Named>)> =
            wanted.into_iter().map(|id| (id.clone(), Named::parse(&id))).collect();
        let mut bases: Vec<Uuid> =
            named.iter().filter_map(|(_, named)| named.as_ref()).map(|named| named.base).collect();
        bases.sort_unstable();
        bases.dedup();
        self.hold_stored(groupware, owner, &bases).await?;
        let data: HashMap<Uuid, (EventInfo, String)> = groupware
            .event_data(access.viewer(), &bases)
            .await?
            .into_iter()
            .filter(|(event, _)| is_event(event) && access.allows(event.calendar, Level::Read))
            .map(|(event, text)| (event.id, (event, text)))
            .collect();
        let mut found = Found::default();
        for (id, named) in named {
            let object = named.and_then(|named| {
                let (event, text) = data.get(&named.base)?;
                event_object(&id, &named, event, text, &zones)
            });
            let Some(mut object) = object else {
                found.not_found.push(id);
                continue;
            };
            if let Some(selected) = &get.properties {
                object.retain(|key, _| key == "id" || selected.contains(key));
            }
            // Many instances of one event are many times the event.
            found.hold(&self.budget, Value::Object(object))?;
        }
        found.answer("CalendarEvent/get", owner, state)
    }

    pub async fn event_query(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        // One condition: the times of what repeats are read in its window.
        let filter = filter(&args, &["inCalendar", "after", "before", "text", "title", "uid"])?;
        if filter.get("operator").is_some() {
            return Err(unsupported_filter("operator"));
        }
        // Always by start.
        let sort = comparators(&args, &["start"])?;
        // A calendar that is none has no events.
        let in_calendar = filter.get("inCalendar").and_then(Value::as_str).map(|id| self.id(id).unwrap_or(Uuid::nil()));
        let zone = zone_argument(&args)?;
        let after = parse_date(&zone, filter.get("after"))?;
        let before = parse_date(&zone, filter.get("before"))?;
        let texts: Vec<String> = ["text", "title"]
            .iter()
            .filter_map(|key| filter.get(*key).and_then(Value::as_str))
            .map(str::to_lowercase)
            .collect();
        let uid = filter.get("uid").and_then(Value::as_str);
        let expand = args.get("expandRecurrences").and_then(Value::as_bool).unwrap_or(false);
        if expand && (after.is_none() || before.is_none()) {
            return Err(MethodError::invalid("expandRecurrences needs after and before"));
        }
        let zones = zones(groupware, owner).await?;
        let candidates = if after.is_none() && before.is_none() {
            // Events without times have no span: an unbounded query includes them too.
            let mut all = Vec::new();
            for calendar in zones.keys().filter(|calendar| in_calendar.is_none_or(|wanted| wanted == **calendar)) {
                all.extend(groupware.events(access.viewer(), *calendar).await?);
            }
            all
        } else {
            let at = |seconds: Option<i64>| seconds.and_then(|seconds| jiff::Timestamp::from_second(seconds).ok());
            groupware.events_between(access.viewer(), in_calendar, at(after), at(before)).await?
        };
        let wanted: Vec<Uuid> = candidates
            .iter()
            .filter(|event| is_event(event) && access.allows(event.calendar, Level::Read))
            .filter(|event| uid.is_none_or(|uid| event.uid == uid))
            .map(|event| event.id)
            .collect();
        let mut hits: Vec<(i64, String)> = Vec::new();
        for (event, data) in groupware.event_data(access.viewer(), &wanted).await? {
            if !texts.is_empty() {
                let data = data.to_lowercase();
                if !texts.iter().all(|text| data.contains(text)) {
                    continue;
                }
            }
            let parsed = kernoid_pim::ical::parse(&data).ok();
            let found = parsed.as_ref().map_or_else(Vec::new, |calendar| {
                instances::occurrences(calendar, &zone_of(&zones, event.calendar), after, before)
            });
            // Only a recurring event becomes instances; any other is itself, with its own id.
            if expand && parsed.as_ref().is_some_and(instances::repeats) {
                hits.extend(found.into_iter().map(|found| {
                    let id = found.recurrence_id.as_deref().map(|key| instances::id(event.id, key));
                    (found.start, id.unwrap_or_else(|| event.id.to_string()))
                }));
            } else if after.is_none() && before.is_none() || !found.is_empty() {
                hits.push((found.first().map_or(i64::MIN, |found| found.start), event.id.to_string()));
            }
        }
        hits.sort();
        if sort.first().is_some_and(|by| !by.ascending) {
            hits.reverse();
        }
        let ids: Vec<String> = hits.into_iter().map(|(_, id)| id).collect();
        Page::new(&args)?.with_total().answer("CalendarEvent/query", owner, state, &ids)
    }

    pub async fn event_set(&mut self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        let schedule = args.get("sendSchedulingMessages").and_then(Value::as_bool).unwrap_or(false);
        let default = calendars(&groupware, owner).await?.into_iter().find(|c| c.is_default).map(|c| c.id);
        for (creation, object) in set.creates() {
            let result = self.create_event(&groupware, &access, object, default, schedule).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let mut attempts = Attempts::default();
            let result = loop {
                match self.update_event(&groupware, &access, &id, &patch, schedule).await {
                    Err(error) if error.is_changed() && attempts.again().await => {}
                    result => break result,
                }
            };
            set.updated(id, result);
        }
        for id in set.destroys() {
            let mut attempts = Attempts::default();
            let result = loop {
                match self.destroy_event(&groupware, &access, &id, schedule).await {
                    Err(error) if error.is_changed() && attempts.again().await => {}
                    result => break result,
                }
            };
            set.destroyed(id, result);
        }
        set.finish("CalendarEvent/set", groupware.state(owner).await?)
    }

    async fn create_event(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        mut object: Object,
        default: Option<Uuid>,
        schedule: bool,
    ) -> Result<Value, SetError> {
        let calendar = match object.remove("calendarIds") {
            Some(calendars) => self.id(only_one(&calendars)?),
            None => default,
        };
        let calendar = writable(access, calendar.ok_or_else(|| SetError::forbidden(NOT_WRITABLE))?)?;
        for key in ["id", "isDraft", "isOrigin", "utcStart", "utcEnd", "baseEventId"] {
            object.remove(key);
        }
        object.entry("@type").or_insert(json!("Event"));
        check_type(&object)?;
        object.entry("uid").or_insert_with(|| json!(format!("{}@kernoid", Uuid::now_v7())));
        self.attach(groupware, access.viewer(), Within::Links, &mut object, &Known::new()).await?;
        let text = js::json_to_event(&object).map_err(SetError::invalid)?;
        let event = if schedule {
            groupware.refuse_unsent(access.owner, None, Some(&text)).await?;
            let uid = object.get("uid").and_then(Value::as_str).unwrap_or_default();
            let name = kernoid_groupware::resource_name(uid, Uuid::now_v7(), "ics");
            groupware
                .put_event_scheduled(access.viewer(), calendar, &name, &text, Expect::New)
                .await?
                .map_err(|_| SetError::forbidden("scheduling refused the change"))?
                .written
                .event
        } else {
            groupware.create_event(access.viewer(), calendar, &text).await?
        };
        Ok(json!({ "id": event.id.to_string(), "uid": event.uid }))
    }

    /// The id of a stored event, `why` saying that an instance is none.
    fn whole(&self, id: &str, why: &str) -> Result<Uuid, SetError> {
        match (self.id(id), Named::parse(id)) {
            (Some(id), _) => Ok(id),
            (None, Some(_)) => Err(SetError::forbidden(why)),
            (None, None) => Err(SetError::not_found()),
        }
    }

    /// Changes the version of an event read here, or fails with [`SetError::changed`].
    async fn update_event(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        id: &str,
        patch: &Object,
        schedule: bool,
    ) -> Result<(), SetError> {
        let mut patch = patch.clone();
        let viewer = access.viewer();
        let id = self.whole(id, "instances are changed through their event")?;
        let (event, text) = groupware.event_data(viewer, &[id]).await?.pop().ok_or_else(SetError::not_found)?;
        if !is_event(&event) {
            return Err(SetError::not_found());
        }
        changeable(access, &event)?;
        if event.reduced {
            return Err(GroupwareError::Private.into());
        }
        let target = match patch.remove("calendarIds") {
            Some(calendars) => self.id(only_one(&calendars)?),
            None => None,
        };
        let target = target.filter(|target| *target != event.calendar);
        let target = target.map(|target| writable(access, target)).transpose()?;
        for key in ["isDraft", "isOrigin", "utcStart", "utcEnd"] {
            patch.remove(key);
        }
        let mut changed = None;
        if !patch.is_empty() {
            let calendar = kernoid_pim::ical::parse(&text).map_err(|_| SetError::invalid("unreadable"))?;
            js::keeps_its_times(&calendar)?;
            let mut object = js::event_to_json(&text).ok_or_else(|| SetError::invalid("unreadable"))?;
            let known = show(&mut object, Within::Links, Some(id));
            js::patch(&mut object, &patch).map_err(SetError::invalid)?;
            if patch.keys().any(|key| key == "@type") {
                check_type(&object)?;
            }
            self.attach(groupware, viewer, Within::Links, &mut object, &known).await?;
            let new = js::json_to_event(&object).map_err(SetError::invalid)?;
            if schedule {
                groupware.refuse_unsent(access.owner, Some(&text), Some(&new)).await?;
            }
            changed = Some(new);
        }
        let read = Expect::Version(event.modseq);
        match changed {
            Some(text) if schedule => {
                // The move first: the messages go out when the change is stored, and then nothing may fail any more.
                let moved = match target {
                    Some(to) => {
                        let change = EventChange { to: Some(to), expect: read, ..EventChange::default() };
                        groupware.change_event(viewer, id, change).await?
                    }
                    None => event,
                };
                let read = Expect::Version(moved.modseq);
                groupware
                    .put_event_scheduled(viewer, moved.calendar, &moved.resource_name, &text, read)
                    .await?
                    .map_err(|_| SetError::forbidden("scheduling refused the change"))?;
            }
            None if target.is_none() => {}
            text => {
                let change = EventChange { text: text.as_deref(), to: target, expect: read, ..EventChange::default() };
                groupware.change_event(viewer, id, change).await?;
            }
        }
        Ok(())
    }

    async fn destroy_event(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        id: &str,
        schedule: bool,
    ) -> Result<(), SetError> {
        let id = self.whole(id, "instances are removed through their event")?;
        let event = groupware.event(access.viewer(), id).await?;
        if !is_event(&event) {
            return Err(SetError::not_found());
        }
        changeable(access, &event)?;
        // It may be destroyed where it is now, not where it is moved to.
        let read = Expect::Version(event.modseq);
        if schedule {
            let found = groupware.event_data(access.viewer(), &[id]).await?.pop();
            groupware.refuse_unsent(access.owner, found.as_ref().map(|(_, text)| text.as_str()), None).await?;
            groupware.destroy_event_scheduled(access.viewer(), id, read).await?;
        } else {
            groupware.destroy_event(access.viewer(), id, read).await?;
        }
        Ok(())
    }

    /// `CalendarEvent/parse`: the events of iCalendar blobs as JSCalendar.
    pub async fn event_parse(&self, args: Object) -> MethodResult {
        let (owner, _) = self.groupware_access(&args).await?;
        self.parse_blobs(&args, "CalendarEvent/parse", owner, |object| {
            object.get("@type").is_some_and(|kind| kind == "Event")
        })
        .await
    }

    /// The own account: what others did to its events is told nobody else.
    async fn own_groupware(&self, args: &Object) -> Result<Uuid, MethodError> {
        let (owner, access) = self.groupware_access(args).await?;
        if access.owned { Ok(owner) } else { Err(MethodError::new("forbidden", "notifications are the owner's")) }
    }

    pub async fn notification_get(&self, args: Object) -> MethodResult {
        let owner = self.own_groupware(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        let get = self.get(&args)?;
        let mut notes = Vec::new();
        for note in groupware.notifications(owner).await? {
            let id = note.id.to_string();
            if get.ids.as_ref().is_some_and(|ids| !ids.contains(&id)) {
                continue;
            }
            let event = groupware.notification_data(owner, note.id).await.ok();
            let mut event = event.and_then(|text| js::event_to_json(&text));
            if let Some(event) = &mut event {
                show(event, Within::Links, None);
            }
            let object = json!({
                "id": id,
                "created": note.created_at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
                "changedBy": { "calendarAddress": format!("mailto:{}", note.changed_by) },
                "comment": note.comment,
                "type": note.kind,
                "calendarEventId": note.event.map(|id| id.to_string()),
                "isDraft": false,
                "event": event,
                "eventPatch": null,
            });
            self.budget.hold_value(&object)?;
            notes.push((id, object));
        }
        get.choose(notes, |(id, _)| id.clone(), |(_, object)| object.clone()).answer(
            "CalendarEventNotification/get",
            owner,
            state,
        )
    }

    /// Only destroying is allowed (draft-ietf-jmap-calendars, CalendarEventNotification/set).
    pub async fn notification_set(&self, args: Object) -> MethodResult {
        let owner = self.own_groupware(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        set.refuse_creates(&SetError::forbidden("notifications are made by kernoid"));
        set.refuse_updates(&SetError::forbidden("notifications do not change"));
        for id in set.destroys() {
            let result = match Uuid::parse_str(&id) {
                Ok(note) => groupware.destroy_notification(owner, note).await.map_err(SetError::from),
                Err(_) => Err(SetError::not_found()),
            };
            set.destroyed(id, result);
        }
        set.finish("CalendarEventNotification/set", groupware.state(owner).await?)
    }

    /// The addresses the account takes part in events with.
    pub async fn participant_identity_get(&self, args: Object) -> MethodResult {
        let (owner, _) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let principal = groupware.principal(owner).await?;
        let state = groupware.state(owner).await?;
        self.get(&args)?
            .choose(
                principal.calendar_addresses(),
                |address| (*address).clone(),
                |address| {
                    json!({
                        "id": address,
                        "name": principal.display_name,
                        "calendarAddress": format!("mailto:{address}"),
                        "isDefault": Some(*address) == principal.addresses.first(),
                    })
                },
            )
            .answer("ParticipantIdentity/get", owner, state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_utc_date_times() {
        assert_eq!(utc(1_791_190_800), json!("2026-10-05T09:00:00Z"));
    }

    #[test]
    fn dates_of_a_filter_are_local_or_utc() {
        let berlin = TimeZone::get("Europe/Berlin").unwrap();
        assert_eq!(parse_date(&berlin, Some(&json!("2026-10-05T11:00:00"))), Ok(Some(1_791_190_800)));
        assert_eq!(parse_date(&TimeZone::UTC, Some(&json!("2026-10-05T09:00:00"))), Ok(Some(1_791_190_800)));
        assert_eq!(parse_date(&berlin, Some(&json!("2026-10-05T09:00:00Z"))), Ok(Some(1_791_190_800)));
        assert_eq!(parse_date(&berlin, None), Ok(None));
        for wrong in [json!("yesterday"), json!("2026-10-05"), json!(5)] {
            assert!(parse_date(&berlin, Some(&wrong)).is_err(), "{wrong}");
        }
    }
}
