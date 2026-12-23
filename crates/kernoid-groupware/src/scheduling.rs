// SPDX-License-Identifier: AGPL-3.0-or-later
//! Scheduling (KPR 0004, 7): implicit scheduling as RFC 6638 describes it, with iTIP messages (RFC 5546) – pure
//! functions over kernoid-pim's components; `itip.rs` applies them to the store, `send.rs` sends the messages.
//!
//! - **The organizer** stores an object with attendees: `REQUEST` to the attendees (grouped by the components each
//!   attends), `CANCEL` to those taken off, again `REQUEST` when anything but the attendees' answers changed. A change
//!   of the instances' times raises `SEQUENCE` and asks the attendees anew (`PARTSTAT=NEEDS-ACTION`). Sent attendees
//!   get `SCHEDULE-STATUS=1.1`.
//! - **An attendee** changes their own `PARTSTAT` (on the series or an instance, or by an `EXDATE`): `REPLY` to the
//!   organizer. Moving the organizer's times or changing the organizer is refused (RFC 6638, 3.2.2.1).
//! - **Received** messages change the recipient's copy: `REQUEST` creates or replaces it (keeping the own answer of
//!   the same `SEQUENCE` and what is the recipient's own: alarms, `CLASS`, `TRANSP`, `CATEGORIES`), `ADD` adds
//!   instances, `CANCEL` cancels it or leaves instances out, `REPLY` sets the attendee's answer in the organizer's
//!   copy, `REFRESH` is answered with a `REQUEST`. `COUNTER` and `DECLINECOUNTER` are not handled (OPEN), nor are the
//!   other attendees told of a reply (OPEN).
//! - **A meeting the account neither organizes nor attends** – added from an email, say – sends nothing, and cannot be
//!   made the account's own.
//! - **Who may** do that, [`authorize`] says, from the stored copy; what is older than it changes nothing (RFC 5546,
//!   2.1.5).
//!
//! Attendees and organizers with a `SCHEDULE-AGENT` other than `SERVER` are left to their clients.

use std::cmp::Ordering;

use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use kernoid_pim::{Component, Property, expand, time, tz::Zones};

use crate::privacy;

/// Why nothing was scheduled, or a change was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItipError {
    /// No organizer or no attendees: not a scheduling object.
    NoSchedulingInfo,
    /// The account attends, but does not organize, and nothing of its own changed.
    NotOrganizer,
    NotOrganizerNorAttendee,
    /// A client schedules this object itself (`SCHEDULE-AGENT=CLIENT`).
    OtherSchedulingAgent,
    NothingToSend,
    /// An attendee's change of the organizer.
    OrganizerMismatch,
    /// An attendee's change of what the organizer decides (a property).
    CannotModifyProperty(String),
    /// An attendee's change of the instances.
    CannotModifyInstance,
    /// A message from someone who may not send it.
    SenderNotAllowed,
    /// Not an iTIP message kernoid reads.
    Invalid(String),
}

/// What a message says, for its email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItipSummary {
    Invite,
    Update,
    Cancel,
    /// An answer, with the participation status (`ACCEPTED`, `DECLINED`, …).
    Rsvp {
        part_stat: String,
    },
}

impl ItipSummary {
    /// The iTIP method.
    pub fn method(&self) -> &str {
        match self {
            ItipSummary::Invite | ItipSummary::Update => "REQUEST",
            ItipSummary::Cancel => "CANCEL",
            ItipSummary::Rsvp { .. } => "REPLY",
        }
    }
}

/// A message to send.
#[derive(Debug, Clone)]
pub struct ItipMessage {
    pub from: String,
    pub to: Vec<String>,
    pub summary: ItipSummary,
    pub message: Component,
}

/// What a received message does.
#[derive(Debug)]
pub enum Received {
    /// The calendar object, created or changed.
    Store(Component),
    /// A message to send in turn.
    Send(ItipMessage),
    Nothing,
}

fn lower(address: &str) -> String {
    address.trim().to_lowercase()
}

fn is_own(address: &str, addresses: &[String]) -> bool {
    addresses.iter().any(|own| own.eq_ignore_ascii_case(address.trim()))
}

/// Whether the server schedules for this organizer or attendee.
fn server_agent(property: &Property) -> bool {
    property.param("SCHEDULE-AGENT").is_none_or(|agent| agent.eq_ignore_ascii_case("SERVER"))
}

/// The series of an object, else its first component.
fn main_component(ical: &Component) -> Option<&Component> {
    ical.schedulable().find(|c| c.property("RECURRENCE-ID").is_none()).or_else(|| ical.schedulable().next())
}

fn organizer(ical: &Component) -> Option<&Property> {
    main_component(ical)?.property("ORGANIZER")
}

fn organizer_address(ical: &Component) -> Option<String> {
    organizer(ical).and_then(Property::address).map(|address| lower(&address))
}

/// The account's address among a component's attendees.
fn own_attendee<'a>(component: &'a Component, addresses: &[String]) -> Option<&'a Property> {
    component.properties("ATTENDEE").find(|attendee| attendee.address().is_some_and(|a| is_own(&a, addresses)))
}

/// Which instance a component is: the time of its `RECURRENCE-ID`, however it is written (as written, if it is no
/// time); `None` for the series.
type Key = Option<(Option<Timestamp>, String)>;

fn recurrence_key(component: &Component, zones: &Zones) -> Key {
    component.property("RECURRENCE-ID").map(|id| match instant_of(id, zones) {
        Some(time) => (Some(time), String::new()),
        None => (None, id.value.trim().to_owned()),
    })
}

fn instant_of(property: &Property, zones: &Zones) -> Option<Timestamp> {
    property.time_value().map(|time| time.resolve(zones, &TimeZone::UTC))
}

/// The time zones of a message about `stored`: its own, or – a reply often leaves them out – the stored object's.
fn zones_of(itip: &Component, stored: &Component) -> Zones {
    let own = itip.components("VTIMEZONE").next().is_some();
    Zones::of(if own { itip } else { stored })
}

fn now_stamp() -> Property {
    Property::new(
        "DTSTAMP",
        format!("{}Z", time::format_local(TimeZone::UTC.to_datetime(Timestamp::now())).replace(['-', ':'], "")),
    )
}

/// A `VCALENDAR` for a message: the method and the time zones of the object.
fn envelope(method: &str, source: &Component) -> Component {
    let mut calendar = Component::calendar(crate::PROD_ID);
    calendar.properties.push(Property::new("METHOD", method));
    calendar.components.extend(source.components("VTIMEZONE").cloned());
    calendar
}

/// On an `ATTENDEE` of the organizer's copy: the `DTSTAMP` of the last answer applied, so that an older one that
/// arrives late changes nothing (RFC 5546, 2.1.5). Never sent.
const ANSWERED: &str = "X-KERNOID-ANSWERED";

/// A component as it goes out: without alarms and the scheduling parameters, stamped now.
fn outgoing(component: &Component) -> Component {
    let mut out = component.clone();
    out.components.retain(|inner| !inner.is("VALARM"));
    for property in out.properties.iter_mut().filter(|p| p.is("ATTENDEE") || p.is("ORGANIZER")) {
        for param in ["SCHEDULE-AGENT", "SCHEDULE-STATUS", "SCHEDULE-FORCE-SEND", ANSWERED] {
            property.remove_param(param);
        }
    }
    out.set(now_stamp());
    out
}

/// The attendees the server sends to: not the account, scheduled by the server.
fn recipients(component: &Component, addresses: &[String]) -> Vec<String> {
    component
        .properties("ATTENDEE")
        .filter(|attendee| server_agent(attendee))
        .filter_map(Property::address)
        .map(|address| lower(&address))
        .filter(|address| !is_own(address, addresses) && address.contains('@'))
        .collect()
}

/// `REQUEST`s to every attendee of the object, one message per set of components the same attendees attend; marks
/// them sent.
fn requests(ical: &mut Component, addresses: &[String], from: &str, summary: ItipSummary) -> Vec<ItipMessage> {
    let parts: Vec<usize> =
        ical.components.iter().enumerate().filter(|(_, c)| c.is_schedulable()).map(|(index, _)| index).collect();
    let mut groups: Vec<(Vec<usize>, Vec<String>)> = Vec::new();
    let mut everyone: Vec<String> = Vec::new();
    for index in &parts {
        for address in recipients(&ical.components[*index], addresses) {
            if !everyone.contains(&address) {
                everyone.push(address);
            }
        }
    }
    for address in everyone {
        let attends: Vec<usize> = parts
            .iter()
            .copied()
            .filter(|index| recipients(&ical.components[*index], addresses).contains(&address))
            .collect();
        match groups.iter_mut().find(|(set, _)| *set == attends) {
            Some((_, to)) => to.push(address),
            None => groups.push((attends, vec![address])),
        }
    }
    let mut messages = Vec::new();
    for (set, to) in groups {
        let mut message = envelope("REQUEST", ical);
        message.components.extend(set.iter().map(|index| outgoing(&ical.components[*index])));
        messages.push(ItipMessage { from: from.to_owned(), to, summary: summary.clone(), message });
    }
    for index in parts {
        let sent = recipients(&ical.components[index], addresses);
        for attendee in ical.components[index].properties.iter_mut().filter(|p| p.is("ATTENDEE")) {
            if attendee.address().is_some_and(|a| sent.contains(&lower(&a))) {
                attendee.set_param("SCHEDULE-STATUS", "1.1");
                attendee.remove_param("SCHEDULE-FORCE-SEND");
            }
        }
    }
    messages
}

/// The account's own address of the organizer, if it organizes the object.
fn own_organizer(ical: &Component, addresses: &[String]) -> Option<String> {
    organizer_address(ical).filter(|address| is_own(address, addresses))
}

fn has_attendees(ical: &Component) -> bool {
    ical.schedulable().any(|component| component.property("ATTENDEE").is_some())
}

/// What an organizer's or attendee's new object sends (CalDAV `PUT` of a new resource, JMAP create).
pub fn create(ical: &mut Component, addresses: &[String]) -> Result<Vec<ItipMessage>, ItipError> {
    if organizer(ical).is_none() || !has_attendees(ical) {
        return Err(ItipError::NoSchedulingInfo);
    }
    let Some(from) = own_organizer(ical, addresses) else {
        let attends = ical.schedulable().any(|component| own_attendee(component, addresses).is_some());
        return Err(if attends { ItipError::NotOrganizer } else { ItipError::NotOrganizerNorAttendee });
    };
    if !organizer(ical).is_some_and(server_agent) {
        return Err(ItipError::OtherSchedulingAgent);
    }
    let messages = requests(ical, addresses, &from, ItipSummary::Invite);
    if messages.is_empty() {
        return Err(ItipError::NothingToSend);
    }
    Ok(messages)
}

/// The instances of an object as (start, end), to tell whether its times changed.
fn instance_times(ical: &Component) -> Vec<(Timestamp, Timestamp)> {
    expand::expand(ical, &TimeZone::UTC, None, crate::ical::MAX_INSTANCES)
        .instances
        .into_iter()
        .map(|instance| (instance.start, instance.end))
        .collect()
}

/// A property compared: its name, its parameters and its value.
type Compared = (String, Vec<(String, Vec<String>)>, String);

/// A component's content as the organizer decides it: what attendees' answers, stamps and alarms do not change.
fn content(component: &Component) -> Vec<Compared> {
    const IGNORED: [&str; 7] =
        ["DTSTAMP", "LAST-MODIFIED", "SEQUENCE", "ATTENDEE", "X-MOZ-GENERATION", "X-MOZ-LASTACK", "X-MOZ-SNOOZE-TIME"];
    let mut out: Vec<_> = component
        .properties
        .iter()
        .filter(|p| !IGNORED.iter().any(|name| p.is(name)))
        .map(|p| {
            let params = p
                .params
                .iter()
                .filter(|param| !param.name.starts_with("SCHEDULE-"))
                .map(|param| (param.name.clone(), param.values.clone()))
                .collect();
            (p.name.clone(), params, p.value.clone())
        })
        .collect();
    out.sort();
    out
}

fn attendee_set(component: &Component) -> Vec<String> {
    let mut out: Vec<String> =
        component.properties("ATTENDEE").filter_map(Property::address).map(|address| lower(&address)).collect();
    out.sort();
    out.dedup();
    out
}

fn sequence(ical: &Component) -> i64 {
    ical.schedulable().map(sequence_of).max().unwrap_or(0)
}

/// The version of a component; without a `SEQUENCE` it is the first.
fn sequence_of(component: &Component) -> i64 {
    component.property("SEQUENCE").and_then(Property::integer).unwrap_or(0)
}

fn stamp_of(component: &Component) -> Option<Timestamp> {
    component.property("DTSTAMP").and_then(|stamp| instant_of(stamp, &Zones::default()))
}

/// Whether a received component is older than the stored one: by `SEQUENCE`, then by `DTSTAMP` (RFC 5546, 2.1.5).
fn is_older(received: &Component, stored: &Component) -> bool {
    match sequence_of(received).cmp(&sequence_of(stored)) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => match (stamp_of(received), stamp_of(stored)) {
            (Some(received), Some(stored)) => received < stored,
            _ => false,
        },
    }
}

/// What a change of an object sends (CalDAV `PUT` over a resource, JMAP update).
pub fn update(ical: &mut Component, old: &Component, addresses: &[String]) -> Result<Vec<ItipMessage>, ItipError> {
    let old_organizer = organizer_address(old);
    if old_organizer.is_none() && organizer(ical).is_none() {
        return Err(ItipError::NoSchedulingInfo);
    }
    match own_organizer(old, addresses) {
        Some(from) => organizer_update(ical, old, addresses, &from),
        None if old_organizer.is_none() => create(ical, addresses),
        None => attendee_update(ical, old, addresses),
    }
}

fn organizer_update(
    ical: &mut Component,
    old: &Component,
    addresses: &[String],
    from: &str,
) -> Result<Vec<ItipMessage>, ItipError> {
    if own_organizer(ical, addresses).is_none() {
        return Err(ItipError::OrganizerMismatch);
    }
    if !organizer(ical).is_some_and(server_agent) {
        return Err(ItipError::OtherSchedulingAgent);
    }
    let mut messages = Vec::new();
    // Attendees taken off: cancelled.
    let now: Vec<String> = ical.schedulable().flat_map(|c| recipients(c, addresses)).collect();
    let mut removed: Vec<String> =
        old.schedulable().flat_map(|c| recipients(c, addresses)).filter(|address| !now.contains(address)).collect();
    removed.sort();
    removed.dedup();
    if !removed.is_empty() {
        let mut message = cancel_message(old, sequence(ical).max(sequence(old) + 1));
        message.to = removed;
        message.from = from.to_owned();
        messages.push(message);
    }
    let times_changed = instance_times(ical) != instance_times(old);
    let changed = times_changed || {
        let content_of = |calendar: &Component| -> Vec<_> {
            let zones = Zones::of(calendar);
            let mut parts: Vec<_> =
                calendar.schedulable().map(|c| (recurrence_key(c, &zones), content(c), attendee_set(c))).collect();
            parts.sort();
            parts
        };
        content_of(ical) != content_of(old)
    };
    if changed {
        if times_changed {
            let next = sequence(old) + 1;
            for component in ical.schedulable_mut() {
                if component.property("SEQUENCE").and_then(Property::integer).unwrap_or(0) < next {
                    component.set(Property::new("SEQUENCE", next.to_string()));
                }
                for attendee in component.properties.iter_mut().filter(|p| p.is("ATTENDEE")) {
                    if attendee.address().is_some_and(|a| !is_own(&a, addresses)) && server_agent(attendee) {
                        attendee.set_param("PARTSTAT", "NEEDS-ACTION");
                        attendee.set_param("RSVP", "TRUE");
                    }
                }
            }
        }
        // New attendees get an invitation, the others the update – both are REQUESTs.
        let known: Vec<String> = old.schedulable().flat_map(|c| recipients(c, addresses)).collect();
        let summary = if known.is_empty() { ItipSummary::Invite } else { ItipSummary::Update };
        messages.extend(requests(ical, addresses, from, summary));
    }
    if messages.is_empty() {
        return Err(ItipError::NothingToSend);
    }
    Ok(messages)
}

/// The component of a calendar for a recurrence id (`None`: the series).
fn component_for<'a>(ical: &'a Component, zones: &Zones, key: &Key) -> Option<&'a Component> {
    ical.schedulable().find(|c| recurrence_key(c, zones) == *key)
}

fn part_stat(attendee: Option<&Property>) -> String {
    attendee.and_then(|a| a.param("PARTSTAT")).unwrap_or("NEEDS-ACTION").to_ascii_uppercase()
}

fn attendee_update(ical: &mut Component, old: &Component, addresses: &[String]) -> Result<Vec<ItipMessage>, ItipError> {
    let Some(old_main) = main_component(old) else { return Err(ItipError::NoSchedulingInfo) };
    let Some(me) = old.schedulable().find_map(|c| own_attendee(c, addresses)).and_then(Property::address) else {
        // Somebody else's meeting, kept without being invited: nothing is sent, and it does not become the account's own.
        return Err(match own_organizer(ical, addresses) {
            Some(_) => ItipError::OrganizerMismatch,
            None => ItipError::NotOrganizerNorAttendee,
        });
    };
    if organizer_address(ical) != organizer_address(old) {
        return Err(ItipError::OrganizerMismatch);
    }
    if !organizer(old).is_some_and(server_agent) {
        return Err(ItipError::OtherSchedulingAgent);
    }
    // The organizer's times stay: no instance added or moved (an attendee may leave instances out).
    let old_times = instance_times(old);
    if instance_times(ical).iter().any(|time| !old_times.contains(time)) {
        return Err(ItipError::CannotModifyInstance);
    }
    if attendee_set(main_component(ical).ok_or(ItipError::NoSchedulingInfo)?) != attendee_set(old_main) {
        return Err(ItipError::CannotModifyProperty("ATTENDEE".into()));
    }
    let (zones, old_zones) = (Zones::of(ical), Zones::of(old));
    // The stamp tells which version of the organizer's this is, so it stays the organizer's.
    for component in ical.schedulable_mut() {
        let before = component_for(old, &old_zones, &recurrence_key(component, &zones)).unwrap_or(old_main);
        if let Some(stamp) = before.property("DTSTAMP") {
            component.set(stamp.clone());
        }
    }
    // What the attendee answered anew.
    let mut answers: Vec<(Component, String)> = Vec::new();
    for component in ical.schedulable() {
        let key = recurrence_key(component, &zones);
        let before = component_for(old, &old_zones, &key).or(Some(old_main)).and_then(|c| own_attendee(c, addresses));
        let after = own_attendee(component, addresses);
        if after.is_none() {
            continue;
        }
        let (before_stat, after_stat) = (part_stat(before), part_stat(after));
        let same_delegation = before.map(|b| b.param("DELEGATED-TO")) == after.map(|a| a.param("DELEGATED-TO"));
        if before_stat != after_stat || !same_delegation {
            answers.push((reply_component(component, after.expect("checked")), after_stat));
        }
    }
    // Instances left out by an EXDATE: declined.
    if let Some(main) = main_component(ical).filter(|c| c.property("RECURRENCE-ID").is_none()) {
        let known: Vec<String> = old_main.properties("EXDATE").map(|p| p.value.clone()).collect();
        for exdate in main.properties("EXDATE").filter(|p| !known.contains(&p.value)) {
            for time in exdate.time_values() {
                let mut component = reply_component(main, own_attendee(main, addresses).expect("an attendee"));
                let id = Property::time("RECURRENCE-ID", &time);
                component.set(Property::time("DTSTART", &time));
                component.remove("DTEND");
                component.remove("DURATION");
                component.properties.insert(1, id);
                if let Some(attendee) = component.property_mut("ATTENDEE") {
                    attendee.set_param("PARTSTAT", "DECLINED");
                }
                answers.push((component, "DECLINED".into()));
            }
        }
    }
    if answers.is_empty() {
        return Err(ItipError::NothingToSend);
    }
    let to = organizer_address(old).ok_or(ItipError::NoSchedulingInfo)?;
    let part_stat = answers[0].1.clone();
    let mut message = envelope("REPLY", ical);
    message.components.extend(answers.into_iter().map(|(component, _)| component));
    Ok(vec![ItipMessage { from: lower(&me), to: vec![to], summary: ItipSummary::Rsvp { part_stat }, message }])
}

/// The component of a reply: what identifies the instance, the organizer and the one attendee.
fn reply_component(component: &Component, attendee: &Property) -> Component {
    let mut out = Component::new(&component.name);
    for name in ["UID", "RECURRENCE-ID", "SEQUENCE", "DTSTART", "DTEND", "DURATION", "DUE", "SUMMARY", "ORGANIZER"] {
        if let Some(property) = component.property(name) {
            out.properties.push(property.clone());
        }
    }
    let mut attendee = attendee.clone();
    for param in ["RSVP", "SCHEDULE-AGENT", "SCHEDULE-STATUS", "SCHEDULE-FORCE-SEND", ANSWERED] {
        attendee.remove_param(param);
    }
    out.properties.push(attendee);
    if let Some(organizer) = out.property_mut("ORGANIZER") {
        for param in ["SCHEDULE-AGENT", "SCHEDULE-STATUS", "SCHEDULE-FORCE-SEND"] {
            organizer.remove_param(param);
        }
    }
    out.set(now_stamp());
    out
}

/// A `CANCEL` of a whole object (its series, or each instance when there is none).
fn cancel_message(old: &Component, sequence: i64) -> ItipMessage {
    let mut message = envelope("CANCEL", old);
    let series: Vec<&Component> = match old.schedulable().find(|c| c.property("RECURRENCE-ID").is_none()) {
        Some(series) => vec![series],
        None => old.schedulable().collect(),
    };
    for component in series {
        let mut out = Component::new(&component.name);
        for name in ["UID", "RECURRENCE-ID", "DTSTART", "DTEND", "DURATION", "DUE", "SUMMARY", "ORGANIZER", "ATTENDEE"]
        {
            out.properties.extend(component.properties(name).cloned());
        }
        out.set(Property::new("SEQUENCE", sequence.to_string()));
        out.set(Property::new("STATUS", "CANCELLED"));
        message.components.push(outgoing(&out));
    }
    ItipMessage { from: String::new(), to: Vec::new(), summary: ItipSummary::Cancel, message }
}

/// What removing an object sends: a `CANCEL` to the attendees when the account organizes it, a decline to the
/// organizer when it attends.
pub fn cancel(old: &Component, addresses: &[String]) -> Result<ItipMessage, ItipError> {
    if organizer(old).is_none() || !has_attendees(old) {
        return Err(ItipError::NoSchedulingInfo);
    }
    if let Some(from) = own_organizer(old, addresses) {
        if !organizer(old).is_some_and(server_agent) {
            return Err(ItipError::OtherSchedulingAgent);
        }
        let mut to: Vec<String> = old.schedulable().flat_map(|c| recipients(c, addresses)).collect();
        to.sort();
        to.dedup();
        if to.is_empty() {
            return Err(ItipError::NothingToSend);
        }
        let mut message = cancel_message(old, sequence(old) + 1);
        message.from = from;
        message.to = to;
        return Ok(message);
    }
    let main = main_component(old).ok_or(ItipError::NoSchedulingInfo)?;
    let Some(me) = own_attendee(main, addresses) else { return Err(ItipError::NotOrganizerNorAttendee) };
    let cancelled = main.text("STATUS").is_some_and(|status| status.trim().eq_ignore_ascii_case("CANCELLED"));
    if cancelled || part_stat(Some(me)) == "DECLINED" || !organizer(old).is_some_and(server_agent) {
        return Err(ItipError::NothingToSend);
    }
    let mut component = reply_component(main, me);
    if let Some(attendee) = component.property_mut("ATTENDEE") {
        attendee.set_param("PARTSTAT", "DECLINED");
    }
    let mut message = envelope("REPLY", old);
    message.components.push(component);
    Ok(ItipMessage {
        from: lower(&me.address().unwrap_or_default()),
        to: vec![organizer_address(old).ok_or(ItipError::NoSchedulingInfo)?],
        summary: ItipSummary::Rsvp { part_stat: "DECLINED".into() },
        message,
    })
}

/// The UID of an iTIP message.
pub fn uid(itip: &Component) -> Option<String> {
    itip.schedulable().find_map(Component::uid)
}

/// Whom an object invites: the addresses of its attendees, each once.
pub fn invited(ical: &Component) -> Vec<String> {
    let mut out: Vec<String> = ical.schedulable().flat_map(attendee_set).collect();
    out.sort();
    out.dedup();
    out
}

/// Who sent a message, as the caller verified it: the address, and – of an account of this installation – its others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender(Vec<String>);

impl Sender {
    pub fn new(address: &str) -> Self {
        Self(vec![lower(address)])
    }

    /// The other addresses of the account that has this one.
    #[must_use]
    pub fn with_aliases(mut self, aliases: impl IntoIterator<Item = String>) -> Self {
        for alias in aliases {
            let alias = lower(&alias);
            if !self.0.contains(&alias) {
                self.0.push(alias);
            }
        }
        self
    }

    /// The address the message came from.
    pub fn address(&self) -> &str {
        &self.0[0]
    }

    fn is(&self, address: &str) -> bool {
        is_own(address, &self.0)
    }

    /// Whether the sender is this calendar user.
    fn is_user(&self, property: &Property) -> bool {
        property.address().is_some_and(|address| self.is(&address))
    }

    /// Whether the sender is this calendar user **of a stored object**, or who it says sends for them (`SENT-BY`). What
    /// a message says of its own sender proves nothing.
    fn speaks_for(&self, stored: &Property) -> bool {
        self.is_user(stored)
            || stored.param("SENT-BY").is_some_and(|by| self.is(kernoid_pim::content::strip_mailto(by)))
    }
}

/// Whether `sender` may do what the message asks – decided by the stored copy, not by what the message says of itself:
///
/// | Method | without a stored copy | with one |
/// |---|---|---|
/// | `REQUEST` | the message's organizer | the stored organizer |
/// | `ADD`, `CANCEL` | nobody | the stored organizer |
/// | `REPLY`, `REFRESH` | nobody | a stored attendee, if the account organizes it |
///
/// "The stored organizer" is never the account itself, and nobody when the copy has none: what is the account's own no
/// message replaces. The organizer stays the same, but for another address of the same account here. `SENT-BY` counts
/// where the stored copy has it.
pub fn authorize(
    stored: Option<&Component>,
    itip: &Component,
    addresses: &[String],
    sender: &Sender,
) -> Result<(), ItipError> {
    let method = itip.method().ok_or_else(|| ItipError::Invalid("no METHOD".into()))?;
    let first = itip.schedulable().next().ok_or_else(|| ItipError::Invalid("nothing scheduled".into()))?;
    if itip.schedulable().any(|c| c.name != first.name || c.uid() != first.uid()) {
        return Err(ItipError::Invalid("a message is about one object".into()));
    }
    let allowed = match (method.as_str(), stored) {
        ("REQUEST", None) => one_organizer(itip).is_some_and(|address| sender.is(&address)),
        ("REQUEST" | "ADD" | "CANCEL", Some(stored)) => {
            match (organizer(stored).and_then(|o| Some((o, lower(&o.address()?)))), one_organizer(itip)) {
                (Some((property, known)), Some(named)) => {
                    !is_own(&known, addresses)
                        && sender.speaks_for(property)
                        && (named == known || (sender.is(&known) && sender.is(&named)))
                }
                _ => false,
            }
        }
        ("REPLY", Some(stored)) => {
            let zones = zones_of(itip, stored);
            own_organizer(stored, addresses).is_some()
                && itip.schedulable().any(|answer| {
                    answered(stored, answer, &zones).is_some_and(|target| answer_of(target, answer, sender).is_some())
                })
        }
        ("REFRESH", Some(stored)) => {
            own_organizer(stored, addresses).is_some() && stored.schedulable().any(|c| attends(c, sender))
        }
        _ => false,
    };
    if allowed { Ok(()) } else { Err(ItipError::SenderNotAllowed) }
}

/// The organizer a message names: the same in each component that names one.
fn one_organizer(itip: &Component) -> Option<String> {
    let mut named = itip.schedulable().filter_map(|c| c.property("ORGANIZER")).map(|o| o.address().map(|a| lower(&a)));
    let first = named.next()??;
    named.all(|other| other.as_ref() == Some(&first)).then_some(first)
}

fn attends(stored: &Component, sender: &Sender) -> bool {
    stored.properties("ATTENDEE").any(|attendee| sender.speaks_for(attendee))
}

/// The stored component an answer is about: the instance's own, else the series.
fn answered<'a>(stored: &'a Component, answer: &Component, zones: &Zones) -> Option<&'a Component> {
    let own = Zones::of(stored);
    component_for(stored, &own, &recurrence_key(answer, zones)).or_else(|| component_for(stored, &own, &None))
}

/// The sender's answer to a stored component: the attendee there, by address, and what the answer says of it.
fn answer_of<'a>(target: &Component, answer: &'a Component, sender: &Sender) -> Option<(String, &'a Property)> {
    answer.properties("ATTENDEE").find_map(|reply| {
        let address = lower(&reply.address()?);
        let invited = |attendee: &&Property| attendee.address().is_some_and(|a| lower(&a) == address);
        // Answered as they are invited, or from another address of the same account.
        let same = target.properties("ATTENDEE").find(invited).filter(|attendee| sender.speaks_for(attendee));
        let attendee = same.or_else(|| {
            sender.is(&address).then(|| target.properties("ATTENDEE").find(|attendee| sender.is_user(attendee)))?
        })?;
        Some((lower(&attendee.address()?), reply))
    })
}

/// An iTIP message without its method, as a calendar object.
fn as_object(itip: &Component) -> Component {
    let mut object = itip.clone();
    object.remove("METHOD");
    object
}

/// Applies a received message to the recipient's copy (`stored`, if there is one), if [`authorize`] lets the sender.
pub fn receive(
    stored: Option<&Component>,
    itip: &Component,
    addresses: &[String],
    sender: &Sender,
) -> Result<Received, ItipError> {
    authorize(stored, itip, addresses, sender)?;
    let method = itip.method().unwrap_or_default();
    let done = |object: Option<Component>| object.map_or(Received::Nothing, Received::Store);
    match (method.as_str(), stored) {
        ("REQUEST", None) => {
            let mut object = as_object(itip);
            for component in object.schedulable_mut() {
                received(component, None, false, addresses);
            }
            Ok(Received::Store(object))
        }
        ("REQUEST", Some(stored)) => Ok(done(merge_request(stored, itip, addresses))),
        ("ADD", Some(stored)) => Ok(done(apply_add(stored, itip, addresses))),
        ("CANCEL", Some(stored)) => Ok(done(apply_cancel(stored, itip))),
        ("REPLY", Some(stored)) => Ok(done(apply_reply(stored, itip, sender))),
        ("REFRESH", Some(stored)) => {
            let from = own_organizer(stored, addresses).ok_or(ItipError::SenderNotAllowed)?;
            let mut message = envelope("REQUEST", stored);
            message.components.extend(stored.schedulable().filter(|c| attends(c, sender)).map(outgoing));
            let to = vec![sender.address().to_owned()];
            Ok(Received::Send(ItipMessage { from, to, summary: ItipSummary::Update, message }))
        }
        _ => Ok(Received::Nothing),
    }
}

/// Makes a component of an invitation the recipient's: `before` is what it had of it. Alarms are nobody's to set but
/// its own, nor is its answer – kept with `same` version, else asked for anew, unless the message repeats it. How others
/// see the event, whether it blocks time and its categories stay as the recipient has them; of two classes the stricter
/// holds.
fn received(component: &mut Component, before: Option<&Component>, same: bool, addresses: &[String]) {
    component.components.retain(|inner| !inner.is("VALARM"));
    let known = before.and_then(|before| own_attendee(before, addresses));
    if let Some(attendee) =
        component.properties.iter_mut().find(|p| p.is("ATTENDEE") && p.address().is_some_and(|a| is_own(&a, addresses)))
    {
        if same && let Some(answer) = known {
            if let Some(status) = answer.param("PARTSTAT") {
                attendee.set_param("PARTSTAT", status);
            }
            attendee.remove_param("RSVP");
        } else if known.is_none() || part_stat(known) != part_stat(Some(attendee)) {
            attendee.set_param("PARTSTAT", "NEEDS-ACTION");
        }
    }
    let Some(before) = before else { return };
    component.components.extend(before.components("VALARM").cloned());
    if privacy::own_class(before) > privacy::own_class(component)
        && let Some(class) = before.property("CLASS")
    {
        let class = class.clone();
        component.remove("CLASS");
        component.properties.push(class);
    }
    for name in ["TRANSP", "CATEGORIES"] {
        if before.property(name).is_some() {
            component.remove(name);
            component.properties.extend(before.properties(name).cloned());
        }
    }
}

/// Time zones of a message replace those of the same name.
fn take_zones(object: &mut Component, itip: &Component) {
    for zone in itip.components("VTIMEZONE") {
        let tzid = zone.text("TZID");
        object.components.retain(|c| !(c.is("VTIMEZONE") && c.text("TZID") == tzid));
        let at = object.components.iter().position(Component::is_schedulable).unwrap_or(object.components.len());
        object.components.insert(at, zone.clone());
    }
}

/// A `REQUEST` over a stored copy; `None` when it is older than the copy.
fn merge_request(stored: &Component, itip: &Component, addresses: &[String]) -> Option<Component> {
    let (zones, stored_zones) = (zones_of(itip, stored), Zones::of(stored));
    let before = |component: &Component| {
        let key = recurrence_key(component, &zones);
        let own = component_for(stored, &stored_zones, &key);
        own.or_else(|| component_for(stored, &stored_zones, &None))
    };
    let series = itip.schedulable().find(|c| c.property("RECURRENCE-ID").is_none());
    // The series comes with all its instances; without it, each instance is a version of its own.
    let incoming: Vec<&Component> = match series {
        Some(series) if component_for(stored, &stored_zones, &None).is_some_and(|old| is_older(series, old)) => {
            return None;
        }
        Some(_) => itip.schedulable().collect(),
        None => itip.schedulable().filter(|c| !before(c).is_some_and(|old| is_older(c, old))).collect(),
    };
    if incoming.is_empty() {
        return None;
    }
    let mut object = stored.clone();
    object.remove("METHOD");
    take_zones(&mut object, itip);
    if series.is_some() {
        object.components.retain(|c| !c.is_schedulable());
    } else {
        let keys: Vec<Key> = incoming.iter().map(|c| recurrence_key(c, &zones)).collect();
        object.components.retain(|c| !(c.is_schedulable() && keys.contains(&recurrence_key(c, &stored_zones))));
    }
    for component in incoming {
        let before = before(component);
        let same = before.is_some_and(|before| sequence_of(before) == sequence_of(component));
        let mut component = component.clone();
        received(&mut component, before, same, addresses);
        object.components.push(component);
    }
    Some(object)
}

/// Adds instances to a stored copy; `None` when the message is older than it.
fn apply_add(stored: &Component, itip: &Component, addresses: &[String]) -> Option<Component> {
    let (zones, stored_zones) = (zones_of(itip, stored), Zones::of(stored));
    let series = component_for(stored, &stored_zones, &None);
    let mut object = stored.clone();
    take_zones(&mut object, itip);
    let mut changed = false;
    for component in itip.schedulable() {
        let key = recurrence_key(component, &zones);
        let known = key.as_ref().and_then(|_| component_for(stored, &stored_zones, &key));
        if known.or(series).is_some_and(|old| is_older(component, old)) {
            continue;
        }
        if key.is_some() {
            object.components.retain(|c| !(c.is_schedulable() && recurrence_key(c, &stored_zones) == key));
        }
        let mut component = component.clone();
        received(&mut component, known.or(series), false, addresses);
        object.components.push(component);
        changed = true;
    }
    changed.then_some(object)
}

/// Marks a component cancelled by a message of version `seq`.
fn set_cancelled(component: &mut Component, seq: i64) {
    component.set(Property::new("STATUS", "CANCELLED"));
    if seq > sequence_of(component) {
        component.set(Property::new("SEQUENCE", seq.to_string()));
    }
}

/// A `CANCEL` on a stored copy; `None` when it is older than the copy.
fn apply_cancel(stored: &Component, itip: &Component) -> Option<Component> {
    let (zones, stored_zones) = (zones_of(itip, stored), Zones::of(stored));
    let mut object = stored.clone();
    let mut changed = false;
    if let Some(whole) = itip.schedulable().find(|c| c.property("RECURRENCE-ID").is_none()) {
        if is_older(whole, main_component(stored)?) {
            return None;
        }
        for component in object.schedulable_mut() {
            set_cancelled(component, sequence_of(whole));
        }
        return Some(object);
    }
    for instance in itip.schedulable() {
        let Some(id) = instance.property("RECURRENCE-ID") else { continue };
        let key = recurrence_key(instance, &zones);
        let series = component_for(stored, &stored_zones, &None);
        let known = component_for(stored, &stored_zones, &key);
        if known.or(series).is_none_or(|old| is_older(instance, old)) {
            continue;
        }
        let of_series = instant_of(id, &zones).and_then(|at| series_instance(stored, at));
        if expand::is_onward(instance)
            && let Some(time) = &of_series
            && cancel_onwards(&mut object, &recurrence_id(time, true), sequence_of(instance))
        {
            changed = true;
            continue;
        }
        if series.is_none() {
            // Invited to single instances only: the instance is what there is.
            for component in object.schedulable_mut().filter(|c| recurrence_key(c, &stored_zones) == key) {
                set_cancelled(component, sequence_of(instance));
                changed = true;
            }
            continue;
        }
        let count = object.components.len();
        object.components.retain(|c| !(c.is_schedulable() && recurrence_key(c, &stored_zones) == key));
        changed |= object.components.len() != count;
        if let Some(time) = &of_series
            && let Some(series) = object.schedulable_mut().find(|c| c.property("RECURRENCE-ID").is_none())
        {
            series.properties.push(Property::time("EXDATE", time));
            changed = true;
        }
    }
    changed.then_some(object)
}

/// The series' own instance at a time, as the series writes it; `None` if it has none there, or left it out.
fn series_instance(object: &Component, at: Timestamp) -> Option<time::Time> {
    let mut alone = object.clone();
    alone.components.retain(|c| !c.is_schedulable() || c.property("RECURRENCE-ID").is_none());
    let zones = Zones::of(&alone);
    let to = at.checked_add(SignedDuration::from_secs(1)).ok()?;
    expand::expand(&alone, &TimeZone::UTC, Some((at, to)), crate::ical::MAX_INSTANCES)
        .instances
        .into_iter()
        .filter_map(|instance| instance.recurrence_id)
        .find(|id| id.resolve(&zones, &TimeZone::UTC) == at)
}

fn recurrence_id(time: &time::Time, onwards: bool) -> Property {
    let id = Property::time("RECURRENCE-ID", time);
    if onwards { id.with_param("RANGE", "THISANDFUTURE") } else { id }
}

/// Calls off the instance at `id` and all later ones: an override that stands for them (`RANGE=THISANDFUTURE`) says so,
/// what was changed of them before goes. `false` without a series.
fn cancel_onwards(object: &mut Component, id: &Property, seq: i64) -> bool {
    let zones = Zones::of(object);
    let Some(series) = object.schedulable().find(|c| c.property("RECURRENCE-ID").is_none()) else { return false };
    let mut cancelled = instance_of(series, id, &zones);
    set_cancelled(&mut cancelled, seq);
    let from = instant_of(id, &zones);
    object
        .components
        .retain(|c| !c.is_schedulable() || c.property("RECURRENCE-ID").is_none_or(|o| instant_of(o, &zones) < from));
    object.components.push(cancelled);
    true
}

/// The series' instance at a recurrence id, as an override of its own.
fn instance_of(series: &Component, id: &Property, zones: &Zones) -> Component {
    let mut instance = series.clone();
    for name in ["RRULE", "RDATE", "EXDATE", "EXRULE", "DTEND", "DURATION"] {
        instance.remove(name);
    }
    let duration = expand::duration_of(series, zones, &TimeZone::UTC);
    let mut start = id.clone();
    start.name = "DTSTART".into();
    start.remove_param("RANGE");
    instance.set(start);
    if !duration.is_zero() {
        instance.set(Property::new("DURATION", duration.to_string()));
    }
    let at = instance.properties.iter().position(|p| p.is("DTSTART")).unwrap_or(0);
    instance.properties.insert(at, id.clone());
    instance
}

/// The answers of a `REPLY` that are the sender's to give, in the organizer's copy; `None` when none is, or all are
/// older than what the copy has. An answer to an older version of the event does not hold for this one.
fn apply_reply(stored: &Component, itip: &Component, sender: &Sender) -> Option<Component> {
    let zones = zones_of(itip, stored);
    let stored_zones = Zones::of(stored);
    let mut object = stored.clone();
    let mut changed = false;
    for answer in itip.schedulable() {
        let key = recurrence_key(answer, &zones);
        let Some(target) = answered(&object, answer, &zones) else { continue };
        let Some((address, reply)) = answer_of(target, answer, sender) else { continue };
        if sequence_of(answer) < sequence_of(target) {
            continue;
        }
        if component_for(&object, &stored_zones, &key).is_none() {
            // An answer for one instance of the series: it gets an override, if the series has it.
            let at = answer.property("RECURRENCE-ID").and_then(|id| instant_of(id, &zones));
            let Some(time) = at.and_then(|at| series_instance(&object, at)) else { continue };
            let mut instance = instance_of(target, &recurrence_id(&time, expand::is_onward(answer)), &stored_zones);
            for attendee in instance.properties.iter_mut().filter(|p| p.is("ATTENDEE")) {
                attendee.remove_param(ANSWERED);
            }
            object.components.push(instance);
        }
        let Some(target) = object.schedulable_mut().find(|c| recurrence_key(c, &stored_zones) == key) else {
            continue;
        };
        let Some(attendee) = target
            .properties
            .iter_mut()
            .find(|p| p.is("ATTENDEE") && p.address().is_some_and(|a| lower(&a) == address))
        else {
            continue;
        };
        let stamp = stamp_of(answer);
        let last = attendee.param(ANSWERED).and_then(time::parse_utc);
        if stamp.zip(last).is_some_and(|(stamp, last)| stamp < last) {
            continue;
        }
        attendee.set_param("PARTSTAT", part_stat(Some(reply)));
        attendee.remove_param("RSVP");
        match reply.param("DELEGATED-TO") {
            Some(_) => attendee
                .set_param_values("DELEGATED-TO", reply.param_values("DELEGATED-TO").map(str::to_owned).collect()),
            None => attendee.remove_param("DELEGATED-TO"),
        }
        attendee.set_param("SCHEDULE-STATUS", "2.0");
        if let Some(stamp) = stamp {
            attendee.set_param(ANSWERED, time::format_utc(stamp));
        }
        changed = true;
    }
    changed.then_some(object)
}

#[cfg(test)]
mod tests {
    use kernoid_pim::ical;

    use super::*;

    const MEETING: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:m@firma\r\n\
        DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n\
        ORGANIZER;CN=Alice:mailto:alice@firma.example\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@firma.example\r\n\
        ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:bob@firma.example\r\n\
        ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION;SCHEDULE-AGENT=CLIENT:mailto:carol@remote.example\r\n\
        BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:x\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    fn alice() -> Vec<String> {
        vec!["alice@firma.example".into()]
    }

    fn bob() -> Vec<String> {
        vec!["bob@firma.example".into()]
    }

    #[test]
    fn the_organizer_invites_updates_and_cancels() {
        let mut ical = ical::parse(MEETING).unwrap();
        let messages = create(&mut ical, &alice()).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].to, ["bob@firma.example"]);
        let text = messages[0].message.to_string();
        assert!(
            text.contains("METHOD:REQUEST") && !text.contains("VALARM") && !text.contains("SCHEDULE-AGENT"),
            "{text}"
        );
        assert!(ical.to_string().contains("SCHEDULE-STATUS=1.1"));

        // Nothing changed: nothing to send; a new time asks again with a higher sequence.
        let mut same = ical.clone();
        assert_eq!(update(&mut same, &ical, &alice()).unwrap_err(), ItipError::NothingToSend);
        let mut moved = ical::parse(&ical.to_string().replace("20261110T100000Z", "20261111T100000Z")).unwrap();
        let messages = update(&mut moved, &ical, &alice()).unwrap();
        assert_eq!(messages[0].summary, ItipSummary::Update);
        assert!(moved.to_string().contains("SEQUENCE:1"));

        // Bob taken off: cancelled for him.
        let text = ical.to_string().replace("\r\n ", "");
        let without = text.lines().filter(|line| !line.contains("bob@")).collect::<Vec<_>>().join("\r\n") + "\r\n";
        let mut without = ical::parse(&without).unwrap();
        let messages = update(&mut without, &ical, &alice()).unwrap();
        assert_eq!(messages[0].summary, ItipSummary::Cancel);
        assert_eq!(messages[0].to, ["bob@firma.example"]);

        let cancelled = cancel(&ical, &alice()).unwrap();
        assert!(cancelled.message.to_string().contains("STATUS:CANCELLED"));
        assert_eq!(cancelled.to, ["bob@firma.example"]);
    }

    #[test]
    fn an_attendee_answers_and_may_not_move_the_meeting() {
        let old = ical::parse(MEETING).unwrap();
        let accepted = MEETING.replace("RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:bob", "PARTSTAT=ACCEPTED:mailto:bob");
        let mut new = ical::parse(&accepted).unwrap();
        let messages = update(&mut new, &old, &bob()).unwrap();
        assert_eq!(messages[0].to, ["alice@firma.example"]);
        assert_eq!(messages[0].summary, ItipSummary::Rsvp { part_stat: "ACCEPTED".into() });
        let reply = messages[0].message.to_string();
        assert!(
            reply.contains("METHOD:REPLY") && reply.contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@firma.example")
        );
        assert!(!reply.contains("carol"), "{reply}");

        let mut moved = ical::parse(&MEETING.replace("20261110T100000Z", "20261111T100000Z")).unwrap();
        assert_eq!(update(&mut moved, &old, &bob()).unwrap_err(), ItipError::CannotModifyInstance);
        let mut other =
            ical::parse(&MEETING.replace("ORGANIZER;CN=Alice:mailto:alice", "ORGANIZER:mailto:dave")).unwrap();
        assert_eq!(update(&mut other, &old, &bob()).unwrap_err(), ItipError::OrganizerMismatch);
        let declined = cancel(&old, &bob()).unwrap();
        assert!(declined.message.to_string().contains("PARTSTAT=DECLINED"));
    }

    #[test]
    fn a_meeting_one_is_not_invited_to_sends_nothing_and_stays_its_organizers() {
        let dave = ["dave@firma.example".to_owned()];
        let old = ical::parse(MEETING).unwrap();
        assert_eq!(create(&mut old.clone(), &dave).unwrap_err(), ItipError::NotOrganizerNorAttendee);
        let mut moved = ical::parse(&MEETING.replace("20261110T100000Z", "20261111T100000Z")).unwrap();
        assert_eq!(update(&mut moved, &old, &dave).unwrap_err(), ItipError::NotOrganizerNorAttendee);
        assert_eq!(cancel(&old, &dave).unwrap_err(), ItipError::NotOrganizerNorAttendee);
        let mut taken =
            ical::parse(&MEETING.replace("ORGANIZER;CN=Alice:mailto:alice", "ORGANIZER:mailto:dave")).unwrap();
        assert_eq!(update(&mut taken, &old, &dave).unwrap_err(), ItipError::OrganizerMismatch);
    }

    #[test]
    fn received_messages_change_the_copies() {
        let mut organizer_copy = ical::parse(MEETING).unwrap();
        let invitation = create(&mut organizer_copy, &alice()).unwrap().remove(0).message;
        let Received::Store(bobs) = receive(None, &invitation, &bob(), &Sender::new("alice@firma.example")).unwrap()
        else {
            panic!()
        };
        assert!(bobs.method().is_none());
        assert_eq!(
            receive(None, &invitation, &bob(), &Sender::new("mallory@evil.example")).unwrap_err(),
            ItipError::SenderNotAllowed
        );

        let accepted =
            bobs.to_string().replace("RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:bob", "PARTSTAT=ACCEPTED:mailto:bob");
        let mut accepted = ical::parse(&accepted).unwrap();
        let reply = update(&mut accepted, &bobs, &bob()).unwrap().remove(0).message;
        let Received::Store(updated) =
            receive(Some(&organizer_copy), &reply, &alice(), &Sender::new("bob@firma.example")).unwrap()
        else {
            panic!()
        };
        let text = updated.to_string().replace("\r\n ", "");
        let line = text.lines().find(|line| line.contains("mailto:bob@")).unwrap();
        assert!(line.contains("PARTSTAT=ACCEPTED"), "{line}");

        // The same version again keeps Bob's answer; a cancel cancels.
        let Received::Store(again) =
            receive(Some(&accepted), &invitation, &bob(), &Sender::new("alice@firma.example")).unwrap()
        else {
            panic!()
        };
        assert!(again.to_string().contains("PARTSTAT=ACCEPTED:mailto:bob"));
        let cancel = cancel(&organizer_copy, &alice()).unwrap().message;
        let Received::Store(cancelled) =
            receive(Some(&accepted), &cancel, &bob(), &Sender::new("alice@firma.example")).unwrap()
        else {
            panic!()
        };
        assert!(cancelled.to_string().contains("STATUS:CANCELLED"));
    }

    #[test]
    fn a_reply_for_one_instance_makes_an_override() {
        let series = MEETING.replace("DURATION:PT1H\r\n", "DURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=3\r\n");
        let organizer_copy = ical::parse(&series).unwrap();
        let reply = "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:m@firma\r\nRECURRENCE-ID:20261111T100000Z\r\n\
            ORGANIZER:mailto:alice@firma.example\r\nATTENDEE;PARTSTAT=DECLINED:mailto:bob@firma.example\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let reply = ical::parse(reply).unwrap();
        let Received::Store(updated) =
            receive(Some(&organizer_copy), &reply, &alice(), &Sender::new("bob@firma.example")).unwrap()
        else {
            panic!()
        };
        assert_eq!(updated.schedulable().count(), 2);
        let instances = expand::expand(&updated, &TimeZone::UTC, None, 10).instances;
        assert_eq!(instances.len(), 3);
        assert_eq!(instances[1].end.as_second() - instances[1].start.as_second(), 3600);
    }

    #[test]
    fn a_cancellation_may_call_off_all_that_follow() {
        let stored = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m@firma\r\nDTSTART:20261102T100000Z\r\nDURATION:PT1H\r\n\
            RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:m@firma\r\nRECURRENCE-ID:20261109T100000Z\r\n\
            DTSTART:20261109T120000Z\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:m@firma\r\nRECURRENCE-ID:20261123T100000Z\r\n\
            DTSTART:20261123T120000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let cancel = "BEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\nUID:m@firma\r\nSEQUENCE:2\r\n\
            RECURRENCE-ID;RANGE=THISANDFUTURE:20261116T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let object = apply_cancel(&ical::parse(stored).unwrap(), &ical::parse(cancel).unwrap()).unwrap();
        let found = expand::expand(&object, &TimeZone::UTC, None, 5).instances;
        let cancelled = |i: &expand::Instance| object.components[i.component].text("STATUS").is_some();
        assert_eq!(found.iter().map(cancelled).collect::<Vec<_>>(), [false, false, true, true, true], "{object}");
        assert_eq!(found[1].start.to_string(), "2026-11-09T12:00:00Z");
        assert_eq!(found[3].start.to_string(), "2026-11-23T10:00:00Z");
    }

    /// What a message from `sender` makes of a copy, as text.
    fn take(stored: Option<&str>, itip: &str, own: &[String], sender: &str) -> Result<Option<String>, ItipError> {
        let stored = stored.map(|text| ical::parse(text).unwrap());
        match receive(stored.as_ref(), &ical::parse(itip).unwrap(), own, &Sender::new(sender))? {
            Received::Store(object) => Ok(Some(object.to_string().replace("\r\n ", ""))),
            Received::Send(message) => Ok(Some(message.message.to_string().replace("\r\n ", ""))),
            Received::Nothing => Ok(None),
        }
    }

    fn message(method: &str, lines: &str) -> String {
        let method = if method.is_empty() { String::new() } else { format!("METHOD:{method}\r\n") };
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\n{method}BEGIN:VEVENT\r\nUID:m@firma\r\n{lines}\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    /// Alice's meeting with Bob, as both have it.
    fn meeting(method: &str, organizer: &str, more: &str) -> String {
        message(
            method,
            &format!(
                "DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n{organizer}\
                 ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@firma.example\r\n{more}"
            ),
        )
    }

    const ALICE: &str = "ORGANIZER:mailto:alice@firma.example\r\n";
    const MALLORY: &str = "ORGANIZER:mailto:mallory@evil.example\r\n";

    /// Who may do what, by the stored copy (KPR 0004, 7).
    #[test]
    fn the_stored_copy_says_who_may_do_what() {
        let (alices, own, by_dora) = (
            meeting("", ALICE, ""),
            meeting("", "", ""),
            meeting("", "ORGANIZER;SENT-BY=\"mailto:dora@firma.example\":mailto:alice@firma.example\r\n", ""),
        );
        let carols_answer = "ATTENDEE;SENT-BY=\"mailto:dora@firma.example\":mailto:carol@remote.example\r\n";
        let with_carol = meeting("", ALICE, carols_answer);
        let says_dora = "ORGANIZER;SENT-BY=\"mailto:dora@firma.example\":mailto:alice@firma.example\r\n";
        let says_mallory = "ORGANIZER;SENT-BY=\"mailto:mallory@evil.example\":mailto:alice@firma.example\r\n";
        let answer = |line: &str| message("REPLY", &format!("DTSTAMP:20261002T080000Z\r\n{ALICE}{line}"));
        let bob_says = "ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@firma.example\r\n";
        let mallory_for_bob =
            "ATTENDEE;PARTSTAT=DECLINED;SENT-BY=\"mailto:mallory@evil.example\":mailto:bob@firma.example\r\n";
        let mallory_says = "ATTENDEE;PARTSTAT=ACCEPTED:mailto:mallory@evil.example\r\n";
        let (a, b, m, d) = ("alice@firma.example", "bob@firma.example", "mallory@evil.example", "dora@firma.example");
        // What it is, the stored event, the message, the account's addresses, the sender, whether it counts.
        type Case<'a> = (&'a str, Option<&'a str>, String, Vec<String>, &'a str, bool);
        let table: Vec<Case> = vec![
            ("a new invitation by its organizer", None, meeting("REQUEST", ALICE, ""), bob(), a, true),
            ("one in another's name", None, meeting("REQUEST", ALICE, ""), bob(), m, false),
            (
                "one that says its sender sends for the organizer",
                None,
                meeting("REQUEST", says_mallory, ""),
                bob(),
                m,
                false,
            ),
            ("the organizer's update", Some(&alices), meeting("REQUEST", ALICE, ""), bob(), a, true),
            (
                "an update by who calls itself the organizer",
                Some(&alices),
                meeting("REQUEST", MALLORY, ""),
                bob(),
                m,
                false,
            ),
            ("an update for the organizer", Some(&alices), meeting("REQUEST", says_mallory, ""), bob(), m, false),
            ("an update by the stored secretary", Some(&by_dora), meeting("REQUEST", says_dora, ""), bob(), d, true),
            (
                "the secretary as the organizer",
                Some(&by_dora),
                meeting("REQUEST", "ORGANIZER:mailto:dora@firma.example\r\n", ""),
                bob(),
                d,
                false,
            ),
            (
                "another organizer named by the organizer",
                Some(&alices),
                meeting("REQUEST", MALLORY, ""),
                bob(),
                a,
                false,
            ),
            ("an update of an event without organizer", Some(&own), meeting("REQUEST", MALLORY, ""), bob(), m, false),
            ("an update of one's own", Some(&alices), meeting("REQUEST", MALLORY, ""), alice(), m, false),
            ("an update of one's own from oneself", Some(&alices), meeting("REQUEST", ALICE, ""), alice(), a, false),
            ("the organizer's addition", Some(&alices), meeting("ADD", ALICE, ""), bob(), a, true),
            ("another's addition", Some(&alices), meeting("ADD", MALLORY, ""), bob(), m, false),
            ("an addition to an event without organizer", Some(&own), meeting("ADD", MALLORY, ""), bob(), m, false),
            ("the organizer's cancellation", Some(&alices), meeting("CANCEL", ALICE, ""), bob(), a, true),
            ("another's cancellation", Some(&alices), meeting("CANCEL", MALLORY, ""), bob(), m, false),
            ("a cancellation of one's own", Some(&alices), meeting("CANCEL", MALLORY, ""), alice(), m, false),
            (
                "a cancellation of an event without organizer",
                Some(&own),
                meeting("CANCEL", MALLORY, ""),
                bob(),
                m,
                false,
            ),
            ("an attendee's answer", Some(&alices), answer(bob_says), alice(), b, true),
            ("an answer for an attendee", Some(&alices), answer(mallory_for_bob), alice(), m, false),
            ("an answer of who is not invited", Some(&alices), answer(mallory_says), alice(), m, false),
            (
                "an answer by the stored secretary",
                Some(&with_carol),
                answer(&carols_answer.replace("SENT-BY", "PARTSTAT=ACCEPTED;SENT-BY")),
                alice(),
                d,
                true,
            ),
            ("an answer to another's event", Some(&alices), answer(bob_says), bob(), b, false),
            ("an attendee asks for the event", Some(&alices), meeting("REFRESH", ALICE, ""), alice(), b, true),
            (
                "another asks for it",
                Some(&alices),
                message("REFRESH", &format!("{ALICE}{mallory_says}")),
                alice(),
                m,
                false,
            ),
            (
                "another asks for it as an attendee",
                Some(&alices),
                message("REFRESH", &format!("{ALICE}{mallory_for_bob}")),
                alice(),
                m,
                false,
            ),
            ("a proposal", Some(&alices), meeting("COUNTER", ALICE, ""), alice(), b, false),
        ];
        let mut wrong = Vec::new();
        for (what, stored, itip, own, sender, allowed) in table {
            let done = take(stored, &itip, &own, sender);
            let as_expected = if allowed { done.is_ok() } else { done == Err(ItipError::SenderNotAllowed) };
            if !as_expected {
                wrong.push(what);
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_message_is_about_one_object_and_one_organizer() {
        let two = |second: &str| {
            meeting("REQUEST", ALICE, "").replace(
                "END:VCALENDAR",
                &format!("BEGIN:VEVENT\r\n{second}RECURRENCE-ID:20261111T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR"),
            )
        };
        let sender = "alice@firma.example";
        assert!(matches!(take(None, &two("UID:other\r\n"), &bob(), sender), Err(ItipError::Invalid(_))));
        let other = two(&format!("UID:m@firma\r\n{MALLORY}"));
        assert_eq!(take(None, &other, &bob(), sender), Err(ItipError::SenderNotAllowed));
    }

    /// Known addresses of one account are one person: who answers or organizes under another one stays the same.
    #[test]
    fn an_account_may_use_any_of_its_addresses() {
        let stored = ical::parse(&meeting("", ALICE, "")).unwrap();
        let alias = |line: &str| {
            ical::parse(&message(
                "REPLY",
                &format!("DTSTAMP:20261002T080000Z\r\n{ALICE}ATTENDEE;PARTSTAT=ACCEPTED:mailto:{line}\r\n"),
            ))
            .unwrap()
        };
        let sender = Sender::new("robert@firma.example").with_aliases(["Bob@firma.example".to_owned()]);
        for named in ["bob@firma.example", "robert@firma.example"] {
            let Received::Store(object) = receive(Some(&stored), &alias(named), &alice(), &sender).unwrap() else {
                panic!("{named}")
            };
            let text = object.to_string().replace("\r\n ", "");
            assert!(text.contains("PARTSTAT=ACCEPTED") && text.contains("mailto:bob@firma.example"), "{text}");
            assert!(!text.contains("robert"), "{text}");
        }
        assert!(
            receive(Some(&stored), &alias("robert@firma.example"), &alice(), &Sender::new("robert@firma.example"))
                .is_err()
        );

        let moved = ical::parse(&meeting("REQUEST", "ORGANIZER:mailto:a.new@firma.example\r\n", "")).unwrap();
        let organizer = Sender::new("alice@firma.example").with_aliases(["a.new@firma.example".to_owned()]);
        assert!(matches!(receive(Some(&stored), &moved, &bob(), &organizer), Ok(Received::Store(_))));
        assert!(receive(Some(&stored), &moved, &bob(), &Sender::new("a.new@firma.example")).is_err());
    }

    #[test]
    fn a_delegation_is_an_answer() {
        let reply = message(
            "REPLY",
            &format!(
                "DTSTAMP:20261002T080000Z\r\n{ALICE}ATTENDEE;PARTSTAT=DELEGATED;DELEGATED-TO=\"mailto:dora@firma.example\":mailto:bob@firma.example\r\n"
            ),
        );
        let text = take(Some(&meeting("", ALICE, "")), &reply, &alice(), "bob@firma.example").unwrap().unwrap();
        assert!(text.contains("PARTSTAT=DELEGATED;DELEGATED-TO=\"mailto:dora@firma.example\""), "{text}");
    }

    /// Whoever asks gets the instances they attend, not the others.
    #[test]
    fn a_refresh_shows_what_the_attendee_attends() {
        let stored = meeting("", ALICE, "RRULE:FREQ=DAILY;COUNT=3\r\n").replace(
            "END:VCALENDAR",
            &format!(
                "BEGIN:VEVENT\r\nUID:m@firma\r\nRECURRENCE-ID:20261111T100000Z\r\nDTSTART:20261111T100000Z\r\n\
                 SUMMARY:Without Bob\r\n{ALICE}ATTENDEE:mailto:carol@remote.example\r\nEND:VEVENT\r\nEND:VCALENDAR"
            ),
        );
        let ask = |who: &str| message("REFRESH", &format!("{ALICE}ATTENDEE:mailto:{who}\r\n"));
        let bobs = take(Some(&stored), &ask("bob@firma.example"), &alice(), "bob@firma.example").unwrap().unwrap();
        assert!(bobs.contains("SUMMARY:Planning") && !bobs.contains("Without Bob"), "{bobs}");
        let carols =
            take(Some(&stored), &ask("carol@remote.example"), &alice(), "carol@remote.example").unwrap().unwrap();
        assert!(carols.contains("Without Bob") && !carols.contains("SUMMARY:Planning"), "{carols}");
    }

    /// What the recipient set for itself outlives the organizer's updates.
    #[test]
    fn an_update_keeps_what_is_the_recipients_own() {
        let mine = "CLASS:PRIVATE\r\nTRANSP:TRANSPARENT\r\nCATEGORIES:Mine\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n\
            TRIGGER:-PT7M\r\nDESCRIPTION:x\r\nEND:VALARM\r\n";
        let series = "SEQUENCE:1\r\nRRULE:FREQ=DAILY;COUNT=3\r\n";
        let stored = meeting("", ALICE, &format!("{series}{mine}"));
        let update = meeting(
            "REQUEST",
            ALICE,
            "SEQUENCE:2\r\nRRULE:FREQ=DAILY;COUNT=3\r\nCLASS:PUBLIC\r\nTRANSP:OPAQUE\r\nCATEGORIES:Theirs\r\n\
             BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT99M\r\nDESCRIPTION:y\r\nEND:VALARM\r\n",
        )
        .replace(
            "END:VCALENDAR",
            &format!(
                "BEGIN:VEVENT\r\nUID:m@firma\r\nDTSTAMP:20261001T080000Z\r\nSEQUENCE:2\r\nRECURRENCE-ID:20261111T100000Z\r\n\
                 DTSTART:20261111T120000Z\r\n{ALICE}END:VEVENT\r\nEND:VCALENDAR"
            ),
        );
        let text = take(Some(&stored), &update, &bob(), "alice@firma.example").unwrap().unwrap();
        for (kept, gone) in [
            ("CLASS:PRIVATE", "CLASS:PUBLIC"),
            ("TRANSP:TRANSPARENT", "TRANSP:OPAQUE"),
            ("CATEGORIES:Mine", "CATEGORIES:Theirs"),
            ("TRIGGER:-PT7M", "TRIGGER:-PT99M"),
        ] {
            assert_eq!((text.matches(kept).count(), text.matches(gone).count()), (2, 0), "{kept}: {text}");
        }
        // The organizer's stricter class holds, too.
        let secret = meeting("REQUEST", ALICE, "SEQUENCE:2\r\nCLASS:CONFIDENTIAL\r\n");
        let text = take(Some(&stored), &secret, &bob(), "alice@firma.example").unwrap().unwrap();
        assert!(text.contains("CLASS:CONFIDENTIAL") && !text.contains("CLASS:PRIVATE"), "{text}");
    }

    /// An invitation asks: it neither answers for the recipient nor sets alarms.
    #[test]
    fn an_invitation_answers_nothing_for_the_recipient() {
        let accepted = |method: &str, sequence: u8| {
            meeting(
                method,
                ALICE,
                &format!(
                    "SEQUENCE:{sequence}\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:x\r\nEND:VALARM\r\n"
                ),
            )
            .replace("NEEDS-ACTION", "ACCEPTED")
        };
        let text = take(None, &accepted("REQUEST", 0), &bob(), "alice@firma.example").unwrap().unwrap();
        assert!(text.contains("PARTSTAT=NEEDS-ACTION") && !text.contains("VALARM"), "{text}");
        let text = take(Some(&text), &accepted("REQUEST", 1), &bob(), "alice@firma.example").unwrap().unwrap();
        assert!(text.contains("PARTSTAT=NEEDS-ACTION"), "{text}");
        // An answer the organizer repeats stands.
        let stored = accepted("", 0);
        let text = take(Some(&stored), &accepted("REQUEST", 1), &bob(), "alice@firma.example").unwrap().unwrap();
        assert!(text.contains("PARTSTAT=ACCEPTED"), "{text}");
    }

    #[test]
    fn answers_are_to_instances_the_series_has() {
        let zoned = meeting("", ALICE, "RRULE:FREQ=DAILY;COUNT=3\r\nEXDATE;TZID=Europe/Berlin:20261112T110000\r\n")
            .replace("DTSTART:20261110T100000Z", "DTSTART;TZID=Europe/Berlin:20261110T110000");
        let answer = |id: &str, status: &str| {
            let line = format!(
                "DTSTAMP:20261002T080000Z\r\nRECURRENCE-ID{id}\r\n{ALICE}ATTENDEE;PARTSTAT={status}:mailto:bob@firma.example\r\n"
            );
            message("REPLY", &line)
        };
        let from = "bob@firma.example";
        for none in [":20301224T100000Z", ":20261111T093000Z", ":20261112T100000Z", ":nonsense"] {
            assert_eq!(take(Some(&zoned), &answer(none, "ACCEPTED"), &alice(), from), Ok(None), "{none}");
        }
        // The same instance, in UTC and in the series' zone, is one.
        let once = take(Some(&zoned), &answer(":20261111T100000Z", "ACCEPTED"), &alice(), from).unwrap().unwrap();
        assert!(once.contains("RECURRENCE-ID;TZID=Europe/Berlin:20261111T110000"), "{once}");
        let twice = answer(";TZID=Europe/Berlin:20261111T110000", "DECLINED");
        let twice = take(Some(&once), &twice, &alice(), from).unwrap().unwrap();
        assert_eq!(twice.matches("BEGIN:VEVENT").count(), 2, "{twice}");
        assert!(twice.contains("PARTSTAT=DECLINED"), "{twice}");
        // A series of days, too.
        let days = meeting("", ALICE, "RRULE:FREQ=DAILY;COUNT=3\r\n")
            .replace("DTSTART:20261110T100000Z\r\nDURATION:PT1H", "DTSTART;VALUE=DATE:20261110");
        assert!(take(Some(&days), &answer(";VALUE=DATE:20261112", "ACCEPTED"), &alice(), from).unwrap().is_some());
        assert_eq!(take(Some(&days), &answer(";VALUE=DATE:20261113", "ACCEPTED"), &alice(), from), Ok(None));
    }

    /// RFC 5546, 2.1.5: what was overtaken on the way changes nothing.
    #[test]
    fn older_messages_change_nothing() {
        let version = |method: &str, sequence: u8, hour: u8| {
            meeting(method, ALICE, &format!("SEQUENCE:{sequence}\r\n"))
                .replace("20261001T08", &format!("20261001T{hour:02}"))
        };
        let (stored, organizer) = (version("", 2, 8), "alice@firma.example");
        for method in ["REQUEST", "ADD", "CANCEL"] {
            assert_eq!(take(Some(&stored), &version(method, 1, 9), &bob(), organizer), Ok(None), "{method}");
            assert_eq!(take(Some(&stored), &version(method, 2, 7), &bob(), organizer), Ok(None), "{method}");
            assert!(take(Some(&stored), &version(method, 2, 9), &bob(), organizer).unwrap().is_some(), "{method}");
        }
        let instance = version("CANCEL", 1, 9).replace("DTSTART", "RECURRENCE-ID:20261111T100000Z\r\nDTSTART");
        let series = stored.replace("SEQUENCE:2", "SEQUENCE:2\r\nRRULE:FREQ=DAILY;COUNT=3");
        assert_eq!(take(Some(&series), &instance, &bob(), organizer), Ok(None));
        let instance = instance.replace("SEQUENCE:1", "SEQUENCE:3");
        assert!(
            take(Some(&series), &instance, &bob(), organizer).unwrap().unwrap().contains("EXDATE:20261111T100000Z")
        );

        // An answer to the meeting before it was moved; then two that change places on the way.
        let answer =
            |sequence: u8, hour: u8, status: &str| version("REPLY", sequence, hour).replace("NEEDS-ACTION", status);
        let from = "bob@firma.example";
        assert_eq!(take(Some(&stored), &answer(1, 9, "ACCEPTED"), &alice(), from), Ok(None));
        let declined = take(Some(&stored), &answer(2, 10, "DECLINED"), &alice(), from).unwrap().unwrap();
        assert_eq!(take(Some(&declined), &answer(2, 9, "ACCEPTED"), &alice(), from), Ok(None));
        let accepted = take(Some(&declined), &answer(2, 11, "ACCEPTED"), &alice(), from).unwrap().unwrap();
        assert!(accepted.contains("PARTSTAT=ACCEPTED"), "{accepted}");
        // When it was answered stays here.
        let refresh = take(Some(&accepted), &meeting("REFRESH", ALICE, ""), &alice(), from).unwrap().unwrap();
        assert!(accepted.contains("X-KERNOID") && !refresh.contains("X-KERNOID"), "{refresh}");
    }

    /// Who is invited to one instance only keeps it, cancelled.
    #[test]
    fn a_cancelled_instance_without_its_series_stays_cancelled() {
        let instance = |method: &str, sequence: u8| {
            meeting(method, ALICE, &format!("SEQUENCE:{sequence}\r\nRECURRENCE-ID:20261110T100000Z\r\n"))
        };
        let text =
            take(Some(&instance("", 0)), &instance("CANCEL", 1), &bob(), "alice@firma.example").unwrap().unwrap();
        assert!(text.contains("STATUS:CANCELLED") && text.contains("SEQUENCE:1"), "{text}");
    }
}
