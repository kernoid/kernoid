// SPDX-License-Identifier: AGPL-3.0-or-later
//! What of a calendar's events others see (KPR 0004, 9.1): `CLASS` – JSCalendar's `privacy` – applied for everyone but
//! the owner, in this one place. [`Groupware`](crate::Groupware) is asked with a [`Viewer`]; for a guest it opens the
//! events and shows what [`shown`] leaves of them, so that no protocol above can forget to.

use kernoid_pim::{Component, Property, ical};
use uuid::Uuid;

/// Who asks for an account's events: the account itself, or a guest – anyone else, whatever level the calendar is
/// shared at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Viewer {
    account: Uuid,
    user: Uuid,
}

impl Viewer {
    /// The account itself, or the server on its behalf (scheduling, an administrator's export).
    pub fn owner(account: Uuid) -> Self {
        Self { account, user: account }
    }

    /// `user` looking at the events of `account`: its own, or as a guest.
    pub fn of(user: Uuid, account: Uuid) -> Self {
        Self { account, user }
    }

    /// The account whose events these are.
    pub fn account(self) -> Uuid {
        self.account
    }

    /// Who asks.
    pub fn user(self) -> Uuid {
        self.user
    }

    pub fn is_owner(self) -> bool {
        self.user == self.account
    }
}

/// How much of a component others see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Class {
    Public,
    /// Its time only.
    Private,
    /// Nothing, not even that it exists.
    Confidential,
}

/// What a guest sees of an iCalendar object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shown {
    Whole,
    /// Less than there is: this.
    Reduced(String),
    Nothing,
}

/// The properties a private component keeps: its times and what RFC 8984, 4.4.3 counts as metadata.
const KEPT: [&str; 17] = [
    "UID",
    "DTSTAMP",
    "CREATED",
    "LAST-MODIFIED",
    "SEQUENCE",
    "CLASS",
    "DTSTART",
    "DTEND",
    "DUE",
    "DURATION",
    "ESTIMATED-DURATION",
    "RRULE",
    "EXRULE",
    "RDATE",
    "EXDATE",
    "RECURRENCE-ID",
    "TRANSP",
];

/// What a time zone's definition consists of (RFC 5545, 3.6.5), without comments and extensions.
const ZONE: [&str; 9] =
    ["TZID", "LAST-MODIFIED", "TZURL", "DTSTART", "TZOFFSETFROM", "TZOFFSETTO", "RRULE", "RDATE", "TZNAME"];

/// A component's own class; a value nobody knows counts as private (RFC 5545, 3.8.1.3), and the strictest counts.
pub(crate) fn own_class(component: &Component) -> Class {
    component
        .properties("CLASS")
        .map(|class| match class.as_text().trim().to_ascii_uppercase().as_str() {
            "PUBLIC" => Class::Public,
            "CONFIDENTIAL" => Class::Confidential,
            _ => Class::Private,
        })
        .max()
        .unwrap_or(Class::Public)
}

/// The class of a series, which its instances cannot loosen.
fn series_class(object: &Component) -> Class {
    object
        .schedulable()
        .filter(|component| component.property("RECURRENCE-ID").is_none())
        .map(own_class)
        .max()
        .unwrap_or(Class::Public)
}

/// The strictest class in an object. Anything but public and only the owner may change it: what a guest writes would
/// replace what it was not shown.
pub(crate) fn strictest(object: &Component) -> Class {
    object.schedulable().map(own_class).max().unwrap_or(Class::Public)
}

/// What a guest sees of a stored object; nothing of one that cannot be read.
pub(crate) fn shown(text: &str) -> Shown {
    let Ok(object) = ical::parse(text) else { return Shown::Nothing };
    if strictest(&object) == Class::Public {
        return Shown::Whole;
    }
    reduce(object).map_or(Shown::Nothing, |object| Shown::Reduced(object.to_string()))
}

fn reduce(object: Component) -> Option<Component> {
    let series = series_class(&object);
    if series == Class::Confidential {
        return None;
    }
    let mut out = Component::calendar(crate::PROD_ID);
    out.properties.extend(object.properties("CALSCALE").cloned());
    let mut left_out = Vec::new();
    let mut components = Vec::new();
    for component in object.schedulable() {
        match own_class(component).max(series) {
            Class::Public => components.push(component.clone()),
            Class::Private => components.push(times_of(component)),
            Class::Confidential => {
                let id = component.property("RECURRENCE-ID")?;
                // An instance that stands for all that follow: what it hides cannot be told from the series.
                if id.param("RANGE").is_some() {
                    return None;
                }
                left_out.push(renamed(id, "EXDATE"));
            }
        }
    }
    if components.is_empty() {
        return None;
    }
    // A hidden instance is left out of its series; without this the series would show it at its usual time.
    if let Some(master) = components.iter_mut().find(|component| component.property("RECURRENCE-ID").is_none()) {
        master.properties.extend(left_out);
    }
    let zones: Vec<String> = components
        .iter()
        .flat_map(|component| &component.properties)
        .filter_map(|property| property.param("TZID"))
        .map(str::to_owned)
        .collect();
    out.components.extend(
        object
            .components("VTIMEZONE")
            .filter(|zone| zone.text("TZID").is_some_and(|name| zones.contains(&name)))
            .map(zone_rules),
    );
    out.components.extend(components);
    Some(out)
}

/// A private component: when it is, and whether that time is free.
fn times_of(component: &Component) -> Component {
    let mut out = Component::new(&component.name);
    out.properties = component
        .properties
        .iter()
        .filter(|property| KEPT.iter().any(|name| property.is(name)))
        .map(|property| renamed(property, &property.name))
        .collect();
    out.set(Property::new("CLASS", "PRIVATE"));
    // `STATUS` is not shown, but what is cancelled does not take up time.
    if component.text("STATUS").is_some_and(|status| status.trim().eq_ignore_ascii_case("CANCELLED")) {
        out.set(Property::new("TRANSP", "TRANSPARENT"));
    }
    out
}

/// A property under a name, with only the parameters that say how to read a time.
fn renamed(property: &Property, name: &str) -> Property {
    let mut out = Property::new(name, property.value.clone());
    out.params = property
        .params
        .iter()
        .filter(|param| ["TZID", "VALUE"].iter().any(|kept| param.name.eq_ignore_ascii_case(kept)))
        .cloned()
        .collect();
    out
}

fn zone_rules(zone: &Component) -> Component {
    let mut out = Component::new(&zone.name);
    out.properties =
        zone.properties.iter().filter(|property| ZONE.iter().any(|name| property.is(name))).cloned().collect();
    out.components =
        zone.components.iter().filter(|part| part.is("STANDARD") || part.is("DAYLIGHT")).map(zone_rules).collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(parts: &[&str]) -> String {
        let parts: String = parts
            .iter()
            .map(|part| format!("BEGIN:VEVENT\r\nUID:u\r\nDTSTAMP:20261001T080000Z\r\n{part}END:VEVENT\r\n"))
            .collect();
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nX-WR-CALNAME:Therapy\r\nBEGIN:VTIMEZONE\r\nTZID:Here\r\n\
             COMMENT:Home\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\n\
             END:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VTIMEZONE\r\nTZID:There\r\nBEGIN:STANDARD\r\n\
             DTSTART:19700101T000000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0200\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
             {parts}END:VCALENDAR\r\n"
        )
    }

    fn reduced(text: &str) -> String {
        match shown(text) {
            Shown::Reduced(text) => text,
            other => panic!("{other:?}"),
        }
    }

    const SERIES: &str = "DTSTART;TZID=Here:20261102T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=3\r\n";
    const MOVED: &str = "RECURRENCE-ID;TZID=Here:20261103T090000\r\nDTSTART;TZID=There:20261103T120000\r\n\
                         DURATION:PT1H\r\nSUMMARY:Doctor\r\n";

    #[test]
    fn public_objects_stay_as_they_are() {
        assert_eq!(shown(&object(&[SERIES, MOVED])), Shown::Whole);
        assert_eq!(shown(&object(&[&format!("{SERIES}CLASS:PUBLIC\r\n")])), Shown::Whole);
        assert_eq!(shown("nothing a guest should see"), Shown::Nothing);
    }

    #[test]
    fn a_private_event_keeps_its_time_only() {
        let text = reduced(&object(&[&format!(
            "{SERIES}class:private\r\nSUMMARY:Doctor\r\nSTATUS:CANCELLED\r\nCONTACT:Eve\r\nTRANSP;X-WHY=ill:OPAQUE\r\n"
        )]));
        for hidden in ["Doctor", "Eve", "ill", "Therapy", "Home", "There", "STATUS", "OPAQUE"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
        for kept in ["DTSTART;TZID=Here:20261102T090000", "RRULE", "TZID:Here", "CLASS:PRIVATE", "TRANSP:TRANSPARENT"] {
            assert!(text.contains(kept), "{kept} not in {text}");
        }
        // A class nobody knows, and one spread over two properties.
        assert!(!reduced(&object(&[&format!("{SERIES}CLASS:FRIENDS\r\nSUMMARY:Doctor\r\n")])).contains("FRIENDS"));
        assert_eq!(shown(&object(&[&format!("{SERIES}CLASS:PUBLIC\r\nCLASS:CONFIDENTIAL\r\n")])), Shown::Nothing);
    }

    #[test]
    fn instances_have_a_class_of_their_own_but_none_looser_than_the_series() {
        let named = format!("{SERIES}SUMMARY:Standup\r\n");
        let text = reduced(&object(&[&named, &format!("{MOVED}CLASS:PRIVATE\r\n")]));
        assert!(text.contains("Standup") && !text.contains("Doctor") && text.contains("20261103T120000"), "{text}");

        // A hidden instance is gone, not back at its usual time, and neither is its time zone told.
        let text = reduced(&object(&[&named, &format!("{MOVED}CLASS:CONFIDENTIAL\r\n")]));
        assert!(!text.contains("20261103T120000") && !text.contains("There"), "{text}");
        assert!(text.contains("EXDATE;TZID=Here:20261103T090000"), "{text}");
        let parsed = ical::parse(&text).unwrap();
        let found = kernoid_pim::expand::expand(&parsed, &jiff::tz::TimeZone::UTC, None, 10);
        assert_eq!(found.instances.len(), 2);

        // The series is private: an instance that says public is not.
        let text = reduced(&object(&[&format!("{SERIES}CLASS:PRIVATE\r\n"), &format!("{MOVED}CLASS:PUBLIC\r\n")]));
        assert!(!text.contains("Doctor") && !text.contains("CLASS:PUBLIC"), "{text}");
        assert_eq!(shown(&object(&[&format!("{SERIES}CLASS:CONFIDENTIAL\r\n"), MOVED])), Shown::Nothing);

        // Hidden from here on: nothing of the object, as the series would tell the instances that follow.
        let onwards = MOVED.replace("RECURRENCE-ID;", "RECURRENCE-ID;RANGE=THISANDFUTURE;");
        assert_eq!(shown(&object(&[&named, &format!("{onwards}CLASS:CONFIDENTIAL\r\n")])), Shown::Nothing);
        // Only instances, without their series (an attendee's), all of them hidden.
        assert_eq!(shown(&object(&[&format!("{MOVED}CLASS:CONFIDENTIAL\r\n")])), Shown::Nothing);
    }
}
