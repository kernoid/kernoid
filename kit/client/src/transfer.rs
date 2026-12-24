// SPDX-License-Identifier: MIT
//! `.ics` and `.vcf` files: events and contacts read from iCalendar and vCard and written to them – converted by
//! kernoid-pim, the library kernoid stores them with, to the JSCalendar and JSContact objects JMAP speaks.

use kernoid_pim::{ical, jscalendar, jscontact, vcard};
use serde_json::{Map, Value};

/// What the server sets: not taken from a file, nor written to one.
const SERVER_SET: [&str; 9] =
    ["id", "calendarIds", "addressBookIds", "utcStart", "utcEnd", "isDraft", "isOrigin", "baseEventId", "blobId"];

fn own_properties(mut object: Map<String, Value>) -> Map<String, Value> {
    for key in SERVER_SET {
        object.remove(key);
    }
    object
}

/// The events of an iCalendar text, as JSCalendar objects – an event with its exceptions is one. To be imported: a series
/// in a time zone of the file's own that is none of the IANA database is refused there, by its title.
pub fn events_from_ics(text: &str) -> Result<Vec<Map<String, Value>>, String> {
    let calendars = ical::parse_all(text).map_err(|_| {
        if vcard::parse_all(text).is_ok() {
            "a vCard, not an iCalendar file".to_owned()
        } else {
            "not an iCalendar file".to_owned()
        }
    })?;
    let out: Vec<Map<String, Value>> = calendars
        .iter()
        .flat_map(jscalendar::from_file)
        .filter(|object| object.get("@type").and_then(Value::as_str) == Some("Event"))
        .map(own_properties)
        .collect();
    if out.is_empty() {
        return Err("no events in the file".into());
    }
    Ok(out)
}

/// Events as one iCalendar text.
pub fn ics_from_events(events: &[Map<String, Value>]) -> Result<String, String> {
    let events: Vec<Map<String, Value>> = events.iter().cloned().map(own_properties).collect();
    let calendar =
        jscalendar::to_icalendar(&events, "-//kernoid//kernoid-client//EN").map_err(|error| error.to_string())?;
    Ok(calendar.to_string())
}

/// The contacts of a vCard text, as JSContact Card objects.
pub fn cards_from_vcf(text: &str) -> Result<Vec<Map<String, Value>>, String> {
    let cards = vcard::parse_all(text).map_err(|_| {
        if ical::parse_all(text).is_ok() {
            "an iCalendar file, not a vCard".to_owned()
        } else {
            "not a vCard file".to_owned()
        }
    })?;
    let out: Vec<Map<String, Value>> = cards.iter().map(|card| own_properties(jscontact::from_vcard(card))).collect();
    if out.is_empty() {
        return Err("no contacts in the file".into());
    }
    Ok(out)
}

/// Contacts as one vCard 4.0 text.
pub fn vcf_from_cards(cards: &[Map<String, Value>]) -> Result<String, String> {
    let mut out = String::new();
    for card in cards {
        let card = jscontact::to_vcard(&own_properties(card.clone())).map_err(|error| error.to_string())?;
        out.push_str(&card.write(vcard::Version::V4_0));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:a@x\r\nDTSTART;TZID=Europe/Berlin:20261103T100000\r\nDURATION:PT1H\r\nSUMMARY:Plans\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b@x\r\nDTSTART;VALUE=DATE:20261104\r\nSUMMARY:Holiday\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    const VCF: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Dora\r\nEMAIL;TYPE=work:dora@x.example\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:4.0\r\nFN:Emil\r\nTEL:+49 30 1\r\nEND:VCARD\r\n";

    #[test]
    fn events_go_both_ways() {
        let events = events_from_ics(ICS).unwrap();
        let titles: Vec<&str> = events.iter().filter_map(|e| e.get("title").and_then(Value::as_str)).collect();
        assert_eq!(titles, ["Plans", "Holiday"]);
        assert_eq!(events[0]["start"], "2026-11-03T10:00:00");
        assert_eq!(events[0]["timeZone"], "Europe/Berlin");
        let written = ics_from_events(&events).unwrap();
        assert!(written.contains("SUMMARY:Plans") && written.contains("SUMMARY:Holiday"), "{written}");
        assert!(written.contains("DTSTART;TZID=Europe/Berlin:20261103T100000"), "{written}");
        assert_eq!(events_from_ics(&written).unwrap().len(), 2);
        assert!(events_from_ics(VCF).is_err());
    }

    #[test]
    fn a_series_in_a_zone_without_a_name_keeps_it() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Home\r\nBEGIN:DAYLIGHT\r\n\
               DTSTART:20200203T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;BYDAY=1MO;BYMONTH=2\r\n\
               END:DAYLIGHT\r\nBEGIN:STANDARD\r\nDTSTART:20201005T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
               RRULE:FREQ=YEARLY;BYDAY=1MO;BYMONTH=10\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
               BEGIN:VEVENT\r\nUID:s@x\r\nDTSTART;TZID=Home:20260923T090000\r\nRRULE:FREQ=WEEKLY\r\nSUMMARY:Series\r\n\
               END:VEVENT\r\nBEGIN:VEVENT\r\nUID:o@x\r\nDTSTART;TZID=Home:20260923T090000\r\nSUMMARY:Once\r\nEND:VEVENT\r\n\
               END:VCALENDAR\r\n";
        let events = events_from_ics(ics).unwrap();
        assert_eq!((&events[0]["timeZone"], &events[1]["timeZone"]), (&"/Home".into(), &"Etc/UTC".into()));
        assert!(ics_from_events(&events).unwrap_err().contains("/Home"));
    }

    #[test]
    fn contacts_go_both_ways() {
        let cards = cards_from_vcf(VCF).unwrap();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0]["name"]["full"], "Dora");
        let written = vcf_from_cards(&cards).unwrap();
        assert!(written.contains("FN:Dora") && written.contains("FN:Emil"), "{written}");
        assert!(written.contains("dora@x.example"), "{written}");
        assert_eq!(cards_from_vcf(&written).unwrap().len(), 2);
        assert!(cards_from_vcf(ICS).is_err());
    }
}
