// SPDX-License-Identifier: MIT
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

use jiff::{Timestamp, tz::TimeZone};
use serde_json::{Map, Value};

use crate::{expand, ical, jmap, jscalendar, jscontact, time, tz, vcard};

/// How many instances of a series are asked for.
const INSTANCES: usize = 200;

/// iCalendar: read, expanded, written, and converted to JSCalendar and back.
pub fn ical(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(calendars) = ical::parse_all(&text) else { return };
    let from: Timestamp = "2026-01-01T00:00:00Z".parse().expect("a time");
    let to: Timestamp = "2027-01-01T00:00:00Z".parse().expect("a time");
    for calendar in calendars.iter().take(8) {
        let _ = ical::parse_all(&calendar.to_string());
        for range in [None, Some((from, to))] {
            let expansion = expand::expand(calendar, &TimeZone::UTC, range, INSTANCES);
            assert!(expansion.instances.len() <= INSTANCES);
        }
        let objects = jscalendar::from_icalendar(calendar);
        let _ = jscalendar::to_icalendar(&objects, "-//fuzz//EN");
    }
}

/// vCard: read, written, and converted to JSContact and back.
pub fn vcard(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(cards) = vcard::parse_all(&text) else { return };
    for card in cards.iter().take(8) {
        for version in [vcard::Version::V3_0, vcard::Version::V4_0] {
            let _ = vcard::parse(&card.write(version));
        }
        let _ = jscontact::to_vcard(&jscontact::from_vcard(card));
    }
}

/// JSCalendar and JSContact objects of any JSON, as a client may send them.
pub fn json(data: &[u8]) {
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(data) else { return };
    if let Ok(calendar) = jscalendar::to_icalendar(std::slice::from_ref(&object), "-//fuzz//EN") {
        let _ = expand::expand(&calendar, &TimeZone::UTC, None, INSTANCES);
    }
    let _ = jscontact::to_vcard(&object);
    let _ = jscalendar::entries(&object);
    let mut patched: Map<String, Value> = object.clone();
    let _ = jmap::patch(&mut patched, &object);
    for (pointer, _) in object.iter().take(16) {
        let _ = jmap::evaluate(&Value::Object(object.clone()), pointer).len();
    }
}

/// Times, offsets and names of zones.
pub fn times(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = (time::parse_local(&text), time::parse_utc(&text), time::parse_offset(&text), tz::iana_name(&text));
}

#[cfg(test)]
#[path = "../../smoke.rs"]
mod smoke;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ical_smoke() {
        smoke::run(
            &[
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Home\r\nBEGIN:STANDARD\r\n\
                  DTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
                  RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\n\
                  TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n\
                  END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTAMP:20261020T120000Z\r\nDTSTART;TZID=Home:20261102T100000\r\n\
                  DURATION:PT1H\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=20;BYDAY=MO,WE\r\nEXDATE;TZID=Home:20261116T100000\r\n\
                  RDATE;VALUE=PERIOD:20261201T100000Z/PT2H\r\nSUMMARY;LANGUAGE=de:Jour\\, fixe\r\nATTENDEE;CN=\"Roe, J\";\
                  PARTSTAT=ACCEPTED:mailto:j@example.org\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nEND:VALARM\r\n\
                  END:VEVENT\r\nBEGIN:VEVENT\r\nUID:1\r\nRECURRENCE-ID;TZID=Home:20261130T100000\r\n\
                  DTSTART;TZID=Home:20261130T120000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
                b"BEGIN:VCALENDAR\nBEGIN:VTODO\nUID:2\nDTSTART;VALUE=DATE:20260101\nDUE;VALUE=DATE:20260105\n\
                  RRULE:FREQ=MONTHLY;BYMONTHDAY=31,-1;BYSETPOS=-1;UNTIL=20301231\nEND:VTODO\nEND:VCALENDAR\n",
            ],
            &[
                b"BEGIN:VEVENT\r\n", b"END:VEVENT\r\n", b"BEGIN:X\r\n", b"RRULE:FREQ=SECONDLY\r\n",
                b"RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30\r\n", b"RRULE:FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30\r\n",
                b"RRULE:FREQ=MINUTELY;BYSECOND=59;BYSETPOS=2\r\n", b"RRULE:FREQ=YEARLY;INTERVAL=4294967295\r\n",
                b"RRULE:FREQ=DAILY;BYWEEKNO=53;BYYEARDAY=-366\r\n", b"DTSTART:99991231T235959Z\r\n", b"DTSTART:00010101T000000\r\n",
                b"DTEND:20261102T100000Z\r\n", b"DURATION:P99999999999W\r\n", b"DURATION:-PT1S\r\n", b"RDATE:20261103T100000Z\r\n",
                b"RECURRENCE-ID:20261102T100000Z\r\n", b"EXDATE:20261102T100000Z,", b";BYDAY=MO", b";COUNT=4294967295", b",", b";",
                b":", b"\"", b"\\", b"\\n", b"\r\n ", b"\r\n", b"0", b"-", b"99999999", b"\xc3\xa4", b"X-A:b\r\n", b"SUMMARY:a\r\n",
            ],
            ical,
        );
    }

    #[test]
    fn vcard_smoke() {
        smoke::run(
            &[
                b"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:1\r\nFN;LANGUAGE=de:Jane Roe\r\nN:Roe;Jane;;Dr.;\r\nORG:Firma;Team\r\n\
                  g1.EMAIL;TYPE=work;PREF=1:jane@example.org\r\ng1.X-ABLabel:_$!<Work>!$_\r\nTEL;VALUE=uri;TYPE=\"voice,cell\":tel:+491\r\n\
                  ADR;LABEL=\"x\\ny\";TYPE=home:;;Street 1;City;;12345;Land\r\nBDAY:--0412\r\nANNIVERSARY:20090808T1430-0500\r\n\
                  PHOTO:data:image/png;base64,AAEC\r\nNOTE:a\\nb\\,c\r\nCATEGORIES:a,b\r\nEND:VCARD\r\n",
                b"BEGIN:VCARD\nVERSION:2.1\nN;CHARSET=ISO-8859-1;ENCODING=QUOTED-PRINTABLE:M=FCller;J=\n=FCrgen\nTEL;HOME:1\n\
                  PHOTO;ENCODING=BASE64;JPEG:AAEC\n AwQF\n\nEND:VCARD\n",
            ],
            &[
                b"BEGIN:VCARD\r\n", b"END:VCARD\r\n", b"TEL:1\r\n", b"EMAIL;PREF=1:a@b\r\n", b"g1.", b"g1.TEL:1\r\n", b"ADR:;;;;;;\r\n", b"N:a\r\n",
                b";TYPE=a", b";", b",", b":", b"\"", b"\\", b"\\n", b"\r\n ", b"\r\n", b"=\r\n", b"=C3", b"^n", b"\xc3\xa4", b"ORG:a;b\r\n",
                b"BDAY:20000101\r\n", b"IMPP:x:y\r\n",
            ],
            vcard,
        );
    }

    #[test]
    fn json_smoke() {
        smoke::run(
            &[
                br#"{"@type":"Event","uid":"1","title":"t","start":"2026-11-02T10:00:00","timeZone":"Europe/Berlin","duration":"PT1H",
                    "recurrenceRule":{"@type":"RecurrenceRule","frequency":"weekly","interval":2,"count":5,"byDay":[{"day":"mo"}]},
                    "recurrenceOverrides":{"2026-11-16T10:00:00":{"excluded":true},"2026-11-30T10:00:00":{"title":"x","locations/a/name":"y"}},
                    "participants":{"a":{"@type":"Participant","email":"a@b.example","roles":{"attendee":true}}},
                    "alerts":{"1":{"trigger":{"@type":"OffsetTrigger","offset":"-PT15M"}}},"locations":{"a":{"name":"Room"}}}"#,
                br#"{"@type":"Card","version":"1.0","uid":"2","name":{"components":[{"kind":"given","value":"Jane"}],"full":"Jane"},
                    "emails":{"e1":{"address":"a@b.example","contexts":{"work":true},"pref":1}},"phones":{"p":{"number":"1"}},
                    "addresses":{"a":{"components":[{"kind":"locality","value":"x"}],"full":"x"}},
                    "anniversaries":{"b":{"kind":"birth","date":{"@type":"PartialDate","month":4,"day":12}}},"keywords":{"a":true}}"#,
            ],
            &[
                b"{", b"}", b"[", b"]", b"\"", b"null", b"-1", b"99999999999999999999", b"1e400", b",", b":", b"true", b"\"a/b\":1,", b"~1", b"/",
                b"*", b"\\u0000", b"\"@type\":\"Task\",", b"\"frequency\":\"secondly\",", b"\"start\":\"9999-12-31T23:59:59\",", b"P1W",
            ],
            json,
        );
    }

    #[test]
    fn times_smoke() {
        smoke::run(
            &[b"20261102T100000Z", b"+0130", b"W. Europe Standard Time", b"-235959"],
            &[b"0", b"9", b"+", b"-", b"T", b"Z", b"\xc3\xa4", b"/"],
            times,
        );
    }
}
