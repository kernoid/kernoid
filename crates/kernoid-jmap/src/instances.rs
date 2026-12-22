// SPDX-License-Identifier: AGPL-3.0-or-later
//! The instances of what repeats, as JMAP names them (KPR 0004, 8.2): `<object id>_<recurrence id>`, the recurrence id
//! – the time the series gives the instance, which stays when an override moves it – as `YYYYMMDDThhmmss` in the
//! object's own time zone. Until 0.9 an instance was `<object id>.<start in seconds since 1970>`; such ids are still
//! read.

use jiff::{Timestamp, tz::TimeZone};
use kernoid_groupware::ical;
use kernoid_pim::{expand, ical::Component, jscalendar};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    js,
    method::{Object, SetError},
};

/// An instance of a stored object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Occurrence {
    /// Seconds since 1970.
    pub start: i64,
    pub end: i64,
    /// The recurrence id as a `LocalDateTime` – the key of the instance in `recurrenceOverrides`; `None` for what does
    /// not repeat.
    pub recurrence_id: Option<String>,
}

/// An object, or an instance of it, as an id names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    pub base: Uuid,
    pub instance: Option<Which>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Which {
    /// The recurrence id, a `LocalDateTime`.
    Recurrence(String),
    /// The start in seconds since 1970 (ids until 0.9).
    Start(i64),
}

impl Named {
    pub fn parse(id: &str) -> Option<Self> {
        if let Ok(base) = Uuid::parse_str(id) {
            return Some(Self { base, instance: None });
        }
        let (base, instance) = match id.split_once('_') {
            Some((base, time)) => (base, Which::Recurrence(local(time)?)),
            None => {
                let (base, start) = id.split_once('.')?;
                (base, Which::Start(start.parse().ok()?))
            }
        };
        Some(Self { base: Uuid::parse_str(base).ok()?, instance: Some(instance) })
    }
}

/// The id of an instance of `base`; `recurrence_id` is a `LocalDateTime`.
pub(crate) fn id(base: Uuid, recurrence_id: &str) -> String {
    let time: String = recurrence_id.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    format!("{base}_{time}")
}

/// `YYYYMMDDThhmmss` as a `LocalDateTime`.
fn local(time: &str) -> Option<String> {
    let time = jiff::civil::DateTime::strptime("%Y%m%dT%H%M%S", time).ok()?;
    Some(kernoid_pim::time::format_local(time))
}

/// Whether an iCalendar object repeats: an `RRULE` or `RDATE` in one of its components.
pub(crate) fn repeats(calendar: &Component) -> bool {
    calendar.schedulable().any(expand::repeats)
}

/// The instances of an iCalendar object in a window of time (seconds since 1970), by start. Floating times and dates
/// are read in `zone`.
pub(crate) fn occurrences(
    calendar: &Component,
    zone: &TimeZone,
    after: Option<i64>,
    before: Option<i64>,
) -> Vec<Occurrence> {
    expansion(calendar, zone, after, before, ical::MAX_INSTANCES).0
}

/// The same, the first `limit` of them, and whether these are all.
pub(crate) fn expansion(
    calendar: &Component,
    zone: &TimeZone,
    after: Option<i64>,
    before: Option<i64>,
    limit: usize,
) -> (Vec<Occurrence>, bool) {
    // Expanded over the window only, so that a long series reaches it within the limit.
    let window = (after.is_some() || before.is_some()).then(|| {
        let at = |seconds: Option<i64>, open: Timestamp| {
            seconds.and_then(|seconds| Timestamp::from_second(seconds).ok()).unwrap_or(open)
        };
        (at(after, Timestamp::MIN), at(before, Timestamp::MAX))
    });
    let expanded = expand::expand(calendar, zone, window, limit);
    let keys = jscalendar::recurrence_keys(calendar, &expanded.instances);
    let mut out: Vec<Occurrence> = expanded
        .instances
        .into_iter()
        .zip(keys)
        .map(|(instance, recurrence_id)| {
            let start = instance.start.as_second();
            Occurrence { start, end: instance.end.as_second().max(start), recurrence_id }
        })
        .filter(|found| after.is_none_or(|after| found.end > after) && before.is_none_or(|before| found.start < before))
        .collect();
    out.sort_by_key(|found| (found.start, found.end));
    (out, expanded.complete)
}

/// The instance an id names, `object` being the series as JSCalendar.
pub(crate) fn find(calendar: &Component, object: &Object, zone: &TimeZone, which: &Which) -> Option<Occurrence> {
    match which {
        Which::Start(start) => occurrences(calendar, zone, Some(start.checked_sub(1)?), Some(start.checked_add(1)?))
            .into_iter()
            .find(|found| found.start == *start),
        Which::Recurrence(key) => {
            // Where the series has it, or where its override moved it: a day either way for the time zone.
            let moved = object
                .get("recurrenceOverrides")
                .and_then(|overrides| overrides.get(key))
                .and_then(|patch| patch.get("start"))
                .and_then(Value::as_str);
            [Some(key.as_str()), moved].into_iter().flatten().find_map(|time| {
                let time = kernoid_pim::time::parse_local(time)?;
                let at = kernoid_pim::time::to_timestamp(&TimeZone::UTC, time).as_second();
                occurrences(calendar, zone, Some(at - DAY), Some(at + DAY))
                    .into_iter()
                    .find(|found| found.recurrence_id.as_ref() == Some(key))
            })
        }
    }
}

const DAY: i64 = 26 * 3600;

/// Makes the series the instance: its override applied, without the recurrence.
pub(crate) fn apply(object: &mut Object, base: Uuid, found: &Occurrence) -> Result<(), SetError> {
    let Some(key) = &found.recurrence_id else { return Ok(()) };
    let patch =
        object.get("recurrenceOverrides").and_then(|overrides| overrides.get(key)).and_then(Value::as_object).cloned();
    for property in ["recurrenceRule", "recurrenceRules", "recurrenceOverrides", "excludedRecurrenceRules"] {
        object.remove(property);
    }
    object.insert("start".into(), json!(key));
    if let Some(patch) = patch {
        js::patch(object, &patch).map_err(SetError::invalid)?;
    }
    object.insert("recurrenceId".into(), json!(key));
    object.insert("baseEventId".into(), json!(base.to_string()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calendar(lines: &str) -> Component {
        let text = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTAMP:20261001T080000Z\r\n\
             {}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            lines.replace('\n', "\r\n")
        );
        kernoid_pim::ical::parse(&text).unwrap()
    }

    fn object(calendar: &Component) -> Object {
        js::event_to_json(&calendar.to_string()).unwrap()
    }

    #[test]
    fn ids_are_read_as_they_are_written_and_as_they_were() {
        let base = Uuid::from_u128(5);
        let named = id(base, "2026-10-05T11:00:00");
        assert_eq!(named, format!("{base}_20261005T110000"));
        assert!(named.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')), "RFC 8620, 1.2");
        let instance = Some(Which::Recurrence("2026-10-05T11:00:00".into()));
        assert_eq!(Named::parse(&named), Some(Named { base, instance }));
        let old = format!("{base}.1791190800");
        assert_eq!(Named::parse(&old), Some(Named { base, instance: Some(Which::Start(1_791_190_800)) }));
        assert_eq!(Named::parse(&base.to_string()), Some(Named { base, instance: None }));
        for wrong in ["", "x", "x_20261005T110000", &format!("{base}_"), &format!("{base}_2026"), &format!("{base}.x")]
        {
            assert_eq!(Named::parse(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn an_instance_keeps_its_id_when_an_override_moves_it() {
        // Daily at 9 in Berlin; the third is moved by two days, over the end of summer time.
        let calendar = kernoid_pim::ical::parse(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTAMP:20261001T080000Z\r\n\
             DTSTART;TZID=Europe/Berlin:20261023T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:Daily\r\n\
             END:VEVENT\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTAMP:20261001T080000Z\r\nRECURRENCE-ID:20261025T080000Z\r\n\
             DTSTART;TZID=Europe/Berlin:20261127T150000\r\nDURATION:PT1H\r\nSUMMARY:Moved\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        )
        .unwrap();
        let mut series = object(&calendar);
        let all = occurrences(&calendar, &TimeZone::UTC, None, None);
        let keys: Vec<&str> = all.iter().filter_map(|found| found.recurrence_id.as_deref()).collect();
        assert_eq!(
            keys,
            [
                "2026-10-23T09:00:00",
                "2026-10-24T09:00:00",
                "2026-10-26T09:00:00",
                "2026-10-27T09:00:00",
                "2026-10-25T09:00:00"
            ]
        );
        for found in &all {
            let which = Which::Recurrence(found.recurrence_id.clone().unwrap());
            assert_eq!(find(&calendar, &series, &TimeZone::UTC, &which).as_ref(), Some(found));
            assert_eq!(find(&calendar, &series, &TimeZone::UTC, &Which::Start(found.start)).as_ref(), Some(found));
        }
        let never = Which::Recurrence("2026-10-23T10:00:00".into());
        assert_eq!(find(&calendar, &series, &TimeZone::UTC, &never), None);
        apply(&mut series, Uuid::from_u128(5), &all[4]).unwrap();
        assert_eq!(series["title"], "Moved");
        assert_eq!(series["start"], "2026-11-27T15:00:00");
        assert_eq!(series["recurrenceId"], "2026-10-25T09:00:00");
        assert!(!series.contains_key("recurrenceRule") && !series.contains_key("recurrenceOverrides"));
    }

    #[test]
    fn days_keep_their_date_in_any_time_zone() {
        let calendar = calendar("DTSTART;VALUE=DATE:20261105\nRRULE:FREQ=WEEKLY;COUNT=3");
        let berlin = TimeZone::get("Europe/Berlin").unwrap();
        let all = occurrences(&calendar, &berlin, None, None);
        assert_eq!(all[1].recurrence_id.as_deref(), Some("2026-11-12T00:00:00"));
        assert!(repeats(&calendar));
        let mut day = object(&calendar);
        assert_eq!(find(&calendar, &day, &berlin, &Which::Start(all[1].start)).as_ref(), Some(&all[1]));
        apply(&mut day, Uuid::from_u128(5), &all[1]).unwrap();
        assert_eq!(day["start"], "2026-11-12T00:00:00");
    }

    #[test]
    fn what_does_not_repeat_has_no_recurrence_id() {
        let calendar = calendar("DTSTART:20261105T090000Z\nDURATION:PT1H");
        let all = occurrences(&calendar, &TimeZone::UTC, None, None);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].recurrence_id, None);
        assert!(!repeats(&calendar));
    }
}
