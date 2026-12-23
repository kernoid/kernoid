// SPDX-License-Identifier: MIT
//! The instances of an event or a task that repeats, computed here – as JMAP shows them (KPR 0004, 8.2 and 13.4): for
//! what the server cannot read.

use jiff::{Timestamp, tz::TimeZone};
use kernoid_pim::{expand, jscalendar, time};
use serde_json::{Value, json};

use crate::{Error, Result, e2e::Object};

/// How many instances of one object are told at most.
const MOST: usize = 3000;

/// An id taken apart: the object, and – for an instance – its key in `recurrenceOverrides`.
pub(crate) fn parts(id: &str) -> (&str, Option<String>) {
    jscalendar::instance_parts(id).map_or((id, None), |(series, key)| (series, Some(key)))
}

/// An entry as an object of its collection: with the id the server gave it, without what it says is not there.
pub(crate) fn object(id: &str, mut value: Object) -> Object {
    value.retain(|_, value| !value.is_null());
    value.insert("id".into(), json!(id));
    value.entry("uid").or_insert_with(|| json!(id));
    value
}

/// Adds to what a series' instance at `key` has of its own; without a patch, that instance is left out.
pub(crate) fn set_override(series: &mut Object, key: &str, patch: Option<&Object>) -> Result<()> {
    let all = series.entry("recurrenceOverrides").or_insert_with(|| json!({}));
    if all.is_null() {
        *all = json!({});
    }
    let all = all.as_object_mut().ok_or_else(|| Error::Protocol("the series cannot be read".into()))?;
    let Some(patch) = patch else {
        all.insert(key.to_owned(), json!({ "excluded": true }));
        return Ok(());
    };
    match all.get_mut(key).and_then(Value::as_object_mut) {
        Some(one) => one.extend(patch.clone()),
        None => drop(all.insert(key.to_owned(), Value::Object(patch.clone()))),
    }
    Ok(())
}

/// What single instances of a series have of their own once `before` became `after`: the overrides by their new recurrence
/// ids, null where the series has other instances now, none if they stay as they are. As the web app decides it
/// (`following` in `web/app/src/calendar/model.ts`): each goes along with its instance to another time; a series that
/// repeats otherwise, or not at all, has other instances. The server leaves them where they are.
pub(crate) fn following(before: &Object, after: &Object) -> Option<Value> {
    let overrides = before.get("recurrenceOverrides")?.as_object().filter(|all| !all.is_empty())?;
    let text = |object: &Object, name: &str| object.get(name).and_then(Value::as_str).map(str::to_owned);
    // What repeats, repeats from its start; a task may have only a due time.
    let first = |object: &Object| text(object, "start").or_else(|| text(object, "due"));
    if frequency(before) != frequency(after) || first(after).is_none() {
        return Some(Value::Null);
    }
    let (from, to) = (time::parse_local(&first(before)?)?, time::parse_local(&first(after)?)?);
    let zone = |object: &Object| text(object, "timeZone").and_then(|name| TimeZone::get(&name).ok());
    // Another program may move the series to the zone where one is: its instances' own times stay the moments they were.
    let zones = zone(before).zip(zone(after)).filter(|(was, is)| was != is);
    if from == to && zones.is_none() {
        return None;
    }
    let by = to.duration_since(from);
    let moved = overrides.iter().map(|(key, patch)| {
        let Some(at) = time::parse_local(key).and_then(|at| at.checked_add(by).ok()) else {
            return (key.clone(), patch.clone());
        };
        let (at, mut patch) = (time::format_local(at), patch.clone());
        let own_zone = patch.get("timeZone").is_some();
        for name in ["start", "due"] {
            let Some(own) = patch.get_mut(name) else { continue };
            if name == "start" && own == key {
                *own = json!(at);
            } else if let (Some((was, is)), false) = (&zones, own_zone)
                && let Some(there) = own.as_str().and_then(time::parse_local)
            {
                *own = json!(time::format_local(is.to_datetime(time::to_timestamp(was, there))));
            }
        }
        (at, patch)
    });
    Some(Value::Object(moved.collect()))
}

/// How often a series repeats, as the forms tell it.
pub(crate) fn frequency(object: &Object) -> Option<&str> {
    object.get("recurrenceRule")?.get("frequency")?.as_str()
}

/// The series as its instance at `key`: the override applied, the recurrence gone. None if it is left out.
pub(crate) fn instance(series: &Object, key: &str) -> Option<Object> {
    let patch = jscalendar::override_at(series, key);
    if patch.is_some_and(|patch| patch.get("excluded") == Some(&Value::Bool(true))) {
        return None;
    }
    let id = series.get("id").and_then(Value::as_str).unwrap_or_default();
    let mut series = series.clone();
    if series.get("@type").and_then(Value::as_str) == Some("Task") {
        // What the series says of itself does not count for its instances.
        series.remove("progress");
    }
    Some(jscalendar::instance_at(&series, id, key))
}

/// An event or a task between two moments – what repeats by its instances –, by start; times without a zone are read in
/// `zone`. Events have `utcStart` and `utcEnd`. None if it cannot be understood.
pub(crate) fn between(object: &Object, after: Timestamp, before: Timestamp, zone: &TimeZone) -> Option<Vec<Object>> {
    let mut whole = object.clone();
    whole.entry("updated").or_insert_with(|| json!(time::format_utc(Timestamp::UNIX_EPOCH)));
    let calendar = jscalendar::to_icalendar(&[whole], "-//kernoid//EN").ok()?;
    let expansion = expand::expand(&calendar, zone, Some((after, before)), MOST);
    let keys = jscalendar::recurrence_keys(&calendar, &expansion.instances);
    let task = object.get("@type").and_then(Value::as_str) == Some("Task");
    let repeats = object.contains_key("recurrenceRule") || object.contains_key("recurrenceOverrides");
    let mut found = Vec::new();
    for (at, key) in expansion.instances.iter().zip(keys) {
        let one = match &key {
            Some(key) if repeats => instance(object, key),
            _ => Some(object.clone()),
        };
        let Some(mut one) = one else { continue };
        if !task {
            one.insert("utcStart".into(), json!(time::format_utc(at.start)));
            one.insert("utcEnd".into(), json!(time::format_utc(at.end.max(at.start))));
        }
        found.push((at.start, one));
    }
    found.sort_by_key(|(start, _)| *start);
    Some(found.into_iter().map(|(_, object)| object).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: Value) -> Object {
        let Value::Object(object) = value else { panic!() };
        object
    }

    /// The web app reads the same file (`web/app/test/series.test.ts`).
    #[test]
    fn the_web_app_finds_the_same() {
        let known: Value = serde_json::from_str(include_str!("../tests/data/events-and-their-instances.json")).unwrap();
        let at = |value: &Value| value.as_str().unwrap().parse::<Timestamp>().unwrap();
        for zone in ["Europe/Berlin", "UTC", "America/Los_Angeles", "Pacific/Auckland"] {
            let zone = TimeZone::get(zone).unwrap();
            for event in known["events"].as_array().unwrap() {
                let entry = object("e", read(event["entry"].clone()));
                let found = between(&entry, at(&known["after"]), at(&known["before"]), &zone).unwrap();
                let expected = event["instances"].as_array().unwrap();
                assert_eq!(found.len(), expected.len(), "{}", event["about"]);
                for (one, expected) in found.iter().zip(expected) {
                    for key in ["recurrenceId", "title", "start", "utcStart"] {
                        if let Some(value) = expected.get(key) {
                            assert_eq!(one.get(key), Some(value), "{}: {key}", event["about"]);
                        }
                    }
                    if let Some(place) = expected.get("place") {
                        let locations = one["locations"].as_object().unwrap();
                        assert_eq!(&locations.values().next().unwrap()["name"], place);
                    }
                }
            }
        }
    }

    /// The web app reads the same file.
    #[test]
    fn single_changes_go_along_as_in_the_web_app() {
        let known: Value = serde_json::from_str(include_str!("../tests/data/events-and-their-instances.json")).unwrap();
        for case in known["changes"].as_array().unwrap() {
            let before = read(case["entry"].clone());
            let mut after = before.clone();
            after.extend(read(case["change"].clone()));
            after.retain(|_, value| !value.is_null());
            let found = following(&before, &after).unwrap_or_else(|| before["recurrenceOverrides"].clone());
            assert_eq!(found, case["overrides"], "{}", case["about"]);
        }
    }

    #[test]
    fn single_changes_stay_the_moments_they_were_in_another_zone() {
        let before = read(json!({
            "start": "2026-10-19T12:00:00", "timeZone": "Europe/Berlin", "recurrenceRule": { "frequency": "weekly" },
            "recurrenceOverrides": {
                "2026-10-26T12:00:00": { "start": "2026-10-26T15:00:00" }, "2026-11-02T12:00:00": { "excluded": true },
                "2026-11-09T12:00:00": { "start": "2026-11-09T08:00:00", "timeZone": "Asia/Tokyo" },
            },
        }));
        let mut after = before.clone();
        after.extend(read(json!({ "start": "2026-10-19T06:00:00", "timeZone": "America/New_York" })));
        // On 26 October summer time is over in Berlin, not in New York.
        let expected = json!({
            "2026-10-26T06:00:00": { "start": "2026-10-26T10:00:00" }, "2026-11-02T06:00:00": { "excluded": true },
            "2026-11-09T06:00:00": { "start": "2026-11-09T08:00:00", "timeZone": "Asia/Tokyo" },
        });
        assert_eq!(following(&before, &after), Some(expected));
        // Without single changes there is nothing to say, and what nobody can read stays.
        assert_eq!(following(&read(json!({ "start": "2026-10-19T12:00:00" })), &after), None);
        let odd = read(json!({ "start": "2026-10-19T12:00:00", "recurrenceOverrides": { "soon": { "title": "x" } } }));
        let later = read(json!({ "start": "2026-10-20T12:00:00" }));
        assert_eq!(following(&odd, &later), Some(json!({ "soon": { "title": "x" } })));
    }

    #[test]
    fn what_repeats_is_told_by_its_instances() {
        let series = object(
            "s",
            read(json!({
                "@type": "Task", "title": "Water", "start": "2026-11-02T18:00:00", "due": "2026-11-02T19:00:00",
                "timeZone": "Europe/Berlin", "description": null,
                "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly" },
                "recurrenceOverrides": { "2026-11-09T18:00:00": { "title": "Twice", "description": null },
                                         "2026-11-16T18:00:00": { "excluded": true } },
            })),
        );
        let (after, before) = ("2026-11-01T00:00:00Z".parse().unwrap(), "2026-11-24T00:00:00Z".parse().unwrap());
        let found = between(&series, after, before, &TimeZone::UTC).unwrap();
        let told: Vec<_> =
            found.iter().map(|one| (one["id"].as_str().unwrap(), one["title"].as_str().unwrap())).collect();
        assert_eq!(
            told,
            [("s_20261102T180000", "Water"), ("s_20261109T180000", "Twice"), ("s_20261123T180000", "Water")]
        );
        assert_eq!((&found[1]["due"], &found[1]["baseTaskId"]), (&json!("2026-11-09T19:00:00"), &json!("s")));
        assert!(!found[1].contains_key("recurrenceRule") && !found[1].contains_key("description"));
        assert!(instance(&series, "2026-11-16T18:00:00").is_none());
        // As the web app tells it: a series begun is not an instance begun.
        let mut begun = series.clone();
        begun.insert("progress".into(), json!("in-process"));
        assert!(!instance(&begun, "2026-11-23T18:00:00").unwrap().contains_key("progress"));
        assert_eq!(parts("s_20261109T180000"), ("s", Some("2026-11-09T18:00:00".into())));
        assert_eq!(parts("s"), ("s", None));
    }

    #[test]
    fn an_event_the_web_app_wrote_is_told() {
        // As `web/app/src/calendar/model.ts` writes it: no uid, what is not there as null.
        let event = object(
            "e",
            read(json!({
                "@type": "Event", "title": "Lunch", "start": "2026-11-02T12:00:00", "duration": "PT1H",
                "showWithoutTime": false, "timeZone": "Europe/Berlin", "description": null, "locations": null,
                "virtualLocations": null, "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily" },
            })),
        );
        let (after, before) = ("2026-11-03T00:00:00Z".parse().unwrap(), "2026-11-05T00:00:00Z".parse().unwrap());
        let found = between(&event, after, before, &TimeZone::UTC).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["utcStart"], "2026-11-03T11:00:00Z");
        assert_eq!(found[0]["utcEnd"], "2026-11-03T12:00:00Z");
    }
}
