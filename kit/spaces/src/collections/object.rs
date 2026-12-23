// SPDX-License-Identifier: MIT
//! What a change of an object writes: the places that differ from what its author was shown, and nothing else
//! (KPR 0004, 23.2).

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use kernoid_base::to_canonical_vec;
use kernoid_pim::{content::Error, jmap::pointer_parts, jscalendar, jscontact, task, time};
use serde_json::{Value, json};

use super::{Kind, Result, merge::Object, merge::pointer};
use crate::state_error;

/// How large an object may be, as JSON: as on the server.
pub(super) const MAX_OBJECT: usize = 1024 * 1024;
/// How deep, so that every device reads back what one wrote.
const MAX_DEPTH: usize = 48;

/// What belongs together and is written together.
const TIMES: [&str; 7] =
    ["start", "due", "timeZone", "duration", "showWithoutTime", "recurrenceRule", "excludedRecurrenceRules"];

/// The maps written entry by entry: each entry is a thing of its own.
const BY_ENTRY: [&str; 29] = [
    // JSCalendar
    "alerts",
    "categories",
    "keywords",
    "links",
    "localizations",
    "locations",
    "participants",
    "recurrenceOverrides",
    "relatedTo",
    "virtualLocations",
    task::EXTERNAL,
    task::REF_IDS,
    // JSContact
    "addresses",
    "anniversaries",
    "calendars",
    "cryptoKeys",
    "directories",
    "emails",
    "media",
    "members",
    "nicknames",
    "notes",
    "onlineServices",
    "organizations",
    "personalInfo",
    "phones",
    "preferredLanguages",
    "schedulingAddresses",
    "titles",
];

/// What a server sets or a reader derives: not written.
const DERIVED: [&str; 14] = [
    "id",
    "updated",
    "calendarIds",
    "taskListIds",
    "addressBookIds",
    "utcStart",
    "utcEnd",
    "utcDue",
    "isDraft",
    "isOrigin",
    "baseEventId",
    "baseTaskId",
    "blobId",
    "method",
];

/// What a change writes, as [`super::merge::Written`] has it: `set` and `text`.
pub(super) type Writes = (Object, BTreeMap<String, String>);

/// An object as it is kept: without what is derived, and without `null`.
pub(super) fn own(mut object: Object) -> Object {
    // An instance taken from its series ([`super::Contents::between`]) is an object of its own from then on.
    if object.contains_key("baseEventId") || object.contains_key("baseTaskId") {
        object.remove("recurrenceId");
    }
    object.retain(|key, value| !value.is_null() && !DERIVED.contains(&key.as_str()));
    // When it was changed last is what the log says.
    if let Some(Value::Array(kept)) = object.get_mut("iCalProps") {
        kept.retain(|line| {
            !line.get(0).and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case("last-modified"))
        });
        if kept.is_empty() {
            object.remove("iCalProps");
        }
    }
    object
}

/// Canonical JSON has no fractions: a value with one goes as text.
fn put(out: &mut Writes, place: String, value: Option<&Value>) {
    let value = value.unwrap_or(&Value::Null);
    if to_canonical_vec(value).is_ok() {
        out.0.insert(place, value.clone());
    } else {
        out.1.insert(place, value.to_string());
    }
}

/// What writes the places of `object` once more as they are; of the times all, if one is among them.
pub(super) fn again<'a>(object: &Object, places: impl Iterator<Item = &'a str>) -> Writes {
    let mut out = Writes::default();
    for place in places {
        if TIMES.contains(&place) {
            TIMES.iter().for_each(|name| put(&mut out, pointer(name, None), object.get(*name)));
            continue;
        }
        let mut parts = pointer_parts(place).into_iter();
        let value = parts.next().and_then(|property| object.get(&property));
        let value = parts.next().map_or(value, |entry| value.and_then(|value| value.get(&entry)));
        put(&mut out, place.to_owned(), value);
    }
    out
}

/// What makes `after` of `before` – of nothing, for a new object. Both are as [`own`] leaves them.
pub(super) fn writes(before: Option<&Object>, after: &Object) -> Writes {
    let (none, new) = (Object::new(), before.is_none());
    let before = before.unwrap_or(&none);
    let mut out = Writes::default();
    let mut write = |place: String, value: Option<&Value>| put(&mut out, place, value);
    let in_time = matches!(after.get("@type").and_then(Value::as_str), Some("Event" | "Task"));
    if in_time && (new || TIMES.iter().any(|name| before.get(*name) != after.get(*name))) {
        TIMES.iter().for_each(|name| write(pointer(name, None), after.get(*name)));
    }
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for name in names {
        if name == "uid" || (in_time && TIMES.contains(&name.as_str())) || (name == "created" && !new) {
            continue;
        }
        let (was, is) = (before.get(name), after.get(name));
        if was == is {
            continue;
        }
        let entries = |value: Option<&Value>| match value {
            None => Some(Object::new()),
            Some(value) => value.as_object().cloned(),
        };
        let (true, Some(now)) = (BY_ENTRY.contains(&name.as_str()), entries(is)) else {
            write(pointer(name, None), is);
            continue;
        };
        let was = entries(was).unwrap_or_else(|| {
            write(pointer(name, None), None);
            Object::new()
        });
        let keys: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
        for key in keys.into_iter().filter(|key| was.get(*key) != now.get(*key)) {
            write(pointer(name, Some(key)), now.get(key));
        }
    }
    out
}

fn deeper_than(value: &Value, most: usize) -> bool {
    match value {
        Value::Array(list) => most == 0 || list.iter().any(|value| deeper_than(value, most - 1)),
        Value::Object(map) => most == 0 || map.values().any(|value| deeper_than(value, most - 1)),
        _ => false,
    }
}

/// How large an object is.
pub(super) fn size(object: &Object) -> usize {
    serde_json::to_vec(object).map_or(usize::MAX, |bytes| bytes.len())
}

/// Whether a link or a picture names a blob, which only a server has: in a space nobody could open it.
fn names_blob(object: &Object) -> bool {
    let within = ["links", "media", "recurrenceOverrides"].into_iter().filter_map(|key| object.get(key));
    fn named(value: &Value) -> bool {
        value.as_object().is_some_and(|map| {
            map.iter()
                .any(|(key, value)| (key == "blobId" || key.ends_with("/blobId")) && !value.is_null() || named(value))
        })
    }
    within.into_iter().any(named)
}

/// Refuses what could not be shown, or not be written to a file. `before` is how large it was.
pub(super) fn check(object: &Object, takes: &BTreeSet<Kind>, before: usize) -> Result<()> {
    let kind = Kind::of(object).filter(|kind| takes.contains(kind));
    let Some(kind) = kind else {
        let kind = object.get("@type").and_then(Value::as_str).unwrap_or("nothing");
        return Err(state_error(format!("this collection does not take: {kind}")));
    };
    if object.values().any(|value| deeper_than(value, MAX_DEPTH)) {
        return Err(state_error("nested too deeply"));
    }
    let size = size(object);
    if size > MAX_OBJECT && size >= before {
        return Err(state_error(format!("larger than {MAX_OBJECT} bytes")));
    }
    let refused = |error: String| state_error(format!("not a valid {}: {error}", kind.name()));
    if names_blob(object) {
        return Err(refused("a collection of a space has no blobs: links and pictures have a URI".into()));
    }
    match kind {
        Kind::Card => jscontact::to_vcard(object).map(drop).map_err(|error| refused(error.to_string())),
        Kind::Event | Kind::Task => {
            if kind == Kind::Event && object.get("start").and_then(Value::as_str).and_then(time::parse_local).is_none()
            {
                return Err(refused("start: a LocalDateTime".into()));
            }
            if kind == Kind::Task {
                task::check(object).map_err(|error| refused(error.to_string()))?;
            }
            to_calendar(object).map(drop).map_err(|error| refused(error.to_string()))
        }
    }
}

/// An event or a task as iCalendar, with a time of its last change whatever it says: `jiff` has no clock in a web page.
pub(super) fn to_calendar(object: &Object) -> std::result::Result<kernoid_pim::ical::Component, Error> {
    let mut object = object.clone();
    object.entry("updated").or_insert_with(|| json!(time::format_utc(Timestamp::UNIX_EPOCH)));
    jscalendar::to_icalendar(&[object], super::PRODUCT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: Value) -> Object {
        let Value::Object(object) = value else { panic!() };
        object
    }

    #[test]
    fn blobs_are_refused() {
        let takes = BTreeSet::from([Kind::Event, Kind::Card]);
        let event = |more: Value| {
            let mut event = object(json!({ "@type": "Event", "uid": "u", "start": "2026-11-05T10:00:00" }));
            event.append(&mut object(more));
            event
        };
        check(&event(json!({ "links": { "a": { "href": "https://example.org/a" } } })), &takes, 0).unwrap();
        for more in [
            json!({ "links": { "a": { "blobId": "u-1" } } }),
            json!({ "recurrenceOverrides": { "2026-11-12T10:00:00": { "links/a/blobId": "u-1" } } }),
        ] {
            assert!(check(&event(more), &takes, 0).unwrap_err().to_string().contains("blobs"));
        }
        let card = json!({ "@type": "Card", "version": "1.0", "uid": "u", "media": { "p": { "blobId": "u-1" } } });
        assert!(check(&object(card), &takes, 0).is_err());
    }

    #[test]
    fn only_what_differs_is_written() {
        let before = object(json!({
            "@type": "Event", "uid": "u", "title": "a", "start": "2026-11-05T10:00:00", "duration": "PT1H",
            "participants": { "p/1": { "name": "x" }, "q": {} }, "color": "red",
        }));
        let mut after = before.clone();
        after.insert("title".into(), json!("b"));
        after.remove("color");
        after["participants"] = json!({ "p/1": { "name": "y" }, "r": {} });
        let (set, text) = writes(Some(&before), &after);
        assert_eq!(
            Value::Object(set),
            json!({ "title": "b", "color": null, "participants/p~11": { "name": "y" }, "participants/q": null,
                    "participants/r": {} })
        );
        assert!(text.is_empty());
        assert_eq!(writes(Some(&before), &before), Writes::default());
        // One of the times: all of them.
        after = before.clone();
        after.insert("start".into(), json!("2026-11-06T10:00:00"));
        let (set, _) = writes(Some(&before), &after);
        assert_eq!(set.len(), TIMES.len());
        assert_eq!((&set["duration"], &set["due"]), (&json!("PT1H"), &Value::Null));
    }

    #[test]
    fn numbers_canonical_json_does_not_have_go_as_text() {
        let after =
            object(json!({ "@type": "Card", "uid": "u", "x:height": { "m": 1.75 }, "x:n": 9_007_199_254_740_993_u64 }));
        let (set, text) = writes(None, &after);
        assert_eq!(Value::Object(set), json!({ "@type": "Card" }));
        assert_eq!((text["x:height"].as_str(), text["x:n"].as_str()), (r#"{"m":1.75}"#, "9007199254740993"));
    }

    #[test]
    fn what_cannot_be_kept_is_refused() {
        let all = BTreeSet::from([Kind::Event, Kind::Task]);
        let event = object(json!({ "@type": "Event", "uid": "u", "start": "2026-11-05T10:00:00" }));
        check(&event, &all, 0).unwrap();
        let with = |key: &str, value: Value| {
            let mut event = event.clone();
            event.insert(key.into(), value);
            event
        };
        assert!(check(&with("start", json!("tomorrow")), &all, 0).is_err());
        assert!(check(&with("@type", json!("Card")), &all, 0).is_err());
        let large = with("description", json!("x".repeat(MAX_OBJECT)));
        assert!(check(&large, &all, 0).is_err());
        check(&large, &all, MAX_OBJECT * 2).expect("smaller than it was");
        let deep = (0..100).fold(json!(1), |inner, _| json!([inner]));
        assert!(check(&with("x:deep", deep), &all, 0).is_err());
    }
}
