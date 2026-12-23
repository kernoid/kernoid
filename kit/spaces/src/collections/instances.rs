// SPDX-License-Identifier: MIT
//! The instances of events and tasks in a window of time, as JMAP shows them (KPR 0004, 8.2 and 13.4).

use jiff::{Timestamp, civil::DateTime, tz::TimeZone};
use kernoid_pim::{expand, ical::Component, jmap, jscalendar, task, time};
use serde_json::{Value, json};

use super::{Contents, Item, Result, merge::Object, object::to_calendar};
use crate::state_error;

/// How many instances one query expands at most.
pub const MAX_INSTANCES: usize = 3000;
/// More than any time zone is off, and the longest day.
const DAY: i64 = 26 * 3600;

/// The id of an instance: its series' and the time the series gives it.
pub(super) fn instance_id(id: &str, key: &str) -> String {
    let time: String = key.chars().filter(char::is_ascii_alphanumeric).collect();
    format!("{id}_{time}")
}

/// An id taken apart: the object, and – for an instance – its key in `recurrenceOverrides`.
pub(super) fn parts(id: &str) -> Result<(&str, Option<String>)> {
    let Some((base, at)) = id.split_once('_') else { return Ok((id, None)) };
    let at = DateTime::strptime("%Y%m%dT%H%M%S", at).map_err(|_| state_error(format!("no such instance: {id}")))?;
    Ok((base, Some(time::format_local(at))))
}

/// Whether an object is a series.
fn repeats(object: &Object) -> bool {
    object.contains_key("recurrenceRule") || object.contains_key("recurrenceOverrides")
}

/// The series as its instance at `key`: the override applied, the recurrence gone.
fn instance(series: &Item, key: &str) -> Object {
    let mut object = series.object.clone();
    let patch = jscalendar::override_at(&object, key);
    object.retain(|name, _| !name.starts_with("recurrence") && name != "excludedRecurrenceRules");
    let task = object.get("@type").and_then(Value::as_str) == Some("Task");
    if task {
        task::move_to(&mut object, key);
    } else {
        object.insert("start".into(), json!(key));
    }
    // An override that does not fit its series: somebody changed both at the same time. The series' instance stays.
    if let Some(patch) = patch {
        let mut patched = object.clone();
        if jmap::patch(&mut patched, &patch).is_ok() {
            object = patched;
        }
    }
    object.insert("id".into(), json!(instance_id(&series.id, key)));
    object.insert("recurrenceId".into(), json!(key));
    object.insert(if task { "baseTaskId" } else { "baseEventId" }.into(), json!(series.id));
    object
}

struct Found {
    key: Option<String>,
    start: Timestamp,
    end: Timestamp,
}

fn expanded(calendar: &Component, zone: &TimeZone, window: Option<(Timestamp, Timestamp)>, most: usize) -> Vec<Found> {
    let expansion = expand::expand(calendar, zone, window, most);
    let keys = jscalendar::recurrence_keys(calendar, &expansion.instances);
    let found = expansion.instances.into_iter().zip(keys);
    found.map(|(instance, key)| Found { key, start: instance.start, end: instance.end.max(instance.start) }).collect()
}

/// The instance of a series an id names, if the series has it.
pub(super) fn find(series: &Item, key: &str, zone: &TimeZone) -> Option<Object> {
    if !repeats(&series.object) {
        return None;
    }
    let calendar = to_calendar(&series.object).ok()?;
    // Where the series has it, or where its override moved it.
    let patch = jscalendar::override_at(&series.object, key);
    let moved =
        patch.as_ref().and_then(|patch| patch.get("start").or_else(|| patch.get("due"))).and_then(Value::as_str);
    let there = [Some(key), moved].into_iter().flatten().any(|at| {
        let Some(at) = time::parse_local(at) else { return false };
        let at = time::to_timestamp(&TimeZone::UTC, at).as_second();
        let edge = |seconds| Timestamp::from_second(seconds).ok();
        let (Some(from), Some(to)) = (edge(at - DAY), edge(at + DAY)) else { return false };
        let found = expanded(&calendar, zone, Some((from, to)), MAX_INSTANCES);
        found.iter().any(|found| found.key.as_deref() == Some(key))
    });
    there.then(|| instance(series, key))
}

impl Contents {
    /// The events and tasks between two moments, what repeats by its instances; by start. Times without a zone are read
    /// in `zone`. Events have `utcStart` and `utcEnd`. A task counts by when it is due – without a due time, by when it
    /// starts –; one without either is not there. At most [`MAX_INSTANCES`] of each object, and of all together.
    pub fn between(&self, after: Timestamp, before: Timestamp, zone: &TimeZone) -> Vec<Object> {
        in_order(self.items().flat_map(|item| within(item, after, before, zone)).collect())
    }

    /// The same of one object alone; of the id of an instance, its series.
    pub fn between_of(&self, id: &str, after: Timestamp, before: Timestamp, zone: &TimeZone) -> Vec<Object> {
        in_order(self.item(id).map(|item| within(item, after, before, zone)).unwrap_or_default())
    }
}

fn in_order(mut found: Vec<(Timestamp, Object)>) -> Vec<Object> {
    found.sort_by_key(|(start, _)| *start);
    found.truncate(MAX_INSTANCES);
    found.into_iter().map(|(_, object)| object).collect()
}

fn within(item: &Item, after: Timestamp, before: Timestamp, zone: &TimeZone) -> Vec<(Timestamp, Object)> {
    let Ok(calendar) = to_calendar(&item.object) else { return Vec::new() };
    let task = item.object.get("@type").and_then(Value::as_str) == Some("Task");
    let mut out = Vec::new();
    for found in expanded(&calendar, zone, Some((after, before)), MAX_INSTANCES) {
        let mut object = match &found.key {
            Some(key) if repeats(&item.object) => instance(item, key),
            _ => item.object.clone(),
        };
        if task {
            let (start, due) = task::instants(&object, zone);
            let (Some(from), Some(to)) = (start.or(due), due.or(start)) else { continue };
            if to < after.as_second() || from >= before.as_second() {
                continue;
            }
        } else {
            object.insert("utcStart".into(), json!(time::format_utc(found.start)));
            object.insert("utcEnd".into(), json!(time::format_utc(found.end)));
        }
        out.push((found.start, object));
    }
    out
}
