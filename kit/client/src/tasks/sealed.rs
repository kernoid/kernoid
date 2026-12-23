// SPDX-License-Identifier: MIT
//! The tasks of encrypted lists (KPR 0004, 17): entries only the client can read, once the account's key is unlocked
//! ([`E2e::unlock`]), stored as the web app stores them. What the server does for other lists – telling instances,
//! changing a part – is done here; a change reads the task anew first. The server reminds of nothing in them, and they
//! do not move to other lists.

use jiff::{Span, Timestamp, ZonedDateTime, civil::DateTime, tz::TimeZone};
use kernoid_pim::{expand, jmap, jscalendar, task as pim, time};
use serde_json::{Map, Value, json};

use super::{Task, TaskList, YEAR, time_error};
use crate::{
    Client, Error, Result, TASKS,
    e2e::{
        E2e, random_uuid,
        sealed::{self, Collection},
    },
};

/// So many instances of a series are looked at.
const INSTANCES: usize = 3000;

type Object = Map<String, Value>;

fn of(list: &TaskList) -> Collection<'_> {
    Collection { using: TASKS, account: &list.account, id: &list.id }
}

fn now() -> Value {
    json!(time::format_utc(Timestamp::now()))
}

/// A task as `Task/get` would tell it; `None` for what is none.
fn read(mut object: Object, id: &str, list: &TaskList) -> Option<Task> {
    object.retain(|_, value| !value.is_null());
    object.insert("id".into(), json!(id));
    object.insert("taskListIds".into(), json!({ list.id.as_str(): true }));
    let mut task: Task = serde_json::from_value(Value::Object(object)).ok()?;
    list.account.clone_into(&mut task.account);
    Some(task)
}

/// An id taken apart: the entry, and – for an instance – its key in `recurrenceOverrides`.
fn parts(id: &str) -> (&str, Option<String>) {
    let instance = id
        .split_once('_')
        .and_then(|(entry, at)| Some((entry, time::format_local(DateTime::strptime("%Y%m%dT%H%M%S", at).ok()?))));
    instance.map_or((id, None), |(entry, key)| (entry, Some(key)))
}

/// The series as its instance at `key`: the series' own progress gone, its override applied.
fn instance(series: &Object, id: &str, key: &str) -> Object {
    let mut object = series.clone();
    object.retain(|name, _| !name.starts_with("recurrence") && name != "excludedRecurrenceRules" && name != "progress");
    pim::move_to(&mut object, key);
    if let Some(patch) = jscalendar::override_at(series, key) {
        let mut patched = object.clone();
        if jmap::patch(&mut patched, &patch).is_ok() {
            object = patched;
        }
    }
    object.insert("recurrenceId".into(), json!(key));
    object.insert("baseTaskId".into(), json!(id));
    object
}

fn instance_id(id: &str, key: &str) -> String {
    format!("{id}_{}", key.replace(['-', ':'], ""))
}

/// The instances of a series that begin from one moment to another, in order.
fn instances(series: &Object, id: &str, list: &TaskList, window: (Timestamp, Timestamp), zone: &TimeZone) -> Vec<Task> {
    let mut whole = series.clone();
    whole.entry("updated").or_insert_with(now);
    let Ok(calendar) = jscalendar::to_icalendar(&[whole], "-//kernoid//kernoid-client//EN") else { return Vec::new() };
    let found = expand::expand(&calendar, zone, Some(window), INSTANCES).instances;
    let keys = jscalendar::recurrence_keys(&calendar, &found);
    let begun = found.iter().zip(keys).filter(|(found, _)| found.start >= window.0 && found.start < window.1);
    begun
        .filter_map(|(_, key)| key)
        .filter_map(|key| read(instance(series, id, &key), &instance_id(id, &key), list))
        .collect()
}

/// The tasks of an encrypted list, a recurring one once; `None` while they cannot be read here: the account's key is
/// locked, or nobody gave it the list's.
pub async fn tasks(client: &Client, e2e: &mut E2e, list: &TaskList) -> Result<Option<Vec<Task>>> {
    let Some((_, entries)) = e2e.sealed_entries(client, of(list), None).await? else { return Ok(None) };
    Ok(Some(entries.into_iter().filter_map(|(id, object)| read(object, &id, list)).collect()))
}

/// One task of an encrypted list, or one instance of a recurring one; `None` if it is gone, or cannot be read here.
pub async fn task(client: &Client, e2e: &mut E2e, list: &TaskList, id: &str) -> Result<Option<Task>> {
    let (entry, key) = parts(id);
    let Some((_, entries)) = e2e.sealed_entries(client, of(list), Some(entry)).await? else { return Ok(None) };
    let Some((_, object)) = entries.into_iter().find(|(found, _)| found == entry) else { return Ok(None) };
    Ok(match key {
        Some(key) => read(instance(&object, entry, &key), id, list),
        None => read(object, id, list),
    })
}

/// The tasks of an encrypted list as someone at `now` wants to see them, of a task that repeats the instances that count
/// – as [`super::current`] tells them of other lists; `None` while they cannot be read here.
pub async fn current(
    client: &Client,
    e2e: &mut E2e,
    list: &TaskList,
    now: &ZonedDateTime,
) -> Result<Option<Vec<Task>>> {
    let Some((_, entries)) = e2e.sealed_entries(client, of(list), None).await? else { return Ok(None) };
    let tomorrow = now.date().tomorrow().map_err(time_error)?.at(0, 0, 0, 0);
    let day = |days: i64| -> Result<Timestamp> {
        let day = tomorrow.checked_add(Span::new().days(days)).map_err(time_error)?;
        Ok(time::to_timestamp(now.time_zone(), day))
    };
    let (from, tomorrow, until) = (day(-YEAR)?, day(0)?, day(YEAR)?);
    let mut out = Vec::new();
    for (id, object) in entries {
        let Some(whole) = read(object.clone(), &id, list) else { continue };
        if whole.recurrence_rule.is_none() || whole.is_closed() {
            out.push(whole);
            continue;
        }
        let within = |from, until| instances(&object, &id, list, (from, until), now.time_zone());
        let came = within(from, tomorrow).pop().filter(|task| !task.is_closed());
        let open = came.or_else(|| within(tomorrow, until).into_iter().find(|task| !task.is_closed()));
        let done = whole.last_closed().and_then(|last| {
            let key = parts(&last).1?;
            read(instance(&object, &id, &key), &last, list)
        });
        if open.is_none() && done.is_none() {
            out.push(Task { progress: Some("completed".into()), ..whole });
        } else {
            out.extend(open.into_iter().chain(done));
        }
    }
    Ok(Some(out))
}

/// Makes a task in an encrypted list from its properties; its id.
pub async fn create(client: &Client, e2e: &mut E2e, list: &TaskList, properties: Object) -> Result<String> {
    let mut task = Object::new();
    task.insert("@type".into(), json!("Task"));
    task.insert("uid".into(), json!(random_uuid()));
    task.insert("created".into(), now());
    task.insert("updated".into(), now());
    task.extend(properties);
    e2e.put_sealed(client, of(list), None, &task, None).await
}

/// Changes a task of an encrypted list, or one instance of a recurring one, by a patch (RFC 8620, 5.3).
pub async fn update(client: &Client, e2e: &mut E2e, list: &TaskList, id: &str, patch: &Value) -> Result<()> {
    let patch = patch.as_object().ok_or_else(|| Error::E2e("a patch is an object".into()))?;
    let (entry, key) = parts(id);
    let change = |task: &mut Object| match &key {
        Some(key) => set_override(task, key, patch),
        None => jmap::patch(task, patch)
            .map_err(|error| Error::Set { kind: "invalidPatch".into(), description: Some(error.to_string()) }),
    };
    change_entry(client, e2e, list, entry, change).await
}

/// Adds to what one instance has of its own.
fn set_override(task: &mut Object, key: &str, patch: &Object) -> Result<()> {
    let overrides = task.entry("recurrenceOverrides").or_insert_with(|| json!({}));
    let overrides = overrides.as_object_mut().ok_or_else(|| Error::Protocol("recurrenceOverrides".into()))?;
    match overrides.get_mut(key).and_then(Value::as_object_mut) {
        Some(own) => own.extend(patch.clone()),
        None => drop(overrides.insert(key.to_owned(), json!(patch))),
    }
    Ok(())
}

async fn change_entry(
    client: &Client,
    e2e: &mut E2e,
    list: &TaskList,
    id: &str,
    change: impl Fn(&mut Object) -> Result<()>,
) -> Result<()> {
    let change = |task: &mut Object| {
        change(task)?;
        // The server's to say, and no part of what is encrypted.
        task.retain(|name, _| name != "id" && name != "taskListIds");
        task.insert("updated".into(), now());
        Ok(())
    };
    e2e.change_sealed(client, of(list), id, change).await
}

/// Ticks tasks of an encrypted list off, or takes that back; with the id of an instance only this one.
pub async fn complete_all(client: &Client, e2e: &mut E2e, list: &TaskList, ids: &[String], done: bool) -> Result<()> {
    let patch = json!({ "progress": if done { "completed" } else { "needs-action" } });
    for id in ids {
        update(client, e2e, list, id, &patch).await?;
    }
    Ok(())
}

/// Removes tasks of an encrypted list, or leaves instances out.
pub async fn destroy_all(client: &Client, e2e: &mut E2e, list: &TaskList, ids: &[String]) -> Result<()> {
    let mut whole = Vec::new();
    for id in ids {
        let (entry, Some(key)) = parts(id) else {
            whole.push(id.clone());
            continue;
        };
        let leave_out = |task: &mut Object| {
            let overrides = task.entry("recurrenceOverrides").or_insert_with(|| json!({}));
            overrides[key.as_str()] = json!({ "excluded": true });
            Ok(())
        };
        change_entry(client, e2e, list, entry, leave_out).await?;
    }
    if whole.is_empty() { Ok(()) } else { sealed::destroy(client, of(list), &whole).await }
}

/// How many tasks an encrypted list has, also one that cannot be read here.
pub async fn count(client: &Client, list: &TaskList) -> Result<usize> {
    sealed::count(client, of(list)).await
}

/// Makes an encrypted task list among the user's own, for the account's key alone; its id.
pub async fn create_list(client: &Client, e2e: &mut E2e, name: &str, color: Option<&str>) -> Result<String> {
    let account = client.primary(TASKS)?;
    let mut list = Object::new();
    list.insert("name".into(), json!(name));
    if let Some(color) = color {
        list.insert("color".into(), json!(color));
    }
    e2e.create_sealed(client, TASKS, "TaskList", &account, list).await
}
