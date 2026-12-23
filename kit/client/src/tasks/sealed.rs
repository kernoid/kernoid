// SPDX-License-Identifier: MIT
//! The tasks of encrypted lists (KPR 0004, 17; KPR 0006, 7): entries only the members read, each with its key unlocked.
//! What the server does for other lists – telling instances, changing a part – is done here. The server reminds of
//! nothing in them, and they are not shown over CalDAV. The web app writes the same (`web/app/src/tasks/sealed.ts`): a
//! JSCalendar `Task` without `id` and `taskListIds`, which are the server's to say.

use jiff::{Span, Timestamp, ZonedDateTime};
use kernoid_pim::{jmap, task as pim};
use serde_json::{Map, Value, json};

use super::{Task, TaskList, YEAR, that_count, time_error};
use crate::{
    Client, Error, Result, TASKS,
    e2e::{Collection, E2e, Object, SealedEntry, Shut, random_uuid},
    instances,
};

fn of(list: &TaskList) -> Collection<'_> {
    Collection { capability: TASKS, account: &list.account, id: &list.id }
}

/// The time now, as `updated` says it.
fn stamp() -> Value {
    json!(format!("{:.0}", Timestamp::now()))
}

/// Why an encrypted list cannot be read here; none if it can.
pub async fn shut(client: &Client, e2e: &mut E2e, list: &TaskList) -> Result<Option<Shut>> {
    e2e.shut(client, of(list)).await
}

fn read(list: &TaskList, object: Object) -> Result<Task> {
    let mut task: Task =
        serde_json::from_value(Value::Object(object)).map_err(|error| Error::Protocol(error.to_string()))?;
    task.task_list_ids = [(list.id.clone(), true)].into();
    list.account.clone_into(&mut task.account);
    Ok(task)
}

/// The tasks of an encrypted list, a recurring one once, or why they cannot be read here.
pub async fn tasks(client: &Client, e2e: &mut E2e, list: &TaskList) -> Result<std::result::Result<Vec<Task>, Shut>> {
    let entries = e2e.sealed_entries(client, of(list)).await?;
    Ok(entries.map(|entries| {
        entries.into_iter().filter_map(|entry| read(list, instances::object(&entry.id, entry.value)).ok()).collect()
    }))
}

/// The tasks of an encrypted list as [`tasks::current`](super::current) shows those of others, or why they cannot be
/// read here. A task whose repetition is not understood is shown as a whole.
pub async fn current(
    client: &Client,
    e2e: &mut E2e,
    list: &TaskList,
    now: &ZonedDateTime,
) -> Result<std::result::Result<Vec<Task>, Shut>> {
    let entries = match e2e.sealed_entries(client, of(list)).await? {
        Ok(entries) => entries,
        Err(shut) => return Ok(Err(shut)),
    };
    let mut out = Vec::new();
    for entry in entries {
        // What another program wrote and nobody can make sense of does not hide the rest.
        out.extend(shown(list, entry, now).unwrap_or_default());
    }
    Ok(Ok(out))
}

fn shown(list: &TaskList, entry: SealedEntry, now: &ZonedDateTime) -> Result<Vec<Task>> {
    let object = instances::object(&entry.id, entry.value);
    let whole = read(list, object.clone())?;
    if whole.recurrence_rule.is_none() || whole.is_closed() {
        return Ok(vec![whole]);
    }
    let zone = now.time_zone();
    let tomorrow = now.date().tomorrow().map_err(time_error)?;
    let day = |days: i64| -> Result<Timestamp> {
        let day = tomorrow.checked_add(Span::new().days(days)).map_err(time_error)?;
        Ok(zone.to_zoned_datetime(day.at(0, 0, 0, 0)).map_err(time_error)?.timestamp())
    };
    let (from, tomorrow, until) = (day(-YEAR)?, day(0)?.as_second(), day(YEAR)?);
    let Some(found) = instances::between(&object, from, until, zone) else { return Ok(vec![whole]) };
    let mut found: Vec<(i64, Task)> = found
        .into_iter()
        .filter_map(|one| {
            let (start, due) = pim::instants(&one, zone);
            Some((start.or(due)?, read(list, one).ok()?))
        })
        .collect();
    found.sort_by_key(|(at, _)| *at);
    let done = whole.last_closed().and_then(|id| instances::parts(&id).1);
    let done = done.and_then(|key| instances::instance(&object, &key)).map(|one| read(list, one)).transpose()?;
    let came = found.iter().rfind(|(at, _)| *at < tomorrow).map(|(_, task)| task.clone());
    let next = found.into_iter().find(|(at, task)| *at >= tomorrow && !task.is_closed()).map(|(_, task)| task);
    Ok(that_count(&whole, came, next, done))
}

/// One task of an encrypted list, or one instance of a recurring one; none if it is gone.
pub async fn task(client: &Client, e2e: &mut E2e, list: &TaskList, id: &str) -> Result<Option<Task>> {
    let (whole, key) = instances::parts(id);
    let Some(value) = e2e.sealed_entry(client, of(list), whole).await? else { return Ok(None) };
    let object = instances::object(whole, value);
    let object = match key {
        Some(key) => instances::instance(&object, &key),
        None => Some(object),
    };
    object.map(|object| read(list, object)).transpose()
}

/// How many tasks an encrypted list has, also of one that cannot be read here.
pub async fn count(client: &Client, list: &TaskList) -> Result<usize> {
    E2e::count_sealed(client, of(list)).await
}

/// Makes a task in an encrypted list from its properties; its id.
pub async fn create(client: &Client, e2e: &mut E2e, list: &TaskList, task: Map<String, Value>) -> Result<String> {
    let now = stamp();
    let mut value = Object::new();
    value.insert("@type".into(), json!("Task"));
    value.insert("uid".into(), json!(random_uuid()));
    value.insert("created".into(), now.clone());
    value.insert("updated".into(), now);
    value.extend(task.into_iter().filter(|(name, value)| !value.is_null() && !is_the_servers(name)));
    e2e.add_sealed(client, of(list), &value).await
}

/// What of a task is not in its entry: the server says it, or it follows from the entry.
fn is_the_servers(name: &str) -> bool {
    matches!(name, "id" | "taskListIds" | "baseTaskId" | "recurrenceId")
}

/// Changes a task, or one instance of a recurring one, by a patch (RFC 8620, 5.3).
pub async fn update(
    client: &Client,
    e2e: &mut E2e,
    list: &TaskList,
    id: &str,
    patch: &Map<String, Value>,
) -> Result<()> {
    let (whole, key) = instances::parts(id);
    e2e.change_sealed(client, of(list), whole, |value| change(value, key.as_deref(), Some(patch))).await
}

/// Changes what an entry says of the task or of its instance at `key`; without a patch, that instance is left out.
fn change(value: &mut Object, key: Option<&str>, patch: Option<&Map<String, Value>>) -> Result<()> {
    match (key, patch) {
        (Some(key), patch) => {
            let all = value.entry("recurrenceOverrides").or_insert_with(|| json!({}));
            if all.is_null() {
                *all = json!({});
            }
            let all = all.as_object_mut().ok_or_else(|| Error::Protocol("the series cannot be read".into()))?;
            match patch {
                Some(patch) => {
                    let one = all.entry(key).or_insert_with(|| json!({}));
                    match one.as_object_mut() {
                        Some(one) => one.extend(patch.clone()),
                        None => *one = Value::Object(patch.clone()),
                    }
                }
                None => {
                    all.insert(key.to_owned(), json!({ "excluded": true }));
                }
            }
        }
        (None, Some(patch)) => {
            jmap::patch(value, patch).map_err(|error| Error::Protocol(error.to_string()))?;
        }
        (None, None) => {}
    }
    value.retain(|name, _| !is_the_servers(name));
    value.insert("updated".into(), stamp());
    Ok(())
}

/// Ticks tasks off – one with its subtasks –, or takes that back.
pub async fn complete_all(client: &Client, e2e: &mut E2e, list: &TaskList, ids: &[String], done: bool) -> Result<()> {
    let progress = if done { "completed" } else { "needs-action" };
    let patch: Map<String, Value> = [("progress".to_owned(), json!(progress))].into_iter().collect();
    for id in ids {
        update(client, e2e, list, id, &patch).await?;
    }
    Ok(())
}

/// Removes tasks; with the id of an instance that one is left out.
pub async fn destroy_all(client: &Client, e2e: &mut E2e, list: &TaskList, ids: &[String]) -> Result<()> {
    let mut wholes = Vec::new();
    for id in ids {
        match instances::parts(id) {
            (whole, Some(key)) => {
                e2e.change_sealed(client, of(list), whole, |value| change(value, Some(&key), None)).await?;
            }
            (whole, None) => wholes.push(whole.to_owned()),
        }
    }
    if wholes.is_empty() {
        return Ok(());
    }
    E2e::remove_sealed(client, of(list), &wholes).await
}

/// Makes an encrypted task list among the user's own, for which the account's key has to be unlocked; its id.
pub async fn create_list(client: &Client, e2e: &mut E2e, name: &str, color: Option<&str>) -> Result<String> {
    let mut list = Map::new();
    list.insert("name".into(), json!(name));
    if let Some(color) = color {
        list.insert("color".into(), json!(color));
    }
    e2e.create_sealed(client, TASKS, "TaskList", list).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(value: Value) -> SealedEntry {
        let Value::Object(value) = value else { panic!() };
        SealedEntry { id: "s".into(), value }
    }

    fn told(value: Value) -> Vec<(String, bool)> {
        let list = TaskList { id: "l".into(), account: "a".into(), ..TaskList::default() };
        let berlin = jiff::tz::TimeZone::get("Europe/Berlin").unwrap();
        let now = ZonedDateTime::new("2026-11-05T14:00:00Z".parse().unwrap(), berlin);
        let shown = shown(&list, entry(value), &now).unwrap();
        shown.into_iter().map(|task| (task.id.clone(), task.is_closed())).collect()
    }

    fn series(more: Value) -> Value {
        let mut series = json!({
            "@type": "Task", "uid": "u", "title": "Water", "showWithoutTime": true, "start": "2026-11-02T00:00:00",
            "due": "2026-11-02T00:00:00", "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily" },
        });
        series.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        series
    }

    // What the web app shows of the same (`web/app/test/sealedTasks.test.ts`).
    #[test]
    fn the_newest_instance_until_it_is_done_then_the_next() {
        let one = |day: &str, closed: bool| (format!("s_202611{day}T000000"), closed);
        assert_eq!(told(series(json!({}))), [one("05", false)]);
        let done = json!({ "recurrenceOverrides": { "2026-11-05T00:00:00": { "progress": "completed" } } });
        assert_eq!(told(series(done)), [one("06", false), one("05", true)]);
        // A later one done ahead: today's was skipped, and is not asked for again.
        let ahead = json!({ "recurrenceOverrides": { "2026-11-07T00:00:00": { "progress": "completed" } } });
        assert_eq!(told(series(ahead)), [one("06", false), one("07", true)]);
        let until = json!({ "@type": "RecurrenceRule", "frequency": "daily", "until": "2026-11-03T00:00:00" });
        assert_eq!(told(series(json!({ "recurrenceRule": until }))), [one("03", false)]);
        let over = json!({
            "recurrenceRule": until, "recurrenceOverrides": { "2026-11-03T00:00:00": { "progress": "completed" } },
        });
        assert_eq!(told(series(over)), [one("03", true)]);
        let left_out = json!({ "recurrenceOverrides": { "2026-11-05T00:00:00": { "excluded": true } } });
        assert_eq!(told(series(left_out)), [one("04", false)]);
        assert_eq!(told(json!({ "title": "Once" })), [("s".to_owned(), false)]);
    }

    #[test]
    fn a_change_is_written_as_the_web_app_writes_it() {
        let Value::Object(mut value) = series(json!({ "description": "x", "id": "s" })) else { panic!() };
        let patch = |value: Value| value.as_object().unwrap().clone();
        let at = "2026-11-05T00:00:00";
        change(&mut value, Some(at), Some(&patch(json!({ "title": "Twice", "description": null })))).unwrap();
        change(&mut value, Some(at), Some(&patch(json!({ "progress": "completed" })))).unwrap();
        let one = json!({ "title": "Twice", "description": null, "progress": "completed" });
        assert_eq!(value["recurrenceOverrides"][at], one);
        change(&mut value, Some(at), None).unwrap();
        assert_eq!(value["recurrenceOverrides"][at], json!({ "excluded": true }));
        change(&mut value, None, Some(&patch(json!({ "description": null, "priority": 1 })))).unwrap();
        assert!(!value.contains_key("description") && !value.contains_key("id"));
        assert!(value["priority"] == 1 && value["updated"].as_str().unwrap().ends_with('Z'));
    }
}
