// SPDX-License-Identifier: MIT
//! Task lists in spaces: [`crate::tasks`], on [`Collections`].

use jiff::{Span, ZonedDateTime, civil::DateTime, tz::TimeZone};
use kernoid_spaces::{collections as kept, streams::Streams};
use serde_json::{Map, Value, json};

use super::{Collections, Kind, Opened, Properties, space_of, stream_of, typed};
use crate::tasks::{Task, TaskList, TaskListRights, YEAR, that_count, time_error};
use crate::{Error, Result};

pub(super) fn task_of(object: Map<String, Value>, account: &str, list: &str) -> Option<Task> {
    let mut task: Task = typed(object, Kind::Task, "taskListIds", list)?;
    account.clone_into(&mut task.account);
    Some(task)
}

/// The collections of every space that take tasks.
pub async fn lists(collections: &Collections) -> Result<Vec<TaskList>> {
    let found = collections.list(Kind::Task).await?.into_iter();
    Ok(found
        .map(|(account, collection)| TaskList {
            id: collection.stream.to_string(),
            name: collection.properties.name,
            color: collection.properties.color,
            is_default: false,
            // Nobody sets off reminders in a space; its contents are open to every device of it.
            is_subscribed: false,
            collection_key: None,
            my_rights: TaskListRights {
                may_read_items: true,
                may_write: collection.writable,
                may_delete: collection.removable,
                may_share: false,
            },
            account,
            shared: None,
        })
        .collect())
}

/// The tasks of a list, a recurring one once.
pub async fn tasks(collections: &Collections, list: &TaskList) -> Result<Vec<Task>> {
    let contents = collections.contents(&list.account, &list.id).await?;
    Ok(contents.items().filter_map(|item| task_of(item.object.clone(), &list.account, &list.id)).collect())
}

/// The tasks of a list as someone at `now` wants to see them: like [`tasks`], but of a task that repeats the instances
/// that count ([`crate::tasks::current`]).
pub async fn current(collections: &Collections, list: &TaskList, now: &ZonedDateTime) -> Result<Vec<Task>> {
    let zone = now.time_zone().clone();
    let tomorrow = now.date().tomorrow().map_err(time_error)?.at(0, 0, 0, 0);
    let day = |days: i64| {
        let day = tomorrow.checked_add(Span::new().days(days)).map_err(time_error)?;
        Ok::<_, Error>(kernoid_pim::time::to_timestamp(&zone, day))
    };
    let (from, tomorrow, until) = (day(-YEAR)?, day(0)?, day(YEAR)?);
    let contents = collections.contents(&list.account, &list.id).await?;
    let one = |object| task_of(object, &list.account, &list.id);
    let mut out = Vec::new();
    for task in contents.items().filter_map(|item| one(item.object.clone())) {
        if task.recurrence_rule.is_none() || task.is_closed() {
            out.push(task);
            continue;
        }
        let came = contents.between_of(&task.id, from, tomorrow, &zone).pop().and_then(one);
        let mut next = contents.between_of(&task.id, tomorrow, until, &zone).into_iter().filter_map(one);
        let next = next.find(|task| !task.is_closed());
        let done = task.last_closed().and_then(|id| contents.object(&id)).and_then(one);
        out.extend(that_count(&task, came, next, done));
    }
    Ok(out)
}

/// One task, or one instance of a recurring one; none if it is gone.
pub async fn task(collections: &Collections, account: &str, id: &str) -> Result<Option<Task>> {
    let Some(opened) = collections.open(account, id).await? else { return Ok(None) };
    if !id.contains('_') {
        return Ok(opened.task());
    }
    let list = opened.collection();
    let instance = collections.contents(account, &list).await?.object(id);
    Ok(instance.and_then(|object| task_of(object, account, &list)))
}

/// The tasks of a list that are due – or, without a due time, start – between `after` and `before`, local times in
/// `time_zone`; of a recurring task its instances.
pub async fn between(
    collections: &Collections,
    list: &TaskList,
    after: DateTime,
    before: DateTime,
    time_zone: &str,
) -> Result<Vec<Task>> {
    let zone = kernoid_pim::tz::iana(time_zone);
    let zone: TimeZone = zone.ok_or_else(|| Error::E2e(format!("no such time zone: {time_zone}")))?;
    let at = |time| kernoid_pim::time::to_timestamp(&zone, time);
    let (after, before) = (at(after), at(before));
    let (space, stream) = (space_of(&list.account)?, stream_of(&list.id)?);
    let found = collections
        .with(move |streams| Ok(kept::read(streams, &space, &stream)?.between(after, before, &zone)))
        .await?;
    let mut tasks: Vec<Task> =
        found.into_iter().filter_map(|object| task_of(object, &list.account, &list.id)).collect();
    tasks.sort_by(|a, b| a.due.cmp(&b.due));
    Ok(tasks)
}

/// Makes a task in a list from its properties (`title`, `due`, `timeZone`, `relatedTo` …); its id.
pub async fn create(collections: &Collections, list: &TaskList, mut task: Map<String, Value>) -> Result<String> {
    task.entry("@type").or_insert(json!("Task"));
    collections.create(&list.account, &list.id, task).await
}

fn patch_of(patch: Value) -> Result<Map<String, Value>> {
    match patch {
        Value::Object(patch) => Ok(patch),
        _ => Err(Error::E2e("a patch is an object".into())),
    }
}

/// Changes a task as it is now, or one instance of a recurring one, by a patch (RFC 8620, 5.3).
pub async fn update(collections: &Collections, account: &str, id: &str, patch: Value) -> Result<()> {
    collections.patch(account, id, patch_of(patch)?, None).await
}

/// Changes a task from how it was opened: what others changed since stays.
pub async fn update_opened(collections: &Collections, opened: &Opened, patch: Value) -> Result<()> {
    collections.change(opened, patch_of(patch)?).await
}

/// Moves tasks of one space – recurring ones as wholes – to another list, also one of another space: there they are made
/// as they show, and only then those that were go. What is no longer in `account` is passed over, so that a move that
/// failed on the way can be made again. Their ids change – an id is of a task in a list –, their uids stay.
pub async fn move_to(collections: &Collections, account: &str, ids: &[String], list: &TaskList) -> Result<()> {
    let (from, space, stream, ids) = (space_of(account)?, space_of(&list.account)?, stream_of(&list.id)?, ids.to_vec());
    collections.with(move |streams| kept::move_all(streams, &from, &ids, (&space, &stream))).await
}

/// Makes a task list for everyone in a space; its id. For one that is this person's alone, [`Collections::make`].
pub async fn create_list(collections: &Collections, account: &str, name: &str, color: Option<&str>) -> Result<String> {
    let color = color.map(str::to_owned);
    let list = Properties { name: name.to_owned(), color, takes: [Kind::Task].into(), ..Default::default() };
    collections.make(account, &list, false).await
}

/// Changes a list by a patch of its `name`, `color`, `description` and `timeZone`, for everyone. Anything else is refused:
/// a space knows no default alerts and no order of one's own.
pub async fn update_list(collections: &Collections, list: &TaskList, patch: Value) -> Result<()> {
    let (space, stream, patch) = (space_of(&list.account)?, stream_of(&list.id)?, patch_of(patch)?);
    let invalid = |what: &str| Error::Set { kind: "invalidProperties".into(), description: Some(what.to_owned()) };
    let mut set = Vec::new();
    for (key, value) in patch {
        let text = match value {
            Value::Null if key != "name" => None,
            Value::String(text) => Some(text),
            _ => return Err(invalid(&key)),
        };
        if !["name", "color", "description", "timeZone"].contains(&key.as_str()) {
            return Err(invalid(&key));
        }
        set.push((key, text));
    }
    let change = move |streams: &mut Streams| {
        let mut properties = kept::read(streams, &space, &stream)?.properties;
        for (key, text) in set {
            match key.as_str() {
                "name" => properties.name = text.unwrap_or_default(),
                "color" => properties.color = text,
                "description" => properties.description = text,
                _ => properties.time_zone = text,
            }
        }
        kept::set_properties(streams, &space, &stream, &properties)
    };
    collections.with(change).await
}

/// Removes a list, for everyone. With tasks in it that is refused (`taskListHasTask`) unless `with_tasks` lets them go too;
/// one that holds events as well is refused either way ([`Collections::remove`]).
pub async fn destroy_list(collections: &Collections, list: &TaskList, with_tasks: bool) -> Result<()> {
    let (space, stream) = (space_of(&list.account)?, stream_of(&list.id)?);
    let refused = move |streams: &mut Streams| {
        let contents = kept::read(streams, &space, &stream)?;
        let kinds: Vec<_> = contents.items().map(|item| Kind::of(&item.object)).collect();
        let refused = match kinds.iter().any(|kind| *kind != Some(Kind::Task)) {
            true => Some("it holds events too"),
            false => (!with_tasks && !kinds.is_empty()).then_some("it holds tasks"),
        };
        if refused.is_none() {
            kept::remove_collection(streams, &space, &stream)?;
        }
        Ok(refused)
    };
    match collections.with(refused).await? {
        None => Ok(()),
        Some(why) => Err(Error::Set { kind: "taskListHasTask".into(), description: Some(why.into()) }),
    }
}

/// Ticks a task off, or takes that back. With the id of an instance only this one: the series goes on.
pub async fn complete(collections: &Collections, account: &str, id: &str, done: bool) -> Result<()> {
    complete_all(collections, account, &[id.to_owned()], done).await
}

/// Ticks tasks of one space off at once – one with its subtasks –, or takes that back.
pub async fn complete_all(collections: &Collections, account: &str, ids: &[String], done: bool) -> Result<()> {
    let (space, ids) = (space_of(account)?, ids.to_vec());
    let patch = patch_of(json!({ "progress": if done { "completed" } else { "needs-action" } }))?;
    collections.with(move |streams| kept::patch_all(streams, &space, &ids, &patch)).await
}

/// Tasks – every property –, for writing them to a file or making them on a server. What is gone is passed over.
pub async fn raw_tasks(collections: &Collections, account: &str, ids: &[String]) -> Result<Vec<Map<String, Value>>> {
    let mut out = Vec::new();
    for id in ids {
        out.extend(collections.open(account, id).await?.map(|opened| opened.raw()));
    }
    Ok(out)
}

/// Makes the tasks read from a file or a server in `list`; how many were made, and why the others were not.
pub async fn import(
    collections: &Collections,
    list: &TaskList,
    tasks: Vec<Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    collections.import(&list.account, &list.id, tasks).await
}

/// Removes a task, or leaves one instance out.
pub async fn destroy(collections: &Collections, account: &str, id: &str) -> Result<()> {
    destroy_all(collections, account, &[id.to_owned()]).await
}

/// Removes tasks of one space at once.
pub async fn destroy_all(collections: &Collections, account: &str, ids: &[String]) -> Result<()> {
    collections.destroy(account, ids).await
}
