// SPDX-License-Identifier: MIT
//! Task lists in spaces: [`crate::tasks`], on [`Collections`].

use jiff::{civil::DateTime, tz::TimeZone};
use kernoid_spaces::collections as kept;
use serde_json::{Map, Value, json};

use super::{Collections, Kind, Opened, space_of, stream_of, typed};
use crate::tasks::{Task, TaskList, TaskListRights};
use crate::{Error, Result};

pub(super) fn task_of(object: Map<String, Value>, account: &str, list: &str) -> Option<Task> {
    let mut task: Task = typed(object, Kind::Task, "taskListIds", list)?;
    account.clone_into(&mut task.account);
    Some(task)
}

/// The collections of every space that take tasks. Whether one may be removed is the space's permission `purge`.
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
            my_rights: TaskListRights { may_read_items: true, may_write: collection.writable, ..Default::default() },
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

/// Ticks a task off, or takes that back. With the id of an instance only this one: the series goes on.
pub async fn complete(collections: &Collections, account: &str, id: &str, done: bool) -> Result<()> {
    update(collections, account, id, json!({ "progress": if done { "completed" } else { "needs-action" } })).await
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
    collections.destroy(account, id).await
}
