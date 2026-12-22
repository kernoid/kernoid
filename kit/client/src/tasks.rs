// SPDX-License-Identifier: MIT
//! Tasks over JMAP (KPR 0004, 10 to 21): the task lists of every account the user reaches, their tasks as JSCalendar –
//! a task that repeats by its instances –, tasks made, changed, ticked off and removed. Not here: alerts, sharing and
//! notifications; [`Client::call`] reaches them.

use std::collections::BTreeMap;

use jiff::civil::DateTime;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{Client, Error, Result, TASKS};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskList {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    /// Where a new task goes when nothing else says so.
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub my_rights: TaskListRights,
    /// The account it belongs to (not from the server).
    #[serde(skip)]
    pub account: String,
    /// The name of the account, for lists shared with the user (not from the server).
    #[serde(skip)]
    pub shared: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TaskListRights {
    pub may_read_items: bool,
    pub may_write: bool,
    pub may_share: bool,
    pub may_delete: bool,
}

/// A task, or one instance of a recurring one.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub id: String,
    /// The same in every program and protocol; relations name it.
    #[serde(default)]
    pub uid: String,
    /// For an instance: the task it is of. Its own id takes changes that are for this instance alone.
    #[serde(default)]
    pub base_task_id: Option<String>,
    #[serde(default)]
    pub task_list_ids: BTreeMap<String, bool>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Local times in `time_zone`; without one, floating.
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub due: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub show_without_time: bool,
    /// `needs-action`, `in-process`, `completed`, `failed` or `cancelled`; none is `needs-action`.
    #[serde(default)]
    pub progress: Option<String>,
    #[serde(default)]
    pub percent_complete: Option<u8>,
    #[serde(default)]
    pub keywords: Option<BTreeMap<String, bool>>,
    #[serde(default)]
    pub recurrence_rule: Option<Value>,
    #[serde(default)]
    pub related_to: Option<BTreeMap<String, Relation>>,
    #[serde(skip)]
    pub account: String,
}

/// What another object is to a task: the types of RFC 9253 in lower case, and the time between the two.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Relation {
    #[serde(default)]
    pub relation: BTreeMap<String, bool>,
    #[serde(default)]
    pub gap: Option<String>,
}

impl Task {
    /// Whether nothing is left to do: completed, failed or cancelled.
    pub fn is_closed(&self) -> bool {
        matches!(self.progress.as_deref(), Some("completed" | "failed" | "cancelled"))
    }

    /// The uid of the task this one is a part of.
    pub fn parent(&self) -> Option<&str> {
        let related = self.related_to.as_ref()?;
        related.iter().find(|(_, to)| to.relation.contains_key("parent")).map(|(uid, _)| uid.as_str())
    }
}

/// The user's task lists and those shared with them.
pub async fn lists(client: &Client) -> Result<Vec<TaskList>> {
    let mut out = Vec::new();
    for (id, account) in client.session.accounts_with(TASKS) {
        let mut result = client.call(&[TASKS], "TaskList/get", json!({ "accountId": id })).await?;
        for mut list in parse::<TaskList>(result["list"].take())? {
            list.account = id.to_owned();
            list.shared = (!account.is_personal).then(|| account.name.clone());
            out.push(list);
        }
    }
    Ok(out)
}

/// The tasks of a list, a recurring one once.
pub async fn tasks(client: &Client, list: &TaskList) -> Result<Vec<Task>> {
    let query = json!({ "accountId": list.account, "filter": { "inTaskList": list.id } });
    find(client, list, query).await
}

/// The tasks of a list that are due – or, without a due time, start – between `after` and `before`, local times in
/// `time_zone`; of a recurring task its instances.
pub async fn between(
    client: &Client,
    list: &TaskList,
    after: DateTime,
    before: DateTime,
    time_zone: &str,
) -> Result<Vec<Task>> {
    let query = json!({
        "accountId": list.account, "expandRecurrences": true, "timeZone": time_zone,
        "filter": { "inTaskList": list.id, "after": local(after), "before": local(before) },
        "sort": [{ "property": "due" }],
    });
    find(client, list, query).await
}

async fn find(client: &Client, list: &TaskList, query: Value) -> Result<Vec<Task>> {
    let found = client.find(&[TASKS], "Task", query, json!({ "accountId": list.account })).await?;
    let mut tasks = parse::<Task>(json!(found))?;
    for task in &mut tasks {
        list.account.clone_into(&mut task.account);
    }
    Ok(tasks)
}

fn parse<T: serde::de::DeserializeOwned>(list: Value) -> Result<Vec<T>> {
    serde_json::from_value(list).map_err(|error| Error::Protocol(error.to_string()))
}

/// A date and time as JSCalendar writes it: `2027-01-08T18:00:00`.
pub fn local(time: DateTime) -> String {
    time.strftime("%Y-%m-%dT%H:%M:%S").to_string()
}

/// Makes a task in a list from its properties (`title`, `due`, `timeZone`, `relatedTo` …); its id.
pub async fn create(client: &Client, list: &TaskList, mut task: Map<String, Value>) -> Result<String> {
    task.insert("taskListIds".into(), json!({ list.id.as_str(): true }));
    let change = json!({ "create": { "t": task } });
    let result = client.set(&[TASKS], "Task", &list.account, change, json!({})).await?;
    result
        .pointer("/created/t/id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Error::Protocol("the task has no id".into()))
}

/// Changes a task, or one instance of a recurring one, by a patch (RFC 8620, 5.3).
pub async fn update(client: &Client, account: &str, id: &str, patch: Value) -> Result<()> {
    client.set(&[TASKS], "Task", account, json!({ "update": { id: patch } }), json!({})).await?;
    Ok(())
}

/// Ticks a task off, or takes that back. With the id of an instance only this one: the series goes on.
pub async fn complete(client: &Client, account: &str, id: &str, done: bool) -> Result<()> {
    update(client, account, id, json!({ "progress": if done { "completed" } else { "needs-action" } })).await
}

/// Removes a task, or leaves one instance out.
pub async fn destroy(client: &Client, account: &str, id: &str) -> Result<()> {
    client.set(&[TASKS], "Task", account, json!({ "destroy": [id] }), json!({})).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_is_read() {
        let task: Task = serde_json::from_value(json!({
            "id": "t", "uid": "u", "title": "Pack", "progress": "completed",
            "relatedTo": { "a": { "relation": { "depends-on": true } }, "b": { "relation": { "parent": true } } },
        }))
        .unwrap();
        assert!(task.is_closed());
        assert_eq!(task.parent(), Some("b"));
        let bare: Task = serde_json::from_value(json!({ "id": "t" })).unwrap();
        assert!(!bare.is_closed() && bare.parent().is_none());
        assert_eq!(local("2027-01-08T18:00".parse().unwrap()), "2027-01-08T18:00:00");
    }
}
