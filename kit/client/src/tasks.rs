// SPDX-License-Identifier: MIT
//! Tasks over JMAP (KPR 0004, 10 to 21): the task lists of every account the user reaches, made, renamed and removed;
//! their tasks as JSCalendar – a task that repeats by its instances –, made, changed, ticked off, moved and removed; a
//! task as a person writes it ([`TaskForm`]). The tasks of encrypted lists ([`TaskList::is_encrypted`]) are
//! [`sealed`]'s. Not here: sharing and notifications of changes, which [`Client::call`] reaches.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Span, Timestamp, ZonedDateTime, civil::DateTime, tz::TimeZone};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    Client, Error, Result, TASKS, attachments,
    calendars::{format_duration, make_all, parse_duration},
    ids_of,
    instances::{Following, following},
};

pub mod sealed;

/// A task list. The functions here take its `id` and `account` from it and nothing else.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskList {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    /// Where a new task goes when nothing else says so.
    #[serde(default)]
    pub is_default: bool,
    /// Reminders the user has set in it come – of a list shared with them only when they subscribe.
    #[serde(default)]
    pub is_subscribed: bool,
    #[serde(default)]
    pub my_rights: TaskListRights,
    /// The public key of an encrypted list (KPR 0006, 7), whose tasks `Task/get` does not tell ([`sealed`]).
    #[serde(rename = "kernoid:collectionKey", default)]
    pub collection_key: Option<String>,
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

impl TaskList {
    /// Whether the server holds the list's tasks end-to-end encrypted: [`tasks`] finds none in it, whatever it holds,
    /// and [`sealed`] reads them.
    pub fn is_encrypted(&self) -> bool {
        self.collection_key.is_some()
    }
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
    /// For an instance: which one it is, where it would start but for a change of its own.
    #[serde(default)]
    pub recurrence_id: Option<String>,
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
    /// 1 to 4 high, 5 medium, 6 to 9 low; 0 or none: not said (RFC 5545, 3.8.1.9).
    #[serde(default)]
    pub priority: Option<u8>,
    /// The user's own reminders, by id.
    #[serde(default)]
    pub alerts: Option<Map<String, Value>>,
    /// The default alerts of the list count instead of `alerts`.
    #[serde(default)]
    pub use_default_alerts: Option<bool>,
    #[serde(default)]
    pub keywords: Option<BTreeMap<String, bool>>,
    #[serde(default)]
    pub recurrence_rule: Option<Value>,
    /// What single instances have of their own, by recurrence id.
    #[serde(default)]
    pub recurrence_overrides: Option<BTreeMap<String, Value>>,
    /// `public` (also if none), `private` or `secret`: of somebody else's private task one is told when it is, no more.
    #[serde(default)]
    pub privacy: Option<String>,
    #[serde(default)]
    pub related_to: Option<BTreeMap<String, Relation>>,
    /// Links and what is attached, by their ids ([`attachments`]).
    #[serde(default)]
    pub links: Option<BTreeMap<String, attachments::Link>>,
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
    /// What says when it repeats, and what single instances have of their own.
    fn series(&self) -> Map<String, Value> {
        let all = json!({
            "start": self.start, "due": self.due, "timeZone": self.time_zone, "recurrenceRule": self.recurrence_rule,
            "recurrenceOverrides": self.recurrence_overrides,
        });
        all.as_object().cloned().unwrap_or_default()
    }

    /// Whether nothing is left to do: completed, failed or cancelled.
    pub fn is_closed(&self) -> bool {
        self.progress.as_deref().is_some_and(is_closing)
    }

    /// Whether it is private to others than its owner.
    pub fn is_private(&self) -> bool {
        self.privacy.as_deref().is_some_and(|privacy| privacy != "public")
    }

    /// The id of the instance that was ticked off last, for a task that repeats.
    pub(crate) fn last_closed(&self) -> Option<String> {
        let own = self.recurrence_overrides.as_ref()?.iter().rev();
        let (instance, _) = own
            .into_iter()
            .find(|(_, patch)| patch["excluded"] != true && patch["progress"].as_str().is_some_and(is_closing))?;
        Some(format!("{}_{}", self.id, instance.replace(['-', ':'], "")))
    }

    /// The uid of the task this one is a part of.
    pub fn parent(&self) -> Option<&str> {
        let related = self.related_to.as_ref()?;
        related.iter().find(|(_, to)| to.relation.contains_key("parent")).map(|(uid, _)| uid.as_str())
    }

    /// The task as a whole: for an instance the one it is of, else itself.
    pub fn whole_id(&self) -> &str {
        self.base_task_id.as_deref().unwrap_or(&self.id)
    }

    /// Whether it repeats, or is an instance of a task that does.
    pub fn is_recurring(&self) -> bool {
        self.recurrence_rule.is_some() || self.base_task_id.is_some()
    }

    /// A time by the clock at `zone` as this task writes it.
    fn at_home(&self, time: DateTime, zone: &TimeZone) -> DateTime {
        let own = self.time_zone.as_deref().filter(|_| !self.show_without_time).and_then(|id| TimeZone::get(id).ok());
        match own.map(|own| Some(zone.to_zoned_datetime(time).ok()?.with_time_zone(own).datetime())) {
            Some(Some(time)) => time,
            _ if self.show_without_time => time.date().at(0, 0, 0, 0),
            _ => time,
        }
    }

    /// Its due time as the clock at `zone` shows it; of a task without time the day at midnight, the same everywhere.
    /// Times without a zone are those of the place one is at.
    pub fn due_in(&self, zone: &TimeZone) -> Option<DateTime> {
        let due = parse_local(self.due.as_deref()?)?;
        let own = self.time_zone.as_deref().filter(|_| !self.show_without_time).and_then(|id| TimeZone::get(id).ok());
        match own {
            Some(own) => Some(own.to_zoned_datetime(due).ok()?.with_time_zone(zone.clone()).datetime()),
            None => Some(due),
        }
    }
}

fn is_closing(progress: &str) -> bool {
    matches!(progress, "completed" | "failed" | "cancelled")
}

fn parse_local(text: &str) -> Option<DateTime> {
    DateTime::strptime("%Y-%m-%dT%H:%M:%S", text).ok()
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

/// The tasks of a list as someone at `now` wants to see them: like [`tasks`], but of a task that repeats the instances
/// that count – to do, the last that has come unless it or a later one is done, else the next open one of the coming
/// year; and done, the one ticked off last. So ticking one off brings the next, and of many missed ones only the last is
/// asked for. A task that repeats and has none of them is over: it is shown itself, as completed.
pub async fn current(client: &Client, list: &TaskList, now: &ZonedDateTime) -> Result<Vec<Task>> {
    let mut out = Vec::new();
    let (recurring, others): (Vec<_>, Vec<_>) =
        tasks(client, list).await?.into_iter().partition(|task| task.recurrence_rule.is_some() && !task.is_closed());
    out.extend(others);
    let tomorrow = now.date().tomorrow().map_err(time_error)?.at(0, 0, 0, 0);
    let day = |days: i64| tomorrow.checked_add(Span::new().days(days)).map(local).map_err(time_error);
    let (from, until) = (day(-YEAR)?, day(YEAR)?);
    for some in recurring.chunks(RECURRING_AT_ONCE) {
        let names: Vec<[String; 5]> = (0..some.len())
            .map(|i| ["came", "came-get", "next", "next-get", "done-get"].map(|n| format!("{n}{i}")))
            .collect();
        let mut calls = Vec::new();
        for (series, [came, came_get, next, next_get, done_get]) in some.iter().zip(&names) {
            let find = |after: &str, before: &str, progress: Option<Value>, ascending: bool| {
                let mut filter = json!({ "inTaskList": list.id, "uid": series.uid, "after": after, "before": before });
                if let Some(progress) = progress {
                    filter["progress"] = progress;
                }
                json!({
                    "accountId": list.account, "expandRecurrences": true, "limit": 1, "filter": filter,
                    "timeZone": now.time_zone().iana_name().unwrap_or("Etc/UTC"),
                    "sort": [{ "property": "start", "isAscending": ascending }],
                })
            };
            let get = |call: &str| json!({ "accountId": list.account, "#ids": ids_of(call, "Task/query") });
            let (tomorrow, open) = (local(tomorrow), json!(["needs-action", "in-process"]));
            calls.push(("Task/query", find(&from, &tomorrow, None, false), came.as_str()));
            calls.push(("Task/get", get(came), came_get.as_str()));
            calls.push(("Task/query", find(&tomorrow, &until, Some(open), true), next.as_str()));
            calls.push(("Task/get", get(next), next_get.as_str()));
            let done: Vec<String> = series.last_closed().into_iter().collect();
            calls.push(("Task/get", json!({ "accountId": list.account, "ids": done }), done_get.as_str()));
        }
        let responses = client.request(&[TASKS], calls).await?;
        for (series, [_, came, _, next, done]) in some.iter().zip(&names) {
            let one = |call: &str| -> Result<Option<Task>> {
                let list = responses.get(call).and_then(|response| response.get("list")).cloned();
                Ok(parse::<Task>(list.ok_or_else(|| Error::Protocol(format!("no response to {call}")))?)?.pop())
            };
            for mut task in that_count(series, one(came)?, one(next)?, one(done)?) {
                list.account.clone_into(&mut task.account);
                out.push(task);
            }
        }
    }
    Ok(out)
}

/// What [`current`] shows of a series: of the instance that has come last, the next open one, and the one ticked off last
/// – what was skipped before that one is not asked for again. Ids of instances of one series sort by their time.
pub(crate) fn that_count(series: &Task, came: Option<Task>, next: Option<Task>, done: Option<Task>) -> Vec<Task> {
    let skipped = |task: &Task| done.as_ref().is_some_and(|done| task.id <= done.id);
    let open = came.filter(|task| !task.is_closed() && !skipped(task)).or(next);
    let mut instances: Vec<Task> = open.into_iter().chain(done).collect();
    if instances.is_empty() {
        instances.push(Task { progress: Some("completed".into()), ..series.clone() });
    }
    instances
}

/// How far [`current`] looks for instances, in days: within the 400 a server expands (`maxExpandedQueryDuration`).
pub(crate) const YEAR: i64 = 380;
/// Five calls each: 15 of the 16 a server takes in a request at least (RFC 8620, 2).
const RECURRING_AT_ONCE: usize = 3;

pub(crate) fn time_error(error: jiff::Error) -> Error {
    Error::Protocol(error.to_string())
}

/// One task, or one instance of a recurring one; none if it is gone.
pub async fn task(client: &Client, account: &str, id: &str) -> Result<Option<Task>> {
    let mut result = client.call(&[TASKS], "Task/get", json!({ "accountId": account, "ids": [id] })).await?;
    let mut found = parse::<Task>(result["list"].take())?.pop();
    if let Some(task) = &mut found {
        account.clone_into(&mut task.account);
    }
    Ok(found)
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

/// Tasks as stored – every property, and what is attached in it –, for writing them to a file or into a space. What is gone is passed over.
pub async fn raw_tasks(client: &Client, account: &str, ids: &[String]) -> Result<Vec<Map<String, Value>>> {
    let mut out = Vec::new();
    for part in ids.chunks(client.objects_in_get()) {
        let mut result = client.call(&[TASKS], "Task/get", json!({ "accountId": account, "ids": part })).await?;
        let mut tasks = parse::<Map<String, Value>>(result["list"].take())?;
        // What of a file has no place in a Task – such as when it was done – is told only if asked for.
        let arguments = json!({ "accountId": account, "ids": part, "properties": ["iCalProps", "iCalComponents"] });
        let mut result = client.call(&[TASKS], "Task/get", arguments).await?;
        for kept in parse::<Map<String, Value>>(result["list"].take())? {
            if let Some(task) = tasks.iter_mut().find(|task| task.get("id") == kept.get("id")) {
                task.extend(kept.into_iter().filter(|(_, value)| !value.is_null()));
            }
        }
        for task in tasks {
            out.push(attachments::embedded(client, account, task).await?);
        }
    }
    Ok(out)
}

/// Makes the tasks read from a file or a space in `list`; how many were made, and why the others were not.
pub async fn import(
    client: &Client,
    list: &TaskList,
    mut tasks: Vec<Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    for task in &mut tasks {
        task.insert("taskListIds".into(), json!({ list.id.as_str(): true }));
    }
    attachments::uploaded(client, &list.account, &mut tasks).await?;
    make_all(client, TASKS, "Task", json!({ "accountId": list.account }), tasks).await
}

/// Moves tasks of one account – recurring ones as wholes – to another list, also one of another account: there they are
/// copied, and those that were go. What is no longer in `account` is passed over, so that a move that failed on the way
/// can be made again.
pub async fn move_to(client: &Client, account: &str, ids: &[String], list: &TaskList) -> Result<()> {
    let lists = json!({ list.id.as_str(): true });
    if account == list.account {
        let update: Map<String, Value> = ids.iter().map(|id| (id.clone(), json!({ "taskListIds": lists }))).collect();
        client.set(&[TASKS], "Task", account, json!({ "update": update }), json!({})).await?;
        return Ok(());
    }
    let there = json!({ "accountId": account, "ids": ids, "properties": ["id"] });
    let there = client.call(&[TASKS], "Task/get", there).await?;
    let there = there["list"].as_array().into_iter().flatten().filter_map(|task| task["id"].as_str());
    let create: Map<String, Value> =
        there.enumerate().map(|(i, id)| (format!("t{i}"), json!({ "id": id, "taskListIds": lists }))).collect();
    if create.is_empty() {
        return Ok(());
    }
    let copy = json!({
        "fromAccountId": account, "accountId": list.account, "create": create, "onSuccessDestroyOriginal": true,
    });
    crate::set_error(&client.call(&[TASKS], "Task/copy", copy).await?)
}

/// Makes a task list among the user's own; its id.
pub async fn create_list(client: &Client, name: &str, color: Option<&str>) -> Result<String> {
    let account = client.primary(TASKS)?;
    let mut list = json!({ "name": name });
    if let Some(color) = color {
        list["color"] = json!(color);
    }
    let result = client.set(&[TASKS], "TaskList", &account, json!({ "create": { "l": list } }), json!({})).await?;
    result
        .pointer("/created/l/id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Error::Protocol("the task list has no id".into()))
}

/// Changes a list by a patch (`name`, `color`, `defaultAlertsWithTime` …). Of a list shared with the user that is
/// how they see it; its owner's stays.
pub async fn update_list(client: &Client, list: &TaskList, patch: Value) -> Result<()> {
    let change = json!({ "update": { list.id.as_str(): patch } });
    client.set(&[TASKS], "TaskList", &list.account, change, json!({})).await?;
    Ok(())
}

/// Removes a list. With tasks in it that is refused (`taskListHasTask`) unless `with_tasks` lets them go too.
pub async fn destroy_list(client: &Client, list: &TaskList, with_tasks: bool) -> Result<()> {
    let extra = json!({ "onDestroyRemoveTasks": with_tasks });
    client.set(&[TASKS], "TaskList", &list.account, json!({ "destroy": [list.id] }), extra).await?;
    Ok(())
}

/// Ticks a task off, or takes that back. With the id of an instance only this one: the series goes on.
pub async fn complete(client: &Client, account: &str, id: &str, done: bool) -> Result<()> {
    complete_all(client, account, &[id.to_owned()], done).await
}

/// Ticks tasks of one account off at once – one with its subtasks –, or takes that back.
pub async fn complete_all(client: &Client, account: &str, ids: &[String], done: bool) -> Result<()> {
    let patch = json!({ "progress": if done { "completed" } else { "needs-action" } });
    let update: Map<String, Value> = ids.iter().map(|id| (id.clone(), patch.clone())).collect();
    client.set(&[TASKS], "Task", account, json!({ "update": update }), json!({})).await?;
    Ok(())
}

/// Removes a task, or leaves one instance out.
pub async fn destroy(client: &Client, account: &str, id: &str) -> Result<()> {
    destroy_all(client, account, &[id.to_owned()]).await
}

/// Removes tasks of one account at once.
pub async fn destroy_all(client: &Client, account: &str, ids: &[String]) -> Result<()> {
    client.set(&[TASKS], "Task", account, json!({ "destroy": ids }), json!({})).await?;
    Ok(())
}

/// When a task reminds the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reminder {
    None,
    /// So long before the task is due – or after it, below zero.
    Before(SignedDuration),
    /// Something else, set by another program – several reminders, one at a fixed time, by email, or as the list has
    /// them by default: it stays as it is.
    Other,
}

impl Reminder {
    fn of(task: &Task) -> Self {
        if task.use_default_alerts == Some(true) {
            return Self::Other;
        }
        let mut alerts = task.alerts.iter().flat_map(Map::values);
        let (Some(alert), more) = (alerts.next(), alerts.next()) else { return Self::None };
        let trigger = &alert["trigger"];
        // Relative to the start, which is where the task is due, or to the due time itself.
        let to_due = trigger["relativeTo"] == "end" || (task.start.is_some() && task.start == task.due);
        if more.is_some() || !to_due || task.due.is_none() || alert["action"] == "email" {
            return Self::Other;
        }
        let Some(offset) = trigger["offset"].as_str() else { return Self::Other };
        let (after, length) = match offset.strip_prefix('-') {
            Some(length) => (false, length),
            None => (true, offset.strip_prefix('+').unwrap_or(offset)),
        };
        match parse_duration(length) {
            Some(seconds) => Self::Before(SignedDuration::from_secs(if after { -seconds } else { seconds })),
            None => Self::Other,
        }
    }

    fn alerts(self) -> Value {
        let Self::Before(before) = self else { return Value::Null };
        let seconds = before.as_secs();
        let sign = if seconds > 0 { "-" } else { "" };
        json!({ "1": { "@type": "Alert", "trigger": {
            "@type": "OffsetTrigger", "relativeTo": "end",
            "offset": format!("{sign}{}", format_duration(seconds.abs())),
        } } })
    }
}

/// A task as a person writes it. Its times are those of the clock where they are, in `time_zone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskForm {
    pub title: String,
    pub description: String,
    pub due: Option<DateTime>,
    /// Due on a day, not at a time.
    pub all_day: bool,
    pub time_zone: TimeZone,
    /// 1 to 4 high, 5 medium, 6 to 9 low; 0: not said.
    pub priority: u8,
    pub reminder: Reminder,
    /// `daily`, `weekly`, `monthly`, `yearly` ([`FREQUENCIES`](crate::calendars::FREQUENCIES)) or none; a task that
    /// repeats is due sometime. A rule of another program that says more keeps it as long as this stays.
    pub repeat: Option<String>,
}

impl TaskForm {
    /// A task of nothing but a title.
    pub fn new(title: &str, time_zone: TimeZone) -> Self {
        Self {
            title: title.to_owned(),
            description: String::new(),
            due: None,
            all_day: false,
            time_zone,
            priority: 0,
            reminder: Reminder::None,
            repeat: None,
        }
    }

    /// The form of a task, to change it, for someone at `time_zone`.
    pub fn of(task: &Task, time_zone: TimeZone) -> Self {
        let frequency = task.recurrence_rule.as_ref().and_then(|rule| rule["frequency"].as_str());
        Self {
            title: task.title.clone().unwrap_or_default(),
            description: task.description.clone().unwrap_or_default(),
            due: task.due_in(&time_zone),
            all_day: task.show_without_time,
            time_zone,
            priority: task.priority.unwrap_or_default(),
            reminder: Reminder::of(task),
            repeat: frequency.map(str::to_owned),
        }
    }

    /// The due time as it is written: a day without time and zone, or a time in the zone.
    fn when(&self) -> (Option<DateTime>, Value) {
        let due = self.due.map(|due| if self.all_day { due.date().at(0, 0, 0, 0) } else { due });
        let zone = self.time_zone.iana_name().filter(|_| due.is_some() && !self.all_day);
        (due, json!(zone))
    }

    /// The properties of a new task, for [`create`].
    pub fn properties(&self) -> Map<String, Value> {
        let blank = Self::new("", self.time_zone.clone());
        let mut task = self.changes(&blank, None);
        task.retain(|_, value| !value.is_null());
        task.insert("@type".into(), json!("Task"));
        task
    }

    /// The patch that makes `task` what this form says, for [`update`] – of an instance, for this one alone. What the
    /// form does not change stays, also what it cannot show.
    pub fn patch(&self, task: &Task) -> Value {
        Value::Object(self.changes(&Self::of(task, self.time_zone.clone()), Some(task)))
    }

    /// How many single changes of the series `task` – tasks of it changed, ticked off or removed one by one – are lost when
    /// it is saved like this: all if it repeats otherwise or not at all, those without an instance if it moves off the days
    /// its rule names. Not counted are ticks that end by it ([`Self::unticks`]).
    pub fn loses(&self, task: &Task) -> usize {
        self.follows(task).changes
    }

    /// How many tasks of the series `task` are to do again when it is saved like this: ticked off when they had come, they
    /// move to a time that has not.
    pub fn unticks(&self, task: &Task) -> usize {
        self.follows(task).ticks
    }

    fn follows(&self, task: &Task) -> Following {
        let before = task.series();
        let mut after = before.clone();
        after.extend(self.patched(&Self::of(task, self.time_zone.clone()), Some(task)));
        after.retain(|_, value| !value.is_null());
        following(&before, &after, Timestamp::now())
    }

    fn changes(&self, was: &Self, task: Option<&Task>) -> Map<String, Value> {
        let mut out = self.patched(was, task);
        // What single instances have goes along to another time.
        if let Some(task) = task {
            self.follows(task).write(&mut out);
        }
        out
    }

    /// What the form itself changes.
    fn patched(&self, was: &Self, task: Option<&Task>) -> Map<String, Value> {
        let mut out = Map::new();
        let text = |text: &str| if text.trim().is_empty() { Value::Null } else { json!(text) };
        if self.title != was.title {
            out.insert("title".into(), json!(self.title));
        }
        if self.description != was.description {
            out.insert("description".into(), text(&self.description));
        }
        if self.priority != was.priority {
            out.insert("priority".into(), if self.priority == 0 { Value::Null } else { json!(self.priority) });
        }
        let had = |time: Option<&String>| time.and_then(|time| parse_local(time));
        let (was_start, was_due) = (had(task.and_then(|t| t.start.as_ref())), had(task.and_then(|t| t.due.as_ref())));
        let instance = task.filter(|task| task.base_task_id.is_some());
        let (due, zone) = match instance {
            // An instance keeps its series' zone, and whether it has a time.
            Some(task) => (self.due.map(|due| task.at_home(due, &self.time_zone)), Value::Null),
            None => self.when(),
        };
        let moved = self.when().0 != was.when().0 || (due.is_some() && self.all_day != was.all_day);
        let repeats = self.repeat != was.repeat;
        let mut start = was_start;
        if moved {
            out.insert("due".into(), json!(due.map(local)));
            if let (Some(due), Some(old)) = (due, was_start) {
                // The start stays as far from the due time as it was; without one it is no later.
                let new = match was_due {
                    Some(was_due) => due.checked_sub(old.duration_until(was_due)).unwrap_or(due),
                    None => old.min(due),
                };
                let new = if self.all_day { new.date().at(0, 0, 0, 0) } else { new };
                out.insert("start".into(), json!(local(new)));
                start = Some(new);
            }
            if instance.is_none() && (due.is_some() || start.is_none()) {
                out.insert("timeZone".into(), zone);
                out.insert(
                    "showWithoutTime".into(),
                    if due.is_some() && self.all_day { json!(true) } else { Value::Null },
                );
            }
        }
        if repeats {
            out.insert(
                "recurrenceRule".into(),
                self.repeat.as_ref().map_or(Value::Null, |f| json!({ "@type": "RecurrenceRule", "frequency": f })),
            );
            match (&self.repeat, start, due) {
                // Instances are counted from the start.
                (Some(_), None, Some(due)) => out.insert("start".into(), json!(local(due))),
                // It was there for them alone.
                (None, Some(start), due) if Some(start) == due || was_start == was_due => {
                    out.insert("start".into(), Value::Null)
                }
                _ => None,
            };
        }
        // A reminder needs the time it is before.
        let reminder = if due.is_none() && moved { Reminder::None } else { self.reminder };
        if reminder != was.reminder {
            out.insert("alerts".into(), reminder.alerts());
            if task.is_some_and(|task| task.use_default_alerts == Some(true)) {
                out.insert("useDefaultAlerts".into(), Value::Null);
            }
        }
        out
    }
}

/// The user's time zone, as the system says; UTC if it does not.
pub fn here() -> TimeZone {
    TimeZone::try_system().unwrap_or(TimeZone::UTC)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(task: Value) -> Task {
        serde_json::from_value(task).unwrap()
    }

    fn berlin() -> TimeZone {
        TimeZone::get("Europe/Berlin").unwrap()
    }

    #[test]
    fn a_form_makes_a_task() {
        let mut form = TaskForm::new("Water the plants", berlin());
        assert_eq!(json!(form.properties()), json!({ "@type": "Task", "title": "Water the plants" }));
        form.due = Some("2027-01-08T18:00".parse().unwrap());
        form.reminder = Reminder::Before(SignedDuration::from_mins(15));
        form.repeat = Some("weekly".into());
        form.priority = 1;
        let task = form.properties();
        assert_eq!((&task["start"], &task["due"]), (&json!("2027-01-08T18:00:00"), &json!("2027-01-08T18:00:00")));
        assert_eq!((&task["timeZone"], &task["priority"]), (&json!("Europe/Berlin"), &json!(1)));
        assert_eq!(task["alerts"]["1"]["trigger"]["offset"], "-PT15M");
        assert_eq!(task["recurrenceRule"]["frequency"], "weekly");
        assert!(!task.contains_key("showWithoutTime"));
        let mut made = json!(task);
        made["id"] = json!("t");
        assert_eq!(TaskForm::of(&read(made), berlin()), form);

        form.all_day = true;
        form.reminder = Reminder::Before(SignedDuration::from_hours(-9));
        let task = form.properties();
        assert_eq!((&task["due"], &task["showWithoutTime"]), (&json!("2027-01-08T00:00:00"), &json!(true)));
        assert_eq!(task["alerts"]["1"]["trigger"]["offset"], "PT9H");
        assert!(!task.contains_key("timeZone"));
    }

    #[test]
    fn a_form_changes_only_what_it_says() {
        let task = read(json!({
            "id": "t", "title": "Report", "start": "2027-01-04T09:00:00", "due": "2027-01-08T18:00:00",
            "timeZone": "Europe/Berlin", "priority": 2,
            "alerts": { "a": { "trigger": { "offset": "-PT1H" } }, "b": { "trigger": { "when": "2027-01-01T00:00:00Z" } } },
            "recurrenceRule": { "frequency": "weekly", "interval": 2 },
        }));
        // Written where one is: in New York it is noon.
        let away = TimeZone::get("America/New_York").unwrap();
        let mut form = TaskForm::of(&task, away);
        assert_eq!(form.due, Some("2027-01-08T12:00".parse().unwrap()));
        assert_eq!((form.reminder, form.repeat.as_deref()), (Reminder::Other, Some("weekly")));
        assert_eq!(form.patch(&task), json!({}));
        form.title = "Report 2".into();
        assert_eq!(form.patch(&task), json!({ "title": "Report 2" }));

        let mut form = TaskForm::of(&task, berlin());
        form.due = Some("2027-01-09T18:00".parse().unwrap());
        assert_eq!(
            form.patch(&task),
            json!({ "due": "2027-01-09T18:00:00", "start": "2027-01-05T09:00:00", "timeZone": "Europe/Berlin",
                    "showWithoutTime": null })
        );
        // Without a due time nothing is left to remind of; the start stays.
        form.due = None;
        form.repeat = None;
        assert_eq!(form.patch(&task), json!({ "due": null, "recurrenceRule": null, "alerts": null }));

        // An instance: in the zone and with the kind of time of its series.
        let one = read(json!({
            "id": "t_20270108T180000", "baseTaskId": "t", "recurrenceId": "2027-01-08T18:00:00",
            "start": "2027-01-08T18:00:00", "due": "2027-01-08T18:00:00", "timeZone": "Europe/Berlin",
        }));
        let mut form = TaskForm::of(&one, TimeZone::get("America/New_York").unwrap());
        form.due = Some("2027-01-08T13:00".parse().unwrap());
        assert_eq!(form.patch(&one), json!({ "due": "2027-01-08T19:00:00", "start": "2027-01-08T19:00:00" }));

        // A series due at another time takes along what its instances have; no longer one, it needs no start.
        let series = read(json!({
            "id": "t", "start": "2027-01-08T18:00:00", "due": "2027-01-08T18:00:00", "timeZone": "Europe/Berlin",
            "recurrenceRule": { "frequency": "daily" },
            "recurrenceOverrides": { "2027-01-08T18:00:00": { "progress": "completed" },
                                     "2027-01-09T18:00:00": { "title": "Later" } },
        }));
        assert_eq!(series.last_closed().as_deref(), Some("t_20270108T180000"));
        let mut form = TaskForm::of(&series, berlin());
        form.repeat = None;
        assert_eq!(form.patch(&series), json!({ "recurrenceRule": null, "start": null, "recurrenceOverrides": null }));
        form.repeat = Some("daily".into());
        form.due = Some("2027-01-08T19:00".parse().unwrap());
        let patch = form.patch(&series);
        assert_eq!(patch["start"], "2027-01-08T19:00:00");
        assert_eq!(
            patch["recurrenceOverrides"],
            json!({ "2027-01-08T19:00:00": { "progress": "completed" }, "2027-01-09T19:00:00": { "title": "Later" } })
        );
        assert_eq!(form.loses(&series), 0);
        // Another title leaves them alone; another repetition, or no due time, has other instances.
        let same = TaskForm { title: "Water".into(), ..TaskForm::of(&series, berlin()) };
        assert_eq!(same.patch(&series), json!({ "title": "Water" }));
        assert_eq!(TaskForm { repeat: Some("weekly".into()), ..form.clone() }.loses(&series), 2);
        assert_eq!(TaskForm { repeat: None, due: None, ..form }.loses(&series), 2);

        let bare = read(json!({ "id": "t", "title": "Bare", "due": "2027-01-08T00:00:00", "showWithoutTime": true }));
        let mut form = TaskForm::of(&bare, berlin());
        assert!(form.all_day);
        form.due = None;
        assert_eq!(form.patch(&bare), json!({ "due": null, "timeZone": null, "showWithoutTime": null }));
    }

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
