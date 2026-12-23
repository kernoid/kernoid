// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for Task Lists (draft-ietf-jmap-tasks-07 as KPR 0004, 10 to 21 takes it): `TaskList/*` (`lists`), `Task/get`,
//! `/changes`, `/parse` here, `/set` and `/copy` (`set`), `/query` (`query`), `TaskNotification/*` (`notifications`).
//! A task is stored as a `VTODO` and shown as a JSCalendar Task; what a valid one is, kernoid-pim says.

mod lists;
mod notifications;
mod query;
mod set;

use jiff::{Timestamp, tz::TimeZone};
use kernoid_groupware::{
    CalendarInfo, CollectionAccess, EventInfo, GroupwareError, Level, ObjectType, Side, TaskQuery, Viewer,
};
use kernoid_pim::{Component, ical, jscalendar, task, time, tz};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Caller, Jmap, MAX_SIZE_REQUEST,
    attached::{Known, Within, show},
    instances,
    instances::{Named, Which},
    js,
    method::{self, Found, Object, SetError, Since, account_id, account_not_found, all_ids, respond},
    request::{Context, MethodError, MethodResult},
};

pub const TASKS: &str = "urn:ietf:params:jmap:tasks";
pub const TASKS_PARSE: &str = "urn:ietf:params:jmap:tasks:parse";
/// The types of [`TASKS`].
pub const TASK_TYPES: [&str; 3] = ["TaskList", "Task", "TaskNotification"];
/// What is pushed when an alert of a task is due (KPR 0004, 15); it has no state.
pub const TASK_ALERT: &str = "TaskAlert";
/// The longest window a query expands: `P400D`.
const MAX_EXPANDED: i64 = 400 * 86_400;
/// What each person has for themselves in a shared list (KPR 0004, 14).
const PERSONAL: [&str; 4] = ["keywords", "color", "alerts", "useDefaultAlerts"];
/// What is said of an object besides its data, and only if asked for.
const ON_REQUEST: [&str; 2] = ["iCalProps", "iCalComponents"];

/// The account capability [`TASKS`].
pub(crate) fn capability(owned: bool) -> Value {
    json!({
        "maxTaskListsPerTask": 1,
        "minDateTime": "0001-01-01T00:00:00Z",
        "maxDateTime": "9999-12-31T23:59:59Z",
        "maxExpandedQueryDuration": "P400D",
        "mayCreateTaskList": owned,
    })
}

impl Caller {
    /// Whether the caller's token may call a method: every other, or – with the scope for tasks alone (KPR 0004, 13.6)
    /// – those of this list. A new method stays closed to it until it is named here.
    pub(crate) fn may_call(&self, method: &str) -> bool {
        let (kind, verb) = method.split_once('/').unwrap_or((method, ""));
        !self.tasks_only
            || TASK_TYPES.contains(&kind)
            || matches!(
                (kind, verb),
                ("Core", "echo")
                    | ("PushSubscription", "get" | "set")
                    | ("Principal", "get" | "query")
                    | ("Blob", "upload" | "get" | "lookup")
                    | ("UploadSession", "get" | "set" | "finish")
            )
    }
}

/// An account's task lists, as the caller sees them.
pub(crate) struct Tasks {
    owner: Uuid,
    access: CollectionAccess,
    lists: Vec<CalendarInfo>,
}

impl Tasks {
    fn viewer(&self) -> Viewer {
        self.access.viewer()
    }

    fn owned(&self) -> bool {
        self.access.owned
    }

    fn list(&self, id: Uuid) -> Option<&CalendarInfo> {
        self.lists.iter().find(|list| list.id == id)
    }

    /// A list whose tasks the caller may change.
    fn writable(&self, id: Option<Uuid>) -> Result<Uuid, SetError> {
        let list = id.and_then(|id| self.list(id)).ok_or_else(|| set::invalid("taskListIds", "no such task list"))?;
        if self.access.allows(list.id, Level::Write) {
            Ok(list.id)
        } else {
            Err(SetError::forbidden("the task list may not be written"))
        }
    }

    fn ids(&self) -> Vec<Uuid> {
        self.lists.iter().map(|list| list.id).collect()
    }
}

/// A stored task, opened.
struct Stored {
    info: EventInfo,
    calendar: Component,
    /// What is stored as JSCalendar, without what JMAP adds, and what the blobs in it stand for.
    object: Object,
    known: Known,
    /// More than one task in one resource, or instances without their series, as only another server's data has them.
    odd: bool,
}

impl Stored {
    fn new((info, text): (EventInfo, String)) -> Option<Self> {
        let calendar = ical::parse(&text).ok()?;
        let mut tasks: Vec<Object> = jscalendar::from_icalendar(&calendar)
            .into_iter()
            .filter(|object| object.get("@type").is_some_and(|kind| kind == "Task"))
            .collect();
        let odd = tasks.len() != 1 || tasks[0].contains_key("recurrenceId");
        let mut object = if tasks.is_empty() { return None } else { tasks.swap_remove(0) };
        let known = show(&mut object, Within::Links, Some(info.id));
        Some(Self { info, calendar, object, known, odd })
    }

    fn repeats(&self) -> bool {
        instances::repeats(&self.calendar)
    }

    fn overrides(&self) -> impl Iterator<Item = (&String, &Object)> {
        let overrides = self.object.get("recurrenceOverrides").and_then(Value::as_object);
        overrides.into_iter().flatten().filter_map(|(key, patch)| Some((key, patch.as_object()?)))
    }

    /// The instance of the series at `key`, its override not applied.
    fn at(&self, key: &str) -> Object {
        let mut object = self.object.clone();
        object.retain(|property, _| !property.starts_with("recurrence") && property != "excludedRecurrenceRules");
        task::move_to(&mut object, key);
        object
    }

    /// The instance at `key`, its override applied.
    fn overridden(&self, key: &str) -> Option<Object> {
        let mut object = self.at(key);
        if let Some(patch) = jscalendar::override_at(&self.object, key) {
            js::patch(&mut object, &patch).ok()?;
        }
        Some(object)
    }

    /// The recurrence id of the instance an id names, if the series has it.
    fn instance(&self, which: &Which) -> Option<String> {
        // Ids of tasks never were made of anything but the recurrence id.
        let Which::Recurrence(key) = which else { return None };
        instances::find(&self.calendar, &self.object, &TimeZone::UTC, which).map(|_| key.clone())
    }

    /// The task as JMAP shows it, or an instance of it.
    fn shown(&self, instance: Option<&str>) -> Option<Object> {
        let base = self.info.id;
        let mut object = match instance {
            None => self.object.clone(),
            Some(key) => {
                let mut object = self.overridden(key)?;
                object.insert("recurrenceId".into(), json!(key));
                object.insert("baseTaskId".into(), json!(base.to_string()));
                object
            }
        };
        let id = instance.map_or_else(|| base.to_string(), |key| instances::id(base, key));
        object.insert("id".into(), json!(id));
        object.insert("taskListIds".into(), one(self.info.calendar));
        object.entry("sortOrder").or_insert(json!(0));
        object.entry("useDefaultAlerts").or_insert(json!(false));
        Some(object)
    }
}

/// `taskListIds` of a task in `list`.
fn one(list: Uuid) -> Value {
    json!({ list.to_string(): true })
}

/// The patch that turns `before` into `after`, by whole properties.
fn difference(before: &Object, after: &Object) -> Object {
    let mut patch: Object = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(value))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    patch.extend(before.keys().filter(|key| !after.contains_key(*key)).map(|key| (key.clone(), Value::Null)));
    patch
}

/// The argument `timeZone`, UTC without one.
fn zone_argument(args: &Object) -> Result<TimeZone, MethodError> {
    match args.get("timeZone") {
        None | Some(Value::Null) => Ok(TimeZone::UTC),
        Some(zone) => zone
            .as_str()
            .and_then(tz::iana)
            .ok_or_else(|| MethodError::invalid("timeZone is a time zone of the IANA database")),
    }
}

/// A `UTCDateTime` argument.
fn utc_argument(value: Option<&Value>, name: &str) -> Result<Option<Timestamp>, MethodError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .and_then(time::parse_utc)
            .map(Some)
            .ok_or_else(|| MethodError::invalid(format!("{name} is a UTCDateTime"))),
    }
}

/// Which overrides `Task/get` shows.
struct Window {
    zone: TimeZone,
    after: Option<Timestamp>,
    before: Option<Timestamp>,
}

impl Window {
    fn new(args: &Object) -> Result<Self, MethodError> {
        let date = |name| utc_argument(args.get(name), name);
        Ok(Self {
            zone: zone_argument(args)?,
            after: date("recurrenceOverridesAfter")?,
            before: date("recurrenceOverridesBefore")?,
        })
    }

    fn cut(&self, object: &mut Object) {
        if self.after.is_none() && self.before.is_none() {
            return;
        }
        let own = object.get("timeZone").and_then(Value::as_str).and_then(tz::iana);
        let zone = own.as_ref().unwrap_or(&self.zone);
        let Some(overrides) = object.get_mut("recurrenceOverrides").and_then(Value::as_object_mut) else { return };
        overrides.retain(|key, _| {
            time::parse_local(key).is_some_and(|key| {
                let at = time::to_timestamp(zone, key);
                self.after.is_none_or(|after| at >= after) && self.before.is_none_or(|before| at < before)
            })
        });
    }
}

impl Jmap {
    /// The accounts that share a task list with `user` which it may read, each with whether it may write in one.
    pub(crate) async fn task_sharers(&self, user: Uuid) -> Vec<(kernoid_groupware::SharedCollection, bool)> {
        let Some(groupware) = &self.groupware else { return Vec::new() };
        let mut out: Vec<(kernoid_groupware::SharedCollection, bool)> = Vec::new();
        for shared in groupware.shared_with(user).await.unwrap_or_default() {
            if !shared.takes(Side::Tasks) || shared.level < Level::Read {
                continue;
            }
            let writes = shared.level >= Level::Write;
            match out.iter_mut().find(|(known, _)| known.owner == shared.owner) {
                Some((_, any)) => *any |= writes,
                None => out.push((shared, writes)),
            }
        }
        out
    }
}

impl Context<'_> {
    /// The account `accountId` names, and its task lists the caller may read (KPR 0004, 14).
    pub(crate) async fn task_access(&self, args: &Object) -> Result<Tasks, MethodError> {
        self.task_access_of(account_id(args)?).await
    }

    async fn task_access_of(&self, owner: Uuid) -> Result<Tasks, MethodError> {
        let not_supported = |why| MethodError::new("accountNotSupportedByMethod", why);
        if !self.caller.calendars {
            return Err(not_supported("this account has no tasks"));
        }
        let groupware = self.groupware()?;
        let access = groupware.access(self.caller.account, owner).await?;
        if !access.any() {
            return Err(account_not_found());
        }
        let mut lists = groupware.task_lists(access.viewer()).await?;
        lists.retain(|list| access.allows(list.id, Level::Read));
        if !access.owned && lists.is_empty() {
            // One that shares something else is known – unless the caller is not to hear of anything else.
            return Err(if self.caller.tasks_only {
                account_not_found()
            } else {
                not_supported("this account shares no task list with you")
            });
        }
        Ok(Tasks { owner, access, lists })
    }

    /// Tasks by id, opened; what is no task, or not for the caller, is left out.
    async fn stored(&self, tasks: &Tasks, ids: &[Uuid]) -> Result<Vec<Stored>, GroupwareError> {
        let Ok(groupware) = self.groupware() else { return Ok(Vec::new()) };
        let found = groupware.event_data(tasks.viewer(), ids).await?;
        Ok(found
            .into_iter()
            .filter(|(info, _)| info.component == "VTODO" && tasks.list(info.calendar).is_some())
            .filter_map(Stored::new)
            .collect())
    }

    pub async fn task_get(&self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(tasks.owner).await?;
        let window = Window::new(&args)?;
        let get = self.get(&args)?;
        let wanted = match &get.ids {
            Some(ids) => ids.clone(),
            None => {
                let query = TaskQuery { lists: tasks.ids(), ..TaskQuery::default() };
                all_ids(groupware.tasks(tasks.viewer(), &query).await?.into_iter().map(|(info, _)| info.id))?
            }
        };
        let named: Vec<(String, Option<Named>)> =
            wanted.into_iter().map(|id| (id.clone(), Named::parse(&id))).collect();
        let mut bases: Vec<Uuid> = named.iter().filter_map(|(_, named)| Some(named.as_ref()?.base)).collect();
        bases.sort_unstable();
        bases.dedup();
        self.hold_stored(groupware, tasks.owner, &bases).await?;
        let stored = self.stored(&tasks, &bases).await?;
        let mut found = Found::default();
        for (id, named) in named {
            let object = named.and_then(|named| {
                let stored = stored.iter().find(|stored| stored.info.id == named.base)?;
                match &named.instance {
                    None => stored.shown(None),
                    Some(which) => stored.shown(Some(&stored.instance(which)?)),
                }
            });
            let Some(mut object) = object else {
                found.not_found.push(id);
                continue;
            };
            window.cut(&mut object);
            select(&mut object, get.properties.as_deref());
            found.hold(&self.budget, Value::Object(object))?;
        }
        found.answer("Task/get", tasks.owner, state)
    }

    /// `TaskList/changes`, `Task/changes` and `TaskNotification/changes`.
    pub async fn task_changes(&self, args: Object, kind: ObjectType, name: &str) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let since = Since::new(&args)?;
        let changes = self
            .groupware()?
            .changes(tasks.viewer(), kind, &tasks.access.readable(), since.state as i64, since.max)
            .await?;
        match kind {
            ObjectType::TaskList => method::container_changes(name, tasks.owner, changes),
            _ => method::changes(name, tasks.owner, changes),
        }
    }

    /// `Task/parse`: the tasks of iCalendar blobs.
    pub async fn task_parse(&self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let properties = self.get(&args)?.properties;
        self.parse_blobs(&args, "Task/parse", tasks.owner, |object| {
            let task = object.get("@type").is_some_and(|kind| kind == "Task");
            task.then(|| select(object, properties.as_deref())).is_some()
        })
        .await
    }

    /// `*/parse` of calendar blobs: the objects that `keep` keeps, each blob's as a list. A blob without any is not
    /// parsable.
    pub(crate) async fn parse_blobs(
        &self,
        args: &Object,
        name: &str,
        owner: Uuid,
        keep: impl Fn(&mut Object) -> bool,
    ) -> MethodResult {
        let ids = method::ids(args, "blobIds")?;
        let mut parsed = Object::new();
        let (mut not_parsable, mut not_found) = (Vec::new(), Vec::new());
        for blob in ids {
            let id = self.created_or(&blob);
            let Ok(download) = self.jmap.download(self.caller, &owner.to_string(), &id, None).await else {
                not_found.push(blob);
                continue;
            };
            let content = match download.size <= MAX_SIZE_REQUEST as u64 {
                true => download.collect().await.ok(),
                false => None,
            };
            let mut objects = content
                .and_then(|bytes| ical::parse(std::str::from_utf8(&bytes).ok()?).ok())
                .map(|calendar| jscalendar::from_icalendar(&calendar))
                .unwrap_or_default();
            objects.retain_mut(&keep);
            if objects.is_empty() {
                not_parsable.push(blob);
            } else {
                let objects = json!(objects);
                self.budget.hold_value(&objects)?;
                parsed.insert(blob, objects);
            }
        }
        let list = |ids: Vec<String>| if ids.is_empty() { Value::Null } else { json!(ids) };
        respond(
            name,
            json!({
                "accountId": owner.to_string(),
                "parsed": method::or_null(parsed),
                "notParsable": list(not_parsable),
                "notFound": list(not_found),
            }),
        )
    }
}

/// Leaves the properties asked for; without a choice all but what is only told on request. What an instance cannot have
/// is `null` if asked for (the draft, 4.4), and so is what a parsed task has not (4.10).
fn select(object: &mut Object, properties: Option<&[String]>) {
    let Some(properties) = properties else {
        object.retain(|key, _| !ON_REQUEST.contains(&key.as_str()));
        return;
    };
    object.retain(|key, _| key == "id" || properties.contains(key));
    for property in properties {
        if ["id", "baseTaskId", "taskListIds", "recurrenceRule", "recurrenceOverrides"].contains(&property.as_str()) {
            object.entry(property.clone()).or_insert(Value::Null);
        }
    }
}
