// SPDX-License-Identifier: AGPL-3.0-or-later
//! `TaskNotification/get`, `/query` and `/set` (the draft, 6; KPR 0004, 16): what others did to the tasks of a list the
//! caller subscribes to. Nobody but the server makes them; the caller takes its own away.

use kernoid_groupware::{Groupware, TaskNotification};
use kernoid_pim::{ical, jscalendar};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{PERSONAL, Tasks, difference, one, utc_argument};
use crate::{
    method::{Object, Page, Set, SetError, comparators, filter, matches},
    request::{Context, MethodError, MethodResult},
};

/// A task as it was, without what is anybody's own.
fn task(data: Option<&str>) -> Option<Object> {
    let mut object = jscalendar::from_icalendar(&ical::parse(data?).ok()?).into_iter().next()?;
    let own =
        |key: &str| PERSONAL.iter().any(|own| key == *own || key.strip_prefix(own).is_some_and(|k| k.starts_with('/')));
    object.retain(|key, _| !own(key));
    for patch in object.get_mut("recurrenceOverrides").and_then(Value::as_object_mut).into_iter().flatten() {
        if let Some(patch) = patch.1.as_object_mut() {
            patch.retain(|key, _| !own(key));
        }
    }
    Some(object)
}

impl Context<'_> {
    /// Who made a change: a person of the instance, or whom a message came from.
    async fn changed_by(&self, groupware: &Groupware, by: &Value) -> Value {
        let principal = by.get("principalId").and_then(Value::as_str);
        if let Some(principal) = principal {
            let known = match Uuid::parse_str(principal) {
                Ok(id) => groupware.principal(id).await.ok(),
                Err(_) => None,
            };
            return json!({
                "name": known.as_ref().map(|known| known.display_name.clone()).unwrap_or_default(),
                "email": known.as_ref().and_then(|known| known.addresses.first()),
                "principalId": principal,
            });
        }
        let address = by.get("calendarAddress").and_then(Value::as_str).unwrap_or_default();
        let email = address.strip_prefix("mailto:").unwrap_or(address);
        json!({ "name": email, "email": email, "principalId": null })
    }

    async fn notified(&self, args: &Object) -> Result<(Tasks, Vec<TaskNotification>), MethodError> {
        let tasks = self.task_access(args).await?;
        let mut notes = self.groupware()?.task_notifications(tasks.viewer()).await?;
        notes.retain(|note| tasks.owned() || tasks.list(note.list).is_some());
        Ok((tasks, notes))
    }

    pub async fn task_notification_get(&self, args: Object) -> MethodResult {
        let (tasks, notes) = self.notified(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(tasks.owner).await?;
        let get = self.get(&args)?;
        let mut objects = Vec::new();
        for note in notes {
            let id = note.id.to_string();
            if get.ids.as_ref().is_some_and(|ids| !ids.contains(&id)) {
                continue;
            }
            let (mut before, mut after) = (task(note.before.as_deref()), task(note.after.as_deref()));
            for (object, list) in [(&mut before, note.from.unwrap_or(note.list)), (&mut after, note.list)] {
                if let Some(object) = object {
                    object.insert("id".into(), json!(note.task.to_string()));
                    object.insert("taskListIds".into(), one(list));
                }
            }
            let mut object = Object::from_iter([
                ("id".to_owned(), json!(id)),
                ("created".to_owned(), json!(format!("{:.0}", note.created_at))),
                ("changedBy".to_owned(), self.changed_by(groupware, &note.changed_by).await),
                ("type".to_owned(), json!(note.kind)),
                ("taskId".to_owned(), json!(note.task.to_string())),
            ]);
            if note.kind == "updated" {
                let patch = difference(&before.clone().unwrap_or_default(), &after.unwrap_or_default());
                object.insert("taskPatch".into(), Value::Object(patch));
                object.insert("task".into(), json!(before));
            } else {
                object.insert("task".into(), json!(before.or(after)));
            }
            if let Some(properties) = &get.properties {
                object.retain(|key, _| key == "id" || properties.contains(key));
            }
            let object = Value::Object(object);
            self.budget.hold_value(&object)?;
            objects.push((id, object));
        }
        get.choose(objects, |(id, _)| id.clone(), |(_, object)| object.clone()).answer(
            "TaskNotification/get",
            tasks.owner,
            state,
        )
    }

    pub async fn task_notification_query(&self, args: Object) -> MethodResult {
        let (tasks, mut notes) = self.notified(&args).await?;
        let state = self.groupware()?.state(tasks.owner).await?;
        let filter = filter(&args, &["after", "before", "type", "taskIds"])?;
        let sort = comparators(&args, &["created"])?;
        let page = Page::new(&args)?;
        let mut ids = Vec::new();
        // The newest first, unless asked for otherwise.
        notes.sort_by_key(|note| (note.created_at, note.id));
        if !sort.first().is_some_and(|by| by.ascending) {
            notes.reverse();
        }
        for note in notes {
            let met = matches(&filter, &mut |key, value| {
                Ok(match key {
                    "after" => utc_argument(Some(value), key)?.is_none_or(|after| note.created_at >= after),
                    "before" => utc_argument(Some(value), key)?.is_none_or(|before| note.created_at < before),
                    "type" => value.as_str() == Some(&note.kind),
                    _ => match value {
                        Value::Null => true,
                        Value::Array(tasks) => tasks.contains(&json!(note.task.to_string())),
                        _ => return Err(MethodError::invalid("taskIds is a list or null")),
                    },
                })
            })?;
            if met {
                ids.push(note.id.to_string());
            }
        }
        page.answer("TaskNotification/query", tasks.owner, state, &ids)
    }

    pub async fn task_notification_set(&self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, tasks.owner, self.groupware()?).await?;
        set.refuse_creates(&SetError::forbidden("notifications are made by the server"));
        set.refuse_updates(&SetError::forbidden("notifications do not change"));
        for id in set.destroys() {
            let result = match Uuid::parse_str(&id) {
                Ok(note) => groupware.destroy_task_notification(tasks.viewer(), note).await.map_err(SetError::from),
                Err(_) => Err(SetError::not_found()),
            };
            set.destroyed(id, result);
        }
        set.finish("TaskNotification/set", groupware.state(tasks.owner).await?)
    }
}
