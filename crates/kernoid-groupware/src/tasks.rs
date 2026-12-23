// SPDX-License-Identifier: AGPL-3.0-or-later
//! What task lists and tasks have that calendars and events have not (KPR 0004, 11 to 20): a person's own view of a
//! list shared with them, notifications of what others did, and what programs keep about a task.

use std::collections::HashSet;

use jiff::Timestamp;
use kernoid_mail::StoreChange;
use kernoid_pim::{Component, Property, ical, task::EXTERNAL_PROPERTY};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::{
    CalendarInfo, Groupware, GroupwareError, Result, Side, Viewer, alerts,
    changes::{self, Change, Entry, ObjectType},
    personal::{same_for_all, split, subscribers},
    privacy::{self, Class},
};

/// The largest texts kept with a notification; of a larger task it only tells that something happened.
const MAX_TOLD: usize = 128 * 1024;
/// The most notifications kept for one person about one account's tasks; the oldest go first.
const MAX_NOTIFICATIONS: i64 = 1000;

/// What the index narrows when tasks are looked for (KPR 0004, 12).
#[derive(Debug, Clone, Default)]
pub struct TaskQuery {
    /// The lists to look in.
    pub lists: Vec<Uuid>,
    /// Only tasks with something left to do.
    pub open: bool,
    pub uid: Option<String>,
    /// Tasks with a date at or after this, or without any.
    pub from: Option<Timestamp>,
    /// Tasks with a date at or before this, or without any.
    pub to: Option<Timestamp>,
}

/// What a guest keeps for themselves about a list (KPR 0004, 14); what is `None` is the owner's, or the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ListPersonal {
    #[serde(skip)]
    pub is_subscribed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_visible: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alerts: Option<Value>,
}

/// What somebody else did to a task (KPR 0004, 16).
#[derive(Debug, Clone, PartialEq)]
pub struct TaskNotification {
    pub id: Uuid,
    /// The list the task is in, or was.
    pub list: Uuid,
    pub task: Uuid,
    /// `created`, `updated` or `destroyed`.
    pub kind: String,
    /// `principalId`, or `calendarAddress`.
    pub changed_by: Value,
    pub created_at: Timestamp,
    /// The task before and after, as iCalendar, without anybody's personal lines.
    pub before: Option<String>,
    pub after: Option<String>,
    /// The list it was moved from.
    pub from: Option<Uuid>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Told {
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<Uuid>,
}

/// What a notification is about.
struct Tell<'a> {
    task: Uuid,
    list: Uuid,
    kind: Change,
    by: &'a Value,
    data: &'a Told,
}

fn notification_path(tenant: Uuid, account: Uuid, id: Uuid) -> String {
    format!("tenants/{tenant}/task-notifications/{account}/{id}")
}

fn list_path(tenant: Uuid, user: Uuid, list: Uuid) -> String {
    format!("tenants/{tenant}/tasklist-personal/{user}/{list}")
}

/// The recurrence id of a component, to find its counterpart.
fn instance(component: &Component) -> Option<&str> {
    component.property("RECURRENCE-ID").map(|id| id.value.trim())
}

/// What a calendar client sent, with the lines of programs as they are stored (KPR 0004, 20); `None` if they already
/// are.
pub(crate) fn keep_external(sent: &Component, stored: Option<&str>) -> Option<String> {
    let lines = |component: Option<&Component>| -> Vec<Property> {
        component.map(|component| component.properties(EXTERNAL_PROPERTY).cloned().collect()).unwrap_or_default()
    };
    let stored = stored.and_then(|text| ical::parse(text).ok());
    let mut object = sent.clone();
    let mut changed = false;
    for component in object.schedulable_mut() {
        let before = stored
            .as_ref()
            .and_then(|stored| stored.schedulable().find(|known| instance(known) == instance(component)));
        let kept = lines(before);
        if lines(Some(component)) != kept {
            component.remove(EXTERNAL_PROPERTY);
            component.properties.extend(kept);
            changed = true;
        }
    }
    changed.then(|| object.to_string())
}

fn is_public(text: &str) -> bool {
    ical::parse(text).is_ok_and(|object| privacy::strictest(&object) == Class::Public)
}

/// A task without anybody's personal lines.
fn for_all(text: &str) -> Option<String> {
    let mut object = ical::parse(text).ok()?;
    split(&mut object);
    Some(object.to_string())
}

fn told(before: Option<&str>, after: Option<&str>, from: Option<Uuid>) -> Told {
    let told = Told { before: before.and_then(for_all), after: after.and_then(for_all), from };
    let size = |text: &Option<String>| text.as_ref().map_or(0, String::len);
    if size(&told.before) + size(&told.after) > MAX_TOLD { Told { from, ..Told::default() } } else { told }
}

fn principal(viewer: Viewer) -> Value {
    json!({ "principalId": viewer.user().to_string() })
}

impl Groupware {
    /// The account's task lists as the viewer sees them; the owner's first use makes the default one.
    pub async fn task_lists(&self, viewer: Viewer) -> Result<Vec<CalendarInfo>> {
        let account = viewer.account();
        if viewer.is_owner() {
            self.ensure_task_list(account).await?;
        }
        let lists = self.calendars(account).await?.into_iter().filter(|calendar| calendar.takes(Side::Tasks)).collect();
        self.as_seen(self.pool(), viewer, lists).await
    }

    /// Lists as the viewer has them: a guest with what they keep for themselves.
    pub(crate) async fn as_seen(
        &self,
        connection: impl PgExecutor<'_>,
        viewer: Viewer,
        mut lists: Vec<CalendarInfo>,
    ) -> Result<Vec<CalendarInfo>> {
        if viewer.is_owner() {
            return Ok(lists);
        }
        let own = sqlx::query!(
            "SELECT p.calendar_id, p.is_subscribed, p.data, m.tenant_id
             FROM tasklist_personal p JOIN calendars c ON c.id = p.calendar_id
                  JOIN mail_accounts m ON m.account_id = c.account_id
             WHERE p.account_id = $1 AND c.account_id = $2",
            viewer.user(),
            viewer.account(),
        )
        .fetch_all(connection)
        .await?;
        for list in &mut lists {
            let row = own.iter().find(|row| row.calendar_id == list.id);
            let personal = match row.and_then(|row| row.data.as_ref().map(|data| (row.tenant_id, data))) {
                Some((tenant, data)) => {
                    let text = self.open(tenant, &list_path(tenant, viewer.user(), list.id), data).await?;
                    serde_json::from_str(&text).map_err(|_| GroupwareError::Unreadable)?
                }
                None => ListPersonal::default(),
            };
            list.is_subscribed = row.is_some_and(|row| row.is_subscribed);
            list.is_visible = personal.is_visible.unwrap_or(true);
            list.sort_order = personal.sort_order.unwrap_or(0);
            list.task_alerts = personal.alerts;
            list.name = personal.name.unwrap_or_else(|| std::mem::take(&mut list.name));
            list.color = personal.color.or_else(|| list.color.take());
            list.timezone = personal.time_zone.or_else(|| list.timezone.take());
        }
        Ok(lists)
    }

    /// Everything `user` keeps for themselves about lists shared with them: the list, whether they subscribe, the rest.
    pub(crate) async fn personal_lists(&self, user: Uuid) -> Result<Vec<(Uuid, bool, Value)>> {
        let rows = sqlx::query!(
            "SELECT p.calendar_id, p.is_subscribed, p.data, m.tenant_id
             FROM tasklist_personal p JOIN calendars c ON c.id = p.calendar_id
                  JOIN mail_accounts m ON m.account_id = c.account_id
             WHERE p.account_id = $1 ORDER BY p.calendar_id",
            user,
        )
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let own = match &row.data {
                Some(data) => {
                    let text = self.open(row.tenant_id, &list_path(row.tenant_id, user, row.calendar_id), data).await?;
                    serde_json::from_str(&text).map_err(|_| GroupwareError::Unreadable)?
                }
                None => Value::Null,
            };
            out.push((row.calendar_id, row.is_subscribed, own));
        }
        Ok(out)
    }

    /// Changes what a guest keeps for themselves about a list; only they are told. An empty name, colour or time zone is
    /// the owner's again, alerts of `null` are none.
    pub async fn update_list_personal(&self, viewer: Viewer, list: Uuid, update: ListPersonal) -> Result<()> {
        let account = viewer.account();
        if let Some(name) = update.name.as_ref().filter(|name| !name.is_empty()) {
            crate::calendar::check_name(name)?;
        }
        if let Some(zone) = update.time_zone.as_ref().filter(|zone| !zone.is_empty()) {
            crate::calendar::check_timezone(Some(zone))?;
        }
        let mut change = self.change(account).await?;
        let tenant = change.tenant();
        let known = sqlx::query_scalar!(
            r#"SELECT 1 AS "one!" FROM calendars WHERE id = $1 AND account_id = $2 AND 'VTODO' = ANY(components)"#,
            list,
            account,
        );
        if viewer.is_owner() || known.fetch_optional(change.connection()).await?.is_none() {
            return Err(GroupwareError::NotFound("the task list"));
        }
        let path = list_path(tenant, viewer.user(), list);
        let row = sqlx::query!(
            "SELECT is_subscribed, data FROM tasklist_personal WHERE account_id = $1 AND calendar_id = $2",
            viewer.user(),
            list,
        )
        .fetch_optional(change.connection())
        .await?;
        let mut own = match row.as_ref().and_then(|row| row.data.as_ref()) {
            Some(data) => {
                serde_json::from_str(&self.open(tenant, &path, data).await?).map_err(|_| GroupwareError::Unreadable)?
            }
            None => ListPersonal::default(),
        };
        let text = |kept: &mut Option<String>, value: Option<String>| {
            if let Some(value) = value {
                *kept = Some(value).filter(|value| !value.is_empty());
            }
        };
        let touches_alerts = update.alerts.is_some() || update.time_zone.is_some() || update.is_subscribed.is_some();
        text(&mut own.name, update.name);
        text(&mut own.color, update.color);
        text(&mut own.time_zone, update.time_zone);
        own.sort_order = update.sort_order.or(own.sort_order);
        own.is_visible = update.is_visible.or(own.is_visible);
        if let Some(alerts) = update.alerts {
            own.alerts = Some(alerts).filter(|alerts| !alerts.is_null());
        }
        let subscribed = update.is_subscribed.unwrap_or_else(|| row.is_some_and(|row| row.is_subscribed));
        let json = serde_json::to_string(&own).map_err(|_| GroupwareError::Unreadable)?;
        let data = self.seal(tenant, &path, &json).await?;
        sqlx::query!(
            "INSERT INTO tasklist_personal (account_id, calendar_id, is_subscribed, data) VALUES ($1, $2, $3, $4)
             ON CONFLICT (account_id, calendar_id) DO UPDATE SET is_subscribed = excluded.is_subscribed,
                 data = excluded.data",
            viewer.user(),
            list,
            subscribed,
            data,
        )
        .execute(change.connection())
        .await?;
        let modseq = change.next_modseq().await?;
        let entry = Entry { only_for: Some(viewer.user()), ..Entry::new(ObjectType::TaskList, list, Change::Updated) };
        changes::record(change.connection(), account, modseq, entry).await?;
        if touches_alerts {
            alerts::touch_list(change.connection(), list).await?;
        }
        change.commit().await?;
        Ok(())
    }

    /// Tells everybody else who subscribes to the list that the viewer changed a task, if anything but personal
    /// properties did change.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn tell(
        &self,
        change: &mut StoreChange,
        viewer: Viewer,
        modseq: i64,
        list: Uuid,
        task: Uuid,
        before: Option<&str>,
        after: Option<&str>,
    ) -> Result<()> {
        let owner = change.account();
        // Of what is not public only the owner is told, and nobody else changes that.
        if !before.into_iter().chain(after).all(is_public) {
            return Ok(());
        }
        let people = subscribers(change.connection(), owner, list, Some(viewer.user())).await?;
        if people.is_empty() || before.zip(after).is_some_and(|(before, after)| same_for_all(before, after)) {
            return Ok(());
        }
        let kind = match (before, after) {
            (None, _) => Change::Created,
            (_, None) => Change::Destroyed,
            _ => Change::Updated,
        };
        let data = told(before, after, None);
        self.tell_all(change, modseq, &people, Tell { task, list, kind, by: &principal(viewer), data: &data }).await
    }

    /// Tells of a task that moved: who subscribes to both lists that it changed, others that it went or came.
    pub(crate) async fn tell_moved(
        &self,
        change: &mut StoreChange,
        viewer: Viewer,
        (left, arrived): (i64, i64),
        (from, to): (Uuid, Uuid),
        task: Uuid,
        text: &str,
    ) -> Result<()> {
        if !is_public(text) {
            return Ok(());
        }
        let owner = change.account();
        let old = subscribers(change.connection(), owner, from, Some(viewer.user())).await?;
        let new = subscribers(change.connection(), owner, to, Some(viewer.user())).await?;
        let by = principal(viewer);
        let both: HashSet<Uuid> = old.intersection(&new).copied().collect();
        let went: HashSet<Uuid> = old.difference(&new).copied().collect();
        let came: HashSet<Uuid> = new.difference(&old).copied().collect();
        for (people, modseq, list, kind, data) in [
            (both, arrived, to, Change::Updated, told(Some(text), Some(text), Some(from))),
            (went, left, from, Change::Destroyed, told(Some(text), None, None)),
            (came, arrived, to, Change::Created, told(None, Some(text), None)),
        ] {
            self.tell_all(change, modseq, &people, Tell { task, list, kind, by: &by, data: &data }).await?;
        }
        Ok(())
    }

    /// Tells the owner what somebody changed by mail (section 7) in a task.
    pub(crate) async fn tell_of_mail(
        &self,
        account: Uuid,
        task: Uuid,
        list: Uuid,
        sender: &str,
        before: Option<&str>,
        after: &str,
    ) -> Result<()> {
        let mut change = self.change(account).await?;
        let modseq = change.next_modseq().await?;
        let by = json!({ "calendarAddress": format!("mailto:{sender}") });
        let kind = if before.is_some() { Change::Updated } else { Change::Created };
        let data = told(before, Some(after), None);
        let tell = Tell { task, list, kind, by: &by, data: &data };
        self.tell_all(&mut change, modseq, &HashSet::from([account]), tell).await?;
        change.commit().await?;
        Ok(())
    }

    async fn tell_all(
        &self,
        change: &mut StoreChange,
        modseq: i64,
        people: &HashSet<Uuid>,
        tell: Tell<'_>,
    ) -> Result<()> {
        let (tenant, account) = (change.tenant(), change.account());
        let text = serde_json::to_string(tell.data).map_err(|_| GroupwareError::Unreadable)?;
        for person in people {
            let id = Uuid::now_v7();
            let data = self.seal(tenant, &notification_path(tenant, account, id), &text).await?;
            sqlx::query!(
                "INSERT INTO task_notifications
                     (id, account_id, recipient, task_id, calendar_id, kind, changed_by, data)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                id,
                account,
                person,
                tell.task,
                tell.list,
                tell.kind.as_str(),
                tell.by,
                data,
            )
            .execute(change.connection())
            .await?;
            let gone = sqlx::query_as!(
                Gone,
                "DELETE FROM task_notifications WHERE id IN (
                     SELECT id FROM task_notifications WHERE account_id = $1 AND recipient = $2
                     ORDER BY created_at DESC, id DESC OFFSET $3)
                 RETURNING id, recipient, calendar_id",
                account,
                person,
                MAX_NOTIFICATIONS,
            )
            .fetch_all(change.connection())
            .await?;
            forget(change, modseq, &gone).await?;
            let entry = Entry {
                only_for: Some(*person),
                ..Entry::new(ObjectType::TaskNotification, id, Change::Created).in_collection(tell.list, None)
            };
            changes::record(change.connection(), account, modseq, entry).await?;
        }
        Ok(())
    }

    /// The viewer's notifications about tasks of the account, newest first.
    pub async fn task_notifications(&self, viewer: Viewer) -> Result<Vec<TaskNotification>> {
        let account = viewer.account();
        let rows = sqlx::query!(
            "SELECT n.id, n.task_id, n.calendar_id, n.kind, n.changed_by, n.data, n.created_at, m.tenant_id
             FROM task_notifications n JOIN mail_accounts m ON m.account_id = n.account_id
             WHERE n.account_id = $1 AND n.recipient = $2 ORDER BY n.created_at DESC, n.id DESC",
            account,
            viewer.user(),
        )
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let text = self.open(row.tenant_id, &notification_path(row.tenant_id, account, row.id), &row.data).await?;
            let data: Told = serde_json::from_str(&text).map_err(|_| GroupwareError::Unreadable)?;
            out.push(TaskNotification {
                id: row.id,
                list: row.calendar_id,
                task: row.task_id,
                kind: row.kind,
                changed_by: row.changed_by,
                created_at: row.created_at.to_jiff(),
                before: data.before,
                after: data.after,
                from: data.from,
            });
        }
        Ok(out)
    }

    /// Destroys one of the viewer's notifications (JMAP `TaskNotification/set`).
    pub async fn destroy_task_notification(&self, viewer: Viewer, id: Uuid) -> Result<()> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let list = sqlx::query_scalar!(
            "DELETE FROM task_notifications WHERE id = $1 AND account_id = $2 AND recipient = $3 RETURNING calendar_id",
            id,
            account,
            viewer.user(),
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the notification"))?;
        let modseq = change.next_modseq().await?;
        let entry = Entry {
            only_for: Some(viewer.user()),
            ..Entry::new(ObjectType::TaskNotification, id, Change::Destroyed).in_collection(list, None)
        };
        changes::record(change.connection(), account, modseq, entry).await?;
        change.commit().await?;
        Ok(())
    }

    /// Removes notifications about tasks older than 30 days (KPR 0004, 16), told to whose they are as destroyed;
    /// returns how many went. For the worker.
    pub async fn prune_task_notifications(&self, limit: i64) -> Result<u64> {
        let old = sqlx::query!(
            r#"SELECT account_id, array_agg(id) AS "ids!" FROM (
                   SELECT account_id, id FROM task_notifications WHERE created_at < now() - interval '30 days'
                   LIMIT $1) AS old
               GROUP BY account_id"#,
            limit
        )
        .fetch_all(self.pool())
        .await?;
        let mut removed = 0;
        for old in old {
            let mut change = self.change(old.account_id).await?;
            let gone = sqlx::query_as!(
                Gone,
                "DELETE FROM task_notifications WHERE id = ANY($1) RETURNING id, recipient, calendar_id",
                &old.ids
            )
            .fetch_all(change.connection())
            .await?;
            if gone.is_empty() {
                continue;
            }
            let modseq = change.next_modseq().await?;
            forget(&mut change, modseq, &gone).await?;
            change.commit().await?;
            removed += gone.len() as u64;
        }
        Ok(removed)
    }
}

/// A notification that was removed, and whose it was.
struct Gone {
    id: Uuid,
    recipient: Uuid,
    calendar_id: Uuid,
}

/// Tells those whose notifications they were that they are destroyed.
async fn forget(change: &mut StoreChange, modseq: i64, gone: &[Gone]) -> Result<()> {
    let account = change.account();
    for gone in gone {
        let entry = Entry {
            only_for: Some(gone.recipient),
            ..Entry::new(ObjectType::TaskNotification, gone.id, Change::Destroyed).in_collection(gone.calendar_id, None)
        };
        changes::record(change.connection(), account, modseq, entry).await?;
    }
    Ok(())
}
