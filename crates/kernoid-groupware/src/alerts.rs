// SPDX-License-Identifier: AGPL-3.0-or-later
//! Alerts of tasks (KPR 0004, 15). `task_alerts` holds one row per task that has something to come: when the next alert
//! of anybody is due, and nothing else. Whatever may move that – the task, somebody's own lines of it, their view of
//! the list – clears the time in its transaction ([`touch`], [`touch_list`]); the worker computes it anew, reads who
//! is to be told at that time ([`Groupware::due_alerts`]), and hands on what to tell in the transaction that moves the
//! row on. When an alert is due is `kernoid_pim::alerts`.

use std::collections::{HashMap, HashSet};

use jiff::{SignedDuration, Timestamp, ToSpan, tz::TimeZone};
use jiff_sqlx::ToSqlx;
use kernoid_pim::{Component, alerts, ical, jscalendar, tz};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    CalendarInfo, Groupware, GroupwareError, Result, Viewer, event_path,
    privacy::{self, Shown},
};

/// What was missed by more than this, after an outage, is not set off any more.
const MISSED: SignedDuration = SignedDuration::from_hours(24);
/// When a task that could not be read is tried again.
const AGAIN: SignedDuration = SignedDuration::from_hours(1);

/// An alert of one person that is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskAlert {
    pub person: Uuid,
    /// Whose task it is.
    pub account: Uuid,
    pub task: Uuid,
    pub uid: String,
    /// The id of the alert in the task, or among the list's default alerts.
    pub alert: String,
    /// The instance of a task that repeats.
    pub recurrence_id: Option<String>,
    /// With the action `email`: what to write.
    pub email: Option<AlertText>,
}

/// What a message about an alert says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertText {
    pub title: String,
    /// When the task begins or is due, and the zone this is in: the task's, or else the list's.
    pub when: Option<(jiff::civil::DateTime, String)>,
    /// It is shown without the time of day.
    pub without_time: bool,
}

impl TaskAlert {
    /// The `TaskAlert` that is pushed (draft-ietf-jmap-tasks, 5.4): ids, and nothing the task says.
    pub fn to_json(&self) -> Value {
        json!({
            "@type": "TaskAlert",
            "accountId": self.account.to_string(),
            "taskId": self.task.to_string(),
            "uid": self.uid,
            "recurrenceId": self.recurrence_id,
            "alertId": self.alert,
        })
    }
}

/// Alerts that are due, in the transaction that takes them: what is to come of them goes in there too ([`Self::connection`]),
/// so that each is told once or, given up, still due.
#[derive(Debug)]
pub struct DueAlerts {
    tx: Transaction<'static, Postgres>,
    pub alerts: Vec<TaskAlert>,
    /// How many tasks were looked at.
    pub tasks: usize,
}

impl DueAlerts {
    pub fn connection(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<()> {
        Ok(self.tx.commit().await?)
    }
}

/// A task changed, or somebody's own lines of it: its next alert is to be computed anew. What was due before now stays
/// due; what the change makes due before now is not.
pub(crate) async fn touch(connection: &mut PgConnection, task: Uuid) -> Result<()> {
    touch_tasks(connection, Some(task), None).await
}

/// The same for the tasks of a list, whose view by somebody – alerts, time zone, subscription – changed.
pub(crate) async fn touch_list(connection: &mut PgConnection, list: Uuid) -> Result<()> {
    touch_tasks(connection, None, Some(list)).await
}

async fn touch_tasks(connection: &mut PgConnection, task: Option<Uuid>, list: Option<Uuid>) -> Result<()> {
    // A task that is done keeps its row, if it has one, until the worker sees that nothing is to come.
    sqlx::query!(
        "INSERT INTO task_alerts (event_id)
         SELECT id FROM calendar_events
         WHERE component = 'VTODO' AND open AND (id = $1 OR calendar_id = $2)
         ON CONFLICT (event_id) DO UPDATE SET due = NULL,
             since = CASE WHEN task_alerts.due IS NULL THEN task_alerts.since
                          ELSE greatest(task_alerts.since, least(task_alerts.due, now())) END",
        task,
        list,
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// A task as the worker reads it.
struct Row {
    id: Uuid,
    account: Uuid,
    tenant: Uuid,
    list: Uuid,
    uid: String,
    open: bool,
    data: Vec<u8>,
}

/// A person who subscribes to a list, and whether they may read it now.
struct Subscriber {
    list: Uuid,
    person: Uuid,
    may: bool,
}

fn defaults_of(list: &CalendarInfo) -> alerts::Defaults {
    let of = |key: &str| {
        let alerts = list.task_alerts.as_ref().and_then(|alerts| alerts.get(key));
        alerts.and_then(Value::as_object).cloned().unwrap_or_default()
    };
    alerts::Defaults { with_time: of("withTime"), without_time: of("withoutTime") }
}

/// What a message says about the task, or its instance `due` is for.
fn text_of(calendar: &Component, due: &alerts::Due, zone: &TimeZone) -> AlertText {
    let task = jscalendar::from_icalendar(calendar).into_iter().next().unwrap_or_default();
    let patch = due.recurrence_id.as_ref().and_then(|key| task.get("recurrenceOverrides")?.get(key)?.as_object());
    let says = |key: &str| patch.and_then(|patch| patch.get(key)).or_else(|| task.get(key));
    let zone = says("timeZone").and_then(Value::as_str).and_then(tz::iana).unwrap_or_else(|| zone.clone());
    AlertText {
        title: says("title").and_then(Value::as_str).unwrap_or_default().trim().to_owned(),
        when: due.of.map(|at| (zone.to_datetime(at), zone.iana_name().unwrap_or("UTC").to_owned())),
        without_time: says("showWithoutTime") == Some(&Value::Bool(true)),
    }
}

impl Groupware {
    /// Takes up to `limit` tasks with alerts due until `now`, or whose next is not known, and moves them on; what they
    /// set off is in the answer. No other worker sees them until it is committed. For the worker.
    pub async fn due_alerts(&self, now: Timestamp, limit: i64) -> Result<DueAlerts> {
        let mut tx = self.pool().begin().await?;
        // First the rows, then what is in the tasks: a change of a task clears its row before it commits, so that what
        // is read here is not older than the row.
        let marks = sqlx::query!(
            "SELECT event_id, since FROM task_alerts WHERE due IS NULL OR due <= $1
             ORDER BY due NULLS FIRST LIMIT $2 FOR UPDATE SKIP LOCKED",
            now.to_sqlx(),
            limit,
        )
        .fetch_all(&mut *tx)
        .await?;
        let since: HashMap<Uuid, Timestamp> = marks.iter().map(|mark| (mark.event_id, mark.since.to_jiff())).collect();
        let ids: Vec<Uuid> = since.keys().copied().collect();
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT e.id, e.account_id AS account, m.tenant_id AS tenant, e.calendar_id AS list, e.uid, e.open, e.data
               FROM calendar_events e JOIN mail_accounts m ON m.account_id = e.account_id
               WHERE e.id = ANY($1)"#,
            &ids,
        )
        .fetch_all(&mut *tx)
        .await?;
        let lists: HashSet<Uuid> = rows.iter().map(|row| row.list).collect();
        let subscribers = subscribers(&mut tx, &lists.into_iter().collect::<Vec<_>>()).await?;
        let mut seen = HashMap::new();
        let mut out = DueAlerts { tx, alerts: Vec::new(), tasks: marks.len() };
        for row in rows {
            let from = since[&row.id].max(now - MISSED);
            let people = subscribers.iter().filter(|subscriber| subscriber.list == row.list);
            let next = match self.look(&mut out.tx, &row, people, &mut seen, from, now, &mut out.alerts).await {
                Ok(next) => next,
                // It must not hold up the others.
                Err(error) => {
                    tracing::warn!(%error, task = %row.id, "the alerts of a task");
                    sqlx::query!(
                        "UPDATE task_alerts SET due = $2 WHERE event_id = $1",
                        row.id,
                        (now + AGAIN).to_sqlx()
                    )
                    .execute(&mut *out.tx)
                    .await?;
                    continue;
                }
            };
            match next {
                Some(next) => {
                    sqlx::query!(
                        "UPDATE task_alerts SET since = $2, due = $3 WHERE event_id = $1",
                        row.id,
                        (now + 1.microsecond()).to_sqlx(),
                        next.to_sqlx(),
                    )
                    .execute(&mut *out.tx)
                    .await?;
                }
                None => {
                    sqlx::query!("DELETE FROM task_alerts WHERE event_id = $1", row.id).execute(&mut *out.tx).await?;
                }
            }
        }
        Ok(out)
    }

    /// Adds what is due of a task from `since` until `now`, for everybody who has the list; when to look again. Reads on
    /// the caller's connection: one more from the pool, while it holds a transaction, may never come.
    #[allow(clippy::too_many_arguments)]
    async fn look(
        &self,
        connection: &mut PgConnection,
        row: &Row,
        people: impl Iterator<Item = &Subscriber>,
        seen: &mut HashMap<(Uuid, Uuid), Vec<CalendarInfo>>,
        since: Timestamp,
        now: Timestamp,
        out: &mut Vec<TaskAlert>,
    ) -> Result<Option<Timestamp>> {
        if !row.open {
            return Ok(None);
        }
        let text = self.open(row.tenant, &event_path(row.tenant, row.account, row.id), &row.data).await?;
        let mut next: Option<Timestamp> = None;
        let mut due = Vec::new();
        for Subscriber { person, may, .. } in people {
            let viewer = Viewer::of(*person, row.account);
            let calendar = if viewer.is_owner() {
                ical::parse(&text)
            } else {
                // Of what is not public nobody else is reminded: they cannot have alerts on it.
                if privacy::shown(&text) != Shown::Whole {
                    continue;
                }
                let own = self.personal(&mut *connection, viewer, row.tenant, &[row.id]).await?;
                ical::parse(&Self::with_personal(&text, own.get(&row.id))?)
            };
            let calendar = calendar.map_err(|_| GroupwareError::Unreadable)?;
            let lists = match seen.entry((*person, row.account)) {
                std::collections::hash_map::Entry::Occupied(known) => known.into_mut(),
                std::collections::hash_map::Entry::Vacant(new) => {
                    let lists = self.calendars_on(connection, row.tenant, row.account).await?;
                    new.insert(self.as_seen(&mut *connection, viewer, lists).await?)
                }
            };
            let Some(list) = lists.iter().find(|list| list.id == row.list) else { continue };
            let zone = list.timezone.as_deref().and_then(tz::iana).unwrap_or(TimeZone::UTC);
            let look = alerts::look(&calendar, &defaults_of(list), &zone, since, now);
            next = [next, look.next].into_iter().flatten().min();
            // Who may not read it now may again later: the time is kept, nothing is told.
            for found in look.due.into_iter().filter(|_| *may) {
                due.push(TaskAlert {
                    person: *person,
                    account: row.account,
                    task: row.id,
                    uid: row.uid.clone(),
                    email: found.email.then(|| text_of(&calendar, &found, &zone)),
                    alert: found.alert,
                    recurrence_id: found.recurrence_id,
                });
            }
        }
        out.extend(due);
        Ok(next)
    }
}

/// Who subscribes to these lists: their owner, and guests, of whom the level of the grant is read too.
async fn subscribers(connection: &mut PgConnection, lists: &[Uuid]) -> Result<Vec<Subscriber>> {
    Ok(sqlx::query_as!(
        Subscriber,
        r#"SELECT c.id AS "list!", c.account_id AS "person!", a.active AS "may!"
           FROM calendars c JOIN accounts a ON a.id = c.account_id
           WHERE c.id = ANY($1) AND c.is_subscribed
           UNION ALL
           SELECT p.calendar_id, p.account_id, a.active AND EXISTS (
                      SELECT 1 FROM collection_access g
                      WHERE g.owner_id = c.account_id AND g.collection_id = c.id AND g.level <> 'freebusy'
                        AND (g.grantee_account = p.account_id
                             OR g.grantee_group IN (SELECT group_id FROM group_members m
                                                    WHERE m.account_id = p.account_id)))
           FROM tasklist_personal p JOIN calendars c ON c.id = p.calendar_id JOIN accounts a ON a.id = p.account_id
           WHERE p.calendar_id = ANY($1) AND p.is_subscribed AND p.account_id <> c.account_id"#,
        lists,
    )
    .fetch_all(connection)
    .await?)
}
