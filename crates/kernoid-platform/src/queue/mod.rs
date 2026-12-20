// SPDX-License-Identifier: AGPL-3.0-or-later
//! A durable queue of jobs in PostgreSQL (KPR 0018, 3) – building block D of KPR 0014, for kernoid and for programs:
//!
//! - [`Queue`]: adding jobs in the caller's transaction, schedules, and what the operator does – list, retry, cancel;
//! - [`worker`]: the loop that runs jobs in a program's own process (kernoid's role `worker`);
//! - [`runner`]: the protocol of runners – workers outside the program, over HTTPS (KPR 0018, 4).
//!
//! The rules – cron, missed runs, backoff, what a job is – are kernoid-jobs', the same as on devices. The tables
//! (`queue_*`) live in the database of the program's transactions: kernoid's own history names the migration, a
//! program runs [`MIGRATOR`] in its schema (history table `_kernoid_queue_migrations`) and grants its runtime role
//! with `SELECT queue_grant_runtime('<role>')`.

use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_jobs::queue::{NewSchedule, ScheduleText, StoredSchedule};
use kernoid_jobs::{Backoff, KeyMode, NewJob, State, due_runs};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub use kernoid_jobs;

pub mod runner;
pub mod worker;

/// The queue's migrations for a program's own schema; kernoid's history (kernoid-store) names the same files.
pub static MIGRATOR: std::sync::LazyLock<sqlx::migrate::Migrator> = std::sync::LazyLock::new(|| {
    let mut migrator = sqlx::migrate!("./migrations/queue");
    migrator.dangerous_set_table_name("_kernoid_queue_migrations");
    migrator
});

/// The key that keeps the jobs of a schedule from running beside each other.
pub fn schedule_key(name: &str) -> String {
    format!("schedule:{name}")
}

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    #[error("{0}")]
    Invalid(String),
    #[error("no such job")]
    NotFound,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<kernoid_jobs::JobError> for QueueError {
    fn from(error: kernoid_jobs::JobError) -> QueueError {
        QueueError::Invalid(error.to_string())
    }
}

/// What adding gave: the job, and whether it is new or the one of its deduping key that waited already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct JobRef {
    pub id: Uuid,
    pub added: bool,
}

/// A job as the operator sees it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct JobView {
    pub id: Uuid,
    pub kind: String,
    pub payload: serde_json::Value,
    pub state: State,
    pub priority: i16,
    pub run_at: Timestamp,
    pub attempts: u32,
    pub max_attempts: u32,
    pub key: Option<String>,
    pub key_mode: Option<KeyMode>,
    pub worker: Option<String>,
    pub lease_until: Option<Timestamp>,
    pub last_error: Option<String>,
    pub requires: Option<Vec<String>>,
    pub schedule: Option<String>,
    pub scheduled_for: Option<Timestamp>,
    pub created_at: Timestamp,
    pub finished_at: Option<Timestamp>,
}

/// Which jobs `list` gives, newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct JobFilter {
    pub state: Option<State>,
    pub kind: Option<String>,
    /// At most this many (100 when 0, never more than 1000).
    #[serde(default)]
    pub limit: u32,
    /// Only jobs made before this one (paging: ids are UUIDv7).
    pub before: Option<Uuid>,
}

/// A schedule as the operator sees it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ScheduleView {
    pub name: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub cron: Option<String>,
    pub zone: Option<String>,
    pub at: Option<Timestamp>,
    pub missed: String,
    pub last_run: Option<Timestamp>,
    pub next_run: Option<Timestamp>,
    pub paused: bool,
}

/// How an attempt ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Done,
    /// Ready again after `after`.
    Retry {
        after: Duration,
        error: String,
    },
    Failed {
        error: String,
    },
}

/// A job claimed for an attempt.
#[derive(Debug, Clone, PartialEq)]
pub struct Claimed {
    pub id: Uuid,
    pub kind: String,
    pub payload: serde_json::Value,
    pub attempt: u32,
    pub max_attempts: u32,
    pub schedule: Option<String>,
    pub scheduled_for: Option<Timestamp>,
}

/// The queue in a database.
#[derive(Debug, Clone)]
pub struct Queue {
    pool: PgPool,
    backoff: Backoff,
}

fn seconds(duration: Duration) -> f64 {
    duration.as_secs_f64()
}

fn view(row: ViewRow) -> JobView {
    JobView {
        id: row.id,
        kind: row.kind,
        payload: row.payload,
        state: State::from_text(&row.state).unwrap_or(State::Failed),
        priority: row.priority,
        run_at: row.run_at.to_jiff(),
        attempts: row.attempts.max(0) as u32,
        max_attempts: row.max_attempts.max(1) as u32,
        key: row.key,
        key_mode: row.key_mode.as_deref().and_then(KeyMode::from_text),
        worker: row.worker,
        lease_until: row.lease_until.map(|at| at.to_jiff()),
        last_error: row.last_error,
        requires: row.requires,
        schedule: row.schedule,
        scheduled_for: row.scheduled_for.map(|at| at.to_jiff()),
        created_at: row.created_at.to_jiff(),
        finished_at: row.finished_at.map(|at| at.to_jiff()),
    }
}

struct ViewRow {
    id: Uuid,
    kind: String,
    payload: serde_json::Value,
    state: String,
    priority: i16,
    run_at: jiff_sqlx::Timestamp,
    attempts: i32,
    max_attempts: i32,
    key: Option<String>,
    key_mode: Option<String>,
    worker: Option<String>,
    lease_until: Option<jiff_sqlx::Timestamp>,
    last_error: Option<String>,
    requires: Option<Vec<String>>,
    schedule: Option<String>,
    scheduled_for: Option<jiff_sqlx::Timestamp>,
    created_at: jiff_sqlx::Timestamp,
    finished_at: Option<jiff_sqlx::Timestamp>,
}

/// Whether an error is a unique violation – the queue's indexes saying no.
fn unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

impl Queue {
    pub fn new(pool: PgPool) -> Queue {
        Queue { pool, backoff: Backoff::default() }
    }

    pub fn with_backoff(mut self, backoff: Backoff) -> Queue {
        self.backoff = backoff;
        self
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn backoff(&self) -> &Backoff {
        &self.backoff
    }

    /// The channel `add` and finishing exclusive jobs `NOTIFY` – `queue_` and the schema, so that kernoid and a program
    /// in schemas of one database do not wake each other.
    pub async fn channel(&self) -> Result<String, QueueError> {
        Ok(sqlx::query_scalar!(r#"SELECT 'queue_' || current_schema() AS "channel!""#).fetch_one(&self.pool).await?)
    }

    /// Adds a job in the caller's transaction: it exists exactly when the caller commits. A job of a deduping key that
    /// waits already is not added again – the one waiting is returned.
    pub async fn add(&self, connection: &mut PgConnection, job: NewJob) -> Result<JobRef, QueueError> {
        job.check()?;
        let (key, mode) = match &job.key {
            Some((key, mode)) => (Some(key.as_str()), Some(mode.as_str())),
            None => (None, None),
        };
        let run_at = job.run_at.map(|at| at.to_sqlx());
        // The one waiting may be claimed between the insert and the look: then the insert goes through next time.
        for _ in 0..3 {
            let id = Uuid::now_v7();
            let added = sqlx::query_scalar!(
                "INSERT INTO queue_jobs (id, kind, payload, key, key_mode, state, priority, run_at, max_attempts, requires)
                 VALUES ($1, $2, $3, $4, $5, 'ready', $6, COALESCE($7, now()), $8, $9)
                 ON CONFLICT (key) WHERE state = 'ready' AND key_mode = 'dedupe' DO NOTHING
                 RETURNING id",
                id,
                job.kind,
                job.payload,
                key,
                mode,
                job.priority,
                run_at as Option<jiff_sqlx::Timestamp>,
                job.max_attempts.min(i32::MAX as u32) as i32,
                job.requires.as_deref() as Option<&[String]>,
            )
            .fetch_optional(&mut *connection)
            .await?;
            if let Some(id) = added {
                sqlx::query!("SELECT pg_notify('queue_' || current_schema(), $1)", job.kind)
                    .execute(&mut *connection)
                    .await?;
                return Ok(JobRef { id, added: true });
            }
            let waiting = sqlx::query_scalar!(
                "SELECT id FROM queue_jobs WHERE key = $1 AND state = 'ready' AND key_mode = 'dedupe'",
                key
            )
            .fetch_optional(&mut *connection)
            .await?;
            if let Some(id) = waiting {
                return Ok(JobRef { id, added: false });
            }
        }
        Err(QueueError::Invalid("the job's key keeps changing hands; try again".into()))
    }

    /// Adds a job in a transaction of its own.
    pub async fn add_now(&self, job: NewJob) -> Result<JobRef, QueueError> {
        let mut transaction = self.pool.begin().await?;
        let added = self.add(&mut transaction, job).await?;
        transaction.commit().await?;
        Ok(added)
    }

    /// Keeps a schedule under its name, in the caller's transaction. One that exists is replaced and keeps its last
    /// run; a new cron schedule owes its first run after now, a new instant once it is due (at once when it is behind).
    pub async fn schedule(&self, connection: &mut PgConnection, schedule: NewSchedule) -> Result<(), QueueError> {
        let text = ScheduleText::of(&schedule.schedule)?;
        if schedule.name.is_empty() || schedule.name.len() > 200 || schedule.kind.is_empty() {
            return Err(QueueError::Invalid("a schedule has a name and a kind of 1 to 200 bytes".into()));
        }
        sqlx::query!(
            "INSERT INTO queue_schedules (name, kind, payload, cron, zone, at, missed, last_run, paused, max_attempts)
             VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $4::text IS NULL THEN NULL ELSE now() END, $8, $9)
             ON CONFLICT (name) DO UPDATE SET kind = excluded.kind, payload = excluded.payload, cron = excluded.cron,
               zone = excluded.zone, at = excluded.at, missed = excluded.missed, paused = excluded.paused,
               max_attempts = excluded.max_attempts,
               last_run = CASE WHEN (queue_schedules.cron IS NULL) = (excluded.cron IS NULL)
                               AND queue_schedules.at IS NOT DISTINCT FROM excluded.at
                               THEN queue_schedules.last_run ELSE excluded.last_run END",
            schedule.name,
            schedule.kind,
            schedule.payload,
            text.cron,
            text.zone,
            text.at.map(|at| at.to_sqlx()) as Option<jiff_sqlx::Timestamp>,
            text.missed,
            schedule.paused,
            schedule.max_attempts.min(i32::MAX as u32) as i32,
        )
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    /// Keeps a schedule in a transaction of its own.
    pub async fn schedule_now(&self, schedule: NewSchedule) -> Result<(), QueueError> {
        let mut connection = self.pool.acquire().await?;
        self.schedule(&mut connection, schedule).await
    }

    pub async fn remove_schedule(&self, name: &str) -> Result<bool, QueueError> {
        let removed = sqlx::query!("DELETE FROM queue_schedules WHERE name = $1", name).execute(&self.pool).await?;
        Ok(removed.rows_affected() == 1)
    }

    pub async fn pause_schedule(&self, name: &str, paused: bool) -> Result<bool, QueueError> {
        let changed = sqlx::query!("UPDATE queue_schedules SET paused = $2 WHERE name = $1", name, paused)
            .execute(&self.pool)
            .await?;
        Ok(changed.rows_affected() == 1)
    }

    async fn stored_schedules(&self) -> Result<Vec<StoredSchedule>, QueueError> {
        let rows = sqlx::query!(
            "SELECT name, kind, payload, cron, zone, at, missed, last_run, paused FROM queue_schedules ORDER BY name"
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| StoredSchedule {
                name: row.name,
                kind: row.kind,
                payload: row.payload,
                text: ScheduleText {
                    cron: row.cron,
                    zone: row.zone,
                    at: row.at.map(|at| at.to_jiff()),
                    missed: row.missed,
                },
                last_run: row.last_run.map(|at| at.to_jiff()),
                paused: row.paused,
            })
            .collect())
    }

    /// The schedules, with their next runs.
    pub async fn schedules(&self) -> Result<Vec<ScheduleView>, QueueError> {
        let now = self.now().await?;
        Ok(self
            .stored_schedules()
            .await?
            .into_iter()
            .map(|stored| {
                let schedule = stored.text.schedule().ok();
                let next_run = schedule.and_then(|schedule| match stored.last_run {
                    Some(last) => schedule.next(last),
                    None => schedule.next(Timestamp::MIN),
                });
                ScheduleView {
                    name: stored.name,
                    kind: stored.kind,
                    payload: stored.payload,
                    cron: stored.text.cron,
                    zone: stored.text.zone,
                    at: stored.text.at,
                    missed: stored.text.missed,
                    last_run: stored.last_run,
                    next_run: next_run.map(|next| next.max(now)),
                    paused: stored.paused,
                }
            })
            .collect())
    }

    /// The database's clock – the one leases, runs and backoff count by.
    pub async fn now(&self) -> Result<Timestamp, QueueError> {
        Ok(sqlx::query_scalar!(r#"SELECT now() AS "now!""#).fetch_one(&self.pool).await?.to_jiff())
    }

    /// Makes the jobs of runs that schedules owe now: each run exactly once, however many workers do this at once –
    /// the schedule's last run moves only from what was read, and `(schedule, scheduled_for)` is unique. Returns the
    /// jobs made and the next run of any schedule.
    pub async fn make_due_runs(&self) -> Result<(usize, Option<Timestamp>), QueueError> {
        let now = self.now().await?;
        let mut made = 0;
        let mut next: Option<Timestamp> = None;
        for stored in self.stored_schedules().await? {
            if stored.paused {
                continue;
            }
            let Ok(schedule) = stored.text.schedule() else {
                tracing::warn!(schedule = stored.name, "a schedule that cannot be read; skipped");
                continue;
            };
            let runs = due_runs(&schedule, stored.last_run, now);
            // Nothing due: nothing to write. Runs skipped (`Missed::Skip`): the schedule moves on without a job.
            let nothing_due = stored.last_run.is_none_or(|last| schedule.next(last).is_none_or(|run| run > now));
            let mut last = stored.last_run;
            if !(runs.is_empty() && nothing_due) {
                let moved_to = runs.last().copied().unwrap_or(now);
                made += self.make_runs(&stored, &runs, moved_to).await?;
                last = Some(moved_to);
            }
            let upcoming = schedule.next(last.unwrap_or(Timestamp::MIN));
            if let Some(upcoming) = upcoming {
                next = Some(next.map_or(upcoming, |next| next.min(upcoming)));
            }
        }
        Ok((made, next))
    }

    async fn make_runs(
        &self,
        stored: &StoredSchedule,
        runs: &[Timestamp],
        last: Timestamp,
    ) -> Result<usize, QueueError> {
        let mut transaction = self.pool.begin().await?;
        let moved = sqlx::query_scalar!(
            "UPDATE queue_schedules SET last_run = $3 WHERE name = $1 AND last_run IS NOT DISTINCT FROM $2
             RETURNING max_attempts",
            stored.name,
            stored.last_run.map(|at| at.to_sqlx()) as Option<jiff_sqlx::Timestamp>,
            last.to_sqlx() as jiff_sqlx::Timestamp,
        )
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(max_attempts) = moved else { return Ok(0) };
        let mut made = 0;
        let key = schedule_key(&stored.name);
        for run in runs {
            let inserted = sqlx::query!(
                "INSERT INTO queue_jobs (id, kind, payload, key, key_mode, state, priority, run_at, max_attempts,
                   schedule, scheduled_for)
                 SELECT $1, kind, payload, $3, 'exclusive', 'ready', priority, $4, $5, name, $4
                 FROM queue_schedules WHERE name = $2
                 ON CONFLICT (schedule, scheduled_for) WHERE schedule IS NOT NULL DO NOTHING",
                Uuid::now_v7(),
                stored.name,
                key,
                run.to_sqlx() as jiff_sqlx::Timestamp,
                max_attempts,
            )
            .execute(&mut *transaction)
            .await?;
            made += inserted.rows_affected() as usize;
        }
        if made > 0 {
            sqlx::query!("SELECT pg_notify('queue_' || current_schema(), $1)", stored.kind)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        Ok(made)
    }

    /// Takes the most urgent due job of one of `kinds` for an attempt – never one for runners, never one of an
    /// exclusive key that runs already.
    pub async fn claim(&self, kinds: &[String], worker: &str, lease: Duration) -> Result<Option<Claimed>, QueueError> {
        for _ in 0..5 {
            let claimed = sqlx::query!(
                r#"UPDATE queue_jobs SET state = 'running', worker = $2, attempts = attempts + 1, cancelling = false,
                     lease_until = now() + $3::float8 * interval '1 second'
                   WHERE id = (
                     SELECT id FROM queue_jobs j
                     WHERE state = 'ready' AND run_at <= now() AND requires IS NULL AND kind = ANY($1)
                       AND NOT (key_mode = 'exclusive' AND EXISTS (
                         SELECT 1 FROM queue_jobs r WHERE r.key = j.key AND r.state = 'running' AND r.key_mode = 'exclusive'))
                     ORDER BY priority DESC, run_at LIMIT 1
                     FOR UPDATE SKIP LOCKED)
                   RETURNING id, kind, payload, attempts, max_attempts, schedule, scheduled_for"#,
                kinds,
                worker,
                seconds(lease),
            )
            .fetch_optional(&self.pool)
            .await;
            match claimed {
                Ok(row) => {
                    return Ok(row.map(|row| Claimed {
                        id: row.id,
                        kind: row.kind,
                        payload: row.payload,
                        attempt: row.attempts.max(1) as u32,
                        max_attempts: row.max_attempts.max(1) as u32,
                        schedule: row.schedule,
                        scheduled_for: row.scheduled_for.map(|at| at.to_jiff()),
                    }));
                }
                // Another worker took one of the same exclusive key at the same moment: look again.
                Err(error) if unique_violation(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    /// Moves the lease of a job `worker` holds. `None`: it holds it no longer; `Some(true)`: the job was cancelled.
    pub async fn renew(&self, job: Uuid, worker: &str, lease: Duration) -> Result<Option<bool>, QueueError> {
        Ok(sqlx::query_scalar!(
            "UPDATE queue_jobs SET lease_until = now() + $3::float8 * interval '1 second'
             WHERE id = $1 AND worker = $2 AND state = 'running'
             RETURNING cancelling",
            job,
            worker,
            seconds(lease),
        )
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Ends an attempt of a job `worker` holds – in one statement that checks it still does, so that a worker whose
    /// lease was taken does not overwrite the new owner's state. False when it no longer held it.
    pub async fn finish(&self, job: Uuid, worker: &str, end: &End) -> Result<bool, QueueError> {
        let key = match end {
            End::Done => {
                sqlx::query_scalar!(
                    "UPDATE queue_jobs SET state = CASE WHEN cancelling THEN 'cancelled' ELSE 'done' END,
                   finished_at = now(), lease_until = NULL
                 WHERE id = $1 AND worker = $2 AND state = 'running'
                 RETURNING key",
                    job,
                    worker
                )
                .fetch_optional(&self.pool)
                .await?
            }
            End::Retry { after, error } => {
                sqlx::query_scalar!(
                    "UPDATE queue_jobs SET state = CASE WHEN cancelling THEN 'cancelled' ELSE 'ready' END,
                   run_at = now() + $3::float8 * interval '1 second', last_error = $4, lease_until = NULL,
                   worker = NULL, finished_at = CASE WHEN cancelling THEN now() END
                 WHERE id = $1 AND worker = $2 AND state = 'running'
                 RETURNING key",
                    job,
                    worker,
                    seconds(*after),
                    kernoid_jobs::job::cut_error(error),
                )
                .fetch_optional(&self.pool)
                .await?
            }
            End::Failed { error } => {
                sqlx::query_scalar!(
                    "UPDATE queue_jobs SET state = CASE WHEN cancelling THEN 'cancelled' ELSE 'failed' END,
                   last_error = $3, finished_at = now(), lease_until = NULL
                 WHERE id = $1 AND worker = $2 AND state = 'running'
                 RETURNING key",
                    job,
                    worker,
                    kernoid_jobs::job::cut_error(error),
                )
                .fetch_optional(&self.pool)
                .await?
            }
        };
        // Another job of the key may wait for this one.
        if let Some(Some(key)) = &key {
            sqlx::query!("SELECT pg_notify('queue_' || current_schema(), $1)", key).execute(&self.pool).await?;
        }
        Ok(key.is_some())
    }

    /// Puts running jobs whose lease ended back to `ready` – `failed` when their attempts are used up, `cancelled` when
    /// they were cancelled. Returns how many.
    pub async fn reclaim(&self) -> Result<u64, QueueError> {
        let reclaimed = sqlx::query!(
            "UPDATE queue_jobs SET
               state = CASE WHEN cancelling THEN 'cancelled'
                            WHEN attempts >= max_attempts THEN 'failed' ELSE 'ready' END,
               last_error = CASE WHEN cancelling THEN last_error ELSE 'the lease ended' END,
               finished_at = CASE WHEN cancelling OR attempts >= max_attempts THEN now() END,
               lease_until = NULL, worker = NULL
             WHERE state = 'running' AND lease_until < now()"
        )
        .execute(&self.pool)
        .await?;
        Ok(reclaimed.rows_affected())
    }

    /// A failed or cancelled job ready again, its attempts from the start. False when it was neither – or when one of
    /// its deduping key waits already.
    pub async fn retry(&self, job: Uuid) -> Result<bool, QueueError> {
        let retried = sqlx::query!(
            "UPDATE queue_jobs SET state = 'ready', attempts = 0, run_at = now(), finished_at = NULL, cancelling = false
             WHERE id = $1 AND state IN ('failed', 'cancelled')
             RETURNING kind",
            job
        )
        .fetch_optional(&self.pool)
        .await;
        match retried {
            Ok(Some(row)) => {
                sqlx::query!("SELECT pg_notify('queue_' || current_schema(), $1)", row.kind)
                    .execute(&self.pool)
                    .await?;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(error) if unique_violation(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Cancels a job that has not ended: a waiting one at once, a running one when its worker next renews its lease
    /// (its handler sees `JobContext::cancelled`). False when it had ended.
    pub async fn cancel(&self, job: Uuid) -> Result<bool, QueueError> {
        let cancelled = sqlx::query!(
            "UPDATE queue_jobs SET
               state = CASE state WHEN 'ready' THEN 'cancelled' ELSE state END,
               finished_at = CASE state WHEN 'ready' THEN now() ELSE finished_at END,
               cancelling = (state = 'running')
             WHERE id = $1 AND state IN ('ready', 'running')",
            job
        )
        .execute(&self.pool)
        .await?;
        Ok(cancelled.rows_affected() == 1)
    }

    pub async fn job(&self, job: Uuid) -> Result<Option<JobView>, QueueError> {
        let row = sqlx::query_as!(
            ViewRow,
            "SELECT id, kind, payload, state, priority, run_at, attempts, max_attempts, key, key_mode, worker,
               lease_until, last_error, requires, schedule, scheduled_for, created_at, finished_at
             FROM queue_jobs WHERE id = $1",
            job
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(view))
    }

    pub async fn list(&self, filter: &JobFilter) -> Result<Vec<JobView>, QueueError> {
        let limit = if filter.limit == 0 { 100 } else { filter.limit.min(1000) };
        let rows = sqlx::query_as!(
            ViewRow,
            "SELECT id, kind, payload, state, priority, run_at, attempts, max_attempts, key, key_mode, worker,
               lease_until, last_error, requires, schedule, scheduled_for, created_at, finished_at
             FROM queue_jobs
             WHERE ($1::text IS NULL OR state = $1) AND ($2::text IS NULL OR kind = $2) AND ($3::uuid IS NULL OR id < $3)
             ORDER BY id DESC LIMIT $4",
            filter.state.map(State::as_str),
            filter.kind,
            filter.before,
            i64::from(limit),
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(view).collect())
    }

    /// Removes jobs that ended `done` or `cancelled` more than `keep` ago – those of schedules after `keep_scheduled`;
    /// failed ones stay until someone handles them. At most 10 000 a call.
    pub async fn remove_ended(&self, keep: Duration, keep_scheduled: Duration) -> Result<u64, QueueError> {
        let removed = sqlx::query!(
            "DELETE FROM queue_jobs WHERE id IN (
               SELECT id FROM queue_jobs WHERE state IN ('done', 'cancelled')
                 AND finished_at < now() - (CASE WHEN schedule IS NULL THEN $1::float8 ELSE $2::float8 END) * interval '1 second'
               LIMIT 10000)",
            seconds(keep),
            seconds(keep_scheduled),
        )
        .execute(&self.pool)
        .await?;
        Ok(removed.rows_affected())
    }

    /// The earliest `run_at` of a waiting job of `kinds`.
    pub async fn next_due(&self, kinds: &[String]) -> Result<Option<Timestamp>, QueueError> {
        Ok(sqlx::query_scalar!(
            "SELECT min(run_at) FROM queue_jobs WHERE state = 'ready' AND requires IS NULL AND kind = ANY($1)",
            kinds
        )
        .fetch_one(&self.pool)
        .await?
        .map(|at| at.to_jiff()))
    }

    /// What the metrics show: jobs per state and kind, and how long the oldest due job has waited.
    pub async fn record_metrics(&self) -> Result<(), QueueError> {
        let counts = sqlx::query!(
            r#"SELECT state AS "state!", kind AS "kind!", count(*) AS "count!" FROM queue_jobs GROUP BY state, kind"#
        )
        .fetch_all(&self.pool)
        .await?;
        for row in counts {
            crate::metrics::gauge(
                "kernoid_queue_jobs",
                &[("state", &row.state), ("kind", &row.kind)],
                row.count as f64,
            );
        }
        let lag = sqlx::query_scalar!(
            r#"SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(run_at))::float8, 0) AS "lag!"
               FROM queue_jobs WHERE state = 'ready' AND run_at <= now()"#
        )
        .fetch_one(&self.pool)
        .await?;
        crate::metrics::gauge("kernoid_queue_lag_seconds", &[], lag);
        Ok(())
    }
}
