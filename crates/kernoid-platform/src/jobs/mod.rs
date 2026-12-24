// SPDX-License-Identifier: AGPL-3.0-or-later
//! A durable queue of jobs in PostgreSQL or SQLite (KPR 0018, 3) – building block D of KPR 0008, for kernoid and for
//! programs:
//!
//! - [`Queue`]: adding jobs in the caller's transaction, schedules, and what the operator does – list, retry, cancel;
//! - [`worker`]: the loop that runs jobs in a program's own process (kernoid's role `worker`);
//! - [`runner`]: the protocol of runners – workers outside the program, over HTTPS (KPR 0018, 4).
//!
//! The rules – cron, missed runs, backoff, what a job is – are kernoid-jobs', the same as on devices. The tables
//! (`queue_*`) live in the database of the program's transactions, behind kernoid-db (KPR 0025, 3): [`migrate`] makes
//! them and brings them up to date in either database. In PostgreSQL a program may go on running [`MIGRATOR`] in its
//! schema (history table `_kernoid_jobs_migrations`) and granting its runtime role with
//! `SELECT jobs_grant_runtime('<role>')` – both again with every new version.

use std::time::Duration;

use jiff::Timestamp;
use kernoid_db::op::{above, ago, at_most, below, empty, from_now, is, now, one_of, present};
use kernoid_db::{Changes, Cond, Db, Find, Isolation, Object, Row, Tx, Value, to_micros};
use kernoid_jobs::queue::{NewSchedule, ScheduleText, StoredSchedule};
use kernoid_jobs::{Backoff, KeyMode, NewJob, State, due_runs};
use uuid::Uuid;

pub use kernoid_db;
pub use kernoid_jobs;

pub mod runner;
mod tables;
pub mod worker;

use tables::{jobs, schedules};
pub use tables::{migrate, part};

/// The queue's migrations for a program's own schema in PostgreSQL; kernoid's history (kernoid-store) names the same file.
pub static MIGRATOR: std::sync::LazyLock<sqlx::migrate::Migrator> = std::sync::LazyLock::new(|| {
    let mut migrator = sqlx::migrate!("./migrations/jobs");
    migrator.dangerous_set_table_name("_kernoid_jobs_migrations");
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
    Database(#[from] kernoid_db::Error),
}

impl From<sqlx::Error> for QueueError {
    fn from(error: sqlx::Error) -> QueueError {
        QueueError::Database(kernoid_db::Error::database(error))
    }
}

impl kernoid_db::Retry for QueueError {
    fn is_again(&self) -> bool {
        matches!(self, QueueError::Database(kernoid_db::Error::Again))
    }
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
    /// The accounts whose runners alone may take it.
    pub accounts: Option<Vec<String>>,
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
    db: Db,
    backoff: Backoff,
}

fn view(row: &Row) -> Result<JobView, kernoid_db::Error> {
    Ok(JobView {
        id: row.get("id")?,
        kind: row.get("kind")?,
        payload: row.get("payload")?,
        state: State::from_text(&row.get::<String>("state")?).unwrap_or(State::Failed),
        priority: row.get("priority")?,
        run_at: row.get("run_at")?,
        attempts: count(row, "attempts")?,
        max_attempts: count(row, "max_attempts")?.max(1),
        key: row.get("key")?,
        key_mode: row.get::<Option<String>>("key_mode")?.as_deref().and_then(KeyMode::from_text),
        worker: row.get("worker")?,
        lease_until: row.get("lease_until")?,
        last_error: row.get("last_error")?,
        requires: row.get("requires")?,
        accounts: row.get("accounts")?,
        schedule: row.get("schedule")?,
        scheduled_for: row.get("scheduled_for")?,
        created_at: row.get("created_at")?,
        finished_at: row.get("finished_at")?,
    })
}

fn count(row: &Row, field: &str) -> Result<u32, kernoid_db::Error> {
    Ok(row.get::<i64>(field)?.clamp(0, i64::from(u32::MAX)) as u32)
}

/// The most attempts the tables keep.
fn attempts(most: u32) -> u32 {
    most.min(i32::MAX as u32)
}

/// An error as it is kept: cut, and without NUL, which no database takes in a text.
fn kept_error(error: &str) -> String {
    kernoid_jobs::job::cut_error(&error.replace('\0', " ")).to_owned()
}

/// Said by a job that ended because one of its deduping key was added while it ran: that one does its work.
const COVERED: &str = "another job of its key waits already";

/// Jobs that count for a gauge at most, per state and kind.
const COUNTED: u32 = 100_000;

impl Queue {
    /// The queue in a program's database: a pool of sqlx, or a [`Db`].
    pub fn new(db: impl Into<Db>) -> Queue {
        Queue { db: db.into(), backoff: Backoff::default() }
    }

    pub fn with_backoff(mut self, backoff: Backoff) -> Queue {
        self.backoff = backoff;
        self
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    pub fn backoff(&self) -> &Backoff {
        &self.backoff
    }

    /// Hears of jobs that were added, and of exclusive ones that ended.
    pub async fn listen(&self) -> Result<kernoid_db::Listener, QueueError> {
        Ok(self.db.listen(jobs()).await?)
    }

    /// Adds a job in the caller's transaction – sqlx's, or a [`Tx`]: it exists exactly when the caller commits. A job
    /// of a deduping key that waits already is not added again – the one waiting is returned.
    pub async fn add<'a>(&self, transaction: impl Into<Tx<'a>>, job: NewJob) -> Result<JobRef, QueueError> {
        job.check()?;
        let mut tx = self.db.lend(transaction)?;
        let (key, mode) = match &job.key {
            Some((key, mode)) => (Some(key.as_str()), Some(mode.as_str())),
            None => (None, None),
        };
        let object = Object::new()
            .set("kind", &job.kind)
            .set("payload", job.payload)
            .set("key", key)
            .set("key_mode", mode)
            .set("state", "ready")
            .set("priority", job.priority)
            .set("run_at", now())
            .set("max_attempts", attempts(job.max_attempts))
            .set("requires", job.requires)
            .set("accounts", job.accounts)
            .set("created_at", now());
        let object = match job.run_at {
            Some(at) => object.set("run_at", at),
            None => object,
        };
        // The one waiting may be claimed between the insert and the look: then the insert goes through next time.
        for _ in 0..3 {
            let id = Uuid::now_v7();
            if tx.insert(jobs(), object.clone().set("id", id)).await? {
                tx.wake(jobs(), &job.kind).await?;
                return Ok(JobRef { id, added: true });
            }
            let waiting = tx.find(jobs().by("dedupe").when(is("key", key)).read(&["id"]).limit(1)).await?;
            if let Some(waiting) = waiting.first() {
                return Ok(JobRef { id: waiting.get("id")?, added: false });
            }
        }
        Err(QueueError::Invalid("the job's key keeps changing hands; try again".into()))
    }

    /// Adds a job in a transaction of its own.
    pub async fn add_now(&self, job: NewJob) -> Result<JobRef, QueueError> {
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| self.add(tx, job.clone()).await)
    }

    /// Keeps a schedule under its name, in the caller's transaction. One that exists is replaced and keeps its last
    /// run; a new cron schedule owes its first run after now, a new instant once it is due (at once when it is behind).
    pub async fn schedule<'a>(&self, transaction: impl Into<Tx<'a>>, schedule: NewSchedule) -> Result<(), QueueError> {
        let text = ScheduleText::of(&schedule.schedule)?;
        if schedule.name.is_empty() || schedule.name.len() > 200 || schedule.kind.is_empty() {
            return Err(QueueError::Invalid("a schedule has a name and a kind of 1 to 200 bytes".into()));
        }
        let mut tx = self.db.lend(transaction)?;
        let at = text.at.map(to_micros);
        let first = if text.cron.is_some() { now() } else { Value::Empty.into() };
        let new = Object::new()
            .set("name", &schedule.name)
            .set("kind", &schedule.kind)
            .set("payload", schedule.payload.clone())
            .set("cron", text.cron.clone())
            .set("zone", text.zone.clone())
            .set("at", at)
            .set("missed", &text.missed)
            .set("last_run", first.clone())
            .set("paused", schedule.paused)
            .set("max_attempts", attempts(schedule.max_attempts))
            .set("created_at", now());
        // Held first, so that no run is made between the look and the change; a new one may meet another new one.
        let one = schedules().at([schedule.name.as_str()]);
        let mut known = tx.lock(one.clone()).await?;
        if known.is_none() {
            if tx.insert(schedules(), new).await? {
                return Ok(());
            }
            known = tx.lock(one.clone()).await?;
        }
        let Some(known) = known else {
            return Err(QueueError::Invalid("the schedule was removed at the same moment; try again".into()));
        };
        let was_cron = known.get::<Option<String>>("cron")?.is_some();
        let same = was_cron == text.cron.is_some() && known.get::<Option<Timestamp>>("at")? == at;
        let changes = Changes::new()
            .set("kind", schedule.kind)
            .set("payload", schedule.payload)
            .set("cron", text.cron)
            .set("zone", text.zone)
            .set("at", at)
            .set("missed", text.missed)
            .set("paused", schedule.paused)
            .set("max_attempts", attempts(schedule.max_attempts));
        tx.change(one, if same { changes } else { changes.set("last_run", first) }).await?;
        Ok(())
    }

    /// Keeps a schedule in a transaction of its own.
    pub async fn schedule_now(&self, schedule: NewSchedule) -> Result<(), QueueError> {
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| self.schedule(tx, schedule.clone()).await)
    }

    pub async fn remove_schedule(&self, name: &str) -> Result<bool, QueueError> {
        Ok(self.db.remove(schedules().at([name])).await?)
    }

    pub async fn pause_schedule(&self, name: &str, paused: bool) -> Result<bool, QueueError> {
        let changed = self.db.change(schedules().at([name]), Changes::new().set("paused", paused)).await?;
        Ok(changed.is_some())
    }

    async fn stored_schedules(&self) -> Result<Vec<StoredSchedule>, QueueError> {
        let rows = self.db.find(schedules().all()).await?;
        let stored = rows.iter().map(|row| {
            Ok(StoredSchedule {
                name: row.get("name")?,
                kind: row.get("kind")?,
                payload: row.get("payload")?,
                text: ScheduleText {
                    cron: row.get("cron")?,
                    zone: row.get("zone")?,
                    at: row.get("at")?,
                    missed: row.get("missed")?,
                },
                last_run: row.get("last_run")?,
                paused: row.get("paused")?,
            })
        });
        stored.collect()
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

    /// The clock leases, runs and backoff count by: the database's, or this machine's where the database has none.
    pub async fn now(&self) -> Result<Timestamp, QueueError> {
        Ok(self.db.now().await?)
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
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let unmoved = schedules().at([stored.name.as_str()]).when(is("last_run", stored.last_run));
            let Some(schedule) = tx.change(unmoved, Changes::new().set("last_run", last)).await? else { return Ok(0) };
            let mut made = 0;
            for run in runs {
                let job = Object::new()
                    .set("id", Uuid::now_v7())
                    .set("kind", schedule.get::<String>("kind")?)
                    .set("payload", schedule.get::<serde_json::Value>("payload")?)
                    .set("key", schedule_key(&stored.name))
                    .set("key_mode", KeyMode::Exclusive.as_str())
                    .set("state", "ready")
                    .set("priority", schedule.get::<i64>("priority")?)
                    .set("run_at", *run)
                    .set("max_attempts", schedule.get::<i64>("max_attempts")?)
                    .set("schedule", &stored.name)
                    .set("scheduled_for", *run)
                    .set("created_at", now());
                made += usize::from(tx.insert(jobs(), job).await?);
            }
            if made > 0 {
                tx.wake(jobs(), &stored.kind).await?;
            }
            Ok(made)
        })
    }

    /// Takes the most urgent due job of one of `kinds` for an attempt – never one for runners, never one of an
    /// exclusive key that runs already.
    pub async fn claim(&self, kinds: &[String], worker: &str, lease: Duration) -> Result<Option<Claimed>, QueueError> {
        self.take(empty("requires"), kinds, worker, lease).await
    }

    /// Takes the most urgent due job of `kinds` that `whose` holds for.
    async fn take(
        &self,
        whose: Cond,
        kinds: &[String],
        worker: &str,
        lease: Duration,
    ) -> Result<Option<Claimed>, QueueError> {
        let due = jobs().by("due").when(at_most("run_at", now())).when(whose).when(one_of("kind", kinds)).read(&[
            "id",
            "kind",
            "payload",
            "attempts",
            "max_attempts",
            "schedule",
            "scheduled_for",
        ]);
        let changes = Changes::new()
            .set("state", "running")
            .set("worker", worker)
            .add("attempts", 1)
            .add("attempts_ever", 1)
            .set("cancelling", false)
            .set("lease_until", from_now(lease));
        let taken = match self.db.take(due, changes).await {
            // Others were quicker, time after time: what is left is looked for next time.
            Err(kernoid_db::Error::Again) => return Ok(None),
            taken => taken?,
        };
        let Some(row) = taken else { return Ok(None) };
        Ok(Some(Claimed {
            id: row.get("id")?,
            kind: row.get("kind")?,
            payload: row.get("payload")?,
            attempt: count(&row, "attempts")?.max(1),
            max_attempts: count(&row, "max_attempts")?.max(1),
            schedule: row.get("schedule")?,
            scheduled_for: row.get("scheduled_for")?,
        }))
    }

    /// Moves the lease of a job `worker` holds. `None`: it holds it no longer; `Some(true)`: the job was cancelled.
    pub async fn renew(&self, job: Uuid, worker: &str, lease: Duration) -> Result<Option<bool>, QueueError> {
        let held = jobs().at([job]).when(is("worker", worker)).when(is("state", "running")).read(&["cancelling"]);
        let renewed = self.db.change(held, Changes::new().set("lease_until", from_now(lease))).await?;
        Ok(renewed.map(|row| row.get("cancelling")).transpose()?)
    }

    /// Ends an attempt of a job `worker` holds – by a change that checks it still does, so that a worker whose lease was
    /// taken does not overwrite the new owner's state. False when it no longer held it.
    pub async fn finish(&self, job: Uuid, worker: &str, end: &End) -> Result<bool, QueueError> {
        self.end(job, worker, None, end).await
    }

    /// [`finish`](Self::finish), if it is this attempt the worker holds the job for.
    async fn end(&self, job: Uuid, worker: &str, attempt: Option<u32>, end: &End) -> Result<bool, QueueError> {
        let ended = Changes::new().clear("lease_until");
        let (as_told, cancelled) = match end {
            End::Done => (ended.clone().set("state", "done").set("finished_at", now()), ended),
            End::Retry { after, error } => {
                let again = ended.set("last_error", kept_error(error)).clear("worker").set("run_at", from_now(*after));
                (again.clone().set("state", "ready"), again)
            }
            End::Failed { error } => {
                let failed = ended.set("last_error", kept_error(error));
                (failed.clone().set("state", "failed").set("finished_at", now()), failed)
            }
        };
        self.leave(job, worker, attempt, as_told, cancelled).await
    }

    /// Gives a job back that was claimed and handed to nobody, as if it had not been: the attempt does not count.
    async fn put_back(&self, job: &Claimed, worker: &str) -> Result<bool, QueueError> {
        let free = Changes::new().clear("lease_until").clear("worker");
        let ready = free.clone().add("attempts", -1).add("attempts_ever", -1).set("state", "ready");
        let put_back = self.leave(job.id, worker, Some(job.attempt), ready, free).await?;
        if put_back {
            self.db.wake(jobs(), &job.kind).await?;
        }
        Ok(put_back)
    }

    /// Changes a job `worker` holds – for this attempt, if one is named – as told, or, when it was cancelled, to
    /// `cancelled` with those changes.
    async fn leave(
        &self,
        job: Uuid,
        worker: &str,
        attempt: Option<u32>,
        as_told: Changes,
        cancelled: Changes,
    ) -> Result<bool, QueueError> {
        let held = |cancelling: bool| {
            let held = jobs().at([job]).when(is("worker", worker)).when(is("state", "running"));
            let held = match attempt {
                Some(attempt) => held.when(is("attempts", attempt)),
                None => held,
            };
            held.when(is("cancelling", cancelling)).read(&["key"])
        };
        let cancelled = cancelled.set("state", "cancelled").set("finished_at", now());
        let mut key = match self.db.change(held(false), as_told).await {
            // Ready again, but its deduping key waits already: that one runs in its place.
            Err(kernoid_db::Error::Taken) => {
                let covered = Changes::new().clear("lease_until").clear("worker").set("last_error", COVERED);
                let covered = covered.set("state", "cancelled").set("finished_at", now());
                self.db.change(held(false), covered).await?
            }
            ended => ended?,
        };
        // Cancelled while it ran – maybe since the line above. Never the other way around: only its end takes it back.
        if key.is_none() {
            key = self.db.change(held(true), cancelled).await?;
        }
        let Some(row) = key else { return Ok(false) };
        // Another job of the key may wait for this one.
        if let Some(key) = row.get::<Option<String>>("key")? {
            self.db.wake(jobs(), &key).await?;
        }
        Ok(true)
    }

    /// Puts running jobs whose lease ended back to `ready` – `failed` when their attempts are used up, `cancelled` when
    /// they were cancelled or one of their deduping key waits already. Returns how many.
    pub async fn reclaim(&self) -> Result<u64, QueueError> {
        const PAGE: u32 = 500;
        let mut reclaimed = 0;
        loop {
            let ended = jobs().by("leases").when(below("lease_until", now())).limit(PAGE);
            let rows = self.db.find(ended.read(&["id", "attempts", "max_attempts", "cancelling"])).await?;
            let before = reclaimed;
            for row in &rows {
                let cancelling: bool = row.get("cancelling")?;
                let held = jobs()
                    .at([row.get::<Uuid>("id")?])
                    .when(is("state", "running"))
                    .when(below("lease_until", now()))
                    .when(is("cancelling", cancelling));
                let free = Changes::new().clear("lease_until").clear("worker");
                let changes = if cancelling {
                    free.set("state", "cancelled").set("finished_at", now())
                } else if row.get::<i64>("attempts")? >= row.get::<i64>("max_attempts")? {
                    free.set("last_error", "the lease ended").set("state", "failed").set("finished_at", now())
                } else {
                    free.set("last_error", "the lease ended").set("state", "ready")
                };
                let changed = match self.db.change(held.clone(), changes).await {
                    Err(kernoid_db::Error::Taken) => {
                        let covered = Changes::new().clear("lease_until").clear("worker").set("last_error", COVERED);
                        let covered = covered.set("state", "cancelled").set("finished_at", now());
                        self.db.change(held, covered).await?
                    }
                    changed => changed?,
                };
                reclaimed += u64::from(changed.is_some());
            }
            // Others may do the same at the same time.
            if rows.len() < PAGE as usize || reclaimed == before {
                return Ok(reclaimed);
            }
        }
    }

    /// A failed or cancelled job ready again, its attempts from the start. False when it was neither – or when one of
    /// its deduping key waits already.
    pub async fn retry(&self, job: Uuid) -> Result<bool, QueueError> {
        let ended = jobs().at([job]).when(one_of("state", ["failed", "cancelled"])).read(&["kind"]);
        let changes = Changes::new()
            .set("state", "ready")
            .set("attempts", 0)
            .set("run_at", now())
            .clear("finished_at")
            .set("cancelling", false);
        match self.db.change(ended, changes).await {
            Ok(Some(row)) => {
                self.db.wake(jobs(), &row.get::<String>("kind")?).await?;
                Ok(true)
            }
            Ok(None) | Err(kernoid_db::Error::Taken) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Cancels a job that has not ended: a waiting one at once, a running one when its worker next renews its lease
    /// (its handler sees `JobContext::cancelled`). False when it had ended.
    pub async fn cancel(&self, job: Uuid) -> Result<bool, QueueError> {
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let one = jobs().at([job]).read(&["state"]);
            let Some(row) = tx.lock(one.clone()).await? else { return Ok(false) };
            let changes = match State::from_text(&row.get::<String>("state")?) {
                Some(State::Ready) => {
                    Changes::new().set("state", "cancelled").set("finished_at", now()).set("cancelling", false)
                }
                Some(State::Running) => Changes::new().set("cancelling", true),
                _ => return Ok(false),
            };
            Ok(tx.change(one, changes).await?.is_some())
        })
    }

    pub async fn job(&self, job: Uuid) -> Result<Option<JobView>, QueueError> {
        Ok(self.db.get(jobs().at([job])).await?.as_ref().map(view).transpose()?)
    }

    pub async fn list(&self, filter: &JobFilter) -> Result<Vec<JobView>, QueueError> {
        let limit = if filter.limit == 0 { 100 } else { filter.limit.min(1000) };
        let mut find = match (filter.state, &filter.kind) {
            (Some(state), Some(kind)) => jobs().by("kinds").when(is("state", state.as_str())).when(is("kind", kind)),
            (Some(state), None) => jobs().all().when(is("state", state.as_str())),
            (None, Some(kind)) => jobs().all().when(is("kind", kind)),
            (None, None) => jobs().all(),
        };
        if let Some(before) = filter.before {
            find = find.when(below("id", before));
        }
        Ok(self.db.find(find.backwards().limit(limit)).await?.iter().map(view).collect::<Result<_, _>>()?)
    }

    /// Removes jobs that ended `done` or `cancelled` more than `keep` ago – those of schedules after `keep_scheduled`;
    /// failed ones stay until someone handles them. At most 10 000 a call.
    pub async fn remove_ended(&self, keep: Duration, keep_scheduled: Duration) -> Result<u64, QueueError> {
        const MOST: u32 = 10_000;
        let old = |keep, whose| jobs().by("finished").when(below("finished_at", ago(keep))).when(whose);
        let removed = self.db.remove_all(old(keep, empty("schedule")).limit(MOST)).await?;
        let left = MOST.saturating_sub(removed as u32);
        if left == 0 {
            return Ok(removed);
        }
        Ok(removed + self.db.remove_all(old(keep_scheduled, present("schedule")).limit(left)).await?)
    }

    /// The earliest `run_at` of a waiting job of `kinds`.
    pub async fn next_due(&self, kinds: &[String]) -> Result<Option<Timestamp>, QueueError> {
        self.earliest(jobs().by("due").when(empty("requires")).when(one_of("kind", kinds))).await
    }

    /// The same of the jobs that come due after `after`.
    async fn next_due_after(&self, kinds: &[String], after: Timestamp) -> Result<Option<Timestamp>, QueueError> {
        let due = jobs().by("due").when(empty("requires")).when(one_of("kind", kinds));
        self.earliest(due.when(above("run_at", after))).await
    }

    /// The earliest `run_at` of those found by `due`: the first of every priority there is.
    async fn earliest(&self, due: Find) -> Result<Option<Timestamp>, QueueError> {
        let (mut earliest, mut next) = (None, due.clone());
        while let Some(first) = self.db.first(next.read(&["priority", "run_at"])).await? {
            let run_at: Timestamp = first.get("run_at")?;
            earliest = Some(earliest.map_or(run_at, |earliest: Timestamp| earliest.min(run_at)));
            next = due.clone().after([first.get::<i64>("priority")?]);
        }
        Ok(earliest)
    }

    /// What the metrics show: jobs per state and kind – counted up to a hundred thousand –, and how long the oldest due
    /// job has waited.
    pub async fn record_metrics(&self) -> Result<(), QueueError> {
        for state in [State::Ready, State::Running, State::Done, State::Failed, State::Cancelled] {
            let of_state = jobs().by("kinds").when(is("state", state.as_str()));
            let mut next = of_state.clone();
            while let Some(first) = self.db.first(next.read(&["kind"])).await? {
                let kind: String = first.get("kind")?;
                let jobs = self.db.count(of_state.clone().when(is("kind", &kind)), COUNTED).await?;
                crate::metrics::gauge("kernoid_jobs", &[("state", state.as_str()), ("kind", &kind)], jobs as f64);
                next = of_state.clone().after([kind]);
            }
        }
        let oldest = self.earliest(jobs().by("due")).await?;
        let now = self.now().await?;
        let lag = oldest.map_or(0.0, |oldest| now.duration_since(oldest).as_secs_f64().max(0.0));
        crate::metrics::gauge("kernoid_jobs_lag_seconds", &[], lag);
        Ok(())
    }
}
