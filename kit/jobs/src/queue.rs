// SPDX-License-Identifier: MIT
//! The queue on a device (KPR 0018, 2.4): jobs and schedules kept in a `Store`, run while the program runs – it calls
//! `Queue::run_due` after synchronising, on a timer of its own, or from the platform's background hooks. Synchronous,
//! as the device's store is.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::JobError;
use crate::backoff::{Backoff, spread};
use crate::cron::Cron;
use crate::job::{KeyMode, NewJob, Outcome, State, cut_error};
use crate::schedule::{Missed, Schedule, When, due_runs};

/// A job's id in a device's store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct JobId(pub i64);

impl std::fmt::Display for JobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// What adding gave: the job, and whether it is new or one of its key that waited already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobRef {
    pub id: JobId,
    pub added: bool,
}

/// A job claimed for an attempt.
#[derive(Debug, Clone, PartialEq)]
pub struct Claimed {
    pub id: JobId,
    pub kind: String,
    pub payload: serde_json::Value,
    /// This attempt, counted from 1.
    pub attempt: u32,
    pub max_attempts: u32,
    /// The run of a schedule this job was made for.
    pub scheduled_for: Option<Timestamp>,
}

/// How an attempt ends, as a store records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    Done,
    Retry { at: Timestamp, error: String },
    Failed { error: String },
}

/// A job as the operator sees it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct JobView {
    pub id: JobId,
    pub kind: String,
    pub payload: serde_json::Value,
    pub state: State,
    pub priority: i16,
    pub run_at: Timestamp,
    pub attempts: u32,
    pub max_attempts: u32,
    pub key: Option<(String, KeyMode)>,
    pub last_error: Option<String>,
    pub schedule: Option<String>,
    pub scheduled_for: Option<Timestamp>,
    pub created_at: Timestamp,
    pub finished_at: Option<Timestamp>,
}

/// Which jobs `list` gives, newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobFilter {
    pub state: Option<State>,
    pub kind: Option<String>,
    /// At most this many; 100 when 0.
    pub limit: u32,
    /// Only jobs older than this one (paging).
    pub before: Option<JobId>,
}

/// A schedule to keep under a name; putting one of a name that exists replaces it, keeping its last run. A new cron
/// schedule counts from the moment it is put (its first run is the next after it); a new instant runs once it is due,
/// at once when it lies behind.
#[derive(Debug, Clone, PartialEq)]
pub struct NewSchedule {
    pub name: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub schedule: Schedule,
    pub paused: bool,
    /// Attempts of each job the schedule makes.
    pub max_attempts: u32,
}

impl NewSchedule {
    pub fn new(name: impl Into<String>, kind: impl Into<String>, schedule: Schedule) -> NewSchedule {
        NewSchedule {
            name: name.into(),
            kind: kind.into(),
            payload: serde_json::Value::Null,
            schedule,
            paused: false,
            max_attempts: crate::job::DEFAULT_MAX_ATTEMPTS,
        }
    }

    /// Attempts of each job it makes – 1 for work the next run does anyway.
    pub fn max_attempts(mut self, max_attempts: u32) -> NewSchedule {
        self.max_attempts = max_attempts.max(1);
        self
    }

    pub fn payload(mut self, payload: serde_json::Value) -> NewSchedule {
        self.payload = payload;
        self
    }
}

/// How a schedule is kept: the expression and the zone's name, or the instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleText {
    pub cron: Option<String>,
    pub zone: Option<String>,
    pub at: Option<Timestamp>,
    pub missed: String,
}

impl ScheduleText {
    pub fn of(schedule: &Schedule) -> Result<ScheduleText, JobError> {
        let missed = schedule.missed.to_text();
        Ok(match &schedule.when {
            When::Cron { cron, zone } => {
                let zone = zone_name(zone)?;
                ScheduleText { cron: Some(cron.to_string()), zone: Some(zone), at: None, missed }
            }
            When::At(at) => ScheduleText { cron: None, zone: None, at: Some(*at), missed },
        })
    }

    pub fn schedule(&self) -> Result<Schedule, JobError> {
        let missed = Missed::from_text(&self.missed).ok_or_else(|| JobError::Invalid("missed runs".into()))?;
        let when = match (&self.cron, &self.at) {
            (Some(cron), None) => {
                let zone = self.zone.as_deref().unwrap_or("UTC");
                let zone =
                    crate::time_zone(zone).ok_or_else(|| JobError::Invalid(format!("unknown time zone {zone}")))?;
                When::Cron { cron: Cron::parse(cron).map_err(|error| JobError::Invalid(error.to_string()))?, zone }
            }
            (None, Some(at)) => When::At(*at),
            _ => return Err(JobError::Invalid("a schedule has a cron expression or an instant".into())),
        };
        Ok(Schedule { when, missed })
    }
}

/// A time zone's IANA name – what a store keeps.
pub fn zone_name(zone: &TimeZone) -> Result<String, JobError> {
    if zone == &TimeZone::UTC {
        return Ok("UTC".to_owned());
    }
    zone.iana_name()
        .map(str::to_owned)
        .ok_or_else(|| JobError::Invalid("a schedule's time zone has an IANA name".into()))
}

/// A schedule as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredSchedule {
    pub name: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub text: ScheduleText,
    pub last_run: Option<Timestamp>,
    pub paused: bool,
}

/// Where a device keeps its jobs: kernoid's `SqliteStore`, or a program's own. Each method is one transaction.
pub trait Store {
    /// Adds a job – or, for a key that dedupes, returns the one of the key that waits.
    fn add(&self, job: &NewJob, now: Timestamp) -> Result<JobRef, JobError>;
    /// Takes the most urgent due job of one of `kinds` for an attempt, unless an exclusive one of its key runs.
    fn claim(
        &self,
        kinds: &[String],
        now: Timestamp,
        lease_until: Timestamp,
        worker: &str,
    ) -> Result<Option<Claimed>, JobError>;
    /// Moves the lease of a job `worker` holds; false when it holds it no longer or it was cancelled.
    fn renew(&self, id: JobId, worker: &str, lease_until: Timestamp) -> Result<bool, JobError>;
    /// Ends an attempt of a job `worker` holds; false when it holds it no longer. One that would be `ready` again while
    /// another of its deduping key waits is `cancelled` instead: never an error, which would stop every round.
    fn finish(&self, id: JobId, worker: &str, end: &End, now: Timestamp) -> Result<bool, JobError>;
    /// Puts running jobs whose lease ended back to `ready` – or to `failed` when their attempts are used up, or `cancelled`
    /// when they were, or when one of their deduping key waits already.
    fn reclaim(&self, now: Timestamp) -> Result<usize, JobError>;
    /// A failed or cancelled job ready again, with its attempts from the start.
    fn retry(&self, id: JobId, now: Timestamp) -> Result<bool, JobError>;
    /// A job that has not ended cancelled; a running one sees it at its next heartbeat.
    fn cancel(&self, id: JobId, now: Timestamp) -> Result<bool, JobError>;
    fn list(&self, filter: &JobFilter) -> Result<Vec<JobView>, JobError>;
    /// Removes jobs done before `before`; failed and cancelled ones stay.
    fn remove_done(&self, before: Timestamp) -> Result<usize, JobError>;
    fn put_schedule(&self, schedule: &NewSchedule, now: Timestamp) -> Result<(), JobError>;
    fn remove_schedule(&self, name: &str) -> Result<bool, JobError>;
    fn schedules(&self) -> Result<Vec<StoredSchedule>, JobError>;
    /// Makes one job for each run, once per (schedule, run), and moves the schedule's last run to `last` – only if it
    /// is still `seen`, so that two makers do not both move it. Returns the jobs made.
    fn make_runs(
        &self,
        name: &str,
        seen: Option<Timestamp>,
        runs: &[Timestamp],
        last: Timestamp,
    ) -> Result<usize, JobError>;
}

/// What a handler sees of its job.
pub struct JobContext<'a> {
    pub id: JobId,
    pub kind: &'a str,
    pub attempt: u32,
    pub max_attempts: u32,
    pub scheduled_for: Option<Timestamp>,
    heartbeat: &'a dyn Fn() -> bool,
}

impl std::fmt::Debug for JobContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobContext")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("attempt", &self.attempt)
            .finish()
    }
}

impl JobContext<'_> {
    /// Moves the job's lease; false when the job was cancelled or its lease was lost – the handler should stop.
    pub fn heartbeat(&self) -> bool {
        (self.heartbeat)()
    }
}

/// A program's code for one kind of job.
pub trait Handler {
    fn run(&self, job: &JobContext<'_>, payload: &serde_json::Value) -> Outcome;
}

impl<F: Fn(&JobContext<'_>, &serde_json::Value) -> Outcome> Handler for F {
    fn run(&self, job: &JobContext<'_>, payload: &serde_json::Value) -> Outcome {
        self(job, payload)
    }
}

/// The handlers of a program, by kind.
#[derive(Default)]
pub struct Handlers<'h> {
    map: BTreeMap<String, Box<dyn Handler + 'h>>,
}

impl std::fmt::Debug for Handlers<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.map.keys()).finish()
    }
}

impl<'h> Handlers<'h> {
    pub fn new() -> Handlers<'h> {
        Handlers { map: BTreeMap::new() }
    }

    pub fn on(mut self, kind: impl Into<String>, handler: impl Handler + 'h) -> Handlers<'h> {
        self.map.insert(kind.into(), Box::new(handler));
        self
    }

    pub fn kinds(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }
}

/// What a round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundReport {
    /// Jobs made for runs of schedules.
    pub made: usize,
    /// Jobs of lost leases taken back.
    pub reclaimed: usize,
    pub done: usize,
    pub retried: usize,
    pub failed: usize,
}

/// Jobs on a device.
#[derive(Debug)]
pub struct Queue<S: Store> {
    store: S,
    backoff: Backoff,
    lease: Duration,
    worker: String,
    keep_done: Duration,
}

impl<S: Store> Queue<S> {
    pub fn new(store: S) -> Queue<S> {
        Queue {
            store,
            backoff: Backoff::default(),
            lease: Duration::from_secs(5 * 60),
            worker: "device".to_owned(),
            keep_done: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }

    pub fn with_backoff(mut self, backoff: Backoff) -> Queue<S> {
        self.backoff = backoff;
        self
    }

    /// How long a claimed job is the round's before another round may take it back; a handler moves it with
    /// `JobContext::heartbeat`.
    pub fn with_lease(mut self, lease: Duration) -> Queue<S> {
        self.lease = lease;
        self
    }

    /// The name this queue claims under – distinct per thread that runs rounds at the same time.
    pub fn with_worker(mut self, worker: impl Into<String>) -> Queue<S> {
        self.worker = worker.into();
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn add(&self, job: NewJob) -> Result<JobRef, JobError> {
        job.check()?;
        self.store.add(&job, Timestamp::now())
    }

    /// Keeps a schedule under its name; a cron schedule owes its first run after now.
    pub fn schedule(&self, schedule: NewSchedule) -> Result<(), JobError> {
        ScheduleText::of(&schedule.schedule)?;
        self.store.put_schedule(&schedule, Timestamp::now())
    }

    pub fn remove_schedule(&self, name: &str) -> Result<bool, JobError> {
        self.store.remove_schedule(name)
    }

    pub fn retry(&self, id: JobId) -> Result<bool, JobError> {
        self.store.retry(id, Timestamp::now())
    }

    pub fn cancel(&self, id: JobId) -> Result<bool, JobError> {
        self.store.cancel(id, Timestamp::now())
    }

    pub fn list(&self, filter: &JobFilter) -> Result<Vec<JobView>, JobError> {
        self.store.list(filter)
    }

    /// Makes the runs schedules owe, then runs due jobs of the handlers' kinds one after the other until none is due
    /// or `budget` is spent (a job begun is run to its end).
    pub fn run_due(&self, handlers: &Handlers<'_>, budget: Duration) -> Result<RoundReport, JobError> {
        let started = Instant::now();
        let mut report = RoundReport {
            reclaimed: self.store.reclaim(Timestamp::now())?,
            made: self.make_due_runs(Timestamp::now())?,
            ..RoundReport::default()
        };
        let kinds = handlers.kinds();
        while started.elapsed() < budget {
            let now = Timestamp::now();
            let Some(job) = self.store.claim(&kinds, now, later(now, self.lease), &self.worker)? else { break };
            let handler = handlers.map.get(&job.kind).expect("claimed only kinds with handlers");
            let renew = || self.store.renew(job.id, &self.worker, later(Timestamp::now(), self.lease)).unwrap_or(false);
            let context = JobContext {
                id: job.id,
                kind: &job.kind,
                attempt: job.attempt,
                max_attempts: job.max_attempts,
                scheduled_for: job.scheduled_for,
                heartbeat: &renew,
            };
            let outcome = handler.run(&context, &job.payload);
            let end = self.end(&job, outcome);
            match end {
                End::Done => report.done += 1,
                End::Retry { .. } => report.retried += 1,
                End::Failed { .. } => report.failed += 1,
            }
            self.store.finish(job.id, &self.worker, &end, Timestamp::now())?;
        }
        let keep = jiff::SignedDuration::try_from(self.keep_done).unwrap_or(jiff::SignedDuration::MAX);
        self.store.remove_done(Timestamp::now().checked_sub(keep).unwrap_or(Timestamp::MIN))?;
        Ok(report)
    }

    fn end(&self, job: &Claimed, outcome: Outcome) -> End {
        match outcome {
            Outcome::Done => End::Done,
            Outcome::Fail(error) => End::Failed { error: cut_error(&error).to_owned() },
            Outcome::Retry { error, .. } if job.attempt >= job.max_attempts => {
                End::Failed { error: cut_error(&error).to_owned() }
            }
            Outcome::Retry { error, after } => {
                let seed = [job.id.0.to_be_bytes(), u64::from(job.attempt).to_be_bytes()].concat();
                let pause = after.unwrap_or_else(|| self.backoff.delay(job.attempt, spread(&seed)));
                End::Retry { at: later(Timestamp::now(), pause), error: cut_error(&error).to_owned() }
            }
        }
    }

    /// Makes the jobs of runs that schedules owe at `now`.
    pub fn make_due_runs(&self, now: Timestamp) -> Result<usize, JobError> {
        let mut made = 0;
        for stored in self.store.schedules()? {
            if stored.paused {
                continue;
            }
            let schedule = stored.text.schedule()?;
            let runs = due_runs(&schedule, stored.last_run, now);
            // Nothing due: nothing to write. Runs skipped: the schedule moves on to now without a job.
            let nothing_due = stored.last_run.is_none_or(|last| schedule.next(last).is_none_or(|next| next > now));
            if runs.is_empty() && nothing_due {
                continue;
            }
            let last = runs.last().copied().unwrap_or(now);
            made += self.store.make_runs(&stored.name, stored.last_run, &runs, last)?;
        }
        Ok(made)
    }
}

/// `now` plus `pause`, saturating.
pub fn later(now: Timestamp, pause: Duration) -> Timestamp {
    jiff::SignedDuration::try_from(pause).ok().and_then(|pause| now.checked_add(pause).ok()).unwrap_or(Timestamp::MAX)
}
