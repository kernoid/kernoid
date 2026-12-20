// SPDX-License-Identifier: AGPL-3.0-or-later
//! The loop that runs jobs in a program's own process (KPR 0018, 3.3): it wakes on `NOTIFY`, at the earliest due job or
//! run, or every minute; makes the runs schedules owe; claims jobs of its handlers' kinds while it has room; runs each
//! with a heartbeat on its lease; and ends it as its handler says.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use kernoid_jobs::Outcome;
use kernoid_jobs::backoff::spread;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::queue::{Claimed, End, Queue, QueueError};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a handler sees of its job.
#[derive(Debug, Clone)]
pub struct JobContext {
    pub id: Uuid,
    pub kind: String,
    /// This attempt, counted from 1.
    pub attempt: u32,
    pub max_attempts: u32,
    pub schedule: Option<String>,
    /// The run of a schedule this job was made for.
    pub scheduled_for: Option<Timestamp>,
    cancel: CancellationToken,
}

impl JobContext {
    /// Done when the job was cancelled or the worker shuts down: the handler should stop – what it has not finished when
    /// the lease ends is taken back and tried again.
    pub async fn cancelled(&self) {
        self.cancel.cancelled().await
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// A context for testing a handler alone.
    pub fn for_test(kind: &str) -> JobContext {
        JobContext {
            id: Uuid::now_v7(),
            kind: kind.to_owned(),
            attempt: 1,
            max_attempts: 1,
            schedule: None,
            scheduled_for: None,
            cancel: CancellationToken::new(),
        }
    }
}

/// A program's code for one kind of job. Closures `|job: JobContext, payload| async move { … }` are handlers.
pub trait Handler: Send + Sync + 'static {
    fn run(&self, job: JobContext, payload: serde_json::Value) -> BoxFuture<'static, Outcome>;
}

impl<F, Fut> Handler for F
where
    F: Fn(JobContext, serde_json::Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Outcome> + Send + 'static,
{
    fn run(&self, job: JobContext, payload: serde_json::Value) -> BoxFuture<'static, Outcome> {
        Box::pin(self(job, payload))
    }
}

/// The handlers of a worker, by kind, each with how many of its jobs may run at once.
#[derive(Default, Clone)]
pub struct Handlers {
    map: BTreeMap<String, (Arc<dyn Handler>, Option<usize>)>,
}

impl std::fmt::Debug for Handlers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.map.keys()).finish()
    }
}

impl Handlers {
    pub fn new() -> Handlers {
        Handlers::default()
    }

    pub fn on(mut self, kind: impl Into<String>, handler: impl Handler) -> Handlers {
        self.map.insert(kind.into(), (Arc::new(handler), None));
        self
    }

    /// A handler of which at most `limit` jobs run at once in this worker.
    pub fn on_with_limit(mut self, kind: impl Into<String>, limit: usize, handler: impl Handler) -> Handlers {
        self.map.insert(kind.into(), (Arc::new(handler), Some(limit.max(1))));
        self
    }

    /// Adds the handlers of `other`.
    pub fn merge(mut self, other: Handlers) -> Handlers {
        self.map.extend(other.map);
        self
    }

    pub fn kinds(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// How a worker runs.
#[derive(Debug, Clone)]
pub struct WorkerOptions {
    /// Its name in the jobs it holds: unique per process (the default has the host, the process and a random part).
    pub name: String,
    /// Jobs at once.
    pub concurrency: usize,
    /// How long a claimed job is the worker's without a heartbeat; renewed every third of it.
    pub lease: Duration,
    /// The longest sleep without a `NOTIFY`.
    pub poll: Duration,
    /// How long jobs that ended `done` or `cancelled` are kept; those made by schedules for `keep_scheduled`.
    pub keep_done: Duration,
    pub keep_scheduled: Duration,
    /// Whether this worker makes the runs schedules owe (one or all workers may: each run becomes one job anyway).
    pub make_runs: bool,
}

impl Default for WorkerOptions {
    fn default() -> WorkerOptions {
        let host = std::env::var("HOSTNAME").unwrap_or_default();
        let unique = Uuid::now_v7().simple().to_string();
        WorkerOptions {
            name: format!("{host}:{}:{}", std::process::id(), &unique[unique.len() - 8..]),
            concurrency: 4,
            lease: Duration::from_secs(60),
            poll: Duration::from_secs(60),
            keep_done: Duration::from_secs(7 * 24 * 60 * 60),
            keep_scheduled: Duration::from_secs(24 * 60 * 60),
            make_runs: true,
        }
    }
}

/// Runs jobs until shutdown.
#[derive(Debug)]
pub struct Worker {
    queue: Queue,
    handlers: Handlers,
    options: WorkerOptions,
}

/// How often a worker takes back lost leases, removes old jobs and records metrics.
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(30);

impl Worker {
    pub fn new(queue: Queue, handlers: Handlers, options: WorkerOptions) -> Worker {
        Worker { queue, handlers, options }
    }

    /// Runs until `shutdown`: then claims nothing more, cancels running handlers and gives them the lease's length to
    /// end; what does not end in time is taken back by another worker when its lease ends.
    pub async fn run(self, shutdown: CancellationToken) {
        let Worker { queue, handlers, options } = self;
        let kinds = handlers.kinds();
        let mut listener = match listen(&queue).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                tracing::warn!(%error, "the queue cannot listen for new jobs; polling instead");
                None
            }
        };
        let mut tasks: JoinSet<String> = JoinSet::new();
        let mut running: HashMap<String, usize> = HashMap::new();
        let jobs_cancel = CancellationToken::new();
        let mut housekeeping_at = Instant::now();
        let mut next_run: Option<Timestamp> = None;
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            if Instant::now() >= housekeeping_at {
                housekeeping(&queue, &options).await;
                housekeeping_at = Instant::now() + HOUSEKEEPING_EVERY;
            }
            if options.make_runs {
                match queue.make_due_runs().await {
                    Ok((made, next)) => {
                        if made > 0 {
                            tracing::debug!(made, "jobs of schedules");
                        }
                        next_run = next;
                    }
                    Err(error) => tracing::warn!(%error, "making the runs of schedules failed; trying again"),
                }
            }
            // Claim while there is room.
            loop {
                let free: Vec<String> = kinds
                    .iter()
                    .filter(|kind| {
                        let limit = handlers.map[*kind].1.unwrap_or(usize::MAX);
                        running.get(*kind).copied().unwrap_or(0) < limit
                    })
                    .cloned()
                    .collect();
                if tasks.len() >= options.concurrency || free.is_empty() {
                    break;
                }
                match queue.claim(&free, &options.name, options.lease).await {
                    Ok(Some(job)) => {
                        *running.entry(job.kind.clone()).or_default() += 1;
                        let handler = handlers.map[&job.kind].0.clone();
                        tasks.spawn(attempt(queue.clone(), handler, job, options.clone(), jobs_cancel.child_token()));
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::warn!(%error, "claiming a job failed; trying again");
                        break;
                    }
                }
            }
            // Sleep until something may be due.
            let mut wait = options.poll;
            let now = queue.now().await.ok();
            let due = queue.next_due(&kinds).await.ok().flatten();
            for at in [due, next_run].into_iter().flatten() {
                if let Some(now) = now {
                    let until = at.duration_since(now).unsigned_abs();
                    wait = wait.min(if at <= now { Duration::ZERO } else { until });
                }
            }
            if tasks.len() >= options.concurrency {
                wait = options.poll;
            }
            wait = wait.min(housekeeping_at.saturating_duration_since(Instant::now())).max(Duration::from_millis(10));
            tokio::select! {
                () = shutdown.cancelled() => break,
                Some(ended) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Ok(kind) = ended && let Some(count) = running.get_mut(&kind) {
                        *count = count.saturating_sub(1);
                    }
                }
                notified = async {
                    match listener.as_mut() {
                        Some(listener) => listener.recv().await.map(|_| ()),
                        None => std::future::pending().await,
                    }
                } => {
                    if notified.is_err() {
                        tracing::warn!("the queue's listener broke; listening again");
                        listener = listen(&queue).await.ok();
                    }
                }
                () = tokio::time::sleep(wait) => {}
            }
        }
        // Shutdown: handlers are told, and have the lease's length to end.
        jobs_cancel.cancel();
        let ended = tokio::time::timeout(options.lease, async { while tasks.join_next().await.is_some() {} }).await;
        if ended.is_err() {
            tracing::warn!(jobs = tasks.len(), "jobs still running at shutdown; their leases will be taken back");
            tasks.abort_all();
        }
    }
}

async fn listen(queue: &Queue) -> Result<sqlx::postgres::PgListener, QueueError> {
    let channel = queue.channel().await?;
    let mut listener = sqlx::postgres::PgListener::connect_with(queue.pool()).await?;
    listener.listen(&channel).await?;
    Ok(listener)
}

async fn housekeeping(queue: &Queue, options: &WorkerOptions) {
    match queue.reclaim().await {
        Ok(0) => {}
        Ok(reclaimed) => tracing::info!(reclaimed, "jobs of lost leases taken back"),
        Err(error) => tracing::warn!(%error, "taking back lost leases failed"),
    }
    if let Err(error) = queue.remove_ended(options.keep_done, options.keep_scheduled).await {
        tracing::warn!(%error, "removing old jobs failed");
    }
    if let Err(error) = queue.record_metrics().await {
        tracing::debug!(%error, "recording the queue's metrics failed");
    }
}

/// One attempt of a job: its handler with a heartbeat beside it, then its end. Returns the job's kind.
async fn attempt(
    queue: Queue,
    handler: Arc<dyn Handler>,
    job: Claimed,
    options: WorkerOptions,
    cancel: CancellationToken,
) -> String {
    let started = Instant::now();
    let context = JobContext {
        id: job.id,
        kind: job.kind.clone(),
        attempt: job.attempt,
        max_attempts: job.max_attempts,
        schedule: job.schedule.clone(),
        scheduled_for: job.scheduled_for,
        cancel: cancel.clone(),
    };
    let heartbeat = {
        let (queue, cancel, worker, lease, id) =
            (queue.clone(), cancel.clone(), options.name.clone(), options.lease, job.id);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(lease / 3) => {}
                }
                match queue.renew(id, &worker, lease).await {
                    Ok(Some(false)) => {}
                    // Cancelled, or the lease was lost: the handler is told to stop.
                    Ok(Some(true)) | Ok(None) => {
                        cancel.cancel();
                        return;
                    }
                    Err(error) => tracing::warn!(%error, job = %id, "renewing a lease failed"),
                }
            }
        })
    };
    // In a task of its own, so that a handler that panics fails its attempt instead of the worker.
    let outcome = match tokio::spawn(handler.run(context, job.payload.clone())).await {
        Ok(outcome) => outcome,
        Err(error) => Outcome::error(format!("the handler stopped: {error}")),
    };
    heartbeat.abort();
    let end = end_of(&queue, &job, outcome);
    let label = match &end {
        End::Done => "done",
        End::Retry { .. } => "retry",
        End::Failed { .. } => "failed",
    };
    if let End::Failed { error } = &end {
        tracing::warn!(job = %job.id, kind = job.kind, error, "a job failed");
    }
    metrics::counter!("kernoid_queue_attempts_total", "kind" => job.kind.clone(), "end" => label).increment(1);
    metrics::histogram!("kernoid_queue_attempt_seconds", "kind" => job.kind.clone())
        .record(started.elapsed().as_secs_f64());
    match queue.finish(job.id, &options.name, &end).await {
        Ok(true) => {}
        Ok(false) => tracing::info!(job = %job.id, "a job's lease was taken while it ran; its end is not recorded"),
        Err(error) => tracing::warn!(%error, job = %job.id, "recording the end of a job failed"),
    }
    job.kind
}

/// What becomes of a job after its handler's outcome.
pub fn end_of(queue: &Queue, job: &Claimed, outcome: Outcome) -> End {
    match outcome {
        Outcome::Done => End::Done,
        Outcome::Fail(error) => End::Failed { error },
        Outcome::Retry { error, .. } if job.attempt >= job.max_attempts => End::Failed { error },
        Outcome::Retry { error, after } => {
            let seed = [job.id.as_bytes().as_slice(), &job.attempt.to_be_bytes()].concat();
            let after = after.unwrap_or_else(|| queue.backoff().delay(job.attempt, spread(&seed)));
            End::Retry { after, error }
        }
    }
}
