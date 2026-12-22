// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's background work as jobs of the queue (KPR 0018, 3.4): what the role `worker` runs, and what a program
//! that builds kernoid in runs in its own process (KPR 0008, 9). [`Work`] holds each piece once – its schedule and its
//! handler together –, [`identity`] and [`stores`] say which pieces there are. Each run of a schedule is one job,
//! whatever the number of workers; one of a schedule never runs beside another (its exclusive key).

pub mod identity;
pub mod stores;

use std::time::Duration;

use jiff::tz::TimeZone;
use kernoid_platform::jobs::kernoid_jobs::{Cron, NewSchedule, Outcome, Schedule};
use kernoid_platform::jobs::worker::{Handlers, JobContext, Worker, WorkerOptions};
use kernoid_platform::jobs::{Queue, QueueError};
use tokio_util::sync::CancellationToken;

pub use identity::*;

/// The prefix of kernoid's own schedules: those a worker no longer runs are removed when it starts (`put_schedules`).
pub const PREFIX: &str = "kernoid.";
/// Jobs of one worker at once: more than there are long ones (housekeeping, scans), so that short ones – a logout, a
/// held email, a notification – never wait for them.
const CONCURRENCY: usize = 8;
/// How often a worker looks whether its schedules are still there.
const KEEP_EVERY: Duration = Duration::from_secs(5 * 60);

/// A schedule of kernoid's: a cron expression in UTC, each run tried once – the next run does the work anyway.
pub fn every(name: &str, cron: &str) -> NewSchedule {
    let cron = Cron::parse(cron).expect("kernoid's own cron expressions parse");
    NewSchedule::new(name, name, Schedule::cron(cron, TimeZone::UTC)).max_attempts(1)
}

/// Pieces of background work: schedules and the handlers of their jobs, handlers of jobs added one by one, and what
/// runs all the time beside them.
#[derive(Debug, Default)]
pub struct Work {
    pub schedules: Vec<NewSchedule>,
    pub handlers: Handlers,
    beside: Vec<Beside>,
}

/// Runs until its token is cancelled.
struct Beside(Box<dyn FnOnce(CancellationToken) -> futures_util::future::BoxFuture<'static, ()> + Send>);

impl std::fmt::Debug for Beside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Beside")
    }
}

impl Work {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `work` whenever `cron` (UTC) says, as jobs of the kind `name`.
    #[must_use]
    pub fn every<F, Fut>(mut self, name: &str, cron: &str, work: F) -> Self
    where
        F: Fn(JobContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Outcome> + Send + 'static,
    {
        self.schedules.push(every(name, cron));
        self.handlers = self.handlers.on(name, move |job: JobContext, _| work(job));
        self
    }

    /// Adds jobs handled when someone adds them – a program's own, for one that builds kernoid in.
    #[must_use]
    pub fn handling(mut self, handlers: Handlers) -> Self {
        self.handlers = self.handlers.merge(handlers);
        self
    }

    /// Runs `work` beside the jobs, until its token is cancelled.
    #[must_use]
    pub fn beside<F, Fut>(mut self, work: F) -> Self
    where
        F: FnOnce(CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.beside.push(Beside(Box::new(move |stop| Box::pin(work(stop)))));
        self
    }

    #[must_use]
    pub fn and(mut self, other: Work) -> Self {
        self.schedules.extend(other.schedules);
        self.beside.extend(other.beside);
        self.handling(other.handlers)
    }

    /// Puts the schedules; the future returned works until `shutdown`.
    pub async fn start(
        self,
        queue: Queue,
        shutdown: CancellationToken,
    ) -> Result<impl Future<Output = ()> + Send + 'static, QueueError> {
        put_schedules(&queue, self.schedules.clone()).await?;
        let options = WorkerOptions { concurrency: CONCURRENCY, ..WorkerOptions::default() };
        let worker = Worker::new(queue.clone(), self.handlers, options);
        Ok(async move {
            let beside = self.beside.into_iter().map(|work| work.0(shutdown.clone()));
            tokio::join!(
                worker.run(shutdown.clone()),
                keep_schedules(&queue, &self.schedules, &shutdown),
                futures_util::future::join_all(beside),
            );
        })
    }
}

/// Puts `schedules` and removes kernoid's own schedules (those named with `PREFIX`) that are not among them – a service
/// switched off takes its work with it. One the operator paused stays paused.
pub async fn put_schedules(queue: &Queue, schedules: Vec<NewSchedule>) -> Result<(), QueueError> {
    let existing = queue.schedules().await?;
    let names: std::collections::HashSet<String> = schedules.iter().map(|schedule| schedule.name.clone()).collect();
    for mut schedule in schedules {
        schedule.paused |= existing.iter().any(|old| old.name == schedule.name && old.paused);
        queue.schedule_now(schedule).await?;
    }
    for old in existing {
        if old.name.starts_with(PREFIX) && !names.contains(&old.name) {
            queue.remove_schedule(&old.name).await?;
        }
    }
    Ok(())
}

/// Puts back schedules that are gone: during an upgrade, a worker of the version before that starts again removes those
/// it does not know. Nothing is removed here, so that two versions do not take turns.
async fn keep_schedules(queue: &Queue, schedules: &[NewSchedule], shutdown: &CancellationToken) {
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(KEEP_EVERY) => {}
        }
        if let Err(error) = put_missing(queue, schedules).await {
            tracing::warn!(%error, "keeping kernoid's schedules");
        }
    }
}

/// Puts those of `schedules` that are not there; returns how many.
pub async fn put_missing(queue: &Queue, schedules: &[NewSchedule]) -> Result<usize, QueueError> {
    let existing = queue.schedules().await?;
    let mut put = 0;
    for schedule in schedules.iter().filter(|schedule| existing.iter().all(|old| old.name != schedule.name)) {
        queue.schedule_now(schedule.clone()).await?;
        put += 1;
    }
    Ok(put)
}

/// One job that does several things: what fails does not keep the rest from being done.
#[derive(Debug)]
pub(crate) struct Round<'a> {
    job: &'a JobContext,
    errors: Vec<String>,
}

/// Rows handled per round trip.
const BATCH: i64 = 1000;

impl<'a> Round<'a> {
    pub(crate) fn new(job: &'a JobContext) -> Self {
        Self { job, errors: Vec::new() }
    }

    /// Does `batch` (which takes the most rows to handle and returns how many it did) while there is more – until the
    /// job is cancelled or `limit` is over; returns how many rows it did.
    pub(crate) async fn drain<T, E, Fut>(
        &mut self,
        what: &str,
        limit: Option<Duration>,
        batch: impl FnMut(i64) -> Fut,
    ) -> u64
    where
        T: TryInto<u64>,
        E: std::fmt::Display,
        Fut: Future<Output = Result<T, E>>,
    {
        self.drain_by(BATCH, what, limit, batch).await
    }

    /// The same, `size` rows at a time.
    pub(crate) async fn drain_by<T, E, Fut>(
        &mut self,
        size: i64,
        what: &str,
        limit: Option<Duration>,
        mut batch: impl FnMut(i64) -> Fut,
    ) -> u64
    where
        T: TryInto<u64>,
        E: std::fmt::Display,
        Fut: Future<Output = Result<T, E>>,
    {
        let started = std::time::Instant::now();
        let mut total = 0;
        loop {
            match batch(size).await {
                Ok(done) => {
                    let done = done.try_into().unwrap_or(0);
                    total += done;
                    let over = limit.is_some_and(|limit| started.elapsed() > limit);
                    if done < size as u64 || self.job.is_cancelled() || over {
                        return total;
                    }
                }
                Err(error) => {
                    self.errors.push(format!("{what}: {error}"));
                    return total;
                }
            }
        }
    }

    /// Notes a failure and goes on.
    pub(crate) fn note<T, E: std::fmt::Display>(&mut self, what: &str, result: Result<T, E>) -> Option<T> {
        result.map_err(|error| self.errors.push(format!("{what}: {error}"))).ok()
    }

    pub(crate) fn end(self) -> Outcome {
        if self.errors.is_empty() { Outcome::Done } else { Outcome::error(self.errors.join("; ")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drains_until_a_batch_is_not_full() {
        let job = JobContext::for_test("test");
        let mut round = Round::new(&job);
        let left = std::cell::Cell::new(2500i64);
        let batch = |limit: i64| {
            let done = left.get().min(limit);
            left.set(left.get() - done);
            async move { Ok::<_, String>(done as usize) }
        };
        assert_eq!(round.drain("rows", None, batch).await, 2500);
        // The time is over after the first batch, whatever is left.
        assert_eq!(round.drain("rows", Some(Duration::ZERO), |n| async move { Ok::<_, String>(n as u64) }).await, 1000);
        assert_eq!(round.drain("broken", None, |_| async { Err::<u64, _>("no") }).await, 0);
        round.note("also", Err::<(), _>("bad"));
        assert_eq!(round.end(), Outcome::error("broken: no; also: bad"));
    }
}
