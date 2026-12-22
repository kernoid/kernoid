// SPDX-License-Identifier: MIT
//! Jobs and schedules (KPR 0018, 2) – building block D of KPR 0008, in the kit:
//!
//! - `cron`: cron expressions with time zones and daylight saving time, kernoid's own parser;
//! - `schedule`: schedules and the runs they owe, with a policy for missed runs (`due_runs`);
//! - `backoff`: the pause before an attempt is tried again;
//! - `job`: what a job is – the same on devices and in `kernoid_platform::jobs` on servers;
//! - `queue`: the queue on a device behind the `Store` trait, and with the feature `sqlite` (default) its store in
//!   SQLite (`sqlite::SqliteStore`).
//!
//! Synchronous and without I/O but the store's: what decides is a pure function the server uses as well.

pub mod backoff;
pub mod cron;
pub mod job;
pub mod queue;
pub mod schedule;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use backoff::Backoff;
pub use cron::{Cron, CronError};
pub use job::{KeyMode, NewJob, Outcome, State};
pub use queue::{Handler, Handlers, JobContext, JobId, NewSchedule, Queue, RoundReport, Store};
pub use schedule::{Missed, Schedule, When, due_runs};

/// What went wrong with jobs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    #[error("{0}")]
    Invalid(String),
    #[error("the store of jobs: {0}")]
    Store(String),
}
