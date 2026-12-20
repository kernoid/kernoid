// SPDX-License-Identifier: AGPL-3.0-or-later
//! Metrics, kernoid's own minimal interface: counters, gauges and histograms by name and labels, and their
//! descriptions. What is recorded goes to the process's [`Recorder`] – kernoid-server's renders Prometheus's text
//! format; a program building kernoid in installs its own, or none (then nothing is kept).
//!
//! ```
//! use kernoid_platform::metrics;
//!
//! metrics::describe("jobs_total", metrics::Kind::Counter, "Jobs run.");
//! metrics::counter("jobs_total", &[("kind", "mail")], 1);
//! metrics::gauge("queue_lag_seconds", &[], 0.5);
//! metrics::histogram("job_seconds", &[("kind", "mail")], 0.02);
//! ```

use std::{
    cell::RefCell,
    sync::{Arc, OnceLock},
};

/// What a metric is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A count that only grows.
    Counter,
    /// A value that goes up and down.
    Gauge,
    /// Observations counted in buckets, with their sum.
    Histogram,
}

/// A change of a metric.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Change {
    /// A counter grows by this much.
    Count(u64),
    /// A gauge takes this value.
    Set(f64),
    /// A gauge goes up (or, negative, down) by this much.
    Add(f64),
    /// A histogram observes this value.
    Observe(f64),
}

impl Change {
    /// The kind of metric the change is for.
    pub fn kind(&self) -> Kind {
        match self {
            Change::Count(_) => Kind::Counter,
            Change::Set(_) | Change::Add(_) => Kind::Gauge,
            Change::Observe(_) => Kind::Histogram,
        }
    }
}

/// Keeps what is recorded. A name is of one kind; a recorder ignores changes of another kind under a name it has.
pub trait Recorder: Send + Sync + 'static {
    /// The description (`HELP`) of a metric.
    fn describe(&self, name: &str, kind: Kind, description: &str);

    /// A change of the series `name` with `labels` (in the order given).
    fn record(&self, name: &str, labels: &[(&str, &str)], change: Change);
}

static GLOBAL: OnceLock<Arc<dyn Recorder>> = OnceLock::new();

thread_local! {
    static LOCAL: RefCell<Vec<Arc<dyn Recorder>>> = const { RefCell::new(Vec::new()) };
}

/// Makes `recorder` the process's; there is one, set once.
pub fn install(recorder: Arc<dyn Recorder>) -> Result<(), Installed> {
    GLOBAL.set(recorder).map_err(|_| Installed)
}

/// A recorder was installed before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed;

impl std::fmt::Display for Installed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a metrics recorder is installed already")
    }
}

impl std::error::Error for Installed {}

/// Runs `f` with `recorder` in place of the process's on this thread – for tests.
pub fn with_local_recorder<T>(recorder: Arc<dyn Recorder>, f: impl FnOnce() -> T) -> T {
    struct Pop;
    impl Drop for Pop {
        fn drop(&mut self) {
            LOCAL.with(|local| local.borrow_mut().pop());
        }
    }
    LOCAL.with(|local| local.borrow_mut().push(recorder));
    let _pop = Pop;
    f()
}

fn with_recorder(f: impl FnOnce(&dyn Recorder)) {
    let local = LOCAL.with(|local| local.borrow().last().cloned());
    match local {
        Some(recorder) => f(&*recorder),
        None => {
            if let Some(recorder) = GLOBAL.get() {
                f(&**recorder)
            }
        }
    }
}

/// Describes a metric.
pub fn describe(name: &str, kind: Kind, description: &str) {
    with_recorder(|recorder| recorder.describe(name, kind, description));
}

/// Adds `value` to a counter.
pub fn counter(name: &str, labels: &[(&str, &str)], value: u64) {
    with_recorder(|recorder| recorder.record(name, labels, Change::Count(value)));
}

/// Sets a gauge.
pub fn gauge(name: &str, labels: &[(&str, &str)], value: f64) {
    with_recorder(|recorder| recorder.record(name, labels, Change::Set(value)));
}

/// Moves a gauge up by `delta` (down if negative).
pub fn gauge_add(name: &str, labels: &[(&str, &str)], delta: f64) {
    with_recorder(|recorder| recorder.record(name, labels, Change::Add(delta)));
}

/// Observes `value` in a histogram.
pub fn histogram(name: &str, labels: &[(&str, &str)], value: f64) {
    with_recorder(|recorder| recorder.record(name, labels, Change::Observe(value)));
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Log(Mutex<Vec<String>>);

    impl Recorder for Log {
        fn describe(&self, name: &str, kind: Kind, description: &str) {
            self.0.lock().unwrap().push(format!("{name} {kind:?} {description}"));
        }

        fn record(&self, name: &str, labels: &[(&str, &str)], change: Change) {
            self.0.lock().unwrap().push(format!("{name} {labels:?} {change:?}"));
        }
    }

    #[test]
    fn changes_reach_the_local_recorder_and_nothing_else() {
        let log = Arc::new(Log::default());
        with_local_recorder(log.clone(), || {
            describe("a_total", Kind::Counter, "As.");
            counter("a_total", &[("k", "v")], 2);
            gauge("g", &[], 1.5);
            gauge_add("g", &[], -0.5);
            histogram("h", &[], 0.1);
        });
        // Outside, without a global recorder, nothing happens.
        counter("a_total", &[], 1);
        assert_eq!(
            *log.0.lock().unwrap(),
            [
                "a_total Counter As.",
                "a_total [(\"k\", \"v\")] Count(2)",
                "g [] Set(1.5)",
                "g [] Add(-0.5)",
                "h [] Observe(0.1)"
            ]
        );
        assert_eq!(Change::Add(1.0).kind(), Kind::Gauge);
    }
}
