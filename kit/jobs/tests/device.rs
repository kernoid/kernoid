// SPDX-License-Identifier: MIT
//! The device queue on SQLite: the cases of KPR-0018, 8 that apply to one process.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use kernoid_jobs::queue::{JobFilter, Store, later};
use kernoid_jobs::sqlite::SqliteStore;
use kernoid_jobs::{Backoff, Cron, Handlers, Missed, NewJob, NewSchedule, Outcome, Queue, Schedule, State};
use serde_json::json;

fn queue() -> Queue<SqliteStore> {
    Queue::new(SqliteStore::in_memory().expect("store")).with_backoff(Backoff {
        base: Duration::ZERO,
        max: Duration::ZERO,
        ..Backoff::default()
    })
}

const BUDGET: Duration = Duration::from_secs(10);

#[test]
fn a_job_runs_once_and_is_done() {
    let queue = queue();
    let seen = RefCell::new(Vec::new());
    let job = queue.add(NewJob::new("echo", json!({ "n": 1 }))).expect("added");
    assert!(job.added);
    let handlers = Handlers::new().on("echo", |job: &kernoid_jobs::JobContext<'_>, payload: &serde_json::Value| {
        seen.borrow_mut().push((job.attempt, payload.clone()));
        Outcome::Done
    });
    let report = queue.run_due(&handlers, BUDGET).expect("round");
    assert_eq!(report.done, 1);
    assert_eq!(*seen.borrow(), [(1, json!({ "n": 1 }))]);
    assert_eq!(queue.store().job(job.id).expect("read").expect("job").state, State::Done);
    assert_eq!(queue.run_due(&handlers, BUDGET).expect("round").done, 0);
}

#[test]
fn only_kinds_with_handlers_and_due_jobs_are_claimed() {
    let queue = queue();
    queue.add(NewJob::new("other", json!(null))).expect("added");
    let future = queue.add(NewJob::new("echo", json!(null)).at(later(Timestamp::now(), Duration::from_secs(3600))));
    let handlers = Handlers::new().on("echo", |_: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| Outcome::Done);
    assert_eq!(queue.run_due(&handlers, BUDGET).expect("round").done, 0);
    assert_eq!(queue.store().job(future.expect("added").id).expect("read").expect("job").state, State::Ready);
}

#[test]
fn priority_then_time() {
    let queue = queue();
    let order = RefCell::new(Vec::new());
    for (n, priority) in [(1, 0), (2, 50), (3, 0), (4, -10)] {
        queue.add(NewJob::new("echo", json!(n)).priority(priority)).expect("added");
    }
    let handlers = Handlers::new().on("echo", |_: &kernoid_jobs::JobContext<'_>, payload: &serde_json::Value| {
        order.borrow_mut().push(payload.as_i64().expect("number"));
        Outcome::Done
    });
    queue.run_due(&handlers, BUDGET).expect("round");
    assert_eq!(*order.borrow(), [2, 1, 3, 4]);
}

#[test]
fn errors_are_retried_until_attempts_are_used_up() {
    let queue = queue();
    let attempts = Cell::new(0);
    let job = queue.add(NewJob::new("flaky", json!(null)).max_attempts(3)).expect("added");
    let handlers = Handlers::new().on("flaky", |_: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| {
        attempts.set(attempts.get() + 1);
        Outcome::error("not yet")
    });
    let report = queue.run_due(&handlers, BUDGET).expect("round");
    assert_eq!((report.retried, report.failed), (2, 1));
    assert_eq!(attempts.get(), 3);
    let view = queue.store().job(job.id).expect("read").expect("job");
    assert_eq!(view.state, State::Failed);
    assert_eq!(view.last_error.as_deref(), Some("not yet"));
    // Retried by the operator: attempts from the start.
    assert!(queue.retry(job.id).expect("retry"));
    assert_eq!(queue.run_due(&handlers, BUDGET).expect("round").failed, 1);
    assert_eq!(attempts.get(), 6);
}

#[test]
fn retry_after_and_fail_for_good() {
    let queue = queue();
    let later_job = queue.add(NewJob::new("later", json!(null))).expect("added");
    let failing = queue.add(NewJob::new("broken", json!(null))).expect("added");
    let handlers = Handlers::new()
        .on("later", |_: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| {
            Outcome::retry_after(Duration::from_secs(600), "the server is busy")
        })
        .on("broken", |_: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| Outcome::fail_for_good("no such file"));
    let report = queue.run_due(&handlers, BUDGET).expect("round");
    assert_eq!((report.retried, report.failed), (1, 1));
    let waiting = queue.store().job(later_job.id).expect("read").expect("job");
    assert_eq!(waiting.state, State::Ready);
    assert!(waiting.run_at > Timestamp::now() + SignedDuration::from_secs(500));
    assert_eq!(queue.store().job(failing.id).expect("read").expect("job").attempts, 1);
}

#[test]
fn a_deduping_key_keeps_one_waiting_job() {
    let queue = queue();
    let first = queue.add(NewJob::new("index", json!(1)).dedupe("index:a")).expect("added");
    let second = queue.add(NewJob::new("index", json!(2)).dedupe("index:a")).expect("added");
    assert!(first.added && !second.added);
    assert_eq!(first.id, second.id);
    let handlers = Handlers::new().on("index", |_: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| Outcome::Done);
    queue.run_due(&handlers, BUDGET).expect("round");
    // Done, the key may wait again.
    assert!(queue.add(NewJob::new("index", json!(3)).dedupe("index:a")).expect("added").added);
}

#[test]
fn an_exclusive_key_never_runs_twice_at_once() {
    let store = SqliteStore::in_memory().expect("store");
    let now = Timestamp::now();
    for n in 0..2 {
        store.add(&NewJob::new("dunning", json!(n)).exclusive("tenant:x"), now).expect("added");
    }
    store.add(&NewJob::new("dunning", json!(9)).exclusive("tenant:y"), now).expect("added");
    let kinds = ["dunning".to_owned()];
    let lease = later(now, Duration::from_secs(60));
    let a = store.claim(&kinds, now, lease, "a").expect("claim").expect("a job");
    let b = store.claim(&kinds, now, lease, "b").expect("claim").expect("a job");
    assert_eq!(b.payload, json!(9), "the other key's job, not the second of tenant:x");
    assert!(store.claim(&kinds, now, lease, "c").expect("claim").is_none());
    store.finish(a.id, "a", &kernoid_jobs::queue::End::Done, now).expect("finished");
    let c = store.claim(&kinds, now, lease, "c").expect("claim").expect("the second of tenant:x");
    assert_eq!(c.payload, json!(1));
}

#[test]
fn a_lost_lease_is_reclaimed_and_its_late_finish_ignored() {
    let store = SqliteStore::in_memory().expect("store");
    let now = Timestamp::now();
    let id = store.add(&NewJob::new("slow", json!(null)), now).expect("added").id;
    let kinds = ["slow".to_owned()];
    let soon = later(now, Duration::from_secs(1));
    store.claim(&kinds, now, soon, "dead").expect("claim").expect("job");
    let afterwards = later(now, Duration::from_secs(2));
    assert_eq!(store.reclaim(afterwards).expect("reclaim"), 1);
    let again = store.claim(&kinds, afterwards, later(afterwards, Duration::from_secs(60)), "alive").expect("claim");
    assert_eq!(again.expect("job").attempt, 2);
    // The worker whose lease was taken does not overwrite the new owner's state.
    assert!(!store.renew(id, "dead", later(afterwards, Duration::from_secs(60))).expect("renew"));
    assert!(!store.finish(id, "dead", &kernoid_jobs::queue::End::Done, afterwards).expect("finish"));
    assert_eq!(store.job(id).expect("read").expect("job").state, State::Running);
}

#[test]
fn a_cancelled_job_stops() {
    let queue = queue();
    let waiting = queue.add(NewJob::new("echo", json!(null))).expect("added");
    assert!(queue.cancel(waiting.id).expect("cancel"));
    let running = queue.add(NewJob::new("long", json!(null))).expect("added");
    let stopped = Cell::new(false);
    let handlers = Handlers::new()
        .on("echo", |_: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| Outcome::Done)
        .on("long", |job: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| {
            queue.cancel(job.id).expect("cancel");
            stopped.set(!job.heartbeat());
            Outcome::error("stopped")
        });
    let report = queue.run_due(&handlers, BUDGET).expect("round");
    assert_eq!(report.done, 0);
    assert!(stopped.get());
    for id in [waiting.id, running.id] {
        assert_eq!(queue.store().job(id).expect("read").expect("job").state, State::Cancelled);
    }
}

#[test]
fn schedules_make_their_runs_once() {
    let queue = queue();
    let hourly = Schedule::cron(Cron::parse("@hourly").expect("cron"), jiff::tz::TimeZone::UTC);
    queue.schedule(NewSchedule::new("digest", "digest", hourly.clone()).payload(json!("d"))).expect("schedule");
    let stored = queue.store().schedules().expect("schedules").remove(0);
    let made_at = stored.last_run.expect("counts from now");
    // Three hours on: once by default.
    let later_on = made_at + SignedDuration::from_hours(3);
    assert_eq!(queue.make_due_runs(later_on).expect("runs"), 1);
    assert_eq!(queue.make_due_runs(later_on).expect("runs"), 0);
    // All missed runs, up to ten.
    queue.schedule(NewSchedule::new("digest", "digest", hourly.missed(Missed::All { at_most: 10 }))).expect("put");
    assert_eq!(queue.make_due_runs(later_on + SignedDuration::from_hours(3)).expect("runs"), 3);
    let jobs = queue.list(&JobFilter { kind: Some("digest".into()), ..JobFilter::default() }).expect("list");
    assert_eq!(jobs.len(), 4);
    assert!(jobs.iter().all(|job| job.schedule.as_deref() == Some("digest") && job.scheduled_for.is_some()));
    // A stale maker does not make them again.
    let runs = [jobs[0].scheduled_for.expect("run")];
    assert_eq!(queue.store().make_runs("digest", Some(made_at), &runs, runs[0]).expect("make"), 0);
}

#[test]
fn skipped_runs_move_the_schedule_on() {
    let queue = queue();
    let daily = Schedule::cron(Cron::parse("@daily").expect("cron"), jiff::tz::TimeZone::UTC).missed(Missed::Skip);
    queue.schedule(NewSchedule::new("backup", "backup", daily)).expect("schedule");
    let made_at = queue.store().schedules().expect("schedules")[0].last_run.expect("counts from now");
    let much_later = made_at + SignedDuration::from_hours(24 * 5);
    assert_eq!(queue.make_due_runs(much_later).expect("runs"), 0);
    assert_eq!(queue.store().schedules().expect("schedules")[0].last_run, Some(much_later));
}

#[test]
fn an_instant_behind_runs_at_once() {
    let queue = queue();
    let ran = Cell::new(0);
    let past = Timestamp::now() - SignedDuration::from_hours(1);
    queue.schedule(NewSchedule::new("once", "once", Schedule::at(past))).expect("schedule");
    let handlers = Handlers::new().on("once", |job: &kernoid_jobs::JobContext<'_>, _: &serde_json::Value| {
        assert_eq!(job.scheduled_for, Some(Timestamp::from_millisecond(past.as_millisecond()).expect("in range")));
        ran.set(ran.get() + 1);
        Outcome::Done
    });
    queue.run_due(&handlers, BUDGET).expect("round");
    queue.run_due(&handlers, BUDGET).expect("round");
    assert_eq!(ran.get(), 1);
}

#[test]
fn invalid_jobs_are_refused() {
    let queue = queue();
    assert!(queue.add(NewJob::new("", json!(null))).is_err());
    assert!(queue.add(NewJob::new("big", json!("x".repeat(300 * 1024)))).is_err());
    assert!(queue.add(NewJob::new("runner", json!(null)).requires(["gpu"])).is_err());
}
