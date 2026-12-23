// SPDX-License-Identifier: AGPL-3.0-or-later
//! The queue in PostgreSQL (set `DATABASE_URL` as for the other crates) and, with the feature `sqlite`, in SQLite: in a
//! database with the queue's own migrations only – as a program has it (KPR 0018).

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jiff::tz::TimeZone;
use kernoid_platform::jobs::kernoid_db::{self, Db, Isolation};
use kernoid_platform::jobs::kernoid_jobs::{Backoff, Cron, Missed, NewJob, NewSchedule, Outcome, Schedule, State};
use kernoid_platform::jobs::worker::{Handlers, JobContext, Worker, WorkerOptions};
use kernoid_platform::jobs::{End, JobFilter, Queue};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use common::on_both;

fn queue(db: &Db) -> Queue {
    Queue::new(db.clone()).with_backoff(Backoff { base: Duration::ZERO, max: Duration::ZERO, ..Backoff::default() })
}

fn options(name: &str) -> WorkerOptions {
    WorkerOptions {
        name: name.to_owned(),
        lease: Duration::from_secs(3),
        poll: Duration::from_millis(200),
        ..WorkerOptions::default()
    }
}

/// Waits until `check` holds, at most ten seconds.
async fn until(mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not reached in time");
}

async fn state(queue: &Queue, id: uuid::Uuid) -> State {
    queue.job(id).await.unwrap().unwrap().state
}

on_both!(a_job_exists_exactly_when_its_transaction_commits);
async fn a_job_exists_exactly_when_its_transaction_commits(db: Db) {
    let queue = queue(&db);
    let mut transaction = db.begin(Isolation::Locked).await.unwrap();
    let job = queue.add(&mut transaction, NewJob::new("mail", json!({ "to": "ada" }))).await.unwrap();
    transaction.rollback().await.unwrap();
    assert!(queue.job(job.id).await.unwrap().is_none());
    let mut transaction = db.begin(Isolation::Locked).await.unwrap();
    let job = queue.add(&mut transaction, NewJob::new("mail", json!({ "to": "ada" }))).await.unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(state(&queue, job.id).await, State::Ready);
}

on_both!(a_deduping_key_keeps_one_waiting_job);
async fn a_deduping_key_keeps_one_waiting_job(db: Db) {
    let queue = queue(&db);
    let first = queue.add_now(NewJob::new("index", json!(1)).dedupe("index:a")).await.unwrap();
    let second = queue.add_now(NewJob::new("index", json!(2)).dedupe("index:a")).await.unwrap();
    assert!(first.added && !second.added);
    assert_eq!(first.id, second.id);
    let claimed = queue.claim(&["index".into()], "w", Duration::from_secs(10)).await.unwrap().unwrap();
    // Running, the key may wait once more.
    let third = queue.add_now(NewJob::new("index", json!(3)).dedupe("index:a")).await.unwrap();
    assert!(third.added);
    assert_ne!(third.id, claimed.id);
}

on_both!(an_exclusive_key_never_runs_twice_under_concurrent_claims);
async fn an_exclusive_key_never_runs_twice_under_concurrent_claims(db: Db) {
    let queue = queue(&db);
    for n in 0..20 {
        queue.add_now(NewJob::new("dunning", json!(n)).exclusive(format!("tenant:{}", n % 2))).await.unwrap();
    }
    let kinds = vec!["dunning".to_owned()];
    let mut claims = tokio::task::JoinSet::new();
    for worker in 0..10 {
        let (queue, kinds) = (queue.clone(), kinds.clone());
        claims.spawn(async move { queue.claim(&kinds, &format!("w{worker}"), Duration::from_secs(30)).await.unwrap() });
    }
    let claimed: Vec<_> = claims.join_all().await.into_iter().flatten().collect();
    assert_eq!(claimed.len(), 2, "one per key: {claimed:?}");
    let keys: HashSet<i64> = claimed.iter().map(|job| job.payload.as_i64().unwrap() % 2).collect();
    assert_eq!(keys.len(), 2);
    // Ended, the next of its key may run.
    let first = &claimed[0];
    let worker = queue.job(first.id).await.unwrap().unwrap().worker.unwrap();
    assert!(queue.finish(first.id, &worker, &End::Done).await.unwrap());
    let next = queue.claim(&kinds, "w", Duration::from_secs(30)).await.unwrap().unwrap();
    assert_eq!(next.payload.as_i64().unwrap() % 2, first.payload.as_i64().unwrap() % 2);
}

on_both!(priority_then_time_and_only_due_jobs);
async fn priority_then_time_and_only_due_jobs(db: Db) {
    let queue = queue(&db);
    queue.add_now(NewJob::new("echo", json!("low")).priority(-5)).await.unwrap();
    queue.add_now(NewJob::new("echo", json!("high")).priority(50)).await.unwrap();
    queue
        .add_now(
            NewJob::new("echo", json!("later"))
                .priority(100)
                .at(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)),
        )
        .await
        .unwrap();
    queue.add_now(NewJob::new("echo", json!("runner")).requires(["gpu"])).await.unwrap();
    let kinds = vec!["echo".to_owned()];
    let mut order = Vec::new();
    while let Some(job) = queue.claim(&kinds, "w", Duration::from_secs(30)).await.unwrap() {
        order.push(job.payload);
    }
    assert_eq!(order, [json!("high"), json!("low")]);
}

on_both!(a_run_of_a_schedule_made_by_three_workers_exists_once);
async fn a_run_of_a_schedule_made_by_three_workers_exists_once(db: Db) {
    let queue = queue(&db);
    let every_second =
        Schedule::cron(Cron::parse("* * * * * *").unwrap(), TimeZone::UTC).missed(Missed::All { at_most: 5 });
    queue.schedule_now(NewSchedule::new("tick", "tick", every_second)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let mut makers = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let queue = queue.clone();
        makers.spawn(async move { queue.make_due_runs().await.unwrap().0 });
    }
    let made: usize = makers.join_all().await.into_iter().sum();
    let jobs = queue.list(&JobFilter { kind: Some("tick".into()), ..JobFilter::default() }).await.unwrap();
    assert_eq!(made, jobs.len());
    assert!((2..=3).contains(&jobs.len()), "{jobs:?}");
    let runs: HashSet<_> = jobs.iter().map(|job| job.scheduled_for.unwrap()).collect();
    assert_eq!(runs.len(), jobs.len());
    assert!(jobs.iter().all(|job| job.key.as_deref() == Some("schedule:tick")));
    // Made again, no run comes twice – a second that began in between may bring its own run, nothing more.
    let again = queue.make_due_runs().await.unwrap().0;
    assert!(again <= 1, "{again}");
    let all = queue.list(&JobFilter { kind: Some("tick".into()), ..JobFilter::default() }).await.unwrap();
    assert_eq!(all.len(), jobs.len() + again);
    let all_runs: HashSet<_> = all.iter().map(|job| job.scheduled_for.unwrap()).collect();
    assert_eq!(all_runs.len(), all.len());
}

on_both!(schedules_owe_their_runs_by_policy);
async fn schedules_owe_their_runs_by_policy(db: Db) {
    let queue = queue(&db);
    // An instant behind runs at once, and once.
    let past = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2);
    queue.schedule_now(NewSchedule::new("once", "once", Schedule::at(past))).await.unwrap();
    // A daily schedule made now owes nothing yet, and says when it will.
    let daily = Schedule::cron(Cron::parse("@daily").unwrap(), TimeZone::get("Europe/Berlin").unwrap());
    queue.schedule_now(NewSchedule::new("daily", "digest", daily)).await.unwrap();
    let (made, next) = queue.make_due_runs().await.unwrap();
    assert_eq!(made, 1);
    assert!(next.unwrap() > jiff::Timestamp::now());
    assert_eq!(queue.make_due_runs().await.unwrap().0, 0);
    let views = queue.schedules().await.unwrap();
    assert_eq!(views.len(), 2);
    assert_eq!(views[0].cron.as_deref(), Some("@daily"));
    assert_eq!(views[0].zone.as_deref(), Some("Europe/Berlin"));
    // Paused, nothing is made; removed, it is gone.
    assert!(queue.pause_schedule("daily", true).await.unwrap());
    assert!(queue.remove_schedule("once").await.unwrap());
    assert_eq!(queue.schedules().await.unwrap().len(), 1);
}

on_both!(a_lost_lease_is_reclaimed_and_the_late_end_ignored);
async fn a_lost_lease_is_reclaimed_and_the_late_end_ignored(db: Db) {
    let queue = queue(&db);
    let job = queue.add_now(NewJob::new("slow", json!(null))).await.unwrap();
    let kinds = vec!["slow".to_owned()];
    queue.claim(&kinds, "dead", Duration::from_millis(100)).await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(queue.reclaim().await.unwrap(), 1);
    let again = queue.claim(&kinds, "alive", Duration::from_secs(30)).await.unwrap().unwrap();
    assert_eq!(again.attempt, 2);
    assert_eq!(queue.renew(job.id, "dead", Duration::from_secs(30)).await.unwrap(), None);
    assert!(!queue.finish(job.id, "dead", &End::Done).await.unwrap());
    assert_eq!(state(&queue, job.id).await, State::Running);
    assert!(queue.finish(job.id, "alive", &End::Done).await.unwrap());
    assert_eq!(state(&queue, job.id).await, State::Done);
}

on_both!(the_worker_runs_retries_and_fails_jobs);
async fn the_worker_runs_retries_and_fails_jobs(db: Db) {
    let queue = queue(&db);
    let done = queue.add_now(NewJob::new("echo", json!(1))).await.unwrap();
    let flaky = queue.add_now(NewJob::new("flaky", json!(null)).max_attempts(3)).await.unwrap();
    let broken = queue.add_now(NewJob::new("broken", json!(null))).await.unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let handlers = Handlers::new()
        .on("echo", |_job: JobContext, _payload| async { Outcome::Done })
        .on("flaky", {
            let attempts = attempts.clone();
            move |job: JobContext, _payload| {
                attempts.fetch_add(1, Ordering::SeqCst);
                async move { if job.attempt < 3 { Outcome::error("not yet") } else { Outcome::Done } }
            }
        })
        .on("broken", |_job: JobContext, _payload| async { Outcome::fail_for_good("no such file") })
        .on("panics", |_job: JobContext, _payload| async { panic!("a bug") });
    let panics = queue.add_now(NewJob::new("panics", json!(null)).max_attempts(1)).await.unwrap();
    let shutdown = CancellationToken::new();
    let worker = tokio::spawn(Worker::new(queue.clone(), handlers, options("w")).run(shutdown.clone()));
    until(async || {
        state(&queue, done.id).await == State::Done
            && state(&queue, flaky.id).await == State::Done
            && state(&queue, broken.id).await == State::Failed
            && state(&queue, panics.id).await == State::Failed
    })
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let failed = queue.job(broken.id).await.unwrap().unwrap();
    assert_eq!((failed.attempts, failed.last_error.as_deref()), (1, Some("no such file")));
    assert!(queue.job(panics.id).await.unwrap().unwrap().last_error.unwrap().contains("the handler stopped"));
    // Retried by the operator, it runs again – and fails again.
    assert!(queue.retry(broken.id).await.unwrap());
    until(async || queue.job(broken.id).await.unwrap().unwrap().finished_at.is_some()).await;
    assert_eq!(state(&queue, broken.id).await, State::Failed);
    shutdown.cancel();
    worker.await.unwrap();
}

on_both!(two_workers_run_each_job_once);
async fn two_workers_run_each_job_once(db: Db) {
    let queue = queue(&db);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let handlers = Handlers::new().on("count", {
        let seen = seen.clone();
        move |_job: JobContext, payload: serde_json::Value| {
            seen.lock().unwrap().push(payload.as_i64().unwrap());
            async { Outcome::Done }
        }
    });
    let shutdown = CancellationToken::new();
    let workers: Vec<_> = (0..2)
        .map(|n| {
            tokio::spawn(Worker::new(queue.clone(), handlers.clone(), options(&format!("w{n}"))).run(shutdown.clone()))
        })
        .collect();
    for n in 0..60 {
        queue.add_now(NewJob::new("count", json!(n))).await.unwrap();
    }
    until(async || seen.lock().unwrap().len() >= 60).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut seen = seen.lock().unwrap().clone();
    seen.sort_unstable();
    assert_eq!(seen, (0..60).collect::<Vec<_>>());
    shutdown.cancel();
    for worker in workers {
        worker.await.unwrap();
    }
}

on_both!(a_cancelled_job_stops_and_shutdown_leaves_nothing_half_done);
async fn a_cancelled_job_stops_and_shutdown_leaves_nothing_half_done(db: Db) {
    let queue = queue(&db);
    let handlers = Handlers::new().on("long", |job: JobContext, _payload| async move {
        job.cancelled().await;
        Outcome::error("stopped")
    });
    let cancelled = queue.add_now(NewJob::new("long", json!("cancelled"))).await.unwrap();
    let interrupted = queue.add_now(NewJob::new("long", json!("interrupted"))).await.unwrap();
    let shutdown = CancellationToken::new();
    let worker = tokio::spawn(Worker::new(queue.clone(), handlers, options("w")).run(shutdown.clone()));
    until(async || {
        state(&queue, cancelled.id).await == State::Running && state(&queue, interrupted.id).await == State::Running
    })
    .await;
    assert!(queue.cancel(cancelled.id).await.unwrap());
    // Seen at the next heartbeat (a third of the lease).
    until(async || state(&queue, cancelled.id).await == State::Cancelled).await;
    shutdown.cancel();
    worker.await.unwrap();
    // Told to stop at shutdown, its handler asked for a retry: ready again, nothing left running.
    let job = queue.job(interrupted.id).await.unwrap().unwrap();
    assert_eq!((job.state, job.worker), (State::Ready, None));
    assert!(queue.list(&JobFilter { state: Some(State::Running), ..JobFilter::default() }).await.unwrap().is_empty());
}

on_both!(a_scheduled_job_runs_through_the_worker);
async fn a_scheduled_job_runs_through_the_worker(db: Db) {
    let queue = queue(&db);
    let ran = Arc::new(AtomicUsize::new(0));
    let handlers = Handlers::new().on("tick", {
        let ran = ran.clone();
        move |job: JobContext, payload: serde_json::Value| {
            assert!(job.scheduled_for.is_some() && job.schedule.as_deref() == Some("every second"));
            assert_eq!(payload, json!({ "n": 1 }));
            ran.fetch_add(1, Ordering::SeqCst);
            async { Outcome::Done }
        }
    });
    let every_second = Schedule::cron(Cron::parse("* * * * * *").unwrap(), TimeZone::UTC);
    queue
        .schedule_now(NewSchedule::new("every second", "tick", every_second).payload(json!({ "n": 1 })))
        .await
        .unwrap();
    let shutdown = CancellationToken::new();
    let worker = tokio::spawn(Worker::new(queue.clone(), handlers, options("w")).run(shutdown.clone()));
    until(async || ran.load(Ordering::SeqCst) >= 2).await;
    shutdown.cancel();
    worker.await.unwrap();
}

on_both!(old_ended_jobs_go_failed_ones_stay);
async fn old_ended_jobs_go_failed_ones_stay(db: Db) {
    let queue = queue(&db);
    let kinds = vec!["x".to_owned()];
    let done = queue.add_now(NewJob::new("x", json!(1))).await.unwrap();
    let failed = queue.add_now(NewJob::new("x", json!(2))).await.unwrap();
    queue.claim(&kinds, "w", Duration::from_secs(9)).await.unwrap();
    queue.claim(&kinds, "w", Duration::from_secs(9)).await.unwrap();
    queue.finish(done.id, "w", &End::Done).await.unwrap();
    queue.finish(failed.id, "w", &End::Failed { error: "x".into() }).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(queue.remove_ended(Duration::ZERO, Duration::ZERO).await.unwrap(), 1);
    assert!(queue.job(done.id).await.unwrap().is_none());
    assert_eq!(state(&queue, failed.id).await, State::Failed);
}

/// A program's own transactions of sqlx carry jobs in either database.
#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_programs_transaction_carries_a_job(pool: sqlx::PgPool) {
    let queue = Queue::new(pool.clone());
    let mut transaction = pool.begin().await.unwrap();
    let gone = queue.add(&mut transaction, NewJob::new("mail", json!(1))).await.unwrap();
    transaction.rollback().await.unwrap();
    let mut transaction = pool.begin().await.unwrap();
    let kept = queue.add(&mut *transaction, NewJob::new("mail", json!(2))).await.unwrap();
    transaction.commit().await.unwrap();
    assert!(queue.job(gone.id).await.unwrap().is_none());
    assert!(queue.job(kept.id).await.unwrap().is_some());
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_programs_transaction_carries_a_job_in_sqlite() {
    let db = common::file().await;
    kernoid_platform::jobs::migrate(&Db::from(db.clone())).await.unwrap();
    let queue = Queue::new(db.pool().clone());
    let mut transaction = db.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    let gone = queue.add(&mut transaction, NewJob::new("mail", json!(1))).await.unwrap();
    transaction.rollback().await.unwrap();
    let mut transaction = db.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    let kept = queue.add(&mut *transaction, NewJob::new("mail", json!(2))).await.unwrap();
    transaction.commit().await.unwrap();
    assert!(queue.job(gone.id).await.unwrap().is_none());
    assert!(queue.job(kept.id).await.unwrap().is_some());
}

/// A queue of the version before – tables, jobs, a schedule – is taken over as it stands, while it is worked on; without
/// the new version's index everything works, too.
#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_queue_that_is_there_is_taken_over(pool: sqlx::PgPool) {
    let queue = Queue::new(pool.clone());
    let before = queue.add_now(NewJob::new("mail", json!({ "to": "ada" })).exclusive("ada")).await.unwrap();
    queue.record_metrics().await.unwrap();
    let running = JobFilter { state: Some(State::Ready), kind: Some("mail".into()), ..JobFilter::default() };
    assert_eq!(queue.list(&running).await.unwrap().len(), 1);
    let db = Db::from(pool.clone());
    let done = kernoid_platform::jobs::migrate(&db).await.unwrap();
    assert!(done.versions.contains(&2) && !done.newer, "{done:?}");
    assert_eq!(kernoid_platform::jobs::migrate(&db).await.unwrap().versions, [] as [i64; 0]);
    let claimed = queue.claim(&["mail".into()], "w", Duration::from_secs(9)).await.unwrap().unwrap();
    assert_eq!((claimed.id, claimed.payload), (before.id, json!({ "to": "ada" })));
}

on_both!(a_waiting_job_of_the_key_takes_the_place_of_one_that_comes_back);
async fn a_waiting_job_of_the_key_takes_the_place_of_one_that_comes_back(db: Db) {
    let queue = queue(&db);
    let kinds = vec!["index".to_owned()];
    // One runs, one waits: neither the end with a retry nor a lost lease makes two of them wait.
    let first = queue.add_now(NewJob::new("index", json!(1)).dedupe("a")).await.unwrap();
    queue.claim(&kinds, "w", Duration::from_secs(9)).await.unwrap().unwrap();
    let second = queue.add_now(NewJob::new("index", json!(2)).dedupe("a")).await.unwrap();
    let again = End::Retry { after: Duration::ZERO, error: "later".into() };
    assert!(queue.finish(first.id, "w", &again).await.unwrap());
    assert_eq!((state(&queue, first.id).await, state(&queue, second.id).await), (State::Cancelled, State::Ready));
    queue.claim(&kinds, "dead", Duration::from_millis(1)).await.unwrap().unwrap();
    let third = queue.add_now(NewJob::new("index", json!(3)).dedupe("a")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(queue.reclaim().await.unwrap(), 1);
    assert_eq!((state(&queue, second.id).await, state(&queue, third.id).await), (State::Cancelled, State::Ready));
}

on_both!(texts_no_database_keeps_do_not_stop_the_queue);
async fn texts_no_database_keeps_do_not_stop_the_queue(db: Db) {
    let queue = queue(&db);
    let job = queue.add_now(NewJob::new("x", json!({ "text": "a\u{0}b" }))).await;
    assert!(job.is_err(), "refused before anything is written");
    let job = queue.add_now(NewJob::new("x", json!(null))).await.unwrap();
    queue.claim(&["x".into()], "w", Duration::from_secs(9)).await.unwrap().unwrap();
    let end = End::Failed { error: format!("said \u{0} {}", "ü".repeat(5000)) };
    assert!(queue.finish(job.id, "w", &end).await.unwrap());
    let failed = queue.job(job.id).await.unwrap().unwrap();
    assert_eq!(failed.state, State::Failed);
    assert!(failed.last_error.unwrap().starts_with("said   ü"));
}

on_both!(the_earliest_job_of_every_priority_counts);
async fn the_earliest_job_of_every_priority_counts(db: Db) {
    let queue = queue(&db);
    let now = queue.now().await.unwrap();
    let hours = |hours| now + jiff::SignedDuration::from_hours(hours);
    let kinds = vec!["x".to_owned()];
    assert_eq!(queue.next_due(&kinds).await.unwrap(), None);
    for (priority, at) in [(5, 3), (5, 4), (0, 2), (-5, 1), (-5, 6)] {
        queue.add_now(NewJob::new("x", json!(at)).priority(priority).at(hours(at))).await.unwrap();
    }
    queue.add_now(NewJob::new("other", json!(0)).at(hours(0))).await.unwrap();
    queue.add_now(NewJob::new("x", json!(0)).requires(["gpu"]).at(hours(0))).await.unwrap();
    let next = queue.next_due(&kinds).await.unwrap().unwrap();
    assert!(next.duration_since(hours(1)).unsigned_abs() < Duration::from_millis(1), "{next}");
    queue.record_metrics().await.unwrap();
}

/// A program that never ran the migration in SQL has the same queue from its declaration alone.
#[sqlx::test(migrations = false)]
async fn the_declaration_makes_the_tables(pool: sqlx::PgPool) {
    let db = Db::from(pool.clone());
    assert_eq!(kernoid_platform::jobs::migrate(&db).await.unwrap().versions, [1, 2, 3]);
    db.ready(kernoid_platform::jobs::part()).await.unwrap();
    let queue = Queue::new(pool);
    let job = queue.add_now(NewJob::new("mail", json!(1)).dedupe("a")).await.unwrap();
    assert!(!queue.add_now(NewJob::new("mail", json!(2)).dedupe("a")).await.unwrap().added);
    assert_eq!(queue.claim(&["mail".into()], "w", Duration::from_secs(9)).await.unwrap().unwrap().id, job.id);
}

/// A job that is due and cannot run yet – its kind is at its limit, or its key runs elsewhere – keeps no worker busy.
#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_worker_rests_while_due_jobs_have_to_wait(pool: sqlx::PgPool) {
    kernoid_platform::jobs::migrate(&Db::from(pool.clone())).await.unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let before: common::Before = Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    });
    let observed = common::Observed(kernoid_db::postgres::PostgresDb::new(pool), before, AtomicUsize::new(0));
    let queue = queue(&Db::new(Arc::new(observed)));
    let release = CancellationToken::new();
    let handlers = Handlers::new()
        .on_with_limit("limited", 1, {
            let release = release.clone();
            move |_job: JobContext, _payload| {
                let release = release.clone();
                async move {
                    release.cancelled().await;
                    Outcome::Done
                }
            }
        })
        .on("keyed", |_job: JobContext, _payload| async { Outcome::Done })
        .on("later", |_job: JobContext, _payload| async { Outcome::Done });
    // The key runs elsewhere.
    let elsewhere = queue.add_now(NewJob::new("keyed", json!(0)).exclusive("k")).await.unwrap();
    queue.claim(&["keyed".into()], "elsewhere", Duration::from_secs(60)).await.unwrap().unwrap();
    let mut waiting = vec![queue.add_now(NewJob::new("keyed", json!(1)).exclusive("k")).await.unwrap()];
    for n in 0..2 {
        waiting.push(queue.add_now(NewJob::new("limited", json!(n))).await.unwrap());
    }
    let shutdown = CancellationToken::new();
    let options = WorkerOptions { poll: Duration::from_secs(60), ..options("w") };
    let worker = tokio::spawn(Worker::new(queue.clone(), handlers, options).run(shutdown.clone()));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = asked.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let asked = asked.load(Ordering::SeqCst) - before;
    assert!(asked < 60, "{asked} questions in two seconds");

    // What comes due meanwhile runs in time, though an older job waits.
    let soon = jiff::Timestamp::now() + Duration::from_secs(1);
    let later = queue.add_now(NewJob::new("later", json!(null)).at(soon)).await.unwrap();
    until(async || state(&queue, later.id).await == State::Done).await;
    // And the waiting ones, once they may.
    release.cancel();
    assert!(queue.finish(elsewhere.id, "elsewhere", &End::Done).await.unwrap());
    until(async || {
        for job in &waiting {
            if state(&queue, job.id).await != State::Done {
                return false;
            }
        }
        true
    })
    .await;
    shutdown.cancel();
    worker.await.unwrap();
}
