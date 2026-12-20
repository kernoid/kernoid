// SPDX-License-Identifier: AGPL-3.0-or-later
//! The queue against PostgreSQL (set `DATABASE_URL` as for the other crates), in a database with the queue's own
//! migrations only – as a program has it (KPR 0018, 8).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jiff::tz::TimeZone;
use kernoid_platform::queue::kernoid_jobs::{Backoff, Cron, Missed, NewJob, NewSchedule, Outcome, Schedule, State};
use kernoid_platform::queue::worker::{Handlers, JobContext, Worker, WorkerOptions};
use kernoid_platform::queue::{End, JobFilter, Queue};
use serde_json::json;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

fn queue(pool: &PgPool) -> Queue {
    Queue::new(pool.clone()).with_backoff(Backoff { base: Duration::ZERO, max: Duration::ZERO, ..Backoff::default() })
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_job_exists_exactly_when_its_transaction_commits(pool: PgPool) {
    let queue = queue(&pool);
    let mut transaction = pool.begin().await.unwrap();
    let job = queue.add(&mut transaction, NewJob::new("mail", json!({ "to": "ada" }))).await.unwrap();
    transaction.rollback().await.unwrap();
    assert!(queue.job(job.id).await.unwrap().is_none());
    let mut transaction = pool.begin().await.unwrap();
    let job = queue.add(&mut transaction, NewJob::new("mail", json!({ "to": "ada" }))).await.unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(state(&queue, job.id).await, State::Ready);
}

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_deduping_key_keeps_one_waiting_job(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn an_exclusive_key_never_runs_twice_under_concurrent_claims(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn priority_then_time_and_only_due_jobs(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_run_of_a_schedule_made_by_three_workers_exists_once(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn schedules_owe_their_runs_by_policy(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_lost_lease_is_reclaimed_and_the_late_end_ignored(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn the_worker_runs_retries_and_fails_jobs(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn two_workers_run_each_job_once(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_cancelled_job_stops_and_shutdown_leaves_nothing_half_done(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_scheduled_job_runs_through_the_worker(pool: PgPool) {
    let queue = queue(&pool);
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn old_ended_jobs_go_failed_ones_stay(pool: PgPool) {
    let queue = queue(&pool);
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
