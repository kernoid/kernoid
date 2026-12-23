// SPDX-License-Identifier: AGPL-3.0-or-later
//! Projections against PostgreSQL; set `DATABASE_URL` as for tests/postgres.rs.
// The test projection writes to a table that exists only in these tests, so its queries cannot be checked against
// the schema at build time.
#![allow(clippy::disallowed_methods)]

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use kernoid_store::events::{
    AggregateId, Error, Event, EventStore, Expected, NewEvent,
    projection::{CatchUp, Projection, Runner},
    restore::renumber_restored,
};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const OWNER: Uuid = Uuid::from_u128(100);

/// Records every event it sees in the table `seen`; fails on the aggregate named in `fail_on`.
#[derive(Default)]
struct Recorder {
    fail_on: Mutex<Option<String>>,
}

impl Projection for Recorder {
    fn name(&self) -> &'static str {
        "test.recorder"
    }

    async fn apply(&self, connection: &mut PgConnection, event: &Event) -> Result<(), Error> {
        sqlx::query("INSERT INTO seen (position, aggregate_id) VALUES ($1, $2)")
            .bind(event.cursor.position)
            .bind(&event.aggregate.aggregate_id)
            .execute(&mut *connection)
            .await?;
        if self.fail_on.lock().unwrap().as_deref() == Some(event.aggregate.aggregate_id.as_str()) {
            return Err(Error::Database(sqlx::Error::Protocol("refused by the test".into())));
        }
        Ok(())
    }
}

async fn setup(pool: &PgPool) -> EventStore {
    sqlx::query("CREATE TABLE seen (position bigint PRIMARY KEY, aggregate_id text NOT NULL)")
        .execute(pool)
        .await
        .unwrap();
    EventStore::new(pool.clone())
}

async fn add(store: &EventStore, id: &str) {
    let event = NewEvent {
        event_type: "account.added".into(),
        revision: 1,
        payload: json!({}),
        creator: "system".into(),
        erasable: Vec::new(),
    };
    store.append(&AggregateId::new(Uuid::from_u128(1), "account", id), OWNER, Expected::New, &[event]).await.unwrap();
}

async fn seen(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT aggregate_id FROM seen ORDER BY position").fetch_all(pool).await.unwrap()
}

/// Calls `catch_up` until `count` events are applied in total; waits for events held back by other tests'
/// transactions, at most ten seconds.
async fn catch_up(runner: &Runner<Recorder>, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut applied = 0;
    while applied < count {
        assert!(Instant::now() < deadline, "only {applied} of {count} events applied");
        match runner.catch_up().await.unwrap() {
            CatchUp::Applied(0) | CatchUp::Busy => tokio::time::sleep(Duration::from_millis(20)).await,
            CatchUp::Applied(n) => applied += n,
        }
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn applies_every_event_once_in_order(pool: PgPool) {
    let store = setup(&pool).await;
    for id in ["a", "b", "c", "d", "e"] {
        add(&store, id).await;
    }
    let runner = Runner::new(pool.clone(), Recorder::default()).batch(2);
    catch_up(&runner, 5).await;
    assert_eq!(seen(&pool).await, ["a", "b", "c", "d", "e"]);
    assert_eq!(runner.catch_up().await.unwrap(), CatchUp::Applied(0));

    // A new runner – e.g. after a restart – continues from the stored cursor.
    add(&store, "f").await;
    let restarted = Runner::new(pool.clone(), Recorder::default());
    catch_up(&restarted, 1).await;
    assert_eq!(seen(&pool).await, ["a", "b", "c", "d", "e", "f"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_failed_batch_leaves_no_trace(pool: PgPool) {
    let store = setup(&pool).await;
    for id in ["a", "b", "c"] {
        add(&store, id).await;
    }
    let recorder = Recorder { fail_on: Mutex::new(Some("b".into())) };
    let runner = Runner::new(pool.clone(), recorder).batch(10);
    // The batch with "b" is rolled back as a whole – including whatever it had written before "b". ("a" may have
    // been applied in an earlier batch of its own, if other tests' transactions held "b" back for a moment.)
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(Instant::now() < deadline, "the projection never reached event b");
        match runner.catch_up().await {
            Err(_) => break,
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let before = seen(&pool).await;
    assert!(before.is_empty() || before == ["a"], "{before:?}");

    *runner.projection().fail_on.lock().unwrap() = None;
    catch_up(&runner, 3 - before.len()).await;
    assert_eq!(seen(&pool).await, ["a", "b", "c"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_process_at_a_time(pool: PgPool) {
    let store = setup(&pool).await;
    add(&store, "a").await;
    let runner = Runner::new(pool.clone(), Recorder::default());
    catch_up(&runner, 1).await;

    // Another process holds the cursor …
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM projection_cursors WHERE name = 'test.recorder' FOR UPDATE")
        .execute(&mut *other)
        .await
        .unwrap();
    add(&store, "b").await;
    assert_eq!(runner.catch_up().await.unwrap(), CatchUp::Busy);
    // … until it is done.
    other.rollback().await.unwrap();
    catch_up(&runner, 1).await;
    assert_eq!(seen(&pool).await, ["a", "b"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn run_wakes_on_new_events(pool: PgPool) {
    let store = setup(&pool).await;
    // With an hour between polls, only the notification can wake the runner in time.
    let runner = Runner::new(pool.clone(), Recorder::default()).poll(Duration::from_secs(3600));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(runner.run(async {
        let _ = stopped.await;
    }));
    tokio::time::sleep(Duration::from_millis(200)).await;
    add(&store, "a").await;

    // Long enough for other tests' transactions, which hold events back, and the pauses between looks at them.
    let deadline = Instant::now() + Duration::from_secs(60);
    while seen(&pool).await.is_empty() {
        assert!(Instant::now() < deadline, "the runner did not wake up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// An event written before the runner listened, held back by an older transaction, is not left until the next poll.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_event_held_back_at_the_start_is_looked_for_again(pool: PgPool) {
    let store = setup(&pool).await;
    let mut older = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_current_xact_id()").execute(&mut *older).await.unwrap();
    add(&store, "a").await;
    let runner = Runner::new(pool.clone(), Recorder::default()).poll(Duration::from_secs(3600));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(runner.run(async {
        let _ = stopped.await;
    }));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(seen(&pool).await.is_empty(), "it is held back");
    older.rollback().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while seen(&pool).await.is_empty() {
        assert!(Instant::now() < deadline, "the event was forgotten");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn several_workers_share_a_projection(pool: PgPool) {
    let store = setup(&pool).await;
    // Three workers run the same projection while events keep coming.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut workers = Vec::new();
    for _ in 0..3 {
        let runner = Runner::new(pool.clone(), Recorder::default()).batch(3).poll(Duration::from_millis(30));
        let mut stopped = stopped.clone();
        workers.push(tokio::spawn(runner.run(async move {
            let _ = stopped.wait_for(|stop| *stop).await;
        })));
    }
    let names: Vec<String> = (0..40).map(|n| format!("e{n:02}")).collect();
    for name in &names {
        add(&store, name).await;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while seen(&pool).await.len() < names.len() {
        assert!(Instant::now() < deadline, "the workers did not catch up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).unwrap();
    for worker in workers {
        worker.await.unwrap().unwrap();
    }
    // Each event once, in order – whichever worker applied it.
    assert_eq!(seen(&pool).await, names);
}

/// Makes the events and cursors look as after a restore from a cluster that had counted `ahead` transactions more.
async fn from_another_cluster(pool: &PgPool, ahead: i64) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE events DISABLE TRIGGER events_no_update_or_delete").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE events SET transaction_id = (transaction_id::text::int8 + $1)::text::xid8")
        .bind(ahead)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE events ENABLE TRIGGER events_no_update_or_delete").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE projection_cursors SET transaction_id = transaction_id + $1 WHERE transaction_id > 0")
        .bind(ahead)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn events_go_on_after_a_restore_into_another_cluster(pool: PgPool) {
    let store = setup(&pool).await;
    // Nothing was restored: nothing changes.
    add(&store, "a").await;
    assert_eq!(renumber_restored(&pool).await.unwrap(), 0);
    let runner = Runner::new(pool.clone(), Recorder::default()).batch(1);
    for id in ["b", "c", "d"] {
        add(&store, id).await;
    }
    // Two readers stood at different places when the backup was taken, a third had read nothing.
    catch_up(&runner, 2).await;
    sqlx::query(
        "INSERT INTO projection_cursors (name, transaction_id, position)
         SELECT 'test.ahead', transaction_id::text::int8, position FROM events WHERE aggregate_id = 'c'
         UNION ALL SELECT 'test.new', 0, 0",
    )
    .execute(&pool)
    .await
    .unwrap();
    from_another_cluster(&pool, 1_000_000_000).await;
    // Written before anybody ran `kernoid migrate`: the reader says that it stands still, and passes over nothing.
    add(&store, "e").await;
    assert!(matches!(runner.catch_up().await, Err(Error::Restored)));

    assert_eq!(renumber_restored(&pool).await.unwrap(), 4);
    assert_eq!(renumber_restored(&pool).await.unwrap(), 0, "done once");
    add(&store, "f").await;
    catch_up(&runner, 4).await;
    assert_eq!(seen(&pool).await, ["a", "b", "c", "d", "e", "f"]);
    for (name, left) in [("test.ahead", vec!["d", "e", "f"]), ("test.new", vec!["a", "b", "c", "d", "e", "f"])] {
        let next: Vec<String> = sqlx::query_scalar(
            "SELECT e.aggregate_id FROM events e, projection_cursors c
             WHERE c.name = $1 AND (e.transaction_id, e.position) > (c.transaction_id::text::xid8, c.position)
             ORDER BY e.transaction_id, e.position",
        )
        .bind(name)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(next, left, "{name}");
    }
    // Events are append-only again.
    assert!(sqlx::query("UPDATE events SET creator = 'x'").execute(&pool).await.is_err());
}
