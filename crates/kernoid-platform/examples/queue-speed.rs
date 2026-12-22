// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the queue costs through kernoid-db, against the statements it had before, written by hand for each database:
//!
//! ```sh
//! KERNOID_TEST_DATABASE_URL=postgres://…/a_database_of_its_own \
//!   cargo run --release -p kernoid-platform --features jobs,sqlite --example queue-speed
//! ```
//!
//! It makes a schema of its own in PostgreSQL and a file in the temporary directory, and removes both. The two ways
//! take turns on the same tables, so that neither has the smaller ones.
#![expect(clippy::disallowed_methods, reason = "the statements by hand are what is compared with")]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use kernoid_platform::jobs::kernoid_db::{Db, Isolation, sqlite::SqliteDb, to_micros, transaction};
use kernoid_platform::jobs::kernoid_jobs::{NewJob, State};
use kernoid_platform::jobs::{End, JobFilter, MIGRATOR, Queue, QueueError, migrate};
use serde_json::{Value, json};
use sqlx::{Executor, PgPool, Row, SqlitePool};
use uuid::Uuid;

/// Jobs waiting before anything is measured.
const WAITING: usize = 100_000;
const LEASE: Duration = Duration::from_secs(600);

#[derive(Clone)]
enum Way {
    Adapter(Queue),
    Postgres(PgPool),
    Sqlite(SqlitePool),
}

const CLAIM_POSTGRES: &str = "UPDATE queue_jobs SET state = 'running', worker = $2, attempts = attempts + 1,
     cancelling = false, lease_until = now() + $3::float8 * interval '1 second'
   WHERE id = (
     SELECT id FROM queue_jobs j
     WHERE state = 'ready' AND run_at <= now() AND requires IS NULL AND kind = ANY($1)
       AND NOT (key_mode = 'exclusive' AND EXISTS (
         SELECT 1 FROM queue_jobs r WHERE r.key = j.key AND r.state = 'running' AND r.key_mode = 'exclusive'))
     ORDER BY priority DESC, run_at LIMIT 1
     FOR UPDATE SKIP LOCKED)
   RETURNING id, kind, payload, attempts, max_attempts, schedule, scheduled_for";

const CLAIM_SQLITE: &str = "UPDATE queue_jobs SET state = 'running', worker = ?2, attempts = attempts + 1,
     cancelling = 0, lease_until = ?3
   WHERE id = (
     SELECT id FROM queue_jobs j INDEXED BY queue_jobs_due
     WHERE state = 'ready' AND run_at <= ?4 AND requires IS NULL AND kind = ?1
       AND (key_mode = 'exclusive' AND EXISTS (
         SELECT 1 FROM queue_jobs r WHERE r.key = j.key AND r.state = 'running' AND r.key_mode = 'exclusive')) IS NOT TRUE
     ORDER BY priority DESC, run_at LIMIT 1)
   RETURNING id, kind, payload, attempts, max_attempts, schedule, scheduled_for";

const COLUMNS: &str = "id, kind, payload, state, priority, run_at, attempts, max_attempts, key, key_mode, worker, \
     lease_until, last_error, requires, schedule, scheduled_for, created_at, finished_at";

fn micros(at: jiff::Timestamp) -> i64 {
    to_micros(at).as_microsecond()
}

impl Way {
    async fn enqueue(&self, payload: Value) {
        let id = Uuid::now_v7();
        match self {
            Way::Adapter(queue) => drop(queue.add_now(NewJob::new("mail", payload)).await.unwrap()),
            Way::Postgres(pool) => {
                let mut transaction = pool.begin().await.unwrap();
                sqlx::query(
                    "INSERT INTO queue_jobs (id, kind, payload, key, key_mode, state, priority, run_at, max_attempts, requires)
                     VALUES ($1, $2, $3, $4, $5, 'ready', $6, COALESCE($7, now()), $8, $9)
                     ON CONFLICT (key) WHERE state = 'ready' AND key_mode = 'dedupe' DO NOTHING
                     RETURNING id",
                )
                .bind(id)
                .bind("mail")
                .bind(payload)
                .bind(None::<String>)
                .bind(None::<String>)
                .bind(0i16)
                .bind(None::<jiff_sqlx::Timestamp>)
                .bind(10)
                .bind(None::<Vec<String>>)
                .fetch_one(&mut *transaction)
                .await
                .unwrap();
                sqlx::query("SELECT pg_notify('jobs_' || current_schema(), $1)")
                    .bind("mail")
                    .execute(&mut *transaction)
                    .await
                    .unwrap();
                transaction.commit().await.unwrap();
            }
            Way::Sqlite(pool) => {
                let now = micros(jiff::Timestamp::now());
                let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
                sqlx::query(
                    "INSERT INTO queue_jobs (id, kind, payload, state, priority, run_at, attempts, max_attempts, cancelling, created_at)
                     VALUES (?1, ?2, ?3, 'ready', 0, ?4, 0, 10, 0, ?4) ON CONFLICT DO NOTHING RETURNING id",
                )
                .bind(id.to_string())
                .bind("mail")
                .bind(payload.to_string())
                .bind(now)
                .fetch_one(&mut *transaction)
                .await
                .unwrap();
                transaction.commit().await.unwrap();
            }
        }
    }

    async fn claim(&self, worker: &str) -> Option<Uuid> {
        match self {
            Way::Adapter(queue) => queue.claim(&["mail".into()], worker, LEASE).await.unwrap().map(|job| job.id),
            Way::Postgres(pool) => sqlx::query(CLAIM_POSTGRES)
                .bind(vec!["mail".to_owned()])
                .bind(worker)
                .bind(LEASE.as_secs_f64())
                .fetch_optional(pool)
                .await
                .unwrap()
                .map(|row| {
                    let _: Value = row.get("payload");
                    row.get("id")
                }),
            Way::Sqlite(pool) => {
                let now = micros(jiff::Timestamp::now());
                let row = sqlx::query(CLAIM_SQLITE)
                    .bind("mail")
                    .bind(worker)
                    .bind(now + LEASE.as_micros() as i64)
                    .bind(now)
                    .fetch_optional(pool)
                    .await
                    .unwrap();
                row.map(|row| {
                    let _: Value = serde_json::from_str(row.get("payload")).unwrap();
                    row.get::<String, _>("id").parse().unwrap()
                })
            }
        }
    }

    async fn finish(&self, job: Uuid, worker: &str) {
        match self {
            Way::Adapter(queue) => assert!(queue.finish(job, worker, &End::Done).await.unwrap()),
            Way::Postgres(pool) => {
                sqlx::query(
                    "UPDATE queue_jobs SET state = CASE WHEN cancelling THEN 'cancelled' ELSE 'done' END,
                       finished_at = now(), lease_until = NULL
                     WHERE id = $1 AND worker = $2 AND state = 'running' RETURNING key",
                )
                .bind(job)
                .bind(worker)
                .fetch_one(pool)
                .await
                .unwrap();
            }
            Way::Sqlite(pool) => {
                sqlx::query(
                    "UPDATE queue_jobs SET state = CASE WHEN cancelling THEN 'cancelled' ELSE 'done' END,
                       finished_at = ?3, lease_until = NULL
                     WHERE id = ?1 AND worker = ?2 AND state = 'running' RETURNING key",
                )
                .bind(job.to_string())
                .bind(worker)
                .bind(micros(jiff::Timestamp::now()))
                .fetch_one(pool)
                .await
                .unwrap();
            }
        }
    }

    /// The newest hundred jobs, whole.
    async fn list(&self) -> usize {
        match self {
            Way::Adapter(queue) => queue.list(&JobFilter::default()).await.unwrap().len(),
            Way::Postgres(pool) => {
                let sql = format!(
                    "SELECT {COLUMNS} FROM queue_jobs WHERE ($1::text IS NULL OR state = $1)
                       AND ($2::text IS NULL OR kind = $2) AND ($3::uuid IS NULL OR id < $3) ORDER BY id DESC LIMIT $4"
                );
                let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(None::<String>)
                    .bind(None::<String>)
                    .bind(None::<Uuid>)
                    .bind(100i64)
                    .fetch_all(pool)
                    .await
                    .unwrap();
                rows.iter().map(|row| drop(row.get::<Value, _>("payload"))).count()
            }
            Way::Sqlite(pool) => {
                let sql = format!("SELECT {COLUMNS} FROM queue_jobs ORDER BY id DESC LIMIT 100");
                let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(pool).await.unwrap();
                rows.iter().map(|row| drop(serde_json::from_str::<Value>(row.get("payload")).unwrap())).count()
            }
        }
    }

    async fn next_due(&self) {
        match self {
            Way::Adapter(queue) => drop(queue.next_due(&["mail".into()]).await.unwrap()),
            Way::Postgres(pool) => {
                let sql =
                    "SELECT min(run_at) FROM queue_jobs WHERE state = 'ready' AND requires IS NULL AND kind = ANY($1)";
                let _: Option<jiff_sqlx::Timestamp> =
                    sqlx::query_scalar(sql).bind(vec!["mail".to_owned()]).fetch_one(pool).await.unwrap();
            }
            Way::Sqlite(pool) => {
                let sql = "SELECT min(run_at) FROM queue_jobs WHERE state = 'ready' AND requires IS NULL AND kind = ?1";
                let _: Option<i64> = sqlx::query_scalar(sql).bind("mail").fetch_one(pool).await.unwrap();
            }
        }
    }

    async fn counts(&self) {
        let sql = "SELECT state, kind, count(*) AS n FROM queue_jobs GROUP BY state, kind";
        match self {
            Way::Adapter(queue) => queue.record_metrics().await.unwrap(),
            Way::Postgres(pool) => drop(sqlx::query(sql).fetch_all(pool).await.unwrap()),
            Way::Sqlite(pool) => drop(sqlx::query(sql).fetch_all(pool).await.unwrap()),
        }
    }
}

/// How many a second, the median time of one, and the time 99 of 100 took at most.
type Speed = (f64, Duration, Duration);

/// `tasks` tasks doing `each` of `what`.
async fn measure<F: Future<Output = ()> + Send + 'static>(
    tasks: usize,
    each: usize,
    what: impl Fn(usize, usize) -> F + Clone + Send + 'static,
) -> Speed {
    let start = Instant::now();
    let mut running = tokio::task::JoinSet::new();
    for task in 0..tasks {
        let what = what.clone();
        running.spawn(async move {
            let mut times = Vec::with_capacity(each);
            for n in 0..each {
                let start = Instant::now();
                what(task, n).await;
                times.push(start.elapsed());
            }
            times
        });
    }
    let mut times: Vec<Duration> = running.join_all().await.into_iter().flatten().collect();
    let rate = times.len() as f64 / start.elapsed().as_secs_f64();
    times.sort_unstable();
    (rate, times[times.len() / 2], times[times.len() * 99 / 100])
}

async fn compare(database: &str, ways: [(&str, Way); 2]) {
    let mut lines: BTreeMap<(usize, &str), Vec<Speed>> = BTreeMap::new();
    // By turns, five times: what one left behind, the other finds, too.
    for turn in 0..5 {
        let mut ways: Vec<_> = ways.iter().enumerate().collect();
        if turn % 2 == 1 {
            ways.reverse();
        }
        for (place, (_, way)) in ways {
            let mut note = |what, result| lines.entry((place, what)).or_default().push(result);
            for (tasks, enqueue, claim) in
                [(1, "1 enqueue", "2 claim and finish"), (8, "1 enqueue, 8 at once", "2 claim and finish, 8 at once")]
            {
                let of = way.clone();
                note(
                    enqueue,
                    measure(tasks, 1000 / tasks, move |_, n| {
                        let way = of.clone();
                        async move { way.enqueue(json!({ "to": "ada@example.org", "n": n })).await }
                    })
                    .await,
                );
                let of = way.clone();
                note(
                    claim,
                    measure(tasks, 1000 / tasks, move |task, _| {
                        let way = of.clone();
                        async move {
                            let worker = format!("w{task}");
                            let job = way.claim(&worker).await.expect("a job waits");
                            way.finish(job, &worker).await;
                        }
                    })
                    .await,
                );
            }
            let of = way.clone();
            note(
                "3 list 100",
                measure(1, 300, move |_, _| {
                    let way = of.clone();
                    async move { assert_eq!(way.list().await, 100) }
                })
                .await,
            );
            let of = way.clone();
            note(
                "4 next due",
                measure(1, 30, move |_, _| {
                    let way = of.clone();
                    async move { way.next_due().await }
                })
                .await,
            );
            let of = way.clone();
            note(
                "5 metrics",
                measure(1, 10, move |_, _| {
                    let way = of.clone();
                    async move { way.counts().await }
                })
                .await,
            );
        }
    }
    println!("\n{database}, {WAITING} jobs waiting; the median turn of five\n");
    println!("{:<34}{:<10}{:>10}{:>12}{:>12}", "", "", "a second", "median", "99 %");
    let mut whats: Vec<&str> = lines.keys().map(|(_, what)| *what).collect();
    whats.sort_unstable();
    whats.dedup();
    for what in whats {
        for (place, (name, _)) in ways.iter().enumerate() {
            let turns = lines.get_mut(&(place, what)).unwrap();
            turns.sort_by(|a, b| a.0.total_cmp(&b.0));
            let (rate, median, most) = turns[turns.len() / 2];
            println!("{:<34}{name:<10}{rate:>10.0}{median:>12.1?}{most:>12.1?}", &what[2..]);
        }
    }
}

async fn fill(db: &Db) {
    let queue = Queue::new(db.clone());
    for page in 0..WAITING / 1000 {
        let filled: Result<(), QueueError> = transaction!(db, Isolation::Locked, |tx| {
            for n in 0..1000 {
                let job = NewJob::new("mail", json!({ "to": "ada@example.org", "n": page * 1000 + n }));
                queue.add(&mut *tx, job).await?;
            }
            Ok(())
        });
        filled.unwrap();
    }
    assert_eq!(queue.list(&JobFilter { state: Some(State::Ready), ..JobFilter::default() }).await.unwrap().len(), 100);
}

#[tokio::main]
async fn main() {
    let file = std::env::temp_dir().join(format!("queue-speed-{}.db", Uuid::now_v7()));
    let sqlite = SqliteDb::open(&file).await.unwrap();
    let db = Db::from(sqlite.clone());
    migrate(&db).await.unwrap();
    fill(&db).await;
    sqlite.pool().execute("ANALYZE").await.unwrap();
    compare("SQLite", [("adapter", Way::Adapter(Queue::new(db))), ("by hand", Way::Sqlite(sqlite.pool().clone()))])
        .await;
    sqlite.pool().close().await;
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{end}", file.display()));
    }

    let Ok(url) = std::env::var("KERNOID_TEST_DATABASE_URL") else { return };
    let schema = format!("queue_speed_{}", Uuid::now_v7().simple());
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let options = options.options([("search_path", schema.as_str())]);
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(10).connect_with(options).await.unwrap();
    pool.execute(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).await.unwrap();
    // The tables as existing installations have them.
    MIGRATOR.run(&pool).await.unwrap();
    let db = Db::from(pool.clone());
    migrate(&db).await.unwrap();
    fill(&db).await;
    pool.execute("VACUUM ANALYZE queue_jobs").await.unwrap();
    compare("PostgreSQL", [("adapter", Way::Adapter(Queue::new(db))), ("by hand", Way::Postgres(pool.clone()))]).await;
    pool.execute(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).await.unwrap();
}
