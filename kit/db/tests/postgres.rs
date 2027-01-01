// SPDX-License-Identifier: MIT
//! The conformance suite on PostgreSQL, random operations compared, plans, migrations and lent transactions. Runs with
//! `KERNOID_TEST_DATABASE_URL`, in schemas of its own; without it the tests say so and pass.

use std::sync::atomic::{AtomicU32, Ordering};

use kernoid_db::conformance::{part, same, suite};
use kernoid_db::memory::Memory;
use kernoid_db::op::is;
use kernoid_db::postgres::PostgresDb;
use kernoid_db::sqlite::SqliteDb;
use kernoid_db::{Changes, Db, Error, Isolation, Object};
use sqlx::Executor as _;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};

mod common;

/// A schema of a test, gone when the test ends well.
struct Schema {
    pool: PgPool,
    name: String,
}

impl Schema {
    async fn new() -> Option<Schema> {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let Ok(url) = std::env::var("KERNOID_TEST_DATABASE_URL") else {
            eprintln!("skipped: KERNOID_TEST_DATABASE_URL is not set");
            return None;
        };
        let name = format!("kdb_{}_{}", std::process::id(), NUMBER.fetch_add(1, Ordering::Relaxed));
        let options: PgConnectOptions = url.parse().unwrap();
        let options = options.options([("search_path", name.as_str())]);
        let pool = PgPoolOptions::new().max_connections(20).connect_with(options).await.unwrap();
        raw(&pool, &format!("CREATE SCHEMA {name}")).await;
        Some(Schema { pool, name })
    }

    fn db(&self) -> Db {
        self.pool.clone().into()
    }

    async fn done(self) {
        raw(&self.pool, &format!("DROP SCHEMA {} CASCADE", self.name)).await;
        self.pool.close().await;
    }
}

async fn raw(pool: &PgPool, sql: &str) {
    pool.execute(sqlx::AssertSqlSafe(sql.to_owned())).await.unwrap_or_else(|error| panic!("{sql}: {error}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_conforms() {
    let Some(schema) = Schema::new().await else { return };
    suite(&schema.db()).await;
    schema.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn all_answer_the_same() {
    let Some(schema) = Schema::new().await else { return };
    let (postgres, memory, sqlite): (Db, Db, Db) =
        (schema.db(), Memory::new().into(), SqliteDb::in_memory().await.unwrap().into());
    for db in [&postgres, &memory, &sqlite] {
        db.migrate(&part()).await.unwrap();
    }
    for seed in 100..140 {
        same(&postgres, &memory, seed, 150).await;
    }
    for seed in 200..210 {
        same(&postgres, &sqlite, seed, 150).await;
    }
    schema.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn versions_follow_each_other() {
    let Some(schema) = Schema::new().await else { return };
    common::history(&schema.db()).await;
    schema.done().await;
}

/// Whether a plan sorts objects. Tuples may be sorted, to find double ones.
fn sorts_objects(plan: &str) -> bool {
    let mut keys = plan.lines().filter_map(|line| line.trim().strip_prefix("Sort Key: "));
    keys.any(|key| !key.trim_start_matches('(').starts_with("unnest"))
}

/// PostgreSQL 18.7 names the keys of the same plan otherwise than 18.6.
#[test]
fn sorted_tuples_are_told_from_sorted_objects() {
    assert!(!sorts_objects("  ->  Sort\n        Sort Key: unnest, unnest_1\n"));
    assert!(!sorts_objects("  ->  Sort\n        Sort Key: ((unnest.unnest)::text) COLLATE \"C\", unnest.unnest_1\n"));
    assert!(sorts_objects("Sort\n  Sort Key: queue, due\n"));
    assert!(sorts_objects("Sort\n  Sort Key: due\n  ->  Sort\n        Sort Key: unnest\n"));
}

#[tokio::test]
async fn postgres_reads_by_the_index() {
    let Some(schema) = Schema::new().await else { return };
    let (postgres, part) = (PostgresDb::new(schema.pool.clone()), common::queue());
    let db: Db = postgres.clone().into();
    db.migrate(&part).await.unwrap();
    let mut tx = db.begin(Isolation::Locked).await.unwrap();
    for n in 0..20_000 {
        tx.insert(part.of("jobs"), common::job(n)).await.unwrap();
    }
    tx.commit().await.unwrap();
    raw(&schema.pool, "ANALYZE").await;
    for (name, op, index) in common::questions(&part) {
        let plan = postgres.explain(&op).await.unwrap();
        println!("{name}:\n{plan}\n");
        assert!(plan.contains(index), "{name}: {plan}");
        assert!(!sorts_objects(&plan) && !plan.contains("Seq Scan"), "{name}: {plan}");
    }
    schema.done().await;
}

/// Tables made by a program's own migrations are taken over as they are – with what they hold, with columns the
/// declaration does not know, with smaller integers – and an index that was cut off is made anew.
#[tokio::test(flavor = "multi_thread")]
async fn older_tables_are_taken_over() {
    let Some(schema) = Schema::new().await else { return };
    let part = common::queue();
    raw(
        &schema.pool,
        "CREATE TABLE jobs (id uuid PRIMARY KEY, kind text NOT NULL, state text NOT NULL DEFAULT 'ready', lane text,
            priority smallint NOT NULL DEFAULT 0, due timestamptz NOT NULL, more text NOT NULL DEFAULT 'x');
         INSERT INTO jobs (id, kind, lane, due) VALUES
            ('00000000-0000-0000-0000-000000000001', 'k', 'one', now()), ('00000000-0000-0000-0000-000000000002', 'k', 'one', now())",
    )
    .await;
    let index = "CREATE UNIQUE INDEX CONCURRENTLY jobs_lane ON jobs (lane)";
    assert!(schema.pool.execute(index).await.is_err(), "two of one lane: the index is left behind, not valid");
    let db = schema.db();
    assert!(matches!(db.ready(&part).await, Err(Error::Schema(_))));
    db.migrate(&part).await.unwrap();
    db.ready(&part).await.unwrap();
    let jobs = part.of("jobs");
    let running = Changes::new().set("state", "running");
    let taken = db.take(jobs.by("due"), running.clone()).await.unwrap().unwrap();
    assert_eq!(taken.get::<i64>("priority").unwrap(), 0, "a smallint is a number like any other");
    assert!(db.take(jobs.by("due"), running).await.unwrap().is_none(), "the lane is taken");
    schema.done().await;

    let Some(schema) = Schema::new().await else { return };
    raw(&schema.pool, "CREATE TABLE jobs (id text PRIMARY KEY)").await;
    let error = schema.db().migrate(&part).await.unwrap_err().to_string();
    assert!(error.contains("id is text, not uuid") && error.contains("no field kind"), "{error}");
    schema.done().await;
}

/// Several programs start at once and migrate: one does, the others wait.
#[tokio::test(flavor = "multi_thread")]
async fn migrations_do_not_meet() {
    let Some(schema) = Schema::new().await else { return };
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let db = schema.db();
        tasks.spawn(async move { db.migrate(&common::queue()).await.unwrap().versions });
    }
    let mut versions: Vec<i64> = tasks.join_all().await.into_iter().flatten().collect();
    versions.sort_unstable();
    assert_eq!(versions, [1, 2]);
    schema.done().await;
}

#[tokio::test]
async fn a_pool_of_one_connection_can_migrate() {
    let Some(schema) = Schema::new().await else { return };
    let options = schema.pool.connect_options().as_ref().clone();
    let one = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect_with(options).await.unwrap();
    let migrated = Db::from(one).migrate(&common::queue()).await.unwrap();
    assert_eq!(migrated.versions, [1, 2]);
    schema.done().await;
}

#[tokio::test]
async fn a_role_that_owns_nothing_can_work() {
    let Some(schema) = Schema::new().await else { return };
    let part = part();
    schema.db().migrate(&part).await.unwrap();
    // A name that would be more than a name if it were not quoted.
    let role = format!("{} \"; x", schema.name);
    let quoted = format!("\"{}\"", role.replace('"', "\"\""));
    raw(&schema.pool, &format!("CREATE ROLE {quoted}; GRANT USAGE ON SCHEMA {} TO {quoted}", schema.name)).await;
    PostgresDb::new(schema.pool.clone()).grant(&part, &role).await.unwrap();
    let mut tx = schema.pool.begin().await.unwrap();
    tx.execute(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {quoted}"))).await.unwrap();
    let db = schema.db();
    let counters = part.of("conf_counters");
    let mut lent = db.lend(&mut tx).unwrap();
    assert!(lent.insert(counters, Object::new().set("name", "a").set("value", 1)).await.unwrap());
    assert!(lent.remove(counters.at(["a"])).await.unwrap());
    drop(lent);
    tx.rollback().await.unwrap();
    // What is only added and removed needs no right to change it.
    raw(&schema.pool, &format!("REVOKE UPDATE ON {}.conf_counters FROM {quoted}", schema.name)).await;
    let mut tx = schema.pool.begin().await.unwrap();
    tx.execute(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {quoted}"))).await.unwrap();
    let mut lent = db.lend(&mut tx).unwrap();
    assert!(lent.insert(counters, Object::new().set("name", "a").set("value", 1)).await.unwrap());
    assert_eq!(lent.remove_all(counters.all().when(is("name", "a"))).await.unwrap(), 1);
    drop(lent);
    tx.rollback().await.unwrap();
    raw(&schema.pool, &format!("DROP OWNED BY {quoted}; DROP ROLE {quoted}")).await;
    schema.done().await;
}

#[tokio::test]
async fn sqlx_transactions_are_lent() {
    let Some(schema) = Schema::new().await else { return };
    let (db, part) = (schema.db(), part());
    db.migrate(&part).await.unwrap();
    raw(&schema.pool, "CREATE TABLE own (n int)").await;
    let counters = part.of("conf_counters");
    let one = |name: &str| Object::new().set("name", name).set("value", 1);
    for commit in [false, true] {
        let mut tx = schema.pool.begin().await.unwrap();
        tx.execute("INSERT INTO own VALUES (1)").await.unwrap();
        assert!(db.lend(&mut tx).unwrap().insert(counters, one("a")).await.unwrap());
        assert!(db.lend(&mut *tx).unwrap().insert(counters, one("b")).await.unwrap());
        if commit {
            tx.commit().await.unwrap()
        } else {
            tx.rollback().await.unwrap()
        }
        assert_eq!(db.count(counters.all(), 9).await.unwrap(), if commit { 2 } else { 0 });
    }
    schema.done().await;
}

/// Who adds an object that belongs to a locked one does not wait for the lock; who locks the owner, too, does.
#[tokio::test]
async fn a_lock_lets_belongings_be_added() {
    let Some(schema) = Schema::new().await else { return };
    let (db, part) = (schema.db(), part());
    db.migrate(&part).await.unwrap();
    let (items, lines) = (part.of("conf_items"), part.of("conf_lines"));
    let id = uuid::Uuid::from_u128(1);
    assert!(
        db.insert(items, Object::new().set("id", id).set("name", "owner").set("due", kernoid_db::op::now()))
            .await
            .unwrap()
    );
    let mut holds = db.begin(Isolation::Locked).await.unwrap();
    assert!(holds.lock(items.at([id])).await.unwrap().is_some());
    let soon = std::time::Duration::from_secs(5);
    let line = Object::new().set("item", id).set("seq", 0).set("text", "x");
    assert!(tokio::time::timeout(soon, db.insert(lines, line)).await.expect("no waiting").unwrap());
    let mut waits = db.begin(Isolation::Locked).await.unwrap();
    let short = std::time::Duration::from_millis(200);
    assert!(tokio::time::timeout(short, waits.lock(items.at([id]))).await.is_err(), "one lock at a time");
    drop(waits);
    holds.rollback().await.unwrap();
    schema.done().await;
}
