// SPDX-License-Identifier: MIT
//! Several processes on one database, killed at any moment (`kill -9`): no job is lost, none is counted twice, and a
//! migration goes on where it was. On SQLite always, on PostgreSQL with `KERNOID_TEST_DATABASE_URL`.

use std::process::Stdio;
use std::time::Duration;

use kernoid_db::model::Collections;
use kernoid_db::op::{at_least, is, is_not};
use kernoid_db::postgres::PostgresDb;
use kernoid_db::sqlite::SqliteDb;
use kernoid_db::{BoxFuture, Changes, Db, Field, Isolation, Object, Part, Result, Row, Step, Tx, model::Collection};
use sqlx::Executor as _;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::process::{Child, Command};

mod common;

const JOBS: u128 = 300;

fn ledger() -> Part {
    let ledger = Collection::new("ledger").field(Field::text("name")).field(Field::int("done")).key(&["name"]);
    Part::declare("ledger", vec![vec![Step::Create(ledger)]]).unwrap()
}

/// `sqlite:<file>` or `<url>#<schema>`.
async fn open(place: &str) -> Db {
    if let Some(file) = place.strip_prefix("sqlite:") {
        return SqliteDb::open(file).await.unwrap().into();
    }
    let (url, schema) = place.split_once('#').unwrap();
    let options: PgConnectOptions = url.parse().unwrap();
    let pool = PgPoolOptions::new().max_connections(4).connect_with(options.options([("search_path", schema)]));
    PostgresDb::new(pool.await.unwrap()).into()
}

fn child(place: &str, what: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_child", "--nocapture"])
        .env("KERNOID_DB_CHILD", what)
        .env("KERNOID_DB_PLACE", place)
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

/// Not a test: what the processes do that the others start.
#[tokio::test(flavor = "multi_thread")]
async fn a_child() {
    let Ok(what) = std::env::var("KERNOID_DB_CHILD") else { return };
    let db = open(&std::env::var("KERNOID_DB_PLACE").unwrap()).await;
    if what == "migrate" {
        db.migrate(&common::notes(2, slowly)).await.unwrap();
        return;
    }
    let (queue, ledger) = (common::queue(), ledger());
    let (jobs, ledger) = (queue.of("jobs"), ledger.of("ledger"));
    let me = format!("running {what}");
    loop {
        // The state names the process, so that the parent can give back what a killed one held.
        let taken = db.take(jobs.by("due"), Changes::new().set("state", me.as_str())).await;
        let Ok(Some(job)) = taken else {
            tokio::time::sleep(Duration::from_millis(5)).await;
            continue;
        };
        // Long enough that a killed process holds a job, and that the jobs outlast the first kills on a fast machine.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let own = jobs.at(job.key().unwrap()).when(is("state", me.as_str()));
        kernoid_db::transaction!(db, Isolation::Serializable, |tx| {
            if tx.change(own.clone(), Changes::new().set("state", "done")).await?.is_some() {
                tx.change(ledger.at(["all"]), Changes::new().add("done", 1)).await?;
            }
            Ok::<_, kernoid_db::Error>(())
        })
        .unwrap();
    }
}

fn slowly<'a>(tx: &'a mut Tx<'static>, of: &'a Collections, row: &'a Row) -> BoxFuture<'a, Result<Option<Changes>>> {
    Box::pin(async move {
        tokio::time::sleep(Duration::from_micros(300)).await;
        common::count_length(tx, of, row).await
    })
}

async fn workers_are_killed(place: &str) {
    let db = open(place).await;
    let (queue, ledger) = (common::queue(), ledger());
    db.migrate(&queue).await.unwrap();
    db.migrate(&ledger).await.unwrap();
    let jobs = queue.of("jobs");
    for n in 0..JOBS {
        db.insert(jobs, common::job(n).set("state", "ready").set("lane", kernoid_db::Value::Empty)).await.unwrap();
    }
    db.insert(ledger.of("ledger"), Object::new().set("name", "all").set("done", 0)).await.unwrap();

    let mut children: Vec<(usize, Child)> = (0..4).map(|n| (n, child(place, &n.to_string()))).collect();
    let mut next = children.len();
    let mut killed = Vec::new();
    for round in 0..600 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        if db.count(jobs.all().when(is_not("state", "done")), 1).await.unwrap() == 0 {
            break;
        }
        assert!(round < 599, "the jobs are not done in time");
        if round % 3 == 2 && killed.len() < 8 {
            let (name, mut victim) = children.remove(0);
            victim.kill().await.unwrap();
            killed.push(name);
            children.push((next, child(place, &next.to_string())));
            next += 1;
        }
        // Again in every round: PostgreSQL ends the statement a killed process was waiting for, which may take a job for it
        // only now.
        for name in &killed {
            let held = jobs.by("kinds").when(is("state", format!("running {name}")));
            db.change_all(held, Changes::new().set("state", "ready")).await.unwrap();
        }
    }
    for (_, mut child) in children {
        child.kill().await.unwrap();
    }
    let done = db.get(ledger.of("ledger").at(["all"])).await.unwrap().unwrap().get::<i64>("done").unwrap();
    assert_eq!(done, JOBS as i64, "each job counted once; {} processes killed", killed.len());
    assert!(!killed.is_empty(), "too quick: nobody was killed");
}

async fn a_migration_is_killed(place: &str) {
    let db = open(place).await;
    let old = common::notes(1, slowly);
    db.migrate(&old).await.unwrap();
    for n in 0..2000 {
        db.insert(old.of("notes"), common::note(n, &"x".repeat(n as usize % 9))).await.unwrap();
    }
    let new = common::notes(2, slowly);
    let filled = new.of("notes").all().when(at_least("length", 0));
    let mut before = 0;
    for wait in [150, 250, 350, 450] {
        let mut migration = child(place, "migrate");
        tokio::time::sleep(Duration::from_millis(wait)).await;
        migration.kill().await.unwrap();
        // The field may not be there yet.
        let now = db.count(filled.clone(), 5000).await.unwrap_or(0);
        assert!(now >= before && now.is_multiple_of(200), "whole pages stay: {before} → {now}");
        before = now;
    }
    db.migrate(&new).await.unwrap();
    db.ready(&new).await.unwrap();
    assert_eq!(db.count(filled, 5000).await.unwrap(), 2000);
}

#[tokio::test(flavor = "multi_thread")]
async fn on_sqlite() {
    let folder = std::env::temp_dir().join(format!("kernoid-db-processes-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    workers_are_killed(&format!("sqlite:{}", folder.join("jobs").display())).await;
    a_migration_is_killed(&format!("sqlite:{}", folder.join("notes").display())).await;
    std::fs::remove_dir_all(&folder).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn on_postgres() {
    let Ok(url) = std::env::var("KERNOID_TEST_DATABASE_URL") else {
        eprintln!("skipped: KERNOID_TEST_DATABASE_URL is not set");
        return;
    };
    let pool = PgPoolOptions::new().connect(&url).await.unwrap();
    for test in ["jobs", "notes"] {
        let schema = format!("kdb_kill_{test}_{}", std::process::id());
        pool.execute(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).await.unwrap();
        let place = format!("{url}#{schema}");
        if test == "jobs" {
            workers_are_killed(&place).await
        } else {
            a_migration_is_killed(&place).await
        }
        pool.execute(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).await.unwrap();
    }
}
