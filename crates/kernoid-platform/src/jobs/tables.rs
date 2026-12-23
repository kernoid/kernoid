// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the queue keeps, declared for every database (KPR 0025, 3). Version 1 is what `0080_queue.sql` made in
//! PostgreSQL: a queue that is there is taken over as it stands.

use std::sync::{Arc, LazyLock};

use kernoid_db::{BoxFuture, Changes, Collection, Collections, Db, Field, Index, Migrated, Only, Part, Row, Step, Tx};

use super::QueueError;

/// The queue's part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("jobs", versions()).expect("the queue's declaration is sound"));
    &PART
}

/// Brings the queue's tables to the newest version, as their owner – in SQLite all of them, in PostgreSQL also what
/// came after [`super::MIGRATOR`]. The programs of the version before go on meanwhile. A role that does not own the tables
/// gets what it needs with `jobs_grant_runtime` or, without that migration, `kernoid_db::postgres::PostgresDb::grant`.
pub async fn migrate(db: &Db) -> Result<Migrated, QueueError> {
    Ok(db.migrate(part()).await?)
}

pub(super) fn jobs() -> &'static Arc<Collection> {
    part().of("queue_jobs")
}

pub(super) fn schedules() -> &'static Arc<Collection> {
    part().of("queue_schedules")
}

pub(super) fn runners() -> &'static Arc<Collection> {
    part().of("queue_runners")
}

pub(super) fn logs() -> &'static Arc<Collection> {
    part().of("queue_logs")
}

pub(super) fn results() -> &'static Arc<Collection> {
    part().of("queue_results")
}

/// Jobs from before attempts were counted on over an operator's retry: those of now.
fn attempts_so_far<'a>(
    _: &'a mut Tx<'static>,
    _: &'a Collections,
    job: &'a Row,
) -> BoxFuture<'a, kernoid_db::Result<Option<Changes>>> {
    Box::pin(async move {
        let (now, ever): (i64, i64) = (job.get("attempts")?, job.get("attempts_ever")?);
        Ok((ever < now).then(|| Changes::new().set("attempts_ever", now)))
    })
}

fn versions() -> Vec<Vec<Step>> {
    let ready = || Only::is("state", "ready");
    let running = || Only::is("state", "running");
    let jobs = Collection::new("queue_jobs")
        .field(Field::id("id"))
        .field(Field::text("kind").max(200))
        .field(Field::json("payload"))
        .field(Field::text("key").optional().max(500))
        // `dedupe` or `exclusive`.
        .field(Field::text("key_mode").optional())
        // `ready`, `running`, `done`, `failed` or `cancelled`.
        .field(Field::text("state"))
        .field(Field::int("priority").default(0))
        .field(Field::time("run_at"))
        .field(Field::int("attempts").default(0))
        .field(Field::int("max_attempts"))
        .field(Field::time("lease_until").optional())
        .field(Field::text("worker").optional())
        .field(Field::bool("cancelling").default(false))
        .field(Field::text("last_error").optional().max(4096))
        .field(Field::texts("requires").optional())
        .field(Field::text("schedule").optional())
        .field(Field::time("scheduled_for").optional())
        .field(Field::time("created_at"))
        .field(Field::time("finished_at").optional())
        .key(&["id"])
        // One waiting job per deduping key; one running job per exclusive key; one job per run of a schedule.
        .index(Index::unique("dedupe").up("key").only(ready()).only(Only::is("key_mode", "dedupe")))
        .index(Index::unique("exclusive").up("key").only(running()).only(Only::is("key_mode", "exclusive")))
        .index(Index::unique("runs").up("schedule").up("scheduled_for").only(Only::present("schedule")))
        .index(Index::new("due").down("priority").up("run_at").only(ready()))
        .index(Index::new("leases").up("lease_until").only(running()))
        .index(Index::new("finished").up("finished_at").only(Only::one_of("state", ["done", "cancelled"])))
        .wakes("jobs");
    let schedules = Collection::new("queue_schedules")
        .field(Field::text("name").max(200))
        .field(Field::text("kind").max(200))
        .field(Field::json("payload"))
        .field(Field::text("cron").optional())
        .field(Field::text("zone").optional())
        .field(Field::time("at").optional())
        .field(Field::text("missed"))
        .field(Field::int("priority").default(0))
        .field(Field::int("max_attempts").default(10))
        .field(Field::time("last_run").optional())
        .field(Field::bool("paused").default(false))
        .field(Field::time("created_at"))
        .key(&["name"]);
    let runners = Collection::new("queue_runners")
        .field(Field::id("id"))
        .field(Field::text("name").max(200))
        .field(Field::text("account"))
        .field(Field::texts("capabilities"))
        .field(Field::texts("kinds"))
        .field(Field::text("version").default(""))
        .field(Field::time("created_at"))
        .field(Field::time("last_seen"))
        .key(&["id"]);
    let logs = Collection::new("queue_logs")
        .field(Field::id("job"))
        .field(Field::int("seq"))
        .field(Field::time("at"))
        // `stdout`, `stderr` or `event`.
        .field(Field::text("stream"))
        .field(Field::text("text").max(super::runner::MAX_LINE))
        .key(&["job", "seq"])
        .belongs_to("queue_jobs", &["job"])
        .append_only();
    let results = Collection::new("queue_results")
        .field(Field::id("job"))
        .field(Field::text("name").max(200))
        .field(Field::bytes("sha256").max(32))
        .field(Field::int("size"))
        .field(Field::time("created_at"))
        .key(&["job", "name"])
        .belongs_to("queue_jobs", &["job"]);
    vec![
        [jobs, schedules, runners, logs, results].into_iter().map(Step::Create).collect(),
        // Counting the jobs of a state and kind, and paging through them, without reading all.
        vec![Step::AddIndex { to: "queue_jobs", index: Index::new("kinds").up("state").up("kind").up("id") }],
        // Logs and results by attempt, and jobs bound to accounts; `0200_queue_attempts.sql` in PostgreSQL. A result
        // sent again replaces the one before since then.
        vec![
            Step::AddField { to: "queue_jobs", field: Field::int("attempts_ever").default(0) },
            Step::AddField { to: "queue_jobs", field: Field::texts("accounts").optional() },
            Step::AddField { to: "queue_results", field: Field::int("attempt").default(1) },
            Step::Fill { of: "queue_jobs", fill: attempts_so_far },
        ],
    ]
}
