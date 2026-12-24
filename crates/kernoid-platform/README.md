<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid-platform

Server building blocks in PostgreSQL and SQLite that programs on [kernoid](https://kernoid.dev) share. Each part is a feature
and needs nothing of kernoid's server:

| Feature | Module | What it is |
|---|---|---|
| `access` | `access` | Relationship-based access – the server side of the kit's `kernoid-access`: a program's tuples with their history, asked through [`kernoid-access`](https://crates.io/crates/kernoid-access) ([KPR 0016](https://github.com/kernoid/kernoid/blob/main/kpr/0016-access.md)) |
| `jobs` | `jobs` | A durable queue of jobs – the server side of the kit's [`kernoid-jobs`](https://crates.io/crates/kernoid-jobs): schedules across processes, leases, retries, and the protocol of runners ([KPR 0018](https://github.com/kernoid/kernoid/blob/main/kpr/0018-jobs.md)) |
| `sqlite` | – | The parts that are on [`kernoid-db`](https://crates.io/crates/kernoid-db) – `access`, `jobs`, `limits`, `notify`, `privacy`, `webhooks` – in SQLite, for a server on one machine ([KPR 0025](https://github.com/kernoid/kernoid/blob/main/kpr/0025-stores-and-modes.md)) |
| `service-accounts` | `jobs::runner` | Runners that log in as service accounts of kernoid (implies `jobs`) |
| `notify` | `notify` | Notifications: an inbox, push and mail on the channel a person chose ([KPR 0019](https://github.com/kernoid/kernoid/blob/main/kpr/0019-notifications.md)) |
| `privacy` | `privacy` | Inventory, export, erasure, retention and holds – in kernoid, or in a program of its own (`Privacy::alone`, tables by `migrate_alone`) ([KPR 0020](https://github.com/kernoid/kernoid/blob/main/kpr/0020-privacy.md)) |
| `limits` | `limits` | Counts, bounds and blocks shared by all processes: per tenant, account, address ([KPR 0021](https://github.com/kernoid/kernoid/blob/main/kpr/0021-limits.md)) |
| – | `metrics` | Counters, gauges and histograms with labels, always there: what the parts record (`kernoid_jobs_*`) goes to the `Recorder` the program installs – kernoid's server renders Prometheus's text format |

Each of them has a `migrate` that makes its tables in the program's own database, or brings those that are there up to
date. `access::MIGRATOR` and `jobs::MIGRATOR` make the same tables as migrations in SQL for PostgreSQL:

```rust,no_run
use kernoid_platform::access::{self, Grants, kernoid_access::{Actor, At, Change, Tuple}, kernoid_db::Db};

const SCHEMA: &str = "type user {} type org { relation owner: user granted by owner  permission admin = owner }";

async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    access::migrate(&Db::from(pool.clone())).await?; // as the owner of the tables: a sqlx pool of PostgreSQL or SQLite
    let grants = Grants::install(pool.clone(), SCHEMA).await?;
    let mut tx = pool.begin().await?;
    grants.write(&mut tx, &[Change::add(Actor::System, Tuple::parse("org:acme#owner@user:ada")?)]).await?;
    tx.commit().await?;
    assert!(grants.check(&"user:ada".parse()?, "admin", &"org:acme".parse()?, &At::now()).await?);
    Ok(())
}
```

A runtime role that owns nothing gets what it needs with `kernoid_db::postgres::PostgresDb::grant(part(), role)` – or, after
`access::MIGRATOR`, field by field with `SELECT access_grant_runtime('role')`.

The queue:

```rust,no_run
use kernoid_platform::jobs::{self, Queue, kernoid_db::Db, kernoid_jobs::NewJob};

async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    jobs::migrate(&Db::from(pool.clone())).await?; // as the owner of the tables
    let queue = Queue::new(pool.clone());
    let mut tx = pool.begin().await?;
    // … what the job is about …
    queue.add(&mut tx, NewJob::new("invoice.send", serde_json::json!({ "invoice": 42 }))).await?;
    tx.commit().await?; // both, or neither
    Ok(())
}
```

The parts a device uses are in kernoid's kit under MIT: `kernoid-access`, `kernoid-jobs`, `kernoid-privacy`. The
program [`kernoid-runner`](https://crates.io/crates/kernoid-runner) runs jobs of a queue on other machines through the runners' protocol.

Licence: AGPL-3.0-or-later.
