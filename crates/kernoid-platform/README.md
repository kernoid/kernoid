<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid-platform

Server building blocks in PostgreSQL that programs on [kernoid](https://kernoid.dev) share. Each part is a feature
and needs nothing of kernoid's server:

| Feature | Module | What it is |
|---|---|---|
| `grants` | `grants` | Relationship-based access: a program's tuples with their history, asked through [`kernoid-access`](https://crates.io/crates/kernoid-access) ([KPR 0016](https://github.com/kernoid/kernoid/blob/main/kpr/0016-access.md)) |
| `queue` | `queue` | A durable queue of jobs: schedules across processes, leases, retries, and the protocol of runners ([KPR 0018](https://github.com/kernoid/kernoid/blob/main/kpr/0018-jobs.md)) |
| `auth` | `queue::runner` | Runners that log in as service accounts of kernoid (implies `queue`) |
| `notify` | `notify` | Notifications: an inbox, push and mail on the channel a person chose ([KPR 0019](https://github.com/kernoid/kernoid/blob/main/kpr/0019-notifications.md)) |
| `privacy` | `privacy` | Inventory, export, erasure, retention and holds ([KPR 0020](https://github.com/kernoid/kernoid/blob/main/kpr/0020-privacy.md)) |
| – | `metrics` | Counters, gauges and histograms with labels, always there: what the parts record (`kernoid_queue_*`) goes to the `Recorder` the program installs – kernoid's server renders Prometheus's text format |

`grants` and `queue` bring migrations with a history table of their own (`grants::MIGRATOR`, `queue::MIGRATOR`), so a
program runs them in its own database:

```rust,ignore
kernoid_platform::grants::MIGRATOR.run(&pool).await?;
let grants = kernoid_platform::grants::Grants::install(pool.clone(), SCHEMA).await?;
let mut tx = pool.begin().await?;
grants.write(&mut tx, &[Change::add(Actor::System, Tuple::parse("org:acme#owner@user:ada")?)]).await?;
tx.commit().await?;
assert!(grants.check(&"user:ada".parse()?, "admin", &"org:acme".parse()?, &At::now()).await?);
```

The parts a device uses are in kernoid's kit under MIT: `kernoid-access`, `kernoid-jobs`, `kernoid-retention`. The
program `kernoid-runner` runs jobs of a queue on other machines through the runners' protocol.

Licence: AGPL-3.0-or-later.
