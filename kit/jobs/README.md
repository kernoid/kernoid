<!-- SPDX-License-Identifier: MIT -->
# kernoid-jobs

Jobs and schedules: cron expressions with time zones and daylight saving time (kernoid's own parser), the runs a
schedule owes with a policy for missed ones, backoff with jitter, and a queue on devices behind a `Store` trait – in
SQLite with the feature `sqlite` (default). The rules are the same in the durable queue in
PostgreSQL – the feature `queue` of [kernoid-platform](https://github.com/kernoid/kernoid/tree/main/crates/kernoid-platform)
([KPR 0018](https://github.com/kernoid/kernoid/blob/main/kpr/0018-jobs.md)).

```rust
use kernoid_jobs::{Cron, Handlers, NewJob, Outcome, Queue, sqlite::SqliteStore};

let queue = Queue::new(SqliteStore::in_memory()?);
queue.add(NewJob::new("thumbnail", serde_json::json!({ "file": 7 })).dedupe("thumbnail:7"))?;
let handlers = Handlers::new().on("thumbnail", |_job: &_, payload: &serde_json::Value| {
    // … the program's work …
    Outcome::Done
});
queue.run_due(&handlers, std::time::Duration::from_secs(20))?;
let cron = Cron::parse("30 2 * * mon-fri")?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

In kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
