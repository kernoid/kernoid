// SPDX-License-Identifier: AGPL-3.0-or-later
//! What webhooks keep, declared for every database (KPR 0025, 3). There is no migration in SQL beside it: these
//! collections are new, and [`migrate`] makes them in PostgreSQL as in SQLite.

use std::sync::{Arc, LazyLock};

use kernoid_db::{Collection, Db, Field, Index, Migrated, Only, Part, Step};

use super::Result;

/// The part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("webhooks", versions()).expect("the webhooks' declaration is sound"));
    &PART
}

/// Brings the tables to the newest version, as their owner. A role that does not own them gets what it needs with
/// `kernoid_db::postgres::PostgresDb::grant`.
pub async fn migrate(db: &Db) -> Result<Migrated> {
    Ok(db.migrate(part()).await?)
}

pub(super) fn endpoints() -> &'static Arc<Collection> {
    part().of("webhook_endpoints")
}

pub(super) fn deliveries() -> &'static Arc<Collection> {
    part().of("webhook_deliveries")
}

fn versions() -> Vec<Vec<Step>> {
    let endpoints = Collection::new("webhook_endpoints")
        .field(Field::id("id"))
        .field(Field::id("owner"))
        .field(Field::text("name").max(200))
        .field(Field::text("url").max(super::MAX_URL))
        .field(Field::texts("events"))
        // `on`, `off` or `failing`.
        .field(Field::text("state"))
        // Sealed by the program.
        .field(Field::bytes("secret").max(1024))
        .field(Field::bytes("older_secret").optional().max(1024))
        .field(Field::time("older_until").optional())
        // Failures in a row, since when, and until when the whole endpoint waits.
        .field(Field::int("failures").default(0))
        .field(Field::time("failing_since").optional())
        .field(Field::time("resume_at").optional())
        .field(Field::time("last_success").optional())
        // When there is something to send; empty: nothing waits.
        .field(Field::time("next_at").optional())
        .field(Field::time("created_at"))
        .key(&["id"])
        .index(Index::new("owner").up("owner").up("id"))
        .index(Index::new("due").up("next_at").only(Only::is("state", "on")));
    let deliveries = Collection::new("webhook_deliveries")
        .field(Field::id("id"))
        .field(Field::id("endpoint"))
        .field(Field::text("message").max(200))
        .field(Field::text("event").max(100))
        // What is delivered in order: an aggregate.
        .field(Field::text("lane").max(500))
        .field(Field::int("sequence"))
        .field(Field::text("body").max(super::MAX_BODY))
        // `queued` (behind another of its lane), `waiting` (to be sent at `next_at`), `delivered` or `failed`.
        .field(Field::text("state"))
        .field(Field::int("attempts").default(0))
        // While it is being sent: when it is taken for lost.
        .field(Field::time("next_at").optional())
        .field(Field::int("status").optional())
        .field(Field::text("error").optional().max(100))
        .field(Field::time("created_at"))
        .field(Field::time("tried_at").optional())
        .key(&["id"])
        .belongs_to("webhook_endpoints", &["endpoint"])
        .index(Index::unique("message").up("endpoint").up("message"))
        .index(Index::new("log").up("endpoint").up("id"))
        .index(
            Index::new("lane")
                .up("endpoint")
                .up("lane")
                .up("sequence")
                .up("id")
                .only(Only::one_of("state", ["queued", "waiting"])),
        )
        .index(Index::new("due").up("endpoint").up("next_at").only(Only::is("state", "waiting")))
        .index(Index::new("old").up("created_at"));
    vec![[endpoints, deliveries].into_iter().map(Step::Create).collect()]
}
