// SPDX-License-Identifier: AGPL-3.0-or-later
//! What limits keep, declared for every database (KPR 0025, 3). A row names whom it counts by a scope only – an id, or a
//! network address for as long as its bucket fills.

use std::sync::{Arc, LazyLock};

use kernoid_db::{Collection, Db, Field, Index, Migrated, Only, Part, Step};

use super::LimitError;

/// The part of limits: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("limits", versions()).expect("the declaration of limits is sound"));
    &PART
}

/// Brings the tables to the newest version, as their owner. A role that does not own them gets what it needs with
/// `kernoid_db::postgres::PostgresDb::grant`.
pub async fn migrate(db: &Db) -> Result<Migrated, LimitError> {
    Ok(db.migrate(part()).await?)
}

pub(super) fn counters() -> &'static Arc<Collection> {
    part().of("limit_counters")
}

pub(super) fn buckets() -> &'static Arc<Collection> {
    part().of("limit_buckets")
}

pub(super) fn bounds() -> &'static Arc<Collection> {
    part().of("limit_bounds")
}

pub(super) fn blocks() -> &'static Arc<Collection> {
    part().of("limit_blocks")
}

fn versions() -> Vec<Vec<Step>> {
    let counters = Collection::new("limit_counters")
        .field(Field::text("meter").max(100))
        .field(Field::text("scope").max(200))
        .field(Field::int("count"))
        .field(Field::time("started"))
        .field(Field::time("ends"))
        .key(&["meter", "scope"])
        .index(Index::new("ended").up("ends"));
    let buckets = Collection::new("limit_buckets")
        .field(Field::text("meter").max(100))
        .field(Field::text("scope").max(200))
        .field(Field::int("microtokens"))
        .field(Field::time("at"))
        .field(Field::time("full_at"))
        .key(&["meter", "scope"])
        .index(Index::new("full").up("full_at"));
    let bounds = Collection::new("limit_bounds")
        .field(Field::text("meter").max(100))
        .field(Field::text("scope").max(200))
        // The scope whose administrators see it.
        .field(Field::text("within").max(200))
        // Empty: no limit.
        .field(Field::int("most").optional())
        .key(&["meter", "scope"])
        .index(Index::new("within").up("within").up("meter").up("scope"));
    let blocks = Collection::new("limit_blocks")
        .field(Field::text("meter").max(100))
        .field(Field::text("scope").max(200))
        .field(Field::text("within").optional().max(200))
        // Empty: until it is lifted.
        .field(Field::time("until").optional())
        // Set again before this, it lasts twice as long; then it is forgotten.
        .field(Field::time("forgotten").optional())
        .field(Field::text("reason").max(200))
        .field(Field::int("strikes"))
        .field(Field::time("set_at"))
        .key(&["meter", "scope"])
        .index(Index::new("within").up("within").up("meter").up("scope").only(Only::present("within")))
        .index(Index::new("forgotten").up("forgotten").only(Only::present("forgotten")));
    vec![[counters, buckets, bounds, blocks].into_iter().map(Step::Create).collect()]
}
