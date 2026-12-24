// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the grants keep, declared for every database (KPR 0025, 3). Version 1 is what
//! `migrations/access/0001_access.sql` makes in PostgreSQL: grants that are there are taken over as they stand.

use std::sync::{Arc, LazyLock};

use kernoid_db::{Collection, Db, Field, Index, Migrated, Object, Only, Part, Step};

use super::GrantsError;

/// The grants' part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("access", versions()).expect("the grants' declaration is sound"));
    &PART
}

/// Brings the grants' tables to the newest version, as their owner – in SQLite all of them, in PostgreSQL also those
/// [`super::MIGRATOR`] made, which it takes over. A role that does not own the tables gets what it needs with
/// `access_grant_runtime` or, without that migration, `kernoid_db::postgres::PostgresDb::grant`.
pub async fn migrate(db: &Db) -> Result<Migrated, GrantsError> {
    let migrated = db.migrate(part()).await?;
    // The one row every writer locks. Made here, so that the runtime role need not be able to.
    db.insert(state(), Object::new().set("one", true)).await?;
    Ok(migrated)
}

pub(super) fn state() -> &'static Arc<Collection> {
    part().of("access_state")
}

pub(super) fn schemas() -> &'static Arc<Collection> {
    part().of("access_schema")
}

pub(super) fn tuples() -> &'static Arc<Collection> {
    part().of("access_tuples")
}

pub(super) fn changes() -> &'static Arc<Collection> {
    part().of("access_changes")
}

fn versions() -> Vec<Vec<Step>> {
    // One object: the revision of the last change, and the one before which removed tuples were pruned.
    let state = Collection::new("access_state")
        .field(Field::bool("one").default(true))
        .field(Field::int("revision").default(0))
        .field(Field::int("pruned_before").default(0))
        .key(&["one"])
        .wakes(super::CHANNEL);
    // The schemas installed, the latest in force.
    let schemas = Collection::new("access_schema")
        .field(Field::int("version"))
        .field(Field::text("text"))
        .field(Field::bytes("hash").max(32))
        .field(Field::time("created_at"))
        .key(&["version"])
        .append_only();
    // Tuples with their history: written at `added_rev`, taken away at `removed_rev`. The subject is an object
    // (`subject_relation` empty), everyone of a type (`subject_id` '*') or a subject set.
    let tuples = Collection::new("access_tuples")
        // Minus the revision that added it. Positive ids are a sequence's, of versions before kernoid-db; those may go on
        // writing beside this one without ever meeting its ids.
        .field(Field::int("id"))
        .field(Field::text("object_type"))
        .field(Field::text("object_id"))
        .field(Field::text("relation"))
        .field(Field::text("subject_type"))
        .field(Field::text("subject_id"))
        .field(Field::text("subject_relation").default(""))
        .field(Field::time("valid_from").optional())
        .field(Field::time("valid_until").optional())
        .field(Field::int("added_rev"))
        .field(Field::text("added_by"))
        .field(Field::int("removed_rev").optional())
        .field(Field::text("removed_by").optional())
        .key(&["id"])
        .index(Index::new("object").up("object_type").up("object_id").up("relation").up("added_rev"))
        .index(Index::new("subject").up("subject_type").up("subject_id").up("subject_relation").up("added_rev"))
        .index(Index::new("removed").up("removed_rev").only(Only::present("removed_rev")));
    // Every change at its revision; a prune is one too, without a tuple.
    let changes = Collection::new("access_changes")
        .field(Field::int("rev"))
        .field(Field::time("at"))
        .field(Field::text("actor"))
        // `add`, `remove` or `prune`.
        .field(Field::text("op"))
        // `object#relation@subject`, with its validity in the two fields after it; empty for a prune.
        .field(Field::text("tuple"))
        .field(Field::time("valid_from").optional())
        .field(Field::time("valid_until").optional())
        .key(&["rev"])
        .append_only();
    vec![[state, schemas, tuples, changes].into_iter().map(Step::Create).collect()]
}
