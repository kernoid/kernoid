// SPDX-License-Identifier: AGPL-3.0-or-later
//! What nodes keep, declared for every database (KPR 0025, 3). Version 1 is what kernoid's
//! migrations make in PostgreSQL (`0008_relay.sql`).

use std::sync::{Arc, LazyLock};

use kernoid_db::{Collection, Db, Error, Field, Index, Migrated, Part, Step};

/// The nodes' part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("node", versions()).expect("the nodes' declaration is sound"));
    &PART
}

/// Makes the nodes' tables or brings them to the newest version, as their owner. A program that builds kernoid in has them
/// from kernoid's migrations.
pub async fn migrate(db: &Db) -> Result<Migrated, Error> {
    db.migrate(part()).await
}

/// A collection of a node's space; every key begins with `node` and `space`.
pub(super) fn of(name: &str) -> &'static Arc<Collection> {
    part().of(name)
}

/// What a node keeps of a single stream.
pub(super) const OF_A_STREAM: [&str; 5] =
    ["node_streams", "node_stream_keys", "node_stream_parents", "node_stream_records", "node_stream_events"];

fn collection(name: &'static str) -> Collection {
    Collection::new(name).field(Field::text("node")).field(Field::text("space"))
}

fn versions() -> Vec<Vec<Step>> {
    let stream = |name| collection(name).field(Field::text("stream"));
    let collections = [
        // `node` names the node, so that one database holds several. The state is sealed.
        collection("node_spaces").field(Field::bytes("state")).key(&["node", "space"]),
        // As public as at the relay, like the records.
        collection("node_roster")
            .field(Field::int("seq"))
            .field(Field::bytes("canonical"))
            .key(&["node", "space", "seq"]),
        stream("node_streams")
            .field(Field::int("position").default(0))
            .field(Field::bool("due").default(false))
            .field(Field::bool("inbox").default(false))
            .field(Field::bool("purging").default(false))
            .key(&["node", "space", "stream"]),
        // Sealed.
        stream("node_stream_keys").field(Field::int("generation")).field(Field::bytes("key")).key(&[
            "node",
            "space",
            "stream",
            "generation",
        ]),
        // What a stream's key was linked from: `kind` is `stream` or `person`.
        stream("node_stream_parents")
            .field(Field::text("kind"))
            .field(Field::text("parent"))
            .key(&["node", "space", "stream", "kind", "parent"])
            .index(Index::new("children").up("node").up("space").up("kind").up("parent")),
        stream("node_stream_records")
            .field(Field::int("position"))
            .field(Field::bytes("canonical"))
            .key(&["node", "space", "stream", "position"]),
        // Sealed.
        stream("node_stream_events")
            .field(Field::text("hash"))
            .field(Field::bytes("canonical"))
            .key(&["node", "space", "stream", "hash"]),
        // What waits for the relay, in the order of `seq`: the payload sealed, `record` as made at the last attempt.
        stream("node_outbox")
            .field(Field::int("seq"))
            .field(Field::text("kind"))
            .field(Field::bytes("payload"))
            .field(Field::bytes("record").optional())
            .key(&["node", "space", "seq"]),
    ];
    vec![collections.into_iter().map(Step::Create).collect()]
}
