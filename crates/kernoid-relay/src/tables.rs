// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the relay keeps, declared for every database (KPR 0025, 3). Version 1 is what kernoid's
//! migrations make in PostgreSQL (`0008_relay.sql`).

use std::sync::{Arc, LazyLock};

use kernoid_base::SpaceId;
use kernoid_crypt::stream::StreamId;
#[cfg(feature = "installation")]
use kernoid_db::op::{all, any};
use kernoid_db::{
    Collection, Db, Error, Field, Find, Index, Migrated, Object, One, Part, Step, Tx,
    op::{self, is},
};
#[cfg(feature = "installation")]
use uuid::Uuid;

/// The largest record of a roster, record of a stream and request to join the tables take, in bytes (KPR 0012, 14).
pub(crate) const ROSTER_RECORD: usize = 4 * 1024 * 1024;
pub(crate) const STREAM_RECORD: usize = 2 * 1024 * 1024;
pub(crate) const JOINING: usize = 64 * 1024;

/// The relay's part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("relay", versions()).expect("the relay's declaration is sound"));
    &PART
}

/// Makes the relay's tables or brings them to the newest version, as their owner – for a relay of its own
/// ([`crate::Relay::alone`]). In kernoid's database they come from kernoid's migrations.
pub async fn migrate(db: &Db) -> Result<Migrated, Error> {
    db.migrate(alone()).await?;
    db.migrate(part()).await
}

/// What only a relay alone has.
fn alone() -> &'static Part {
    static PART: LazyLock<Part> = LazyLock::new(|| {
        Part::declare("relay_alone", vec![vec![Step::Create(waiting_objects("relay_garbage"))]])
            .expect("the declaration is sound")
    });
    &PART
}

/// Objects waiting to be removed.
fn waiting_objects(name: &'static str) -> Collection {
    Collection::new(name)
        .field(Field::id("tenant_id"))
        .field(Field::text("key"))
        .field(Field::time("due_at"))
        .key(&["tenant_id", "key"])
        .index(Index::new("by_due").up("due_at"))
}

/// The objects of a relay alone that wait to be removed ([`crate::Relay::with_blobs`]).
pub(crate) fn garbage_alone() -> &'static Arc<Collection> {
    alone().of("relay_garbage")
}

/// What the relay shares with kernoid's stores, in an installation of kernoid: made by its migrations alone.
#[cfg(feature = "installation")]
fn shared() -> &'static Part {
    static PART: LazyLock<Part> = LazyLock::new(|| {
        let collections = [
            // The spaces of vaults destroyed in the file store (KPR 0006, 10): it writes them, the relay's worker reads.
            Collection::new("relay_space_removals")
                .field(Field::text("space"))
                .field(Field::time("since"))
                .key(&["space"]),
            // Objects waiting to be removed (`kernoid_store::garbage`).
            waiting_objects("blob_garbage"),
        ];
        Part::declare("relay_shared", vec![collections.into_iter().map(Step::Create).collect()])
            .expect("the declaration is sound")
    });
    &PART
}

/// What holds keep, of every tenant (KPR 0020, 5.3): a view of kernoid's migrations, only ever read.
#[cfg(feature = "installation")]
fn holds() -> &'static Part {
    static PART: LazyLock<Part> = LazyLock::new(|| {
        let view = Collection::new("privacy_holds_in_force")
            .field(Field::id("hold_id"))
            .field(Field::id("owner"))
            .field(Field::text("covers_type"))
            .field(Field::text("covers_id"))
            .key(&["hold_id", "covers_id"]);
        Part::declare("relay_holds", vec![vec![Step::Create(view)]]).expect("the declaration is sound")
    });
    &PART
}

/// A collection of the relay.
pub(crate) fn of(name: &str) -> &'static Arc<Collection> {
    part().of(name)
}

#[cfg(feature = "installation")]
pub(crate) fn removals() -> &'static Arc<Collection> {
    shared().of("relay_space_removals")
}

/// The holds in force of a tenant that keep `space`: on it, on the spaces of everybody, or on who founded it.
#[cfg(feature = "installation")]
pub(crate) fn holds_on(tenant: Uuid, space: &str, founder: Option<Uuid>) -> Find {
    let mut keep = vec![
        all([is("covers_type", "kind"), is("covers_id", crate::holder::KIND)]),
        all([is("covers_type", "object"), is("covers_id", space)]),
    ];
    if let Some(founder) = founder {
        keep.push(all([is("covers_type", "subject"), is("covers_id", founder.to_string())]));
    }
    holds().of("privacy_holds_in_force").all().when(is("owner", tenant)).when(any(keep)).read(&["hold_id"])
}

#[cfg(feature = "installation")]
pub(crate) fn garbage() -> &'static Arc<Collection> {
    shared().of("blob_garbage")
}

/// The space with this identity.
pub(crate) fn space(space: &str) -> One {
    of("relay_spaces").at([space])
}

/// Notes that a space was removed, in the transaction that does it.
pub(crate) async fn note_removed(tx: &mut Tx<'_>, space: &str) -> Result<(), kernoid_db::Error> {
    let removed = Object::new().set("space", space).set("removed_at", op::now());
    tx.insert(of("relay_removed_spaces"), removed).await?;
    Ok(())
}

/// A stream of a space.
pub(crate) fn stream(space: &SpaceId, stream: &StreamId) -> One {
    of("relay_streams").at([space.as_str(), stream.as_str()])
}

/// What a collection holds of a space.
pub(crate) fn of_space(collection: &str, space: &str) -> Find {
    of(collection).all().when(is("space", space))
}

/// What a collection holds of a stream.
pub(crate) fn of_stream(collection: &str, space: &str, stream: &str) -> Find {
    of_space(collection, space).when(is("stream", stream))
}

fn versions() -> Vec<Vec<Step>> {
    let of_a_space = |name| Collection::new(name).field(Field::text("space"));
    let of_a_stream = |name| {
        of_a_space(name).field(Field::text("stream")).belongs_to("relay_streams", &["space", "stream"]).append_only()
    };
    let collections = [
        of_a_space("relay_spaces")
            // The program whose space it is: the scheme of its signed requests.
            .field(Field::text("domain").max(32))
            // Whose it is: the tenant of the account that founded it, or the one an open relay keeps spaces for.
            .field(Field::id("tenant_id"))
            .field(Field::id("account_id").optional())
            .field(Field::int("bytes").default(0))
            .field(Field::time("created_at"))
            .field(Field::time("written_at"))
            .key(&["space"])
            .index(Index::new("by_tenant").up("tenant_id")),
        // The identities of those that were removed.
        of_a_space("relay_removed_spaces").field(Field::time("removed_at")).key(&["space"]).append_only(),
        of_a_space("relay_roster")
            .field(Field::int("seq"))
            .field(Field::bytes("canonical").max(ROSTER_RECORD))
            .key(&["space", "seq"])
            .belongs_to("relay_spaces", &["space"])
            .append_only(),
        // Requests to join, for a day.
        of_a_space("relay_requests")
            .field(Field::text("member").max(128))
            .field(Field::bytes("canonical").max(JOINING))
            .field(Field::time("received_at"))
            .key(&["space", "member"])
            .belongs_to("relay_spaces", &["space"]),
        of_a_space("relay_streams")
            .field(Field::text("stream"))
            // A person's stream: devices with `write` append links sealed to the person without its write token.
            .field(Field::bool("inbox").default(false))
            .field(Field::int("bytes").default(0))
            .field(Field::time("created_at"))
            .key(&["space", "stream"])
            .belongs_to("relay_spaces", &["space"]),
        // SHA-256 of the tokens of each generation. A person's are replaced when the roster names them.
        of_a_space("relay_stream_tokens")
            .field(Field::text("stream"))
            .field(Field::int("generation"))
            .field(Field::bytes("read_hash").max(32))
            .field(Field::bytes("write_hash").max(32))
            .key(&["space", "stream", "generation"])
            .belongs_to("relay_streams", &["space", "stream"]),
        of_a_stream("relay_stream_records")
            .field(Field::int("position"))
            .field(Field::text("id").max(128))
            .field(Field::int("generation"))
            // `event`, `generation`, `link` or `sealed`.
            .field(Field::text("kind"))
            .field(Field::bytes("canonical").max(STREAM_RECORD))
            .key(&["space", "stream", "position"])
            // The name PostgreSQL gave the constraint in `0008_relay.sql`.
            .index(Index::unique("space_stream_id_key").up("space").up("stream").up("id")),
        // The bytes here, or – when larger than 64 KiB, where the relay has one – in object storage at `blob`.
        of_a_stream("relay_stream_originals")
            .field(Field::text("hash").max(71))
            .field(Field::bytes("content").optional())
            .field(Field::text("blob").optional().max(512))
            .field(Field::int("size"))
            .key(&["space", "stream", "hash"]),
    ];
    vec![collections.into_iter().map(Step::Create).collect()]
}

#[cfg(all(test, feature = "installation"))]
mod tests {
    use super::*;

    /// What kernoid's migrations made is what the relay declares; taking it over changes nothing.
    #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
    async fn the_tables_of_kernoid_fit(pool: sqlx::PgPool) {
        let db = Db::from(pool);
        for part in [part(), shared()] {
            db.migrate(part).await.unwrap();
            db.ready(part).await.unwrap();
        }
    }
}
