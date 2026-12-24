// SPDX-License-Identifier: AGPL-3.0-or-later
//! What privacy keeps, declared for every database (KPR 0025, 3). Version 1 of `privacy` is what kernoid's
//! migrations make in PostgreSQL (`0011_platform.sql`): tables that are there are taken over as they stand. The log is only a
//! program's without kernoid ([`super::Privacy::alone`]) – in kernoid the events are the event store's.

use std::sync::{Arc, LazyLock};

use kernoid_db::{Collection, Db, Error, Field, Find, Index, Migrated, Object, One, Only, Part, Row, Step, Tx, op::is};
use uuid::Uuid;

use super::{PrivacyError, Result};

/// The states of a request that is not over yet.
pub(super) const OPEN: [&str; 6] = ["requested", "checked", "waiting", "restricted", "erasing", "working"];

/// The part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("privacy", versions()).expect("the declaration of privacy is sound"));
    &PART
}

/// The log of a program without kernoid.
pub fn log_part() -> &'static Part {
    static PART: LazyLock<Part> = LazyLock::new(|| {
        let log = Collection::new("privacy_log")
            .field(Field::id("instance_id"))
            .field(Field::text("aggregate_type"))
            .field(Field::text("aggregate_id"))
            .field(Field::int("sequence"))
            .field(Field::id("owner"))
            .field(Field::text("event_type"))
            .field(Field::int("revision"))
            // Members with personal data are references to `privacy_payloads`.
            .field(Field::json("payload"))
            .field(Field::text("creator"))
            .field(Field::time("created_at"))
            .key(&["instance_id", "aggregate_type", "aggregate_id", "sequence"])
            .append_only();
        Part::declare("privacy_log", vec![vec![Step::Create(log)]]).expect("the declaration of the log is sound")
    });
    &PART
}

/// Brings the tables to the newest version, as their owner – in kernoid after its own migrations. A role that does not
/// own them gets what it needs with `kernoid_grant_runtime`. A program without kernoid runs [`migrate_alone`].
pub async fn migrate(db: &Db) -> Result<Migrated> {
    Ok(db.migrate(part()).await?)
}

/// The tables of a program without kernoid ([`super::Privacy::alone`]), the log among them. Another role gets its rights
/// with `kernoid_db::postgres::PostgresDb::grant` for [`part`] and [`log_part`].
pub async fn migrate_alone(db: &Db) -> Result<()> {
    db.migrate(part()).await?;
    db.migrate(log_part()).await?;
    Ok(())
}

macro_rules! collections {
    ($($name:ident => $table:literal;)*) => {
        $(pub(super) fn $name() -> &'static Arc<Collection> {
            part().of($table)
        })*
    };
}

collections! {
    subject_keys => "privacy_subject_keys";
    payloads => "privacy_payloads";
    secrets => "privacy_secrets";
    erased => "privacy_erased";
    records => "privacy_records";
    requests => "privacy_requests";
    holds => "privacy_holds";
    retention => "privacy_retention";
    settings => "privacy_settings";
    consent_texts => "privacy_consent_texts";
    consents => "privacy_consents";
}

pub(super) fn log() -> &'static Arc<Collection> {
    log_part().of("privacy_log")
}

fn versions() -> Vec<Vec<Step>> {
    let subject_keys = Collection::new("privacy_subject_keys")
        .field(Field::id("instance_id"))
        .field(Field::text("subject"))
        .field(Field::int("number"))
        // The tenant whose key seals it, and that key's number; 1 where the main key does.
        .field(Field::id("owner"))
        .field(Field::int("tenant_key"))
        .field(Field::bytes("sealed"))
        .field(Field::time("created_at"))
        .key(&["instance_id", "subject", "number"]);
    let payloads = Collection::new("privacy_payloads")
        .field(Field::id("instance_id"))
        // SHA-256 of the sealed bytes, hex: what an event names them by.
        .field(Field::text("hash"))
        .field(Field::text("subject"))
        .field(Field::bytes("sealed"))
        .key(&["instance_id", "hash"])
        .index(Index::new("by_subject").up("instance_id").up("subject"));
    let secrets = Collection::new("privacy_secrets")
        .field(Field::id("instance_id"))
        // Under the main key.
        .field(Field::bytes("sealed"))
        .field(Field::time("created_at"))
        .key(&["instance_id"]);
    let erased = Collection::new("privacy_erased")
        .field(Field::id("instance_id"))
        .field(Field::bytes("subject_hash"))
        .field(Field::time("erased_at"))
        .key(&["instance_id", "subject_hash"]);
    let records = Collection::new("privacy_records")
        .field(Field::id("request_id"))
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        .field(Field::bytes("subject_hash"))
        .field(Field::json("erased"))
        .field(Field::json("held"))
        .field(Field::time("done_at"))
        .key(&["request_id"]);
    let requests = Collection::new("privacy_requests")
        .field(Field::id("id"))
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        .field(Field::text("subject"))
        // `export`, `erase`, `restrict` or `release`.
        .field(Field::text("kind"))
        .field(Field::text("state"))
        .field(Field::text("requested_by"))
        .field(Field::time("requested_at"))
        .field(Field::time("due_at").optional())
        .field(Field::time("state_since"))
        .field(Field::time("grace_ends_at").optional())
        .field(Field::time("held_until").optional())
        // The archive an export wrote.
        .field(Field::text("export_object").optional())
        .field(Field::text("export_manifest").optional())
        .field(Field::time("export_expires_at").optional())
        .field(Field::int("export_size").optional())
        .field(Field::int("attempts").default(0))
        .field(Field::text("last_error").optional())
        .key(&["id"])
        .index(Index::new("by_owner").up("instance_id").up("owner").up("requested_at"))
        .index(Index::new("by_subject").up("instance_id").up("subject").up("requested_at"));
    let holds = Collection::new("privacy_holds")
        .field(Field::id("id"))
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        // `object`, `kind` or `subject`.
        .field(Field::text("covers_type"))
        .field(Field::text("covers_id"))
        .field(Field::text("reason"))
        .field(Field::time("ends_at").optional())
        .field(Field::text("set_by"))
        .field(Field::time("set_at"))
        .field(Field::time("lifted_at").optional())
        .key(&["id"]);
    let retention = Collection::new("privacy_retention")
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        .field(Field::text("kind"))
        .field(Field::int("minimum_days").optional())
        .field(Field::int("maximum_days").optional())
        .key(&["instance_id", "owner", "kind"]);
    // Also what setting a hold and accepting a deletion hold on to (`lock_policy`).
    let settings = Collection::new("privacy_settings")
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        .field(Field::json("periods").optional())
        .field(Field::bool("own_erasure").default(true))
        .key(&["instance_id", "owner"]);
    let consent_texts = Collection::new("privacy_consent_texts")
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        .field(Field::text("text_id"))
        .field(Field::int("version"))
        .field(Field::json("texts"))
        .field(Field::json("covers"))
        .key(&["instance_id", "owner", "text_id", "version"]);
    let consents = Collection::new("privacy_consents")
        .field(Field::id("instance_id"))
        .field(Field::id("owner"))
        .field(Field::text("subject"))
        .field(Field::int("sequence"))
        .field(Field::text("text_id"))
        .field(Field::int("version"))
        .field(Field::bool("given"))
        // Whether someone else decided for the subject; who is in the event, sealed.
        .field(Field::bool("on_behalf"))
        .field(Field::time("at"))
        .key(&["instance_id", "subject", "sequence"]);
    let first = [
        subject_keys,
        payloads,
        secrets,
        erased,
        records,
        requests,
        holds,
        retention,
        settings,
        consent_texts,
        consents,
    ];
    // PostgreSQL has partial indexes of its own for the open requests and the holds, with conditions no other database
    // needs to know: they stay for processes of the version before.
    let second = vec![
        Step::AddIndex {
            to: "privacy_requests",
            index: Index::new("pending").up("state_since").up("id").only(Only::one_of("state", OPEN)),
        },
        Step::AddIndex {
            to: "privacy_requests",
            index: Index::new("expiring").up("export_expires_at").only(Only::present("export_object")),
        },
        Step::AddIndex { to: "privacy_holds", index: Index::new("set").up("instance_id").up("owner").up("set_at") },
        Step::AddIndex {
            to: "privacy_records",
            index: Index::new("by_done").up("instance_id").up("owner").up("done_at"),
        },
    ];
    // Holds set before have none.
    let third = vec![Step::AddField { to: "privacy_holds", field: Field::text("object_kind").optional() }];
    vec![first.into_iter().map(Step::Create).collect(), second, third]
}

/// Holds the policy of `tenant` still until the transaction ends: no hold is set, and whether its people may ask for
/// their own erasure stays as it is. Neither decides on what the other is about to change.
pub(super) async fn lock_policy(tx: &mut Tx<'_>, instance: Uuid, tenant: Uuid) -> Result<Option<Row>> {
    let nothing_set = Object::new().set("instance_id", instance).set("owner", tenant);
    tx.insert(settings(), nothing_set).await?;
    Ok(tx.lock(settings().at([instance, tenant])).await?)
}

/// Where something is read: by itself, or in a transaction with what else is done there.
pub(super) enum Reader<'a, 'b> {
    Db(&'a Db),
    Tx(&'a mut Tx<'b>),
}

impl Reader<'_, '_> {
    pub(super) async fn find(&mut self, find: Find) -> Result<Vec<Row>> {
        Ok(match self {
            Reader::Db(db) => db.find(find).await?,
            Reader::Tx(tx) => tx.find(find).await?,
        })
    }

    pub(super) async fn get(&mut self, one: One) -> Result<Option<Row>> {
        Ok(match self {
            Reader::Db(db) => db.get(one).await?,
            Reader::Tx(tx) => tx.get(one).await?,
        })
    }
}

/// What a collection with the leading fields `instance_id` and `owner` has of a tenant.
pub(super) fn of_owner(find: Find, instance: Uuid, tenant: Uuid) -> Find {
    find.when(is("instance_id", instance)).when(is("owner", tenant))
}

/// How a caller of the event store sees a failure of the database here.
pub(super) fn database(error: Error) -> sqlx::Error {
    sqlx::Error::Protocol(error.to_string())
}

/// JSON of a row as `T`.
pub(super) fn read<T: serde::de::DeserializeOwned>(row: &Row, field: &str, what: &'static str) -> Result<T> {
    serde_json::from_value(row.get(field)?).map_err(|_| PrivacyError::Corrupt(what))
}
