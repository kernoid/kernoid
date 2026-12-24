// SPDX-License-Identifier: AGPL-3.0-or-later
//! What notifications keep, declared for every database (KPR 0025, 3). Version 1 is what kernoid's
//! migrations make in PostgreSQL (`0011_platform.sql`): tables that are there are taken over as they stand.

use std::sync::{Arc, LazyLock};

use kernoid_db::{
    BoxFuture, Changes, Collection, Collections, Db, Error, Field, Index, Migrated, Only, Part, Row, Step, Tx,
};
use uuid::Uuid;

use super::Result;

/// The part: its collections and their versions.
pub fn part() -> &'static Part {
    static PART: LazyLock<Part> =
        LazyLock::new(|| Part::declare("notify", versions()).expect("the notifications' declaration is sound"));
    &PART
}

/// Brings the tables to the newest version, as their owner – in kernoid after its own migrations. Processes of the
/// version before go on meanwhile. A role that does not own the tables gets what it needs with
/// `kernoid_grant_runtime` or, without kernoid's migrations, `kernoid_db::postgres::PostgresDb::grant`.
pub async fn migrate(db: &Db) -> Result<Migrated> {
    Ok(db.migrate(part()).await?)
}

pub(super) fn kinds() -> &'static Arc<Collection> {
    part().of("notify_kinds")
}

pub(super) fn recipients() -> &'static Arc<Collection> {
    part().of("notify_recipients")
}

pub(super) fn notices() -> &'static Arc<Collection> {
    part().of("notify_notices")
}

pub(super) fn destroyed() -> &'static Arc<Collection> {
    part().of("notify_destroyed")
}

pub(super) fn deliveries() -> &'static Arc<Collection> {
    part().of("notify_deliveries")
}

pub(super) fn preferences() -> &'static Arc<Collection> {
    part().of("notify_preferences")
}

pub(super) fn unsubscribes() -> &'static Arc<Collection> {
    part().of("notify_unsubscribe")
}

fn versions() -> Vec<Vec<Step>> {
    let open = || Only::one_of("state", ["waiting", "collected"]);
    let kinds = Collection::new("notify_kinds")
        .field(Field::text("program").max(100))
        .field(Field::text("kind").max(100))
        // The program's name as people read it, in mail.
        .field(Field::text("program_name").max(200))
        .field(Field::json("spec"))
        .field(Field::time("declared_at"))
        .key(&["program", "kind"]);
    let recipients = Collection::new("notify_recipients")
        .field(Field::text("recipient").max(255))
        // The inbox's state: the last number a change got. Whoever changes an inbox holds this object.
        .field(Field::int("modseq").default(0))
        // Changes up to here can no longer be told.
        .field(Field::int("floor").default(0))
        .key(&["recipient"])
        .wakes(kernoid_store::feed::NOTICES);
    let notices = Collection::new("notify_notices")
        .field(Field::id("id"))
        .field(Field::text("recipient"))
        .field(Field::id("tenant_id").optional())
        .field(Field::text("program"))
        .field(Field::text("kind"))
        .field(Field::text("subject").max(500))
        .field(Field::text("urgency"))
        // Sealed by the program, or as the sending device sealed it.
        .field(Field::bytes("content").max(65536))
        .field(Field::text("sealed").optional())
        .field(Field::json("sealed_to").optional())
        .field(Field::text("language"))
        .field(Field::time("created"))
        .field(Field::time("expires").optional())
        .field(Field::bool("is_read").default(false))
        .field(Field::bool("is_archived").default(false))
        .field(Field::time("archived_at").optional())
        .field(Field::int("created_modseq"))
        .field(Field::int("modseq"))
        .key(&["id"])
        .belongs_to("notify_recipients", &["recipient"])
        .index(Index::new("by_program").up("program").up("recipient").up("created"));
    let destroyed = Collection::new("notify_destroyed")
        .field(Field::text("recipient"))
        .field(Field::id("id"))
        .field(Field::int("modseq"))
        .field(Field::time("at"))
        .key(&["recipient", "id"]);
    let deliveries = Collection::new("notify_deliveries")
        .field(Field::id("notice_id"))
        // `push` or `mail`.
        .field(Field::text("channel"))
        // `waiting`, `collected`, `sent`, `undelivered` or `dropped`.
        .field(Field::text("state"))
        // When it is to be sent – or, while it is being sent, when it is taken for lost.
        .field(Field::time("due"))
        .field(Field::int("attempts").default(0))
        .field(Field::bool("security").default(false))
        .field(Field::time("updated"))
        .key(&["notice_id", "channel"])
        .belongs_to("notify_notices", &["notice_id"])
        .index(Index::new("due").up("due").only(open()));
    let preferences = Collection::new("notify_preferences")
        // `tenant` or `recipient`.
        .field(Field::text("scope"))
        .field(Field::text("scope_id"))
        // Empty: every one.
        .field(Field::text("program"))
        .field(Field::text("kind"))
        .field(Field::json("setting"))
        .key(&["scope", "scope_id", "program", "kind"]);
    let unsubscribe = Collection::new("notify_unsubscribe")
        .field(Field::bytes("token_hash").max(32))
        .field(Field::text("recipient"))
        .field(Field::text("program"))
        .field(Field::text("kind"))
        .field(Field::time("created"))
        .key(&["token_hash"])
        .index(Index::new("created").up("created"));
    let add = |to, index| Step::AddIndex { to, index };
    vec![
        [kinds, recipients, notices, destroyed, deliveries, preferences, unsubscribe]
            .into_iter()
            .map(Step::Create)
            .collect(),
        vec![
            // Whose it is, so that what is due to somebody is found without their notices. Empty in one that a process
            // of 0.9 wrote, until somebody delivers (`Notify::take_over`).
            Step::AddField { to: "notify_deliveries", field: Field::text("recipient").optional() },
            Step::Fill { of: "notify_deliveries", fill: whose },
            add("notify_deliveries", Index::new("recipient").up("recipient").up("due").only(open())),
            // The mails of the last hour.
            add(
                "notify_deliveries",
                Index::new("mailed")
                    .up("recipient")
                    .up("updated")
                    .only(Only::is("channel", "mail"))
                    .only(Only::is("state", "sent")),
            ),
            // The inbox, newest first. `notify_notices_inbox` and `notify_notices_dedupe` of the SQL migrations are used by
            // processes of 0.9 alone: they go in a release after 0.10.
            add("notify_notices", Index::new("newest").up("recipient").down("created").down("id")),
            add(
                "notify_notices",
                Index::new("subject").up("recipient").up("program").up("kind").up("subject").up("created").up("id"),
            ),
            // What `changes` tells, each in the order it happened.
            add("notify_notices", Index::new("made").up("recipient").up("created_modseq").up("id")),
            add("notify_notices", Index::new("changed").up("recipient").up("modseq").up("id")),
            add("notify_destroyed", Index::new("changed").up("recipient").up("modseq").up("id")),
            // What is cleaned up.
            add("notify_notices", Index::new("expiring").up("expires").only(Only::present("expires"))),
            add("notify_notices", Index::new("archived").up("archived_at").only(Only::present("archived_at"))),
            add("notify_destroyed", Index::new("old").up("at")),
        ],
        // Beside `spec`, not in it: processes of 0.9 refuse a specification with a field they do not know.
        vec![Step::AddField { to: "notify_kinds", field: Field::json("title").optional() }],
    ]
}

/// The recipient of a delivery, from its notice.
fn whose<'a>(
    tx: &'a mut Tx<'static>,
    collections: &'a Collections,
    row: &'a Row,
) -> BoxFuture<'a, Result<Option<Changes>, Error>> {
    Box::pin(async move {
        if row.get::<Option<String>>("recipient")?.is_some() {
            return Ok(None);
        }
        let notice = collections.of("notify_notices").at([row.get::<Uuid>("notice_id")?]).read(&["recipient"]);
        let Some(notice) = tx.get(notice).await? else { return Ok(None) };
        Ok(Some(Changes::new().set("recipient", notice.get::<String>("recipient")?)))
    })
}
