// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as the relay of end-to-end encrypted spaces (KPR 0012, 14): it holds, per space, the roster and the streams –
//! records and originals – and passes them on to the space's devices. It cannot read them: it checks signatures, the
//! rules of the roster, tokens and who may write, never content. The protocol is KPR 0012's (in `v2`); the storage is
//! behind `kernoid-db` (KPR 0025, 3).
//!
//! [`Relay::new`] is the relay of an installation of kernoid: in its PostgreSQL, with originals larger than 64 KiB in
//! object storage through `BlobStore`, the tenants' quotas and the accounts' vaults. [`Relay::alone`] is a relay without
//! kernoid around it, in a program of its own: in PostgreSQL or – with the feature `sqlite` – in one file of SQLite, which
//! holds the originals, too, unless it is given a folder or S3 for the large ones ([`Relay::with_blobs`]). With the feature `program` it is a program ready to run (`program`): `kernoid-relay`, and
//! `kernoid relay-alone`.
//!
//! A program's spaces are reached below `/relay/<scheme>/v2/spaces/{space}/`, `<scheme>` being the program's domain
//! (`kernoid`, `example` …) as `relay.domains` allows it.

mod around;
/// The relay's spaces as a holder of personal data (KPR 0020).
#[cfg(feature = "installation")]
pub mod holder;
/// A server as one more node of spaces of streams (KPR 0012, 15), with the feature `node`.
#[cfg(feature = "node")]
pub mod node;
/// A relay by itself as a program: its commands, configuration, founding keys and server.
#[cfg(feature = "program")]
pub mod program;
mod tables;
mod v2;

pub use kernoid_blob;
pub use kernoid_db;
pub use tables::{migrate, part};
pub use v2::{READ_HEADER, WRITE_HEADER};

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    http::{Extensions, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernoid_base::SpaceId;
use kernoid_crypt::Domain;
use kernoid_db::{
    Db, Find, Isolation, Retry,
    op::{self, is},
    transaction,
};
#[cfg(feature = "installation")]
use kernoid_store::{BlobStore, PgPool};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::around::Around;

/// How long a request to join is kept.
const REQUEST_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// How many requests to join a space may wait at once.
const MAX_REQUESTS: u32 = 20;
/// The largest request body (KPR 0012, 14).
pub const MAX_BODY: usize = 64 * 1024 * 1024;
/// The header with the token of the account that founds a space on a relay that is not open.
pub const FOUNDER_HEADER: &str = "kernoid-session";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Who founds a space: an account, for its tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Founder {
    pub tenant: Uuid,
    pub account: Uuid,
}

/// Finds the account behind a request that founds a space – kernoid-server's sessions and app tokens.
pub trait Founders: Send + Sync + std::fmt::Debug + 'static {
    /// The account whose token `kernoid-session` carries, of the instance the request is for; None if none is valid.
    fn founder<'a>(&'a self, extensions: &'a Extensions, headers: &'a HeaderMap) -> BoxFuture<'a, Option<Founder>>;

    /// What is told to who founds a space without one, where not anyone may.
    fn refusal(&self) -> &'static str {
        "founding a space needs an account"
    }
}

/// The relay of an installation, or one alone.
#[derive(Debug, Clone)]
pub struct Relay {
    db: Db,
    around: Around,
    domains: Arc<BTreeMap<String, Domain>>,
    /// The tenant whose storage keeps the spaces anyone founds; None where only accounts found spaces.
    open_for: Option<Uuid>,
    founders: Arc<dyn Founders>,
    /// The rosters read last, by space: a roster only grows, so what was checked once is checked.
    rosters: Arc<std::sync::Mutex<v2::Rosters>>,
}

/// What a refusal says to the device's program besides its text (KPR 0012, 5): never changed once it is there, while the
/// texts may be.
#[derive(Debug, Clone, Copy)]
enum Code {
    /// The device is none of the space.
    Removed,
    /// The device's access has ended.
    Ended,
    /// The space was removed here, for good.
    SpaceRemoved,
    /// The request was signed at another time than the relay's, `now` in seconds since 1970.
    Clock { now: u64 },
    /// The account of the device's person, or its tenant, is deactivated.
    Deactivated,
    /// The device may not do this, or nobody may.
    NotAllowed,
    /// Not the write token of the stream's latest generation – `latest`, if the token is of one before.
    Generation { latest: Option<i32> },
    /// There is no room, for now.
    Full,
    /// More than the relay takes in one request, ever.
    TooLarge,
    /// The same request may be taken if it is sent again.
    Again,
}

/// An error answered to a request, as `{"error": …}`, with a `code` where it has one.
#[derive(Debug)]
pub struct RelayError {
    status: StatusCode,
    message: String,
    code: Option<Code>,
    /// Another transaction was in the way: the same again may go through.
    again: bool,
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        let code = match self.code {
            None => return (self.status, Json(json!({ "error": self.message }))).into_response(),
            Some(Code::Removed) => json!({ "code": "removed" }),
            Some(Code::Ended) => json!({ "code": "ended" }),
            Some(Code::SpaceRemoved) => json!({ "code": "space_removed" }),
            Some(Code::Clock { now }) => json!({ "code": "clock", "now": now }),
            Some(Code::Deactivated) => json!({ "code": "deactivated" }),
            Some(Code::NotAllowed) => json!({ "code": "not_allowed" }),
            Some(Code::Generation { latest: None }) => json!({ "code": "generation" }),
            Some(Code::Generation { latest: Some(latest) }) => json!({ "code": "generation", "latest": latest }),
            Some(Code::Full) => json!({ "code": "full" }),
            Some(Code::TooLarge) => json!({ "code": "too_large" }),
            Some(Code::Again) => json!({ "code": "again" }),
        };
        let mut answer = code;
        answer["error"] = self.message.into();
        (self.status, Json(answer)).into_response()
    }
}

impl RelayError {
    fn with(mut self, code: Code) -> Self {
        self.code = Some(code);
        self
    }
}

impl Retry for RelayError {
    fn is_again(&self) -> bool {
        self.again
    }
}

impl From<kernoid_db::Error> for RelayError {
    fn from(error: kernoid_db::Error) -> Self {
        match error {
            kernoid_db::Error::Again => {
                let message = "the relay is busy: try again".into();
                RelayError { status: StatusCode::SERVICE_UNAVAILABLE, message, code: Some(Code::Again), again: true }
            }
            // Removed between looking and writing.
            kernoid_db::Error::NoOwner => not_found(),
            error => {
                tracing::error!(%error, "relay: database");
                unavailable()
            }
        }
    }
}

#[cfg(feature = "installation")]
impl From<sqlx::Error> for RelayError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "relay: database");
        unavailable()
    }
}

#[cfg(feature = "installation")]
impl From<kernoid_store::BlobError> for RelayError {
    fn from(error: kernoid_store::BlobError) -> Self {
        tracing::error!(%error, "relay: object storage");
        unavailable()
    }
}

fn refused(status: StatusCode, message: impl Into<String>) -> RelayError {
    RelayError { status, message: message.into(), code: None, again: false }
}

fn unavailable() -> RelayError {
    refused(StatusCode::INTERNAL_SERVER_ERROR, "the relay is not available")
}

fn bad(message: impl Into<String>) -> RelayError {
    refused(StatusCode::BAD_REQUEST, message)
}

fn forbidden(message: impl Into<String>) -> RelayError {
    refused(StatusCode::FORBIDDEN, message).with(Code::NotAllowed)
}

/// A token that is not the one it takes; `latest` for one of a generation before.
fn wrong_token(message: &str, latest: Option<i32>) -> RelayError {
    refused(StatusCode::FORBIDDEN, message).with(Code::Generation { latest })
}

fn full(message: &str) -> RelayError {
    refused(StatusCode::PAYLOAD_TOO_LARGE, message).with(Code::Full)
}

fn removed() -> RelayError {
    refused(StatusCode::UNAUTHORIZED, "not signed by a device of this space").with(Code::Removed)
}

fn ended() -> RelayError {
    refused(StatusCode::UNAUTHORIZED, "this device's access to the space has ended").with(Code::Ended)
}

fn not_found() -> RelayError {
    refused(StatusCode::NOT_FOUND, "no such space here")
}

fn space_removed() -> RelayError {
    refused(StatusCode::GONE, "the space was removed here").with(Code::SpaceRemoved)
}

/// Seconds since 1970-01-01 UTC.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

fn space_id(text: &str) -> Result<SpaceId, RelayError> {
    text.parse().map_err(|_| bad("not the identity of a space"))
}

/// A space the relay holds, as its administration sees it.
#[derive(Debug, Clone, Serialize)]
pub struct SpaceInfo {
    pub space: String,
    pub domain: String,
    pub founder: Option<Uuid>,
    pub bytes: i64,
    pub created_at: jiff::Timestamp,
    pub written_at: jiff::Timestamp,
}

/// What a tenant whose relay quota is used up is told.
const QUOTA_USED_UP: &str = "the relay quota of the space's tenant is used up";

impl Relay {
    /// The relay of an installation of kernoid, for the programs `domains` names (their schemes); `open_for` lets anyone
    /// found a space, kept for that tenant.
    #[cfg(feature = "installation")]
    pub fn new(
        db: PgPool,
        blobs: BlobStore,
        domains: &[String],
        open_for: Option<Uuid>,
        founders: Arc<dyn Founders>,
    ) -> Self {
        let around = Around::Kernoid { pool: db.clone(), blobs };
        Self::with(db.into(), around, domains, open_for, founders)
    }

    /// A relay without kernoid around it: in a database – a sqlx pool or a [`Db`] – with the tables [`migrate`] makes, and
    /// nothing else. Tenants and accounts are what `founders` says they are, and `open_for` is a name of the program's
    /// choice for the spaces anyone founds. All originals are in the database, unless [`Relay::with_blobs`] gives it a place
    /// for the large ones. What needs kernoid is not there: vaults of a file store, accounts that are deactivated, sealing under a tenant's key – content is sealed end to end anyway –,
    /// the administration's API.
    pub fn alone(db: impl Into<Db>, domains: &[String], open_for: Option<Uuid>, founders: Arc<dyn Founders>) -> Self {
        Self::with(
            db.into(),
            Around::Nothing { limits: around::Limits::default(), objects: None },
            domains,
            open_for,
            founders,
        )
    }

    /// Where a relay alone keeps originals larger than 64 KiB from now on, instead of its database: a folder
    /// (`FolderObjects`) or S3 (`S3Objects`, with `kernoid-blob`'s feature `s3`). They are sealed end to end, as all content;
    /// nothing else is sealed around them. What is in the database already stays there and is served from there. The relay
    /// must be given the same place from then on, or cannot serve what is in it. [`Relay::remove_unneeded_objects`]
    /// has to be called now and then. In kernoid the installation's object storage is used, and this changes nothing.
    #[cfg_attr(not(feature = "installation"), allow(irrefutable_let_patterns))]
    pub fn with_blobs(mut self, blobs: Arc<dyn kernoid_blob::objects::Objects>) -> Self {
        if let Around::Nothing { objects, .. } = &mut self.around {
            *objects = Some(blobs);
        }
        self
    }

    /// What each tenant's spaces may take together on a relay alone, in bytes. In kernoid tenants have quotas of their
    /// own, and this changes nothing.
    pub fn with_quota(self, bytes: u64) -> Self {
        self.limit(|limits| limits.tenant = Some(i64::try_from(bytes).unwrap_or(i64::MAX)))
    }

    /// What one space may take on a relay alone, in bytes.
    pub fn with_space_quota(self, bytes: u64) -> Self {
        self.limit(|limits| limits.space = Some(i64::try_from(bytes).unwrap_or(i64::MAX)))
    }

    /// How many spaces a tenant may have on a relay alone.
    pub fn with_max_spaces(self, spaces: u32) -> Self {
        self.limit(|limits| limits.spaces = Some(spaces))
    }

    #[cfg_attr(not(feature = "installation"), allow(irrefutable_let_patterns))]
    fn limit(mut self, set: impl FnOnce(&mut around::Limits)) -> Self {
        if let Around::Nothing { limits, .. } = &mut self.around {
            set(limits);
        }
        self
    }

    /// The tenant whose storage keeps the spaces anyone founds, on an open relay.
    pub fn open_for(&self) -> Option<Uuid> {
        self.open_for
    }

    fn with(db: Db, around: Around, domains: &[String], open_for: Option<Uuid>, founders: Arc<dyn Founders>) -> Self {
        // A domain's labels are needed for the life of the process; there are few, read once at start.
        let domains = domains
            .iter()
            .map(|scheme| {
                let scheme: &'static str = Box::leak(scheme.clone().into_boxed_str());
                let label: &'static str = Box::leak(format!("{scheme}/crypt").into_boxed_str());
                (scheme.to_owned(), Domain { label, scheme })
            })
            .collect();
        Self { db, around, domains: Arc::new(domains), open_for, founders, rosters: Arc::default() }
    }

    fn domain(&self, scheme: &str) -> Result<Domain, RelayError> {
        self.domains.get(scheme).copied().ok_or_else(|| refused(StatusCode::NOT_FOUND, "no such program here"))
    }

    /// What a tenant's spaces take together, in bytes.
    pub async fn used(&self, tenant: Uuid) -> Result<i64, kernoid_db::Error> {
        self.db.sum(of_tenant(tenant), "bytes").await
    }

    /// The spaces of a tenant, newest first.
    pub async fn spaces(&self, tenant: Uuid) -> Result<Vec<SpaceInfo>, kernoid_db::Error> {
        let mut spaces = Vec::new();
        for row in self.db.find(of_tenant(tenant)).await? {
            spaces.push(SpaceInfo {
                space: row.get("space")?,
                domain: row.get("domain")?,
                founder: row.get("account_id")?,
                bytes: row.get("bytes")?,
                created_at: row.get("created_at")?,
                written_at: row.get("written_at")?,
            });
        }
        spaces.sort_by_key(|space| std::cmp::Reverse(space.created_at));
        Ok(spaces)
    }

    /// Removes a space of a tenant with all it holds; false if the tenant has no such space. Its objects become
    /// garbage, removed by the worker. Its identity stays noted: its devices are told that it was removed.
    pub async fn remove_space(&self, tenant: Uuid, space: &str) -> Result<bool, kernoid_db::Error> {
        let removed = transaction!(self.db, Isolation::Locked, |tx| {
            // The space first, as every writer of it (`v2::lock_space`): nothing is added while it goes.
            let one = tables::space(space).when(is("tenant_id", tenant));
            if tx.lock(one.clone()).await?.is_none() {
                return Ok::<_, kernoid_db::Error>(false);
            }
            let objects = v2::objects(tx, tables::of_space("relay_stream_originals", space)).await?;
            self.around.discard(tx, tenant, &objects).await?;
            tables::note_removed(tx, space).await?;
            tx.remove(one).await
        })?;
        self.forget(space);
        Ok(removed)
    }

    /// Removes the requests to join that waited longer than a day; how many. A program of a relay alone does it now and
    /// then: it is otherwise done only when another request comes.
    pub async fn remove_expired_requests(&self) -> Result<u64, kernoid_db::Error> {
        let old = op::below("received_at", op::ago(REQUEST_LIFETIME));
        self.db.remove_all(tables::of("relay_requests").all().when(old)).await
    }

    /// Removes the objects of a relay alone ([`Relay::with_blobs`]) that nothing needs any more: originals of streams and
    /// spaces that were removed, and – after an hour – what requests that broke off left; how many. A program does it every few
    /// minutes: until then, an original that was removed cannot be stored again.
    pub async fn remove_unneeded_objects(&self) -> Result<u64, kernoid_db::Error> {
        self.around.collect(&self.db, 1000).await
    }

    /// Reads the roster of a space anew the next time.
    fn forget(&self, space: &str) {
        self.rosters.lock().expect("no panic while held").forget(space);
    }

    /// Refuses what would remove something of a space that a hold keeps.
    #[cfg(feature = "installation")]
    pub(crate) async fn refuse_held(&self, tenant: Uuid, space: &str) -> Result<(), RelayError> {
        if self.keeps(tenant, space).await? { Err(forbidden(kernoid_store::holds::REFUSAL)) } else { Ok(()) }
    }

    #[cfg(not(feature = "installation"))]
    pub(crate) async fn refuse_held(&self, _: Uuid, _: &str) -> Result<(), RelayError> {
        Ok(())
    }

    /// Whether a hold keeps a space of `tenant` (KPR 0020, 5.3). A relay of its own knows of no holds.
    #[cfg(feature = "installation")]
    pub(crate) async fn keeps(&self, tenant: Uuid, space: &str) -> Result<bool, kernoid_db::Error> {
        if matches!(self.around, Around::Nothing { .. }) {
            return Ok(false);
        }
        let founder = self.db.get(tables::space(space).read(&["account_id"])).await?;
        let founder = founder.map(|row| row.get("account_id")).transpose()?.flatten();
        Ok(self.db.first(tables::holds_on(tenant, space, founder)).await?.is_some())
    }

    /// Removes the spaces of vaults destroyed in kernoid's file store (KPR 0006, 10), at most `batch` of them; returns
    /// how many were done. A space that a hold keeps waits until the hold ends (KPR 0020, 5.3).
    #[cfg(feature = "installation")]
    pub async fn remove_destroyed_vaults(&self, batch: i64) -> Result<usize, kernoid_db::Error> {
        if matches!(self.around, Around::Nothing { .. }) {
            return Ok(0);
        }
        let batch = batch.clamp(1, 1000) as usize;
        let mut done = 0;
        // Page by page: what a hold keeps stays in the list, and must not hide the rest.
        let mut after: Option<String> = None;
        while done < batch {
            let mut page = tables::removals().all().read(&["space"]).limit(100);
            if let Some(after) = after.take() {
                page = page.after([after]);
            }
            let due = self.db.find(page).await?;
            if due.is_empty() {
                break;
            }
            for row in &due {
                let space: String = row.get("space")?;
                after = Some(space.clone());
                if let Some(row) = self.db.get(tables::space(&space).read(&["tenant_id"])).await? {
                    let tenant = row.get("tenant_id")?;
                    if self.keeps(tenant, &space).await? {
                        continue;
                    }
                    self.remove_space(tenant, &space).await?;
                }
                self.db.remove(tables::removals().at([space])).await?;
                done += 1;
            }
        }
        Ok(done)
    }
}

/// The spaces of a tenant.
fn of_tenant(tenant: Uuid) -> Find {
    tables::of("relay_spaces").by("by_tenant").when(is("tenant_id", tenant))
}

/// The routes of the relay, below `/relay/{scheme}/v2/`.
pub fn router(relay: Relay) -> Router {
    v2::routes().with_state(relay)
}
