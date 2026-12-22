// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as the relay of end-to-end encrypted spaces (KPR 0012, 14): it holds, per space, the roster and the streams –
//! records and originals – and passes them on to the space's devices. It cannot read them: it checks signatures, the
//! rules of the roster, tokens and who may write, never content. The protocol is KPR 0012's (in `v2`); the storage is
//! PostgreSQL through sqlx's checked macros, with originals larger than 64 KiB in object storage through `BlobStore`.
//!
//! A program's spaces are reached below `/relay/<scheme>/v2/spaces/{space}/`, `<scheme>` being the program's domain
//! (`kernoid`, `example` …) as `relay.domains` allows it. The first version of the protocol (`/v1/`: member lists and
//! envelopes) was served until 0.9.

/// The relay's spaces as a holder of personal data (KPR 0020).
pub mod holder;
/// A server as one more node of spaces of streams (KPR 0012, 15), with the feature `node`.
#[cfg(feature = "node")]
pub mod node;
mod v2;

pub use v2::{READ_HEADER, WRITE_HEADER};

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    http::{Extensions, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernoid_base::SpaceId;
use kernoid_crypt::Domain;
use kernoid_store::{BlobStore, PgPool, garbage};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

/// How long a request to join is kept, in seconds.
const REQUEST_LIFETIME: i64 = 24 * 60 * 60;
/// How many requests to join a space may wait at once.
const MAX_REQUESTS: i64 = 20;
/// The largest request body (KPR 0012, 14).
pub const MAX_BODY: usize = 64 * 1024 * 1024;
/// Originals up to this size stay in PostgreSQL; larger ones go to object storage.
const INLINE: usize = 64 * 1024;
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
}

/// The relay of an installation.
#[derive(Debug, Clone)]
pub struct Relay {
    db: PgPool,
    blobs: BlobStore,
    domains: Arc<BTreeMap<String, Domain>>,
    /// The tenant whose storage keeps the spaces anyone founds; None where only accounts found spaces.
    open_for: Option<Uuid>,
    founders: Arc<dyn Founders>,
    /// The rosters read last, by space: a roster only grows, so what was checked once is checked.
    rosters: v2::Rosters,
}

/// An error answered to a request, as `{"error": …}`.
#[derive(Debug)]
pub struct RelayError(StatusCode, String);

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<sqlx::Error> for RelayError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "relay: database");
        RelayError(StatusCode::INTERNAL_SERVER_ERROR, "the relay is not available".into())
    }
}

impl From<kernoid_store::BlobError> for RelayError {
    fn from(error: kernoid_store::BlobError) -> Self {
        tracing::error!(%error, "relay: object storage");
        RelayError(StatusCode::INTERNAL_SERVER_ERROR, "the relay is not available".into())
    }
}

fn bad(message: impl Into<String>) -> RelayError {
    RelayError(StatusCode::BAD_REQUEST, message.into())
}

fn forbidden(message: impl Into<String>) -> RelayError {
    RelayError(StatusCode::FORBIDDEN, message.into())
}

fn not_found() -> RelayError {
    RelayError(StatusCode::NOT_FOUND, "no such space here".into())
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

impl Relay {
    /// The relay for the programs `domains` names (their schemes); `open_for` lets anyone found a space, kept for
    /// that tenant.
    pub fn new(
        db: PgPool,
        blobs: BlobStore,
        domains: &[String],
        open_for: Option<Uuid>,
        founders: Arc<dyn Founders>,
    ) -> Self {
        // A domain's labels are needed for the life of the process; there are few, read once at start.
        let domains = domains
            .iter()
            .map(|scheme| {
                let scheme: &'static str = Box::leak(scheme.clone().into_boxed_str());
                let label: &'static str = Box::leak(format!("{scheme}/crypt").into_boxed_str());
                (scheme.to_owned(), Domain { label, scheme })
            })
            .collect();
        Self { db, blobs, domains: Arc::new(domains), open_for, founders, rosters: v2::Rosters::default() }
    }

    fn domain(&self, scheme: &str) -> Result<Domain, RelayError> {
        self.domains
            .get(scheme)
            .copied()
            .ok_or_else(|| RelayError(StatusCode::NOT_FOUND, "no such program here".into()))
    }

    /// Refuses `more` bytes when the tenant's spaces would take more than its relay quota (`tenant.relay_quota_set`).
    async fn within_quota(&self, tenant: Uuid, more: i64) -> Result<(), RelayError> {
        let quota = sqlx::query_scalar!("SELECT relay_quota FROM tenants WHERE id = $1", tenant)
            .fetch_optional(&self.db)
            .await?
            .flatten();
        let Some(quota) = quota else { return Ok(()) };
        let used = sqlx::query_scalar!(
            r#"SELECT coalesce(sum(bytes), 0)::bigint AS "used!" FROM relay_spaces WHERE tenant_id = $1"#,
            tenant,
        )
        .fetch_one(&self.db)
        .await?;
        if used.saturating_add(more) > quota {
            return Err(RelayError(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the relay quota of the space's tenant is used up".into(),
            ));
        }
        Ok(())
    }

    /// What a tenant's spaces take together, in bytes.
    pub async fn used(&self, tenant: Uuid) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar!(
            r#"SELECT coalesce(sum(bytes), 0)::bigint AS "used!" FROM relay_spaces WHERE tenant_id = $1"#,
            tenant,
        )
        .fetch_one(&self.db)
        .await
    }

    /// The spaces of a tenant, newest first.
    pub async fn spaces(&self, tenant: Uuid) -> Result<Vec<SpaceInfo>, sqlx::Error> {
        let rows = sqlx::query!(
            "SELECT space, domain, account_id, bytes, created_at, written_at FROM relay_spaces
             WHERE tenant_id = $1 ORDER BY created_at DESC",
            tenant,
        )
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| SpaceInfo {
                space: row.space,
                domain: row.domain,
                founder: row.account_id,
                bytes: row.bytes,
                created_at: row.created_at.to_jiff(),
                written_at: row.written_at.to_jiff(),
            })
            .collect())
    }

    /// Removes a space of a tenant with all it holds; false if the tenant has no such space. Its objects become
    /// garbage, removed by the worker.
    pub async fn remove_space(&self, tenant: Uuid, space: &str) -> Result<bool, sqlx::Error> {
        let mut transaction = self.db.begin().await?;
        let blobs = sqlx::query_scalar!(
            r#"SELECT o.blob AS "blob!" FROM relay_stream_originals o JOIN relay_spaces s ON s.space = o.space
               WHERE s.space = $1 AND s.tenant_id = $2 AND o.blob IS NOT NULL"#,
            space,
            tenant,
        )
        .fetch_all(&mut *transaction)
        .await?;
        self.rosters.lock().expect("no panic while held").remove(space);
        let removed = sqlx::query!("DELETE FROM relay_spaces WHERE space = $1 AND tenant_id = $2", space, tenant)
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        for key in &blobs {
            garbage::mark_now(&mut transaction, tenant, key).await?;
        }
        transaction.commit().await?;
        Ok(removed > 0)
    }
}

impl Relay {
    /// Removes the spaces of vaults destroyed in the file store (`relay_space_removals`, KPR 0006, 10), at most
    /// `batch` of them; returns how many were done.
    pub async fn remove_destroyed_vaults(&self, batch: i64) -> Result<usize, sqlx::Error> {
        let due = sqlx::query!(
            r#"SELECT r.space, s.tenant_id AS "tenant?" FROM relay_space_removals r
               LEFT JOIN relay_spaces s ON s.space = r.space ORDER BY r.since LIMIT $1"#,
            batch,
        )
        .fetch_all(&self.db)
        .await?;
        for row in &due {
            if let Some(tenant) = row.tenant {
                self.remove_space(tenant, &row.space).await?;
            }
            sqlx::query!("DELETE FROM relay_space_removals WHERE space = $1", row.space).execute(&self.db).await?;
        }
        Ok(due.len())
    }
}

/// The routes of the relay, below `/relay/{scheme}/v2/`.
pub fn router(relay: Relay) -> Router {
    v2::routes().with_state(relay)
}
