// SPDX-License-Identifier: AGPL-3.0-or-later
//! The audit log: the events of the tenant administered, or of the instance – newest first, a page at a time.

use axum::{
    extract::{Query, State},
    response::Response,
};
use kernoid_accounts::{
    IdentityError,
    audit::{AuditEntry, AuditQuery, AuditScope},
};
use serde::{Deserialize, Serialize};

use super::{AdminSession, List, PageParams, PageQuery, listed, tenant::TenantHeader};
use crate::{AppState, graphql::DateTime};

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub(crate) struct AuditParams {
    /// `tenant` (default: the tenant administered, needs `directory.read`) or `instance` (its own aggregates, needs
    /// `instance.read`).
    scope: Option<String>,
    /// Only one kind of object, e.g. `account`, `group`, `tenant`.
    aggregate_type: Option<String>,
    /// Only one object (with `aggregate_type`).
    aggregate_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "AuditEntry")]
pub(crate) struct AuditEntryView {
    position: i64,
    aggregate_type: String,
    aggregate_id: String,
    sequence: i64,
    /// E.g. `account.added`, `group.member_added`.
    event_type: String,
    payload: serde_json::Value,
    /// An account id, `system`, `operator` or a service.
    creator: String,
    created_at: DateTime,
}

impl From<AuditEntry> for AuditEntryView {
    fn from(entry: AuditEntry) -> Self {
        Self {
            position: entry.position,
            aggregate_type: entry.aggregate_type,
            aggregate_id: entry.aggregate_id,
            sequence: entry.sequence,
            event_type: entry.event_type,
            payload: entry.payload,
            creator: entry.creator,
            created_at: entry.created_at.into(),
        }
    }
}

pub(crate) fn scope(value: Option<&str>) -> Result<AuditScope, IdentityError> {
    match value {
        None | Some("tenant") => Ok(AuditScope::Tenant),
        Some("instance") => Ok(AuditScope::Instance),
        Some(other) => {
            Err(IdentityError::Refused(format!("the scope is tenant or instance, not {other:?}")).at("scope"))
        }
    }
}

/// What happened in the tenant or the instance, and who did it: the events, newest first (needs `directory.read`
/// for the tenant, `instance.read` for the instance).
#[utoipa::path(get, path = "/v1/audit", tag = "audit", params(TenantHeader, AuditParams, PageParams),
    responses((status = 200, body = List<AuditEntryView>), (status = 403, body = crate::Problem)))]
pub(crate) async fn log(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Query(params): Query<AuditParams>,
) -> Response {
    let result = async {
        let scope = scope(params.scope.as_deref())?;
        let query = AuditQuery { aggregate_type: params.aggregate_type, aggregate_id: params.aggregate_id };
        state.identity.admin_audit_log(&admin, scope, &query, &page).await
    }
    .await;
    listed::<AuditEntryView, _>(result)
}
