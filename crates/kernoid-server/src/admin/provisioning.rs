// SPDX-License-Identifier: AGPL-3.0-or-later
//! SCIM tokens of the tenant administered: what its directory provisions accounts and groups with (`/scim/v2`).

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{InstanceInfo, provisioning::ScimTokenInfo, role::Admin};
use serde::{Deserialize, Serialize};

use super::{AdminSession, List, PageParams, PageQuery, id, no_content, part, respond, tenant::TenantHeader};
use crate::{AppState, CurrentInstance, errors::Answer, graphql::DateTime, idempotency::once};

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimToken")]
pub(crate) struct ScimTokenView {
    pub(crate) id: String,
    name: String,
    created_at: DateTime,
    last_used_at: Option<DateTime>,
}

impl From<ScimTokenInfo> for ScimTokenView {
    fn from(info: ScimTokenInfo) -> Self {
        Self {
            id: info.id.to_string(),
            name: info.name,
            created_at: info.created_at.into(),
            last_used_at: info.last_used_at.map(Into::into),
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewScimToken {
    /// E.g. the directory's name.
    name: String,
}

#[derive(Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTokenCreated")]
pub(crate) struct ScimTokenCreated {
    #[serde(flatten)]
    #[graphql(flatten)]
    info: ScimTokenView,
    /// The bearer token for the directory – shown this once.
    token: Option<String>,
    /// The SCIM base URL to give the directory.
    endpoint: String,
}

/// Adds a SCIM token, for either API.
pub(crate) async fn new_token(
    state: &AppState,
    instance: &InstanceInfo,
    admin: &Admin,
    name: &str,
) -> Answer<ScimTokenCreated> {
    let (id, token) = state.identity.admin_add_scim_token(admin, name).await?;
    let list = state.identity.admin_scim_tokens(&admin.reading()).await?;
    let info = list.into_iter().find(|info| info.id == id);
    let info = info.ok_or(kernoid_accounts::IdentityError::NotFound("the SCIM token"))?.into();
    let endpoint = format!("{}/scim/v2", state.oidc.issuer(&instance.primary_domain));
    Ok(ScimTokenCreated { info, token: Some(once(token)), endpoint })
}

/// The tenant's SCIM tokens (needs `directory.read`).
#[utoipa::path(get, path = "/v1/scim-tokens", tag = "provisioning", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ScimTokenView>)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<ScimTokenView, _>(&page, state.identity.admin_scim_tokens(&admin).await, |view| view.id.clone())
}

/// A new SCIM token for the tenant's directory (needs `provisioning.manage` and what the token may do:
/// `directory.read`, `accounts.manage`, `groups.manage`).
#[utoipa::path(post, path = "/v1/scim-tokens", tag = "provisioning", params(TenantHeader), request_body = NewScimToken,
    responses((status = 201, body = ScimTokenCreated)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewScimToken>,
) -> Answer<Response> {
    let created = new_token(&state, &instance, &admin, &body.name).await?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Revokes a SCIM token (needs `provisioning.manage`).
#[utoipa::path(delete, path = "/v1/scim-tokens/{id}", tag = "provisioning", params(TenantHeader),
    responses((status = 204)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(token): Path<String>,
) -> Response {
    let result = async { state.identity.admin_remove_scim_token(&admin, id(&token, "the SCIM token")?).await }.await;
    respond(result, no_content)
}
