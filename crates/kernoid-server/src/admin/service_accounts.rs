// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service accounts of the tenant administered and their secrets (RFC 0003, 9). A secret is shown once, when it is
//! added; kernoid keeps only its hash. Deactivating a service account and giving it project roles are an account's.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use kernoid_identity::service::{ServiceAccountInfo, ServiceSecretInfo};
use serde::{Deserialize, Serialize};

use super::{AdminSession, created, id, no_content, respond, tenant::TenantHeader};
use crate::{AppState, Problem};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ServiceAccountView {
    id: String,
    name: String,
    active: bool,
}

impl From<ServiceAccountInfo> for ServiceAccountView {
    fn from(info: ServiceAccountInfo) -> Self {
        Self { id: info.id.to_string(), name: info.display_name, active: info.active }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct NewServiceAccount {
    name: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ServiceSecretView {
    id: String,
    created_at: Timestamp,
    expires_at: Option<Timestamp>,
    last_used_at: Option<Timestamp>,
}

impl From<ServiceSecretInfo> for ServiceSecretView {
    fn from(info: ServiceSecretInfo) -> Self {
        Self {
            id: info.id.to_string(),
            created_at: info.created_at,
            expires_at: info.expires_at,
            last_used_at: info.last_used_at,
        }
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub(crate) struct NewServiceSecret {
    /// When the secret stops working; without, it works until it is removed.
    expires_at: Option<Timestamp>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ServiceSecretCreated {
    id: String,
    /// The service account's id: the `client_id` of the client credentials grant.
    client_id: String,
    /// The secret – shown this once; the `client_secret` of the client credentials grant.
    secret: String,
}

/// The tenant's service accounts (needs `directory.read`).
#[utoipa::path(get, path = "/v1/service-accounts", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = [ServiceAccountView])))]
pub(crate) async fn list(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Response {
    respond(state.identity.admin_service_accounts(&admin).await, |list| {
        Json(list.into_iter().map(ServiceAccountView::from).collect::<Vec<_>>()).into_response()
    })
}

/// Creates a service account: software acting on its own, with project roles and secrets (needs `accounts.manage`).
#[utoipa::path(post, path = "/v1/service-accounts", tag = "accounts", params(TenantHeader),
    request_body = NewServiceAccount, responses((status = 201, body = super::Created), (status = 400, body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewServiceAccount>,
) -> Response {
    respond(state.identity.admin_add_service(&admin, &body.name).await, created)
}

/// A service account's secrets – never the secrets themselves (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/service-accounts/{id}/secrets", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = [ServiceSecretView]), (status = 404, body = Problem)))]
pub(crate) async fn secrets(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_service_secrets(&admin, id(&account, "the service account")?).await };
    respond(result.await, |list| {
        Json(list.into_iter().map(ServiceSecretView::from).collect::<Vec<_>>()).into_response()
    })
}

/// Adds a secret to a service account, at most five at a time; the answer holds it, this once (needs
/// `accounts.manage`).
#[utoipa::path(post, path = "/v1/service-accounts/{id}/secrets", tag = "accounts", params(TenantHeader),
    request_body = NewServiceSecret,
    responses((status = 201, body = ServiceSecretCreated), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn add_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
    Json(body): Json<NewServiceSecret>,
) -> Response {
    let result = async {
        let account = id(&account, "the service account")?;
        let (secret_id, secret) = state.identity.admin_add_service_secret(&admin, account, body.expires_at).await?;
        Ok(ServiceSecretCreated { id: secret_id.to_string(), client_id: account.to_string(), secret })
    };
    respond(result.await, |created| (StatusCode::CREATED, Json(created)).into_response())
}

/// Removes a secret of a service account; tokens it got stay valid until they expire (needs `accounts.manage`).
#[utoipa::path(delete, path = "/v1/service-accounts/{id}/secrets/{secret}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn remove_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, secret)): Path<(String, String)>,
) -> Response {
    let result = async {
        let account = id(&account, "the service account")?;
        state.identity.admin_remove_service_secret(&admin, account, id(&secret, "the secret")?).await
    };
    respond(result.await, no_content)
}
