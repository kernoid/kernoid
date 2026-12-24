// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service accounts of the tenant administered and their secrets (KPR 0023, 5). A secret is shown once, when it is
//! added; kernoid keeps only its hash. Deactivating a service account and giving it project roles are an account's.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    role::Admin,
    service::{ServiceAccountInfo, ServiceSecretInfo},
    version::Versioned,
};
use kernoid_config::Secret;
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, id, listed, no_content, part, respond, show,
    tenant::TenantHeader,
};
use crate::{AppState, Problem, errors::Answer, graphql::DateTime, idempotency::once};

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ServiceAccount")]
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
#[serde(deny_unknown_fields)]
pub(crate) struct NewServiceAccount {
    name: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ServiceSecret")]
pub(crate) struct ServiceSecretView {
    pub(crate) id: String,
    created_at: DateTime,
    expires_at: Option<DateTime>,
    last_used_at: Option<DateTime>,
}

impl From<ServiceSecretInfo> for ServiceSecretView {
    fn from(info: ServiceSecretInfo) -> Self {
        Self {
            id: info.id.to_string(),
            created_at: info.created_at.into(),
            expires_at: info.expires_at.map(Into::into),
            last_used_at: info.last_used_at.map(Into::into),
        }
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewServiceSecret {
    /// When the secret stops working; without, it works until it is removed. An account with an instance role needs one,
    /// at most a year ahead.
    pub(crate) expires_at: Option<jiff::Timestamp>,
    /// The secret, chosen by the caller instead of made by kernoid: `kss1.` and 32 random bytes in base64url. The answer
    /// does not show it.
    #[schema(value_type = Option<String>)]
    pub(crate) secret: Option<Secret>,
}

#[derive(Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ServiceSecretCreated")]
pub(crate) struct ServiceSecretCreated {
    #[serde(flatten)]
    #[graphql(flatten)]
    info: ServiceSecretView,
    /// The service account's id: the `client_id` of the client credentials grant.
    client_id: String,
    /// The secret kernoid made – shown this once; the `client_secret` of the client credentials grant. Null if the
    /// caller chose it; left out where the answer to a repeated request is told again.
    secret: Option<String>,
}

/// Adds a secret to a service account, for either API.
pub(crate) async fn new_secret(
    state: &AppState,
    admin: &Admin,
    account: uuid::Uuid,
    new: NewServiceSecret,
) -> Answer<ServiceSecretCreated> {
    let identity = &state.identity;
    let (secret, value) = match new.secret {
        Some(chosen) => {
            let id = identity.admin_add_chosen_service_secret(admin, account, chosen.expose(), new.expires_at).await?;
            (id, None)
        }
        None => {
            let (id, made) = identity.admin_add_service_secret(admin, account, new.expires_at).await?;
            (id, Some(once(made)))
        }
    };
    let list = state.identity.admin_service_secrets(admin, account).await?;
    let info = list.into_iter().find(|info| info.id == secret);
    let info = info.ok_or(kernoid_accounts::IdentityError::NotFound("the secret"))?.into();
    Ok(ServiceSecretCreated { info, client_id: account.to_string(), secret: value })
}

/// The tenant's service accounts (needs `directory.read`).
#[utoipa::path(get, path = "/v1/service-accounts", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ServiceAccountView>)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<ServiceAccountView, _>(state.identity.admin_service_accounts(&admin, &page).await)
}

/// One service account (needs `directory.read`). Its other sides – addresses, project roles, deactivation – are those of
/// an account.
#[utoipa::path(get, path = "/v1/service-accounts/{id}", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = ServiceAccountView), (status = 404, body = Problem)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = id(&account, "the service account")?;
    let load = state.identity.admin_service_account(&admin, account);
    show::<ServiceAccountView, _, _>(&state, &admin, Versioned::account(account), StatusCode::OK, load).await
}

/// Deletes a service account for good, with its secrets and roles (needs `accounts.manage` and every permission it
/// holds). Like any account it has to be deactivated first.
#[utoipa::path(delete, path = "/v1/service-accounts/{id}", tag = "accounts", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, description = "still active, or held", body = Problem),
        (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = id(&account, "the service account")?;
    let state = known.on(&state, &admin, Versioned::account(account));
    crate::removal::admin_remove_account(&state, &admin, account, true).await?;
    Ok(no_content(()))
}

/// Creates a service account: software acting on its own, with project roles and secrets (needs `accounts.manage`).
#[utoipa::path(post, path = "/v1/service-accounts", tag = "accounts", params(TenantHeader),
    request_body = NewServiceAccount, responses((status = 201, body = ServiceAccountView), (status = 400, body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewServiceAccount>,
) -> Answer<Response> {
    let account = state.identity.admin_add_service(&admin, &body.name).await?;
    let maker = admin.reading();
    let load = state.identity.admin_service_account(&maker, account);
    show::<ServiceAccountView, _, _>(&state, &admin, Versioned::account(account), StatusCode::CREATED, load).await
}

/// A service account's secrets – never the secrets themselves (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/service-accounts/{id}/secrets", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ServiceSecretView>), (status = 404, body = Problem)))]
pub(crate) async fn secrets(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_service_secrets(&admin, id(&account, "the service account")?).await };
    part::<ServiceSecretView, _>(&page, result.await, |view| view.id.clone())
}

/// Adds a secret to a service account, at most five at a time (needs `accounts.manage`): one kernoid makes – the answer
/// holds it, this once – or one the caller chose.
#[utoipa::path(post, path = "/v1/service-accounts/{id}/secrets", tag = "accounts", params(TenantHeader),
    request_body = NewServiceSecret,
    responses((status = 201, body = ServiceSecretCreated), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 409, description = "the secret chosen is in use", body = Problem)))]
pub(crate) async fn add_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
    Json(body): Json<NewServiceSecret>,
) -> Answer<Response> {
    let created = new_secret(&state, &admin, id(&account, "the service account")?, body).await?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// Removes a secret of a service account (needs `accounts.manage`). Administration tokens it got end at once, tokens for
/// projects when they expire.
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
