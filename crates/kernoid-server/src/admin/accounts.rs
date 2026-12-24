// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts of the tenant administered: create, change, aliases, passwords, second factors, sessions. Setting a
//! password, resetting second factors, deactivating and ending sessions need every permission the account holds.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    Address, IdentityError,
    account::{AccountInfo, AccountUpdate},
    role::Admin,
    session::SessionSummary,
    version::Versioned,
};
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, changed, id, listed, no_content, part, respond,
    show, tenant::TenantHeader,
};
use crate::{AppState, CurrentInstance, Problem, errors::Answer, graphql::DateTime};
use kernoid_accounts::AtMember;

pub(crate) fn address(value: &str) -> Result<Address, IdentityError> {
    Address::parse(value).map_err(|error| IdentityError::Refused(error.to_string()).at("address"))
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "AccountDetails")]
pub(crate) struct AccountDetails {
    id: String,
    tenant: String,
    /// The login name: the primary address, else the username, else the contact address.
    address: String,
    display_name: String,
    active: bool,
    /// A shared mailbox (KPR 0002, 12.1): nobody logs in as it.
    shared: bool,
    /// Has an address of the tenant (KPR 0003, 1); only such an account can have mail.
    native: bool,
    /// A drive (KPR 0005, 12): a file store of the tenant; nobody logs in as it.
    drive: bool,
    /// A service account (KPR 0023, 5): logs in only with its secrets.
    service: bool,
}

impl From<AccountInfo> for AccountDetails {
    fn from(account: AccountInfo) -> Self {
        Self {
            id: account.id.to_string(),
            tenant: account.tenant.to_string(),
            address: account.address,
            display_name: account.display_name,
            active: account.active,
            shared: account.shared,
            drive: account.drive,
            service: account.service,
            native: account.native,
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewAccount {
    /// The login name; on a verified domain of the tenant.
    address: String,
    display_name: String,
    /// An initial password; without one, the account cannot log in with a password yet.
    password: Option<String>,
}

#[derive(Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountChange {
    display_name: Option<String>,
    /// An alias of the account that becomes its login name; the former one stays as an alias.
    primary_address: Option<String>,
    /// `false` deactivates the account and ends its sessions.
    active: Option<bool>,
    /// A new password; it ends the account's sessions.
    password: Option<String>,
}

impl AccountChange {
    fn update(self) -> Result<AccountUpdate, IdentityError> {
        Ok(AccountUpdate {
            display_name: self.display_name,
            primary_address: self.primary_address.as_deref().map(address).transpose()?,
            active: self.active,
            password: self.password,
            ..AccountUpdate::default()
        })
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewPassword {
    password: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "SessionSummary")]
pub(crate) struct SessionSummaryView {
    pub(crate) id: String,
    checks: Vec<String>,
    created_at: DateTime,
    expires_at: DateTime,
    client_address: Option<String>,
    user_agent: Option<String>,
}

impl From<SessionSummary> for SessionSummaryView {
    fn from(session: SessionSummary) -> Self {
        Self {
            id: session.id.to_string(),
            checks: session.checks,
            created_at: session.created_at.into(),
            expires_at: session.expires_at.into(),
            client_address: session.client_address,
            user_agent: session.user_agent,
        }
    }
}

/// The tenant's accounts (needs `directory.read`).
#[utoipa::path(get, path = "/v1/accounts", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<AccountDetails>)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<AccountDetails, _>(state.identity.admin_accounts(&admin, &page).await)
}

/// The account just made, for its maker.
pub(crate) async fn made(state: &AppState, admin: &Admin, account: uuid::Uuid) -> Answer<Response> {
    let maker = admin.reading();
    let load = state.identity.admin_account(&maker, account);
    show::<AccountDetails, _, _>(state, admin, Versioned::account(account), StatusCode::CREATED, load).await
}

/// Creates an account (needs `accounts.manage`).
#[utoipa::path(post, path = "/v1/accounts", tag = "accounts", params(TenantHeader), request_body = NewAccount,
    responses((status = 201, body = AccountDetails), (status = 409, description = "the address is taken", body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewAccount>,
) -> Answer<Response> {
    let address = address(&body.address)?;
    let account =
        state.identity.admin_add_account(&admin, &address, &body.display_name, body.password.as_deref()).await?;
    made(&state, &admin, account).await
}

/// One account (needs `directory.read`).
#[utoipa::path(get, path = "/v1/accounts/{id}", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = AccountDetails), (status = 404, body = Problem)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = id(&account, "the account")?;
    let load = state.identity.admin_account(&admin, account);
    show::<AccountDetails, _, _>(&state, &admin, Versioned::account(account), StatusCode::OK, load).await
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "AccountAddress")]
pub(crate) struct AddressView {
    address: String,
    /// The primary address – the login name; the others are aliases.
    primary: bool,
}

impl AddressView {
    pub(crate) fn key(&self) -> String {
        format!("{}{}", u8::from(!self.primary), self.address)
    }
}

impl From<(String, bool)> for AddressView {
    fn from((address, primary): (String, bool)) -> Self {
        Self { address, primary }
    }
}

/// An account's addresses: the primary one first, then its aliases (needs `directory.read`).
#[utoipa::path(get, path = "/v1/accounts/{id}/addresses", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<AddressView>), (status = 404, body = Problem)))]
pub(crate) async fn addresses(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_account_addresses(&admin, id(&account, "the account")?).await }.await;
    part::<AddressView, _>(&page, result, AddressView::key)
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "RecoveryCopy")]
pub(crate) struct RecoveryCopyView {
    /// The account's key in use.
    fingerprint: String,
    /// Its secret key, encrypted to the tenant's recovery key: an OpenPGP message, base64.
    protected: String,
}

/// The copy of an account's key for the tenant's recovery key (KPR 0006, 8.2) – an administrator's app decrypts it with
/// the recovery key's secret, which never reaches kernoid (needs `accounts.manage` and every permission the account
/// holds).
#[utoipa::path(get, path = "/v1/accounts/{id}/e2e-recovery-copy", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = RecoveryCopyView), (status = 404, description = "no such account, or no copy", body = Problem)))]
pub(crate) async fn recovery_copy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_recovery_copy(&admin, id(&account, "the account")?).await }.await;
    respond(result, |(fingerprint, protected)| {
        let protected = kernoid_codec::base64::STANDARD.encode(protected);
        Json(RecoveryCopyView { fingerprint, protected }).into_response()
    })
}

/// Changes an account – all of it or nothing: display name, login name, active state, password (needs
/// `accounts.manage`; for the last three also every permission the account holds).
#[utoipa::path(patch, path = "/v1/accounts/{id}", tag = "accounts", params(TenantHeader, IfMatchHeader),
    request_body = AccountChange, responses((status = 200, body = AccountDetails),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 403, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
    Json(body): Json<AccountChange>,
) -> Answer<Response> {
    let account = id(&account, "the account")?;
    let state = known.on(&state, &admin, Versioned::account(account));
    state.identity.admin_update_account(&admin, account, &body.update()?).await?;
    let load = state.identity.admin_account(&admin, account);
    changed::<AccountDetails, _, _>(&state, &admin, Versioned::account(account), load).await
}

/// Deletes an account for good (needs `accounts.manage` and every permission the account holds): only a deactivated one,
/// nobody their own, and not while a hold keeps something of it. Its addresses and names are free at once; what it kept
/// is erased right after, which `/v1/privacy/requests` shows.
#[utoipa::path(delete, path = "/v1/accounts/{id}", tag = "accounts", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, description = "still active, or held", body = Problem),
        (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = id(&account, "the account")?;
    let state = known.on(&state, &admin, Versioned::account(account));
    crate::removal::admin_remove_account(&state, &admin, account, false).await?;
    Ok(no_content(()))
}

/// Adds an alias on a verified domain of the tenant (needs `accounts.manage` and every permission the account holds).
#[utoipa::path(put, path = "/v1/accounts/{id}/aliases/{address}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 409, description = "the address is taken", body = Problem)))]
pub(crate) async fn add_alias(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, alias)): Path<(String, String)>,
) -> Response {
    let result =
        async { state.identity.admin_add_alias(&admin, id(&account, "the account")?, &address(&alias)?).await }.await;
    respond(result, no_content)
}

/// Removes an alias; the login name cannot be removed (needs `accounts.manage` and every permission the account holds).
#[utoipa::path(delete, path = "/v1/accounts/{id}/aliases/{address}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn remove_alias(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, alias)): Path<(String, String)>,
) -> Response {
    let result =
        async { state.identity.admin_remove_alias(&admin, id(&account, "the account")?, &address(&alias)?).await }
            .await;
    respond(result, no_content)
}

/// Sets an account's password and ends its sessions (needs `accounts.manage` and every permission the account
/// holds).
#[utoipa::path(put, path = "/v1/accounts/{id}/password", tag = "accounts", params(TenantHeader),
    request_body = NewPassword, responses((status = 204), (status = 403, body = Problem)))]
pub(crate) async fn set_password(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
    Json(body): Json<NewPassword>,
) -> Response {
    let result = async {
        let change = AccountUpdate { password: Some(body.password), ..AccountUpdate::default() };
        state.identity.admin_update_account(&admin, id(&account, "the account")?, &change).await
    }
    .await;
    respond(result, no_content)
}

/// Sends the account a one-time link to set its password, good for 24 hours, to its confirmed contact address (needs
/// `accounts.manage` and every permission the account holds). An earlier one ends; the password stays until then.
#[utoipa::path(post, path = "/v1/accounts/{id}/password-link", tag = "accounts", params(TenantHeader), responses(
    (status = 202, description = "the link is on its way"),
    (status = 400, description = "no confirmed contact address, or this kernoid sends no mail", body = Problem),
    (status = 403, body = Problem),
))]
pub(crate) async fn send_password_link(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<StatusCode> {
    crate::password_link::issue(&state, &instance, &admin, id(&account, "the account")?).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Removes all TOTP, passkeys and recovery codes of an account (needs `accounts.manage` and every permission the
/// account holds).
#[utoipa::path(delete, path = "/v1/accounts/{id}/second-factors", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 403, body = Problem)))]
pub(crate) async fn reset_second_factors(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_reset_second_factors(&admin, id(&account, "the account")?).await }.await;
    respond(result, no_content)
}

/// The account's valid sessions (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/accounts/{id}/sessions", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<SessionSummaryView>)))]
pub(crate) async fn sessions(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_account_sessions(&admin, id(&account, "the account")?).await }.await;
    part::<SessionSummaryView, _>(&page, result, |view| view.id.clone())
}

/// Ends one session of the account (needs `accounts.manage` and every permission the account holds).
#[utoipa::path(delete, path = "/v1/accounts/{id}/sessions/{session}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn terminate_session(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, session)): Path<(String, String)>,
) -> Response {
    let result = async {
        let (account, session) = (id(&account, "the account")?, id(&session, "the session").at("session")?);
        state.identity.admin_terminate_session(&admin, account, session).await
    }
    .await;
    respond(result, no_content)
}
