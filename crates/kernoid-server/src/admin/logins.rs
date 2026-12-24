// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts, logins and services administered (KPR 0003): external accounts, usernames, contact addresses, the
//! services an account uses, and the tenant's rules for logins, registration and services.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    login::LoginNames,
    services::{Assign, Service, ServicePolicy, ServiceState},
    tenant::{LoginPolicy, LoginPolicyUpdate},
    version::Versioned,
};
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, accounts, id, no_content, part, respond, show,
    tenant::{TenantHeader, domain_at},
};
use crate::{AppState, Problem, errors::Answer};
use kernoid_accounts::AtMember;

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "AccountService")]
pub(crate) struct ServiceView {
    /// `mail`, `calendars` or `files`.
    pub(crate) service: String,
    /// `on`, or `requested` – waiting for an administrator.
    state: String,
}

impl From<(Service, ServiceState)> for ServiceView {
    fn from((service, state): (Service, ServiceState)) -> Self {
        Self { service: service.as_str().into(), state: state.as_str().into() }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewExternalAccount {
    display_name: String,
    /// A contact address of any domain; the person confirms it at their next login with it.
    email: Option<String>,
    /// Where the tenant uses usernames.
    username: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct UsernameView {
    /// Null: it has none.
    username: Option<String>,
}

impl From<LoginNames> for UsernameView {
    fn from(names: LoginNames) -> Self {
        Self { username: names.username }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ContactAddress")]
pub(crate) struct ContactView {
    /// Null: it has none.
    email: Option<String>,
    /// The person proved it, or an administrator vouched for it: it may log in and get a link for a new password.
    verified: bool,
}

impl From<LoginNames> for ContactView {
    fn from(names: LoginNames) -> Self {
        Self { email: names.email, verified: names.email_verified }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UsernameChange {
    /// Null removes it.
    username: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactChange {
    /// Any domain; null removes it.
    email: Option<String>,
    /// Verified addresses log in and are unique in the instance.
    #[serde(default)]
    verified: bool,
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "LoginPolicy")]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginPolicyView {
    /// Accounts may have usernames to log in with.
    usernames: bool,
    /// A verified contact address logs in as well.
    email_login: bool,
    /// Accounts may set a new password through their confirmed contact address; left out of a change, it stays.
    password_reset: Option<bool>,
}

impl From<LoginPolicy> for LoginPolicyView {
    fn from(policy: LoginPolicy) -> Self {
        Self {
            usernames: policy.usernames,
            email_login: policy.email_login,
            password_reset: Some(policy.password_reset),
        }
    }
}

impl LoginPolicyView {
    /// Sets the policy, for either API.
    pub(crate) async fn set(
        state: &AppState,
        admin: &kernoid_accounts::role::Admin,
        (usernames, email_login, password_reset): (bool, bool, Option<bool>),
    ) -> Answer<()> {
        let change = LoginPolicyUpdate { usernames: Some(usernames), email_login: Some(email_login), password_reset };
        Ok(state.identity.admin_change_login_policy(admin, change).await?)
    }
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TenantRegistration")]
#[serde(deny_unknown_fields)]
pub(crate) struct RegistrationView {
    pub allowed: bool,
    /// Verified domains of the tenant on which new accounts may take an address – a mailbox.
    pub domains: Vec<String>,
}

impl From<(bool, Vec<String>)> for RegistrationView {
    fn from((allowed, domains): (bool, Vec<String>)) -> Self {
        Self { allowed, domains }
    }
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ServicePolicy")]
#[serde(deny_unknown_fields)]
pub(crate) struct ServicePolicyView {
    /// `mail`, `calendars` or `files`; ignored in a request.
    #[serde(default)]
    pub(crate) service: String,
    /// Who gets it when an account is created: `none`, `native` or `all`; for `calendars` also `with_mail`, the
    /// default: whoever gets `mail`, together with it.
    assign: String,
    /// New accounts get it only as requested, until an administrator grants it. Not with `with_mail`.
    approval: bool,
}

impl From<(Service, ServicePolicy)> for ServicePolicyView {
    fn from((service, rule): (Service, ServicePolicy)) -> Self {
        Self { service: service.as_str().into(), assign: rule.assign.as_str().into(), approval: rule.approval }
    }
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegistrationTenant {
    /// Where people without an address of a tenant register; null: nowhere.
    tenant: Option<String>,
}

impl From<Option<uuid::Uuid>> for RegistrationTenant {
    fn from(tenant: Option<uuid::Uuid>) -> Self {
        Self { tenant: tenant.map(|tenant| tenant.to_string()) }
    }
}

/// Creates an account without an address of the tenant: for logins only – and files, if granted (needs
/// `accounts.manage`).
#[utoipa::path(post, path = "/v1/external-accounts", tag = "accounts", params(TenantHeader),
    request_body = NewExternalAccount, responses((status = 201, body = accounts::AccountDetails), (status = 409, body = Problem)))]
pub(crate) async fn add_external(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewExternalAccount>,
) -> Answer<Response> {
    let account = state
        .identity
        .admin_add_external_account(&admin, &body.display_name, body.email.as_deref(), body.username.as_deref())
        .await?;
    accounts::made(&state, &admin, account).await
}

/// The services of an account (needs `directory.read`).
#[utoipa::path(get, path = "/v1/accounts/{id}/services", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ServiceView>), (status = 404, body = Problem)))]
pub(crate) async fn list_services(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_services(&admin, id(&account, "the account")?).await }.await;
    part::<ServiceView, _>(&page, result, |view| view.service.clone())
}

/// Grants a service – also one an account requested (needs `accounts.manage`); `mail` only to an account with an
/// address of the tenant, and with it `calendars` while the tenant has no rule of its own for them.
#[utoipa::path(put, path = "/v1/accounts/{id}/services/{service}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn grant_service(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, service)): Path<(String, String)>,
) -> Response {
    if let Ok(service) = Service::parse(&service)
        && !crate::services::runs(state.services, service)
    {
        return crate::faults::service_off(service.as_str());
    }
    let result = async {
        let service = Service::parse(&service)?;
        state.identity.admin_grant_service(&admin, id(&account, "the account")?, service).await
    }
    .await;
    respond(result, no_content)
}

/// Takes a service away (needs `accounts.manage`) – `mail` with its `calendars` while the tenant has no rule of its own
/// for them; what it kept stays until the account is removed.
#[utoipa::path(delete, path = "/v1/accounts/{id}/services/{service}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn revoke_service(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, service)): Path<(String, String)>,
) -> Response {
    let result = async {
        let service = Service::parse(&service)?;
        state.identity.admin_revoke_service(&admin, id(&account, "the account")?, service).await
    }
    .await;
    respond(result, no_content)
}

/// An account's username (needs `accounts.manage`, as setting it does).
#[utoipa::path(get, path = "/v1/accounts/{id}/username", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = UsernameView), (status = 404, body = Problem)))]
pub(crate) async fn username(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = id(&account, "the account")?;
    let load = state.identity.admin_login_names(&admin, account);
    show::<UsernameView, _, _>(&state, &admin, Versioned::username(account), StatusCode::OK, load).await
}

/// An account's contact address and whether it is confirmed (needs `accounts.manage`, as setting it does).
#[utoipa::path(get, path = "/v1/accounts/{id}/contact", tag = "accounts", params(TenantHeader),
    responses((status = 200, body = ContactView), (status = 404, body = Problem)))]
pub(crate) async fn contact(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = id(&account, "the account")?;
    let load = state.identity.admin_login_names(&admin, account);
    show::<ContactView, _, _>(&state, &admin, Versioned::contact(account), StatusCode::OK, load).await
}

/// Gives an account a username, or takes it away (needs `accounts.manage`; the tenant must use usernames).
#[utoipa::path(put, path = "/v1/accounts/{id}/username", tag = "accounts", params(TenantHeader, IfMatchHeader),
    request_body = UsernameChange, responses((status = 204), (status = 400, body = Problem), (status = 409, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_username(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
    Json(body): Json<UsernameChange>,
) -> Response {
    let result = async {
        let account = id(&account, "the account")?;
        let state = known.on(&state, &admin, Versioned::username(account));
        state.identity.admin_set_username(&admin, account, body.username.as_deref()).await
    }
    .await;
    respond(result, no_content)
}

/// Sets an account's contact address (needs `accounts.manage`).
#[utoipa::path(put, path = "/v1/accounts/{id}/contact", tag = "accounts", params(TenantHeader, IfMatchHeader),
    request_body = ContactChange, responses((status = 204), (status = 409, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_contact(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
    Json(body): Json<ContactChange>,
) -> Response {
    let result = async {
        let account = id(&account, "the account")?;
        let state = known.on(&state, &admin, Versioned::contact(account));
        state.identity.admin_set_contact_email(&admin, account, body.email.as_deref(), body.verified).await
    }
    .await;
    respond(result, no_content)
}

/// How the tenant's accounts log in (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/login-policy", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = LoginPolicyView)))]
pub(crate) async fn login_policy(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let thing = Versioned::login_policy(admin.tenant());
    show::<LoginPolicyView, _, _>(&state, &admin, thing, StatusCode::OK, state.identity.admin_login_policy(&admin))
        .await
}

/// Sets how the tenant's accounts log in (needs `policies.manage`).
#[utoipa::path(put, path = "/v1/tenant/login-policy", tag = "tenant", params(TenantHeader, IfMatchHeader),
    request_body = LoginPolicyView, responses((status = 204), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_login_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<LoginPolicyView>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::login_policy(admin.tenant()));
    match LoginPolicyView::set(&state, &admin, (body.usernames, body.email_login, body.password_reset)).await {
        Ok(()) => no_content(()),
        Err(failure) => failure.into_response(),
    }
}

/// Whether people may register with the tenant, and on which domains (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/registration", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = RegistrationView)))]
pub(crate) async fn registration(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let thing = Versioned::registration(admin.tenant());
    show::<RegistrationView, _, _>(&state, &admin, thing, StatusCode::OK, state.identity.admin_registration(&admin))
        .await
}

/// Opens or closes registration, and names the domains new accounts may take an address on (needs
/// `policies.manage`).
#[utoipa::path(put, path = "/v1/tenant/registration", tag = "tenant", params(TenantHeader, IfMatchHeader),
    request_body = RegistrationView, responses((status = 204), (status = 400, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_registration(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<RegistrationView>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::registration(admin.tenant()));
    let result = async {
        let domains = body
            .domains
            .iter()
            .enumerate()
            .map(|(position, domain)| domain_at(domain, format!("domains/{position}")))
            .collect::<Result<Vec<_>, _>>()?;
        let set = state.identity.admin_set_registration(&admin, body.allowed, &domains).await;
        set.map_err(|error| error.positioned("domains", &domains))
    }
    .await;
    respond(result, no_content)
}

/// The tenant's rules for each service (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/service-policies", tag = "tenant", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ServicePolicyView>)))]
pub(crate) async fn service_policies(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<ServicePolicyView, _>(&page, state.identity.admin_service_policies(&admin).await, |view| {
        view.service.clone()
    })
}

/// The tenant's rule for one service (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/service-policies/{service}", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = ServicePolicyView), (status = 400, body = Problem)))]
pub(crate) async fn service_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(service): Path<String>,
) -> Answer<Response> {
    let service = Service::parse(&service)?;
    let load = state.identity.admin_service_policy(&admin, service);
    let thing = Versioned::service_policy(admin.tenant(), service);
    show::<ServicePolicyView, _, _>(&state, &admin, thing, StatusCode::OK, load).await
}

/// Sets who gets a service when an account is created, and whether it needs approval (needs `policies.manage`). A rule for
/// `calendars` other than `with_mail` makes them a service apart: from then on `mail` is granted and revoked without them.
#[utoipa::path(put, path = "/v1/tenant/service-policies/{service}", tag = "tenant", params(TenantHeader, IfMatchHeader),
    request_body = ServicePolicyView, responses((status = 204), (status = 400, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_service_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(service): Path<String>,
    Json(body): Json<ServicePolicyView>,
) -> Response {
    let result = async {
        let service = Service::parse(&service)?;
        let state = known.on(&state, &admin, Versioned::service_policy(admin.tenant(), service));
        let rule = ServicePolicy { assign: Assign::parse(&body.assign)?, approval: body.approval };
        state.identity.admin_set_service_policy(&admin, service, rule).await
    }
    .await;
    respond(result, no_content)
}

/// The tenant where people without an address of a tenant register; null: nowhere (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/registration-tenant", tag = "instance",
    responses((status = 200, body = RegistrationTenant)))]
pub(crate) async fn registration_tenant(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
) -> Answer<Response> {
    let thing = Versioned::registration_tenant(admin.instance());
    show::<RegistrationTenant, _, _>(
        &state,
        &admin,
        thing,
        StatusCode::OK,
        state.identity.admin_registration_tenant(&admin),
    )
    .await
}

/// Names the tenant where people without an address of a tenant register (needs `instance.manage`).
#[utoipa::path(put, path = "/v1/instance/registration-tenant", tag = "instance", params(IfMatchHeader), request_body = RegistrationTenant,
    responses((status = 204), (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_registration_tenant(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<RegistrationTenant>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::registration_tenant(admin.instance()));
    let result = async {
        let tenant = body.tenant.as_deref().map(|tenant| id(tenant, "the tenant")).transpose().at("tenant")?;
        state.identity.admin_set_registration_tenant(&admin, tenant).await
    }
    .await;
    respond(result, no_content)
}
