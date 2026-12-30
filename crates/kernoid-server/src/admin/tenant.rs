// SPDX-License-Identifier: AGPL-3.0-or-later
//! The tenant administered: name, policy, modules, mail domains and the caller's permissions.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    CHALLENGE_LABEL, DomainName, IdentityError, TenantUpdate,
    admin::TenantDomainInfo,
    admin::TenantPolicy,
    role::Admin,
    tenant::{E2ePolicy, E2eRule},
    version::Versioned,
};
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, changed, no_content, part, respond, show,
};
use crate::{
    AppState, Problem,
    errors::{Answer, Code, Failure},
    etag,
};

pub(crate) fn domain(value: &str) -> Result<DomainName, IdentityError> {
    domain_at(value, "domain")
}

/// A domain the request gives as another member.
pub(crate) fn domain_at(value: &str, member: impl Into<String>) -> Result<DomainName, IdentityError> {
    DomainName::parse(value).map_err(|error| IdentityError::Refused(error.to_string()).at(member))
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TenantDomain")]
pub(crate) struct DomainView {
    domain: String,
    verified: bool,
    /// The TXT record that proves it – also once verified, for whoever keeps the zone.
    record: DnsRecord,
}

impl DomainView {
    pub(crate) fn key(&self) -> String {
        self.domain.clone()
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "DnsRecord")]
pub(crate) struct DnsRecord {
    /// E.g. `_kernoid-challenge.firma.de`.
    name: String,
    /// Always `TXT`.
    kind: &'static str,
    value: String,
}

fn record(domain: &str, token: &str) -> DnsRecord {
    DnsRecord {
        name: format!("{CHALLENGE_LABEL}.{domain}"),
        kind: "TXT",
        value: format!("kernoid-verification={token}"),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Tenant")]
pub(crate) struct TenantView {
    id: String,
    instance: String,
    name: String,
    active: bool,
    /// Logins to applications need a second factor, and so does administration.
    mfa_required: bool,
    /// Days an account without a second factor may still log in without one, after the requirement (or the account)
    /// began.
    mfa_grace_days: u32,
    domains: Vec<DomainView>,
    /// The modules the tenant has switched on.
    modules: Vec<String>,
}

impl From<TenantDomainInfo> for DomainView {
    fn from(claim: TenantDomainInfo) -> Self {
        Self { record: record(&claim.domain, &claim.token), domain: claim.domain, verified: claim.verified }
    }
}

impl From<TenantPolicy> for TenantView {
    fn from(policy: TenantPolicy) -> Self {
        Self {
            id: policy.tenant.id.to_string(),
            instance: policy.tenant.instance.to_string(),
            name: policy.tenant.name,
            active: policy.tenant.active,
            mfa_required: policy.mfa_required,
            mfa_grace_days: policy.mfa_grace_days,
            domains: policy.domains.into_iter().map(DomainView::from).collect(),
            modules: policy.modules,
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[schema(as = TenantSettings)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    /// Needs `tenant.manage`.
    name: Option<String>,
    /// Needs `policies.manage`, as `mfa_grace_days` does.
    mfa_required: Option<bool>,
    /// 0 to 365.
    mfa_grace_days: Option<u32>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[schema(as = TenantPolicy)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    mfa_required: bool,
    /// 0 to 365; left out, it stays as it is.
    mfa_grace_days: Option<u32>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Switch {
    pub(crate) enabled: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewDomain {
    domain: String,
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verification {
    /// Mark it verified without asking DNS – instance administrators only (`tenants.manage`).
    #[serde(default)]
    trust: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Permissions")]
pub(crate) struct PermissionsView {
    account: String,
    /// The tenant administered.
    tenant: String,
    /// E.g. `directory.read`, `groups.manage`, `instance.read`.
    permissions: Vec<String>,
}

/// The tenant administered (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant", tag = "tenant", params(TenantHeader), responses(
    (status = 200, body = TenantView),
    (status = 403, description = "needs directory.read", body = Problem),
))]
pub(crate) async fn get(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let load = state.identity.admin_tenant(&admin);
    show::<TenantView, _, _>(&state, &admin, Versioned::tenant(admin.tenant()), StatusCode::OK, load).await
}

/// Changes the tenant – all of it or nothing: its name (needs `tenant.manage`), whether logins need a second factor
/// (needs `policies.manage`).
#[utoipa::path(patch, path = "/v1/tenant", tag = "tenant", params(TenantHeader, IfMatchHeader), request_body = Change,
    responses((status = 200, body = TenantView),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 403, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<Change>,
) -> Answer<Response> {
    let change = TenantUpdate {
        name: body.name,
        mfa_required: body.mfa_required,
        mfa_grace_days: body.mfa_grace_days,
        active: None,
    };
    let state = known.on(&state, &admin, Versioned::tenant(admin.tenant()));
    state.identity.admin_update_own_tenant(&admin, &change).await?;
    let load = state.identity.admin_tenant(&admin);
    changed::<TenantView, _, _>(&state, &admin, Versioned::tenant(admin.tenant()), load).await
}

/// Sets whether every login to an application of the tenant needs a second factor, and how long accounts without one
/// may still log in (needs `policies.manage`).
#[utoipa::path(put, path = "/v1/tenant/policy", tag = "tenant", params(TenantHeader, IfMatchHeader), request_body = Policy, responses(
    (status = 200, body = TenantView),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 403, body = Problem),
(status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(policy): Json<Policy>,
) -> Answer<Response> {
    let state = known.on(&state, &admin, Versioned::tenant(admin.tenant()));
    let change = TenantUpdate {
        mfa_required: Some(policy.mfa_required),
        mfa_grace_days: policy.mfa_grace_days,
        ..TenantUpdate::default()
    };
    state.identity.admin_update_own_tenant(&admin, &change).await?;
    let load = state.identity.admin_tenant(&admin);
    changed::<TenantView, _, _>(&state, &admin, Versioned::tenant(admin.tenant()), load).await
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TenantModule")]
pub(crate) struct ModuleView {
    name: String,
    /// Whether the tenant uses it.
    enabled: bool,
}

impl ModuleView {
    pub(crate) fn key(&self) -> String {
        self.name.clone()
    }
}

/// The modules the installation has switched on, which the tenant may use, and whether it does (needs
/// `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/modules", tag = "tenant", params(TenantHeader, PageParams), responses(
    (status = 200, body = List<ModuleView>),
    (status = 403, description = "needs directory.read", body = Problem),
))]
pub(crate) async fn modules(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<ModuleView, _>(&page, module_views(&state, &admin).await, ModuleView::key)
}

pub(crate) async fn module_views(state: &AppState, admin: &Admin) -> Result<Vec<ModuleView>, IdentityError> {
    let tenant = state.identity.admin_tenant(admin).await?;
    let on = |name: &str| tenant.modules.iter().any(|on| on == name);
    Ok(state.modules.iter().map(|name| ModuleView { name: (*name).to_owned(), enabled: on(name) }).collect())
}

/// Switches a module on or off for the tenant (needs `tenant.manage`); only a module the installation has switched
/// on can be switched on.
#[utoipa::path(put, path = "/v1/tenant/modules/{module}", tag = "tenant", params(TenantHeader), request_body = Switch,
    responses((status = 204), (status = 400, description = "no such module", body = Problem)))]
pub(crate) async fn set_module(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(module): Path<String>,
    Json(body): Json<Switch>,
) -> Response {
    respond(state.identity.admin_set_module(&admin, &module, body.enabled, &state.modules).await, no_content)
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TenantService")]
pub(crate) struct TenantServiceView {
    /// `mail`, `calendars`, `files` or `relay`.
    name: String,
    /// Whether the tenant gets it – the installation runs it and the operator did not switch it off for the tenant.
    enabled: bool,
}

impl TenantServiceView {
    pub(crate) fn key(&self) -> String {
        self.name.clone()
    }
}

/// The services the installation runs and whether the tenant gets each (needs `directory.read`; KPR 0008, 4).
#[utoipa::path(get, path = "/v1/tenant/services", tag = "tenant", params(TenantHeader, PageParams), responses(
    (status = 200, body = List<TenantServiceView>),
    (status = 403, description = "needs directory.read", body = Problem),
))]
pub(crate) async fn services(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<TenantServiceView, _>(&page, service_views(&state, &admin).await, TenantServiceView::key)
}

pub(crate) async fn service_views(state: &AppState, admin: &Admin) -> Result<Vec<TenantServiceView>, IdentityError> {
    let off = state.identity.admin_tenant_services_off(admin).await?;
    let on = |name: &str| !off.iter().any(|service| service == name);
    let names = installed(state.services).into_iter();
    Ok(names.map(|name| TenantServiceView { name: name.to_owned(), enabled: on(name) }).collect())
}

/// The services of `services` the installation runs.
pub(crate) fn installed(services: kernoid_config::Services) -> Vec<&'static str> {
    [("mail", services.mail), ("calendars", services.calendars), ("files", services.files), ("relay", services.relay)]
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect()
}

/// Whether the installation runs `service`, so that it can be switched for a tenant.
pub(crate) fn switchable(services: kernoid_config::Services, service: &str) -> Answer<()> {
    const SERVICES: [&str; 4] = ["mail", "calendars", "files", "relay"];
    match SERVICES.into_iter().find(|known| *known == service) {
        None => {
            Err(Failure::new(Code::BadRequest, format!("a service is one of {}", SERVICES.join(", "))).at("service"))
        }
        Some(known) if !installed(services).contains(&known) => Err(Failure::service_off(known)),
        Some(_) => Ok(()),
    }
}

/// Switches one of the installation's services on or off for the tenant (needs `instance.manage`: the operator
/// decides). Off, the tenant's accounts do not see it; what they keep there stays.
#[utoipa::path(put, path = "/v1/tenant/services/{service}", tag = "tenant", params(TenantHeader), request_body = Switch,
    responses((status = 204), (status = 400, description = "no such service", body = Problem),
        (status = 403, description = "needs instance.manage", body = Problem)))]
pub(crate) async fn set_service(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(service): Path<String>,
    Json(body): Json<Switch>,
) -> Response {
    if let Err(failure) = switchable(state.services, &service) {
        return failure.into_response();
    }
    respond(state.identity.admin_switch_tenant_service(&admin, &service, body.enabled).await, no_content)
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantLanguage {
    /// The language of the emails kernoid writes to accounts that chose none – `en` or `de`; null for English.
    language: Option<String>,
}

/// The language of the emails kernoid writes – invitations, notices – to the tenant's accounts that chose none (needs
/// `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/language", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = TenantLanguage)))]
pub(crate) async fn language(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let load = async { state.identity.admin_tenant_language(&admin).await.map(|language| TenantLanguage { language }) };
    let thing = Versioned::language(admin.tenant());
    show::<TenantLanguage, _, _>(&state, &admin, thing, StatusCode::OK, load).await
}

/// Sets that language: `en`, `de`, or null for English (needs `tenant.manage`).
#[utoipa::path(put, path = "/v1/tenant/language", tag = "tenant", params(TenantHeader, IfMatchHeader), request_body = TenantLanguage,
    responses((status = 204), (status = 400, description = "a language kernoid does not write", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_language(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<TenantLanguage>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::language(admin.tenant()));
    respond(state.identity.admin_set_tenant_language(&admin, body.language.as_deref()).await, no_content)
}

/// Whether accounts may use an end-to-end setting (KPR 0006, 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema, async_graphql::Enum)]
#[serde(rename_all = "lowercase")]
#[graphql(name = "EndToEndRule")]
pub(crate) enum E2eRuleView {
    Allowed,
    Required,
    Forbidden,
}

impl From<E2eRule> for E2eRuleView {
    fn from(rule: E2eRule) -> Self {
        match rule {
            E2eRule::Allowed => E2eRuleView::Allowed,
            E2eRule::Required => E2eRuleView::Required,
            E2eRule::Forbidden => E2eRuleView::Forbidden,
        }
    }
}

impl From<E2eRuleView> for E2eRule {
    fn from(rule: E2eRuleView) -> Self {
        match rule {
            E2eRuleView::Allowed => E2eRule::Allowed,
            E2eRuleView::Required => E2eRule::Required,
            E2eRuleView::Forbidden => E2eRule::Forbidden,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject)]
#[graphql(name = "EndToEndSettings", input_name = "EndToEndSettingsInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct E2ePolicyBody {
    /// Mail encrypted on arrival to the account's key.
    mail: E2eRuleView,
    /// Vaults: directories only their members can read.
    vaults: E2eRuleView,
    /// Encrypted calendars and address books.
    collections: E2eRuleView,
    /// Whether every account's secret key must be recoverable with the tenant's recovery key.
    recovery: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "RecoveryKey")]
pub(crate) struct RecoveryKeyView {
    fingerprint: String,
    /// The OpenPGP public key, base64 of its binary form.
    public_key: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "EndToEndPolicy")]
pub(crate) struct E2ePolicyView {
    #[serde(flatten)]
    #[graphql(flatten)]
    policy: E2ePolicyBody,
    recovery_key: Option<RecoveryKeyView>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryKeyBody {
    /// The OpenPGP public key an administrator's app made, base64 of its binary or armored form; its secret key stays
    /// with the administrators.
    public_key: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct Fingerprint {
    fingerprint: String,
}

pub(crate) fn base64_key(value: &str) -> Result<Vec<u8>, IdentityError> {
    kernoid_codec::base64::STANDARD
        .decode(value.trim())
        .map_err(|_| IdentityError::Refused("the public key is base64".into()).at("public_key"))
}

/// What the tenant's accounts may encrypt end to end, and its recovery key (needs `directory.read`; KPR 0006, 8).
#[utoipa::path(get, path = "/v1/tenant/e2e", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = E2ePolicyView)))]
pub(crate) async fn e2e_policy(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let thing = Versioned::e2e_policy(admin.tenant());
    show::<E2ePolicyView, _, _>(&state, &admin, thing, StatusCode::OK, state.identity.admin_e2e_policy(&admin)).await
}

impl From<(E2ePolicy, Option<(String, Vec<u8>)>)> for E2ePolicyView {
    fn from((policy, key): (E2ePolicy, Option<(String, Vec<u8>)>)) -> Self {
        Self {
            policy: E2ePolicyBody {
                mail: policy.mail.into(),
                vaults: policy.vaults.into(),
                collections: policy.collections.into(),
                recovery: policy.recovery,
            },
            recovery_key: key.map(|(fingerprint, key)| RecoveryKeyView {
                fingerprint,
                public_key: kernoid_codec::base64::STANDARD.encode(key),
            }),
        }
    }
}

impl From<E2ePolicyBody> for E2ePolicy {
    fn from(body: E2ePolicyBody) -> Self {
        Self {
            mail: body.mail.into(),
            vaults: body.vaults.into(),
            collections: body.collections.into(),
            recovery: body.recovery,
        }
    }
}

/// Sets that policy (needs `tenant.manage`). Recovery through the tenant needs its recovery key first; `forbidden`
/// does not touch what is encrypted already.
#[utoipa::path(put, path = "/v1/tenant/e2e", tag = "tenant", params(TenantHeader, IfMatchHeader), request_body = E2ePolicyBody,
    responses((status = 204), (status = 400, description = "recovery without a recovery key", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_e2e_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<E2ePolicyBody>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::e2e_policy(admin.tenant()));
    respond(state.identity.admin_set_e2e_policy(&admin, body.into()).await, no_content)
}

/// Sets the tenant's recovery key (needs `tenant.manage`; KPR 0006, 8.2).
#[utoipa::path(put, path = "/v1/tenant/e2e/recovery-key", tag = "tenant", params(TenantHeader, IfMatchHeader),
    request_body = RecoveryKeyBody,
    responses((status = 200, body = Fingerprint), (status = 400, description = "not an OpenPGP key kernoid can use", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_recovery_key(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<RecoveryKeyBody>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::e2e_policy(admin.tenant()));
    let key = match base64_key(&body.public_key) {
        Ok(key) => key,
        Err(error) => return respond(Err::<(), _>(error), no_content),
    };
    respond(state.identity.admin_set_recovery_key(&admin, &key).await, |fingerprint| {
        Json(Fingerprint { fingerprint }).into_response()
    })
}

/// The permissions of the caller for the tenant administered – for a UI to show what it may do.
#[utoipa::path(get, path = "/v1/tenant/permissions", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = PermissionsView)))]
pub(crate) async fn permissions(AdminSession(admin): AdminSession) -> Json<PermissionsView> {
    Json(PermissionsView::of(&admin))
}

impl PermissionsView {
    pub(crate) fn of(admin: &Admin) -> Self {
        Self {
            account: admin.account().to_string(),
            tenant: admin.tenant().to_string(),
            permissions: admin.permissions.iter().map(ToString::to_string).collect(),
        }
    }
}

/// Claims a mail domain (needs `domains.manage`); answers with the TXT record that proves it.
#[utoipa::path(post, path = "/v1/tenant/domains", tag = "tenant", params(TenantHeader), request_body = NewDomain,
    responses((status = 201, body = DomainView), (status = 409, description = "claimed already", body = Problem)))]
pub(crate) async fn add_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewDomain>,
) -> Answer<Response> {
    let view = claim(&state, &admin, &body.domain).await?;
    let version = state.identity.version(admin.instance(), &Versioned::domain(admin.tenant(), &view.domain)).await?;
    Ok(etag::with((StatusCode::CREATED, Json(view)).into_response(), version))
}

pub(crate) async fn claim(state: &AppState, admin: &Admin, name: &str) -> Answer<DomainView> {
    let domain = domain(name)?;
    let token = state.identity.admin_add_domain(admin, &domain).await?;
    Ok(DomainView { record: record(domain.as_str(), &token), domain: domain.to_string(), verified: false })
}

/// The tenant's mail domains (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/domains", tag = "tenant", params(TenantHeader, PageParams),
    responses((status = 200, body = List<DomainView>)))]
pub(crate) async fn domains(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    let result = state.identity.admin_tenant(&admin).await.map(|tenant| tenant.domains);
    part::<DomainView, _>(&page, result, DomainView::key)
}

/// One of the tenant's mail domains, with the TXT record that proves it (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/domains/{domain}", tag = "tenant", params(TenantHeader),
    responses((status = 200, body = DomainView), (status = 404, body = Problem)))]
pub(crate) async fn get_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Answer<Response> {
    let name = domain(&name)?;
    let load = async {
        let domains = state.identity.admin_tenant(&admin).await?.domains;
        let found = domains.into_iter().find(|claim| claim.domain == name.as_str());
        found.ok_or(IdentityError::NotFound("the domain"))
    };
    let thing = Versioned::domain(admin.tenant(), name.as_str());
    show::<DomainView, _, _>(&state, &admin, thing, StatusCode::OK, load).await
}

/// Verifies a claimed domain by its TXT record (needs `domains.manage`), or marks it verified without DNS
/// (`trust`, needs `tenants.manage`).
#[utoipa::path(post, path = "/v1/tenant/domains/{domain}/verify", tag = "tenant", params(TenantHeader, IfMatchHeader),
    request_body = Verification, responses(
    (status = 204), (status = 400, description = "the record was not found", body = Problem),
(status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn verify_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(name): Path<String>,
    body: Option<Json<Verification>>,
) -> Response {
    let trust = body.is_some_and(|Json(body)| body.trust);
    let result = async {
        let domain = domain(&name)?;
        let state = known.on(&state, &admin, Versioned::domain(admin.tenant(), domain.as_str()));
        if trust {
            return state.identity.admin_trust_domain(&admin, &domain).await;
        }
        let dns = state.dns.as_ref().ok_or_else(|| IdentityError::Verification("no DNS resolver available".into()))?;
        state.identity.admin_verify_domain(&admin, &domain, dns).await
    }
    .await;
    respond(result, no_content)
}

#[cfg(feature = "data")]
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DkimRotation {
    /// `rsa` (the default) or `ed25519`.
    #[serde(default)]
    algorithm: Option<String>,
}

#[cfg(feature = "data")]
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct DkimRotationView {
    /// The new key's selector: its record belongs at `<selector>._domainkey.<domain>`; `mail-dns` shows it.
    selector: String,
}

#[cfg(feature = "data")]
fn dkim_problem(error: crate::mail_dns::DkimFailure) -> Response {
    tracing::warn!(%error, "changing a DKIM key failed");
    match error {
        crate::mail_dns::DkimFailure::UnknownAlgorithm => {
            crate::sessions::problem(IdentityError::Refused(error.to_string()).at("algorithm"))
        }
        crate::mail_dns::DkimFailure::Failed(_) => {
            Problem::new(StatusCode::INTERNAL_SERVER_ERROR).detail("the key could not be made").into_response()
        }
    }
}

#[cfg(feature = "data")]
/// Starts a change of a verified mail domain's DKIM key (needs `domains.manage`): a new key, signing once DNS shows
/// its record; the key it replaces then stops signing. If a new key is waiting already, its selector.
#[utoipa::path(post, path = "/v1/tenant/domains/{domain}/dkim-rotate", tag = "tenant", params(TenantHeader),
    request_body = DkimRotation, responses(
    (status = 200, body = DkimRotationView),
    (status = 400, description = "this installation does not handle mail, or an unknown algorithm", body = Problem),
))]
pub(crate) async fn rotate_dkim(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
    body: Option<Json<DkimRotation>>,
) -> Response {
    let algorithm = body.and_then(|Json(body)| body.algorithm).unwrap_or_else(|| "rsa".into());
    let checked = async {
        let domain = domain(&name)?;
        state.identity.admin_mail_domain(&admin, &domain).await?;
        let Some(checker) = &state.mail_dns else { return Err(Failure::service_off("mail")) };
        Ok((checker.clone(), domain, algorithm))
    }
    .await;
    let (checker, domain, algorithm) = match checked {
        Ok(checked) => checked,
        Err(failure) => return failure.into_response(),
    };
    match checker.rotate_dkim(domain.as_str(), &algorithm).await {
        Ok(selector) => Json(DkimRotationView { selector }).into_response(),
        Err(error) => dkim_problem(error),
    }
}

/// Removes a mail domain – unless addresses use it (needs `domains.manage`).
#[utoipa::path(delete, path = "/v1/tenant/domains/{domain}", tag = "tenant", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, description = "addresses use it", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(name): Path<String>,
) -> Response {
    let result = async {
        let domain = domain(&name)?;
        let state = known.on(&state, &admin, Versioned::domain(admin.tenant(), domain.as_str()));
        state.identity.admin_remove_domain(&admin, &domain).await
    }
    .await;
    respond(result, no_content)
}

/// The `kernoid-tenant` header, for the OpenAPI description.
#[derive(utoipa::IntoParams)]
#[into_params(parameter_in = Header)]
pub(crate) struct TenantHeader {
    /// The tenant to act on – for instance administrators; the caller's own tenant if left out.
    #[param(rename = "kernoid-tenant")]
    #[allow(dead_code)]
    tenant: Option<String>,
}

#[cfg(feature = "data")]
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "RecordCheck")]
pub(crate) struct RecordCheckView {
    /// `MX`, `SPF`, `DKIM`, `DMARC` or `TLSA`.
    kind: String,
    /// The name the record belongs at.
    name: String,
    /// `MX`, `TXT` or `TLSA`.
    record_type: String,
    /// What to publish.
    expected: String,
    /// What DNS has now.
    found: Vec<String>,
    /// `ok`, `missing` or `different`.
    status: String,
}

#[cfg(feature = "data")]
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "MailDns")]
pub(crate) struct MailDnsView {
    domain: String,
    records: Vec<RecordCheckView>,
}

#[cfg(feature = "data")]
impl MailDnsView {
    pub(crate) fn key(&self) -> String {
        self.domain.clone()
    }
}

#[cfg(feature = "data")]
/// The tenant's verified domains as mail domains of kernoid: the DNS records to publish (MX, SPF, DKIM, DMARC, TLSA) and
/// whether they are published (needs `directory.read`; reads DNS, changes nothing).
#[utoipa::path(get, path = "/v1/tenant/mail-dns", tag = "tenant", params(TenantHeader, PageParams), responses(
    (status = 200, body = List<MailDnsView>),
    (status = 400, description = "this installation does not handle mail", body = Problem),
))]
pub(crate) async fn mail_dns(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<MailDnsView, _>(&page, mail_dns_views(&state, &admin).await, MailDnsView::key)
}

#[cfg(feature = "data")]
pub(crate) async fn mail_dns_views(state: &AppState, admin: &Admin) -> Answer<Vec<MailDnsView>> {
    let tenant = state.identity.admin_tenant(admin).await?;
    let Some(checker) = &state.mail_dns else { return Err(Failure::service_off("mail")) };
    let mut views = Vec::new();
    for domain in tenant.domains.into_iter().filter(|domain| domain.verified) {
        let checks = checker.check(&domain.domain).await.into_iter();
        let records = checks.map(|check| RecordCheckView {
            kind: check.kind,
            name: check.name,
            record_type: check.record_type,
            expected: check.expected,
            found: check.found,
            status: check.status,
        });
        views.push(MailDnsView { records: records.collect(), domain: domain.domain });
    }
    Ok(views)
}
