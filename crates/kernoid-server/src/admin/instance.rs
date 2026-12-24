// SPDX-License-Identifier: AGPL-3.0-or-later
//! The instance, for its administrators: name, domains, tenants, instance roles and signing keys.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    IdentityError, InstanceUpdate, TenantInfo, TenantUpdate,
    admin::InstanceOverview,
    role::{Admin, InstanceRoleInfo, Role},
    version::Versioned,
};
#[cfg(feature = "saml")]
use kernoid_passport::federation::SamlKeyInfo;
use kernoid_passport::{Oidc, OidcError, keys::KeyInfo};
use serde::{Deserialize, Serialize};

use super::tenant::{domain, domain_at};
use super::{
    AdminSession, AssignmentView, IfMatch, IfMatchHeader, List, PageParams, PageQuery, changed, id, listed, no_content,
    part, principal, respond, respond_oidc, show,
};
use crate::{AppState, Problem, errors::Answer, graphql::DateTime};

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "InstanceDetails")]
pub(crate) struct InstanceDetails {
    id: String,
    name: String,
    primary_domain: String,
    domains: Vec<String>,
    /// The instance's own login UI; without one, kernoid's at `/login`.
    login_ui_url: Option<String>,
    /// The WebAuthn RP ID its passkeys are bound to.
    passkey_rp_id: String,
}

impl From<InstanceOverview> for InstanceDetails {
    fn from(overview: InstanceOverview) -> Self {
        Self {
            id: overview.instance.id.to_string(),
            name: overview.instance.name,
            primary_domain: overview.instance.primary_domain,
            domains: overview.domains,
            login_ui_url: overview.instance.login_ui,
            passkey_rp_id: overview.instance.passkey_rp_id,
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginUi {
    /// An HTTPS URL without query or fragment; `null` for kernoid's own.
    url: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Name {
    name: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrimaryDomain {
    domain: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "TenantSummary")]
pub(crate) struct TenantSummary {
    id: String,
    name: String,
    active: bool,
}

impl From<TenantInfo> for TenantSummary {
    fn from(tenant: TenantInfo) -> Self {
        Self { id: tenant.id.to_string(), name: tenant.name, active: tenant.active }
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantChange {
    name: Option<String>,
    active: Option<bool>,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "InstanceRole")]
pub(crate) struct InstanceRoleView {
    /// `instance_admin`, `instance_auditor`, or one of the instance's own.
    name: String,
    /// At the instance.
    permissions: Vec<String>,
    /// In every tenant of the instance.
    tenant_permissions: Vec<String>,
    builtin: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstanceRoleDefinition {
    /// Instance permissions (e.g. `instance.read`), applied at the instance, and tenant permissions (e.g.
    /// `directory.read`), applied in every tenant.
    permissions: Vec<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasskeyRpId {
    /// One of the instance's domains or a parent domain of one.
    rp_id: String,
}

impl From<InstanceRoleInfo> for InstanceRoleView {
    fn from(info: InstanceRoleInfo) -> Self {
        Self {
            name: info.role.to_string(),
            permissions: info.permissions.iter().map(ToString::to_string).collect(),
            tenant_permissions: info.tenant_permissions.iter().map(ToString::to_string).collect(),
            builtin: info.builtin,
        }
    }
}

impl InstanceRoleView {
    pub(crate) fn key(&self) -> String {
        self.name.clone()
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "SigningKey")]
pub(crate) struct SigningKeyView {
    pub(crate) kid: String,
    algorithm: String,
    /// `initial` (published, not signing), `active` (signing) or `inactive` (published, no longer signing).
    state: String,
    created_at: DateTime,
    state_since: DateTime,
}

impl From<KeyInfo> for SigningKeyView {
    fn from(key: KeyInfo) -> Self {
        Self {
            kid: key.kid,
            algorithm: key.algorithm,
            state: key.state.as_str().into(),
            created_at: key.created_at.into(),
            state_since: key.state_since.into(),
        }
    }
}

/// The instance with all its domains (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/details", tag = "instance",
    responses((status = 200, body = InstanceDetails), (status = 403, body = Problem)))]
pub(crate) async fn details(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let load = state.identity.admin_instance(&admin);
    show::<InstanceDetails, _, _>(&state, &admin, Versioned::instance(admin.instance()), StatusCode::OK, load).await
}

/// Renames the instance (needs `instance.manage`).
#[utoipa::path(patch, path = "/v1/instance", tag = "instance", params(IfMatchHeader), request_body = Name,
    responses((status = 200, body = InstanceDetails),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn rename(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<Name>,
) -> Answer<Response> {
    let state = known.on(&state, &admin, Versioned::instance(admin.instance()));
    let change = InstanceUpdate { name: Some(body.name), ..InstanceUpdate::default() };
    state.identity.admin_update_instance(&admin, &change).await?;
    let load = state.identity.admin_instance(&admin);
    changed::<InstanceDetails, _, _>(&state, &admin, Versioned::instance(admin.instance()), load).await
}

/// Reaches the instance under another domain as well (needs `instance.manage`).
#[utoipa::path(put, path = "/v1/instance/domains/{domain}", tag = "instance",
    responses((status = 204), (status = 409, description = "in use", body = Problem)))]
pub(crate) async fn add_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Response {
    let result = async { state.identity.admin_add_instance_domain(&admin, &domain(&name)?).await }.await;
    respond(result, no_content)
}

/// Removes a domain; not the primary one (needs `instance.manage`).
#[utoipa::path(delete, path = "/v1/instance/domains/{domain}", tag = "instance",
    responses((status = 204), (status = 400, description = "the primary domain", body = Problem)))]
pub(crate) async fn remove_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(name): Path<String>,
) -> Response {
    let result = async { state.identity.admin_remove_instance_domain(&admin, &domain(&name)?).await }.await;
    respond(result, no_content)
}

/// Sets the domain the issuer and links use (needs `instance.manage`). Passkeys are bound to it.
#[utoipa::path(put, path = "/v1/instance/primary-domain", tag = "instance", request_body = PrimaryDomain,
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn set_primary_domain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<PrimaryDomain>,
) -> Response {
    let result = async { state.identity.admin_set_primary_domain(&admin, &domain(&body.domain)?).await }.await;
    respond(result, no_content)
}

/// Sends logins to a login UI of the instance's own, which may then call the API from its origin (needs
/// `instance.manage`).
#[utoipa::path(put, path = "/v1/instance/login-ui", tag = "instance", request_body = LoginUi,
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn set_login_ui(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<LoginUi>,
) -> Response {
    respond(state.identity.admin_set_login_ui(&admin, body.url.as_deref()).await, no_content)
}

/// The instance's tenants (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/tenants", tag = "instance", params(PageParams),
    responses((status = 200, body = List<TenantSummary>)))]
pub(crate) async fn tenants(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<TenantSummary, _>(state.identity.admin_tenants(&admin, &page).await)
}

/// One tenant of the instance (needs `instance.read`); all of it is at `/v1/tenant` with the `kernoid-tenant` header.
#[utoipa::path(get, path = "/v1/instance/tenants/{id}", tag = "instance",
    responses((status = 200, body = TenantSummary), (status = 404, body = Problem)))]
pub(crate) async fn tenant(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(tenant): Path<String>,
) -> Answer<Response> {
    let tenant = id(&tenant, "the tenant")?;
    let load = state.identity.admin_instance_tenant(&admin, tenant);
    show::<TenantSummary, _, _>(&state, &admin, Versioned::tenant(tenant), StatusCode::OK, load).await
}

/// Creates a tenant (needs `tenants.manage`).
#[utoipa::path(post, path = "/v1/instance/tenants", tag = "instance", request_body = Name,
    responses((status = 201, body = TenantSummary)))]
pub(crate) async fn add_tenant(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<Name>,
) -> Answer<Response> {
    let tenant = state.identity.admin_add_tenant(&admin, &body.name).await?;
    let maker = admin.reading();
    let load = state.identity.admin_instance_tenant(&maker, tenant);
    show::<TenantSummary, _, _>(&state, &admin, Versioned::tenant(tenant), StatusCode::CREATED, load).await
}

/// Renames, deactivates or reactivates a tenant (needs `tenants.manage`); not one's own by deactivation.
#[utoipa::path(patch, path = "/v1/instance/tenants/{id}", tag = "instance", params(IfMatchHeader),
    request_body = TenantChange, responses((status = 200, body = TenantSummary),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change_tenant(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(tenant): Path<String>,
    Json(body): Json<TenantChange>,
) -> Answer<Response> {
    let tenant = id(&tenant, "the tenant")?;
    let state = known.on(&state, &admin, Versioned::tenant(tenant));
    let change = TenantUpdate { name: body.name, active: body.active, ..TenantUpdate::default() };
    state.identity.admin_update_tenant(&admin, tenant, &change).await?;
    let load = state.identity.admin_instance_tenant(&admin, tenant);
    changed::<TenantSummary, _, _>(&state, &admin, Versioned::tenant(tenant), load).await
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub(crate) struct TenantRemoval {
    /// Delete the tenant even though it holds active accounts, drives or projects. Without, one that does is refused.
    #[serde(default)]
    with_content: bool,
}

/// Deletes a tenant for good, with everything it owns (needs `tenants.manage` and every permission its accounts hold in
/// the instance): only a deactivated one, nobody their own, and not while a hold is in force in it. Its domains and
/// addresses are free at once; what its accounts kept is erased right after.
#[utoipa::path(delete, path = "/v1/instance/tenants/{id}", tag = "instance", params(IfMatchHeader, TenantRemoval),
    responses((status = 204), (status = 400, description = "still active, not empty, or held", body = Problem),
        (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_tenant(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(tenant): Path<String>,
    Query(removal): Query<TenantRemoval>,
) -> Answer<Response> {
    let tenant = id(&tenant, "the tenant")?;
    let state = known.on(&state, &admin, Versioned::tenant(tenant));
    crate::removal::admin_remove_tenant(&state, &admin, tenant, removal.with_content).await?;
    Ok(no_content(()))
}

/// The instance roles (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/roles", tag = "instance", params(PageParams),
    responses((status = 200, body = List<InstanceRoleView>)))]
pub(crate) async fn roles(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<InstanceRoleView, _>(&page, state.identity.admin_instance_roles(&admin).await, InstanceRoleView::key)
}

/// One instance role (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/roles/{role}", tag = "instance",
    responses((status = 200, body = InstanceRoleView), (status = 404, body = Problem)))]
pub(crate) async fn role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(role): Path<String>,
) -> Answer<Response> {
    let thing = Versioned::instance_role(admin.instance(), &role);
    let role = Role::parse(&role)?;
    let load = state.identity.admin_instance_role(&admin, &role);
    show::<InstanceRoleView, _, _>(&state, &admin, thing, StatusCode::OK, load).await
}

/// Who holds which instance role (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/role-assignments", tag = "instance", params(PageParams),
    responses((status = 200, body = List<AssignmentView>)))]
pub(crate) async fn assignments(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    let list = state.identity.admin_instance_role_assignments(&admin).await;
    part::<AssignmentView, _>(&page, list, AssignmentView::key)
}

/// Defines an instance role of the instance's own, or changes its permissions (needs `instance_roles.manage`).
#[utoipa::path(put, path = "/v1/instance/roles/{role}", tag = "instance", params(IfMatchHeader), request_body = InstanceRoleDefinition,
    responses((status = 204), (status = 400, description = "a built-in role, or no permission", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn define_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(role): Path<String>,
    Json(body): Json<InstanceRoleDefinition>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::instance_role(admin.instance(), &role));
    let result = async {
        let permissions = super::directory::permissions(&body.permissions)?;
        state.identity.admin_define_instance_role(&admin, &Role::parse(&role)?, &permissions).await
    }
    .await;
    respond(result, no_content)
}

/// Deletes an instance role of the instance's own, once nobody holds it (needs `instance_roles.manage`).
#[utoipa::path(delete, path = "/v1/instance/roles/{role}", tag = "instance", params(IfMatchHeader),
    responses((status = 204), (status = 400, description = "still assigned", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn delete_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(role): Path<String>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::instance_role(admin.instance(), &role));
    let result = async { state.identity.admin_delete_instance_role(&admin, &Role::parse(&role)?).await }.await;
    respond(result, no_content)
}

/// Binds passkeys to another RP ID – one of the instance's domains or a parent domain of one (needs
/// `instance.manage`). Passkeys registered under the former RP ID stop working.
#[utoipa::path(put, path = "/v1/instance/passkey-rp-id", tag = "instance", request_body = PasskeyRpId,
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn set_passkey_rp_id(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<PasskeyRpId>,
) -> Response {
    let result =
        async { state.identity.admin_set_passkey_rp_id(&admin, &domain_at(&body.rp_id, "rp_id")?).await }.await;
    respond(result, no_content)
}

/// One instance role assignment: whether the account or group holds the role (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/roles/{role}/{kind}/{id}", tag = "instance",
    responses((status = 200, body = AssignmentView), (status = 404, description = "it does not", body = Problem)))]
pub(crate) async fn assignment(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((role, kind, holder)): Path<(String, String, String)>,
) -> Answer<Json<AssignmentView>> {
    let (role, holder) = (Role::parse(&role)?, principal(&kind, &holder, ["kind", "id"])?);
    Ok(Json(state.identity.admin_instance_role_assignment(&admin, holder, &role).await?.into()))
}

/// Assigns an instance role to an account or group of any tenant of the instance (needs `instance_roles.manage`).
#[utoipa::path(put, path = "/v1/instance/roles/{role}/{kind}/{id}", tag = "instance",
    responses((status = 204), (status = 403, body = Problem)))]
pub(crate) async fn grant_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((role, kind, holder)): Path<(String, String, String)>,
) -> Response {
    let result = async {
        let role = Role::parse(&role)?;
        state.identity.admin_grant_instance_role(&admin, principal(&kind, &holder, ["kind", "id"])?, &role).await
    }
    .await;
    respond(result, no_content)
}

/// Takes an instance role back; the last `instance_admin` stays (needs `instance_roles.manage`).
#[utoipa::path(delete, path = "/v1/instance/roles/{role}/{kind}/{id}", tag = "instance",
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn revoke_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((role, kind, holder)): Path<(String, String, String)>,
) -> Response {
    let result = async {
        let role = Role::parse(&role)?;
        state.identity.admin_revoke_instance_role(&admin, principal(&kind, &holder, ["kind", "id"])?, &role).await
    }
    .await;
    respond(result, no_content)
}

/// The instance's signing keys (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/signing-keys", tag = "instance", params(PageParams),
    responses((status = 200, body = List<SigningKeyView>)))]
pub(crate) async fn signing_keys(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<SigningKeyView, _>(&page, state.oidc.admin_signing_keys(&admin).await, |view| view.kid.clone())
}

/// Creates a signing key: published at once, signing once activated (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/instance/signing-keys", tag = "instance",
    responses((status = 201, body = SigningKeyView)))]
pub(crate) async fn add_signing_key(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Response {
    respond_oidc(new_signing_key(&state.oidc, &admin).await, |key| (StatusCode::CREATED, Json(key)).into_response())
}

pub(crate) async fn new_signing_key(oidc: &Oidc, admin: &Admin) -> Result<SigningKeyView, OidcError> {
    let kid = oidc.admin_add_signing_key(admin).await?;
    let mut keys = oidc.admin_signing_keys(&admin.reading()).await?.into_iter();
    Ok(keys.find(|key| key.kid == kid).ok_or(IdentityError::NotFound("the key"))?.into())
}

/// Signs with this key from now on (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/instance/signing-keys/{kid}/activate", tag = "instance",
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn activate_signing_key(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(kid): Path<String>,
) -> Response {
    respond_oidc(state.oidc.admin_activate_signing_key(&admin, &kid).await, no_content)
}

/// Removes an inactive key whose tokens have expired (needs `instance.manage`).
#[utoipa::path(delete, path = "/v1/instance/signing-keys/{kid}", tag = "instance",
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn remove_signing_key(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(kid): Path<String>,
) -> Response {
    respond_oidc(state.oidc.admin_remove_signing_key(&admin, &kid).await, no_content)
}

#[cfg(feature = "saml")]
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "SamlKey")]
pub(crate) struct SamlKeyView {
    pub(crate) id: String,
    /// `next` (in the metadata, not signing yet), `active` (signing) or `retired` (only decrypting).
    state: String,
    created_at: DateTime,
    state_since: DateTime,
    /// SHA-256 of the certificate, in hex.
    fingerprint: String,
}

#[cfg(feature = "saml")]
impl From<SamlKeyInfo> for SamlKeyView {
    fn from(key: SamlKeyInfo) -> Self {
        Self {
            id: key.id.to_string(),
            state: key.state,
            created_at: key.created_at.into(),
            state_since: key.state_since.into(),
            fingerprint: key.fingerprint,
        }
    }
}

#[cfg(feature = "saml")]
/// kernoid's SAML keys of the instance (needs `instance.read`).
#[utoipa::path(get, path = "/v1/instance/saml-keys", tag = "instance", params(PageParams),
    responses((status = 200, body = List<SamlKeyView>)))]
pub(crate) async fn saml_keys(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<SamlKeyView, _>(&page, state.oidc.admin_saml_keys(&admin).await, |view| view.id.clone())
}

#[cfg(feature = "saml")]
/// Starts a change of kernoid's SAML key (needs `instance.manage`): a new key, in the metadata at once – for the
/// providers to take in – and signing once activated. If a key waits already, that one.
#[utoipa::path(post, path = "/v1/instance/saml-keys", tag = "instance",
    responses((status = 201, body = SamlKeyView)))]
pub(crate) async fn add_saml_key(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Response {
    respond_oidc(new_saml_key(&state.oidc, &admin).await, |key| (StatusCode::CREATED, Json(key)).into_response())
}

#[cfg(feature = "saml")]
pub(crate) async fn new_saml_key(oidc: &Oidc, admin: &Admin) -> Result<SamlKeyView, OidcError> {
    let id = oidc.admin_add_saml_key(admin).await?;
    let mut keys = oidc.admin_saml_keys(&admin.reading()).await?.into_iter();
    Ok(keys.find(|key| key.id == id).ok_or(IdentityError::NotFound("the key"))?.into())
}

#[cfg(feature = "saml")]
/// Signs with the waiting SAML key from now on; the key active so far leaves the metadata (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/instance/saml-keys/{id}/activate", tag = "instance",
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn activate_saml_key(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(key): Path<String>,
) -> Response {
    let key = match id(&key, "the key") {
        Ok(key) => key,
        Err(error) => return crate::sessions::problem(error),
    };
    respond_oidc(state.oidc.admin_activate_saml_key(&admin, key).await, no_content)
}
