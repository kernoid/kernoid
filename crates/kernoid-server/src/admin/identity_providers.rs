// SPDX-License-Identifier: AGPL-3.0-or-later
//! The identity providers of the tenant administered, and the external identities linked to its accounts.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::Response,
};
use kernoid_accounts::{InstanceInfo, link::LinkInfo, role::Admin, version::Versioned};
use kernoid_passport::{
    OidcError,
    federation::{IdpInfo, IdpSettings, IdpUpdate, SamlSettings},
};
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, id, no_content, part, respond, respond_oidc,
    saml_applications::binding, show, tenant::TenantHeader,
};
use crate::{AppState, CurrentInstance, Problem, errors::Answer, graphql::DateTime};
use kernoid_accounts::AtMember;

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "IdentityProvider")]
pub(crate) struct ProviderView {
    pub(crate) id: String,
    name: String,
    /// `oidc` or `saml`.
    kind: &'static str,
    /// OpenID Connect: the issuer. SAML: the provider's entity ID.
    issuer: String,
    client_id: String,
    /// SAML only.
    #[serde(skip_serializing_if = "Option::is_none")]
    saml: Option<SamlView>,
    scopes: Vec<String>,
    /// Mail domains whose logins go to this provider.
    domains: Vec<String>,
    auto_create: bool,
    auto_link: bool,
    /// The display name follows the provider's at every login.
    sync_profile: bool,
    /// Offered to everyone on the login page; creates accounts where the tenant allows registration (KPR 0003).
    register: bool,
    /// Serves the domains of every tenant of the instance (changed with `instance.manage`).
    instance_wide: bool,
    has_secret: bool,
    active: bool,
    /// Register this at the provider: the redirect URI (OpenID Connect) or the Assertion Consumer Service URL (SAML).
    redirect_uri: String,
    /// SAML: kernoid's entity ID at this instance – metadata at `/idp/saml/metadata`.
    #[serde(skip_serializing_if = "Option::is_none")]
    sp_entity_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject)]
#[graphql(name = "SamlSettings", input_name = "SamlInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct SamlView {
    /// Where kernoid sends the AuthnRequest.
    sso_url: String,
    /// The provider's signing certificates, base64 DER (PEM is accepted too).
    certificates: Vec<String>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    /// Sign AuthnRequests with kernoid's SAML key of the instance.
    #[serde(default)]
    #[graphql(default)]
    sign_requests: bool,
    /// How it goes there: `redirect` or `post`.
    #[serde(default = "redirect")]
    #[graphql(default_with = "redirect()")]
    sso_binding: String,
    /// The provider's single logout service for the browser.
    #[serde(default)]
    slo_url: Option<String>,
    /// How logout messages go there: `redirect` or `post`.
    #[serde(default = "redirect")]
    #[graphql(default_with = "redirect()")]
    slo_binding: String,
    /// The provider's logout address for kernoid itself (SOAP): it hears of sessions that end without the browser.
    #[serde(default)]
    slo_soap_url: Option<String>,
}

fn redirect() -> String {
    "redirect".into()
}

impl TryFrom<SamlView> for SamlSettings {
    type Error = OidcError;

    fn try_from(view: SamlView) -> Result<Self, OidcError> {
        Ok(Self {
            sso_url: view.sso_url,
            certificates: view.certificates,
            email_attribute: view.email_attribute,
            name_attribute: view.name_attribute,
            sign_requests: view.sign_requests,
            slo_url: view.slo_url,
            sso_binding: binding(&view.sso_binding, "saml/sso_binding")?,
            slo_binding: binding(&view.slo_binding, "saml/slo_binding")?,
            slo_soap_url: view.slo_soap_url,
        })
    }
}

/// A provider as `instance` shows it.
pub(crate) fn view(state: &AppState, instance: &InstanceInfo, info: IdpInfo) -> ProviderView {
    let redirect_uri = state.oidc.idp_return_address(&info, &instance.primary_domain);
    let sp_entity_id = state.oidc.saml_entity_id(&instance.primary_domain);
    let saml = info.settings.saml.clone().map(|saml| SamlView {
        sso_url: saml.sso_url,
        certificates: saml.certificates,
        email_attribute: saml.email_attribute,
        name_attribute: saml.name_attribute,
        sign_requests: saml.sign_requests,
        slo_url: saml.slo_url,
        sso_binding: saml.sso_binding.as_str().into(),
        slo_binding: saml.slo_binding.as_str().into(),
        slo_soap_url: saml.slo_soap_url,
    });
    ProviderView {
        instance_wide: info.tenant.is_none(),
        sync_profile: info.settings.sync_profile,
        register: info.settings.register,
        sp_entity_id: saml.as_ref().map(|_| sp_entity_id),
        saml,
        id: info.id.to_string(),
        kind: info.settings.kind(),
        name: info.settings.name,
        issuer: info.settings.issuer,
        client_id: info.settings.client_id,
        scopes: info.settings.scopes,
        domains: info.settings.domains,
        auto_create: info.settings.auto_create,
        auto_link: info.settings.auto_link,
        has_secret: info.has_secret,
        active: info.active,
        redirect_uri,
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewProvider {
    name: String,
    /// OpenID Connect: the issuer. SAML: the provider's entity ID.
    issuer: String,
    /// OpenID Connect only.
    #[serde(default)]
    client_id: String,
    /// Set for a SAML 2.0 provider.
    saml: Option<SamlView>,
    /// The secret kernoid authenticates with at the provider; stored sealed, never shown again.
    client_secret: Option<String>,
    /// `openid` is added; `email` and `profile` let kernoid create and link accounts.
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    auto_create: bool,
    #[serde(default)]
    auto_link: bool,
    #[serde(default)]
    sync_profile: bool,
    /// Offered to everyone on the login page; creates accounts where the tenant allows registration.
    #[serde(default)]
    register: bool,
    /// For every tenant of the instance – their verified domains may be routed to it (needs `instance.manage`).
    #[serde(default)]
    instance_wide: bool,
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderChange {
    pub name: Option<String>,
    /// SAML settings, replacing the earlier ones.
    pub saml: Option<SamlView>,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub domains: Option<Vec<String>>,
    pub auto_create: Option<bool>,
    pub auto_link: Option<bool>,
    pub sync_profile: Option<bool>,
    pub register: Option<bool>,
    pub active: Option<bool>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Secret {
    client_secret: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[schema(as = IdpLinkView)]
#[graphql(name = "AccountLink")]
pub(crate) struct LinkView {
    identity_provider: String,
    /// The account's `sub` at the provider.
    subject: String,
    created_at: DateTime,
}

impl LinkView {
    pub(crate) fn key(&self) -> String {
        format!("{}/{}", self.identity_provider, self.subject)
    }
}

impl From<LinkInfo> for LinkView {
    fn from(link: LinkInfo) -> Self {
        Self { identity_provider: link.idp.to_string(), subject: link.subject, created_at: link.created_at.into() }
    }
}

/// The tenant's identity providers, and those of the instance that serve every tenant (needs `directory.read`).
#[utoipa::path(get, path = "/v1/identity-providers", tag = "identity providers", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ProviderView>)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    let list = state.oidc.admin_identity_providers(&admin).await;
    let views = list.map(|list| list.into_iter().map(|info| view(&state, &instance, info)).collect::<Vec<_>>());
    part::<ProviderView, _>(&page, views, |view| view.id.clone())
}

/// Connects an identity provider (needs `identity_providers.manage`; for the whole instance, `instance.manage`).
/// Register the `redirect_uri` of the answer at the provider.
#[utoipa::path(post, path = "/v1/identity-providers", tag = "identity providers", params(TenantHeader),
    request_body = NewProvider, responses((status = 201, body = ProviderView), (status = 400, body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewProvider>,
) -> Answer<Response> {
    let settings = IdpSettings {
        name: body.name,
        issuer: body.issuer,
        client_id: body.client_id,
        scopes: body.scopes,
        domains: body.domains,
        auto_create: body.auto_create,
        auto_link: body.auto_link,
        sync_profile: body.sync_profile,
        register: body.register,
        saml: body.saml.map(TryInto::try_into).transpose()?,
    };
    let secret = body.client_secret.as_deref();
    let idp = state.oidc.admin_add_identity_provider(&admin, &settings, secret, body.instance_wide).await?;
    shown(&state, &instance, &admin.reading(), idp, StatusCode::CREATED).await
}

async fn shown(
    state: &AppState,
    instance: &InstanceInfo,
    admin: &Admin,
    idp: uuid::Uuid,
    status: StatusCode,
) -> Answer<Response> {
    let load = async { state.oidc.admin_identity_provider(admin, idp).await.map(|info| view(state, instance, info)) };
    show::<ProviderView, _, _>(state, admin, Versioned::identity_provider(idp), status, load).await
}

/// One identity provider (needs `directory.read`).
#[utoipa::path(get, path = "/v1/identity-providers/{id}", tag = "identity providers", params(TenantHeader),
    responses((status = 200, body = ProviderView), (status = 404, body = Problem)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Path(idp): Path<String>,
) -> Answer<Response> {
    let idp = id(&idp, "the identity provider")?;
    shown(&state, &instance, &admin, idp, StatusCode::OK).await
}

/// Changes an identity provider's settings, or switches it off and on (needs `identity_providers.manage`).
#[utoipa::path(patch, path = "/v1/identity-providers/{id}", tag = "identity providers", params(TenantHeader, IfMatchHeader),
    request_body = ProviderChange, responses((status = 200, body = ProviderView), (status = 400, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(idp): Path<String>,
    Json(body): Json<ProviderChange>,
) -> Answer<Response> {
    let idp = id(&idp, "the identity provider")?;
    let state = known.on(&state, &admin, Versioned::identity_provider(idp));
    update(&state, &admin, idp, body).await?;
    shown(&state, &instance, &admin.reading(), idp, StatusCode::OK).await
}

/// Applies a change to a provider, for either API.
pub(crate) async fn update(
    state: &AppState,
    admin: &Admin,
    idp: uuid::Uuid,
    change: ProviderChange,
) -> Result<(), OidcError> {
    let update = IdpUpdate {
        name: change.name,
        issuer: change.issuer,
        client_id: change.client_id,
        scopes: change.scopes,
        domains: change.domains,
        auto_create: change.auto_create,
        auto_link: change.auto_link,
        sync_profile: change.sync_profile,
        register: change.register,
        saml: change.saml.map(TryInto::try_into).transpose()?,
        active: change.active,
    };
    state.oidc.admin_change_identity_provider(admin, idp, &update).await
}

/// Removes an identity provider, once no account is linked to it (needs `identity_providers.manage`).
#[utoipa::path(delete, path = "/v1/identity-providers/{id}", tag = "identity providers", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, description = "accounts are linked", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(idp): Path<String>,
) -> Response {
    let result = async {
        let idp = id(&idp, "the identity provider")?;
        let state = known.on(&state, &admin, Versioned::identity_provider(idp));
        state.oidc.admin_remove_identity_provider(&admin, idp).await
    }
    .await;
    respond_oidc(result, no_content)
}

/// Sets the client secret (needs `identity_providers.manage`).
#[utoipa::path(put, path = "/v1/identity-providers/{id}/secret", tag = "identity providers", params(TenantHeader, IfMatchHeader),
    request_body = Secret, responses((status = 204), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(idp): Path<String>,
    Json(body): Json<Secret>,
) -> Response {
    let result = async {
        let idp = id(&idp, "the identity provider")?;
        let state = known.on(&state, &admin, Versioned::identity_provider(idp));
        state.oidc.admin_set_identity_provider_secret(&admin, idp, Some(&body.client_secret)).await
    }
    .await;
    respond_oidc(result, no_content)
}

/// Removes the client secret – for providers that take PKCE alone (needs `identity_providers.manage`).
#[utoipa::path(delete, path = "/v1/identity-providers/{id}/secret", tag = "identity providers", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(idp): Path<String>,
) -> Response {
    let result = async {
        let idp = id(&idp, "the identity provider")?;
        let state = known.on(&state, &admin, Versioned::identity_provider(idp));
        state.oidc.admin_set_identity_provider_secret(&admin, idp, None).await
    }
    .await;
    respond_oidc(result, no_content)
}

/// Fetches the provider's discovery document and keys: whether kernoid reaches it as configured (needs
/// `identity_providers.manage`).
#[utoipa::path(post, path = "/v1/identity-providers/{id}/check", tag = "identity providers", params(TenantHeader),
    responses((status = 204), (status = 400, description = "what went wrong", body = Problem)))]
pub(crate) async fn check(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(idp): Path<String>,
) -> Response {
    let result =
        async { state.oidc.admin_check_identity_provider(&admin, id(&idp, "the identity provider")?).await }.await;
    respond_oidc(result, no_content)
}

/// The external identities linked to an account (needs `directory.read`).
#[utoipa::path(get, path = "/v1/accounts/{id}/links", tag = "accounts", params(TenantHeader, PageParams),
    responses((status = 200, body = List<LinkView>)))]
pub(crate) async fn links(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Response {
    let result = async { state.identity.admin_account_links(&admin, id(&account, "the account")?).await }.await;
    part::<LinkView, _>(&page, result, LinkView::key)
}

/// Unlinks an external identity from an account (needs `accounts.manage`).
#[utoipa::path(delete, path = "/v1/accounts/{id}/links/{idp}/{subject}", tag = "accounts", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn unlink(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, idp, subject)): Path<(String, String, String)>,
) -> Response {
    let result = async {
        let (account, idp) = (id(&account, "the account")?, id(&idp, "the identity provider").at("idp")?);
        state.identity.admin_unlink_account(&admin, account, idp, &subject).await
    }
    .await;
    respond(result, no_content)
}
