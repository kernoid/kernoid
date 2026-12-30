// SPDX-License-Identifier: AGPL-3.0-or-later
//! Applications of the tenant administered: OpenID Connect clients, and services that speak SAML 2.0.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{role::Admin, version::Versioned};
use kernoid_passport::{
    OidcError,
    application::{self, AppOptions, ApplicationInfo, ApplicationUpdate, Kind, TokenFormat},
};
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, changed, id, listed, no_content, respond_oidc,
    saml_applications::SamlAppView, show, tenant::TenantHeader,
};
use crate::{AppState, Problem, errors::Answer, etag, idempotency::once};
use kernoid_accounts::AtMember;

pub(crate) fn kind(value: &str) -> Result<Kind, OidcError> {
    match value {
        "confidential" => Ok(Kind::Confidential),
        "public" => Ok(Kind::Public),
        "saml" => Ok(Kind::Saml),
        _ => Err(OidcError::InvalidRequest("an application is confidential, public or saml".into())),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Application")]
pub(crate) struct ApplicationView {
    /// The `client_id`.
    id: String,
    name: String,
    /// `confidential`, `public` or `saml`.
    kind: String,
    project: Option<String>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    mfa_required: bool,
    active: bool,
    options: OptionsView,
    /// The settings of an application of kind `saml`.
    #[serde(skip_serializing_if = "Option::is_none")]
    saml: Option<SamlAppView>,
}

/// What an application may do beyond the basic flow, and how it learns of logouts.
#[derive(
    Debug,
    Clone,
    Default,
    Serialize,
    Deserialize,
    utoipa::ToSchema,
    async_graphql::SimpleObject,
    async_graphql::InputObject,
)]
#[graphql(name = "ApplicationOptions", input_name = "ApplicationOptionsInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct OptionsView {
    /// `opaque` (checked with kernoid at userinfo or introspection) or `jwt` (RFC 9068, checked by the resource
    /// server itself).
    #[serde(default = "opaque")]
    #[graphql(default_with = "opaque()")]
    access_token_format: String,
    /// May ask for `offline_access`: refresh tokens that outlive the session, with the person's consent.
    #[serde(default)]
    #[graphql(default)]
    offline_access: bool,
    /// Asks the person to agree before the first login, whatever the application asks for. For `offline_access`, `mail`,
    /// `urn:kernoid:data` and `urn:kernoid:data:tasks` they are asked in any case.
    #[serde(default)]
    #[graphql(default)]
    consent_required: bool,
    /// Receives a logout token when a session it logged in to ends (Back-Channel Logout 1.0); HTTPS, public.
    #[serde(default)]
    backchannel_logout_uri: Option<String>,
    /// Loaded in a frame when the person logs out through kernoid (Front-Channel Logout 1.0); HTTPS.
    #[serde(default)]
    frontchannel_logout_uri: Option<String>,
}

fn opaque() -> String {
    "opaque".into()
}

impl From<AppOptions> for OptionsView {
    fn from(options: AppOptions) -> Self {
        Self {
            access_token_format: options.access_token_format.as_str().into(),
            offline_access: options.offline_access,
            consent_required: options.consent_required,
            backchannel_logout_uri: options.backchannel_logout_uri,
            frontchannel_logout_uri: options.frontchannel_logout_uri,
        }
    }
}

impl OptionsView {
    pub(crate) fn options(&self) -> Result<AppOptions, OidcError> {
        let access_token_format = match self.access_token_format.as_str() {
            "opaque" => TokenFormat::Opaque,
            "jwt" => TokenFormat::Jwt,
            _ => return Err(OidcError::InvalidRequest("access_token_format is opaque or jwt".into())),
        };
        Ok(AppOptions {
            access_token_format,
            offline_access: self.offline_access,
            consent_required: self.consent_required,
            backchannel_logout_uri: self.backchannel_logout_uri.clone(),
            frontchannel_logout_uri: self.frontchannel_logout_uri.clone(),
        })
    }
}

impl From<ApplicationInfo> for ApplicationView {
    fn from(application: ApplicationInfo) -> Self {
        Self {
            id: application.id.to_string(),
            name: application.name,
            kind: application.kind.as_str().into(),
            project: application.project.map(|project| project.to_string()),
            redirect_uris: application.redirect_uris,
            post_logout_redirect_uris: application.post_logout_redirect_uris,
            mfa_required: application.mfa_required,
            active: application.active,
            options: application.options.into(),
            saml: application.saml.map(Into::into),
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewApplication {
    project: String,
    name: String,
    /// `confidential` (a server, with a secret) or `public` (browser and mobile apps, PKCE only)
    /// or `saml` (a service that speaks SAML 2.0, with `saml` and without redirect URIs).
    kind: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    /// For a confidential application: its secret, chosen by the caller instead of made by kernoid – 32 to 256 visible
    /// ASCII characters that look random.
    secret: Option<String>,
    /// For an application of kind `saml`: its settings.
    saml: Option<SamlAppView>,
}

#[derive(Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ApplicationCreated")]
pub(crate) struct ApplicationCreated {
    #[serde(flatten)]
    #[graphql(flatten)]
    application: ApplicationView,
    /// For a confidential application: the secret kernoid made for it, shown this once.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

/// Registers an application, for either API.
pub(crate) async fn register(
    state: &AppState,
    admin: &Admin,
    new: &application::NewApplication,
) -> Answer<(uuid::Uuid, ApplicationCreated)> {
    let (id, secret) = state.oidc.admin_add_application(admin, new).await?;
    let application = state.oidc.admin_application(&admin.reading(), id).await?.into();
    Ok((id, ApplicationCreated { application, secret: secret.map(once) }))
}

pub(crate) fn secret(chosen: Option<&str>) -> Result<Option<application::ClientSecret>, OidcError> {
    chosen.map(application::ClientSecret::new).transpose()
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApplicationChange {
    name: Option<String>,
    /// Move it to another project of the tenant.
    project: Option<String>,
    redirect_uris: Option<Vec<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    active: Option<bool>,
    /// Logins to it need a second factor, on top of the tenant's policy.
    mfa_required: Option<bool>,
    options: Option<OptionsView>,
    /// The settings of an application of kind `saml`, replacing the earlier ones.
    saml: Option<SamlAppView>,
}

impl ApplicationChange {
    fn update(self) -> Result<ApplicationUpdate, OidcError> {
        Ok(ApplicationUpdate {
            name: self.name,
            project: self.project.as_deref().map(|project| id(project, "the project")).transpose().at("project")?,
            redirect_uris: self.redirect_uris,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            mfa_required: self.mfa_required,
            active: self.active,
            options: self.options.as_ref().map(OptionsView::options).transpose()?,
            saml: self.saml.map(TryInto::try_into).transpose()?,
        })
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    mfa_required: bool,
}

#[derive(Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewClientSecret {
    /// The secret, chosen by the caller instead of made by kernoid – 32 to 256 visible ASCII characters that look random.
    secret: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct ClientSecret {
    /// The secret kernoid made, shown this once; left out if the caller chose it.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

/// The tenant's applications (needs `directory.read`).
#[utoipa::path(get, path = "/v1/applications", tag = "applications", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ApplicationView>)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<ApplicationView, _>(state.oidc.admin_applications(&admin, &page).await)
}

/// Registers an application in a project of the tenant (needs `applications.manage`).
#[utoipa::path(post, path = "/v1/applications", tag = "applications", params(TenantHeader),
    request_body = NewApplication, responses((status = 201, body = ApplicationCreated), (status = 400, body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewApplication>,
) -> Answer<Response> {
    let new = application::NewApplication {
        project: id(&body.project, "the project").at("project")?,
        kind: kind(&body.kind)?,
        secret: secret(body.secret.as_deref())?,
        name: body.name,
        redirect_uris: body.redirect_uris,
        post_logout_redirect_uris: body.post_logout_redirect_uris,
        saml: body.saml.map(TryInto::try_into).transpose()?,
    };
    let (application, created) = register(&state, &admin, &new).await?;
    let version = state.identity.version(admin.instance(), &Versioned::application(application)).await?;
    Ok(etag::with((StatusCode::CREATED, Json(created)).into_response(), version))
}

/// One application (needs `directory.read`).
#[utoipa::path(get, path = "/v1/applications/{id}", tag = "applications", params(TenantHeader),
    responses((status = 200, body = ApplicationView), (status = 404, body = Problem)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(application): Path<String>,
) -> Answer<Response> {
    let application = id(&application, "the application")?;
    let load = state.oidc.admin_application(&admin, application);
    show::<ApplicationView, _, _>(&state, &admin, Versioned::application(application), StatusCode::OK, load).await
}

/// Changes an application – all of it or nothing (needs `applications.manage`).
#[utoipa::path(patch, path = "/v1/applications/{id}", tag = "applications", params(TenantHeader, IfMatchHeader),
    request_body = ApplicationChange, responses((status = 200, body = ApplicationView),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 400, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(application): Path<String>,
    Json(body): Json<ApplicationChange>,
) -> Answer<Response> {
    let application = id(&application, "the application")?;
    let state = known.on(&state, &admin, Versioned::application(application));
    state.oidc.admin_update_application(&admin, application, &body.update()?).await?;
    let load = state.oidc.admin_application(&admin, application);
    changed::<ApplicationView, _, _>(&state, &admin, Versioned::application(application), load).await
}

/// Removes an application with its secret; the tokens, consents and logins it has end at once (needs
/// `applications.manage`).
#[utoipa::path(delete, path = "/v1/applications/{id}", tag = "applications", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(application): Path<String>,
) -> Response {
    let result = async {
        let application = id(&application, "the application")?;
        let state = known.on(&state, &admin, Versioned::application(application));
        state.oidc.admin_remove_application(&admin, application).await
    };
    respond_oidc(result.await, no_content)
}

/// Sets whether logins to the application need a second factor, on top of the tenant's policy (needs
/// `applications.manage`).
#[utoipa::path(put, path = "/v1/applications/{id}/policy", tag = "applications", params(TenantHeader),
    request_body = Policy, responses((status = 200, body = ApplicationView), (status = 404, body = Problem)))]
pub(crate) async fn set_policy(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(application): Path<String>,
    Json(policy): Json<Policy>,
) -> Response {
    let result = async {
        let application = id(&application, "the application")?;
        let change = ApplicationUpdate { mfa_required: Some(policy.mfa_required), ..ApplicationUpdate::default() };
        state.oidc.admin_update_application(&admin, application, &change).await?;
        state.oidc.admin_application(&admin, application).await
    }
    .await;
    respond_oidc(result, |info| Json(ApplicationView::from(info)).into_response())
}

/// Replaces the secret of a confidential application by one kernoid makes, or by the caller's (needs
/// `applications.manage`).
#[utoipa::path(post, path = "/v1/applications/{id}/secret", tag = "applications", params(TenantHeader),
    request_body = Option<NewClientSecret>, responses((status = 200, body = ClientSecret), (status = 400, description = "a public application", body = Problem)))]
pub(crate) async fn new_secret(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(application): Path<String>,
    body: Option<Json<NewClientSecret>>,
) -> Answer<Json<ClientSecret>> {
    let chosen = secret(body.and_then(|Json(body)| body.secret).as_deref())?;
    let application = id(&application, "the application")?;
    let made = state.oidc.admin_new_client_secret(&admin, application, chosen.as_ref()).await?;
    Ok(Json(ClientSecret { secret: made.map(once) }))
}

/// Sets the application's options: token format, offline access, consent, logout notifications (needs
/// `applications.manage`).
#[utoipa::path(put, path = "/v1/applications/{id}/options", tag = "applications", params(TenantHeader),
    request_body = OptionsView, responses((status = 200, body = ApplicationView), (status = 400, body = Problem)))]
pub(crate) async fn set_options(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(application): Path<String>,
    Json(body): Json<OptionsView>,
) -> Response {
    let result = async {
        let application = id(&application, "the application")?;
        let change = ApplicationUpdate { options: Some(body.options()?), ..ApplicationUpdate::default() };
        state.oidc.admin_update_application(&admin, application, &change).await?;
        state.oidc.admin_application(&admin, application).await
    }
    .await;
    respond_oidc(result, |info| Json(ApplicationView::from(info)).into_response())
}
