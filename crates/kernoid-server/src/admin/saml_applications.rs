// SPDX-License-Identifier: AGPL-3.0-or-later
//! What administrators see and set of applications that speak SAML 2.0 (KPR 0023, 7): their settings, and the tenant
//! as their identity provider with its keys.

use kernoid_accounts::{AtMember, attributes::Source};
use kernoid_passport::{
    OidcError,
    saml_app::{Acs, Attribute, Binding, NameFormat, NameIdFormat, SamlApp, default_attributes},
};
use serde::{Deserialize, Serialize};

#[cfg(feature = "saml")]
pub(crate) use routes::*;

/// The settings of an application of kind `saml`.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject)]
#[graphql(name = "SamlApplication", input_name = "SamlApplicationInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct SamlAppView {
    /// The service's entity ID; one application of a tenant has it.
    entity_id: String,
    /// Where Responses may go (Assertion Consumer Services, HTTP-POST binding), matched exactly; the first is the default.
    acs_urls: Vec<AcsView>,
    /// The service's logout address for the browser.
    #[serde(default)]
    slo_url: Option<String>,
    /// Where answers to its logout requests go, if not to `slo_url`.
    #[serde(default)]
    slo_response_url: Option<String>,
    /// How logout messages reach it through the browser: `redirect` or `post`.
    #[serde(default = "redirect")]
    #[graphql(default_with = "redirect()")]
    slo_binding: String,
    /// Its logout address for kernoid itself (SOAP): it hears of every session that ends, also without a browser.
    #[serde(default)]
    slo_soap_url: Option<String>,
    /// What it signs with, base64 DER (PEM is accepted too). Logout requests are only taken signed.
    #[serde(default)]
    #[graphql(default)]
    certificates: Vec<String>,
    /// An RSA certificate: assertions are encrypted for it.
    #[serde(default)]
    encryption_certificate: Option<String>,
    /// Refuse login requests it did not sign.
    #[serde(default)]
    #[graphql(default)]
    require_signed_requests: bool,
    /// Logins may begin at kernoid, at `<entity ID of the tenant>/start/<application>`. The service cannot tell whether
    /// the person wanted that, so it is off unless needed.
    #[serde(default)]
    #[graphql(default)]
    idp_initiated: bool,
    /// The `RelayState` of a login that begins at kernoid.
    #[serde(default)]
    default_relay_state: Option<String>,
    /// How the service knows a person: `persistent` (random, for this application only), `transient` (random at each
    /// login), `email`, or `unspecified` (the value of `name_id_source`).
    #[serde(default = "persistent")]
    #[graphql(default_with = "persistent()")]
    name_id: String,
    /// The source of an `unspecified` identifier, as in `attributes`.
    #[serde(default)]
    name_id_source: Option<String>,
    /// What the assertion says of the person; without it: address, name, given name and surname by their usual names.
    #[serde(default = "attributes")]
    #[graphql(default_with = "attributes()")]
    attributes: Vec<AttributeView>,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject)]
#[schema(as = SamlAcs)]
#[graphql(name = "SamlAcs", input_name = "SamlAcsInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct AcsView {
    url: String,
    /// The number the service calls it by.
    #[serde(default)]
    #[graphql(default)]
    index: u16,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject)]
#[schema(as = SamlAttribute)]
#[graphql(name = "SamlAttribute", input_name = "SamlAttributeInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct AttributeView {
    name: String,
    /// `uri`, `basic` or `unspecified`.
    #[serde(default = "basic")]
    #[graphql(default_with = "basic()")]
    name_format: String,
    #[serde(default)]
    friendly_name: Option<String>,
    /// `account_id`, `login`, `username`, `email`, `display_name`, `given_name`, `family_name`, `language`, `external_id`,
    /// `groups`, `roles` (in the application's project) or `fixed`.
    source: String,
    /// The text of the source `fixed`.
    #[serde(default)]
    fixed: Option<String>,
}

fn redirect() -> String {
    Binding::default().as_str().into()
}

fn persistent() -> String {
    NameIdFormat::default().as_str().into()
}

fn basic() -> String {
    NameFormat::default().as_str().into()
}

fn attributes() -> Vec<AttributeView> {
    default_attributes().into_iter().map(Into::into).collect()
}

impl From<Attribute> for AttributeView {
    fn from(attribute: Attribute) -> Self {
        Self {
            name: attribute.name,
            name_format: attribute.name_format.as_str().into(),
            friendly_name: attribute.friendly_name,
            fixed: attribute.source.fixed().map(str::to_owned),
            source: attribute.source.as_str().into(),
        }
    }
}

impl From<SamlApp> for SamlAppView {
    fn from(app: SamlApp) -> Self {
        Self {
            entity_id: app.entity_id,
            acs_urls: app.acs_urls.into_iter().map(|acs| AcsView { url: acs.url, index: acs.index }).collect(),
            slo_url: app.slo_url,
            slo_response_url: app.slo_response_url,
            slo_binding: app.slo_binding.as_str().into(),
            slo_soap_url: app.slo_soap_url,
            certificates: app.certificates,
            encryption_certificate: app.encryption_certificate,
            require_signed_requests: app.require_signed_requests,
            idp_initiated: app.idp_initiated,
            default_relay_state: app.default_relay_state,
            name_id: app.name_id.as_str().into(),
            name_id_source: app.name_id_source.map(|source| source.as_str().into()),
            attributes: app.attributes.into_iter().map(Into::into).collect(),
        }
    }
}

/// A binding by its name.
pub(crate) fn binding(value: &str, member: &'static str) -> Result<Binding, OidcError> {
    Binding::parse(value).ok_or_else(|| OidcError::InvalidRequest("a binding is redirect or post".into()).at(member))
}

impl TryFrom<SamlAppView> for SamlApp {
    type Error = OidcError;

    fn try_from(view: SamlAppView) -> Result<Self, OidcError> {
        let refused = |why: &str, member: String| OidcError::InvalidRequest(why.to_owned()).at(member);
        let mut attributes = Vec::new();
        for (position, attribute) in view.attributes.into_iter().enumerate() {
            let source = Source::parse(&attribute.source, attribute.fixed.as_deref())
                .map_err(OidcError::from)
                .at(format!("saml/attributes/{position}/source"))?;
            let name_format = NameFormat::parse(&attribute.name_format).ok_or_else(|| {
                let member = format!("saml/attributes/{position}/name_format");
                refused("a name format is uri, basic or unspecified", member)
            })?;
            let friendly_name = attribute.friendly_name.filter(|name| !name.is_empty());
            attributes.push(Attribute { name: attribute.name, name_format, friendly_name, source });
        }
        let source = view.name_id_source.as_deref().filter(|source| !source.is_empty());
        Ok(Self {
            entity_id: view.entity_id,
            acs_urls: view.acs_urls.into_iter().map(|acs| Acs { url: acs.url, index: acs.index }).collect(),
            slo_url: view.slo_url,
            slo_response_url: view.slo_response_url,
            slo_binding: binding(&view.slo_binding, "saml/slo_binding")?,
            slo_soap_url: view.slo_soap_url,
            certificates: view.certificates,
            encryption_certificate: view.encryption_certificate,
            require_signed_requests: view.require_signed_requests,
            idp_initiated: view.idp_initiated,
            default_relay_state: view.default_relay_state,
            name_id: NameIdFormat::parse(&view.name_id).ok_or_else(|| {
                refused("an identifier is persistent, transient, email or unspecified", "saml/name_id".into())
            })?,
            name_id_source: source
                .map(|source| Source::parse(source, None))
                .transpose()
                .map_err(OidcError::from)
                .at("saml/name_id_source")?,
            attributes,
        })
    }
}

#[cfg(feature = "saml")]
mod routes {
    use axum::{
        Json,
        extract::{Path, State},
        http::StatusCode,
        response::{IntoResponse, Response},
    };
    use kernoid_accounts::{IdentityError, role::Admin};
    use kernoid_passport::Oidc;

    use super::{super::instance::SamlKeyView, *};
    use crate::{
        AppState, Problem,
        admin::{AdminSession, List, PageParams, PageQuery, id, no_content, part, respond_oidc, tenant::TenantHeader},
        errors::Answer,
    };

    /// The tenant as an identity provider: what the administrator of a service needs.
    #[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
    #[graphql(name = "SamlIdentityProvider")]
    pub(crate) struct SamlIdpView {
        /// The entity ID, and the address of the metadata.
        entity_id: String,
        /// Single sign-on service, HTTP-Redirect and HTTP-POST binding.
        sso_url: String,
        /// Single logout service, HTTP-Redirect and HTTP-POST binding.
        slo_url: String,
        /// The metadata, with the certificates.
        metadata: String,
    }

    #[derive(Deserialize, utoipa::ToSchema)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct SamlMetadata {
        /// The service's metadata: XML with an `SPSSODescriptor`.
        metadata: String,
    }

    pub(crate) async fn load_idp(oidc: &Oidc, admin: &Admin) -> Result<SamlIdpView, OidcError> {
        let (idp, metadata) = oidc.admin_saml_idp(admin).await?;
        Ok(SamlIdpView { entity_id: idp.entity_id, sso_url: idp.sso_url, slo_url: idp.slo_url, metadata })
    }

    /// The tenant as a SAML identity provider: its addresses and metadata, to give to services (needs `directory.read`).
    #[utoipa::path(get, path = "/v1/saml-idp", tag = "applications", params(TenantHeader),
        responses((status = 200, body = SamlIdpView)))]
    pub(crate) async fn saml_idp(
        State(state): State<AppState>,
        AdminSession(admin): AdminSession,
    ) -> Answer<Json<SamlIdpView>> {
        Ok(Json(load_idp(&state.oidc, &admin).await?))
    }

    /// Reads a service's metadata into settings for an application; nothing is kept (needs `applications.manage`).
    #[utoipa::path(post, path = "/v1/saml-idp/read-metadata", tag = "applications", params(TenantHeader),
        request_body = SamlMetadata, responses((status = 200, body = SamlAppView), (status = 400, body = Problem)))]
    pub(crate) async fn read_saml_metadata(
        State(state): State<AppState>,
        AdminSession(admin): AdminSession,
        Json(body): Json<SamlMetadata>,
    ) -> Answer<Json<SamlAppView>> {
        Ok(Json(state.oidc.admin_read_saml_metadata(&admin, body.metadata).await?.into()))
    }

    /// The tenant's keys as a SAML identity provider (needs `directory.read`).
    #[utoipa::path(get, path = "/v1/saml-idp/keys", tag = "applications", params(TenantHeader, PageParams),
        responses((status = 200, body = List<SamlKeyView>)))]
    pub(crate) async fn saml_idp_keys(
        State(state): State<AppState>,
        AdminSession(admin): AdminSession,
        PageQuery(page): PageQuery,
    ) -> Response {
        part::<SamlKeyView, _>(&page, state.oidc.admin_saml_idp_keys(&admin).await, |view| view.id.clone())
    }

    /// Starts a change of the tenant's SAML key (needs `applications.manage`): a new key, in the metadata at once – for
    /// the services to take in – and signing once activated. If a key waits already, that one.
    #[utoipa::path(post, path = "/v1/saml-idp/keys", tag = "applications", params(TenantHeader),
        responses((status = 201, body = SamlKeyView)))]
    pub(crate) async fn add_saml_idp_key(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Response {
        respond_oidc(new_idp_key(&state.oidc, &admin).await, |key| (StatusCode::CREATED, Json(key)).into_response())
    }

    pub(crate) async fn new_idp_key(oidc: &Oidc, admin: &Admin) -> Result<SamlKeyView, OidcError> {
        let id = oidc.admin_add_saml_idp_key(admin).await?;
        let mut keys = oidc.admin_saml_idp_keys(&admin.reading()).await?.into_iter();
        Ok(keys.find(|key| key.id == id).ok_or(IdentityError::NotFound("the key"))?.into())
    }

    /// Signs with the tenant's waiting SAML key from now on; the key active so far leaves the metadata (needs
    /// `applications.manage`).
    #[utoipa::path(post, path = "/v1/saml-idp/keys/{id}/activate", tag = "applications", params(TenantHeader),
        responses((status = 204), (status = 400, body = Problem)))]
    pub(crate) async fn activate_saml_idp_key(
        State(state): State<AppState>,
        AdminSession(admin): AdminSession,
        Path(key): Path<String>,
    ) -> Answer<Response> {
        let key = id(&key, "the key")?;
        state.oidc.admin_activate_saml_idp_key(&admin, key).await?;
        Ok(no_content(()))
    }
}
