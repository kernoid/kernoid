// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as a SAML 2.0 identity provider (KPR 0023, 7): each tenant is one, with an entity ID and keys of its own, for
//! its applications of kind `saml`. A login is an auth request as in OpenID Connect ([`crate::flow`]), finished by the
//! same login UI under the same rules; only how it begins and what is answered is SAML's.

use kernoid_accounts::{
    IdentityError, InstanceInfo,
    role::{Admin, Permission},
};
use kernoid_codec::base64::STANDARD;
use uuid::Uuid;

use crate::{
    Oidc, OidcError, Result,
    application::{ApplicationInfo, valid_redirect_uri},
    federation::{Holder, SamlKeyInfo},
    internal,
    saml_app::{NameIdFormat, SamlApp},
};

mod login;
mod logout;

pub use login::{SamlSso, SamlStart};
pub(crate) use logout::Afterwards;
pub use logout::LogoutPage;

/// The longest `RelayState` kept for a service. SAML allows 80 bytes; services send more.
pub(crate) const MAX_RELAY_STATE: usize = 1024;

/// A tenant as an identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlIdp {
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: String,
}

fn at(member: impl Into<String>, why: impl Into<String>) -> OidcError {
    OidcError::InvalidRequest(why.into()).at(format!("saml/{}", member.into()))
}

/// An address of a service the browser is sent to.
fn browser_url(member: &str, url: &str) -> Result<()> {
    if url.len() > 2000 || !valid_redirect_uri(url) || !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(at(member, format!("{url:?} is not an address with https, or with http on this machine")));
    }
    Ok(())
}

/// Checks the settings of a SAML application, and brings its certificates into one form.
pub(crate) fn checked(app: &SamlApp, allow_private: bool) -> Result<SamlApp> {
    let mut app = app.clone();
    app.entity_id = app.entity_id.trim().to_owned();
    if app.entity_id.is_empty() || app.entity_id.len() > 1024 || !app.entity_id.chars().all(|c| c.is_ascii_graphic()) {
        return Err(at("entity_id", "an entity ID has 1 to 1024 visible ASCII characters"));
    }
    if app.acs_urls.is_empty() || app.acs_urls.len() > 50 {
        return Err(at("acs_urls", "a SAML application has 1 to 50 addresses for Responses"));
    }
    for (position, acs) in app.acs_urls.iter().enumerate() {
        browser_url(&format!("acs_urls/{position}"), &acs.url)?;
        if app.acs_urls[..position].iter().any(|other| other.index == acs.index || other.url == acs.url) {
            return Err(at(format!("acs_urls/{position}"), "an address or its index is there twice"));
        }
    }
    let empty_is_none = |value: &mut Option<String>| {
        *value = value.as_deref().map(str::trim).filter(|value| !value.is_empty()).map(str::to_owned);
    };
    for value in [&mut app.slo_url, &mut app.slo_response_url, &mut app.slo_soap_url, &mut app.default_relay_state] {
        empty_is_none(value);
    }
    empty_is_none(&mut app.encryption_certificate);
    if let Some(url) = &app.slo_url {
        browser_url("slo_url", url)?;
    }
    if let Some(url) = &app.slo_response_url {
        browser_url("slo_response_url", url)?;
        if app.slo_url.is_none() {
            return Err(at("slo_response_url", "without slo_url there is nothing to answer"));
        }
    }
    if let Some(url) = &app.slo_soap_url {
        let parsed = url::Url::parse(url).map_err(|_| at("slo_soap_url", format!("{url:?} is not a URL")))?;
        crate::outbound::check_url(&parsed, allow_private).map_err(|why| at("slo_soap_url", why))?;
    }
    if app.certificates.len() > 10 {
        return Err(at("certificates", "at most 10 certificates"));
    }
    for (position, certificate) in app.certificates.iter_mut().enumerate() {
        let der = crate::saml::certificate(certificate)
            .map_err(|error| at(format!("certificates/{position}"), error.to_string()))?;
        *certificate = STANDARD.encode(der);
    }
    if let Some(certificate) = &mut app.encryption_certificate {
        let failed = |error: crate::saml::SamlError| at("encryption_certificate", error.to_string());
        let der = crate::saml::certificate(certificate).map_err(failed)?;
        // Tried here, so that no login fails for it.
        crate::saml::xmlenc::encrypt(b"", &der).map_err(failed)?;
        *certificate = STANDARD.encode(der);
    }
    if app.require_signed_requests && app.certificates.is_empty() {
        return Err(at("require_signed_requests", "to require signatures, a certificate must be there"));
    }
    if app.default_relay_state.as_ref().is_some_and(|state| state.len() > MAX_RELAY_STATE) {
        return Err(at("default_relay_state", format!("a RelayState has at most {MAX_RELAY_STATE} bytes")));
    }
    match (app.name_id, &app.name_id_source) {
        (NameIdFormat::Unspecified, None) => {
            return Err(at("name_id_source", "an unspecified identifier needs a source"));
        }
        (NameIdFormat::Unspecified, Some(source)) if source.is_list() || source.fixed().is_some() => {
            return Err(at("name_id_source", "an identifier is one value, and another for each person"));
        }
        (NameIdFormat::Unspecified, Some(_)) => {}
        (_, Some(_)) => return Err(at("name_id_source", "only an unspecified identifier has a source")),
        (_, None) => {}
    }
    if app.attributes.len() > 50 {
        return Err(at("attributes", "at most 50 attributes"));
    }
    for (position, attribute) in app.attributes.iter().enumerate() {
        let member = format!("attributes/{position}");
        let shown = |text: &str| (1..=256).contains(&text.len()) && !text.chars().any(char::is_control);
        if !shown(&attribute.name) || attribute.friendly_name.as_deref().is_some_and(|name| !shown(name)) {
            return Err(at(member, "a name has 1 to 256 bytes without control characters"));
        }
        if app.attributes[..position].iter().any(|other| other.name == attribute.name) {
            return Err(at(member, format!("the attribute {:?} is there twice", attribute.name)));
        }
    }
    Ok(app)
}

/// The certificates a service signs with.
pub(crate) fn certificates(app: &SamlApp) -> Vec<Vec<u8>> {
    app.certificates.iter().filter_map(|certificate| crate::saml::certificate(certificate).ok()).collect()
}

/// An application with its SAML settings.
pub(crate) struct Service {
    pub(crate) info: ApplicationInfo,
    pub(crate) saml: SamlApp,
    /// The tenant it belongs to, whose keys sign for it.
    pub(crate) tenant: Uuid,
}

impl Service {
    fn of(info: ApplicationInfo) -> Option<Self> {
        let (saml, tenant) = (info.saml.clone()?, info.tenant?);
        info.active.then_some(Self { info, saml, tenant })
    }
}

impl Oidc {
    /// The addresses of a tenant as an identity provider.
    pub fn saml_idp(&self, instance: &InstanceInfo, tenant: Uuid) -> SamlIdp {
        let entity_id = format!("{}/saml/{tenant}", self.issuer(&instance.primary_domain));
        SamlIdp { sso_url: format!("{entity_id}/sso"), slo_url: format!("{entity_id}/slo"), entity_id }
    }

    /// The same, for a request from outside: the tenant must be one of the instance, and active.
    async fn active_idp(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<SamlIdp> {
        let active = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND instance_id = $2 AND active) AS "active!""#,
            tenant,
            instance.id,
        )
        .fetch_one(self.pool())
        .await
        .map_err(internal)?;
        match active {
            true => Ok(self.saml_idp(instance, tenant)),
            false => Err(IdentityError::NotFound("the identity provider").into()),
        }
    }

    pub(crate) fn idp_holder(&self, instance: &InstanceInfo, tenant: Uuid) -> Holder {
        let entity = self.saml_idp(instance, tenant).entity_id;
        Holder { instance: instance.id, tenant: Some(tenant), entity }
    }

    /// A tenant's metadata as an identity provider, for the administrators of services: with the key that signs and, while
    /// it changes, the next one.
    pub async fn saml_idp_metadata(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<String> {
        let idp = self.active_idp(instance, tenant).await?;
        self.active_key(&self.idp_holder(instance, tenant)).await?;
        let certificates: Vec<Vec<u8>> = self
            .keys_of(instance.id, Some(tenant))
            .await?
            .into_iter()
            .filter(|(info, _)| info.state != "retired")
            .map(|(_, key)| key.certificate)
            .collect();
        Ok(crate::saml::idp::metadata(&idp.entity_id, &idp.sso_url, &idp.slo_url, &certificates))
    }

    /// The active SAML application of a tenant with this entity ID.
    async fn service_by_entity(&self, tenant: Uuid, entity_id: &str) -> Result<Service> {
        let unknown = || crate::federation::refused("no application here has the issuer of this message");
        let id = sqlx::query_scalar!(
            "SELECT id FROM applications WHERE tenant_id = $1 AND saml_entity_id = $2",
            tenant,
            entity_id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(unknown)?;
        Service::of(self.application(id).await?).ok_or_else(unknown)
    }

    // Administration

    /// The tenant's keys as an identity provider; one is made if there is none yet.
    pub async fn admin_saml_idp_keys(&self, admin: &Admin) -> Result<Vec<SamlKeyInfo>> {
        admin.require(Permission::DirectoryRead)?;
        let instance = self.admin_instance(admin).await?;
        self.saml_idp_keys(&instance, admin.tenant()).await
    }

    pub async fn saml_idp_keys(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<Vec<SamlKeyInfo>> {
        self.active_key(&self.idp_holder(instance, tenant)).await?;
        let keys = self.keys_of(instance.id, Some(tenant)).await?;
        Ok(keys.into_iter().map(|(info, _)| info).collect())
    }

    /// Starts a change of the tenant's key, as [`Self::add_saml_key`] does for the instance's.
    pub async fn add_saml_idp_key(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<Uuid> {
        self.add_key(&self.idp_holder(instance, tenant)).await
    }

    pub async fn activate_saml_idp_key(&self, instance: Uuid, tenant: Uuid, key: Uuid) -> Result<()> {
        self.activate_key(instance, Some(tenant), key).await
    }

    /// Starts a change of the tenant's key: the new one is in the metadata, and signs once it is activated.
    pub async fn admin_add_saml_idp_key(&self, admin: &Admin) -> Result<Uuid> {
        admin.require(Permission::ApplicationsManage)?;
        let instance = self.admin_instance(admin).await?;
        self.add_saml_idp_key(&instance, admin.tenant()).await
    }

    pub async fn admin_activate_saml_idp_key(&self, admin: &Admin, key: Uuid) -> Result<()> {
        admin.require(Permission::ApplicationsManage)?;
        self.activate_saml_idp_key(admin.instance(), admin.tenant(), key).await
    }

    /// What a service's administrator needs to know of the tenant: its addresses, and its metadata.
    pub async fn admin_saml_idp(&self, admin: &Admin) -> Result<(SamlIdp, String)> {
        admin.require(Permission::DirectoryRead)?;
        let instance = self.admin_instance(admin).await?;
        let metadata = self.saml_idp_metadata(&instance, admin.tenant()).await?;
        Ok((self.saml_idp(&instance, admin.tenant()), metadata))
    }

    /// Settings for an application, read from the service's metadata; nothing is kept.
    pub async fn admin_read_saml_metadata(&self, admin: &Admin, metadata: String) -> Result<SamlApp> {
        admin.require(Permission::ApplicationsManage)?;
        self.read_saml_metadata(metadata).await
    }

    pub async fn read_saml_metadata(&self, metadata: String) -> Result<SamlApp> {
        let allow_private = self.allow_private;
        crate::aside(move || {
            let app = crate::saml::idp::read_metadata(&metadata)
                .map_err(|error| OidcError::InvalidRequest(error.to_string()).at("metadata"))?;
            checked(&app, allow_private)
        })
        .await?
    }
}
