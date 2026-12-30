// SPDX-License-Identifier: AGPL-3.0-or-later
//! The providers of a tenant or an instance: their settings, their events and the commands that change them.

use std::{collections::BTreeSet, sync::Mutex};

use kernoid_accounts::{AtMember, DomainName, IdentityError};
use kernoid_store::{
    PgPool, Purpose,
    events::{
        Error, Event, InlineFuture,
        aggregate::{Aggregate, DomainEvent},
        inline,
    },
    rewrap::{Again, Place, Sealed},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use url::Url;
use uuid::Uuid;

use super::{IdpInfo, IdpOwner, refused};
use crate::{Oidc, OidcError, Result, command_error, external, internal, saml_app::Binding};

/// Why a SAML provider is refused by a kernoid built without the feature `saml`.
#[cfg(not(feature = "saml"))]
pub(super) const NO_SAML: &str = "this kernoid is built without SAML";

/// The settings of an identity provider, as administrators set them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpSettings {
    pub name: String,
    /// OpenID Connect: the provider's issuer, e.g. `https://login.microsoftonline.com/<tenant>/v2.0`. SAML: its entity
    /// ID.
    pub issuer: String,
    /// OpenID Connect only.
    pub client_id: String,
    /// At least `openid`; `email` and `profile` let kernoid create and link accounts.
    pub scopes: Vec<String>,
    /// Verified mail domains of the tenant whose logins go to this provider.
    pub domains: Vec<String>,
    /// Create an account at the first login, from the provider's verified email address.
    pub auto_create: bool,
    /// Link an existing account with the provider's verified email address at the first login.
    pub auto_link: bool,
    /// Take the display name from the provider at every login.
    #[serde(default)]
    pub sync_profile: bool,
    /// Offered on the login page to everyone ("Sign in with …"), not only for its domains: a login that finds no
    /// account creates an external one in the tenant (KPR 0003, 5) where that tenant allows registration.
    #[serde(default)]
    pub register: bool,
    /// Set for a SAML 2.0 provider; without it, the provider speaks OpenID Connect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlSettings>,
}

/// A change of a provider: what is `None` stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdpUpdate {
    pub name: Option<String>,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub domains: Option<Vec<String>>,
    pub auto_create: Option<bool>,
    pub auto_link: Option<bool>,
    pub sync_profile: Option<bool>,
    pub register: Option<bool>,
    pub saml: Option<SamlSettings>,
    /// Switched on or off.
    pub active: Option<bool>,
}

impl IdpUpdate {
    /// `current` with this change.
    fn over(&self, current: &IdpSettings) -> IdpSettings {
        let current = current.clone();
        IdpSettings {
            name: self.name.clone().unwrap_or(current.name),
            issuer: self.issuer.clone().unwrap_or(current.issuer),
            client_id: self.client_id.clone().unwrap_or(current.client_id),
            scopes: self.scopes.clone().unwrap_or(current.scopes),
            domains: self.domains.clone().unwrap_or(current.domains),
            auto_create: self.auto_create.unwrap_or(current.auto_create),
            auto_link: self.auto_link.unwrap_or(current.auto_link),
            sync_profile: self.sync_profile.unwrap_or(current.sync_profile),
            register: self.register.unwrap_or(current.register),
            saml: self.saml.clone().or(current.saml),
        }
    }
}

/// The events that make `settings` the provider's, and `active` its state.
fn changes(state: &IdentityProvider, settings: &IdpSettings, active: Option<bool>) -> Vec<IdpEvent> {
    let mut events = Vec::new();
    if state.settings.as_ref() != Some(settings) {
        events.push(IdpEvent::Changed { settings: settings.clone() });
    }
    match (state.active, active) {
        (true, Some(false)) => events.push(IdpEvent::Deactivated),
        (false, Some(true)) => events.push(IdpEvent::Reactivated),
        _ => {}
    }
    events
}

/// How often a change starts again because another one was made meanwhile.
const CHANGE_ROUNDS: usize = 10;

/// What kernoid needs to know of a SAML 2.0 provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SamlSettings {
    /// Where to send the AuthnRequest.
    pub sso_url: String,
    /// The provider's signing certificates, base64 DER; one is enough, more allow a key change.
    pub certificates: Vec<String>,
    /// The attribute with the email address; common names are tried if left out.
    #[serde(default)]
    pub email_attribute: Option<String>,
    /// The attribute with the display name; common names are tried if left out.
    #[serde(default)]
    pub name_attribute: Option<String>,
    /// Sign AuthnRequests with kernoid's SAML key (some providers require it).
    #[serde(default)]
    pub sign_requests: bool,
    /// The provider's single logout service for the browser; without it, logging out ends kernoid's session
    /// only.
    #[serde(default)]
    pub slo_url: Option<String>,
    /// How AuthnRequests travel to `sso_url`.
    #[serde(default)]
    pub sso_binding: Binding,
    /// How logout messages travel to `slo_url`.
    #[serde(default)]
    pub slo_binding: Binding,
    /// The provider's logout address for kernoid itself (SOAP): it hears of sessions that end without the browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slo_soap_url: Option<String>,
}

impl IdpSettings {
    pub fn kind(&self) -> &'static str {
        if self.saml.is_some() { "saml" } else { "oidc" }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum IdpEvent {
    #[serde(rename = "identity_provider.added")]
    Added { settings: IdpSettings },
    #[serde(rename = "identity_provider.changed")]
    Changed { settings: IdpSettings },
    /// The secret itself is sealed in `identity_provider_secrets`.
    #[serde(rename = "identity_provider.secret_changed")]
    SecretChanged,
    #[serde(rename = "identity_provider.secret_removed")]
    SecretRemoved,
    #[serde(rename = "identity_provider.deactivated")]
    Deactivated,
    #[serde(rename = "identity_provider.reactivated")]
    Reactivated,
    #[serde(rename = "identity_provider.removed")]
    Removed,
}

impl DomainEvent for IdpEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IdentityProvider {
    pub exists: bool,
    pub settings: Option<IdpSettings>,
    pub has_secret: bool,
    pub active: bool,
}

impl Aggregate for IdentityProvider {
    const TYPE: &'static str = "identity_provider";
    type Event = IdpEvent;

    fn apply(&mut self, event: IdpEvent) {
        match event {
            IdpEvent::Added { settings } => {
                *self = Self { exists: true, settings: Some(settings), has_secret: false, active: true };
            }
            IdpEvent::Changed { settings } => self.settings = Some(settings),
            IdpEvent::SecretChanged => self.has_secret = true,
            IdpEvent::SecretRemoved => self.has_secret = false,
            IdpEvent::Deactivated => self.active = false,
            IdpEvent::Reactivated => self.active = true,
            IdpEvent::Removed => *self = Self::default(),
        }
    }
}

async fn projection(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let instance = event.aggregate.instance_id;
        let tenant = (event.owner != instance).then_some(event.owner);
        let id = Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
            event_type: event.event_type.clone(),
            revision: event.revision,
            message: format!("identity provider id: {error}"),
        })?;
        match IdpEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            IdpEvent::Added { settings } => {
                let saml = settings.saml.as_ref();
                sqlx::query!(
                    "INSERT INTO identity_providers
                         (id, tenant_id, name, kind, issuer, client_id, scopes, domains, auto_create, auto_link,
                          saml_sso_url, saml_certificates, saml_email_attribute, saml_name_attribute, instance_id,
                          sync_profile, saml_sign_requests, saml_slo_url, register, saml_sso_binding, saml_slo_binding,
                          saml_slo_soap_url)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,
                             $20, $21, $22)",
                    id,
                    tenant,
                    settings.name,
                    settings.kind(),
                    settings.issuer,
                    settings.client_id,
                    &settings.scopes,
                    &settings.domains,
                    settings.auto_create,
                    settings.auto_link,
                    saml.map(|saml| saml.sso_url.as_str()),
                    &saml.map(|saml| saml.certificates.clone()).unwrap_or_default(),
                    saml.and_then(|saml| saml.email_attribute.as_deref()),
                    saml.and_then(|saml| saml.name_attribute.as_deref()),
                    instance,
                    settings.sync_profile,
                    saml.is_some_and(|saml| saml.sign_requests),
                    saml.and_then(|saml| saml.slo_url.as_deref()),
                    settings.register,
                    saml.map(|saml| saml.sso_binding).unwrap_or_default().as_str(),
                    saml.map(|saml| saml.slo_binding).unwrap_or_default().as_str(),
                    saml.and_then(|saml| saml.slo_soap_url.as_deref()),
                )
                .execute(&mut *connection)
                .await?;
            }
            IdpEvent::Changed { settings } => {
                let saml = settings.saml.as_ref();
                sqlx::query!(
                    "UPDATE identity_providers SET name = $2, issuer = $3, client_id = $4, scopes = $5, domains = $6,
                         auto_create = $7, auto_link = $8, kind = $9, saml_sso_url = $10, saml_certificates = $11,
                         saml_email_attribute = $12, saml_name_attribute = $13, sync_profile = $14,
                         saml_sign_requests = $15, saml_slo_url = $16, register = $17,
                         saml_sso_binding = $18, saml_slo_binding = $19, saml_slo_soap_url = $20
                     WHERE id = $1",
                    id,
                    settings.name,
                    settings.issuer,
                    settings.client_id,
                    &settings.scopes,
                    &settings.domains,
                    settings.auto_create,
                    settings.auto_link,
                    settings.kind(),
                    saml.map(|saml| saml.sso_url.as_str()),
                    &saml.map(|saml| saml.certificates.clone()).unwrap_or_default(),
                    saml.and_then(|saml| saml.email_attribute.as_deref()),
                    saml.and_then(|saml| saml.name_attribute.as_deref()),
                    settings.sync_profile,
                    saml.is_some_and(|saml| saml.sign_requests),
                    saml.and_then(|saml| saml.slo_url.as_deref()),
                    settings.register,
                    saml.map(|saml| saml.sso_binding).unwrap_or_default().as_str(),
                    saml.map(|saml| saml.slo_binding).unwrap_or_default().as_str(),
                    saml.and_then(|saml| saml.slo_soap_url.as_deref()),
                )
                .execute(&mut *connection)
                .await?;
            }
            // Written by the command, which holds the sealed secret.
            IdpEvent::SecretChanged => {}
            IdpEvent::SecretRemoved => {
                sqlx::query!("DELETE FROM identity_provider_secrets WHERE idp_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            IdpEvent::Deactivated => {
                sqlx::query!("UPDATE identity_providers SET active = false WHERE id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            IdpEvent::Reactivated => {
                sqlx::query!("UPDATE identity_providers SET active = true WHERE id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            IdpEvent::Removed => {
                sqlx::query!("DELETE FROM identity_providers WHERE id = $1", id).execute(&mut *connection).await?;
            }
        }
    }
    Ok(())
}

fn secret_context(idp: Uuid) -> Vec<u8> {
    format!("kernoid identity provider secret {idp}").into_bytes()
}

/// A scope token (RFC 6749, 3.3).
fn valid_scope(scope: &str) -> bool {
    !scope.is_empty() && scope.bytes().all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
}

impl Oidc {
    /// The address an OpenID provider sends the browser back to – to register at the provider.
    pub fn idp_redirect_uri(&self, primary_domain: &str) -> String {
        format!("{}/idp/callback", self.issuer(primary_domain))
    }

    /// What to register at a provider: the redirect URI (OpenID Connect) or the ACS URL (SAML).
    pub fn idp_return_address(&self, info: &IdpInfo, primary_domain: &str) -> String {
        if info.settings.saml.is_some() {
            self.saml_acs_url(primary_domain)
        } else {
            self.idp_redirect_uri(primary_domain)
        }
    }

    async fn checked_settings(
        &self,
        owner: IdpOwner,
        idp: Option<Uuid>,
        settings: &IdpSettings,
    ) -> Result<IdpSettings> {
        let name = settings.name.trim();
        if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
            return Err(refused("a name has 1 to 200 characters").at("name"));
        }
        let (issuer, client_id, scopes, saml) = match &settings.saml {
            #[cfg(not(feature = "saml"))]
            Some(_) => return Err(refused(NO_SAML).at("saml")),
            #[cfg(feature = "saml")]
            Some(saml) => {
                // SAML: the entity ID is a URI, not necessarily a URL kernoid fetches.
                let entity = settings.issuer.trim().to_owned();
                if entity.is_empty() || entity.len() > 1024 || entity.chars().any(char::is_whitespace) {
                    return Err(refused("an entity ID has 1 to 1024 characters and no spaces").at("issuer"));
                }
                let sso = Url::parse(saml.sso_url.trim())
                    .map_err(|e| refused(format!("the SSO URL is not a URL: {e}")).at("saml/sso_url"))?;
                crate::outbound::check_url(&sso, self.allow_private).map_err(refused).at("saml/sso_url")?;
                if saml.certificates.is_empty() {
                    let refused = refused("a SAML provider needs at least one signing certificate");
                    return Err(refused.at("saml/certificates"));
                }
                let mut certificates = Vec::new();
                for (position, certificate) in saml.certificates.iter().enumerate() {
                    let der = crate::saml::certificate(certificate)
                        .map_err(|e| refused(e.to_string()).at(format!("saml/certificates/{position}")))?;
                    certificates.push(kernoid_codec::base64::STANDARD.encode(der));
                }
                let attribute = |name: &Option<String>, member: &str| -> Result<Option<String>> {
                    match name.as_deref().map(str::trim).filter(|name| !name.is_empty()) {
                        Some(name) if name.len() > 255 => {
                            Err(refused("an attribute name has at most 255 characters").at(member))
                        }
                        other => Ok(other.map(str::to_owned)),
                    }
                };
                let address = |given: &Option<String>, member: &'static str| -> Result<Option<String>> {
                    let Some(url) = given.as_deref().map(str::trim).filter(|url| !url.is_empty()) else {
                        return Ok(None);
                    };
                    let url =
                        Url::parse(url).map_err(|e| refused(format!("the SLO URL is not a URL: {e}")).at(member))?;
                    crate::outbound::check_url(&url, self.allow_private).map_err(refused).at(member)?;
                    Ok(Some(url.to_string()))
                };
                let checked = SamlSettings {
                    sso_url: sso.to_string(),
                    certificates,
                    email_attribute: attribute(&saml.email_attribute, "saml/email_attribute")?,
                    name_attribute: attribute(&saml.name_attribute, "saml/name_attribute")?,
                    sign_requests: saml.sign_requests,
                    slo_url: address(&saml.slo_url, "saml/slo_url")?,
                    sso_binding: saml.sso_binding,
                    slo_binding: saml.slo_binding,
                    slo_soap_url: address(&saml.slo_soap_url, "saml/slo_soap_url")?,
                };
                (entity, String::new(), Vec::new(), Some(checked))
            }
            None => {
                let issuer = settings.issuer.trim().trim_end_matches('/').to_owned();
                let url =
                    Url::parse(&issuer).map_err(|e| refused(format!("the issuer is not a URL: {e}")).at("issuer"))?;
                crate::outbound::check_url(&url, self.allow_private).map_err(refused).at("issuer")?;
                if url.query().is_some() || url.fragment().is_some() {
                    return Err(refused("an issuer has no query or fragment").at("issuer"));
                }
                let client_id = settings.client_id.trim().to_owned();
                if client_id.is_empty() || client_id.len() > 255 {
                    return Err(refused("a client id has 1 to 255 characters").at("client_id"));
                }
                let mut scopes: Vec<String> = settings.scopes.iter().map(|scope| scope.trim().to_owned()).collect();
                if !scopes.iter().any(|scope| scope == "openid") {
                    scopes.insert(0, "openid".into());
                }
                if let Some(bad) = scopes.iter().find(|scope| !valid_scope(scope)) {
                    return Err(refused(format!("{bad:?} is not a scope")).at("scopes"));
                }
                scopes.dedup();
                (issuer, client_id, scopes, None)
            }
        };
        let instance = self.owner_instance(owner).await?;
        let mut domains = BTreeSet::new();
        for (position, domain) in settings.domains.iter().enumerate() {
            let member = format!("domains/{position}");
            let domain = DomainName::parse(domain).map_err(|e| refused(e.to_string()).at(&member))?;
            let holder = self.identity.tenant_by_domain(&domain).await?;
            let fits = match owner {
                IdpOwner::Tenant(tenant) => holder.is_some_and(|holder| holder.id == tenant),
                IdpOwner::Instance(instance) => holder.is_some_and(|holder| holder.instance == instance),
            };
            if !fits {
                return Err(refused(format!("{domain} is not a verified domain of the tenant or instance")).at(member));
            }
            // One provider per domain in the instance – a tenant's own or the instance's.
            let taken = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM identity_providers
                                  WHERE instance_id = $1 AND $2 = ANY (domains) AND id IS DISTINCT FROM $3) AS "taken!""#,
                instance,
                domain.as_str(),
                idp,
            )
            .fetch_one(self.pool())
            .await
            .map_err(internal)?;
            if taken {
                return Err(OidcError::Identity(IdentityError::DomainTaken(domain)).at(member));
            }
            domains.insert(domain.to_string());
        }
        Ok(IdpSettings {
            name: name.to_owned(),
            issuer,
            client_id,
            scopes,
            domains: domains.into_iter().collect(),
            auto_create: settings.auto_create,
            auto_link: settings.auto_link,
            sync_profile: settings.sync_profile,
            register: settings.register,
            saml,
        })
    }

    async fn owner_instance(&self, owner: IdpOwner) -> Result<Uuid> {
        match owner {
            IdpOwner::Tenant(tenant) => Ok(self.identity.tenant_instance(tenant).await?),
            IdpOwner::Instance(instance) => Ok(instance),
        }
    }

    async fn idp_command(
        &self,
        owner: IdpOwner,
        idp: Uuid,
        creator: &str,
        decide: impl Fn(&IdentityProvider) -> Result<Vec<IdpEvent>>,
        secret: Option<Vec<u8>>,
    ) -> Result<()> {
        let instance = self.owner_instance(owner).await?;
        let aggregate_owner = match owner {
            IdpOwner::Tenant(tenant) => tenant,
            IdpOwner::Instance(instance) => instance,
        };
        let store = inline(move |connection, events| {
            let secret = secret.clone();
            Box::pin(async move {
                projection(connection, events).await?;
                if let Some(sealed) = secret {
                    sqlx::query!(
                        "INSERT INTO identity_provider_secrets (idp_id, sealed) VALUES ($1, $2)
                         ON CONFLICT (idp_id) DO UPDATE SET sealed = excluded.sealed",
                        idp,
                        sealed,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(instance, aggregate_owner, &idp.to_string(), creator, decide, store)
            .await
            .map(drop)
            .map_err(command_error)
    }

    /// A provider of the owner; any other is unknown.
    async fn idp_of(&self, owner: IdpOwner, idp: Uuid) -> Result<IdpInfo> {
        match self.identity_provider(idp).await {
            Ok(info) if info.owner() == owner => Ok(info),
            Ok(_) => Err(IdentityError::NotFound("the identity provider").into()),
            Err(error) => Err(error),
        }
    }

    /// Connects an identity provider to a tenant; returns its id.
    pub async fn add_identity_provider(
        &self,
        owner: impl Into<IdpOwner>,
        settings: &IdpSettings,
        client_secret: Option<&str>,
        creator: &str,
    ) -> Result<Uuid> {
        let owner = owner.into();
        let settings = self.checked_settings(owner, None, settings).await?;
        let id = Uuid::now_v7();
        let sealed = match client_secret {
            Some(secret) => Some(
                self.main
                    .seal_secret(Purpose::ProviderSecret, &secret_context(id), secret.as_bytes())
                    .map_err(internal)?,
            ),
            None => None,
        };
        let has_secret = sealed.is_some();
        self.idp_command(
            owner,
            id,
            creator,
            |state| {
                if state.exists {
                    return Err(refused("the identity provider exists already"));
                }
                let mut events = vec![IdpEvent::Added { settings: settings.clone() }];
                if has_secret {
                    events.push(IdpEvent::SecretChanged);
                }
                Ok(events)
            },
            sealed,
        )
        .await?;
        Ok(id)
    }

    pub async fn update_identity_provider(
        &self,
        owner: impl Into<IdpOwner>,
        idp: Uuid,
        settings: &IdpSettings,
        creator: &str,
    ) -> Result<()> {
        self.change_identity_provider(owner, idp, settings, None, creator).await
    }

    /// New settings, and with `active` also switched on or off – both or neither.
    pub async fn change_identity_provider(
        &self,
        owner: impl Into<IdpOwner>,
        idp: Uuid,
        settings: &IdpSettings,
        active: Option<bool>,
        creator: &str,
    ) -> Result<()> {
        let owner = owner.into();
        self.idp_of(owner, idp).await?;
        let settings = self.checked_settings(owner, Some(idp), settings).await?;
        self.idp_command(owner, idp, creator, |state| Ok(changes(state, &settings, active)), None).await
    }

    /// Changes what `change` names, on the settings as they are when it is written: checking the whole asks the database,
    /// so when someone else changed them since they were read, it is put together and checked again.
    pub async fn change_identity_provider_in_part(
        &self,
        owner: impl Into<IdpOwner>,
        idp: Uuid,
        change: &IdpUpdate,
        creator: &str,
    ) -> Result<()> {
        let owner = owner.into();
        let mut current = self.idp_of(owner, idp).await?.settings;
        for _ in 0..CHANGE_ROUNDS {
            let settings = self.checked_settings(owner, Some(idp), &change.over(&current)).await?;
            let moved = Mutex::new(None);
            let decide = |state: &IdentityProvider| {
                let mut moved = moved.lock().expect("no panic while locked");
                *moved = None;
                if let Some(now) = state.settings.as_ref().filter(|now| **now != current) {
                    *moved = Some(now.clone());
                    return Ok(Vec::new());
                }
                Ok(changes(state, &settings, change.active))
            };
            self.idp_command(owner, idp, creator, decide, None).await?;
            match moved.into_inner().expect("no panic while locked") {
                Some(now) => current = now,
                None => return Ok(()),
            }
        }
        Err(refused("the identity provider is being changed by others, try again"))
    }

    /// Sets or removes the client secret kernoid authenticates with at the provider.
    pub async fn set_identity_provider_secret(
        &self,
        owner: impl Into<IdpOwner>,
        idp: Uuid,
        client_secret: Option<&str>,
        creator: &str,
    ) -> Result<()> {
        let owner = owner.into();
        self.idp_of(owner, idp).await?;
        let sealed = match client_secret {
            Some(secret) if !secret.is_empty() && secret.len() <= 1024 => Some(
                self.main
                    .seal_secret(Purpose::ProviderSecret, &secret_context(idp), secret.as_bytes())
                    .map_err(internal)?,
            ),
            Some(_) => return Err(refused("a client secret has 1 to 1024 bytes").at("client_secret")),
            None => None,
        };
        let set = sealed.is_some();
        self.idp_command(
            owner,
            idp,
            creator,
            |state| {
                Ok(match (set, state.has_secret) {
                    (true, _) => vec![IdpEvent::SecretChanged],
                    (false, true) => vec![IdpEvent::SecretRemoved],
                    (false, false) => Vec::new(),
                })
            },
            sealed,
        )
        .await
    }

    pub async fn set_identity_provider_active(
        &self,
        owner: impl Into<IdpOwner>,
        idp: Uuid,
        active: bool,
        creator: &str,
    ) -> Result<()> {
        let owner = owner.into();
        self.idp_of(owner, idp).await?;
        self.idp_command(
            owner,
            idp,
            creator,
            |state| {
                Ok(match (state.active, active) {
                    (true, false) => vec![IdpEvent::Deactivated],
                    (false, true) => vec![IdpEvent::Reactivated],
                    _ => Vec::new(),
                })
            },
            None,
        )
        .await
    }

    /// Removes a provider – once no account is linked to it any more.
    pub async fn remove_identity_provider(&self, owner: impl Into<IdpOwner>, idp: Uuid, creator: &str) -> Result<()> {
        let owner = owner.into();
        self.idp_of(owner, idp).await?;
        let linked =
            sqlx::query_scalar!(r#"SELECT EXISTS (SELECT 1 FROM account_links WHERE idp_id = $1) AS "linked!""#, idp,)
                .fetch_one(self.pool())
                .await
                .map_err(internal)?;
        if linked {
            return Err(refused("accounts are linked to this identity provider; unlink them first"));
        }
        self.idp_command(
            owner,
            idp,
            creator,
            |state| {
                let mut events = Vec::new();
                if state.has_secret {
                    events.push(IdpEvent::SecretRemoved);
                }
                events.push(IdpEvent::Removed);
                Ok(events)
            },
            None,
        )
        .await
    }

    pub async fn identity_provider(&self, idp: Uuid) -> Result<IdpInfo> {
        let row = sqlx::query!(
            r#"SELECT p.id, p.tenant_id, p.instance_id, p.name, p.issuer, p.client_id, p.scopes, p.domains,
                      p.auto_create, p.auto_link, p.active, p.kind, p.saml_sso_url, p.saml_certificates,
                      p.saml_email_attribute, p.saml_name_attribute, p.sync_profile, p.saml_sign_requests,
                      p.saml_slo_url, p.register, p.saml_sso_binding, p.saml_slo_binding, p.saml_slo_soap_url,
                      EXISTS (SELECT 1 FROM identity_provider_secrets s WHERE s.idp_id = p.id) AS "has_secret!"
               FROM identity_providers p WHERE p.id = $1"#,
            idp,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or(IdentityError::NotFound("the identity provider"))?;
        Ok(IdpInfo {
            id: row.id,
            tenant: row.tenant_id,
            instance: row.instance_id,
            settings: IdpSettings {
                name: row.name,
                issuer: row.issuer,
                client_id: row.client_id,
                scopes: row.scopes,
                domains: row.domains,
                auto_create: row.auto_create,
                auto_link: row.auto_link,
                sync_profile: row.sync_profile,
                register: row.register,
                saml: (row.kind == "saml").then(|| SamlSettings {
                    sso_url: row.saml_sso_url.unwrap_or_default(),
                    certificates: row.saml_certificates,
                    email_attribute: row.saml_email_attribute,
                    name_attribute: row.saml_name_attribute,
                    sign_requests: row.saml_sign_requests,
                    slo_url: row.saml_slo_url,
                    sso_binding: Binding::parse(&row.saml_sso_binding).unwrap_or_default(),
                    slo_binding: Binding::parse(&row.saml_slo_binding).unwrap_or_default(),
                    slo_soap_url: row.saml_slo_soap_url,
                }),
            },
            has_secret: row.has_secret,
            active: row.active,
        })
    }

    /// The providers of a tenant, and those of its instance that serve all tenants.
    pub async fn identity_providers(&self, tenant: Uuid) -> Result<Vec<IdpInfo>> {
        let instance = self.identity.tenant_instance(tenant).await?;
        let ids = sqlx::query_scalar!(
            "SELECT id FROM identity_providers
             WHERE tenant_id = $1 OR (tenant_id IS NULL AND instance_id = $2) ORDER BY name, id",
            tenant,
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let mut list = Vec::with_capacity(ids.len());
        for id in ids {
            list.push(self.identity_provider(id).await?);
        }
        Ok(list)
    }

    /// Fetches the provider's discovery document and keys – whether kernoid can reach it as configured.
    pub async fn check_identity_provider(&self, owner: impl Into<IdpOwner>, idp: Uuid) -> Result<()> {
        let info = self.idp_of(owner.into(), idp).await?;
        #[cfg(not(feature = "saml"))]
        if info.settings.saml.is_some() {
            return Err(refused(NO_SAML));
        }
        #[cfg(feature = "saml")]
        if let Some(saml) = &info.settings.saml {
            // Nothing to fetch: the certificates must load.
            for certificate in &saml.certificates {
                crate::saml::certificate(certificate).map_err(|e| refused(e.to_string()))?;
            }
            return Ok(());
        }
        let metadata = external::discover(&self.outbound, &info.settings.issuer, self.allow_private)
            .await
            .map_err(|e| refused(e.to_string()))?;
        external::keys(&self.outbound, &metadata, self.allow_private).await.map_err(|e| refused(e.to_string()))?;
        Ok(())
    }

    pub(super) async fn idp_secret(&self, idp: Uuid) -> Result<Option<zeroize::Zeroizing<String>>> {
        let sealed = sqlx::query_scalar!("SELECT sealed FROM identity_provider_secrets WHERE idp_id = $1", idp)
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?;
        match sealed {
            Some(sealed) => {
                let (secret, _) = self.main.open_secret(&secret_context(idp), &sealed).map_err(internal)?;
                let text = String::from_utf8(secret.to_vec()).map_err(internal)?;
                Ok(Some(zeroize::Zeroizing::new(text)))
            }
            None => Ok(None),
        }
    }
}

/// The client secrets of identity providers, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::ProviderSecret,
        |pool| async move {
            let rows = sqlx::query!("SELECT idp_id, sealed FROM identity_provider_secrets").fetch_all(&pool).await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed { key: row.idp_id, context: secret_context(row.idp_id), sealed: row.sealed })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE identity_provider_secrets SET sealed = $2 WHERE idp_id = $1 AND sealed = $3",
                again.key,
                again.new,
                again.old
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}
