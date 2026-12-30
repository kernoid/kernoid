// SPDX-License-Identifier: AGPL-3.0-or-later
//! Applications: the OpenID Connect clients of a tenant, and the services that speak SAML 2.0 (KPR 0023, 7). A
//! confidential application (a server) has a secret, shown once and stored as SHA-256; a public one (in the browser, on
//! a phone) has none and relies on PKCE alone. Redirect URIs are matched exactly – no patterns, no prefixes; only the port of a loopback address is free (RFC 8252, 7.3).
//! A SAML application has neither secret nor redirect URIs, and the OAuth 2.0 endpoints do not know it.

use kernoid_store::events::{
    Error, Event, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    inline,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use kernoid_accounts::{
    AtMember,
    page::{Page, Paged},
};

use crate::{Oidc, OidcError, Result, command_error, internal, lookup_hash, random_secret, saml_app::SamlApp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Confidential,
    Public,
    /// Speaks SAML 2.0.
    Saml,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Confidential => "confidential",
            Kind::Public => "public",
            Kind::Saml => "saml",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum ApplicationEvent {
    #[serde(rename = "application.added")]
    Added {
        name: String,
        kind: Kind,
        redirect_uris: Vec<String>,
        /// Where a logout may send the browser back to.
        post_logout_redirect_uris: Vec<String>,
        /// The project it belongs to.
        project: Uuid,
        /// For one that speaks SAML.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saml: Option<SamlApp>,
    },
    #[serde(rename = "application.renamed")]
    Renamed { name: String },
    /// Moved to another project of the tenant.
    #[serde(rename = "application.project_set")]
    ProjectSet { project: Uuid },
    #[serde(rename = "application.redirect_uris_set")]
    RedirectUrisSet { redirect_uris: Vec<String> },
    #[serde(rename = "application.post_logout_redirect_uris_set")]
    PostLogoutRedirectUrisSet { post_logout_redirect_uris: Vec<String> },
    /// The secret itself is kept in `application_secrets`, as a hash.
    #[serde(rename = "application.secret_changed")]
    SecretChanged,
    /// Whether logins to the application need a second factor.
    #[serde(rename = "application.mfa_requirement_set")]
    MfaRequirementSet { required: bool },
    #[serde(rename = "application.deactivated")]
    Deactivated,
    #[serde(rename = "application.reactivated")]
    Reactivated,
    #[serde(rename = "application.options_set")]
    OptionsSet { options: AppOptions },
    #[serde(rename = "application.saml_set")]
    SamlSet { saml: SamlApp },
    /// Gone with its secret, its tokens and the consents to it.
    #[serde(rename = "application.removed")]
    Removed,
}

/// How access tokens look to the application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenFormat {
    /// `kat1.…`, checked at userinfo and introspection.
    #[default]
    Opaque,
    /// A JWT (RFC 9068) that resource servers verify themselves.
    Jwt,
}

impl TokenFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opaque => "opaque",
            Self::Jwt => "jwt",
        }
    }
}

/// What an application may do beyond the basic flow, and how it learns of logouts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppOptions {
    #[serde(default)]
    pub access_token_format: TokenFormat,
    /// May ask for `offline_access`: refresh tokens that outlive the session (with the person's consent).
    #[serde(default)]
    pub offline_access: bool,
    /// Asks the person before the first login (for applications of others) – also for scopes that need no consent;
    /// `offline_access` and those that reach the person's data always do.
    #[serde(default)]
    pub consent_required: bool,
    /// OpenID Connect Back-Channel Logout 1.0: kernoid posts a logout token here when a session ends.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// OpenID Connect Front-Channel Logout 1.0: loaded in a frame when a session is logged out at kernoid.
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
}

impl DomainEvent for ApplicationEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Application {
    pub exists: bool,
    pub name: String,
    pub kind: Option<Kind>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub project: Option<Uuid>,
    pub mfa_required: bool,
    pub active: bool,
    pub options: AppOptions,
    pub saml: Option<SamlApp>,
}

impl Aggregate for Application {
    const TYPE: &'static str = "application";
    type Event = ApplicationEvent;

    fn apply(&mut self, event: ApplicationEvent) {
        match event {
            ApplicationEvent::Added { name, kind, redirect_uris, post_logout_redirect_uris, project, saml } => {
                *self = Self {
                    exists: true,
                    name,
                    kind: Some(kind),
                    redirect_uris,
                    post_logout_redirect_uris,
                    project: Some(project),
                    mfa_required: false,
                    active: true,
                    options: AppOptions::default(),
                    saml,
                };
            }
            ApplicationEvent::Renamed { name } => self.name = name,
            ApplicationEvent::ProjectSet { project } => self.project = Some(project),
            ApplicationEvent::RedirectUrisSet { redirect_uris } => self.redirect_uris = redirect_uris,
            ApplicationEvent::PostLogoutRedirectUrisSet { post_logout_redirect_uris } => {
                self.post_logout_redirect_uris = post_logout_redirect_uris;
            }
            ApplicationEvent::SecretChanged => {}
            ApplicationEvent::MfaRequirementSet { required } => self.mfa_required = required,
            ApplicationEvent::Deactivated => self.active = false,
            ApplicationEvent::Reactivated => self.active = true,
            ApplicationEvent::OptionsSet { options } => self.options = options,
            ApplicationEvent::SamlSet { saml } => self.saml = Some(saml),
            ApplicationEvent::Removed => *self = Self::default(),
        }
    }
}

/// SAML settings as their column holds them.
fn stored(saml: Option<&SamlApp>) -> std::result::Result<Option<serde_json::Value>, Error> {
    saml.map(serde_json::to_value).transpose().map_err(|error| Error::Decode {
        event_type: "application.saml_set".into(),
        revision: 1,
        message: error.to_string(),
    })
}

async fn projection(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let tenant = event.owner;
        let id = Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
            event_type: event.event_type.clone(),
            revision: event.revision,
            message: format!("application id: {error}"),
        })?;
        match ApplicationEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            ApplicationEvent::Added { name, kind, redirect_uris, post_logout_redirect_uris, project, saml } => {
                sqlx::query!(
                    "INSERT INTO applications
                         (id, tenant_id, instance_id, name, kind, redirect_uris, post_logout_redirect_uris, project_id,
                          saml_entity_id, saml)
                     VALUES ($1, $2, (SELECT instance_id FROM tenants WHERE id = $2), $3, $4, $5, $6, $7, $8, $9)",
                    id,
                    tenant,
                    name,
                    kind.as_str(),
                    &redirect_uris,
                    &post_logout_redirect_uris,
                    project,
                    saml.as_ref().map(|saml| saml.entity_id.as_str()),
                    stored(saml.as_ref())?,
                )
                .execute(&mut *connection)
                .await?;
            }
            ApplicationEvent::Renamed { name } => {
                sqlx::query!("UPDATE applications SET name = $2 WHERE id = $1", id, name)
                    .execute(&mut *connection)
                    .await?;
            }
            ApplicationEvent::ProjectSet { project } => {
                sqlx::query!("UPDATE applications SET project_id = $2 WHERE id = $1", id, project)
                    .execute(&mut *connection)
                    .await?;
            }
            ApplicationEvent::RedirectUrisSet { redirect_uris } => {
                sqlx::query!("UPDATE applications SET redirect_uris = $2 WHERE id = $1", id, &redirect_uris)
                    .execute(&mut *connection)
                    .await?;
            }
            ApplicationEvent::PostLogoutRedirectUrisSet { post_logout_redirect_uris } => {
                sqlx::query!(
                    "UPDATE applications SET post_logout_redirect_uris = $2 WHERE id = $1",
                    id,
                    &post_logout_redirect_uris,
                )
                .execute(&mut *connection)
                .await?;
            }
            ApplicationEvent::SecretChanged => {}
            ApplicationEvent::MfaRequirementSet { required } => {
                sqlx::query!("UPDATE applications SET mfa_required = $2 WHERE id = $1", id, required)
                    .execute(&mut *connection)
                    .await?;
            }
            ApplicationEvent::SamlSet { saml } => {
                sqlx::query!(
                    "UPDATE applications SET saml_entity_id = $2, saml = $3 WHERE id = $1",
                    id,
                    saml.entity_id,
                    stored(Some(&saml))?,
                )
                .execute(&mut *connection)
                .await?;
            }
            ApplicationEvent::Removed => {
                sqlx::query!("DELETE FROM application_secrets WHERE application_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM auth_requests WHERE application_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM access_tokens WHERE application_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM refresh_tokens WHERE application_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM consents WHERE application_id = $1", id).execute(&mut *connection).await?;
                sqlx::query!("DELETE FROM applications WHERE id = $1", id).execute(&mut *connection).await?;
            }
            ApplicationEvent::Deactivated => {
                sqlx::query!("UPDATE applications SET active = false WHERE id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            ApplicationEvent::Reactivated => {
                sqlx::query!("UPDATE applications SET active = true WHERE id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            ApplicationEvent::OptionsSet { options } => {
                sqlx::query!(
                    "UPDATE applications SET access_token_format = $2, offline_access = $3, consent_required = $4,
                         backchannel_logout_uri = $5, frontchannel_logout_uri = $6
                     WHERE id = $1",
                    id,
                    options.access_token_format.as_str(),
                    options.offline_access,
                    options.consent_required,
                    options.backchannel_logout_uri,
                    options.frontchannel_logout_uri,
                )
                .execute(&mut *connection)
                .await?;
            }
        }
    }
    Ok(())
}

/// Whether a URI hides nothing about where it leads: no userinfo (`https://app.example@evil.example/`), and nothing a
/// browser reads as something else – backslashes, white space and control characters.
pub(crate) fn plain(written: &str, parsed: &url::Url) -> bool {
    parsed.username().is_empty()
        && parsed.password().is_none()
        && !written.chars().any(|c| c == '\\' || c.is_whitespace() || c.is_control())
}

/// A redirect URI kernoid accepts: absolute, without userinfo or fragment; `https`, or `http` only for `localhost` and
/// loopback addresses (native apps, development); or a private scheme with a dot (`org.example.app:/callback`, RFC
/// 8252).
pub fn valid_redirect_uri(value: &str) -> bool {
    let Ok(uri) = url::Url::parse(value) else { return false };
    if uri.fragment().is_some() || !plain(value, &uri) {
        return false;
    }
    match uri.scheme() {
        "https" => uri.host().is_some(),
        "http" => match uri.host() {
            Some(url::Host::Domain(host)) => host == "localhost" || host.ends_with(".localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        scheme => scheme.contains('.'),
    }
}

fn checked_logout_uris(uris: &[String]) -> Result<Vec<String>> {
    if let Some((position, bad)) = uris.iter().enumerate().find(|(_, uri)| !valid_redirect_uri(uri)) {
        let refused = OidcError::InvalidRequest(format!("{bad:?} is not an acceptable redirect URI"));
        return Err(refused.at(format!("post_logout_redirect_uris/{position}")));
    }
    Ok(uris.to_vec())
}

/// Redirect URIs; a confidential application may have none – an API that only checks tokens (introspection).
fn checked_uris(uris: &[String], kind: Kind) -> Result<Vec<String>> {
    if kind == Kind::Saml && !uris.is_empty() {
        let refused = OidcError::InvalidRequest("a SAML application has no redirect URIs".into());
        return Err(refused.at("redirect_uris"));
    }
    if uris.is_empty() && kind == Kind::Public {
        let refused = OidcError::InvalidRequest("a public application needs at least one redirect URI".into());
        return Err(refused.at("redirect_uris"));
    }
    if let Some((position, bad)) = uris.iter().enumerate().find(|(_, uri)| !valid_redirect_uri(uri)) {
        let refused = OidcError::InvalidRequest(format!("{bad:?} is not an acceptable redirect URI"));
        return Err(refused.at(format!("redirect_uris/{position}")));
    }
    Ok(uris.to_vec())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationInfo {
    pub id: Uuid,
    /// The tenant it belongs to; none for the built-in client of kernoid's own apps.
    pub tenant: Option<Uuid>,
    /// The built-in client of kernoid's own apps: every account of the instance may use it.
    pub builtin: bool,
    pub instance: Uuid,
    pub name: String,
    pub kind: Kind,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub project: Option<Uuid>,
    pub mfa_required: bool,
    pub active: bool,
    pub options: AppOptions,
    /// The settings of one that speaks SAML.
    pub saml: Option<SamlApp>,
}

/// An application to register.
#[derive(Debug, Clone)]
pub struct NewApplication {
    pub project: Uuid,
    pub name: String,
    pub kind: Kind,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    /// For a confidential one: the secret it already has elsewhere, in place of a generated one.
    pub secret: Option<ClientSecret>,
    /// For one that speaks SAML, and only for that.
    pub saml: Option<SamlApp>,
}

/// What [`Oidc::update_application`] changes; what is `None` stays.
#[derive(Debug, Clone, Default)]
pub struct ApplicationUpdate {
    pub name: Option<String>,
    pub project: Option<Uuid>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub mfa_required: Option<bool>,
    pub active: Option<bool>,
    pub options: Option<AppOptions>,
    /// All of them; only for an application that speaks SAML.
    pub saml: Option<SamlApp>,
}

/// A client secret someone chose, for example a tool that keeps both sides of a client in one place. It is stored as a
/// plain SHA-256 like the generated ones, so it must be as hard to guess: only what looks random is taken.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientSecret(String);

impl std::fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientSecret(…)")
    }
}

/// The least a chosen secret must hold, judged by how its characters are spread.
const MIN_SECRET_BITS: f64 = 96.0;

impl ClientSecret {
    /// 32 to 256 visible ASCII characters, spread like at least 96 random bits. This catches words, repetitions and
    /// placeholders, not a secret made to look random; whoever chooses one answers for its randomness.
    pub fn new(secret: &str) -> Result<Self> {
        if !(32..=256).contains(&secret.len()) || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(OidcError::InvalidRequest("a client secret has 32 to 256 visible ASCII characters".into()));
        }
        if kernoid_crypt::secret::spread(secret) < MIN_SECRET_BITS {
            return Err(OidcError::InvalidRequest("the client secret is too easy to guess; use a random one".into()));
        }
        Ok(Self(secret.to_owned()))
    }
}

fn checked_options(options: &AppOptions, allow_private: bool) -> Result<AppOptions> {
    let mut options = options.clone();
    for uri in [&mut options.backchannel_logout_uri, &mut options.frontchannel_logout_uri] {
        *uri = uri.as_deref().map(str::trim).filter(|uri| !uri.is_empty()).map(str::to_owned);
    }
    if let Some(uri) = &options.backchannel_logout_uri {
        let refused = |why| OidcError::InvalidRequest(why).at("options/backchannel_logout_uri");
        let url = url::Url::parse(uri).map_err(|_| refused(format!("{uri:?} is not a URL")))?;
        crate::outbound::check_url(&url, allow_private).map_err(refused)?;
    }
    if let Some(uri) = &options.frontchannel_logout_uri
        && (!valid_redirect_uri(uri) || !uri.starts_with("https://") && !uri.starts_with("http://localhost"))
    {
        let refused = OidcError::InvalidRequest(format!("{uri:?} is not an acceptable front-channel logout URI"));
        return Err(refused.at("options/frontchannel_logout_uri"));
    }
    Ok(options)
}

fn valid_application_name(name: &str) -> Result<String> {
    let name = name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 200 || kernoid_accounts::text::shown(&name) != name {
        let refused = "a name has 1 to 200 characters, none of them invisible or turning the direction of writing";
        return Err(OidcError::InvalidRequest(refused.into()).at("name"));
    }
    Ok(name)
}

fn kind(value: &str) -> Kind {
    match value {
        "public" => Kind::Public,
        "saml" => Kind::Saml,
        _ => Kind::Confidential,
    }
}

/// The settings an application of `kind` gets, checked; only one that speaks SAML has some, and it must.
fn checked_saml(kind: Kind, saml: Option<&SamlApp>, allow_private: bool) -> Result<Option<SamlApp>> {
    let refused = |why: &str| Err(OidcError::InvalidRequest(why.to_owned()).at("saml"));
    match (kind, saml) {
        (Kind::Saml, None) => refused("a SAML application needs its SAML settings"),
        (Kind::Saml, Some(saml)) => {
            #[cfg(feature = "saml")]
            return crate::saml_idp::checked(saml, allow_private).map(Some);
            #[cfg(not(feature = "saml"))]
            {
                let _ = (saml, allow_private);
                refused("this kernoid is built without SAML")
            }
        }
        (_, Some(_)) => refused("only a SAML application has SAML settings"),
        (_, None) => Ok(None),
    }
}

fn no_logout_uris(uris: &[String]) -> Result<()> {
    match uris {
        [] => Ok(()),
        _ => {
            let refused = OidcError::InvalidRequest("a SAML application has no redirect URIs for logouts".into());
            Err(refused.at("post_logout_redirect_uris"))
        }
    }
}

/// Two applications of a tenant with the same entity ID: a message could not tell which it means.
fn entity_taken(error: OidcError) -> OidcError {
    match &error {
        OidcError::Internal(message) if message.contains("applications_saml_entity") => {
            OidcError::InvalidRequest("the tenant has an application with this entity ID already".into())
                .at("saml/entity_id")
        }
        _ => error,
    }
}

fn read_saml(stored: Option<serde_json::Value>) -> Result<Option<SamlApp>> {
    stored.map(serde_json::from_value).transpose().map_err(internal)
}

impl Oidc {
    /// Registers an application in a project of `tenant`; returns its id (the `client_id`) and, for a confidential
    /// one without a chosen secret, the generated one – shown this once.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_application(
        &self,
        tenant: Uuid,
        project: Uuid,
        name: &str,
        kind: Kind,
        redirect_uris: &[String],
        post_logout_redirect_uris: &[String],
        creator: &str,
    ) -> Result<(Uuid, Option<String>)> {
        let new = NewApplication {
            project,
            name: name.to_owned(),
            kind,
            redirect_uris: redirect_uris.to_vec(),
            post_logout_redirect_uris: post_logout_redirect_uris.to_vec(),
            secret: None,
            saml: None,
        };
        self.register_application(tenant, &new, creator).await
    }

    /// The same, with everything there is to say about a new application.
    pub async fn register_application(
        &self,
        tenant: Uuid,
        new: &NewApplication,
        creator: &str,
    ) -> Result<(Uuid, Option<String>)> {
        let NewApplication { project, kind, .. } = *new;
        let name = valid_application_name(&new.name)?;
        self.identity.project_of(tenant, project).await.at("project")?;
        let redirect_uris = checked_uris(&new.redirect_uris, kind)?;
        let post_logout_redirect_uris = checked_logout_uris(&new.post_logout_redirect_uris)?;
        if kind == Kind::Saml {
            no_logout_uris(&post_logout_redirect_uris)?;
        }
        let saml = checked_saml(kind, new.saml.as_ref(), self.allow_private)?;
        let instance = self.identity.tenant_instance(tenant).await?;
        let id = Uuid::now_v7();
        let (secret, secret_hash) = match (kind, &new.secret) {
            (Kind::Confidential, Some(chosen)) => (None, Some(lookup_hash(&chosen.0))),
            (Kind::Confidential, None) => {
                let secret = random_secret("kcs1.")?;
                let hash = lookup_hash(&secret);
                (Some(secret), Some(hash))
            }
            (Kind::Public | Kind::Saml, Some(_)) => {
                let why = "only a confidential application has a secret";
                return Err(OidcError::InvalidRequest(why.into()).at("secret"));
            }
            (Kind::Public | Kind::Saml, None) => (None, None),
        };
        let store = inline(move |connection, events| {
            Box::pin(async move {
                projection(connection, events).await?;
                if let Some(hash) = secret_hash {
                    sqlx::query!(
                        "INSERT INTO application_secrets (application_id, secret_hash) VALUES ($1, $2)",
                        id,
                        &hash[..],
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &id.to_string(),
                creator,
                |application: &Application| {
                    if application.exists {
                        return Err(OidcError::InvalidRequest("the application exists already".into()));
                    }
                    let mut events = vec![ApplicationEvent::Added {
                        name: name.clone(),
                        kind,
                        redirect_uris: redirect_uris.clone(),
                        post_logout_redirect_uris: post_logout_redirect_uris.clone(),
                        project,
                        saml: saml.clone(),
                    }];
                    if kind == Kind::Confidential {
                        events.push(ApplicationEvent::SecretChanged);
                    }
                    Ok(events)
                },
                store,
            )
            .await
            .map_err(command_error)
            .map_err(entity_taken)?;
        Ok((id, secret))
    }

    async fn application_command(
        &self,
        application: Uuid,
        creator: &str,
        decide: impl Fn(&Application) -> Result<Vec<ApplicationEvent>>,
    ) -> Result<()> {
        let info = self.application(application).await?;
        let decide = |state: &Application| if state.exists { decide(state) } else { Err(OidcError::InvalidClient) };
        // The built-in client is no aggregate; nobody changes it.
        let tenant = info.tenant.ok_or(OidcError::InvalidClient)?;
        self.events
            .execute_with(info.instance, tenant, &application.to_string(), creator, decide, |c, e| {
                Box::pin(projection(c, e))
            })
            .await
            .map(drop)
            .map_err(command_error)
    }

    /// Changes several things of an application in one command: they take effect together or not at all.
    pub async fn update_application(&self, application: Uuid, change: &ApplicationUpdate, creator: &str) -> Result<()> {
        let info = self.application(application).await?;
        let name = change.name.as_deref().map(valid_application_name).transpose()?;
        if let Some(project) = change.project {
            self.identity.project_of(info.tenant.ok_or(OidcError::InvalidClient)?, project).await.at("project")?;
        }
        let redirect_uris = change.redirect_uris.as_deref().map(|uris| checked_uris(uris, info.kind)).transpose()?;
        let logout_uris = change.post_logout_redirect_uris.as_deref().map(checked_logout_uris).transpose()?;
        let options = change.options.as_ref().map(|o| checked_options(o, self.allow_private)).transpose()?;
        if info.kind == Kind::Saml {
            no_logout_uris(logout_uris.as_deref().unwrap_or_default())?;
            // Tokens and OpenID Connect's logout: a SAML application has none of it, but may ask for consent.
            if let Some(options) = &options
                && *options != (AppOptions { consent_required: options.consent_required, ..AppOptions::default() })
            {
                let why = "of these options a SAML application has consent_required only";
                return Err(OidcError::InvalidRequest(why.into()).at("options"));
            }
        }
        let saml = match &change.saml {
            Some(saml) => checked_saml(info.kind, Some(saml), self.allow_private)?,
            None => None,
        };
        self.application_command(application, creator, |state| {
            let mut events = Vec::new();
            if let Some(name) = name.as_ref().filter(|new| **new != state.name) {
                events.push(ApplicationEvent::Renamed { name: name.clone() });
            }
            if let Some(project) = change.project.filter(|new| state.project != Some(*new)) {
                events.push(ApplicationEvent::ProjectSet { project });
            }
            if let Some(uris) = redirect_uris.as_ref().filter(|new| **new != state.redirect_uris) {
                events.push(ApplicationEvent::RedirectUrisSet { redirect_uris: uris.clone() });
            }
            if let Some(uris) = logout_uris.as_ref().filter(|new| **new != state.post_logout_redirect_uris) {
                events.push(ApplicationEvent::PostLogoutRedirectUrisSet { post_logout_redirect_uris: uris.clone() });
            }
            if let Some(required) = change.mfa_required.filter(|new| *new != state.mfa_required) {
                events.push(ApplicationEvent::MfaRequirementSet { required });
            }
            if let Some(options) = options.as_ref().filter(|new| **new != state.options) {
                events.push(ApplicationEvent::OptionsSet { options: options.clone() });
            }
            if let Some(saml) = saml.as_ref().filter(|new| state.saml.as_ref() != Some(*new)) {
                events.push(ApplicationEvent::SamlSet { saml: saml.clone() });
            }
            match (state.active, change.active) {
                (true, Some(false)) => events.push(ApplicationEvent::Deactivated),
                (false, Some(true)) => events.push(ApplicationEvent::Reactivated),
                _ => {}
            }
            Ok(events)
        })
        .await
        .map_err(entity_taken)
    }

    /// Removes an application with its secret, tokens and the consents to it. Its id is never used again.
    pub async fn remove_application(&self, application: Uuid, creator: &str) -> Result<()> {
        self.application_command(application, creator, |_| Ok(vec![ApplicationEvent::Removed])).await
    }

    /// Replaces the secret of a confidential application, by a chosen one or by a generated one, which it returns – shown
    /// this once.
    pub async fn new_client_secret(
        &self,
        application: Uuid,
        chosen: Option<&ClientSecret>,
        creator: &str,
    ) -> Result<Option<String>> {
        let info = self.application(application).await?;
        if info.kind != Kind::Confidential {
            return Err(OidcError::InvalidRequest("only a confidential application has a secret".into()));
        }
        let secret = if chosen.is_none() { Some(random_secret("kcs1.")?) } else { None };
        let hash = match (chosen, &secret) {
            (Some(ClientSecret(chosen)), _) => lookup_hash(chosen),
            (None, Some(secret)) => lookup_hash(secret),
            (None, None) => return Err(OidcError::InvalidClient),
        };
        let store = inline(move |connection, events| {
            Box::pin(async move {
                projection(connection, events).await?;
                sqlx::query!(
                    "INSERT INTO application_secrets (application_id, secret_hash) VALUES ($1, $2)
                     ON CONFLICT (application_id) DO UPDATE SET secret_hash = excluded.secret_hash, changed_at = now()",
                    application,
                    &hash[..],
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                info.instance,
                info.tenant.ok_or(OidcError::InvalidClient)?,
                &application.to_string(),
                creator,
                |state: &Application| match state.exists {
                    true => Ok(vec![ApplicationEvent::SecretChanged]),
                    false => Err(OidcError::InvalidClient),
                },
                store,
            )
            .await
            .map_err(command_error)?;
        Ok(secret)
    }

    pub async fn application(&self, application: Uuid) -> Result<ApplicationInfo> {
        let row = sqlx::query!(
            "SELECT a.id, a.tenant_id, a.instance_id, a.builtin, a.name, a.kind, a.redirect_uris, a.post_logout_redirect_uris, a.project_id, a.mfa_required, a.active,
                    a.access_token_format, a.offline_access, a.consent_required, a.backchannel_logout_uri, a.frontchannel_logout_uri, a.saml
             FROM applications a WHERE a.id = $1",
            application,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or(OidcError::InvalidClient)?;
        Ok(ApplicationInfo {
            id: row.id,
            tenant: row.tenant_id,
            builtin: row.builtin,
            instance: row.instance_id,
            name: row.name,
            kind: kind(&row.kind),
            redirect_uris: row.redirect_uris,
            post_logout_redirect_uris: row.post_logout_redirect_uris,
            project: row.project_id,
            mfa_required: row.mfa_required,
            active: row.active,
            options: AppOptions {
                access_token_format: if row.access_token_format == "jwt" {
                    TokenFormat::Jwt
                } else {
                    TokenFormat::Opaque
                },
                offline_access: row.offline_access,
                consent_required: row.consent_required,
                backchannel_logout_uri: row.backchannel_logout_uri,
                frontchannel_logout_uri: row.frontchannel_logout_uri,
            },
            saml: read_saml(row.saml)?,
        })
    }

    /// The tenant's applications by name.
    pub async fn applications(&self, tenant: Uuid) -> Result<Vec<ApplicationInfo>> {
        let mut list = self.applications_page(tenant, &Page::all()).await?.items;
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// A page of them, in the order of their creation.
    pub async fn applications_page(&self, tenant: Uuid, page: &Page) -> Result<Paged<ApplicationInfo>> {
        let rows = sqlx::query!(
            "SELECT a.id, a.tenant_id, a.instance_id, a.builtin, a.name, a.kind, a.redirect_uris, a.post_logout_redirect_uris, a.project_id, a.mfa_required, a.active,
                    a.access_token_format, a.offline_access, a.consent_required, a.backchannel_logout_uri, a.frontchannel_logout_uri, a.saml
             FROM applications a WHERE a.tenant_id = $1 AND ($2::uuid IS NULL OR a.id > $2) ORDER BY a.id LIMIT $3",
            tenant,
            page.after_id()?,
            page.rows(),
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let list = rows
            .into_iter()
            .map(|row| {
                Ok(ApplicationInfo {
                    id: row.id,
                    tenant: row.tenant_id,
                    builtin: row.builtin,
                    instance: row.instance_id,
                    name: row.name,
                    kind: kind(&row.kind),
                    redirect_uris: row.redirect_uris,
                    post_logout_redirect_uris: row.post_logout_redirect_uris,
                    project: row.project_id,
                    mfa_required: row.mfa_required,
                    active: row.active,
                    options: AppOptions {
                        access_token_format: if row.access_token_format == "jwt" {
                            TokenFormat::Jwt
                        } else {
                            TokenFormat::Opaque
                        },
                        offline_access: row.offline_access,
                        consent_required: row.consent_required,
                        backchannel_logout_uri: row.backchannel_logout_uri,
                        frontchannel_logout_uri: row.frontchannel_logout_uri,
                    },
                    saml: read_saml(row.saml)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(page.of(list, |item| item.id.to_string()))
    }

    /// Checks the client of a token request: a confidential one with its secret, a public one without.
    pub(crate) async fn authenticate_client(
        &self,
        instance: Uuid,
        client_id: &str,
        secret: Option<&str>,
    ) -> Result<ApplicationInfo> {
        let id = Uuid::parse_str(client_id).map_err(|_| OidcError::InvalidClient)?;
        let application = self.application(id).await?;
        if application.instance != instance || !application.active {
            return Err(OidcError::InvalidClient);
        }
        match (application.kind, secret) {
            (Kind::Public, None) => Ok(application),
            (Kind::Saml, _) | (Kind::Public, Some(_)) => Err(OidcError::InvalidClient),
            (Kind::Confidential, None) => Err(OidcError::InvalidClient),
            (Kind::Confidential, Some(secret)) => {
                let stored = sqlx::query_scalar!(
                    "SELECT secret_hash FROM application_secrets WHERE application_id = $1",
                    application.id,
                )
                .fetch_optional(self.pool())
                .await
                .map_err(internal)?
                .ok_or(OidcError::InvalidClient)?;
                if kernoid_crypt::secret::eq(&stored, &lookup_hash(secret)) {
                    kernoid_accounts::recognised::mark();
                    Ok(application)
                } else {
                    Err(OidcError::InvalidClient)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        for good in [
            "https://app.example.org/callback",
            "https://app.example.org/callback?x=1",
            "http://localhost:8080/callback",
            "http://127.0.0.1:4711/cb",
            "http://[::1]/cb",
            "org.example.app:/callback",
        ] {
            assert!(valid_redirect_uri(good), "{good}");
        }
        for bad in [
            "",
            "/callback",
            "https://app.example.org/callback#fragment",
            "http://app.example.org/callback",
            "http://192.168.1.10/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "myapp:/callback",
            "https://app.example.org@evil.example/callback",
            "https://user:secret@app.example.org/callback",
            "http://127.0.0.1:80@evil.example/cb",
            "http://user@127.0.0.1/cb",
            "http://[::1]@localhost/cb",
            "org.example.app://user@host/callback",
            "https://app.example.org\\@evil.example/callback",
            "https://app.example.org/call\nback",
        ] {
            assert!(!valid_redirect_uri(bad), "{bad}");
        }
    }

    #[test]
    fn a_chosen_secret_must_look_random() {
        for good in ["f3b1c9d07e6a4852b0d4e1f7a29c6b38", "q8Zr2Lx0Vt7Yb4Nk9Wm3Hd6Jc1Pf5SgT"] {
            assert!(ClientSecret::new(good).is_ok(), "{good}");
        }
        let long = "ab".repeat(40);
        for bad in ["f3b1c9d07e6a4852", "changemechangemechangemechangeme", &long, "f3b1c9d07e6a4852 b0d4e1f7a29c6b38"]
        {
            assert!(ClientSecret::new(bad).is_err(), "{bad}");
        }
        assert!(!format!("{:?}", ClientSecret::new("f3b1c9d07e6a4852b0d4e1f7a29c6b38").unwrap()).contains("f3b1"));
    }
}
