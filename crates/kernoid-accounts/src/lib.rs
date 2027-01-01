// SPDX-License-Identifier: AGPL-3.0-or-later
//! Identity: instances, tenants, accounts, sessions, groups, roles and projects (KPR 0001).
//!
//! - An **instance** is reached under its domains; [`Identity::instance_by_host`] finds it for a request. A domain
//!   names one instance in the whole installation.
//! - A **tenant** belongs to an instance and owns mail domains. A domain is claimed first and used only once the
//!   tenant has proved it through DNS: a TXT record `_kernoid-challenge.<domain>` with the value
//!   `kernoid-verification=<token>`. Any tenant may claim a domain; only one can have it verified.
//!
//! Read models are written in the transaction of the events (inline projections), so lookups are current at once
//! and PostgreSQL enforces the uniqueness rules.

/// Where the built-in client of kernoid's own apps may send the browser back: the apps' private scheme (RFC 8252,
/// 7.1) and the loopback addresses, on any port (7.3).
pub const APPS_REDIRECT_URIS: [&str; 3] =
    ["dev.kernoid.kernoid:/oauth", "http://127.0.0.1/oauth", "http://[::1]/oauth"];

pub mod account;
mod address;
pub mod admin;
pub mod admin_token;
pub mod app_login;
pub mod app_password;
pub mod attributes;
pub mod audit;
pub mod bootstrap;
pub mod consent;
pub mod contact;
pub mod directory;
mod dns;
mod domain;
pub mod erasable;
pub mod file_link;
pub mod grants;
pub mod group;
pub mod guard;
pub mod idempotency;
pub mod instance;
pub mod language;
pub mod limits;
pub mod link;
pub mod logged_in;
pub mod login;
pub mod mfa;
pub mod notify;
pub mod openpgp;
pub mod overview;
pub mod page;
pub mod passkey;
mod password;
pub mod password_link;
pub mod policies;
pub mod project;
pub mod provisioning;
pub mod quota;
pub mod recognised;
pub mod registration;
mod removal;
pub mod role;
pub mod service;
pub mod services;
pub mod session;
pub mod shared;
pub mod tenant;
pub mod text;
pub mod throttle;
pub mod token;
pub mod version;
pub mod webhooks;

pub use address::{Address, InvalidAddress};
pub use dns::{DnsResolver, TxtLookup, system_resolver};
pub use domain::{DomainName, InvalidDomain};
pub use password::{MAX_BYTES as PASSWORD_MAX_BYTES, MIN_CHARS as PASSWORD_MIN_CHARS, refuse_leaked};

use jiff::Timestamp;
use kernoid_crypt::secret;
use kernoid_store::events::{
    EventStore,
    aggregate::{CommandError, Loaded},
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    instance::{Instance, InstanceEvent},
    page::{Page, Paged},
    tenant::{Tenant, TenantEvent},
};

/// Where a tenant publishes the proof that a domain is theirs.
pub const CHALLENGE_LABEL: &str = "_kernoid-challenge";
const CHALLENGE_PREFIX: &str = "kernoid-verification=";

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("{0} does not exist")]
    NotFound(&'static str),
    #[error("{0} exists already")]
    Exists(&'static str),
    #[error("{0} is in use elsewhere")]
    DomainTaken(DomainName),
    #[error("{0} is in use elsewhere")]
    AddressTaken(Address),
    /// Wrong address or password – deliberately not saying which.
    #[error("the address or the password is wrong")]
    InvalidCredentials,
    /// A TOTP code that is wrong, too old or already used.
    #[error("the code is not valid or was used already")]
    InvalidCode,
    /// A passkey that did not pass: unknown, not verified, from another site, or a challenge used up.
    #[error("the passkey was not accepted")]
    PasskeyRejected,
    /// Adding or removing a way to log in needs a session from the last minutes.
    #[error("log in again to do this")]
    RecentLoginRequired,
    /// The right password, but the account or its tenant is deactivated.
    #[error("the account is deactivated")]
    AccountDeactivated,
    /// Too many failed attempts for this login name or client address.
    #[error("too many failed attempts; try again in {} seconds", retry_after.as_secs())]
    TooManyAttempts { retry_after: std::time::Duration },
    /// The token is wrong, or its session expired or ended – deliberately not saying which.
    #[error("the session is not valid")]
    InvalidSession,
    /// The session is valid, but its account lacks the permission.
    #[error("this needs the permission {0}")]
    Forbidden(role::Permission),
    /// The access token is valid, but was not given this scope.
    #[error("the access token lacks the scope {0}")]
    MissingScope(&'static str),
    /// The session has passed only one factor, and the tenant requires a second – or the account has one, and the change
    /// is about how it logs in.
    #[error("this needs a login with a second factor")]
    MfaRequired,
    /// It takes a session: neither an application's login nor a password a program has is enough.
    #[error("log in with a browser to do this: an app's login is not enough")]
    SessionRequired,
    #[error("another request had this idempotency key")]
    KeyReused,
    #[error("a request with this idempotency key is still being worked on")]
    InProgress,
    /// The object is no longer at the version the client named (`If-Match`).
    #[error("it has changed since; read it again")]
    Changed,
    #[error("{0}")]
    Refused(String),
    /// A policy of the administration does not allow it (KPR 0027).
    #[error("{message}")]
    Policy {
        policy: String,
        /// The level that says so; none: the default.
        origin: Option<kernoid_core::policy::Level>,
        message: String,
    },
    #[error("verification failed: {0}")]
    Verification(String),
    /// The error is about one member of the request (KPR 0024, 4), named as the REST API names it, with `/` between
    /// the levels: `address`, `members/3`.
    #[error("{error}")]
    At { member: String, error: Box<IdentityError> },
    #[error(transparent)]
    Store(kernoid_store::events::Error),
}

impl IdentityError {
    /// [`at`](Self::at) for one item of a list: `member/item`. Whoever knows the list as the request gave it puts the
    /// item's position in the item's place.
    #[must_use]
    pub fn at_item(self, member: &str, item: impl std::fmt::Display) -> Self {
        self.at(format!("{member}/{item}"))
    }

    /// Says which member of the request is at fault – where the error is about what the request says, and nothing
    /// named the member more exactly before.
    #[must_use]
    pub fn at(self, member: impl Into<String>) -> Self {
        match self {
            Self::NotFound(_)
            | Self::Exists(_)
            | Self::DomainTaken(_)
            | Self::AddressTaken(_)
            | Self::Refused(_)
            | Self::Verification(_) => Self::At { member: member.into(), error: Box::new(self) },
            other => other,
        }
    }

    /// [`at_item`](Self::at_item) names an item of `list`: its position in the list takes its place, as a JSON Pointer
    /// wants it.
    #[must_use]
    pub fn positioned<T: std::fmt::Display>(self, member: &str, list: impl IntoIterator<Item = T>) -> Self {
        match self {
            Self::At { member: named, error } => {
                let item = named.strip_prefix(member).and_then(|rest| rest.strip_prefix('/'));
                let position = item.and_then(|item| list.into_iter().position(|known| known.to_string() == item));
                let named = position.map(|position| format!("{member}/{position}")).unwrap_or(named);
                Self::At { member: named, error }
            }
            other => other,
        }
    }

    /// Gives the member at fault another name, where one API – or one operation – calls it differently.
    #[must_use]
    pub fn renamed(self, names: &[(&str, &str)]) -> Self {
        match self {
            Self::At { member, error } => {
                let name = names.iter().find(|(from, _)| *from == member).map(|(_, to)| (*to).to_owned());
                Self::At { member: name.unwrap_or(member), error }
            }
            other => other,
        }
    }

    /// The error itself, whichever member it is about.
    pub fn cause(&self) -> &Self {
        match self {
            Self::At { error, .. } => error.cause(),
            error => error,
        }
    }

    pub fn into_cause(self) -> Self {
        match self {
            Self::At { error, .. } => error.into_cause(),
            error => error,
        }
    }
}

/// An error that can say which member of a request it is about.
pub trait MemberError {
    #[must_use]
    fn about(self, member: String) -> Self;
}

impl MemberError for IdentityError {
    fn about(self, member: String) -> Self {
        self.at(member)
    }
}

/// [`IdentityError::at`] for a result.
pub trait AtMember {
    #[must_use]
    fn at(self, member: impl Into<String>) -> Self;
}

impl<T, E: MemberError> AtMember for std::result::Result<T, E> {
    fn at(self, member: impl Into<String>) -> Self {
        self.map_err(|error| error.about(member.into()))
    }
}

impl From<secret::NoRandomness> for IdentityError {
    fn from(_: secret::NoRandomness) -> Self {
        IdentityError::Refused("no randomness available".into())
    }
}

impl From<kernoid_store::events::Error> for IdentityError {
    /// A guard's refusal is the identity's own error again; anything else is the store's.
    fn from(error: kernoid_store::events::Error) -> Self {
        match error {
            kernoid_store::events::Error::Refused(refusal) => match refusal.downcast::<Self>() {
                Ok(refusal) => *refusal,
                Err(other) => Self::Store(kernoid_store::events::Error::Refused(other)),
            },
            other => Self::Store(other),
        }
    }
}

impl From<sqlx::Error> for IdentityError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

impl From<CommandError<IdentityError>> for IdentityError {
    fn from(error: CommandError<IdentityError>) -> Self {
        match error {
            CommandError::Refused(error) => error,
            CommandError::Store(error) => error.into(),
        }
    }
}

pub(crate) type Result<T> = std::result::Result<T, IdentityError>;

/// Turns a command's failure into an [`IdentityError`]; a broken uniqueness rule means the domain is taken.
fn command_error(error: CommandError<IdentityError>, domain: Option<&DomainName>) -> IdentityError {
    match error {
        CommandError::Store(kernoid_store::events::Error::Database(sqlx::Error::Database(database)))
            if database.is_unique_violation() && domain.is_some() =>
        {
            IdentityError::DomainTaken(domain.expect("checked").clone()).at("domain")
        }
        other => other.into(),
    }
}

pub(crate) fn valid_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(IdentityError::Refused("a name has 1 to 200 characters and no control characters".into()));
    }
    Ok(name.to_owned())
}

fn valid_module(module: &str, known: &[&str]) -> Result<()> {
    if !known.contains(&module) {
        return Err(IdentityError::Refused(format!("there is no module {module:?}")).at("module"));
    }
    Ok(())
}

/// A token of 192 random bits in hex.
fn random_token() -> Result<String> {
    Ok(kernoid_codec::base64::hex::encode(secret::random::<24>()?))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceInfo {
    pub id: Uuid,
    pub name: String,
    pub primary_domain: String,
    /// The instance's own login UI, if it has one (otherwise kernoid's at `/login`).
    pub login_ui: Option<String>,
    /// The WebAuthn RP ID of its passkeys.
    pub passkey_rp_id: String,
    /// All its domains, primary first.
    pub domains: Vec<String>,
}

/// See [`Identity::mfa_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaStatus {
    /// The tenant requires a second factor.
    pub required: bool,
    /// The account has one: TOTP that was confirmed, or a passkey. Recovery codes stand in for one and are none by
    /// themselves.
    pub has_factor: bool,
    /// The account has none yet and may log in without one until then.
    pub grace_until: Option<Timestamp>,
}

impl MfaStatus {
    /// Whether a login that passed `checks` has to pass a second factor before it reaches anything (KPR 0003, 12): where
    /// the tenant requires one and the grace period is over, or `besides` something else does – an application, another
    /// tenant that is administered –, and where the account has set one up. The last does not go for a login at an
    /// identity provider, which asks for what it holds necessary.
    pub fn asks(self, checks: &[String], besides: bool) -> bool {
        let provider = checks.iter().any(|check| check == session::CHECK_IDP);
        !session::is_multi_factor(checks)
            && (besides || (self.required && self.grace_until.is_none()) || (self.has_factor && !provider))
    }

    /// Whether a login that passed `checks` has to pass the account's own second factor before it changes what lets
    /// somebody in: always if the account has one. What a provider asked for does not count here.
    pub fn asks_own(self, checks: &[String]) -> bool {
        self.has_factor && !session::has_own_factor(checks)
    }

    /// Whether a second factor – one the account has, or one set up now – would add anything to a login that passed
    /// `checks`.
    pub fn can_add(self, checks: &[String]) -> bool {
        self.asks_own(checks) || !session::is_multi_factor(checks)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantInfo {
    pub instance: Uuid,
    pub id: Uuid,
    pub name: String,
    pub active: bool,
}

/// What [`Identity::update_tenant`] changes; what is `None` stays.
#[derive(Debug, Clone, Default)]
pub struct TenantUpdate {
    pub name: Option<String>,
    pub mfa_required: Option<bool>,
    pub mfa_grace_days: Option<u32>,
    pub active: Option<bool>,
}

/// What [`Identity::update_instance`] changes; what is `None` stays.
#[derive(Debug, Clone, Default)]
pub struct InstanceUpdate {
    pub name: Option<String>,
    /// Where people without an address of a tenant register; `Some(None)`: nowhere.
    pub registration_tenant: Option<Option<Uuid>>,
}

#[derive(Debug, Clone)]
pub struct Identity {
    events: EventStore,
    /// Seals secrets kernoid must read again (TOTP); without it, TOTP is not available.
    secrets: Option<kernoid_store::MainKeys>,
    /// Under which conditions commands take effect (see [`guard`]).
    conditions: Option<std::sync::Arc<guard::Conditions>>,
}

impl Identity {
    pub fn new(events: EventStore) -> Self {
        Self { events, secrets: None, conditions: None }
    }

    /// With the main keys, for TOTP – and for the erasable members of account events (KPR 0020, 2.3): a store without
    /// an [`Erasure`](kernoid_store::events::erasure::Erasure) is given kernoid-privacy's.
    pub fn with_secrets(events: EventStore, secrets: kernoid_store::MainKeys) -> Self {
        let events = match events.erasure() {
            Some(_) => events,
            None => {
                let pool = events.pool().clone();
                events.with_erasure(kernoid_platform::privacy::erasure(pool, secrets.clone()))
            }
        };
        Self { events, secrets: Some(secrets), conditions: None }
    }

    /// The store of events this identity writes to.
    pub fn events(&self) -> &EventStore {
        &self.events
    }

    pub(crate) fn pool(&self) -> &PgPool {
        self.events.pool()
    }

    async fn instance_command(
        &self,
        instance: Uuid,
        creator: &str,
        domain: Option<&DomainName>,
        decide: impl Fn(&Instance) -> Result<Vec<InstanceEvent>>,
    ) -> Result<()> {
        self.events
            .execute_with(instance, instance, &instance.to_string(), creator, decide, |c, e| {
                Box::pin(instance::project(c, e))
            })
            .await
            .map(drop)
            .map_err(|error| command_error(error, domain))
    }

    async fn tenant_command(
        &self,
        instance: Uuid,
        tenant: Uuid,
        creator: &str,
        domain: Option<&DomainName>,
        decide: impl Fn(&Tenant) -> Result<Vec<TenantEvent>>,
    ) -> Result<()> {
        self.events
            .execute_with(instance, tenant, &tenant.to_string(), creator, decide, |c, e| {
                Box::pin(tenant::project(c, e))
            })
            .await
            .map(drop)
            .map_err(|error| command_error(error, domain))
    }

    // Instances

    /// Creates an instance reached under `domain`; returns its id.
    pub async fn add_instance(&self, name: &str, domain: &DomainName, creator: &str) -> Result<Uuid> {
        let name = valid_name(name).at("name")?;
        let id = Uuid::now_v7();
        self.instance_command(id, creator, Some(domain), |instance| {
            if instance.exists {
                return Err(IdentityError::Exists("the instance"));
            }
            Ok(vec![InstanceEvent::Added { name: name.clone(), domain: domain.clone() }])
        })
        .await?;
        Ok(id)
    }

    /// Sends logins to a login UI of the instance's own: an HTTPS URL (HTTP only on `localhost`) without query or
    /// fragment; kernoid adds `authRequest` to it, and allows its origin to call the API from the browser.
    pub async fn set_login_ui(&self, instance: Uuid, url: Option<&str>, creator: &str) -> Result<()> {
        let url = match url.map(str::trim).filter(|url| !url.is_empty()) {
            None => None,
            Some(url) => {
                let parsed = url::Url::parse(url)
                    .map_err(|_| IdentityError::Refused(format!("{url:?} is not a URL")).at("url"))?;
                let local = parsed.scheme() == "http" && parsed.host_str() == Some("localhost");
                if !(parsed.scheme() == "https" || local)
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || !parsed.username().is_empty()
                    || url.len() > 2000
                {
                    let refused = "the login UI is an HTTPS URL without query, fragment or user";
                    return Err(IdentityError::Refused(refused.into()).at("url"));
                }
                Some(parsed.to_string())
            }
        };
        self.instance_command(instance, creator, None, |state| {
            existing_instance(state)?;
            Ok(if state.login_ui == url { Vec::new() } else { vec![InstanceEvent::LoginUiSet { url: url.clone() }] })
        })
        .await
    }

    pub async fn rename_instance(&self, instance: Uuid, name: &str, creator: &str) -> Result<()> {
        let name = valid_name(name).at("name")?;
        self.instance_command(instance, creator, None, |state| {
            existing_instance(state)?;
            Ok(vec![InstanceEvent::Renamed { name: name.clone() }])
        })
        .await
    }

    /// Changes several things of an instance in one command: they take effect together or not at all.
    pub async fn update_instance(&self, instance: Uuid, change: &InstanceUpdate, creator: &str) -> Result<()> {
        let name = change.name.as_deref().map(valid_name).transpose().at("name")?;
        if let Some(Some(tenant)) = change.registration_tenant
            && self.tenant_instance(tenant).await.ok() != Some(instance)
        {
            return Err(IdentityError::NotFound("the tenant").at("tenant"));
        }
        self.instance_command(instance, creator, None, |state| {
            existing_instance(state)?;
            let mut events = Vec::new();
            if let Some(name) = name.as_ref().filter(|name| **name != state.name) {
                events.push(InstanceEvent::Renamed { name: name.clone() });
            }
            if let Some(tenant) = change.registration_tenant.filter(|new| *new != state.registration_tenant) {
                events.push(InstanceEvent::RegistrationTenantSet { tenant });
            }
            Ok(events)
        })
        .await
    }

    pub async fn add_instance_domain(&self, instance: Uuid, domain: &DomainName, creator: &str) -> Result<()> {
        self.instance_command(instance, creator, Some(domain), |state| {
            existing_instance(state)?;
            if state.domains.contains(domain) {
                return Err(IdentityError::Exists("the domain").at("domain"));
            }
            Ok(vec![InstanceEvent::DomainAdded { domain: domain.clone() }])
        })
        .await
    }

    /// Removes a domain; the primary domain cannot be removed – set another one first –, nor the last domain the
    /// passkey RP ID covers.
    pub async fn remove_instance_domain(&self, instance: Uuid, domain: &DomainName, creator: &str) -> Result<()> {
        self.instance_command(instance, creator, None, |state| {
            existing_instance(state)?;
            if !state.domains.contains(domain) {
                return Err(IdentityError::NotFound("the domain"));
            }
            if state.primary.as_ref() == Some(domain) {
                return Err(IdentityError::Refused("the primary domain cannot be removed".into()));
            }
            if let Some(rp_id) = &state.passkey_rp_id
                && !state.domains.iter().any(|other| other != domain && instance::rp_id_covers(rp_id, other))
            {
                return Err(IdentityError::Refused(format!(
                    "passkeys are bound to {rp_id}; set another passkey RP ID first"
                )));
            }
            Ok(vec![InstanceEvent::DomainRemoved { domain: domain.clone() }])
        })
        .await
    }

    /// Binds new passkeys to another RP ID: one of the instance's domains or a parent domain of one. Passkeys
    /// registered under the former RP ID no longer work – their accounts need another way in (a password, recovery
    /// codes, an administrator resetting their factors).
    pub async fn set_passkey_rp_id(&self, instance: Uuid, rp_id: &DomainName, creator: &str) -> Result<()> {
        self.instance_command(instance, creator, None, |state| {
            existing_instance(state)?;
            if !state.domains.iter().any(|domain| instance::rp_id_covers(rp_id, domain)) {
                let refused = format!("{rp_id} is neither a domain of the instance nor a parent domain of one");
                return Err(IdentityError::Refused(refused).at("rp_id"));
            }
            Ok(if state.passkey_rp_id.as_ref() == Some(rp_id) {
                Vec::new()
            } else {
                vec![InstanceEvent::PasskeyRpIdSet { rp_id: rp_id.clone() }]
            })
        })
        .await
    }

    pub async fn set_primary_domain(&self, instance: Uuid, domain: &DomainName, creator: &str) -> Result<()> {
        self.instance_command(instance, creator, None, |state| {
            existing_instance(state)?;
            if !state.domains.contains(domain) {
                return Err(IdentityError::NotFound("the domain").at("domain"));
            }
            if state.primary.as_ref() == Some(domain) {
                return Ok(Vec::new());
            }
            Ok(vec![InstanceEvent::PrimaryDomainSet { domain: domain.clone() }])
        })
        .await
    }

    pub async fn instance(&self, instance: Uuid) -> Result<Loaded<Instance>> {
        let loaded = self.events.load::<Instance>(instance, &instance.to_string()).await?;
        if !loaded.state.exists {
            return Err(IdentityError::NotFound("the instance"));
        }
        Ok(loaded)
    }

    /// The instance reached under `host` (a host name, as the request named it, without port).
    pub async fn instance_by_host(&self, host: &str) -> Result<Option<InstanceInfo>> {
        let Ok(domain) = DomainName::parse(host) else { return Ok(None) };
        let row = sqlx::query!(
            r#"SELECT i.id, i.name, i.login_ui_url, i.passkey_rp_id, p.domain AS "primary_domain?",
                      ARRAY(SELECT x.domain FROM instance_domains x WHERE x.instance_id = i.id
                            ORDER BY x.is_primary DESC, x.domain) AS "domains!"
               FROM instance_domains d
               JOIN instances i ON i.id = d.instance_id
               LEFT JOIN instance_domains p ON p.instance_id = i.id AND p.is_primary
               WHERE d.domain = $1"#,
            domain.as_str(),
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|row| InstanceInfo {
            id: row.id,
            name: row.name,
            passkey_rp_id: row.passkey_rp_id.or_else(|| row.primary_domain.clone()).unwrap_or_default(),
            primary_domain: row.primary_domain.unwrap_or_default(),
            login_ui: row.login_ui_url,
            domains: row.domains,
        }))
    }

    pub async fn instances(&self) -> Result<Vec<InstanceInfo>> {
        let rows = sqlx::query!(
            r#"SELECT i.id, i.name, i.login_ui_url, i.passkey_rp_id, p.domain AS "primary_domain?",
                      ARRAY(SELECT x.domain FROM instance_domains x WHERE x.instance_id = i.id
                            ORDER BY x.is_primary DESC, x.domain) AS "domains!"
               FROM instances i LEFT JOIN instance_domains p ON p.instance_id = i.id AND p.is_primary
               ORDER BY i.name, i.id"#
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| InstanceInfo {
                id: row.id,
                name: row.name,
                passkey_rp_id: row.passkey_rp_id.or_else(|| row.primary_domain.clone()).unwrap_or_default(),
                primary_domain: row.primary_domain.unwrap_or_default(),
                login_ui: row.login_ui_url,
                domains: row.domains,
            })
            .collect())
    }

    // Tenants

    /// Creates a tenant in `instance`; returns its id.
    pub async fn add_tenant(&self, instance: Uuid, name: &str, creator: &str) -> Result<Uuid> {
        let name = valid_name(name).at("name")?;
        self.instance(instance).await?;
        let id = Uuid::now_v7();
        self.tenant_command(instance, id, creator, None, |tenant| {
            if tenant.exists || tenant.removed {
                return Err(IdentityError::Exists("the tenant"));
            }
            Ok(vec![TenantEvent::Added { instance, name: name.clone() }])
        })
        .await?;
        Ok(id)
    }

    pub async fn rename_tenant(&self, instance: Uuid, tenant: Uuid, name: &str, creator: &str) -> Result<()> {
        let name = valid_name(name).at("name")?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            existing_tenant(state)?;
            Ok(vec![TenantEvent::Renamed { name: name.clone() }])
        })
        .await
    }

    /// Changes a tenant's name, second-factor policy and state in one command; what is `None` stays.
    pub async fn update_tenant(
        &self,
        instance: Uuid,
        tenant: Uuid,
        change: &TenantUpdate,
        creator: &str,
    ) -> Result<()> {
        let name = change.name.as_deref().map(valid_name).transpose().at("name")?;
        if change.mfa_grace_days.is_some_and(|days| days > 365) {
            return Err(IdentityError::Refused("a grace period is at most 365 days".into()).at("mfa_grace_days"));
        }
        let identity = self.under(|c| {
            c.instance = Some(instance);
            if change.active == Some(false) {
                c.keep_admin.get_or_insert_default();
            }
        });
        identity
            .tenant_command(instance, tenant, creator, None, |state| {
                existing_tenant(state)?;
                let mut events = Vec::new();
                if let Some(name) = name.as_ref().filter(|name| **name != state.name) {
                    events.push(TenantEvent::Renamed { name: name.clone() });
                }
                if let Some(required) = change.mfa_required.filter(|required| *required != state.mfa_required) {
                    events.push(TenantEvent::MfaRequirementSet { required });
                }
                if let Some(days) = change.mfa_grace_days.filter(|days| *days != state.mfa_grace_days) {
                    events.push(TenantEvent::MfaGraceSet { days });
                }
                match (state.active, change.active) {
                    (true, Some(false)) => events.push(TenantEvent::Deactivated),
                    (false, Some(true)) => events.push(TenantEvent::Reactivated),
                    _ => {}
                }
                Ok(events)
            })
            .await
    }

    /// Deactivates or reactivates a tenant; nothing happens if it is already in that state.
    pub async fn set_tenant_active(&self, instance: Uuid, tenant: Uuid, active: bool, creator: &str) -> Result<()> {
        let identity = self.under(|c| {
            c.instance = Some(instance);
            if !active {
                c.keep_admin.get_or_insert_default();
            }
        });
        identity
            .tenant_command(instance, tenant, creator, None, |state| {
                existing_tenant(state)?;
                Ok(match (state.active, active) {
                    (true, false) => vec![TenantEvent::Deactivated],
                    (false, true) => vec![TenantEvent::Reactivated],
                    _ => Vec::new(),
                })
            })
            .await
    }

    /// Claims `domain` for the tenant; returns the token to publish (see [`CHALLENGE_LABEL`]).
    pub async fn add_tenant_domain(
        &self,
        instance: Uuid,
        tenant: Uuid,
        domain: &DomainName,
        creator: &str,
    ) -> Result<String> {
        let token = random_token()?;
        self.tenant_command(instance, tenant, creator, Some(domain), |state| {
            existing_tenant(state)?;
            if !state.active {
                return Err(IdentityError::Refused("the tenant is deactivated".into()));
            }
            if state.domains.contains_key(domain) {
                return Err(IdentityError::Exists("the domain").at("domain"));
            }
            Ok(vec![TenantEvent::DomainAdded { domain: domain.clone(), token: token.clone() }])
        })
        .await?;
        Ok(token)
    }

    /// Looks up the tenant's proof in DNS and, if it is there, marks the domain verified. Fails if another tenant
    /// has verified the domain first.
    pub async fn verify_tenant_domain(
        &self,
        instance: Uuid,
        tenant: Uuid,
        domain: &DomainName,
        dns: &impl TxtLookup,
        creator: &str,
    ) -> Result<()> {
        let loaded = self.events.load::<Tenant>(instance, &tenant.to_string()).await?;
        existing_tenant(&loaded.state)?;
        let claim = loaded.state.domains.get(domain).ok_or(IdentityError::NotFound("the domain"))?;
        if claim.verified {
            return Ok(());
        }
        let name = format!("{CHALLENGE_LABEL}.{domain}");
        let expected = format!("{CHALLENGE_PREFIX}{}", claim.token);
        let records = dns.txt(&name).await.map_err(IdentityError::Verification)?;
        if !records.iter().any(|record| record.trim() == expected) {
            return Err(IdentityError::Verification(format!("no TXT record {name} with the value {expected}")));
        }
        let token = claim.token.clone();
        self.tenant_command(instance, tenant, creator, Some(domain), |state| {
            existing_tenant(state)?;
            match state.domains.get(domain) {
                // Only the claim that was checked: a domain removed and claimed again has a new token.
                Some(claim) if claim.token == token && !claim.verified => {
                    Ok(vec![TenantEvent::DomainVerified { domain: domain.clone() }])
                }
                Some(claim) if claim.verified => Ok(Vec::new()),
                _ => Err(IdentityError::Refused("the domain changed while it was verified".into())),
            }
        })
        .await
    }

    /// Marks a claimed domain verified without asking DNS – for operators, when a domain has no public DNS (an
    /// internal name) or was checked by other means. The event names who did it; uniqueness still holds.
    pub async fn trust_tenant_domain(
        &self,
        instance: Uuid,
        tenant: Uuid,
        domain: &DomainName,
        creator: &str,
    ) -> Result<()> {
        self.tenant_command(instance, tenant, creator, Some(domain), |state| {
            existing_tenant(state)?;
            match state.domains.get(domain) {
                None => Err(IdentityError::NotFound("the domain")),
                Some(claim) if claim.verified => Ok(Vec::new()),
                Some(_) => Ok(vec![TenantEvent::DomainVerified { domain: domain.clone() }]),
            }
        })
        .await
    }

    /// Removes a domain from the tenant – unless addresses still use it.
    pub async fn remove_tenant_domain(
        &self,
        instance: Uuid,
        tenant: Uuid,
        domain: &DomainName,
        creator: &str,
    ) -> Result<()> {
        self.tenant_command(instance, tenant, creator, None, |state| {
            existing_tenant(state)?;
            if !state.domains.contains_key(domain) {
                return Err(IdentityError::NotFound("the domain"));
            }
            Ok(vec![TenantEvent::DomainRemoved { domain: domain.clone() }])
        })
        .await
    }

    /// Switches a module on or off for the tenant; `known` are the modules compiled into kernoid. Whether the module
    /// runs at all is decided by the installation's configuration.
    pub async fn set_tenant_module(
        &self,
        instance: Uuid,
        tenant: Uuid,
        module: &str,
        enabled: bool,
        known: &[&str],
        creator: &str,
    ) -> Result<()> {
        // Switching off works also for a module the installation no longer offers.
        if enabled {
            valid_module(module, known)?;
        }
        self.tenant_command(instance, tenant, creator, None, |state| {
            existing_tenant(state)?;
            let module = module.to_owned();
            Ok(match (state.modules.contains(&module), enabled) {
                (false, true) => vec![TenantEvent::ModuleEnabled { module }],
                (true, false) => vec![TenantEvent::ModuleDisabled { module }],
                _ => Vec::new(),
            })
        })
        .await
    }

    pub async fn tenant(&self, instance: Uuid, tenant: Uuid) -> Result<Loaded<Tenant>> {
        let loaded = self.events.load::<Tenant>(instance, &tenant.to_string()).await?;
        existing_tenant(&loaded.state)?;
        Ok(loaded)
    }

    /// The instance a tenant belongs to.
    pub async fn tenant_instance(&self, tenant: Uuid) -> Result<Uuid> {
        sqlx::query_scalar!("SELECT instance_id FROM tenants WHERE id = $1 AND removed_at IS NULL", tenant)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the tenant"))
    }

    /// The tenant that has verified `domain` – the tenant of every address `…@domain`.
    pub async fn tenant_by_domain(&self, domain: &DomainName) -> Result<Option<TenantInfo>> {
        let row = sqlx::query!(
            "SELECT t.instance_id, t.id, t.name, t.active
             FROM tenant_domains d JOIN tenants t ON t.id = d.tenant_id
             WHERE d.domain = $1 AND d.verified",
            domain.as_str(),
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|row| TenantInfo { instance: row.instance_id, id: row.id, name: row.name, active: row.active }))
    }

    /// The instance's tenants by name.
    pub async fn tenants(&self, instance: Uuid) -> Result<Vec<TenantInfo>> {
        let mut list = self.tenants_page(instance, &Page::all()).await?.items;
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// A page of them, in the order of their creation.
    pub async fn tenants_page(&self, instance: Uuid, page: &Page) -> Result<Paged<TenantInfo>> {
        let rows = sqlx::query!(
            "SELECT instance_id, id, name, active FROM tenants
             WHERE instance_id = $1 AND removed_at IS NULL AND ($2::uuid IS NULL OR id > $2) ORDER BY id LIMIT $3",
            instance,
            page.after_id()?,
            page.rows(),
        )
        .fetch_all(self.pool())
        .await?;
        let list = rows
            .into_iter()
            .map(|row| TenantInfo { instance: row.instance_id, id: row.id, name: row.name, active: row.active })
            .collect();
        Ok(page.of(list, |item| item.id.to_string()))
    }

    /// Requires (or no longer requires) a second factor for logins to applications by the tenant's accounts.
    pub async fn set_tenant_mfa_required(
        &self,
        instance: Uuid,
        tenant: Uuid,
        required: bool,
        creator: &str,
    ) -> Result<()> {
        self.tenant_command(instance, tenant, creator, None, |state| {
            existing_tenant(state)?;
            Ok(if state.mfa_required == required {
                Vec::new()
            } else {
                vec![TenantEvent::MfaRequirementSet { required }]
            })
        })
        .await
    }

    /// Lets accounts without a second factor log in without one for `days` (0 to 365) after the tenant's
    /// requirement – or the account – began.
    pub async fn set_tenant_mfa_grace(&self, instance: Uuid, tenant: Uuid, days: u32, creator: &str) -> Result<()> {
        if days > 365 {
            return Err(IdentityError::Refused("a grace period is at most 365 days".into()).at("mfa_grace_days"));
        }
        self.tenant_command(instance, tenant, creator, None, |state| {
            existing_tenant(state)?;
            Ok(if state.mfa_grace_days == days { Vec::new() } else { vec![TenantEvent::MfaGraceSet { days }] })
        })
        .await
    }

    /// What is asked of an account's logins now: whether it has a second factor, whether its tenant requires one, and – for an
    /// account without a second factor, within the tenant's grace period – until when it may still log in without one.
    pub async fn mfa_status(&self, account: Uuid) -> Result<MfaStatus> {
        mfa_status(self.pool(), account).await?.ok_or(IdentityError::NotFound("the account"))
    }

    /// Whether a login of the account that passed `checks` needs a second factor now ([`MfaStatus::asks`]).
    pub async fn asks_factor(&self, account: Uuid, checks: &[String], besides: bool) -> Result<bool> {
        Ok(self.mfa_status(account).await?.asks(checks, besides))
    }

    /// Whether the tenant requires a second factor.
    pub async fn tenant_requires_mfa(&self, tenant: Uuid) -> Result<bool> {
        sqlx::query_scalar!(
            r#"SELECT t.mfa_required OR EXISTS (
                   SELECT 1 FROM policies
                   WHERE instance_id = t.instance_id AND (tenant_id IS NULL OR tenant_id = t.id) AND place_id IS NULL
                     AND policy = 'login.second_factor' AND value = 'true'::jsonb) AS "required!"
               FROM tenants t WHERE t.id = $1"#,
            tenant,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::NotFound("the tenant"))
    }

    /// Whether the tenant has switched `module` on.
    pub async fn tenant_uses_module(&self, tenant: Uuid, module: &str) -> Result<bool> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM tenant_modules WHERE tenant_id = $1 AND module = $2) AS "used!""#,
            tenant,
            module,
        )
        .fetch_one(self.pool())
        .await
        .map_err(IdentityError::from)
    }
}

/// See [`Identity::mfa_status`].
pub(crate) async fn mfa_status(pool: &PgPool, account: Uuid) -> sqlx::Result<Option<MfaStatus>> {
    let row = sqlx::query!(
        r#"SELECT t.mfa_required OR p.since IS NOT NULL AS "mfa_required!", t.mfa_grace_days,
                  greatest(least(CASE WHEN t.mfa_required THEN t.mfa_required_since END, p.since), a.created_at)
                      + make_interval(days => t.mfa_grace_days) AS "grace_until?",
                  (EXISTS (SELECT 1 FROM account_totp WHERE account_id = a.id AND confirmed_at IS NOT NULL)
                   OR EXISTS (SELECT 1 FROM account_passkeys WHERE account_id = a.id)) AS "has_factor!"
           FROM accounts a JOIN tenants t ON t.id = a.tenant_id
           -- The policy login.second_factor (KPR 0027, 5.3): whoever asks for one, the operator or the tenant.
           LEFT JOIN LATERAL (
               SELECT min(set_at) AS since FROM policies
               WHERE instance_id = t.instance_id AND (tenant_id IS NULL OR tenant_id = t.id) AND place_id IS NULL
                 AND policy = 'login.second_factor' AND value = 'true'::jsonb
           ) p ON true
           WHERE a.id = $1"#,
        account,
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let grace_until = row
        .grace_until
        .map(|until| until.to_jiff())
        .filter(|until| row.mfa_required && row.mfa_grace_days > 0 && !row.has_factor && *until > Timestamp::now());
    Ok(Some(MfaStatus { required: row.mfa_required, has_factor: row.has_factor, grace_until }))
}

fn existing_instance(instance: &Instance) -> Result<()> {
    if instance.exists { Ok(()) } else { Err(IdentityError::NotFound("the instance")) }
}

fn existing_tenant(tenant: &Tenant) -> Result<()> {
    if tenant.exists { Ok(()) } else { Err(IdentityError::NotFound("the tenant")) }
}
