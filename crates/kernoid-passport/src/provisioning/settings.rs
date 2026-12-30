// SPDX-License-Identifier: AGPL-3.0-or-later
//! Connected services: their settings, their events and the commands that change them (KPR 0023, 9.1 and 9.4). The
//! events name the host of a service; its address, its user name and its secret are written beside them, in the same
//! transaction.

use std::{collections::BTreeMap, sync::Mutex};

use jiff::Timestamp;
use kernoid_accounts::{IdentityError, page::Page, page::Paged, role::Principal, version::Versioned};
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
use zeroize::Zeroizing;

use super::{
    client::Login,
    preview::Preview,
    resource::{self, Mapping},
};
use crate::{Oidc, Result, command_error, internal};

/// Most connected services of a tenant.
pub const MAX_TARGETS: i64 = 20;
/// Most accounts and groups named for one.
pub const MAX_ASSIGNMENTS: usize = 1000;
const MAX_URL: usize = 2000;
const MAX_SECRET: usize = 4096;
/// How many removals at once a service takes without a word, unless it is set.
pub const REMOVAL_LIMIT: u32 = 10;
const MAX_REMOVAL_LIMIT: u32 = 1_000_000;
/// How often a change starts again because another one was made meanwhile.
const CHANGE_ROUNDS: usize = 10;

/// What becomes of an account there that no longer belongs there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Removal {
    #[default]
    Deactivate,
    Delete,
}

impl Removal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deactivate => "deactivate",
            Self::Delete => "delete",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Deactivate, Self::Delete].into_iter().find(|removal| removal.as_str() == text)
    }
}

/// How kernoid logs in at a service – without the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetLogin {
    /// The secret is a bearer token.
    Bearer,
    /// The secret is the user's password.
    Basic { user: String },
    /// OAuth 2.0 client credentials: the secret is the client's.
    OAuth { client_id: String, token_url: String, scope: Option<String> },
}

impl TargetLogin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Basic { .. } => "basic",
            Self::OAuth { .. } => "oauth",
        }
    }

    fn user(&self) -> Option<&str> {
        match self {
            Self::Bearer => None,
            Self::Basic { user } => Some(user),
            Self::OAuth { client_id, .. } => Some(client_id),
        }
    }

    fn token_url(&self) -> Option<&str> {
        match self {
            Self::OAuth { token_url, .. } => Some(token_url),
            _ => None,
        }
    }

    fn scope(&self) -> Option<&str> {
        match self {
            Self::OAuth { scope, .. } => scope.as_deref(),
            _ => None,
        }
    }

    fn of(kind: &str, user: Option<String>, token_url: Option<String>, scope: Option<String>) -> Self {
        match kind {
            "basic" => Self::Basic { user: user.unwrap_or_default() },
            "oauth" => {
                Self::OAuth { client_id: user.unwrap_or_default(), token_url: token_url.unwrap_or_default(), scope }
            }
            _ => Self::Bearer,
        }
    }
}

/// The settings of a connected service, as administrators set them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSettings {
    pub name: String,
    /// Where its SCIM resources are, without `/Users`.
    pub base_url: String,
    pub login: TargetLogin,
    /// Every person of the tenant goes there.
    pub everyone: bool,
    pub removal: Removal,
    /// Accounts and groups there under the same name are taken over.
    pub adopt: bool,
    pub mapping: Vec<Mapping>,
    /// More removals than this, and than a tenth of the accounts there, wait for a word.
    pub removal_limit: u32,
}

/// A change of a service: what is `None` stays.
#[derive(Clone, Default)]
pub struct TargetUpdate {
    pub name: Option<String>,
    pub base_url: Option<String>,
    pub login: Option<TargetLogin>,
    pub secret: Option<Zeroizing<String>>,
    pub everyone: Option<bool>,
    pub removal: Option<Removal>,
    pub adopt: Option<bool>,
    pub mapping: Option<Vec<Mapping>>,
    pub removal_limit: Option<u32>,
}

impl std::fmt::Debug for TargetUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetUpdate").field("name", &self.name).finish_non_exhaustive()
    }
}

impl TargetUpdate {
    fn over(&self, current: &TargetSettings) -> TargetSettings {
        let current = current.clone();
        TargetSettings {
            name: self.name.clone().unwrap_or(current.name),
            base_url: self.base_url.clone().unwrap_or(current.base_url),
            login: self.login.clone().unwrap_or(current.login),
            everyone: self.everyone.unwrap_or(current.everyone),
            removal: self.removal.unwrap_or(current.removal),
            adopt: self.adopt.unwrap_or(current.adopt),
            mapping: self.mapping.clone().unwrap_or(current.mapping),
            removal_limit: self.removal_limit.unwrap_or(current.removal_limit),
        }
    }
}

/// Settings as an event tells them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Told {
    pub name: String,
    pub host: String,
    pub auth: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_host: Option<String>,
    pub everyone: bool,
    pub removal: Removal,
    pub adopt: bool,
    pub mapping: Vec<Mapping>,
    pub removal_limit: u32,
}

fn host(url: &str) -> Option<String> {
    Url::parse(url).ok()?.host_str().map(str::to_owned)
}

impl From<&TargetSettings> for Told {
    fn from(settings: &TargetSettings) -> Self {
        Self {
            name: settings.name.clone(),
            host: host(&settings.base_url).unwrap_or_default(),
            auth: settings.login.as_str().to_owned(),
            token_host: settings.login.token_url().and_then(host),
            everyone: settings.everyone,
            removal: settings.removal,
            adopt: settings.adopt,
            mapping: settings.mapping.clone(),
            removal_limit: settings.removal_limit,
        }
    }
}

const SECRET_CHANGED: &str = "scim_target.secret_changed";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum TargetEvent {
    #[serde(rename = "scim_target.added")]
    Added { settings: Told },
    #[serde(rename = "scim_target.changed")]
    Changed { settings: Told },
    #[serde(rename = "scim_target.assigned")]
    Assigned {
        principal: Principal,
        /// The group itself goes there, too, not only its members.
        as_group: bool,
    },
    #[serde(rename = "scim_target.unassigned")]
    Unassigned { principal: Principal },
    /// The secret itself is sealed in `scim_target_secrets`.
    #[serde(rename = "scim_target.secret_changed")]
    SecretChanged,
    #[serde(rename = "scim_target.switched_on")]
    SwitchedOn,
    #[serde(rename = "scim_target.switched_off")]
    SwitchedOff,
    /// Up to so many accounts may be removed there.
    #[serde(rename = "scim_target.removal_confirmed")]
    RemovalConfirmed { accounts: u32 },
    #[serde(rename = "scim_target.removed")]
    Removed,
}

impl DomainEvent for TargetEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Target {
    pub exists: bool,
    pub on: bool,
    /// What goes there; a group that is removed leaves without an event of its own.
    pub assigned: BTreeMap<Principal, bool>,
    /// The sequence of its last event.
    pub version: i64,
}

impl Aggregate for Target {
    const TYPE: &'static str = "scim_target";
    type Event = TargetEvent;

    fn apply(&mut self, event: TargetEvent) {
        self.version += 1;
        match event {
            TargetEvent::Added { .. } => self.exists = true,
            TargetEvent::Changed { .. } | TargetEvent::SecretChanged | TargetEvent::RemovalConfirmed { .. } => {}
            TargetEvent::Assigned { principal, as_group } => drop(self.assigned.insert(principal, as_group)),
            TargetEvent::Unassigned { principal } => drop(self.assigned.remove(&principal)),
            TargetEvent::SwitchedOn => self.on = true,
            TargetEvent::SwitchedOff => self.on = false,
            TargetEvent::Removed => *self = Self { version: self.version, ..Self::default() },
        }
    }
}

/// What a command writes that no event says.
#[derive(Clone, Default)]
struct Beside {
    settings: Option<TargetSettings>,
    /// The address is another: what kernoid knows of the service it had before is worth nothing here.
    moved: bool,
    sealed: Option<Vec<u8>>,
}

fn refused(reason: impl Into<String>) -> IdentityError {
    IdentityError::Refused(reason.into())
}

/// Refuses from within a transaction.
fn refuse(error: IdentityError) -> Error {
    Error::Refused(Box::new(error))
}

fn json<T: Serialize>(value: &T) -> std::result::Result<serde_json::Value, Error> {
    serde_json::to_value(value).map_err(|error| Error::Refused(Box::new(error)))
}

const NOT_ON: &str = "it is switched on only after a preview of its present settings that is no older than a day";
const NOT_HELD: &str = "nothing waits for a confirmation";

async fn projection(
    connection: &mut PgConnection,
    events: &[Event],
    beside: &Beside,
) -> std::result::Result<(), Error> {
    for event in events {
        let tenant = event.owner;
        let id = Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
            event_type: event.event_type.clone(),
            revision: event.revision,
            message: format!("connected service id: {error}"),
        })?;
        match (TargetEvent::decode(&event.event_type, event.revision, event.payload.clone())?, &beside.settings) {
            (TargetEvent::Added { .. }, Some(settings)) => {
                sqlx::query!(
                    "INSERT INTO scim_targets (id, tenant_id, name, base_url, auth, auth_user, auth_token_url, auth_scope,
                         everyone, removal, adopt, mapping, removal_limit)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                    id,
                    tenant,
                    settings.name,
                    settings.base_url,
                    settings.login.as_str(),
                    settings.login.user(),
                    settings.login.token_url(),
                    settings.login.scope(),
                    settings.everyone,
                    settings.removal.as_str(),
                    settings.adopt,
                    json(&settings.mapping)?,
                    i32::try_from(settings.removal_limit).unwrap_or(i32::MAX),
                )
                .execute(&mut *connection)
                .await?;
            }
            (TargetEvent::Changed { .. }, Some(settings)) => {
                // A name or a limit is nothing a preview depends on.
                sqlx::query!(
                    "UPDATE scim_targets SET name = $2, base_url = $3, auth = $4, auth_user = $5, auth_token_url = $6,
                         auth_scope = $7, everyone = $8, removal = $9, adopt = $10, mapping = $11, removal_limit = $12,
                         revision = revision + CASE WHEN (base_url, auth, auth_user, auth_token_url, auth_scope, everyone,
                                 removal, adopt, mapping) IS DISTINCT FROM ($3, $4, $5, $6, $7, $8, $9, $10, $11)
                             THEN 1 ELSE 0 END
                     WHERE id = $1",
                    id,
                    settings.name,
                    settings.base_url,
                    settings.login.as_str(),
                    settings.login.user(),
                    settings.login.token_url(),
                    settings.login.scope(),
                    settings.everyone,
                    settings.removal.as_str(),
                    settings.adopt,
                    json(&settings.mapping)?,
                    i32::try_from(settings.removal_limit).unwrap_or(i32::MAX),
                )
                .execute(&mut *connection)
                .await?;
                if beside.moved {
                    sqlx::query!(
                        "UPDATE scim_targets SET can_patch = NULL, foreign_accounts = NULL, reconciled_at = NULL,
                             last_success = NULL WHERE id = $1",
                        id
                    )
                    .execute(&mut *connection)
                    .await?;
                    // Whoever is there under their identifier is found again by it.
                    sqlx::query!(
                        "UPDATE scim_target_objects SET remote_id = NULL, sent_hash = NULL, marked = marked + 1,
                             tried_at = coalesce(tried_at, now()) WHERE target_id = $1",
                        id
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
            // Without the settings there is nothing to write: only commands write these events.
            (TargetEvent::Added { .. } | TargetEvent::Changed { .. }, None) => {
                return Err(refuse(refused("a connected service without its settings")));
            }
            (TargetEvent::Assigned { principal, as_group }, _) => {
                sqlx::query!(
                    "INSERT INTO scim_target_assignments (target_id, principal_kind, principal_id, as_group)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (target_id, principal_kind, principal_id) DO UPDATE SET as_group = excluded.as_group",
                    id,
                    principal.kind(),
                    principal.id(),
                    as_group,
                )
                .execute(&mut *connection)
                .await?;
                revised(connection, id).await?;
            }
            (TargetEvent::Unassigned { principal }, _) => {
                sqlx::query!(
                    "DELETE FROM scim_target_assignments
                     WHERE target_id = $1 AND principal_kind = $2 AND principal_id = $3",
                    id,
                    principal.kind(),
                    principal.id(),
                )
                .execute(&mut *connection)
                .await?;
                revised(connection, id).await?;
            }
            (TargetEvent::SecretChanged, _) => {
                // What it failed for may be mended: it is tried at once.
                sqlx::query!(
                    "UPDATE scim_targets SET revision = revision + 1, failures = 0, failing_since = NULL,
                         resume_at = NULL, state = CASE state WHEN 'failing' THEN 'on' ELSE state END WHERE id = $1",
                    id
                )
                .execute(&mut *connection)
                .await?;
            }
            (TargetEvent::SwitchedOn, _) => {
                let switched = sqlx::query!(
                    "UPDATE scim_targets t SET state = 'on', failures = 0, failing_since = NULL, resume_at = NULL,
                         reconcile_at = now(), removals_allowed = 0
                     WHERE t.id = $1 AND EXISTS (
                         SELECT 1 FROM scim_target_previews p
                         WHERE p.target_id = t.id AND p.state = 'done' AND p.revision = t.revision
                           AND p.ended_at > now() - interval '1 day')",
                    id
                )
                .execute(&mut *connection)
                .await?;
                if switched.rows_affected() == 0 {
                    return Err(refuse(refused(NOT_ON)));
                }
            }
            (TargetEvent::SwitchedOff, _) => {
                sqlx::query!(
                    "UPDATE scim_targets SET state = 'off', reconcile_at = NULL, removals_allowed = 0 WHERE id = $1",
                    id
                )
                .execute(&mut *connection)
                .await?;
            }
            (TargetEvent::RemovalConfirmed { accounts }, _) => {
                let confirmed = sqlx::query!(
                    "UPDATE scim_targets SET state = 'on', removals_allowed = $2 WHERE id = $1 AND state = 'held'",
                    id,
                    i32::try_from(accounts).unwrap_or(i32::MAX),
                )
                .execute(&mut *connection)
                .await?;
                if confirmed.rows_affected() == 0 {
                    return Err(refuse(refused(NOT_HELD)));
                }
            }
            (TargetEvent::Removed, _) => {
                sqlx::query!("DELETE FROM scim_targets WHERE id = $1", id).execute(&mut *connection).await?;
            }
        }
        if let (SECRET_CHANGED, Some(sealed)) = (event.event_type.as_str(), &beside.sealed) {
            sqlx::query!(
                "INSERT INTO scim_target_secrets (target_id, sealed) VALUES ($1, $2)
                 ON CONFLICT (target_id) DO UPDATE SET sealed = excluded.sealed",
                id,
                sealed,
            )
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}

async fn revised(connection: &mut PgConnection, target: Uuid) -> sqlx::Result<()> {
    sqlx::query!("UPDATE scim_targets SET revision = revision + 1 WHERE id = $1", target).execute(connection).await?;
    Ok(())
}

fn secret_context(target: Uuid) -> Vec<u8> {
    format!("kernoid connected service {target}").into_bytes()
}

/// How a service is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetState {
    Draft,
    On,
    Off,
    /// More would be removed than its limit: that waits for an administrator.
    Held,
    /// Nothing went through for days.
    Failing,
}

impl TargetState {
    pub const ALL: [Self; 5] = [Self::Draft, Self::On, Self::Off, Self::Held, Self::Failing];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::On => "on",
            Self::Off => "off",
            Self::Held => "held",
            Self::Failing => "failing",
        }
    }

    pub(super) fn parse(text: &str) -> Self {
        Self::ALL.into_iter().find(|state| state.as_str() == text).unwrap_or(Self::Off)
    }

    /// Whether anything is sent.
    pub fn is_on(self) -> bool {
        matches!(self, Self::On | Self::Held | Self::Failing)
    }
}

/// How many accounts and groups of a service are in which state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetCounts {
    pub waiting: i64,
    pub synced: i64,
    pub failed: i64,
    pub conflict: i64,
    /// Accounts of kernoid's that are there and active.
    pub present: i64,
    /// Of those, the ones that no longer belong there.
    pub to_remove: i64,
}

/// A connected service as administrators see it: everything but the secret.
#[derive(Debug, Clone, PartialEq)]
pub struct TargetInfo {
    pub id: Uuid,
    pub tenant: Uuid,
    pub settings: TargetSettings,
    pub state: TargetState,
    pub created_at: Timestamp,
    /// Failures in a row, since when, and when it is tried again.
    pub failures: i32,
    pub failing_since: Option<Timestamp>,
    pub resume_at: Option<Timestamp>,
    pub last_success: Option<Timestamp>,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    pub reconciled_at: Option<Timestamp>,
    /// Accounts there that kernoid did not put there.
    pub foreign_accounts: Option<i32>,
    pub counts: TargetCounts,
    pub(super) revision: i64,
}

/// Who goes to a service, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub principal: Principal,
    pub as_group: bool,
    /// The login name of the account, the name of the group.
    pub name: String,
}

/// An account or a group at a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetObject {
    pub object: Principal,
    /// Empty once it is erased.
    pub name: String,
    /// Whether it is there and, an account, active.
    pub present: bool,
    pub state: String,
    pub tried_at: Option<Timestamp>,
    pub synced_at: Option<Timestamp>,
    pub next_attempt_at: Option<Timestamp>,
    pub status: Option<i32>,
    pub error: Option<String>,
}

/// The states of an object at a service.
pub const OBJECT_STATES: [&str; 4] = ["waiting", "synced", "failed", "conflict"];

fn not_found() -> IdentityError {
    IdentityError::NotFound("the connected service")
}

impl Oidc {
    /// An address given for a service, as it is kept.
    fn checked_url(&self, url: &str, what: &str, member: &str) -> Result<String> {
        let refused = |reason: String| refused(reason).at(member);
        if url.len() > MAX_URL {
            return Err(refused(format!("{what} has at most {MAX_URL} bytes")).into());
        }
        let parsed = Url::parse(url.trim()).map_err(|_| refused(format!("{what} is not a URL")))?;
        crate::outbound::check_url(&parsed, self.allow_private).map_err(refused)?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(refused(format!("{what} has no query and no fragment")).into());
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(refused(format!("{what} names no user: that belongs into the login")).into());
        }
        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }

    fn checked_target(&self, settings: &TargetSettings) -> Result<TargetSettings> {
        let name = settings.name.trim();
        if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
            return Err(refused("a name has 1 to 200 characters").at("name").into());
        }
        let user = |user: &str, member: &str| {
            let user = user.trim();
            let plain = (1..=255).contains(&user.len()) && !user.chars().any(char::is_control);
            if plain { Ok(user.to_owned()) } else { Err(refused("it has 1 to 255 bytes").at(member)) }
        };
        let login = match &settings.login {
            TargetLogin::Bearer => TargetLogin::Bearer,
            TargetLogin::Basic { user: name } if name.contains(':') => {
                return Err(refused("a user name has no colon").at("auth/user").into());
            }
            TargetLogin::Basic { user: name } => TargetLogin::Basic { user: user(name, "auth/user")? },
            TargetLogin::OAuth { client_id, token_url, scope } => {
                let scope = scope.as_deref().map(str::trim).filter(|scope| !scope.is_empty());
                let token = |b: u8| b == b' ' || b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b);
                if scope.is_some_and(|scope| scope.len() > 1000 || !scope.bytes().all(token)) {
                    return Err(refused("this is not a list of scopes").at("auth/scope").into());
                }
                TargetLogin::OAuth {
                    client_id: user(client_id, "auth/user")?,
                    token_url: self.checked_url(token_url, "the token URL", "auth/token_url")?,
                    scope: scope.map(str::to_owned),
                }
            }
        };
        resource::check_mapping(&settings.mapping)
            .map_err(|(position, reason)| refused(reason).at(format!("mapping/{position}")))?;
        if settings.removal_limit > MAX_REMOVAL_LIMIT {
            return Err(refused(format!("at most {MAX_REMOVAL_LIMIT}")).at("removal_limit").into());
        }
        Ok(TargetSettings {
            name: name.to_owned(),
            base_url: self.checked_url(&settings.base_url, "the base URL", "base_url")?,
            login,
            ..settings.clone()
        })
    }

    fn sealed_target_secret(&self, target: Uuid, secret: &str) -> Result<Vec<u8>> {
        let plain = secret.bytes().all(|b| (0x20..=0x7e).contains(&b));
        if !(1..=MAX_SECRET).contains(&secret.len()) || !plain || secret.trim() != secret {
            let reason = format!("a secret has 1 to {MAX_SECRET} characters of ASCII and no space around it");
            return Err(refused(reason).at("secret").into());
        }
        self.main.seal_secret(Purpose::ScimTarget, &secret_context(target), secret.as_bytes()).map_err(internal)
    }

    async fn target_command(
        &self,
        tenant: Uuid,
        target: Uuid,
        creator: &str,
        decide: impl Fn(&Target) -> Result<Vec<TargetEvent>>,
        beside: Beside,
    ) -> Result<()> {
        let instance = self.identity.tenant_instance(tenant).await?;
        let store = inline(move |connection, events| {
            let beside = beside.clone();
            Box::pin(async move { projection(connection, events, &beside).await }) as InlineFuture<'_>
        });
        let decide = |state: &Target| if state.exists { decide(state) } else { Err(not_found().into()) };
        self.events
            .execute_with(instance, tenant, &target.to_string(), creator, decide, store)
            .await
            .map(drop)
            .map_err(command_error)
    }

    /// Connects a service to a tenant, as a draft; returns its id.
    pub async fn add_scim_target(
        &self,
        tenant: Uuid,
        settings: &TargetSettings,
        secret: &str,
        creator: &str,
    ) -> Result<Uuid> {
        let settings = self.checked_target(settings)?;
        let id = Uuid::now_v7();
        let sealed = self.sealed_target_secret(id, secret)?;
        let instance = self.identity.tenant_instance(tenant).await?;
        let events = vec![TargetEvent::Added { settings: (&settings).into() }, TargetEvent::SecretChanged];
        let beside = Beside { settings: Some(settings), moved: false, sealed: Some(sealed) };
        let store = inline(move |connection, events| {
            let beside = beside.clone();
            Box::pin(async move {
                // One after the other, so that they count each other.
                sqlx::query!("SELECT id FROM tenants WHERE id = $1 FOR UPDATE", tenant)
                    .fetch_optional(&mut *connection)
                    .await?;
                let there =
                    sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM scim_targets WHERE tenant_id = $1"#, tenant)
                        .fetch_one(&mut *connection)
                        .await?;
                if there >= MAX_TARGETS {
                    return Err(refuse(refused(format!("a tenant has at most {MAX_TARGETS} connected services"))));
                }
                projection(connection, events, &beside).await
            }) as InlineFuture<'_>
        });
        let decide = |_: &Target| Ok(events.clone());
        self.events
            .execute_with(instance, tenant, &id.to_string(), creator, decide, store)
            .await
            .map_err(command_error)?;
        Ok(id)
    }

    /// Changes what `change` names. Another address needs the secret with it – whoever may change where it goes must not
    /// be sent the one that is there –, and a service whose address changes while it is on is switched off.
    pub async fn change_scim_target(
        &self,
        tenant: Uuid,
        target: Uuid,
        change: &TargetUpdate,
        creator: &str,
    ) -> Result<()> {
        let instance = self.identity.tenant_instance(tenant).await?;
        let thing = Versioned::scim_target(target);
        for _ in 0..CHANGE_ROUNDS {
            let version = self.identity.version(instance, &thing).await?;
            let current = self.scim_target_of(tenant, target).await?.settings;
            let settings = self.checked_target(&change.over(&current))?;
            let moved = settings.base_url != current.base_url;
            let elsewhere = moved
                || settings.login.token_url() != current.login.token_url()
                || settings.login.as_str() != current.login.as_str();
            let sealed = match &change.secret {
                Some(secret) => Some(self.sealed_target_secret(target, secret)?),
                None if elsewhere => {
                    return Err(refused("another address needs the secret again").at("secret").into());
                }
                None => None,
            };
            let (changed, secret) = (settings != current, sealed.is_some());
            let told = Told::from(&settings);
            let raced = Mutex::new(false);
            let decide = |state: &Target| {
                let other = state.version != version;
                *raced.lock().expect("no panic while locked") = other;
                let mut events = Vec::new();
                if other {
                    return Ok(events);
                }
                if changed {
                    events.push(TargetEvent::Changed { settings: told.clone() });
                }
                if secret {
                    events.push(TargetEvent::SecretChanged);
                }
                if moved && state.on {
                    events.push(TargetEvent::SwitchedOff);
                }
                Ok(events)
            };
            let beside = Beside { settings: Some(settings), moved, sealed };
            self.target_command(tenant, target, creator, decide, beside).await?;
            if !raced.into_inner().expect("no panic while locked") {
                return Ok(());
            }
        }
        Err(refused("the connected service is being changed by others, try again").into())
    }

    /// Names an account, or the members of a group – `as_group`: and the group – for a service.
    pub async fn assign_scim_target(
        &self,
        tenant: Uuid,
        target: Uuid,
        principal: Principal,
        as_group: bool,
        creator: &str,
    ) -> Result<()> {
        self.scim_target_of(tenant, target).await?;
        let (known, what) = match principal {
            Principal::Account(id) => {
                let known = sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND tenant_id = $2 AND kind = 'person'
                                      AND removed_at IS NULL) AS "known!""#,
                    id,
                    tenant
                );
                (known.fetch_one(self.pool()).await.map_err(internal)?, "the account")
            }
            Principal::Group(id) => {
                let known = sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1 AND tenant_id = $2) AS "known!""#,
                    id,
                    tenant
                );
                (known.fetch_one(self.pool()).await.map_err(internal)?, "the group")
            }
        };
        if !known {
            return Err(IdentityError::NotFound(what).into());
        }
        if as_group && matches!(principal, Principal::Account(_)) {
            return Err(refused("an account is no group").at("as_group").into());
        }
        // Counted by what is there: a group that was removed is no longer named.
        let named = self.scim_target_assignments(target).await?;
        if named.len() >= MAX_ASSIGNMENTS && !named.iter().any(|one| one.principal == principal) {
            return Err(refused(format!(
                "a service has at most {MAX_ASSIGNMENTS} accounts and groups named for it; name a \
                                        group of them"
            ))
            .into());
        }
        let decide = |state: &Target| {
            let same = state.assigned.get(&principal) == Some(&as_group);
            Ok(if same { Vec::new() } else { vec![TargetEvent::Assigned { principal, as_group }] })
        };
        self.target_command(tenant, target, creator, decide, Beside::default()).await
    }

    pub async fn unassign_scim_target(
        &self,
        tenant: Uuid,
        target: Uuid,
        principal: Principal,
        creator: &str,
    ) -> Result<()> {
        self.scim_target_of(tenant, target).await?;
        let decide = |state: &Target| match state.assigned.contains_key(&principal) {
            true => Ok(vec![TargetEvent::Unassigned { principal }]),
            false => Err(IdentityError::NotFound("the assignment").into()),
        };
        self.target_command(tenant, target, creator, decide, Beside::default()).await
    }

    pub async fn switch_scim_target(&self, tenant: Uuid, target: Uuid, on: bool, creator: &str) -> Result<()> {
        self.scim_target_of(tenant, target).await?;
        let decide = |state: &Target| {
            Ok(match (state.on, on) {
                (false, true) => vec![TargetEvent::SwitchedOn],
                (true, false) => vec![TargetEvent::SwitchedOff],
                _ => Vec::new(),
            })
        };
        self.target_command(tenant, target, creator, decide, Beside::default()).await
    }

    /// Lets a held service remove up to `accounts` accounts – as many as the administrator was shown, so that no more go
    /// than they agreed to.
    pub async fn confirm_scim_removals(&self, tenant: Uuid, target: Uuid, accounts: u32, creator: &str) -> Result<()> {
        let info = self.scim_target_of(tenant, target).await?;
        if info.state != TargetState::Held {
            return Err(refused(NOT_HELD).into());
        }
        if info.counts.to_remove > i64::from(accounts) {
            let reason = format!("by now {} accounts would be removed", info.counts.to_remove);
            return Err(refused(reason).at("accounts").into());
        }
        let decide = |_: &Target| Ok(vec![TargetEvent::RemovalConfirmed { accounts }]);
        self.target_command(tenant, target, creator, decide, Beside::default()).await
    }

    /// Forgets a service. What kernoid put there stays there.
    pub async fn remove_scim_target(&self, tenant: Uuid, target: Uuid, creator: &str) -> Result<()> {
        self.scim_target_of(tenant, target).await?;
        let decide = |_: &Target| Ok(vec![TargetEvent::Removed]);
        self.target_command(tenant, target, creator, decide, Beside::default()).await
    }

    /// A service of the tenant; any other is unknown.
    pub async fn scim_target_of(&self, tenant: Uuid, target: Uuid) -> Result<TargetInfo> {
        self.scim_target(target).await?.filter(|info| info.tenant == tenant).ok_or_else(|| not_found().into())
    }

    /// A service whosever it is – for the worker, never for a caller from outside.
    pub async fn known_scim_target(&self, target: Uuid) -> Result<Option<TargetInfo>> {
        self.scim_target(target).await
    }

    pub(super) async fn scim_target(&self, target: Uuid) -> Result<Option<TargetInfo>> {
        let row = sqlx::query!("SELECT * FROM scim_targets WHERE id = $1", target)
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?;
        let Some(row) = row else { return Ok(None) };
        let counts = sqlx::query!(
            r#"SELECT count(*) FILTER (WHERE o.state = 'waiting') AS "waiting!",
                      count(*) FILTER (WHERE o.state = 'synced') AS "synced!",
                      count(*) FILTER (WHERE o.state = 'failed') AS "failed!",
                      count(*) FILTER (WHERE o.state = 'conflict') AS "conflict!",
                      count(*) FILTER (WHERE o.kind = 'user' AND o.present) AS "present!",
                      count(*) FILTER (WHERE o.kind = 'user' AND o.present AND NOT EXISTS (
                          SELECT 1 FROM scim_target_people p
                          WHERE p.target_id = $1 AND p.account_id = o.object_id)) AS "to_remove!"
               FROM scim_target_objects o WHERE o.target_id = $1"#,
            target
        )
        .fetch_one(self.pool())
        .await
        .map_err(internal)?;
        Ok(Some(TargetInfo {
            id: row.id,
            tenant: row.tenant_id,
            settings: TargetSettings {
                name: row.name,
                base_url: row.base_url,
                login: TargetLogin::of(&row.auth, row.auth_user, row.auth_token_url, row.auth_scope),
                everyone: row.everyone,
                removal: Removal::parse(&row.removal).unwrap_or_default(),
                adopt: row.adopt,
                mapping: serde_json::from_value(row.mapping).map_err(internal)?,
                removal_limit: u32::try_from(row.removal_limit).unwrap_or(0),
            },
            state: TargetState::parse(&row.state),
            created_at: row.created_at.to_jiff(),
            failures: row.failures,
            failing_since: row.failing_since.map(|at| at.to_jiff()),
            resume_at: row.resume_at.map(|at| at.to_jiff()),
            last_success: row.last_success.map(|at| at.to_jiff()),
            last_status: row.last_status,
            last_error: row.last_error,
            reconciled_at: row.reconciled_at.map(|at| at.to_jiff()),
            foreign_accounts: row.foreign_accounts,
            counts: TargetCounts {
                waiting: counts.waiting,
                synced: counts.synced,
                failed: counts.failed,
                conflict: counts.conflict,
                present: counts.present,
                to_remove: counts.to_remove,
            },
            revision: row.revision,
        }))
    }

    /// The services of a tenant, in the order they were added.
    pub async fn scim_targets(&self, tenant: Uuid) -> Result<Vec<TargetInfo>> {
        let ids = sqlx::query_scalar!("SELECT id FROM scim_targets WHERE tenant_id = $1 ORDER BY id", tenant)
            .fetch_all(self.pool())
            .await
            .map_err(internal)?;
        let mut list = Vec::with_capacity(ids.len());
        for id in ids {
            list.extend(self.scim_target(id).await?);
        }
        Ok(list)
    }

    /// Who goes there by name, in the order of their ids.
    pub async fn scim_target_assignments(&self, target: Uuid) -> Result<Vec<Assignment>> {
        let rows = sqlx::query!(
            r#"SELECT s.principal_kind, s.principal_id, s.as_group,
                      coalesce(g.name, a.primary_address, a.username, a.email, '') AS "name!"
               FROM scim_target_assignments s
               LEFT JOIN accounts a ON s.principal_kind = 'account' AND a.id = s.principal_id
               LEFT JOIN groups g ON s.principal_kind = 'group' AND g.id = s.principal_id
               WHERE s.target_id = $1 ORDER BY s.principal_id"#,
            target,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        rows.into_iter()
            .map(|row| {
                let principal = Principal::new(&row.principal_kind, row.principal_id)?;
                Ok(Assignment { principal, as_group: row.as_group, name: row.name })
            })
            .collect()
    }

    /// The accounts and groups kernoid keeps at a service, in the order of their ids; of one `state` only.
    pub async fn scim_target_objects(
        &self,
        target: Uuid,
        state: Option<&str>,
        page: &Page,
    ) -> Result<Paged<TargetObject>> {
        if state.is_some_and(|state| !OBJECT_STATES.contains(&state)) {
            return Err(refused(format!("a state is one of {}", OBJECT_STATES.join(", "))).at("state").into());
        }
        let rows = sqlx::query!(
            r#"SELECT o.kind, o.object_id, o.present, o.state, o.tried_at, o.synced_at, o.next_attempt_at, o.status,
                      o.error, coalesce(g.name, a.primary_address, a.username, a.email, '') AS "name!"
               FROM scim_target_objects o
               LEFT JOIN accounts a ON o.kind = 'user' AND a.id = o.object_id
               LEFT JOIN groups g ON o.kind = 'group' AND g.id = o.object_id
               WHERE o.target_id = $1 AND ($2::text IS NULL OR o.state = $2) AND ($3::uuid IS NULL OR o.object_id > $3)
               ORDER BY o.object_id LIMIT $4"#,
            target,
            state,
            page.after_id()?,
            page.rows(),
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let objects = rows
            .into_iter()
            .map(|row| TargetObject {
                object: if row.kind == "user" {
                    Principal::Account(row.object_id)
                } else {
                    Principal::Group(row.object_id)
                },
                name: row.name,
                present: row.present,
                state: row.state,
                tried_at: row.tried_at.map(|at| at.to_jiff()),
                synced_at: row.synced_at.map(|at| at.to_jiff()),
                next_attempt_at: row.next_attempt_at.map(|at| at.to_jiff()),
                status: row.status,
                error: row.error,
            })
            .collect();
        Ok(page.of(objects, |object| object.object.id().to_string()))
    }

    /// How kernoid logs in at a service; `None`: its secret is not there.
    pub(super) async fn scim_target_login(&self, info: &TargetInfo) -> Result<Option<Login>> {
        let sealed = sqlx::query_scalar!("SELECT sealed FROM scim_target_secrets WHERE target_id = $1", info.id)
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?;
        let Some(sealed) = sealed else { return Ok(None) };
        let (secret, _) = self.main.open_secret(&secret_context(info.id), &sealed).map_err(internal)?;
        let secret = Zeroizing::new(std::str::from_utf8(&secret).map_err(internal)?.to_owned());
        Ok(Some(match info.settings.login.clone() {
            TargetLogin::Bearer => Login::Bearer(secret),
            TargetLogin::Basic { user } => Login::Basic { user, password: secret },
            TargetLogin::OAuth { client_id, token_url, scope } => {
                Login::OAuth { token_url, client: client_id, secret, scope }
            }
        }))
    }

    /// The last preview of a service.
    pub async fn scim_target_preview(&self, target: Uuid) -> Result<Option<Preview>> {
        let row = sqlx::query!(
            r#"SELECT p.state, p.started_at, p.ended_at, p.error, p.result,
                      p.revision = t.revision AND p.state = 'done' AND p.ended_at > now() - interval '1 day' AS "current!"
               FROM scim_target_previews p JOIN scim_targets t ON t.id = p.target_id WHERE p.target_id = $1"#,
            target
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        row.map(|row| {
            Ok(Preview {
                state: row.state,
                started_at: row.started_at.to_jiff(),
                ended_at: row.ended_at.map(|at| at.to_jiff()),
                error: row.error,
                current: row.current,
                result: row.result.map(serde_json::from_value).transpose().map_err(internal)?,
            })
        })
        .transpose()
    }
}

/// The secrets of connected services, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::ScimTarget,
        |pool| async move {
            let rows = sqlx::query!("SELECT target_id, sealed FROM scim_target_secrets").fetch_all(&pool).await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed { key: row.target_id, context: secret_context(row.target_id), sealed: row.sealed })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE scim_target_secrets SET sealed = $2 WHERE target_id = $1 AND sealed = $3",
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
