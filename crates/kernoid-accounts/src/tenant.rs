// SPDX-License-Identifier: AGPL-3.0-or-later
//! The tenant: an organisation within an instance, with its mail domains, the modules it uses, its policies and who
//! holds which role. A tenant owns its
//! own events.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_platform::limits;
use kernoid_store::events::{
    Error, Event,
    aggregate::{Aggregate, DomainEvent},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    DomainName, IdentityError,
    limits::{LimitScope, MAIL_SENT},
    policies::Place,
    role::{Assignment, CustomRoles, Permission, Principal, Role},
    services::{Assign, Service, ServicePolicy},
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum TenantEvent {
    #[serde(rename = "tenant.added")]
    Added { instance: Uuid, name: String },
    #[serde(rename = "tenant.renamed")]
    Renamed { name: String },
    /// Nobody of the tenant can log in, receive or send mail until it is reactivated.
    #[serde(rename = "tenant.deactivated")]
    Deactivated,
    #[serde(rename = "tenant.reactivated")]
    Reactivated,
    /// Deleted for good, with everything it owned (KPR 0024, 4). Its id is not used again.
    #[serde(rename = "tenant.removed")]
    Removed,
    /// Claimed; usable once verified through DNS.
    #[serde(rename = "tenant.domain_added")]
    DomainAdded { domain: DomainName, token: String },
    #[serde(rename = "tenant.domain_verified")]
    DomainVerified { domain: DomainName },
    #[serde(rename = "tenant.domain_removed")]
    DomainRemoved { domain: DomainName },
    #[serde(rename = "tenant.module_enabled")]
    ModuleEnabled { module: String },
    #[serde(rename = "tenant.module_disabled")]
    ModuleDisabled { module: String },
    /// Whether logins to applications need a second factor for every account of the tenant.
    #[serde(rename = "tenant.mfa_requirement_set")]
    MfaRequirementSet { required: bool },
    /// Accounts without a second factor may log in without one for this many days after the requirement (or the
    /// account) began – time to set one up.
    #[serde(rename = "tenant.mfa_grace_set")]
    MfaGraceSet { days: u32 },
    #[serde(rename = "tenant.role_granted")]
    RoleGranted { principal: Principal, role: Role },
    #[serde(rename = "tenant.role_revoked")]
    RoleRevoked { principal: Principal, role: Role },
    /// A role of the tenant's own, created or with changed permissions.
    #[serde(rename = "tenant.role_defined")]
    RoleDefined { role: Role, permissions: BTreeSet<Permission> },
    #[serde(rename = "tenant.role_deleted")]
    RoleDeleted { role: Role },
    /// A token for provisioning with SCIM; the token itself is in `scim_tokens`, hashed.
    #[serde(rename = "tenant.scim_token_added")]
    ScimTokenAdded { id: Uuid, name: String },
    #[serde(rename = "tenant.scim_token_removed")]
    ScimTokenRemoved { id: Uuid },
    /// The mail quota of every account without its own (KPR 0002, 8); `None` for no limit.
    #[serde(rename = "tenant.default_mail_quota_set")]
    DefaultMailQuotaSet { bytes: Option<u64> },
    /// The files quota of every account without its own (KPR 0005, 13); `None` for no limit.
    #[serde(rename = "tenant.default_files_quota_set")]
    DefaultFilesQuotaSet { bytes: Option<u64> },
    /// What the tenant's end-to-end encrypted spaces on the relay may take together (KPR 0012, 14); `None` for no limit.
    #[serde(rename = "tenant.relay_quota_set")]
    RelayQuotaSet { bytes: Option<u64> },
    /// A default of notifications for the tenant's accounts (KPR 0019, 1.3): a program and kind (empty: every one) and
    /// the setting – channels, delivery, quiet hours, whether it is mandatory –; `None` removes it.
    #[serde(rename = "tenant.notify_default_set")]
    NotifyDefaultSet { program: String, kind: String, setting: Option<serde_json::Value> },
    /// One of the installation's services (`mail`, `calendars`, `files`, `relay`) on or off for the tenant (KPR 0008, 4).
    #[serde(rename = "tenant.service_switched")]
    ServiceSwitched { service: String, on: bool },
    /// Days after which emails leave the accounts' Trash and Junk (KPR 0002, 13.2); `None` keeps them.
    #[serde(rename = "tenant.mail_retention_set")]
    MailRetentionSet { trash_days: Option<u32>, junk_days: Option<u32> },
    /// Days after which what is in the accounts' file trash goes (KPR 0005, 4); `None` keeps it.
    #[serde(rename = "tenant.files_retention_set")]
    FilesRetentionSet { trash_days: Option<u32> },
    /// A limit of the tenant (KPR 0021, 3.1) for `tenant`, `accounts` or one account's id: `None` for no limit.
    /// `installation`: set by whoever runs the installation, who alone changes it.
    #[serde(rename = "tenant.limit_set")]
    LimitSet { meter: String, scope: LimitScope, most: Option<u64>, installation: bool },
    #[serde(rename = "tenant.limit_removed")]
    LimitRemoved { meter: String, scope: LimitScope },
    /// An account may not send, until then or until it is lifted.
    #[serde(rename = "tenant.sending_blocked")]
    SendingBlocked { account: Uuid, until: Option<Timestamp> },
    /// A block of an account's sending lifted, whoever or whatever set it.
    #[serde(rename = "tenant.sending_unblocked")]
    SendingUnblocked { account: Uuid },
    /// The language of the emails kernoid writes to the tenant's accounts unless they chose one (`language`).
    #[serde(rename = "tenant.language_set")]
    LanguageSet { language: Option<String> },
    /// How the tenant's accounts log in (KPR 0003, 2): with usernames, with their verified contact address; and
    /// whether they may set a new password through that address (KPR 0003, 14).
    #[serde(rename = "tenant.login_policy_set")]
    LoginPolicySet { usernames: bool, email_login: bool, password_reset: bool },
    /// Whether people may register, and on which verified domains new accounts may take an address (KPR 0003, 5).
    #[serde(rename = "tenant.registration_set")]
    RegistrationSet { allowed: bool, domains: Vec<DomainName> },
    /// Who gets a service when an account is created, and whether it needs approval (KPR 0003, 4).
    #[serde(rename = "tenant.service_policy_set")]
    ServicePolicySet { service: Service, assign: Assign, approval: bool },
    /// What the tenant's accounts may encrypt end to end (KPR 0006, 8): each `allowed`, `required` or `forbidden`,
    /// and whether their secret keys must be recoverable with the tenant's recovery key.
    #[serde(rename = "tenant.e2e_policy_set")]
    E2ePolicySet { mail: E2eRule, vaults: E2eRule, collections: E2eRule, recovery: bool },
    /// The tenant's recovery key (KPR 0006, 8.2); its public key is in `tenant_recovery_keys`, its secret with the
    /// administrators.
    #[serde(rename = "tenant.recovery_key_set")]
    RecoveryKeySet { fingerprint: String },
    /// A webhook, made or changed (KPR 0024, 3). Of its URL only the host is here: the rest may be the receiver's secret.
    #[serde(rename = "tenant.webhook_set")]
    WebhookSet { id: Uuid, name: String, host: String, events: Vec<String>, on: bool },
    #[serde(rename = "tenant.webhook_removed")]
    WebhookRemoved { id: Uuid },
    /// Its secret was replaced; the secret is in `webhook_endpoints`, sealed.
    #[serde(rename = "tenant.webhook_secret_changed")]
    WebhookSecretChanged { id: Uuid },
    /// What the tenant allows (KPR 0027), for all of it or for a place of it; a value of `null` is one: no bound.
    #[serde(rename = "tenant.policy_set")]
    PolicySet {
        policy: String,
        /// Always there, `null` too: versions tell the settings of places by it.
        #[serde(default)]
        place: Option<Place>,
        value: serde_json::Value,
    },
    /// The setting taken back: what holds above holds.
    #[serde(rename = "tenant.policy_removed")]
    PolicyRemoved {
        policy: String,
        /// Always there, `null` too: versions tell the settings of places by it.
        #[serde(default)]
        place: Option<Place>,
    },
}

fn limit_error(error: limits::LimitError) -> Error {
    Error::Database(sqlx::Error::Protocol(error.to_string()))
}

/// Whether a tenant's accounts may use an end-to-end setting (KPR 0006, 8.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum E2eRule {
    #[default]
    Allowed,
    Required,
    Forbidden,
}

impl E2eRule {
    pub fn as_str(self) -> &'static str {
        match self {
            E2eRule::Allowed => "allowed",
            E2eRule::Required => "required",
            E2eRule::Forbidden => "forbidden",
        }
    }

    pub fn parse(value: &str) -> Option<E2eRule> {
        match value {
            "allowed" => Some(E2eRule::Allowed),
            "required" => Some(E2eRule::Required),
            "forbidden" => Some(E2eRule::Forbidden),
            _ => None,
        }
    }
}

/// A tenant's end-to-end policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct E2ePolicy {
    pub mail: E2eRule,
    pub vaults: E2eRule,
    pub collections: E2eRule,
    pub recovery: bool,
}

impl DomainEvent for TenantEvent {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDomain {
    pub token: String,
    pub verified: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tenant {
    pub exists: bool,
    /// Deleted: it no longer exists, and nothing is made under its id again.
    pub removed: bool,
    pub instance: Uuid,
    pub name: String,
    pub active: bool,
    pub domains: BTreeMap<DomainName, TenantDomain>,
    pub modules: BTreeSet<String>,
    pub mfa_required: bool,
    pub mfa_grace_days: u32,
    pub roles: BTreeSet<Assignment>,
    pub custom_roles: CustomRoles,
    pub scim_tokens: BTreeSet<Uuid>,
    pub default_mail_quota: Option<u64>,
    pub default_files_quota: Option<u64>,
    pub relay_quota: Option<u64>,
    /// The installation's services the tenant does not get.
    pub services_off: BTreeSet<String>,
    /// Days in Trash and in Junk.
    pub mail_retention: (Option<u32>, Option<u32>),
    /// Days in the file trash.
    pub files_retention: Option<u32>,
    /// Limits by meter and scope: how much, and whether the installation set them.
    pub limits: BTreeMap<(String, LimitScope), (Option<u64>, bool)>,
    pub language: Option<String>,
    pub login_policy: LoginPolicy,
    pub registration: Registration,
    pub service_policies: BTreeMap<Service, ServicePolicy>,
    pub e2e_policy: E2ePolicy,
    pub recovery_key: Option<String>,
    pub webhooks: BTreeSet<Uuid>,
    /// What the tenant set (KPR 0027), by place and policy.
    pub policies: BTreeMap<(Option<Place>, String), serde_json::Value>,
}

/// How a tenant's accounts log in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginPolicy {
    pub usernames: bool,
    pub email_login: bool,
    /// A new password through the contact address (KPR 0003, 14).
    pub password_reset: bool,
}

/// What [`Identity::change_login_policy`](crate::Identity::change_login_policy) changes; what is `None` stays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoginPolicyUpdate {
    pub usernames: Option<bool>,
    pub email_login: Option<bool>,
    pub password_reset: Option<bool>,
}

impl From<LoginPolicy> for LoginPolicyUpdate {
    fn from(LoginPolicy { usernames, email_login, password_reset }: LoginPolicy) -> Self {
        Self { usernames: Some(usernames), email_login: Some(email_login), password_reset: Some(password_reset) }
    }
}

impl Default for LoginPolicy {
    fn default() -> Self {
        Self { usernames: false, email_login: true, password_reset: false }
    }
}

/// Whether people may register with a tenant, and on which of its domains.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registration {
    pub allowed: bool,
    pub domains: Vec<DomainName>,
}

impl Aggregate for Tenant {
    const TYPE: &'static str = "tenant";
    type Event = TenantEvent;

    fn apply(&mut self, event: TenantEvent) {
        match event {
            TenantEvent::Added { instance, name } => {
                *self = Self { exists: true, instance, name, active: true, ..Self::default() };
            }
            TenantEvent::Renamed { name } => self.name = name,
            TenantEvent::Deactivated => self.active = false,
            TenantEvent::Reactivated => self.active = true,
            TenantEvent::Removed => *self = Self { removed: true, instance: self.instance, ..Self::default() },
            TenantEvent::DomainAdded { domain, token } => {
                self.domains.insert(domain, TenantDomain { token, verified: false });
            }
            TenantEvent::DomainVerified { domain } => {
                if let Some(entry) = self.domains.get_mut(&domain) {
                    entry.verified = true;
                }
            }
            TenantEvent::DomainRemoved { domain } => {
                self.domains.remove(&domain);
            }
            TenantEvent::ModuleEnabled { module } => {
                self.modules.insert(module);
            }
            TenantEvent::ModuleDisabled { module } => {
                self.modules.remove(&module);
            }
            TenantEvent::MfaRequirementSet { required } => self.mfa_required = required,
            TenantEvent::MfaGraceSet { days } => self.mfa_grace_days = days,
            TenantEvent::RoleGranted { principal, role } => {
                self.roles.insert(Assignment { principal, role });
            }
            TenantEvent::RoleRevoked { principal, role } => {
                self.roles.remove(&Assignment { principal, role });
            }
            TenantEvent::RoleDefined { role, permissions } => {
                self.custom_roles.insert(role, permissions);
            }
            TenantEvent::RoleDeleted { role } => {
                self.custom_roles.remove(&role);
            }
            TenantEvent::ScimTokenAdded { id, .. } => {
                self.scim_tokens.insert(id);
            }
            TenantEvent::ScimTokenRemoved { id } => {
                self.scim_tokens.remove(&id);
            }
            TenantEvent::DefaultMailQuotaSet { bytes } => self.default_mail_quota = bytes,
            TenantEvent::DefaultFilesQuotaSet { bytes } => self.default_files_quota = bytes,
            TenantEvent::RelayQuotaSet { bytes } => self.relay_quota = bytes,
            TenantEvent::NotifyDefaultSet { .. } => {}
            TenantEvent::ServiceSwitched { service, on } => {
                if on {
                    self.services_off.remove(&service);
                } else {
                    self.services_off.insert(service);
                }
            }
            TenantEvent::MailRetentionSet { trash_days, junk_days } => self.mail_retention = (trash_days, junk_days),
            TenantEvent::FilesRetentionSet { trash_days } => self.files_retention = trash_days,
            TenantEvent::LimitSet { meter, scope, most, installation } => {
                self.limits.insert((meter, scope), (most, installation));
            }
            TenantEvent::LimitRemoved { meter, scope } => {
                self.limits.remove(&(meter, scope));
            }
            TenantEvent::SendingBlocked { .. } | TenantEvent::SendingUnblocked { .. } => {}
            TenantEvent::LanguageSet { language } => self.language = language,
            TenantEvent::LoginPolicySet { usernames, email_login, password_reset } => {
                self.login_policy = LoginPolicy { usernames, email_login, password_reset };
            }
            TenantEvent::RegistrationSet { allowed, domains } => self.registration = Registration { allowed, domains },
            TenantEvent::ServicePolicySet { service, assign, approval } => {
                self.service_policies.insert(service, ServicePolicy { assign, approval });
            }
            TenantEvent::E2ePolicySet { mail, vaults, collections, recovery } => {
                self.e2e_policy = E2ePolicy { mail, vaults, collections, recovery };
            }
            TenantEvent::RecoveryKeySet { fingerprint } => self.recovery_key = Some(fingerprint),
            TenantEvent::WebhookSet { id, .. } => {
                self.webhooks.insert(id);
            }
            TenantEvent::WebhookRemoved { id } => {
                self.webhooks.remove(&id);
            }
            TenantEvent::WebhookSecretChanged { .. } => {}
            TenantEvent::PolicySet { policy, place, value } => {
                self.policies.insert((place, policy), value);
            }
            TenantEvent::PolicyRemoved { policy, place } => {
                self.policies.remove(&(place, policy));
            }
        }
    }
}

/// Keeps `tenants`, `tenant_domains`, `tenant_modules`, `role_assignments` and `tenant_roles` current, in the transaction of the events.
pub(crate) async fn project(connection: &mut PgConnection, events: &[Event]) -> Result<(), Error> {
    for event in events {
        let id = event.owner;
        match TenantEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            TenantEvent::Added { instance, name } => {
                sqlx::query!("INSERT INTO tenants (id, instance_id, name) VALUES ($1, $2, $3)", id, instance, name)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::Renamed { name } => {
                sqlx::query!("UPDATE tenants SET name = $2 WHERE id = $1", id, name).execute(&mut *connection).await?;
            }
            TenantEvent::Deactivated => {
                sqlx::query!("UPDATE tenants SET active = false WHERE id = $1", id).execute(&mut *connection).await?;
            }
            TenantEvent::Reactivated => {
                sqlx::query!("UPDATE tenants SET active = true WHERE id = $1", id).execute(&mut *connection).await?;
            }
            TenantEvent::Removed => crate::removal::clear_tenant(&mut *connection, id).await?,
            TenantEvent::DomainAdded { domain, token } => {
                sqlx::query!(
                    "INSERT INTO tenant_domains (tenant_id, domain, token) VALUES ($1, $2, $3)",
                    id,
                    domain.as_str(),
                    token,
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::DomainVerified { domain } => {
                sqlx::query!(
                    "UPDATE tenant_domains SET verified = true WHERE tenant_id = $1 AND domain = $2",
                    id,
                    domain.as_str(),
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::DomainRemoved { domain } => {
                sqlx::query!("DELETE FROM tenant_domains WHERE tenant_id = $1 AND domain = $2", id, domain.as_str())
                    .execute(&mut *connection)
                    .await?;
                // After the row is gone: an address being added holds it (see `account::hold_domain`), so none slips in.
                let in_use = sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM addresses WHERE tenant_id = $1 AND domain = $2) AS "used!""#,
                    id,
                    domain.as_str(),
                )
                .fetch_one(&mut *connection)
                .await?;
                if in_use {
                    return Err(Error::Refused(Box::new(IdentityError::Refused(format!(
                        "addresses on {domain} are still in use"
                    )))));
                }
            }
            TenantEvent::ModuleEnabled { module } => {
                sqlx::query!("INSERT INTO tenant_modules (tenant_id, module) VALUES ($1, $2)", id, module)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::ModuleDisabled { module } => {
                sqlx::query!("DELETE FROM tenant_modules WHERE tenant_id = $1 AND module = $2", id, module)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::MfaRequirementSet { required } => {
                sqlx::query!(
                    "UPDATE tenants SET mfa_required = $2,
                         mfa_required_since = CASE WHEN $2 THEN $3::timestamptz END WHERE id = $1",
                    id,
                    required,
                    event.created_at.to_sqlx(),
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::MfaGraceSet { days } => {
                sqlx::query!("UPDATE tenants SET mfa_grace_days = $2 WHERE id = $1", id, days as i32)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::LoginPolicySet { usernames, email_login, password_reset } => {
                sqlx::query!(
                    "UPDATE tenants SET usernames = $2, email_login = $3, password_reset = $4 WHERE id = $1",
                    id,
                    usernames,
                    email_login,
                    password_reset,
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::RegistrationSet { allowed, domains } => {
                let domains: Vec<String> = domains.iter().map(|domain| domain.as_str().to_owned()).collect();
                sqlx::query!(
                    "UPDATE tenants SET registration_allowed = $2, registration_domains = $3 WHERE id = $1",
                    id,
                    allowed,
                    &domains,
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::ServicePolicySet { service, assign, approval } => {
                sqlx::query!(
                    "INSERT INTO tenant_service_policies (tenant_id, service, assign, approval) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (tenant_id, service) DO UPDATE SET assign = $3, approval = $4",
                    id,
                    service.as_str(),
                    assign.as_str(),
                    approval,
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::FilesRetentionSet { trash_days } => {
                sqlx::query!(
                    "UPDATE tenants SET files_trash_retention_days = $2 WHERE id = $1",
                    id,
                    trash_days.map(|days| days as i32),
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::LimitSet { meter, scope, most, .. } => {
                let (scope, within) = (scope.key(id), LimitScope::Tenant.key(id));
                limits::store_bound(&mut *connection, &meter, &scope, &within, most).await.map_err(limit_error)?;
            }
            TenantEvent::LimitRemoved { meter, scope } => {
                limits::remove_bound(&mut *connection, &meter, &scope.key(id)).await.map_err(limit_error)?;
            }
            TenantEvent::SendingBlocked { account, until } => {
                let (scope, within) = (LimitScope::Account(account).key(id), LimitScope::Tenant.key(id));
                limits::store_block(&mut *connection, MAIL_SENT, &scope, &within, until, "administrator")
                    .await
                    .map_err(limit_error)?;
            }
            TenantEvent::SendingUnblocked { account } => {
                let scope = LimitScope::Account(account).key(id);
                limits::remove_block(&mut *connection, MAIL_SENT, &scope).await.map_err(limit_error)?;
            }
            TenantEvent::LanguageSet { language } => {
                sqlx::query!("UPDATE tenants SET language = $2 WHERE id = $1", id, language)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::E2ePolicySet { mail, vaults, collections, recovery } => {
                sqlx::query!(
                    "UPDATE tenants SET e2e_mail = $2, e2e_vaults = $3, e2e_collections = $4, e2e_recovery = $5
                     WHERE id = $1",
                    id,
                    mail.as_str(),
                    vaults.as_str(),
                    collections.as_str(),
                    recovery,
                )
                .execute(&mut *connection)
                .await?;
            }
            // The public key is written by the command, which holds it.
            TenantEvent::RecoveryKeySet { .. } => {}
            TenantEvent::MailRetentionSet { trash_days, junk_days } => {
                sqlx::query!(
                    "UPDATE tenants SET trash_retention_days = $2, junk_retention_days = $3 WHERE id = $1",
                    id,
                    trash_days.map(|days| days as i32),
                    junk_days.map(|days| days as i32),
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::DefaultMailQuotaSet { bytes } => {
                let bytes = bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
                sqlx::query!("UPDATE tenants SET default_mail_quota = $2 WHERE id = $1", id, bytes)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::DefaultFilesQuotaSet { bytes } => {
                let bytes = bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
                sqlx::query!("UPDATE tenants SET default_files_quota = $2 WHERE id = $1", id, bytes)
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::RelayQuotaSet { bytes } => {
                let bytes = bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
                sqlx::query!("UPDATE tenants SET relay_quota = $2 WHERE id = $1", id, bytes)
                    .execute(&mut *connection)
                    .await?;
            }
            // The table is `kernoid_platform::notify`'s (KPR 0019, 7): a tenant's layer of preferences.
            TenantEvent::NotifyDefaultSet { program, kind, setting } => match setting {
                Some(setting) => {
                    sqlx::query!(
                        "INSERT INTO notify_preferences (scope, scope_id, program, kind, setting)
                         VALUES ('tenant', $1, $2, $3, $4)
                         ON CONFLICT (scope, scope_id, program, kind) DO UPDATE SET setting = $4",
                        id.to_string(),
                        program,
                        kind,
                        setting,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
                None => {
                    sqlx::query!(
                        "DELETE FROM notify_preferences
                         WHERE scope = 'tenant' AND scope_id = $1 AND program = $2 AND kind = $3",
                        id.to_string(),
                        program,
                        kind,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            },
            TenantEvent::ServiceSwitched { service, on } => {
                if on {
                    sqlx::query!(
                        "UPDATE tenants SET services_off = array_remove(services_off, $2) WHERE id = $1",
                        id,
                        service
                    )
                    .execute(&mut *connection)
                    .await?;
                } else {
                    sqlx::query!(
                        "UPDATE tenants SET services_off = array_append(array_remove(services_off, $2), $2) WHERE id = $1",
                        id,
                        service
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
            TenantEvent::RoleGranted { principal, role } => {
                sqlx::query!(
                    "INSERT INTO role_assignments (tenant_id, principal_kind, principal_id, role) VALUES ($1, $2, $3, $4)",
                    id,
                    principal.kind(),
                    principal.id(),
                    role.as_str(),
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::RoleRevoked { principal, role } => {
                sqlx::query!(
                    "DELETE FROM role_assignments
                     WHERE tenant_id = $1 AND principal_kind = $2 AND principal_id = $3 AND role = $4",
                    id,
                    principal.kind(),
                    principal.id(),
                    role.as_str(),
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::RoleDefined { role, permissions } => {
                let permissions: Vec<String> = permissions.iter().map(|p| p.as_str().to_owned()).collect();
                sqlx::query!(
                    "INSERT INTO tenant_roles (tenant_id, name, permissions) VALUES ($1, $2, $3)
                     ON CONFLICT (tenant_id, name) DO UPDATE SET permissions = excluded.permissions",
                    id,
                    role.as_str(),
                    &permissions,
                )
                .execute(&mut *connection)
                .await?;
            }
            TenantEvent::RoleDeleted { role } => {
                sqlx::query!("DELETE FROM tenant_roles WHERE tenant_id = $1 AND name = $2", id, role.as_str())
                    .execute(&mut *connection)
                    .await?;
            }
            TenantEvent::PolicySet { policy, place, value } => {
                let of = (event.aggregate.instance_id, Some(id));
                crate::policies::store(&mut *connection, of, place, &policy, Some(value), event.created_at).await?;
            }
            TenantEvent::PolicyRemoved { policy, place } => {
                let of = (event.aggregate.instance_id, Some(id));
                crate::policies::store(&mut *connection, of, place, &policy, None, event.created_at).await?;
            }
            // Written by the command, which holds the token's hash.
            TenantEvent::ScimTokenAdded { .. } => {}
            // The command wrote what is kept of them.
            TenantEvent::WebhookSet { .. }
            | TenantEvent::WebhookRemoved { .. }
            | TenantEvent::WebhookSecretChanged { .. } => {}
            TenantEvent::ScimTokenRemoved { id: token } => {
                sqlx::query!("DELETE FROM scim_tokens WHERE id = $1 AND tenant_id = $2", token, id)
                    .execute(&mut *connection)
                    .await?;
            }
        }
    }
    Ok(())
}
