// SPDX-License-Identifier: AGPL-3.0-or-later
//! Roles and permissions of tenants and instances (KPR 0001, 7.4).
//!
//! - A **permission** allows one kind of administration. Tenant permissions act within one tenant; instance
//!   permissions act on the instance and its tenants.
//! - A **role** is a named set of permissions. Built-in tenant roles (`tenant_admin`, `user_manager`,
//!   `application_manager`, `auditor`) exist in every tenant; a tenant may define further roles of its own from tenant
//!   permissions (`tenant.role_defined`, `tenant.role_deleted`). Built-in instance roles (`instance_admin`,
//!   `instance_auditor`) are held at the instance; an instance may define further ones (`instance.role_defined`,
//!   `instance.role_deleted`), whose instance permissions apply at the instance and tenant permissions in every
//!   tenant.
//! - Roles are assigned to an account or a group – tenant roles as events of the tenant (`tenant.role_granted`,
//!   `tenant.role_revoked`), instance roles as events of the instance (`instance.role_granted`,
//!   `instance.role_revoked`). An account holds the roles assigned to it and to its groups.
//! - Administration goes through [`Identity::admin`]: a valid session, the MFA policies met, the permissions for the
//!   tenant administered – the account's own, or another of the instance for instance administrators.
//! - **No escalation by the back door:** changing the members of a group that holds roles needs the permission to
//!   assign those roles, and the last `tenant_admin` of a tenant and the last `instance_admin` of an instance stay.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    AtMember, Identity, IdentityError, Result, guard::RoleScope, instance::InstanceEvent, session::is_multi_factor,
    tenant::TenantEvent,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Permission {
    /// See the tenant, its accounts, groups, roles, projects and applications.
    #[serde(rename = "directory.read")]
    DirectoryRead,
    /// The tenant's name and modules.
    #[serde(rename = "tenant.manage")]
    TenantManage,
    /// Claim, verify and remove mail domains.
    #[serde(rename = "domains.manage")]
    DomainsManage,
    /// The tenant's policies, such as requiring a second factor.
    #[serde(rename = "policies.manage")]
    PoliciesManage,
    /// Accounts: create, change, deactivate, set passwords, reset second factors, end sessions.
    #[serde(rename = "accounts.manage")]
    AccountsManage,
    #[serde(rename = "groups.manage")]
    GroupsManage,
    /// Define tenant roles and grant and revoke them.
    #[serde(rename = "roles.manage")]
    RolesManage,
    /// Projects and their roles.
    #[serde(rename = "projects.manage")]
    ProjectsManage,
    #[serde(rename = "applications.manage")]
    ApplicationsManage,
    /// Assign project roles to accounts and groups.
    #[serde(rename = "authorizations.manage")]
    AuthorizationsManage,
    /// External identity providers accounts log in with.
    #[serde(rename = "identity_providers.manage")]
    IdentityProvidersManage,
    /// Tokens for provisioning with SCIM.
    #[serde(rename = "provisioning.manage")]
    ProvisioningManage,
    /// The tenant's defaults of notifications and the kinds it makes mandatory (KPR 0019, 4).
    #[serde(rename = "tenant.notify.manage")]
    NotifyManage,
    /// Export, erase and restrict what is kept about accounts; holds, retention and consents (KPR 0020).
    #[serde(rename = "privacy.manage")]
    PrivacyManage,
    /// Webhooks: which services outside hear of the tenant's administration (KPR 0024, 3).
    #[serde(rename = "webhooks.manage")]
    WebhooksManage,
    /// See the instance, its domains, signing keys, tenants and instance roles.
    #[serde(rename = "instance.read")]
    InstanceRead,
    /// The instance's name, domains and signing keys.
    #[serde(rename = "instance.manage")]
    InstanceManage,
    /// Create, rename, deactivate tenants; mark their domains verified.
    #[serde(rename = "tenants.manage")]
    TenantsManage,
    /// Grant and revoke instance roles.
    #[serde(rename = "instance_roles.manage")]
    InstanceRolesManage,
}

impl Permission {
    /// Permissions within one tenant – the ones a tenant's own roles may contain.
    pub const TENANT: [Self; 15] = [
        Self::DirectoryRead,
        Self::TenantManage,
        Self::DomainsManage,
        Self::PoliciesManage,
        Self::AccountsManage,
        Self::GroupsManage,
        Self::RolesManage,
        Self::ProjectsManage,
        Self::ApplicationsManage,
        Self::AuthorizationsManage,
        Self::IdentityProvidersManage,
        Self::ProvisioningManage,
        Self::NotifyManage,
        Self::PrivacyManage,
        Self::WebhooksManage,
    ];
    pub const INSTANCE: [Self; 4] =
        [Self::InstanceRead, Self::InstanceManage, Self::TenantsManage, Self::InstanceRolesManage];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectoryRead => "directory.read",
            Self::TenantManage => "tenant.manage",
            Self::DomainsManage => "domains.manage",
            Self::PoliciesManage => "policies.manage",
            Self::AccountsManage => "accounts.manage",
            Self::GroupsManage => "groups.manage",
            Self::RolesManage => "roles.manage",
            Self::ProjectsManage => "projects.manage",
            Self::ApplicationsManage => "applications.manage",
            Self::AuthorizationsManage => "authorizations.manage",
            Self::IdentityProvidersManage => "identity_providers.manage",
            Self::ProvisioningManage => "provisioning.manage",
            Self::NotifyManage => "tenant.notify.manage",
            Self::PrivacyManage => "privacy.manage",
            Self::WebhooksManage => "webhooks.manage",
            Self::InstanceRead => "instance.read",
            Self::InstanceManage => "instance.manage",
            Self::TenantsManage => "tenants.manage",
            Self::InstanceRolesManage => "instance_roles.manage",
        }
    }

    pub fn is_tenant(self) -> bool {
        Self::TENANT.contains(&self)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Permission {
    type Err = IdentityError;

    fn from_str(name: &str) -> Result<Self> {
        Self::TENANT
            .into_iter()
            .chain(Self::INSTANCE)
            .find(|permission| permission.as_str() == name)
            .ok_or_else(|| IdentityError::Refused(format!("there is no permission {name:?}")))
    }
}

/// The name of a role: lower-case letters, digits and `_`, starting with a letter, at most 64 characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Role(String);

pub(crate) const TENANT_ADMIN: &str = "tenant_admin";
pub(crate) const INSTANCE_ADMIN: &str = "instance_admin";

/// The built-in tenant roles and their permissions.
pub const TENANT_ROLES: [(&str, &[Permission]); 4] = {
    use Permission::*;
    [
        (TENANT_ADMIN, &Permission::TENANT),
        ("user_manager", &[DirectoryRead, AccountsManage, GroupsManage, AuthorizationsManage]),
        ("application_manager", &[DirectoryRead, ProjectsManage, ApplicationsManage]),
        ("auditor", &[DirectoryRead]),
    ]
};

/// The built-in instance roles: their permissions at the instance, and in every tenant of it.
pub const INSTANCE_ROLES: [(&str, &[Permission], &[Permission]); 2] = [
    (INSTANCE_ADMIN, &Permission::INSTANCE, &Permission::TENANT),
    ("instance_auditor", &[Permission::InstanceRead], &[Permission::DirectoryRead]),
];

impl Role {
    pub fn parse(name: &str) -> Result<Self> {
        let valid = name.len() <= 64
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !valid {
            let refused = format!(
                "a role name has lower-case letters, digits and _, starts with a letter, at most 64 characters: \
                 {name:?}"
            );
            return Err(IdentityError::Refused(refused).at("role"));
        }
        Ok(Self(name.to_owned()))
    }

    pub fn tenant_admin() -> Self {
        Self(TENANT_ADMIN.into())
    }

    pub fn instance_admin() -> Self {
        Self(INSTANCE_ADMIN.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The permissions of a built-in tenant role.
    pub fn builtin_tenant(&self) -> Option<&'static [Permission]> {
        TENANT_ROLES.iter().find(|(name, _)| *name == self.0).map(|(_, permissions)| *permissions)
    }

    /// The permissions of a built-in instance role: at the instance, and in every tenant.
    pub fn builtin_instance(&self) -> Option<(&'static [Permission], &'static [Permission])> {
        INSTANCE_ROLES.iter().find(|(name, ..)| *name == self.0).map(|(_, instance, tenants)| (*instance, *tenants))
    }

    pub fn is_builtin(&self) -> bool {
        self.builtin_tenant().is_some() || self.builtin_instance().is_some()
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

impl FromStr for Role {
    type Err = IdentityError;

    fn from_str(name: &str) -> Result<Self> {
        Self::parse(name)
    }
}

/// Who holds a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Principal {
    Account(Uuid),
    Group(Uuid),
}

impl Principal {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Account(_) => "account",
            Self::Group(_) => "group",
        }
    }

    pub fn id(self) -> Uuid {
        match self {
            Self::Account(id) | Self::Group(id) => id,
        }
    }

    pub fn new(kind: &str, id: Uuid) -> Result<Self> {
        match kind {
            "account" => Ok(Self::Account(id)),
            "group" => Ok(Self::Group(id)),
            _ => Err(IdentityError::Refused(format!("a role is held by an account or a group, not {kind:?}"))),
        }
    }

    fn not_found(self) -> IdentityError {
        IdentityError::NotFound(match self {
            Self::Account(_) => "the account",
            Self::Group(_) => "the group",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Assignment {
    pub principal: Principal,
    pub role: Role,
}

/// A role as a tenant sees it: built in, or defined by the tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleInfo {
    pub role: Role,
    pub permissions: BTreeSet<Permission>,
    pub builtin: bool,
}

/// What an account may do, by where it holds: everything compares level by level, so that a permission for one tenant
/// is never taken for the same one in every tenant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rights {
    /// Instance permissions.
    pub instance: BTreeSet<Permission>,
    /// Tenant permissions held in every tenant, through instance roles.
    pub everywhere: BTreeSet<Permission>,
    /// Tenant permissions held in the tenant looked at only, through its roles.
    pub tenant: BTreeSet<Permission>,
}

impl Rights {
    pub fn holds(&self, permission: Permission) -> bool {
        if permission.is_tenant() {
            self.everywhere.contains(&permission) || self.tenant.contains(&permission)
        } else {
            self.instance.contains(&permission)
        }
    }

    /// Every permission, wherever it comes from.
    pub fn all(&self) -> BTreeSet<Permission> {
        self.instance.iter().chain(&self.everywhere).chain(&self.tenant).copied().collect()
    }

    /// A permission `other` has and these rights do not cover.
    pub fn missing(&self, other: &Self) -> Option<Permission> {
        other
            .instance
            .difference(&self.instance)
            .chain(other.everywhere.difference(&self.everywhere))
            .copied()
            .chain(other.tenant.iter().copied().filter(|permission| !self.holds(*permission)))
            .next()
    }

    /// What a token restricted to `restriction` keeps of these rights in `tenant`.
    pub(crate) fn restricted(mut self, restriction: &Restriction, tenant: Uuid) -> Self {
        if let Some(permissions) = &restriction.permissions {
            for set in [&mut self.instance, &mut self.everywhere, &mut self.tenant] {
                set.retain(|permission| permissions.contains(permission));
            }
        }
        if let Some(only) = restriction.tenant {
            let everywhere = std::mem::take(&mut self.everywhere);
            self.instance.clear();
            if only == tenant { self.tenant.extend(everywhere) } else { self.tenant.clear() }
        }
        self
    }
}

/// What a service account's token is restricted to (KPR 0024, 6); neither: all the account holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restriction {
    /// Only this tenant, and no instance permissions.
    pub tenant: Option<Uuid>,
    /// Only these permissions.
    pub permissions: Option<BTreeSet<Permission>>,
}

/// How an administrator is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// A person, by their session.
    Session(Uuid),
    /// A service account, by a token of the scope `urn:kernoid:admin`.
    Service { token: Uuid, restriction: Restriction },
}

/// An account administering a tenant, as [`Identity::admin`] found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    instance: Uuid,
    account: Uuid,
    /// The tenant the account belongs to.
    own_tenant: Uuid,
    actor: Actor,
    rights: Rights,
    /// The tenant administered: the account's own, or – for instance administrators – another of the instance.
    pub tenant: Uuid,
    /// Instance permissions, and tenant permissions for [`Admin::tenant`].
    pub permissions: BTreeSet<Permission>,
}

impl Admin {
    pub fn tenant(&self) -> Uuid {
        self.tenant
    }

    pub fn own_tenant(&self) -> Uuid {
        self.own_tenant
    }

    pub fn instance(&self) -> Uuid {
        self.instance
    }

    pub fn account(&self) -> Uuid {
        self.account
    }

    /// What the administrator may do, by where it holds.
    pub fn rights(&self) -> &Rights {
        &self.rights
    }

    pub fn actor(&self) -> &Actor {
        &self.actor
    }

    /// Whether a program acts, not a person.
    pub fn is_service(&self) -> bool {
        matches!(self.actor, Actor::Service { .. })
    }

    /// The same administrator, also reading: for the answer to a command that made an object, which shows the caller
    /// nothing but what it just made.
    pub fn reading(&self) -> Self {
        let mut admin = self.clone();
        admin.permissions.extend([Permission::DirectoryRead, Permission::InstanceRead]);
        admin
    }

    /// Who the events this administrator causes name as their creator.
    pub fn creator(&self) -> String {
        format!("account:{}", self.account)
    }

    pub fn require(&self, permission: Permission) -> Result<()> {
        if self.permissions.contains(&permission) { Ok(()) } else { Err(IdentityError::Forbidden(permission)) }
    }

    /// What the administrator may do at this moment, read again within a transaction: nothing any more once the
    /// account, its tenant or its token is gone.
    pub(crate) async fn current_rights(&self, connection: &mut PgConnection) -> StoreResult<Rights> {
        let valid = match &self.actor {
            Actor::Session(id) => {
                sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM sessions s JOIN accounts a ON a.id = s.account_id
                               JOIN tenants t ON t.id = a.tenant_id
                               WHERE s.id = $1 AND a.id = $2 AND a.active AND t.active
                                 AND s.terminated_at IS NULL) AS "valid!""#,
                    id,
                    self.account,
                )
                .fetch_one(&mut *connection)
                .await?
            }
            Actor::Service { token, .. } => crate::admin_token::valid(&mut *connection, *token).await?,
        };
        if !valid {
            return Ok(Rights::default());
        }
        let rights = rights_of(connection, Some(self.tenant), self.account).await?;
        Ok(match &self.actor {
            Actor::Session(_) => rights,
            Actor::Service { restriction, .. } => rights.restricted(restriction, self.tenant),
        })
    }
}

type StoreResult<T> = std::result::Result<T, kernoid_store::events::Error>;

/// Permissions stored as text; ones the code no longer knows grant nothing.
fn parse_permissions(names: &[String]) -> BTreeSet<Permission> {
    names.iter().filter_map(|name| name.parse().ok()).collect()
}

/// The tenant permissions a stored tenant role gives.
fn tenant_role(name: &str, custom: Option<&[String]>) -> BTreeSet<Permission> {
    match Role::parse(name).ok().and_then(|role| role.builtin_tenant()) {
        Some(builtin) => builtin.iter().copied().collect(),
        None => parse_permissions(custom.unwrap_or_default()).into_iter().filter(|p| p.is_tenant()).collect(),
    }
}

/// What a stored instance role gives: at the instance, and in every tenant.
fn instance_role(name: &str, custom: Option<&[String]>) -> (BTreeSet<Permission>, BTreeSet<Permission>) {
    match Role::parse(name).ok().and_then(|role| role.builtin_instance()) {
        Some((instance, tenants)) => (instance.iter().copied().collect(), tenants.iter().copied().collect()),
        None => {
            parse_permissions(custom.unwrap_or_default()).into_iter().partition(|permission| !permission.is_tenant())
        }
    }
}

/// What the principals – an account and its groups, or one group – hold through roles; tenant roles only of `tenant`.
async fn rights_of_principals(
    connection: &mut PgConnection,
    instance: Uuid,
    tenant: Option<Uuid>,
    account: Option<Uuid>,
    groups: &[Uuid],
) -> StoreResult<Rights> {
    let mut rights = Rights::default();
    if let Some(tenant) = tenant {
        let rows = sqlx::query!(
            r#"SELECT DISTINCT a.role, r.permissions AS "permissions?"
               FROM role_assignments a
               LEFT JOIN tenant_roles r ON r.tenant_id = a.tenant_id AND r.name = a.role
               WHERE a.tenant_id = $1
                 AND ((a.principal_kind = 'account' AND a.principal_id = $2)
                   OR (a.principal_kind = 'group' AND a.principal_id = ANY($3)))"#,
            tenant,
            account,
            groups,
        )
        .fetch_all(&mut *connection)
        .await?;
        for row in rows {
            rights.tenant.extend(tenant_role(&row.role, row.permissions.as_deref()));
        }
    }
    let rows = sqlx::query!(
        r#"SELECT DISTINCT a.role, r.permissions AS "permissions?"
           FROM instance_role_assignments a
           LEFT JOIN instance_roles r ON r.instance_id = a.instance_id AND r.name = a.role
           WHERE a.instance_id = $1
             AND ((a.principal_kind = 'account' AND a.principal_id = $2)
               OR (a.principal_kind = 'group' AND a.principal_id = ANY($3)))"#,
        instance,
        account,
        groups,
    )
    .fetch_all(&mut *connection)
    .await?;
    for row in rows {
        let (at_instance, everywhere) = instance_role(&row.role, row.permissions.as_deref());
        rights.instance.extend(at_instance);
        rights.everywhere.extend(everywhere);
    }
    Ok(rights)
}

/// What an account may do in `tenant` (its own if `None`), directly and through its groups.
pub(crate) async fn rights_of(
    connection: &mut PgConnection,
    tenant: Option<Uuid>,
    account: Uuid,
) -> StoreResult<Rights> {
    let Some(owner) = sqlx::query!(
        r#"SELECT a.tenant_id, t.instance_id,
                  ARRAY(SELECT group_id FROM group_members WHERE account_id = a.id) AS "groups!"
           FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1"#,
        account,
    )
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(Rights::default());
    };
    let tenant = tenant.unwrap_or(owner.tenant_id);
    if tenant != owner.tenant_id {
        let same = sqlx::query_scalar!("SELECT instance_id FROM tenants WHERE id = $1 AND removed_at IS NULL", tenant)
            .fetch_optional(&mut *connection)
            .await?;
        if same != Some(owner.instance_id) {
            return Ok(Rights::default());
        }
    }
    let of_tenant = (tenant == owner.tenant_id).then_some(tenant);
    rights_of_principals(connection, owner.instance_id, of_tenant, Some(account), &owner.groups).await
}

/// What the members of a group gain through it.
pub(crate) async fn group_rights(connection: &mut PgConnection, group: Uuid) -> StoreResult<Rights> {
    let Some(owner) = sqlx::query!(
        "SELECT g.tenant_id, t.instance_id FROM groups g JOIN tenants t ON t.id = g.tenant_id WHERE g.id = $1",
        group,
    )
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(Rights::default());
    };
    rights_of_principals(connection, owner.instance_id, Some(owner.tenant_id), None, &[group]).await
}

/// What a role gives where it applies; nothing for one that does not exist.
pub(crate) async fn role_rights(
    connection: &mut PgConnection,
    instance: Uuid,
    scope: RoleScope,
    role: &Role,
) -> StoreResult<Rights> {
    Ok(match scope {
        RoleScope::Tenant(tenant) => {
            let custom = sqlx::query_scalar!(
                "SELECT permissions FROM tenant_roles WHERE tenant_id = $1 AND name = $2",
                tenant,
                role.as_str(),
            )
            .fetch_optional(connection)
            .await?;
            Rights { tenant: tenant_role(role.as_str(), custom.as_deref()), ..Rights::default() }
        }
        RoleScope::Instance => {
            let custom = sqlx::query_scalar!(
                "SELECT permissions FROM instance_roles WHERE instance_id = $1 AND name = $2",
                instance,
                role.as_str(),
            )
            .fetch_optional(connection)
            .await?;
            let (instance, everywhere) = instance_role(role.as_str(), custom.as_deref());
            Rights { instance, everywhere, ..Rights::default() }
        }
    })
}

/// What a group holds that its members gain.
pub(crate) async fn holdings(connection: &mut PgConnection, group: Uuid) -> StoreResult<GroupHoldings> {
    let row = sqlx::query!(
        r#"SELECT
             EXISTS (SELECT 1 FROM role_assignments WHERE principal_kind = 'group' AND principal_id = $1)
                 AS "tenant_roles!",
             EXISTS (SELECT 1 FROM instance_role_assignments WHERE principal_kind = 'group' AND principal_id = $1)
                 AS "instance_roles!",
             EXISTS (SELECT 1 FROM project_authorizations WHERE principal_kind = 'group' AND principal_id = $1)
                 AS "project_roles!""#,
        group,
    )
    .fetch_one(connection)
    .await?;
    Ok(GroupHoldings {
        tenant_roles: row.tenant_roles,
        instance_roles: row.instance_roles,
        project_roles: row.project_roles,
    })
}

impl Identity {
    /// Everything an account may do in `tenant`, by where it holds.
    pub async fn rights(&self, tenant: Uuid, account: Uuid) -> Result<Rights> {
        let mut connection = self.pool().acquire().await?;
        Ok(rights_of(&mut connection, Some(tenant), account).await?)
    }

    /// Everything an account may do in `tenant`: tenant permissions there (from its tenant roles, if it is its own
    /// tenant, and from instance roles) and its instance permissions.
    pub async fn permissions(&self, tenant: Uuid, account: Uuid) -> Result<BTreeSet<Permission>> {
        Ok(self.rights(tenant, account).await?.all())
    }

    /// The account behind a session token, administering its own tenant or – with `tenant`, for instance
    /// administrators – another tenant of the instance. The session must be valid at `instance` and have a second
    /// factor if the account's tenant or the tenant administered requires one. Each operation then checks its own
    /// permission.
    ///
    /// A token of a service account with the scope `urn:kernoid:admin` is accepted in the same place (KPR 0024, 6):
    /// it has no second factor, whatever the tenant requires of people.
    pub async fn admin(&self, instance: Uuid, token: &str, tenant: Option<Uuid>) -> Result<Admin> {
        if token.starts_with(crate::admin_token::PREFIX) {
            return self.service_admin(instance, token, tenant).await;
        }
        let session = self.session(instance, token).await?;
        let own = session.account.tenant;
        let target = tenant.unwrap_or(own);
        let rights = self.rights(target, session.account.id).await?;
        let permissions = rights.all();
        // Someone without an instance role learns nothing about other tenants.
        if target != own && !permissions.iter().any(|permission| permission.is_tenant()) {
            return Err(IdentityError::NotFound("the tenant"));
        }
        // The account's own tenant may grant a grace period; another tenant administered requires without one.
        let mfa = self.mfa_required_now(session.account.id).await?
            || (target != own && self.tenant_requires_mfa(target).await?);
        if mfa && !is_multi_factor(&session.checks) {
            return Err(IdentityError::MfaRequired);
        }
        Ok(Admin {
            instance,
            account: session.account.id,
            own_tenant: own,
            actor: Actor::Session(session.id),
            rights,
            tenant: target,
            permissions,
        })
    }

    /// Refuses an administrator who does not hold everything `account` holds – before anything about it is said; the guard
    /// of a command asks again.
    pub async fn require_over(&self, admin: &Admin, account: Uuid) -> Result<()> {
        let mut connection = self.pool().acquire().await?;
        match admin.rights.missing(&rights_of(&mut connection, None, account).await?) {
            Some(permission) => Err(IdentityError::Forbidden(permission)),
            None => Ok(()),
        }
    }

    /// Refuses an administrator whose login is not recent, for what leaves kernoid at once. A program's token is short-lived
    /// itself.
    pub async fn require_recent(&self, admin: &Admin) -> Result<()> {
        let Actor::Session(session) = admin.actor() else { return Ok(()) };
        let recent = sqlx::query_scalar!(
            r#"SELECT created_at > now() - make_interval(secs => $2) AS "recent!" FROM sessions WHERE id = $1"#,
            session,
            crate::session::RECENT.as_secs_f64(),
        )
        .fetch_optional(self.pool())
        .await?;
        if recent == Some(true) { Ok(()) } else { Err(IdentityError::RecentLoginRequired) }
    }

    async fn service_admin(&self, instance: Uuid, token: &str, tenant: Option<Uuid>) -> Result<Admin> {
        let found = self.admin_token(instance, token).await?.ok_or(IdentityError::InvalidSession)?;
        // A token for one tenant acts there without naming it.
        let target = tenant.or(found.restriction.tenant).unwrap_or(found.tenant);
        let rights = self.rights(target, found.account).await?.restricted(&found.restriction, target);
        if target != found.tenant && !rights.all().iter().any(|permission| permission.is_tenant()) {
            return Err(IdentityError::NotFound("the tenant"));
        }
        Ok(Admin {
            instance,
            account: found.account,
            own_tenant: found.tenant,
            actor: Actor::Service { token: found.id, restriction: found.restriction },
            tenant: target,
            permissions: rights.all(),
            rights,
        })
    }

    /// Like [`Identity::admin`] for the account's own tenant, and the account must hold `permission`.
    pub async fn authorize(&self, instance: Uuid, token: &str, permission: Permission) -> Result<Admin> {
        let admin = self.admin(instance, token, None).await?;
        admin.require(permission)?;
        Ok(admin)
    }

    // Tenant roles

    /// The roles of a tenant: the built-in ones and its own.
    pub async fn tenant_roles(&self, tenant: Uuid) -> Result<Vec<RoleInfo>> {
        let custom =
            sqlx::query!("SELECT name, permissions FROM tenant_roles WHERE tenant_id = $1 ORDER BY name", tenant)
                .fetch_all(self.pool())
                .await?;
        let builtin = TENANT_ROLES.iter().map(|(name, permissions)| RoleInfo {
            role: Role(name.to_string()),
            permissions: permissions.iter().copied().collect(),
            builtin: true,
        });
        Ok(builtin
            .chain(custom.into_iter().map(|row| RoleInfo {
                role: Role(row.name),
                permissions: parse_permissions(&row.permissions),
                builtin: false,
            }))
            .collect())
    }

    /// Defines a role of the tenant's own, or changes the permissions of one; only tenant permissions, at least one.
    pub async fn define_role(
        &self,
        tenant: Uuid,
        role: &Role,
        permissions: &BTreeSet<Permission>,
        creator: &str,
    ) -> Result<()> {
        if role.is_builtin() {
            return Err(IdentityError::Refused(format!("{role} is a built-in role")).at("role"));
        }
        if permissions.is_empty() || permissions.iter().any(|permission| !permission.is_tenant()) {
            let refused = "a tenant role has at least one permission, all of the tenant";
            return Err(IdentityError::Refused(refused.into()).at("permissions"));
        }
        let instance = self.tenant_instance(tenant).await?;
        self.under(|c| c.instance = Some(instance))
            .tenant_command(instance, tenant, creator, None, |state| {
                crate::existing_tenant(state)?;
                Ok(if state.custom_roles.get(role) == Some(permissions) {
                    Vec::new()
                } else {
                    vec![TenantEvent::RoleDefined { role: role.clone(), permissions: permissions.clone() }]
                })
            })
            .await
    }

    /// Deletes a role of the tenant's own – once nobody holds it.
    pub async fn delete_role(&self, tenant: Uuid, role: &Role, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        let unassigned = self.under(|c| {
            c.instance = Some(instance);
            c.unassigned = Some((RoleScope::Tenant(tenant), role.clone()));
        });
        unassigned
            .tenant_command(instance, tenant, creator, None, |state| {
                crate::existing_tenant(state)?;
                if !state.custom_roles.contains_key(role) {
                    return Err(IdentityError::NotFound("the role"));
                }
                Ok(vec![TenantEvent::RoleDeleted { role: role.clone() }])
            })
            .await
    }

    pub async fn role_assignments(&self, tenant: Uuid) -> Result<Vec<Assignment>> {
        let rows = sqlx::query!(
            "SELECT principal_kind, principal_id, role FROM role_assignments
             WHERE tenant_id = $1 ORDER BY role, principal_kind, principal_id",
            tenant,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(Assignment {
                    principal: Principal::new(&row.principal_kind, row.principal_id).ok()?,
                    role: Role::parse(&row.role).ok()?,
                })
            })
            .collect())
    }

    /// The tenant an account or group belongs to.
    pub(crate) async fn principal_tenant(&self, principal: Principal) -> Result<Uuid> {
        match principal {
            Principal::Account(account) => Ok(self.account_owner(account).await?.1),
            Principal::Group(group) => self.group_tenant(group).await,
        }
    }

    /// The principal must belong to the tenant.
    pub(crate) async fn principal_of(&self, tenant: Uuid, principal: Principal) -> Result<()> {
        if self.principal_tenant(principal).await? == tenant { Ok(()) } else { Err(principal.not_found()) }
    }

    /// Assigns a built-in or own role of the tenant to an account or group of it; assigning it twice changes nothing.
    pub async fn grant_role(&self, tenant: Uuid, principal: Principal, role: &Role, creator: &str) -> Result<()> {
        self.principal_of(tenant, principal).await.at("id")?;
        let instance = self.tenant_instance(tenant).await?;
        let assignment = Assignment { principal, role: role.clone() };
        self.under(|c| c.instance = Some(instance))
            .tenant_command(instance, tenant, creator, None, |state| {
                crate::existing_tenant(state)?;
                if role.builtin_tenant().is_none() && !state.custom_roles.contains_key(role) {
                    return Err(IdentityError::NotFound("the role").at("role"));
                }
                Ok(if state.roles.contains(&assignment) {
                    Vec::new()
                } else {
                    vec![TenantEvent::RoleGranted { principal, role: role.clone() }]
                })
            })
            .await
    }

    /// Takes a role back. The tenant's last `tenant_admin` assignment stays, and so does the last one through which
    /// an active account administers it: someone must be able to.
    pub async fn revoke_role(&self, tenant: Uuid, principal: Principal, role: &Role, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        let assignment = Assignment { principal, role: role.clone() };
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.keep_admin.get_or_insert_default().insert(tenant);
        });
        identity
            .tenant_command(instance, tenant, creator, None, |state| {
                crate::existing_tenant(state)?;
                if !state.roles.contains(&assignment) {
                    return Err(IdentityError::NotFound("the role assignment"));
                }
                let admins = state.roles.iter().filter(|held| held.role.as_str() == TENANT_ADMIN).count();
                if role.as_str() == TENANT_ADMIN && admins == 1 {
                    return Err(IdentityError::Refused("the last tenant_admin assignment cannot be revoked".into()));
                }
                Ok(vec![TenantEvent::RoleRevoked { principal, role: role.clone() }])
            })
            .await
    }

    // Instance roles

    /// The instance roles – built in and the instance's own – with their permissions at the instance and in every
    /// tenant.
    pub async fn instance_roles(&self, instance: Uuid) -> Result<Vec<InstanceRoleInfo>> {
        let custom =
            sqlx::query!("SELECT name, permissions FROM instance_roles WHERE instance_id = $1 ORDER BY name", instance)
                .fetch_all(self.pool())
                .await?;
        let builtin = INSTANCE_ROLES.iter().map(|(name, at_instance, tenants)| InstanceRoleInfo {
            role: Role(name.to_string()),
            permissions: at_instance.iter().copied().collect(),
            tenant_permissions: tenants.iter().copied().collect(),
            builtin: true,
        });
        Ok(builtin
            .chain(custom.into_iter().map(|row| {
                let (tenant_permissions, permissions) =
                    parse_permissions(&row.permissions).into_iter().partition(|p| p.is_tenant());
                InstanceRoleInfo { role: Role(row.name), permissions, tenant_permissions, builtin: false }
            }))
            .collect())
    }

    /// Defines an instance role of the instance's own, or changes its permissions: at least one, of the instance
    /// (applied there) or of tenants (applied in every tenant).
    pub async fn define_instance_role(
        &self,
        instance: Uuid,
        role: &Role,
        permissions: &BTreeSet<Permission>,
        creator: &str,
    ) -> Result<()> {
        if role.is_builtin() {
            return Err(IdentityError::Refused(format!("{role} is a built-in role")).at("role"));
        }
        if permissions.is_empty() {
            return Err(IdentityError::Refused("an instance role has at least one permission".into()).at("permissions"));
        }
        self.under(|c| c.instance = Some(instance))
            .instance_command(instance, creator, None, |state| {
                crate::existing_instance(state)?;
                Ok(if state.custom_roles.get(role) == Some(permissions) {
                    Vec::new()
                } else {
                    vec![InstanceEvent::RoleDefined { role: role.clone(), permissions: permissions.clone() }]
                })
            })
            .await
    }

    /// Deletes an instance role of the instance's own – once nobody holds it.
    pub async fn delete_instance_role(&self, instance: Uuid, role: &Role, creator: &str) -> Result<()> {
        let unassigned = self.under(|c| {
            c.instance = Some(instance);
            c.unassigned = Some((RoleScope::Instance, role.clone()));
        });
        unassigned
            .instance_command(instance, creator, None, |state| {
                crate::existing_instance(state)?;
                if !state.custom_roles.contains_key(role) {
                    return Err(IdentityError::NotFound("the instance role"));
                }
                Ok(vec![InstanceEvent::RoleDeleted { role: role.clone() }])
            })
            .await
    }

    pub async fn instance_role_assignments(&self, instance: Uuid) -> Result<Vec<Assignment>> {
        let rows = sqlx::query!(
            "SELECT principal_kind, principal_id, role FROM instance_role_assignments
             WHERE instance_id = $1 ORDER BY role, principal_kind, principal_id",
            instance,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(Assignment {
                    principal: Principal::new(&row.principal_kind, row.principal_id).ok()?,
                    role: Role::parse(&row.role).ok()?,
                })
            })
            .collect())
    }

    /// Assigns an instance role to an account or group of any tenant of the instance.
    pub async fn grant_instance_role(
        &self,
        instance: Uuid,
        principal: Principal,
        role: &Role,
        creator: &str,
    ) -> Result<()> {
        let tenant = self.principal_tenant(principal).await.at("id")?;
        if self.tenant_instance(tenant).await? != instance {
            return Err(principal.not_found().at("id"));
        }
        let assignment = Assignment { principal, role: role.clone() };
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.secrets_expire = true;
        });
        identity
            .instance_command(instance, creator, None, |state| {
                crate::existing_instance(state)?;
                if role.builtin_instance().is_none() && !state.custom_roles.contains_key(role) {
                    return Err(IdentityError::NotFound("the instance role").at("role"));
                }
                Ok(if state.roles.contains(&assignment) {
                    Vec::new()
                } else {
                    vec![InstanceEvent::RoleGranted { principal, role: role.clone() }]
                })
            })
            .await
    }

    /// Takes an instance role back; the instance's last `instance_admin` assignment stays, and so does the last one
    /// through which an active account administers it.
    pub async fn revoke_instance_role(
        &self,
        instance: Uuid,
        principal: Principal,
        role: &Role,
        creator: &str,
    ) -> Result<()> {
        let assignment = Assignment { principal, role: role.clone() };
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.keep_admin.get_or_insert_default();
        });
        identity
            .instance_command(instance, creator, None, |state| {
                crate::existing_instance(state)?;
                if !state.roles.contains(&assignment) {
                    return Err(IdentityError::NotFound("the role assignment"));
                }
                let admins = state.roles.iter().filter(|held| held.role.as_str() == INSTANCE_ADMIN).count();
                if role.as_str() == INSTANCE_ADMIN && admins == 1 {
                    return Err(IdentityError::Refused("the last instance_admin assignment cannot be revoked".into()));
                }
                Ok(vec![InstanceEvent::RoleRevoked { principal, role: role.clone() }])
            })
            .await
    }

    /// What a group holds that its members gain: tenant roles, instance roles, project roles.
    pub async fn group_holdings(&self, group: Uuid) -> Result<GroupHoldings> {
        let mut connection = self.pool().acquire().await?;
        Ok(holdings(&mut connection, group).await?)
    }
}

/// See [`Identity::group_holdings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupHoldings {
    pub tenant_roles: bool,
    pub instance_roles: bool,
    pub project_roles: bool,
}

impl GroupHoldings {
    pub fn any(self) -> bool {
        self.tenant_roles || self.instance_roles || self.project_roles
    }

    /// The permissions needed to change the group's members, beyond `groups.manage`.
    pub fn permissions_to_change_members(self) -> Vec<Permission> {
        let mut needed = Vec::new();
        if self.tenant_roles {
            needed.push(Permission::RolesManage);
        }
        if self.instance_roles {
            needed.push(Permission::InstanceRolesManage);
        }
        if self.project_roles {
            needed.push(Permission::AuthorizationsManage);
        }
        needed
    }
}

/// An instance role with its permissions at the instance and in every tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceRoleInfo {
    pub role: Role,
    pub permissions: BTreeSet<Permission>,
    pub tenant_permissions: BTreeSet<Permission>,
    pub builtin: bool,
}

/// For [`BTreeMap`] keys in aggregates.
pub(crate) type CustomRoles = BTreeMap<Role, BTreeSet<Permission>>;
