// SPDX-License-Identifier: AGPL-3.0-or-later
//! Administration through the API: each operation checks the permission it needs, so that REST and GraphQL – which
//! both call these – cannot differ. Operators use the unchecked functions from the command line.
//!
//! - Tenant operations act on [`Admin::tenant`]: the administrator's own tenant, or another one of the instance for
//!   instance administrators.
//! - Instance operations act on the administrator's instance and need instance permissions.
//! - **Nobody takes over a stronger account:** whatever changes how someone gets into an account – its password, second
//!   factors, login name, contact address, linked logins, a service account's secrets –, deactivating it or ending its
//!   sessions needs every permission that account holds.
//! - **Nobody hands out what they do not hold:** granting, revoking or defining a role, and changing the members of a
//!   group that holds roles, needs every permission in question – for instance roles, held at the instance.
//! - Both are decided in the transaction that writes (see [`guard`](crate::guard)).

use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::{
    Address, DomainName, Identity, IdentityError, InstanceInfo, InstanceUpdate, Result, TenantInfo, TenantUpdate,
    TxtLookup,
    account::{AccountInfo, AccountUpdate},
    group::{GroupInfo, GroupUpdate},
    guard::RoleScope,
    page::{Page, Paged},
    project::{
        ACCESS_EMAIL_ROLE, ACCESS_READ_ROLE, ProjectAccess, ProjectAuthorization, ProjectGrant, ProjectInfo,
        ProjectRole, ProjectUpdate,
    },
    role::{Actor, Admin, Assignment, InstanceRoleInfo, Permission, Principal, Role, RoleInfo},
    session::SessionSummary,
    tenant::TenantDomain,
};

/// A mail domain of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDomainInfo {
    pub domain: String,
    pub verified: bool,
    /// The value of the TXT record that proves it – the same before and after it was verified.
    pub token: String,
}

fn domains(claims: BTreeMap<DomainName, TenantDomain>) -> Vec<TenantDomainInfo> {
    claims
        .into_iter()
        .map(|(domain, claim)| TenantDomainInfo {
            domain: domain.to_string(),
            verified: claim.verified,
            token: claim.token,
        })
        .collect()
}

/// The tenant as its administrators see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPolicy {
    pub tenant: TenantInfo,
    pub mfa_required: bool,
    /// Days an account without a second factor may still log in without one.
    pub mfa_grace_days: u32,
    pub domains: Vec<TenantDomainInfo>,
    pub modules: Vec<String>,
}

/// The instance as its administrators see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceOverview {
    pub instance: InstanceInfo,
    pub domains: Vec<String>,
}

/// It belongs to the tenant: nobody logs in as it.
fn holds_nothing(account: &AccountInfo) -> bool {
    account.shared || account.drive
}

impl Identity {
    // The tenant

    pub async fn admin_tenant(&self, admin: &Admin) -> Result<TenantPolicy> {
        admin.require(Permission::DirectoryRead)?;
        let tenant = self.tenant(admin.instance(), admin.tenant()).await?.state;
        Ok(TenantPolicy {
            tenant: TenantInfo {
                instance: admin.instance(),
                id: admin.tenant(),
                name: tenant.name,
                active: tenant.active,
            },
            mfa_required: tenant.mfa_required,
            mfa_grace_days: tenant.mfa_grace_days,
            domains: domains(tenant.domains),
            modules: tenant.modules.into_iter().collect(),
        })
    }

    /// The mail domains a tenant claimed.
    pub async fn tenant_domains(&self, tenant: Uuid) -> Result<Vec<TenantDomainInfo>> {
        Ok(domains(self.tenant(self.tenant_instance(tenant).await?, tenant).await?.state.domains))
    }

    /// Changes the tenant administered: its name needs `tenant.manage`, its rules for logging in `policies.manage`;
    /// whether it is active is the instance's to say.
    pub async fn admin_update_own_tenant(&self, admin: &Admin, change: &TenantUpdate) -> Result<()> {
        let mut identity = self.clone();
        if change.active.is_some() {
            admin.require(Permission::TenantsManage)?;
            return self.admin_update_tenant(admin, admin.tenant(), change).await;
        }
        for (touched, permission) in [
            (change.name.is_some(), Permission::TenantManage),
            (change.mfa_required.is_some() || change.mfa_grace_days.is_some(), Permission::PoliciesManage),
        ] {
            if touched {
                admin.require(permission)?;
                identity = identity.acting(admin, permission);
            }
        }
        identity.update_tenant(admin.instance(), admin.tenant(), change, &admin.creator()).await
    }

    /// Switches a module on or off for the tenant; `known` are the modules compiled in.
    pub async fn admin_set_module(&self, admin: &Admin, module: &str, enabled: bool, known: &[&str]) -> Result<()> {
        admin.require(Permission::TenantManage)?;
        self.acting(admin, Permission::TenantManage)
            .set_tenant_module(admin.instance(), admin.tenant(), module, enabled, known, &admin.creator())
            .await
    }

    /// Claims a mail domain; returns the token to publish.
    pub async fn admin_add_domain(&self, admin: &Admin, domain: &DomainName) -> Result<String> {
        admin.require(Permission::DomainsManage)?;
        self.acting(admin, Permission::DomainsManage)
            .add_tenant_domain(admin.instance(), admin.tenant(), domain, &admin.creator())
            .await
    }

    pub async fn admin_verify_domain(&self, admin: &Admin, domain: &DomainName, dns: &impl TxtLookup) -> Result<()> {
        admin.require(Permission::DomainsManage)?;
        self.acting(admin, Permission::DomainsManage)
            .verify_tenant_domain(admin.instance(), admin.tenant(), domain, dns, &admin.creator())
            .await
    }

    /// May the administrator change the mail keys (DKIM) of `domain`, a verified domain of the tenant?
    pub async fn admin_mail_domain(&self, admin: &Admin, domain: &DomainName) -> Result<()> {
        admin.require(Permission::DomainsManage)?;
        let tenant = self.tenant(admin.instance(), admin.tenant()).await?.state;
        match tenant.domains.get(domain) {
            Some(claim) if claim.verified => Ok(()),
            _ => Err(IdentityError::NotFound("the domain")),
        }
    }

    /// Marks a domain verified without DNS – for instance administrators, like `--trust` for operators.
    pub async fn admin_trust_domain(&self, admin: &Admin, domain: &DomainName) -> Result<()> {
        admin.require(Permission::TenantsManage)?;
        self.acting(admin, Permission::TenantsManage)
            .trust_tenant_domain(admin.instance(), admin.tenant(), domain, &admin.creator())
            .await
    }

    pub async fn admin_remove_domain(&self, admin: &Admin, domain: &DomainName) -> Result<()> {
        admin.require(Permission::DomainsManage)?;
        self.acting(admin, Permission::DomainsManage)
            .remove_tenant_domain(admin.instance(), admin.tenant(), domain, &admin.creator())
            .await
    }

    // Accounts

    /// An account of the administered tenant; one of another tenant is unknown.
    pub async fn admin_account(&self, admin: &Admin, account: Uuid) -> Result<AccountInfo> {
        admin.require(Permission::DirectoryRead)?;
        let info = self.account(account).await?;
        if info.tenant != admin.tenant() || info.removed {
            return Err(IdentityError::NotFound("the account"));
        }
        Ok(info)
    }

    /// An account's addresses, the primary one first, then its aliases (needs `directory.read`).
    pub async fn admin_account_addresses(&self, admin: &Admin, account: Uuid) -> Result<Vec<(String, bool)>> {
        self.admin_account(admin, account).await?;
        self.account_addresses(account).await
    }

    pub async fn admin_accounts(&self, admin: &Admin, page: &Page) -> Result<Paged<AccountInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.accounts_page(admin.tenant(), page).await
    }

    /// The account, if the administrator may manage it at all.
    pub async fn managed_account(&self, admin: &Admin, account: Uuid) -> Result<AccountInfo> {
        admin.require(Permission::AccountsManage)?;
        self.admin_account(admin, account).await
    }

    /// The account, if the administrator also holds every permission it holds.
    pub async fn weaker_account(&self, admin: &Admin, account: Uuid) -> Result<AccountInfo> {
        let info = self.managed_account(admin, account).await?;
        let held = self.rights(info.tenant, account).await?;
        match admin.rights().missing(&held) {
            Some(missing) => Err(IdentityError::Forbidden(missing)),
            None => Ok(info),
        }
    }

    /// The account, if the administrator may get at what it keeps – mail, calendars, contacts, files –, by reading it,
    /// writing to it or letting someone else in: that takes what setting its password takes, which leads to the same
    /// place. Shared mailboxes and drives belong to the tenant and hold no permissions of their own, whatever groups
    /// they are in; and nobody is stronger than themselves, also with a token that carries less than they hold.
    pub async fn contents_of(&self, admin: &Admin, account: Uuid) -> Result<AccountInfo> {
        let info = self.managed_account(admin, account).await?;
        if holds_nothing(&info) || account == admin.account() {
            Ok(info)
        } else {
            self.weaker_account(admin, account).await
        }
    }

    /// Checks the same, and returns the identity whose commands check it again when they take effect.
    pub(crate) async fn over_contents(&self, admin: &Admin, account: Uuid) -> Result<Self> {
        let info = self.contents_of(admin, account).await?;
        let identity = self.acting(admin, Permission::AccountsManage);
        Ok(if holds_nothing(&info) || account == admin.account() {
            identity
        } else {
            identity.under(|c| c.over.push(account))
        })
    }

    /// Checks what [`weaker_account`](Self::weaker_account) checks, and returns the identity whose commands check it
    /// again when they take effect. Administrators who change their own account need the second factor it has, as on
    /// the account page ([`factor_session`](Self::factor_session)).
    pub(crate) async fn over_account(&self, admin: &Admin, account: Uuid) -> Result<Self> {
        self.weaker_account(admin, account).await?;
        if account == admin.account()
            && let Actor::Session(session) = admin.actor()
        {
            let checks = sqlx::query_scalar!("SELECT checks FROM sessions WHERE id = $1", session)
                .fetch_optional(self.pool())
                .await?
                .unwrap_or_default();
            if self.mfa_status(account).await?.asks_own(&checks) {
                return Err(IdentityError::MfaRequired);
            }
        }
        Ok(self.acting(admin, Permission::AccountsManage).under(|c| c.over.push(account)))
    }

    /// Creates an account, at once with its password if one is given.
    pub async fn admin_add_account(
        &self,
        admin: &Admin,
        address: &Address,
        display_name: &str,
        password: Option<&str>,
    ) -> Result<Uuid> {
        admin.require(Permission::AccountsManage)?;
        self.acting(admin, Permission::AccountsManage)
            .add_account_with(admin.tenant(), address, display_name, password, &admin.creator())
            .await
    }

    /// Changes several things of an account at once. A new password and deactivating it end its sessions; what
    /// touches how someone gets in needs every permission the account holds. Reactivating is refused – and nothing
    /// changes – where the account stays inactive because it is restricted: no administrator lifts that here.
    pub async fn admin_update_account(&self, admin: &Admin, account: Uuid, change: &AccountUpdate) -> Result<()> {
        let identity = if change.touches_access() {
            self.over_account(admin, account).await?
        } else {
            self.managed_account(admin, account).await?;
            self.acting(admin, Permission::AccountsManage)
        };
        identity.change_account(account, change, true, &admin.creator()).await
    }

    /// Gives an account a further address – which is also a login name, so it takes every permission the account holds,
    /// as every change of how someone gets in.
    pub async fn admin_add_alias(&self, admin: &Admin, account: Uuid, address: &Address) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.add_alias(account, address, &admin.creator()).await
    }

    /// Takes an address away; the same holds.
    pub async fn admin_remove_alias(&self, admin: &Admin, account: Uuid, address: &Address) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.remove_alias(account, address, &admin.creator()).await
    }

    /// Removes all TOTP, passkeys and recovery codes of an account – when someone lost their devices.
    pub async fn admin_reset_second_factors(&self, admin: &Admin, account: Uuid) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.reset_second_factors(account, &admin.creator()).await
    }

    pub async fn admin_account_sessions(&self, admin: &Admin, account: Uuid) -> Result<Vec<SessionSummary>> {
        self.managed_account(admin, account).await?;
        self.account_sessions(account).await
    }

    pub async fn admin_terminate_session(&self, admin: &Admin, account: Uuid, session: Uuid) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.terminate_account_session(account, session, &admin.creator()).await
    }

    // Groups

    pub async fn admin_groups(&self, admin: &Admin, page: &Page) -> Result<Paged<GroupInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.groups_page(admin.tenant(), page).await
    }

    pub async fn admin_add_group(&self, admin: &Admin, name: &str) -> Result<Uuid> {
        admin.require(Permission::GroupsManage)?;
        self.acting(admin, Permission::GroupsManage).add_group(admin.tenant(), name, &admin.creator()).await
    }

    pub async fn admin_group(&self, admin: &Admin, group: Uuid) -> Result<GroupInfo> {
        admin.require(Permission::DirectoryRead)?;
        self.group(admin.tenant(), group).await
    }

    /// Changes several things of a group at once; its members as [`admin_add_group_member`](Self::admin_add_group_member)
    /// does.
    pub async fn admin_update_group(&self, admin: &Admin, group: Uuid, change: &GroupUpdate) -> Result<()> {
        let identity = if let Some(members) = &change.members {
            let current = self.admin_group(admin, group).await?.members;
            let joining = members.iter().any(|member| !current.contains(member));
            self.may_change_members(admin, group, joining).await?
        } else {
            admin.require(Permission::GroupsManage)?;
            self.acting(admin, Permission::GroupsManage)
        };
        identity.update_group(admin.tenant(), group, change, &admin.creator()).await
    }

    pub async fn admin_remove_group(&self, admin: &Admin, group: Uuid) -> Result<()> {
        admin.require(Permission::GroupsManage)?;
        self.acting(admin, Permission::GroupsManage).remove_group(admin.tenant(), group, &admin.creator()).await
    }

    /// Members of a group gain or lose what it holds – that needs the permission to assign it as well.
    /// Those who join one also get at what is shared with it (`joining`): of nobody stronger than the administrator.
    async fn may_change_members(&self, admin: &Admin, group: Uuid, joining: bool) -> Result<Self> {
        admin.require(Permission::GroupsManage)?;
        self.group_of(admin.tenant(), group).await?;
        let needed = self.group_holdings(group).await?.permissions_to_change_members();
        for permission in &needed {
            admin.require(*permission)?;
        }
        Ok(self.acting(admin, Permission::GroupsManage).under(|c| {
            c.needs.extend(needed);
            c.over_groups.push(group);
            if joining {
                c.joins.push((group, None));
            }
        }))
    }

    pub async fn admin_add_group_member(&self, admin: &Admin, group: Uuid, account: Uuid) -> Result<()> {
        let identity = self.may_change_members(admin, group, true).await?;
        identity.add_group_member(admin.tenant(), group, account, &admin.creator()).await
    }

    pub async fn admin_remove_group_member(&self, admin: &Admin, group: Uuid, account: Uuid) -> Result<()> {
        let identity = self.may_change_members(admin, group, false).await?;
        identity.remove_group_member(admin.tenant(), group, account, &admin.creator()).await
    }

    pub async fn admin_add_group_address(&self, admin: &Admin, group: Uuid, address: &Address) -> Result<()> {
        admin.require(Permission::GroupsManage)?;
        self.acting(admin, Permission::GroupsManage)
            .add_group_address(admin.tenant(), group, address, &admin.creator())
            .await
    }

    pub async fn admin_remove_group_address(&self, admin: &Admin, group: Uuid, address: &Address) -> Result<()> {
        admin.require(Permission::GroupsManage)?;
        self.acting(admin, Permission::GroupsManage)
            .remove_group_address(admin.tenant(), group, address, &admin.creator())
            .await
    }

    // Tenant roles

    pub async fn admin_tenant_roles(&self, admin: &Admin) -> Result<Vec<RoleInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.tenant_roles(admin.tenant()).await
    }

    pub async fn admin_tenant_role(&self, admin: &Admin, role: &Role) -> Result<RoleInfo> {
        let roles = self.admin_tenant_roles(admin).await?;
        roles.into_iter().find(|info| info.role == *role).ok_or(IdentityError::NotFound("the role"))
    }

    pub async fn admin_define_role(
        &self,
        admin: &Admin,
        role: &Role,
        permissions: &BTreeSet<Permission>,
    ) -> Result<()> {
        admin.require(Permission::RolesManage)?;
        let identity = self.acting(admin, Permission::RolesManage).under(|c| {
            c.roles.push((RoleScope::Tenant(admin.tenant()), role.clone()));
            c.gives.tenant = permissions.clone();
        });
        identity.define_role(admin.tenant(), role, permissions, &admin.creator()).await
    }

    pub async fn admin_delete_role(&self, admin: &Admin, role: &Role) -> Result<()> {
        admin.require(Permission::RolesManage)?;
        let identity = self
            .acting(admin, Permission::RolesManage)
            .under(|c| c.roles.push((RoleScope::Tenant(admin.tenant()), role.clone())));
        identity.delete_role(admin.tenant(), role, &admin.creator()).await
    }

    pub async fn admin_role_assignments(&self, admin: &Admin) -> Result<Vec<Assignment>> {
        admin.require(Permission::DirectoryRead)?;
        self.role_assignments(admin.tenant()).await
    }

    /// Whether the account or group holds the role: the assignment itself, not what a group passes on.
    pub async fn admin_role_assignment(&self, admin: &Admin, principal: Principal, role: &Role) -> Result<Assignment> {
        let assignments = self.admin_role_assignments(admin).await?;
        let found = assignments.into_iter().find(|held| held.principal == principal && held.role == *role);
        found.ok_or(IdentityError::NotFound("the assignment"))
    }

    pub async fn admin_grant_role(&self, admin: &Admin, principal: Principal, role: &Role) -> Result<()> {
        admin.require(Permission::RolesManage)?;
        let identity = self
            .acting(admin, Permission::RolesManage)
            .under(|c| c.roles.push((RoleScope::Tenant(admin.tenant()), role.clone())));
        identity.grant_role(admin.tenant(), principal, role, &admin.creator()).await
    }

    pub async fn admin_revoke_role(&self, admin: &Admin, principal: Principal, role: &Role) -> Result<()> {
        admin.require(Permission::RolesManage)?;
        let identity = self
            .acting(admin, Permission::RolesManage)
            .under(|c| c.roles.push((RoleScope::Tenant(admin.tenant()), role.clone())));
        identity.revoke_role(admin.tenant(), principal, role, &admin.creator()).await
    }

    // Projects

    pub async fn admin_projects(&self, admin: &Admin, page: &Page) -> Result<Paged<ProjectInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.projects_page(admin.tenant(), page).await
    }

    pub async fn admin_project(&self, admin: &Admin, project: Uuid) -> Result<ProjectInfo> {
        admin.require(Permission::DirectoryRead)?;
        self.project_of(admin.tenant(), project).await?;
        self.project(project).await
    }

    pub async fn admin_project_role(&self, admin: &Admin, project: Uuid, key: &str) -> Result<ProjectRole> {
        let roles = self.admin_project(admin, project).await?.roles;
        roles.into_iter().find(|role| role.key == key).ok_or(IdentityError::NotFound("the role"))
    }

    pub async fn admin_add_project(&self, admin: &Admin, name: &str) -> Result<Uuid> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage).add_project(admin.tenant(), name, &admin.creator()).await
    }

    pub async fn admin_update_project(&self, admin: &Admin, project: Uuid, change: &ProjectUpdate) -> Result<()> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage)
            .update_project(admin.tenant(), project, change, &admin.creator())
            .await
    }

    pub async fn admin_set_project_role(
        &self,
        admin: &Admin,
        project: Uuid,
        key: &str,
        display_name: &str,
        group: Option<&str>,
    ) -> Result<()> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage)
            .set_project_role(admin.tenant(), project, key, display_name, group, &admin.creator())
            .await
    }

    pub async fn admin_remove_project_role(&self, admin: &Admin, project: Uuid, key: &str) -> Result<()> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage)
            .remove_project_role(admin.tenant(), project, key, &admin.creator())
            .await
    }

    pub async fn admin_remove_project(&self, admin: &Admin, project: Uuid) -> Result<()> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage).remove_project(admin.tenant(), project, &admin.creator()).await
    }

    pub async fn admin_project_authorizations(
        &self,
        admin: &Admin,
        project: Uuid,
    ) -> Result<Vec<ProjectAuthorization>> {
        admin.require(Permission::DirectoryRead)?;
        // The project's own tenant sees every tenant's authorizations, a tenant it is granted to its own.
        let only = match self.project_access(admin.tenant(), project).await? {
            ProjectAccess::Own => None,
            ProjectAccess::Granted(_) => Some(admin.tenant()),
        };
        self.project_authorizations(project, only).await
    }

    pub async fn admin_project_authorization(
        &self,
        admin: &Admin,
        project: Uuid,
        principal: Principal,
        role: &str,
    ) -> Result<ProjectAuthorization> {
        let held = self.admin_project_authorizations(admin, project).await?;
        let found = held.into_iter().find(|one| one.principal == principal && one.role == role);
        found.ok_or(IdentityError::NotFound("the authorization"))
    }

    /// A tenant of the administrator's instance, by its id or by one of its verified mail domains – to grant it a
    /// project (needs `projects.manage`: who may not, learns nothing about which tenants there are).
    pub async fn admin_find_tenant(&self, admin: &Admin, tenant: &str) -> Result<Uuid> {
        admin.require(Permission::ProjectsManage)?;
        let found = match Uuid::parse_str(tenant) {
            Ok(id) => Some(id),
            Err(_) => match DomainName::parse(tenant) {
                Ok(domain) => self.tenant_by_domain(&domain).await?.map(|info| info.id),
                Err(_) => None,
            },
        };
        match found {
            Some(id) if self.tenant_instance(id).await.ok() == Some(admin.instance()) => Ok(id),
            _ => Err(IdentityError::NotFound("the tenant").at("tenant")),
        }
    }

    pub async fn admin_project_grants(&self, admin: &Admin, project: Uuid) -> Result<Vec<ProjectGrant>> {
        admin.require(Permission::DirectoryRead)?;
        self.project_of(admin.tenant(), project).await?;
        self.project_grants(project).await
    }

    pub async fn admin_project_grant(&self, admin: &Admin, project: Uuid, grantee: Uuid) -> Result<ProjectGrant> {
        let grants = self.admin_project_grants(admin, project).await?;
        grants.into_iter().find(|grant| grant.tenant == grantee).ok_or(IdentityError::NotFound("the grant"))
    }

    /// Grants a project of the tenant to another tenant of the instance (needs `projects.manage`).
    pub async fn admin_grant_project(
        &self,
        admin: &Admin,
        project: Uuid,
        grantee: Uuid,
        roles: &BTreeSet<String>,
    ) -> Result<()> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage)
            .grant_project(admin.tenant(), project, grantee, roles, &admin.creator())
            .await
    }

    pub async fn admin_revoke_project_grant(&self, admin: &Admin, project: Uuid, grantee: Uuid) -> Result<()> {
        admin.require(Permission::ProjectsManage)?;
        self.acting(admin, Permission::ProjectsManage)
            .revoke_project_grant(admin.tenant(), project, grantee, &admin.creator())
            .await
    }

    /// The projects other tenants have granted to the tenant administered.
    pub async fn admin_granted_projects(&self, admin: &Admin) -> Result<Vec<ProjectGrant>> {
        admin.require(Permission::DirectoryRead)?;
        self.granted_projects(admin.tenant()).await
    }

    /// Gives an account or group a project role (needs `authorizations.manage`) – one with which a program reads who
    /// holds roles only as somebody who may read that, too (`directory.read`).
    pub async fn admin_grant_project_role(
        &self,
        admin: &Admin,
        project: Uuid,
        principal: Principal,
        role: &str,
    ) -> Result<()> {
        admin.require(Permission::AuthorizationsManage)?;
        if [ACCESS_READ_ROLE, ACCESS_EMAIL_ROLE].contains(&role) {
            admin.require(Permission::DirectoryRead)?;
        }
        self.acting(admin, Permission::AuthorizationsManage)
            .grant_project_role(admin.tenant(), project, principal, role, &admin.creator())
            .await
    }

    pub async fn admin_revoke_project_role(
        &self,
        admin: &Admin,
        project: Uuid,
        principal: Principal,
        role: &str,
    ) -> Result<()> {
        admin.require(Permission::AuthorizationsManage)?;
        self.acting(admin, Permission::AuthorizationsManage)
            .revoke_project_role(admin.tenant(), project, principal, role, &admin.creator())
            .await
    }

    // The instance

    pub async fn admin_instance(&self, admin: &Admin) -> Result<InstanceOverview> {
        admin.require(Permission::InstanceRead)?;
        let state = self.instance(admin.instance()).await?.state;
        Ok(InstanceOverview {
            instance: InstanceInfo {
                id: admin.instance(),
                name: state.name,
                primary_domain: state.primary.map(|domain| domain.to_string()).unwrap_or_default(),
                login_ui: state.login_ui,
                passkey_rp_id: state.passkey_rp_id.map(|rp_id| rp_id.to_string()).unwrap_or_default(),
                domains: state.domains.iter().map(ToString::to_string).collect(),
            },
            domains: state.domains.iter().map(ToString::to_string).collect(),
        })
    }

    pub async fn admin_update_instance(&self, admin: &Admin, change: &InstanceUpdate) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage).update_instance(admin.instance(), change, &admin.creator()).await
    }

    pub async fn admin_set_passkey_rp_id(&self, admin: &Admin, rp_id: &DomainName) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .set_passkey_rp_id(admin.instance(), rp_id, &admin.creator())
            .await
    }

    pub async fn admin_set_login_ui(&self, admin: &Admin, url: Option<&str>) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage).set_login_ui(admin.instance(), url, &admin.creator()).await
    }

    pub async fn admin_add_instance_domain(&self, admin: &Admin, domain: &DomainName) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .add_instance_domain(admin.instance(), domain, &admin.creator())
            .await
    }

    pub async fn admin_remove_instance_domain(&self, admin: &Admin, domain: &DomainName) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .remove_instance_domain(admin.instance(), domain, &admin.creator())
            .await
    }

    pub async fn admin_set_primary_domain(&self, admin: &Admin, domain: &DomainName) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .set_primary_domain(admin.instance(), domain, &admin.creator())
            .await
    }

    pub async fn admin_tenants(&self, admin: &Admin, page: &Page) -> Result<Paged<TenantInfo>> {
        admin.require(Permission::InstanceRead)?;
        self.tenants_page(admin.instance(), page).await
    }

    pub async fn admin_add_tenant(&self, admin: &Admin, name: &str) -> Result<Uuid> {
        admin.require(Permission::TenantsManage)?;
        self.acting(admin, Permission::TenantsManage).add_tenant(admin.instance(), name, &admin.creator()).await
    }

    /// A tenant of the instance.
    pub async fn admin_instance_tenant(&self, admin: &Admin, tenant: Uuid) -> Result<TenantInfo> {
        admin.require(Permission::InstanceRead)?;
        if self.tenant_instance(tenant).await? != admin.instance() {
            return Err(IdentityError::NotFound("the tenant"));
        }
        let state = self.tenant(admin.instance(), tenant).await?.state;
        Ok(TenantInfo { instance: admin.instance(), id: tenant, name: state.name, active: state.active })
    }

    /// Changes a tenant of the instance – not one's own by deactivation.
    pub async fn admin_update_tenant(&self, admin: &Admin, tenant: Uuid, change: &TenantUpdate) -> Result<()> {
        admin.require(Permission::TenantsManage)?;
        if self.tenant_instance(tenant).await? != admin.instance() {
            return Err(IdentityError::NotFound("the tenant"));
        }
        if change.active == Some(false) && tenant == admin.own_tenant() {
            return Err(
                IdentityError::Refused("an administrator cannot deactivate their own tenant".into()).at("active")
            );
        }
        let mut identity = self.acting(admin, Permission::TenantsManage);
        // Whoever holds more in the instance and has their account there is not locked out by someone holding less.
        if change.active == Some(false) || change.mfa_required.is_some() || change.mfa_grace_days.is_some() {
            identity = identity.under(|c| c.over_tenant = Some(tenant));
        }
        identity.update_tenant(admin.instance(), tenant, change, &admin.creator()).await
    }

    pub async fn admin_instance_role_assignments(&self, admin: &Admin) -> Result<Vec<Assignment>> {
        admin.require(Permission::InstanceRead)?;
        self.instance_role_assignments(admin.instance()).await
    }

    /// Whether the account or group holds the role: the assignment itself, not what a group passes on.
    pub async fn admin_instance_role_assignment(
        &self,
        admin: &Admin,
        principal: Principal,
        role: &Role,
    ) -> Result<Assignment> {
        let assignments = self.admin_instance_role_assignments(admin).await?;
        let found = assignments.into_iter().find(|held| held.principal == principal && held.role == *role);
        found.ok_or(IdentityError::NotFound("the assignment"))
    }

    pub async fn admin_instance_roles(&self, admin: &Admin) -> Result<Vec<InstanceRoleInfo>> {
        admin.require(Permission::InstanceRead)?;
        self.instance_roles(admin.instance()).await
    }

    pub async fn admin_instance_role(&self, admin: &Admin, role: &Role) -> Result<InstanceRoleInfo> {
        let roles = self.admin_instance_roles(admin).await?;
        roles.into_iter().find(|info| info.role == *role).ok_or(IdentityError::NotFound("the role"))
    }

    pub async fn admin_define_instance_role(
        &self,
        admin: &Admin,
        role: &Role,
        permissions: &BTreeSet<Permission>,
    ) -> Result<()> {
        admin.require(Permission::InstanceRolesManage)?;
        let identity = self.acting(admin, Permission::InstanceRolesManage).under(|c| {
            c.roles.push((RoleScope::Instance, role.clone()));
            (c.gives.everywhere, c.gives.instance) = permissions.iter().copied().partition(|p| p.is_tenant());
        });
        identity.define_instance_role(admin.instance(), role, permissions, &admin.creator()).await
    }

    pub async fn admin_delete_instance_role(&self, admin: &Admin, role: &Role) -> Result<()> {
        admin.require(Permission::InstanceRolesManage)?;
        let identity = self
            .acting(admin, Permission::InstanceRolesManage)
            .under(|c| c.roles.push((RoleScope::Instance, role.clone())));
        identity.delete_instance_role(admin.instance(), role, &admin.creator()).await
    }

    pub async fn admin_grant_instance_role(&self, admin: &Admin, principal: Principal, role: &Role) -> Result<()> {
        admin.require(Permission::InstanceRolesManage)?;
        let identity = self
            .acting(admin, Permission::InstanceRolesManage)
            .under(|c| c.roles.push((RoleScope::Instance, role.clone())));
        identity.grant_instance_role(admin.instance(), principal, role, &admin.creator()).await
    }

    pub async fn admin_revoke_instance_role(&self, admin: &Admin, principal: Principal, role: &Role) -> Result<()> {
        admin.require(Permission::InstanceRolesManage)?;
        let identity = self
            .acting(admin, Permission::InstanceRolesManage)
            .under(|c| c.roles.push((RoleScope::Instance, role.clone())));
        identity.revoke_instance_role(admin.instance(), principal, role, &admin.creator()).await
    }
}
