// SPDX-License-Identifier: AGPL-3.0-or-later
//! Looking over a tenant (KPR 0027, 6): every link to its files with whether it opens by the policies in force, closing
//! one, and what is weaker than it could be. All of it is computed when somebody asks; nothing is sent anywhere.

use std::collections::BTreeMap;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_core::policy::{
    kernoid::names,
    links::{Closed, Link, Open},
};
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    file_link::LinkRights,
    page::{Page, Paged},
    policies::{Place, Policies, PolicyScope, Settings},
    role::{Admin, Permission},
};

/// An account nobody logged in to for so many days is named as unused.
pub const UNUSED_DAYS: i32 = 180;

/// A link to a file or directory of the tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct TenantLink {
    pub id: Uuid,
    /// The account or drive whose files it leads into.
    pub owner: Uuid,
    pub owner_name: String,
    pub drive: bool,
    pub directory: bool,
    /// The name of what it opens – only in a drive: what people call their own files is theirs to tell.
    pub name: Option<String>,
    pub rights: LinkRights,
    pub password: bool,
    pub expires_at: Option<Timestamp>,
    pub created_by: String,
    pub created_at: Timestamp,
    /// What it lets people do now, or why it is closed.
    pub now: std::result::Result<Open, Closed>,
}

/// Something that could be stronger, and how many it is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    pub kind: HintKind,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintKind {
    /// People who administer without a second factor of their own.
    AdminsWithoutFactor,
    /// Only one person administers the tenant: nobody can help when they cannot log in.
    OneAdministrator,
    /// Nobody has to have a second factor; how many people have none.
    FactorNotRequired,
    /// Links that are open and never end.
    LinksWithoutEnd,
    /// Links that are open and ask for no password.
    LinksWithoutPassword,
    /// Passwords of programs, which work without a second factor.
    AppPasswords,
    /// People who may log in and have not done so for [`UNUSED_DAYS`].
    UnusedAccounts,
    /// Mail scripts in force that pass mail on, where that may go to other organisations.
    ForwardingAllowed,
}

impl HintKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdminsWithoutFactor => "admins_without_factor",
            Self::OneAdministrator => "one_administrator",
            Self::FactorNotRequired => "factor_not_required",
            Self::LinksWithoutEnd => "links_without_end",
            Self::LinksWithoutPassword => "links_without_password",
            Self::AppPasswords => "app_passwords",
            Self::UnusedAccounts => "unused_accounts",
            Self::ForwardingAllowed => "forwarding_allowed",
        }
    }

    /// The policy that changes it, where there is one.
    pub fn policy(self) -> Option<&'static str> {
        match self {
            Self::AdminsWithoutFactor | Self::FactorNotRequired => Some(names::LOGIN_SECOND_FACTOR),
            Self::LinksWithoutEnd => Some(names::LINKS_MAX_DAYS),
            Self::LinksWithoutPassword => Some(names::LINKS_PASSWORD_REQUIRED),
            Self::AppPasswords => Some(names::APP_PASSWORDS_ALLOWED),
            Self::ForwardingAllowed => Some(names::MAIL_FORWARDING),
            Self::OneAdministrator | Self::UnusedAccounts => None,
        }
    }
}

/// Somebody with a role in the tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administrator {
    pub account: Uuid,
    pub display_name: String,
    /// The roles, those through a group too.
    pub roles: Vec<String>,
    pub second_factor: bool,
}

/// How safe the tenant's settings are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityOverview {
    /// What could be stronger; empty: nothing kernoid knows of.
    pub hints: Vec<Hint>,
    /// Who has a role, and so may do more than others.
    pub administrators: Vec<Administrator>,
}

impl Identity {
    /// The links into the files of a tenant's accounts and drives, oldest first.
    pub async fn tenant_links(&self, tenant: Uuid, page: &Page) -> Result<Paged<TenantLink>> {
        let instance = self.tenant_instance(tenant).await?;
        let rows = sqlx::query!(
            r#"SELECT l.id, l.owner_id, a.display_name, a.kind = 'drive' AS "drive!", n.name,
                      n.node_type = 'directory' AS "directory!", l.expires_at, l.password_hash IS NOT NULL AS "password!",
                      l.may_read, l.may_add, l.may_download, l.created_by, l.created_at
               FROM file_links l JOIN accounts a ON a.id = l.owner_id JOIN file_nodes n ON n.id = l.node_id
               WHERE a.tenant_id = $1 AND ($2::uuid IS NULL OR l.id > $2) ORDER BY l.id LIMIT $3"#,
            tenant,
            page.after_id()?,
            page.rows(),
        )
        .fetch_all(self.pool())
        .await?;
        let settings = Settings::load(self.pool(), instance).await?;
        let mut rules = BTreeMap::new();
        let now = Timestamp::now().as_second();
        let links = rows.into_iter().map(|row| {
            let rules =
                rules.entry(row.owner_id).or_insert_with(|| settings.of(tenant, Place::Store(row.owner_id)).links());
            let (created_at, expires_at) = (row.created_at.to_jiff(), row.expires_at.map(|end| end.to_jiff()));
            let rights = LinkRights { read: row.may_read, download: row.may_download, add: row.may_add };
            let link = Link {
                created: created_at.as_second(),
                expires: expires_at.map(Timestamp::as_second),
                password: row.password,
                read: rights.read,
                download: rights.download,
                add: rights.add,
            };
            TenantLink {
                id: row.id,
                owner: row.owner_id,
                owner_name: row.display_name,
                drive: row.drive,
                directory: row.directory,
                name: row.drive.then_some(row.name),
                rights,
                password: row.password,
                expires_at,
                created_by: row.created_by,
                created_at,
                now: rules.open(&link, now),
            }
        });
        Ok(page.of(links.collect(), |link| link.id.to_string()))
    }

    /// The same for an administrator (needs `directory.read`).
    pub async fn admin_links(&self, admin: &Admin, page: &Page) -> Result<Paged<TenantLink>> {
        admin.require(Permission::DirectoryRead)?;
        self.tenant_links(admin.tenant(), page).await
    }

    /// Closes a link for good, whoever made it (needs `policies.manage`).
    pub async fn admin_close_link(&self, admin: &Admin, link: Uuid) -> Result<()> {
        admin.require(Permission::PoliciesManage)?;
        let owner = sqlx::query_scalar!(
            "SELECT l.owner_id FROM file_links l JOIN accounts a ON a.id = l.owner_id WHERE l.id = $1 AND a.tenant_id = $2",
            link,
            admin.tenant(),
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::NotFound("the link"))?;
        self.acting(admin, Permission::PoliciesManage).remove_file_link(owner, link, &admin.creator()).await
    }

    /// What could be stronger in a tenant, and who has a role there.
    pub async fn security_overview(&self, tenant: Uuid) -> Result<SecurityOverview> {
        let instance = self.tenant_instance(tenant).await?;
        let policies = self.policies_at(PolicyScope::Tenant(tenant, None)).await?;
        let administrators = sqlx::query!(
            r#"SELECT a.id, a.display_name, array_agg(DISTINCT r.role ORDER BY r.role) AS "roles!",
                      (EXISTS (SELECT 1 FROM account_totp WHERE account_id = a.id AND confirmed_at IS NOT NULL)
                       OR EXISTS (SELECT 1 FROM account_passkeys WHERE account_id = a.id)) AS "factor!"
               FROM role_assignments r
               JOIN accounts a ON a.active AND a.kind = 'person'
                AND ((r.principal_kind = 'account' AND a.id = r.principal_id)
                  OR (r.principal_kind = 'group' AND EXISTS (SELECT 1 FROM group_members m
                          WHERE m.group_id = r.principal_id AND m.account_id = a.id)))
               WHERE r.tenant_id = $1 GROUP BY a.id, a.display_name ORDER BY a.display_name, a.id"#,
            tenant,
        )
        .fetch_all(self.pool())
        .await?;
        let administrators: Vec<Administrator> = administrators
            .into_iter()
            .map(|row| Administrator {
                account: row.id,
                display_name: row.display_name,
                roles: row.roles,
                second_factor: row.factor,
            })
            .collect();
        let since = Timestamp::now() - jiff::SignedDuration::from_hours(24 * i64::from(UNUSED_DAYS));
        let counts = sqlx::query!(
            r#"SELECT count(*) FILTER (WHERE NOT has_factor) AS "without_factor!",
                      count(*) FILTER (WHERE created_at < $3 AND NOT used) AS "unused!",
                      coalesce(sum(programs), 0)::bigint AS "programs!"
               FROM (SELECT a.created_at,
                            EXISTS (SELECT 1 FROM account_totp WHERE account_id = a.id AND confirmed_at IS NOT NULL)
                                OR EXISTS (SELECT 1 FROM account_passkeys WHERE account_id = a.id) AS has_factor,
                            (SELECT count(*) FROM account_app_passwords WHERE account_id = a.id) AS programs,
                            EXISTS (SELECT 1 FROM live_sessions WHERE account_id = a.id AND last_used_at >= $3)
                                OR EXISTS (SELECT 1 FROM account_app_passwords
                                           WHERE account_id = a.id AND last_used_at >= $3)
                                OR EXISTS (SELECT 1 FROM events e
                                           WHERE e.instance_id = $2 AND e.owner = $1 AND e.event_type = 'session.created'
                                             AND e.created_at >= $3 AND e.creator = 'account:' || a.id) AS used
                     FROM accounts a WHERE a.tenant_id = $1 AND a.active AND a.kind = 'person') people"#,
            tenant,
            instance,
            since.to_sqlx(),
        )
        .fetch_one(self.pool())
        .await?;
        let (mut endless, mut open) = (0, 0);
        for link in self.tenant_links(tenant, &Page::all()).await?.items {
            if let Ok(now) = link.now {
                endless += u64::from(now.expires.is_none());
                open += u64::from(!link.password);
            }
        }
        let number = |count: i64| u64::try_from(count).unwrap_or_default();
        let required = self.tenant_requires_mfa(tenant).await?;
        let without = administrators.iter().filter(|admin| !admin.second_factor).count() as u64;
        // One who can do everything; others with a role cannot help them.
        let full = administrators.iter().filter(|admin| admin.roles.iter().any(|role| role == "tenant_admin")).count();
        let found = [
            (HintKind::AdminsWithoutFactor, without),
            (HintKind::OneAdministrator, u64::from(full == 1)),
            (HintKind::FactorNotRequired, if required { 0 } else { number(counts.without_factor) }),
            (HintKind::LinksWithoutEnd, endless),
            (HintKind::LinksWithoutPassword, open),
            (
                HintKind::AppPasswords,
                if policies.is(names::APP_PASSWORDS_ALLOWED) { number(counts.programs) } else { 0 },
            ),
            (HintKind::UnusedAccounts, number(counts.unused)),
            (HintKind::ForwardingAllowed, self.scripts_forwarding(tenant, &policies).await?),
        ];
        let hints =
            found.into_iter().filter(|(_, count)| *count > 0).map(|(kind, count)| Hint { kind, count }).collect();
        Ok(SecurityOverview { hints, administrators })
    }

    /// How many people of the tenant have a mail script in force that passes mail on, where it may go outside.
    async fn scripts_forwarding(&self, tenant: Uuid, policies: &Policies) -> Result<u64> {
        if !policies.is(names::MAIL_FORWARDING) {
            return Ok(0);
        }
        let count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM sieve_scripts s JOIN accounts a ON a.id = s.account_id
               WHERE a.tenant_id = $1 AND a.active AND s.active AND s.content ~* '\mredirect\M'"#,
            tenant,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(u64::try_from(count).unwrap_or_default())
    }

    /// The same for an administrator (needs `directory.read`).
    pub async fn admin_security(&self, admin: &Admin) -> Result<SecurityOverview> {
        admin.require(Permission::DirectoryRead)?;
        self.security_overview(admin.tenant()).await
    }
}
