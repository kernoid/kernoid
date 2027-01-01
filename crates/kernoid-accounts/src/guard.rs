// SPDX-License-Identifier: AGPL-3.0-or-later
//! What must hold for a change beyond the aggregate it is about, checked in the transaction that writes (KPR 0001,
//! 7.4): the administrator still holds the permission, nobody acts on someone stronger, nobody hands out what they do
//! not hold, someone who can administer remains, the object is still at the version the client knows.
//!
//! Every change of who may do what – roles, group members, activation – and every administrative act that depends on it
//! takes one lock per instance first. So two such changes never decide on the same state, whatever process they run in:
//! two administrators revoking each other's role at the same moment leave one of them.

use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};

use kernoid_store::events::{Error, Guard, InlineFuture};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError,
    policies::with_way_in,
    role::{Admin, Permission, Rights, Role, group_rights, rights_of, role_rights},
    version::Versioned,
};

/// The longest a secret of a service account with an instance role may be valid.
pub const MAX_INSTANCE_SECRET_DAYS: i32 = 366;

/// Where a role applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoleScope {
    Tenant(Uuid),
    Instance,
}

/// What must hold for a project when its roles are given, or taken from it: who holds them and what it offers are kept
/// in different aggregates, so both sides take the project's lock and look then.
#[derive(Debug, Clone)]
pub(crate) enum OfProject {
    /// The tenant can give this role: the project is its own and has it, or was granted to it with it.
    Offers { tenant: Uuid, role: String },
    /// Nobody holds this role.
    Unheld { role: String },
    /// This tenant holds no roles of the project but these.
    HeldOnly { tenant: Uuid, roles: BTreeSet<String> },
    /// Nobody holds any role, and no application belongs to it.
    Unused,
}

/// The conditions of a change; see the fields. Built with [`Identity::under`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Conditions {
    /// The instance whose authority lock is taken.
    pub instance: Option<Uuid>,
    /// Who acts, for administrators: still active, their token still valid, with these permissions.
    pub admin: Option<Admin>,
    pub needs: Vec<Permission>,
    /// The administrator holds everything these accounts hold.
    pub over: Vec<Uuid>,
    /// The administrator holds everything the members of these groups gain.
    pub over_groups: Vec<Uuid>,
    /// These groups gain members, who get at what is shared with them: the administrator – or, for a directory, the
    /// given permissions – holds everything the people hold who shared it.
    pub joins: Vec<(Uuid, Option<BTreeSet<Permission>>)>,
    /// The administrator holds everything these roles give.
    pub roles: Vec<(RoleScope, Role)>,
    /// The administrator holds these.
    pub gives: Rights,
    /// These accounts hold no permission beyond the given ones (what a directory may act on).
    pub at_most: Vec<(Uuid, BTreeSet<Permission>)>,
    /// These groups hold no roles; the refusal is about the permission, if one is given.
    pub bare_groups: Vec<(Uuid, Option<Permission>)>,
    /// The administrator holds everything the accounts hold that log in with this provider.
    pub over_linked: Option<Uuid>,
    /// The administrator holds everything the accounts of this tenant hold in the instance.
    pub over_tenant: Option<Uuid>,
    /// The tenants – and the instance – that must not lose their last administrator, nor the last one who can log in
    /// where `login.methods` leaves out a way (KPR 0027, 5.3).
    pub keep_admin: Option<BTreeSet<Uuid>>,
    /// No service account may come to hold an instance role with a secret that does not expire.
    pub secrets_expire: bool,
    /// Nobody holds this role, neither an account nor a group.
    pub unassigned: Option<(RoleScope, Role)>,
    /// What must hold for a project.
    pub project: Option<(Uuid, OfProject)>,
    /// This drive must hold no files; whether or not it does, nobody writes to it until the change is done.
    pub drive: Option<(Uuid, bool)>,
    /// This – an object, or a part of one – must be at one of these versions.
    pub version: Option<(Versioned, Versions)>,
}

#[derive(Debug)]
struct Checks {
    conditions: Conditions,
    /// What was there before the change, to see what it takes away.
    tenant_admins: AtomicI64,
    instance_admins: AtomicI64,
    with_way_in: AtomicI64,
    lasting_secrets: AtomicI64,
}

pub(crate) fn refuse(error: IdentityError) -> Error {
    match error {
        IdentityError::Store(error) => error,
        refusal => Error::Refused(Box::new(refusal)),
    }
}

impl Identity {
    /// The same identity, whose commands run under further conditions.
    pub(crate) fn under(&self, add: impl FnOnce(&mut Conditions)) -> Self {
        let mut conditions = self.conditions.as_deref().cloned().unwrap_or_default();
        add(&mut conditions);
        let checks = Checks {
            conditions: conditions.clone(),
            tenant_admins: AtomicI64::new(0),
            instance_admins: AtomicI64::new(0),
            with_way_in: AtomicI64::new(0),
            lasting_secrets: AtomicI64::new(0),
        };
        Self { events: self.events.guarded(Arc::new(checks)), conditions: Some(Arc::new(conditions)), ..self.clone() }
    }

    /// Commands of an administrator, who must hold `permission` when they take effect.
    pub fn acting(&self, admin: &Admin, permission: Permission) -> Self {
        self.under(|conditions| {
            conditions.instance = Some(admin.instance());
            conditions.admin = Some(admin.clone());
            conditions.needs.push(permission);
        })
    }

    /// The conditions of an administrator's command that another store writes (privacy, KPR 0020): they hold
    /// `permission` when it takes effect, and, if it is about an account, everything that account holds.
    pub fn guard(&self, admin: &Admin, permission: Permission, over: Option<Uuid>) -> Arc<dyn Guard> {
        self.acting(admin, permission)
            .under(|conditions| conditions.over.extend(over))
            .events
            .guard()
            .expect("set by under")
    }

    /// Commands that change where or how accounts log in through a provider: who controls the provider can log in as
    /// any of them, so the administrator must hold what they hold.
    pub fn over_linked(&self, idp: Uuid) -> Self {
        self.under(|conditions| conditions.over_linked = Some(idp))
    }

    /// Commands that take a way to log in away from an account of `tenant`.
    pub(crate) fn keeping_ways(&self, instance: Uuid, tenant: Uuid) -> Self {
        self.under(|conditions| {
            conditions.instance = Some(instance);
            conditions.keep_admin.get_or_insert_default().insert(tenant);
        })
    }

    /// Commands about an account's logins that nobody but the account asked for: refused if it holds any permission.
    pub fn over_powerless(&self, instance: Uuid, account: Uuid) -> Self {
        self.under(|conditions| {
            conditions.instance = Some(instance);
            conditions.at_most.push((account, BTreeSet::new()));
        })
    }
}

/// The versions of an object a change may start from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Versions {
    /// Whatever it is, as long as the object exists (`If-Match: *`).
    Existing,
    These(Vec<i64>),
}

impl From<Vec<i64>> for Versions {
    fn from(versions: Vec<i64>) -> Self {
        Self::These(versions)
    }
}

impl Checks {
    async fn check_before(&self, connection: &mut PgConnection) -> Result<(), Error> {
        let conditions = &self.conditions;
        if let Some(instance) = conditions.instance {
            let lock = format!("authority/{instance}");
            sqlx::query!(r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#, lock)
                .fetch_one(&mut *connection)
                .await?;
        }
        if let Some(admin) = &conditions.admin {
            let mine = admin.current_rights(connection).await?;
            for permission in &conditions.needs {
                if !mine.holds(*permission) {
                    return Err(refuse(IdentityError::Forbidden(*permission)));
                }
            }
            let covers = |theirs: &Rights| match mine.missing(theirs) {
                Some(permission) => Err(refuse(IdentityError::Forbidden(permission))),
                None => Ok(()),
            };
            covers(&conditions.gives)?;
            for account in &conditions.over {
                covers(&rights_of(connection, None, *account).await?)?;
            }
            if let Some(idp) = conditions.over_linked {
                for (account, tenant) in linked_with_roles(connection, idp).await? {
                    let mut theirs = rights_of(connection, None, account).await?;
                    if tenant != admin.tenant() {
                        // Held where the administrator's tenant roles do not reach.
                        theirs.everywhere.append(&mut theirs.tenant);
                    }
                    covers(&theirs)?;
                }
            }
            if let Some(tenant) = conditions.over_tenant {
                for account in with_instance_roles(connection, tenant).await? {
                    // What it holds in its own tenant ends with that.
                    let theirs = rights_of(connection, None, account).await?;
                    covers(&Rights { tenant: BTreeSet::new(), ..theirs })?;
                }
            }
            for group in &conditions.over_groups {
                covers(&group_rights(connection, *group).await?)?;
            }
            for (group, _) in conditions.joins.iter().filter(|(_, held)| held.is_none()) {
                for owner in shared_with(connection, *group).await? {
                    if owner != admin.account() {
                        covers(&rights_of(connection, None, owner).await?)?;
                    }
                }
            }
            for (scope, role) in &conditions.roles {
                covers(&role_rights(connection, admin.instance(), *scope, role).await?)?;
            }
        }
        for (account, allowed) in &conditions.at_most {
            if let Some(beyond) = rights_of(connection, None, *account).await?.all().difference(allowed).next() {
                return Err(refuse(IdentityError::Forbidden(*beyond)));
            }
        }
        for (group, held) in &conditions.joins {
            let Some(held) = held else { continue };
            for owner in shared_with(connection, *group).await? {
                if let Some(beyond) = rights_of(connection, None, owner).await?.all().difference(held).next() {
                    return Err(refuse(IdentityError::Forbidden(*beyond)));
                }
            }
        }
        for (group, permission) in &conditions.bare_groups {
            if crate::role::holdings(connection, *group).await?.any() {
                return Err(refuse(match permission {
                    Some(permission) => IdentityError::Forbidden(*permission),
                    None => IdentityError::Refused("the group holds roles; revoke them first".into()),
                }));
            }
        }
        if let (Some(tenants), Some(instance)) = (&conditions.keep_admin, conditions.instance) {
            self.tenant_admins.store(tenants_with_admin(connection, tenants).await?, Ordering::Relaxed);
            self.instance_admins.store(instance_admins(connection, instance).await?, Ordering::Relaxed);
            self.with_way_in.store(with_way_in(connection, instance, tenants).await?, Ordering::Relaxed);
        }
        if let (true, Some(instance)) = (conditions.secrets_expire, conditions.instance) {
            self.lasting_secrets.store(lasting_secrets(connection, instance).await?, Ordering::Relaxed);
        }
        if let (Some((scope, role)), Some(instance)) = (&conditions.unassigned, conditions.instance)
            && assigned(connection, instance, *scope, role).await?
        {
            return Err(refuse(IdentityError::Refused(format!("{role} is assigned; revoke it first"))));
        }
        if let Some((project, condition)) = &conditions.project {
            check_project(connection, *project, condition).await?;
        }
        if let Some((drive, empty)) = conditions.drive {
            // The store's row, which every write takes first (kernoid-files).
            sqlx::query!("SELECT account_id FROM file_accounts WHERE account_id = $1 FOR UPDATE", drive)
                .fetch_optional(&mut *connection)
                .await?;
            let holds = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM file_nodes WHERE account_id = $1 AND role IS NULL) AS "holds!""#,
                drive,
            )
            .fetch_one(&mut *connection)
            .await?;
            if empty && holds {
                return Err(refuse(IdentityError::Refused("the drive is not empty".into())));
            }
        }
        if let (Some((thing, versions)), Some(instance)) = (&conditions.version, conditions.instance) {
            // The aggregate's own lock, so that nothing is written between this look and the append.
            kernoid_store::events::lock(&mut *connection, &thing.aggregate(instance)).await?;
            if !thing.allows(versions, thing.read(&mut *connection, instance).await?) {
                return Err(refuse(IdentityError::Changed));
            }
        }
        Ok(())
    }

    async fn check_after(&self, connection: &mut PgConnection) -> Result<(), Error> {
        let conditions = &self.conditions;
        if let (Some(tenants), Some(instance)) = (&conditions.keep_admin, conditions.instance) {
            if tenants_with_admin(connection, tenants).await? < self.tenant_admins.load(Ordering::Relaxed) {
                return Err(refuse(IdentityError::Refused(
                    "this would leave the tenant without an active tenant_admin".into(),
                )));
            }
            if self.instance_admins.load(Ordering::Relaxed) > 0 && instance_admins(connection, instance).await? == 0 {
                return Err(refuse(IdentityError::Refused(
                    "this would leave the instance without an active instance_admin".into(),
                )));
            }
            if with_way_in(connection, instance, tenants).await? < self.with_way_in.load(Ordering::Relaxed) {
                return Err(refuse(IdentityError::Refused(
                    "no administrator could log in any more: none of the others has set up a way that login.methods allows"
                        .into(),
                )));
            }
        }
        if let (true, Some(instance)) = (conditions.secrets_expire, conditions.instance)
            && lasting_secrets(connection, instance).await? > self.lasting_secrets.load(Ordering::Relaxed)
        {
            return Err(lasting());
        }
        Ok(())
    }
}

impl Guard for Checks {
    fn before<'c>(&'c self, connection: &'c mut PgConnection) -> InlineFuture<'c> {
        Box::pin(self.check_before(connection))
    }

    fn after<'c>(&'c self, connection: &'c mut PgConnection) -> InlineFuture<'c> {
        Box::pin(self.check_after(connection))
    }
}

/// Whether anybody holds a role now – as the assignments are, not as the events of a tenant add up: those of an account
/// that was erased are gone without one.
async fn assigned(connection: &mut PgConnection, instance: Uuid, scope: RoleScope, role: &Role) -> Result<bool, Error> {
    Ok(match scope {
        RoleScope::Tenant(tenant) => {
            sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM role_assignments WHERE tenant_id = $1 AND role = $2) AS "held!""#,
                tenant,
                role.as_str(),
            )
            .fetch_one(connection)
            .await?
        }
        RoleScope::Instance => {
            sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM instance_role_assignments
                                  WHERE instance_id = $1 AND role = $2) AS "held!""#,
                instance,
                role.as_str(),
            )
            .fetch_one(connection)
            .await?
        }
    })
}

async fn check_project(connection: &mut PgConnection, project: Uuid, condition: &OfProject) -> Result<(), Error> {
    let lock = format!("project-roles/{project}");
    sqlx::query!(r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#, lock)
        .fetch_one(&mut *connection)
        .await?;
    let refused = |detail: String| refuse(IdentityError::Refused(detail));
    match condition {
        OfProject::Offers { tenant, role } => {
            let offered = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM projects p
                                  JOIN project_roles r ON r.project_id = p.id AND r.key = $3
                                  WHERE p.id = $1
                                    AND (p.tenant_id = $2
                                      OR EXISTS (SELECT 1 FROM project_grants g WHERE g.project_id = p.id
                                                   AND g.tenant_id = $2 AND $3 = ANY(g.roles)))) AS "offered!""#,
                project,
                tenant,
                role,
            )
            .fetch_one(connection)
            .await?;
            if offered { Ok(()) } else { Err(refuse(IdentityError::NotFound("the project role").at("role"))) }
        }
        OfProject::Unheld { role } => {
            let held = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM project_authorizations
                                  WHERE project_id = $1 AND role = $2) AS "held!""#,
                project,
                role,
            )
            .fetch_one(connection)
            .await?;
            if held { Err(refused(format!("the role {role} is assigned; revoke it first"))) } else { Ok(()) }
        }
        OfProject::HeldOnly { tenant, roles } => {
            let roles_left: Vec<String> = roles.iter().cloned().collect();
            let beyond = sqlx::query_scalar!(
                "SELECT role FROM project_authorizations
                 WHERE project_id = $1 AND tenant_id = $2 AND role <> ALL($3) ORDER BY role LIMIT 1",
                project,
                tenant,
                &roles_left,
            )
            .fetch_optional(connection)
            .await?;
            match beyond {
                None => Ok(()),
                Some(_) if roles.is_empty() => {
                    Err(refused("the tenant holds roles of the project; revoke them first".into()))
                }
                Some(role) => {
                    let held = format!("the role {role} is held in that tenant; revoke it first");
                    Err(refuse(IdentityError::Refused(held).at("roles")))
                }
            }
        }
        OfProject::Unused => {
            let used = sqlx::query!(
                r#"SELECT EXISTS (SELECT 1 FROM applications WHERE project_id = $1) AS "applications!",
                          EXISTS (SELECT 1 FROM project_authorizations WHERE project_id = $1) AS "authorizations!""#,
                project,
            )
            .fetch_one(connection)
            .await?;
            if used.applications {
                return Err(refused("the project has applications; remove or move them first".into()));
            }
            if used.authorizations {
                return Err(refused("the project's roles are assigned; revoke them first".into()));
            }
            Ok(())
        }
    }
}

/// How many of `tenants` have an active person holding `tenant_admin`, directly or as a member of a group. Service
/// accounts do not count: nobody can log in as one to put things right.
async fn tenants_with_admin(connection: &mut PgConnection, tenants: &BTreeSet<Uuid>) -> Result<i64, Error> {
    let tenants: Vec<Uuid> = tenants.iter().copied().collect();
    Ok(sqlx::query_scalar!(
        r#"SELECT count(DISTINCT r.tenant_id) AS "count!"
           FROM role_assignments r
           JOIN accounts a ON a.tenant_id = r.tenant_id AND a.active AND a.kind = 'person'
            AND ((r.principal_kind = 'account' AND a.id = r.principal_id)
              OR (r.principal_kind = 'group' AND EXISTS (SELECT 1 FROM group_members m
                      WHERE m.group_id = r.principal_id AND m.account_id = a.id)))
           JOIN tenants t ON t.id = a.tenant_id AND t.active
           WHERE r.tenant_id = ANY($1) AND r.role = 'tenant_admin'"#,
        &tenants,
    )
    .fetch_one(connection)
    .await?)
}

/// How many active people hold `instance_admin`, directly or as members of a group.
async fn instance_admins(connection: &mut PgConnection, instance: Uuid) -> Result<i64, Error> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(DISTINCT a.id) AS "count!"
           FROM instance_role_assignments r
           JOIN accounts a ON a.active AND a.kind = 'person'
            AND ((r.principal_kind = 'account' AND a.id = r.principal_id)
              OR (r.principal_kind = 'group' AND EXISTS (SELECT 1 FROM group_members m
                      WHERE m.group_id = r.principal_id AND m.account_id = a.id)))
           JOIN tenants t ON t.id = a.tenant_id AND t.active AND t.instance_id = r.instance_id
           WHERE r.instance_id = $1 AND r.role = 'instance_admin'"#,
        instance,
    )
    .fetch_one(connection)
    .await?)
}

/// Whether nobody but `account` could administer its tenant, or the instance: it holds the role, directly or through a
/// group, and no other active person does. Asked before it is erased (KPR 0020, 4.3); the command itself is guarded
/// all the same.
pub(crate) async fn last_admin(connection: &mut PgConnection, account: Uuid) -> Result<bool, Error> {
    Ok(sqlx::query_scalar!(
        r#"WITH admins AS (
               SELECT r.tenant_id, a.id, a.active AND t.active AS able
               FROM role_assignments r
               JOIN accounts a ON a.tenant_id = r.tenant_id AND a.kind = 'person' AND a.removed_at IS NULL
                AND ((r.principal_kind = 'account' AND a.id = r.principal_id)
                  OR (r.principal_kind = 'group' AND EXISTS (SELECT 1 FROM group_members m
                          WHERE m.group_id = r.principal_id AND m.account_id = a.id)))
               JOIN tenants t ON t.id = a.tenant_id
               WHERE r.role = 'tenant_admin'
                 AND r.tenant_id = (SELECT tenant_id FROM accounts WHERE id = $1)
               UNION ALL
               SELECT NULL, a.id, a.active AND t.active
               FROM instance_role_assignments r
               JOIN accounts a ON a.kind = 'person' AND a.removed_at IS NULL
                AND ((r.principal_kind = 'account' AND a.id = r.principal_id)
                  OR (r.principal_kind = 'group' AND EXISTS (SELECT 1 FROM group_members m
                          WHERE m.group_id = r.principal_id AND m.account_id = a.id)))
               JOIN tenants t ON t.id = a.tenant_id AND t.instance_id = r.instance_id
               WHERE r.role = 'instance_admin'
                 AND r.instance_id = (SELECT t.instance_id FROM accounts a JOIN tenants t ON t.id = a.tenant_id
                                      WHERE a.id = $1))
           SELECT EXISTS (SELECT 1 FROM admins mine
                          WHERE mine.id = $1
                            AND NOT EXISTS (SELECT 1 FROM admins other
                                            WHERE other.id <> $1 AND other.able
                                              AND other.tenant_id IS NOT DISTINCT FROM mine.tenant_id)) AS "last!""#,
        account,
    )
    .fetch_one(connection)
    .await?)
}

/// Accounts linked to a provider that hold any role, directly or through a group, with their tenants.
async fn linked_with_roles(connection: &mut PgConnection, idp: Uuid) -> Result<Vec<(Uuid, Uuid)>, Error> {
    let rows = sqlx::query!(
        "SELECT DISTINCT a.id, a.tenant_id FROM account_links l JOIN accounts a ON a.id = l.account_id
         WHERE l.idp_id = $1
           AND EXISTS (
               SELECT 1 FROM (SELECT principal_kind, principal_id FROM role_assignments WHERE tenant_id = a.tenant_id
                              UNION ALL
                              SELECT principal_kind, principal_id FROM instance_role_assignments) r
               WHERE (r.principal_kind = 'account' AND r.principal_id = a.id)
                  OR (r.principal_kind = 'group' AND r.principal_id IN
                      (SELECT group_id FROM group_members WHERE account_id = a.id)))",
        idp,
    )
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().map(|row| (row.id, row.tenant_id)).collect())
}

/// The people – not shared mailboxes or drives, which belong to the tenant – whose mail, calendars, address books or
/// files are shared with a group.
async fn shared_with(connection: &mut PgConnection, group: Uuid) -> Result<Vec<Uuid>, Error> {
    Ok(sqlx::query_scalar!(
        "SELECT a.id FROM accounts a
         WHERE a.kind = 'person' AND a.removed_at IS NULL
           AND a.id IN (SELECT owner_id FROM mail_access WHERE grantee_group = $1
                        UNION SELECT owner_id FROM collection_access WHERE grantee_group = $1
                        UNION SELECT owner_id FROM file_access WHERE grantee_group = $1)
         ORDER BY a.id",
        group,
    )
    .fetch_all(connection)
    .await?)
}

/// Accounts of a tenant that hold an instance role, directly or through a group.
async fn with_instance_roles(connection: &mut PgConnection, tenant: Uuid) -> Result<Vec<Uuid>, Error> {
    Ok(sqlx::query_scalar!(
        "SELECT a.id FROM accounts a
         WHERE a.tenant_id = $1
           AND EXISTS (SELECT 1 FROM instance_role_assignments r
                       WHERE (r.principal_kind = 'account' AND r.principal_id = a.id)
                          OR (r.principal_kind = 'group' AND r.principal_id IN
                              (SELECT group_id FROM group_members WHERE account_id = a.id)))",
        tenant,
    )
    .fetch_all(connection)
    .await?)
}

/// Refuses service accounts of the instance that hold an instance role with a secret that does not expire within a year
/// (KPR 0024, 6) – for what is set up in a transaction of its own, where no [`Guard`] runs.
pub(crate) async fn bounded_secrets(connection: &mut PgConnection, instance: Uuid) -> Result<(), Error> {
    if lasting_secrets(connection, instance).await? > 0 { Err(lasting()) } else { Ok(()) }
}

fn lasting() -> Error {
    refuse(IdentityError::Refused(format!(
        "the secrets of a service account with an instance role must expire within a year ({MAX_INSTANCE_SECRET_DAYS} days)"
    )))
}

/// Secrets without a near end, of service accounts holding an instance role.
async fn lasting_secrets(connection: &mut PgConnection, instance: Uuid) -> Result<i64, Error> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!"
           FROM service_secrets s
           WHERE (s.expires_at IS NULL OR s.expires_at > s.created_at + make_interval(days => $2))
             AND EXISTS (SELECT 1 FROM instance_role_assignments r
                         WHERE r.instance_id = $1
                           AND ((r.principal_kind = 'account' AND r.principal_id = s.account_id)
                             OR (r.principal_kind = 'group' AND r.principal_id IN
                                 (SELECT group_id FROM group_members WHERE account_id = s.account_id))))"#,
        instance,
        MAX_INSTANCE_SECRET_DAYS,
    )
    .fetch_one(connection)
    .await?)
}
