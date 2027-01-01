// SPDX-License-Identifier: AGPL-3.0-or-later
//! Policies (KPR 0027): who sets what an administration allows, for the instance, a tenant and a place of it, and what
//! a change would mean before it is made. A setting is an event of the instance or the tenant; what holds is put
//! together by `kernoid_store::policies` and computed by `kernoid_core::policy`, which every crate that keeps to a rule asks.
//! Programs built on kernoid declare policies of their own here.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_core::policy::{
    Declaration, Effective, Level, MAX_DECLARATIONS, PolicyError, Setting,
    kernoid::{self, names},
    links::{Link, LinkPolicy, Touched},
};
pub use kernoid_store::policies::{Place, Policies};
use kernoid_store::{
    events::{Error, InlineFuture, inline},
    feed,
};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    AtMember, Identity, IdentityError, Result,
    guard::refuse,
    instance::{Instance, InstanceEvent},
    role::{Admin, Permission},
    tenant::{Tenant, TenantEvent},
};

/// Whose setting it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyScope {
    /// The operator's, for the whole instance.
    Instance(Uuid),
    /// A tenant's, for all of it or for a place of it.
    Tenant(Uuid, Option<Place>),
}

impl PolicyScope {
    pub fn level(self) -> Level {
        match self {
            Self::Instance(_) => Level::Operator,
            Self::Tenant(_, None) => Level::Tenant,
            Self::Tenant(_, Some(_)) => Level::Place,
        }
    }

    fn place(self) -> Option<Place> {
        match self {
            Self::Instance(_) => None,
            Self::Tenant(_, place) => place,
        }
    }

    fn tenant(self) -> Option<Uuid> {
        match self {
            Self::Instance(_) => None,
            Self::Tenant(tenant, _) => Some(tenant),
        }
    }
}

/// A policy as one level sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyState {
    pub declaration: Declaration,
    /// The program that declared it; none: kernoid.
    pub program: Option<String>,
    /// What this level set.
    pub set: Option<Value>,
    /// What holds above this level, and bounds it.
    pub above: Effective,
    /// What holds here.
    pub effective: Effective,
}

/// What a setting would change, before it is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPreview {
    pub before: Effective,
    pub after: Effective,
    /// What becomes of the links to files there are; none where the policy is not about links.
    pub links: Option<Touched>,
}

/// A policy somebody declared.
#[derive(Debug, Clone, PartialEq)]
pub struct Declared {
    pub declaration: Declaration,
    pub program: Option<String>,
    /// The program's project, unless it builds kernoid in.
    pub project: Option<Uuid>,
}

impl From<PolicyError> for IdentityError {
    fn from(error: PolicyError) -> Self {
        Self::Refused(error.to_string())
    }
}

/// What is refused because a policy says so.
pub(crate) fn refused_by(policies: &Policies, policy: &'static str, message: impl Into<String>) -> IdentityError {
    IdentityError::Policy { policy: policy.to_owned(), origin: policies.get(policy).origin, message: message.into() }
}

impl Identity {
    /// What holds for the instance, a tenant or a place of it.
    pub async fn policies_at(&self, scope: PolicyScope) -> Result<Policies> {
        Ok(match scope {
            PolicyScope::Instance(instance) => Policies::load(self.pool(), instance, None, None).await?,
            PolicyScope::Tenant(tenant, place) => Policies::of_tenant(self.pool(), tenant, place).await?,
        })
    }

    /// The policies there are, kernoid's first – those of programs where the tenant may use the program.
    pub async fn policy_declarations(&self, instance: Uuid, tenant: Option<Uuid>) -> Result<Vec<Declared>> {
        let mut declared: Vec<Declared> = kernoid::declarations()
            .iter()
            .map(|declaration| Declared { declaration: declaration.clone(), program: None, project: None })
            .collect();
        let rows = sqlx::query!(
            "SELECT d.program, d.project_id, d.declaration FROM policy_declarations d
             WHERE (d.instance_id = $1 OR d.instance_id IS NULL)
               AND (d.project_id IS NULL OR $2::uuid IS NULL
                    OR EXISTS (SELECT 1 FROM projects p WHERE p.id = d.project_id AND p.tenant_id = $2)
                    OR EXISTS (SELECT 1 FROM project_grants g WHERE g.project_id = d.project_id AND g.tenant_id = $2))
             ORDER BY d.program, d.position",
            instance,
            tenant,
        )
        .fetch_all(self.pool())
        .await?;
        for row in rows {
            // It was checked when it was declared; one of another version of kernoid that is not read is not there.
            if let Ok(declaration) = serde_json::from_value(row.declaration) {
                declared.push(Declared { declaration, program: Some(row.program), project: row.project_id });
            }
        }
        Ok(declared)
    }

    /// Every policy that can be set at `scope`, as it stands there.
    pub async fn policy_states(&self, scope: PolicyScope) -> Result<Vec<PolicyState>> {
        let instance = self.scope_instance(scope).await?;
        self.require_place(scope).await?;
        let policies = self.policies_at(scope).await?;
        let declared = self.policy_declarations(instance, scope.tenant()).await?;
        let level = scope.level();
        Ok(declared
            .into_iter()
            .filter(|declared| declared.declaration.levels.contains(&level))
            .map(|declared| state(&policies, declared, level))
            .collect())
    }

    async fn scope_instance(&self, scope: PolicyScope) -> Result<Uuid> {
        match scope {
            PolicyScope::Instance(instance) => Ok(instance),
            PolicyScope::Tenant(tenant, _) => self.tenant_instance(tenant).await,
        }
    }

    /// A place is the tenant's own.
    async fn require_place(&self, scope: PolicyScope) -> Result<()> {
        let PolicyScope::Tenant(tenant, Some(place)) = scope else { return Ok(()) };
        let found = match place {
            Place::Store(account) => {
                sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM accounts
                                      WHERE id = $1 AND tenant_id = $2 AND removed_at IS NULL) AS "found!""#,
                    account,
                    tenant,
                )
                .fetch_one(self.pool())
                .await?
            }
            Place::Space(space) => {
                sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM relay_spaces WHERE space = $1 AND tenant_id = $2) AS "found!""#,
                    space.to_string(),
                    tenant,
                )
                .fetch_one(self.pool())
                .await?
            }
        };
        if found { Ok(()) } else { Err(IdentityError::NotFound("the store or space").at("place")) }
    }

    async fn declared(&self, scope: PolicyScope, policy: &str) -> Result<(Uuid, Declaration)> {
        let instance = self.scope_instance(scope).await?;
        self.require_place(scope).await?;
        let declared = self.policy_declarations(instance, scope.tenant()).await?;
        let declared = declared.into_iter().find(|declared| declared.declaration.name == policy);
        Ok((instance, declared.ok_or(IdentityError::NotFound("the policy"))?.declaration))
    }

    /// Sets a policy – or takes the setting back, with `None` –; refused if it is looser than what holds above, or if
    /// nobody could log in any more to administer.
    pub async fn set_policy(
        &self,
        scope: PolicyScope,
        policy: &str,
        value: Option<&Value>,
        creator: &str,
    ) -> Result<()> {
        let (instance, declaration) = self.declared(scope, policy).await?;
        let value = match value {
            Some(value) => {
                let set = self.policies_at(scope).await?;
                let settings = set.settings(&declaration);
                Some(declaration.admit(&settings, scope.level(), value).map_err(IdentityError::from).at("value")?)
            }
            None => None,
        };
        let value = value.map(|setting| setting.to_json());
        let (name, place) = (declaration.name, scope.place());
        let keep_way = name == names::LOGIN_METHODS;
        // Ways to log in are taken away one at a time, like roles.
        let events = self.under(|conditions| conditions.instance = Some(instance)).events;
        match scope {
            PolicyScope::Instance(_) => {
                let decide = |state: &Instance| {
                    if !state.exists {
                        return Err(IdentityError::NotFound("the instance"));
                    }
                    if state.policies.get(&name) == value.as_ref() {
                        return Ok(Vec::new());
                    }
                    Ok(vec![match &value {
                        Some(value) => InstanceEvent::PolicySet { policy: name.clone(), value: value.clone() },
                        None => InstanceEvent::PolicyRemoved { policy: name.clone() },
                    }])
                };
                let store = inline(move |connection, events| {
                    Box::pin(async move {
                        let before = if keep_way { ways_in(connection, instance, None).await? } else { 0 };
                        crate::instance::project(connection, events).await?;
                        require_way(connection, keep_way && before > 0, instance, None).await
                    }) as InlineFuture<'_>
                });
                events.execute_with(instance, instance, &instance.to_string(), creator, decide, store).await?;
            }
            PolicyScope::Tenant(tenant, _) => {
                let decide = |state: &Tenant| {
                    if !state.exists {
                        return Err(IdentityError::NotFound("the tenant"));
                    }
                    let key = (place, name.clone());
                    if state.policies.get(&key) == value.as_ref() {
                        return Ok(Vec::new());
                    }
                    Ok(vec![match &value {
                        Some(value) => TenantEvent::PolicySet { policy: name.clone(), place, value: value.clone() },
                        None => TenantEvent::PolicyRemoved { policy: name.clone(), place },
                    }])
                };
                let store = inline(move |connection, events| {
                    Box::pin(async move {
                        // Those of the instance may live in this tenant, whose rule holds for them, too.
                        let mut before = [0, 0];
                        if keep_way {
                            before[0] = ways_in(connection, instance, Some(tenant)).await?;
                            before[1] = ways_in(connection, instance, None).await?;
                        }
                        crate::tenant::project(connection, events).await?;
                        require_way(connection, before[0] > 0, instance, Some(tenant)).await?;
                        require_way(connection, before[1] > 0, instance, None).await
                    }) as InlineFuture<'_>
                });
                events.execute_with(instance, tenant, &tenant.to_string(), creator, decide, store).await?;
            }
        }
        Ok(())
    }

    /// What `value` would change at `scope` – `None`: taking the setting back –, without changing it.
    pub async fn preview_policy(
        &self,
        scope: PolicyScope,
        policy: &str,
        value: Option<&Value>,
    ) -> Result<PolicyPreview> {
        let (instance, declaration) = self.declared(scope, policy).await?;
        let level = scope.level();
        let before = self.policies_at(scope).await?;
        let mut after = before.clone();
        match value {
            Some(value) => {
                let setting = declaration.admit(&before.settings(&declaration), level, value);
                after.put(policy.to_owned(), level, setting.map_err(IdentityError::from).at("value")?.to_json());
            }
            None => after.take(policy, level),
        }
        let links = if policy.starts_with("links.") {
            let setting = after.at(policy, level).cloned();
            Some(self.touched_links(instance, scope, policy, setting).await?)
        } else {
            None
        };
        Ok(PolicyPreview { before: before.of(&declaration), after: after.of(&declaration), links })
    }

    /// How the links there are fare under a setting: each by the rules of its own tenant and store.
    async fn touched_links(
        &self,
        instance: Uuid,
        scope: PolicyScope,
        policy: &str,
        setting: Option<Value>,
    ) -> Result<Touched> {
        let store = match scope.place() {
            Some(Place::Store(store)) => Some(store),
            // kernoid keeps no links into spaces; a program counts its own.
            Some(Place::Space(_)) => return Ok(Touched::default()),
            None => None,
        };
        let links = sqlx::query!(
            r#"SELECT l.owner_id, a.tenant_id, l.created_at, l.expires_at, l.password_hash IS NOT NULL AS "password!",
                      l.may_read, l.may_add, l.may_download
               FROM file_links l JOIN accounts a ON a.id = l.owner_id JOIN tenants t ON t.id = a.tenant_id
               WHERE t.instance_id = $1 AND ($2::uuid IS NULL OR a.tenant_id = $2) AND ($3::uuid IS NULL OR a.id = $3)"#,
            instance,
            scope.tenant(),
            store,
        )
        .fetch_all(self.pool())
        .await?;
        let all = Settings::load(self.pool(), instance).await?;
        let mut rules: BTreeMap<Uuid, (LinkPolicy, LinkPolicy)> = BTreeMap::new();
        let mut touched = Touched::default();
        let now = Timestamp::now().as_second();
        for link in links {
            let (before, after) = rules.entry(link.owner_id).or_insert_with(|| {
                let mut policies = all.of(link.tenant_id, Place::Store(link.owner_id));
                let before = policies.links();
                match &setting {
                    Some(value) => policies.put(policy.to_owned(), scope.level(), value.clone()),
                    None => policies.take(policy, scope.level()),
                }
                (before, policies.links())
            });
            let link = Link {
                created: link.created_at.to_jiff().as_second(),
                expires: link.expires_at.map(|expires| expires.to_jiff().as_second()),
                password: link.password,
                read: link.may_read,
                download: link.may_download,
                add: link.may_add,
            };
            touched.count(&link, before, after, now);
        }
        Ok(touched)
    }

    /// Declares all policies of a program, in place of those it declared before; what was set for one that is no longer there
    /// stays, for when it is declared again. `project` is the program's instance and project, `None` for a program that
    /// builds kernoid in, whose policies there are in every instance. A name belongs to the project that declared it first, and
    /// a project has one; the program that builds kernoid in takes its name from any.
    pub async fn declare_policies(
        &self,
        program: &str,
        project: Option<(Uuid, Uuid)>,
        declarations: &[Declaration],
    ) -> Result<()> {
        if declarations.len() > MAX_DECLARATIONS {
            return Err(IdentityError::Refused(format!("a program has at most {MAX_DECLARATIONS} policies")));
        }
        for (n, declaration) in declarations.iter().enumerate() {
            declaration.check(program).map_err(|error| IdentityError::from(error).at_item("policies", n))?;
            if declarations[..n].iter().any(|other| other.name == declaration.name) {
                let twice = IdentityError::Refused(format!("{} is declared twice", declaration.name));
                return Err(twice.at_item("policies", n));
            }
        }
        let (instance, project) = project.unzip();
        let mut tx = self.pool().begin().await?;
        sqlx::query!(
            r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#,
            format!("policies/{program}"),
        )
        .fetch_one(&mut *tx)
        .await?;
        let others = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM policy_declarations
                   WHERE ($1::uuid IS NULL OR instance_id = $1 OR instance_id IS NULL)
                     AND program = $2 AND project_id IS DISTINCT FROM $3) AS "others!""#,
            instance,
            program,
            project,
        )
        .fetch_one(&mut *tx)
        .await?;
        match project {
            // The program kernoid runs in goes before: it must start whatever a project declared.
            None if others => {
                tracing::warn!(program, "a project declared policies under this program's name; they are removed");
                sqlx::query!("DELETE FROM policy_declarations WHERE program = $1 AND project_id IS NOT NULL", program)
                    .execute(&mut *tx)
                    .await?;
            }
            Some(_) if others => return Err(IdentityError::Exists("a program of this name")),
            Some(project) => {
                sqlx::query!(
                    r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#,
                    format!("policies/{project}"),
                )
                .fetch_one(&mut *tx)
                .await?;
                let another = sqlx::query_scalar!(
                    "SELECT program FROM policy_declarations WHERE project_id = $1 AND program <> $2 LIMIT 1",
                    project,
                    program,
                )
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(another) = another {
                    return Err(IdentityError::Refused(format!(
                        "the project declares policies as {another}; a project has one program – declare none under that name first"
                    )));
                }
            }
            None => {}
        }
        let declared = declarations.iter().map(|declaration| {
            serde_json::to_value(declaration).map_err(|error| IdentityError::Refused(error.to_string()))
        });
        let declared = declared.collect::<Result<Vec<Value>>>()?;
        let known = sqlx::query_scalar!(
            "SELECT declaration FROM policy_declarations
             WHERE instance_id IS NOT DISTINCT FROM $1 AND program = $2 ORDER BY position",
            instance,
            program,
        )
        .fetch_all(&mut *tx)
        .await?;
        // A program says them at every start; only a change is one.
        if known == declared {
            return Ok(());
        }
        sqlx::query!(
            "DELETE FROM policy_declarations WHERE instance_id IS NOT DISTINCT FROM $1 AND program = $2",
            instance,
            program,
        )
        .execute(&mut *tx)
        .await?;
        for (position, (declaration, value)) in declarations.iter().zip(&declared).enumerate() {
            sqlx::query!(
                "INSERT INTO policy_declarations (instance_id, policy, program, project_id, position, declaration)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                instance,
                declaration.name,
                program,
                project,
                i32::try_from(position).unwrap_or(i32::MAX),
                value,
            )
            .execute(&mut *tx)
            .await?;
        }
        feed::publish(&mut tx, instance.unwrap_or(feed::EVERY_ACCOUNT)).await?;
        tx.commit().await?;
        Ok(())
    }

    fn policy_permission(scope: PolicyScope, reading: bool) -> Permission {
        match (scope, reading) {
            (PolicyScope::Instance(_), true) => Permission::InstanceRead,
            (PolicyScope::Instance(_), false) => Permission::InstanceManage,
            (PolicyScope::Tenant(..), true) => Permission::DirectoryRead,
            (PolicyScope::Tenant(..), false) => Permission::PoliciesManage,
        }
    }

    /// The scope an administrator names: the instance's, or their tenant's, there maybe a place.
    fn admin_scope(admin: &Admin, whole_instance: bool, place: Option<Place>) -> PolicyScope {
        if whole_instance {
            PolicyScope::Instance(admin.instance())
        } else {
            PolicyScope::Tenant(admin.tenant(), place)
        }
    }

    pub async fn admin_policies(
        &self,
        admin: &Admin,
        whole_instance: bool,
        place: Option<Place>,
    ) -> Result<Vec<PolicyState>> {
        let scope = Self::admin_scope(admin, whole_instance, place);
        admin.require(Self::policy_permission(scope, true))?;
        self.policy_states(scope).await
    }

    pub async fn admin_set_policy(
        &self,
        admin: &Admin,
        whole_instance: bool,
        place: Option<Place>,
        policy: &str,
        value: Option<&Value>,
    ) -> Result<()> {
        let scope = Self::admin_scope(admin, whole_instance, place);
        let needed = Self::policy_permission(scope, false);
        admin.require(needed)?;
        self.acting(admin, needed).set_policy(scope, policy, value, &admin.creator()).await
    }

    pub async fn admin_preview_policy(
        &self,
        admin: &Admin,
        whole_instance: bool,
        place: Option<Place>,
        policy: &str,
        value: Option<&Value>,
    ) -> Result<PolicyPreview> {
        let scope = Self::admin_scope(admin, whole_instance, place);
        admin.require(Self::policy_permission(scope, true))?;
        self.preview_policy(scope, policy, value).await
    }
}

fn state(policies: &Policies, declared: Declared, level: Level) -> PolicyState {
    let settings: Vec<(Level, Setting)> = policies.settings(&declared.declaration);
    PolicyState {
        set: policies.at(&declared.declaration.name, level).cloned(),
        above: declared.declaration.above(&settings, level),
        effective: declared.declaration.resolve(&settings),
        declaration: declared.declaration,
        program: declared.program,
    }
}

/// Everything set in an instance, for looking at many places at once.
pub(crate) struct Settings(Vec<(Option<Uuid>, Option<Uuid>, String, Value)>);

impl Settings {
    pub(crate) async fn load(pool: &sqlx::PgPool, instance: Uuid) -> Result<Self> {
        let rows =
            sqlx::query!("SELECT tenant_id, place_id, policy, value FROM policies WHERE instance_id = $1", instance,)
                .fetch_all(pool)
                .await?;
        Ok(Self(rows.into_iter().map(|row| (row.tenant_id, row.place_id, row.policy, row.value)).collect()))
    }

    pub(crate) fn of(&self, tenant: Uuid, place: Place) -> Policies {
        let mut policies = Policies::default();
        for (of, at, policy, value) in &self.0 {
            let level = match (of, at) {
                (None, _) => Level::Operator,
                (Some(of), None) if *of == tenant => Level::Tenant,
                (Some(of), Some(at)) if *of == tenant && *at == place.id() => Level::Place,
                _ => continue,
            };
            policies.put(policy.clone(), level, value.clone());
        }
        policies
    }
}

/// How many active administrators – of a tenant, or of the instance – have a way to log in that is allowed in their
/// tenant.
async fn ways_in(
    connection: &mut PgConnection,
    instance: Uuid,
    tenant: Option<Uuid>,
) -> std::result::Result<i64, Error> {
    let admins = sqlx::query!(
        r#"SELECT DISTINCT a.id AS "id!", a.tenant_id AS "tenant!",
                  EXISTS (SELECT 1 FROM account_passwords WHERE account_id = a.id) AS "password!",
                  EXISTS (SELECT 1 FROM account_passkeys WHERE account_id = a.id) AS "passkey!",
                  EXISTS (SELECT 1 FROM account_links l JOIN identity_providers i ON i.id = l.idp_id AND i.active
                          WHERE l.account_id = a.id) AS "provider!",
                  EXISTS (SELECT 1 FROM credential_links WHERE account_id = a.id) AS "credential!"
           FROM (SELECT principal_kind, principal_id FROM role_assignments WHERE tenant_id = $2 AND role = 'tenant_admin'
                 UNION ALL
                 SELECT principal_kind, principal_id FROM instance_role_assignments
                 WHERE $2::uuid IS NULL AND instance_id = $1 AND role = 'instance_admin') r
           JOIN accounts a ON a.active AND a.kind = 'person'
            AND ((r.principal_kind = 'account' AND a.id = r.principal_id)
              OR (r.principal_kind = 'group' AND EXISTS (SELECT 1 FROM group_members m
                      WHERE m.group_id = r.principal_id AND m.account_id = a.id)))
           JOIN tenants t ON t.id = a.tenant_id AND t.active AND t.instance_id = $1"#,
        instance,
        tenant,
    )
    .fetch_all(&mut *connection)
    .await?;
    let mut able = 0;
    for admin in admins {
        let ways = [
            (kernoid::PASSWORD, admin.password),
            (kernoid::PASSKEY, admin.passkey),
            (kernoid::PROVIDER, admin.provider),
            (kernoid::CREDENTIAL, admin.credential),
        ];
        let allowed = Policies::of_tenant(&mut *connection, admin.tenant, None).await?.get(names::LOGIN_METHODS);
        let allowed = allowed.value.words();
        able += i64::from(ways.iter().any(|(way, has)| *has && allowed.contains(*way)));
    }
    Ok(able)
}

/// How many of `tenants`, and the instance, have an administrator who can log in where `login.methods` leaves out a
/// way. Where every way is allowed this says nothing of them: they count, whatever their administrators have set up.
pub(crate) async fn with_way_in(
    connection: &mut PgConnection,
    instance: Uuid,
    tenants: &BTreeSet<Uuid>,
) -> std::result::Result<i64, Error> {
    let restricted = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM policies WHERE instance_id = $1 AND policy = $2) AS "restricted!""#,
        instance,
        names::LOGIN_METHODS,
    )
    .fetch_one(&mut *connection)
    .await?;
    let mut able = 0;
    for tenant in tenants.iter().copied().map(Some).chain([None]) {
        able += i64::from(!restricted || ways_in(connection, instance, tenant).await? > 0);
    }
    Ok(able)
}

async fn require_way(
    connection: &mut PgConnection,
    asked: bool,
    instance: Uuid,
    tenant: Option<Uuid>,
) -> std::result::Result<(), Error> {
    if asked && ways_in(connection, instance, tenant).await? == 0 {
        let why = "no administrator could log in any more: none of them has set up an allowed way";
        return Err(refuse(IdentityError::Refused(why.into()).at("value")));
    }
    Ok(())
}

/// Writes what was set to `policies`, and tells whoever listens for the tenant or instance.
pub(crate) async fn store(
    connection: &mut PgConnection,
    (instance, tenant): (Uuid, Option<Uuid>),
    place: Option<Place>,
    policy: &str,
    value: Option<Value>,
    at: Timestamp,
) -> sqlx::Result<()> {
    match value {
        Some(value) => {
            sqlx::query!(
                "INSERT INTO policies (instance_id, tenant_id, place_kind, place_id, policy, value, set_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT ON CONSTRAINT policies_once DO UPDATE SET value = $6, set_at = $7",
                instance,
                tenant,
                place.map(Place::kind),
                place.map(Place::id),
                policy,
                value,
                at.to_sqlx(),
            )
            .execute(&mut *connection)
            .await?;
        }
        None => {
            sqlx::query!(
                "DELETE FROM policies WHERE instance_id = $1 AND tenant_id IS NOT DISTINCT FROM $2
                   AND place_id IS NOT DISTINCT FROM $3 AND policy = $4",
                instance,
                tenant,
                place.map(Place::id),
                policy,
            )
            .execute(&mut *connection)
            .await?;
        }
    }
    feed::publish(connection, tenant.unwrap_or(instance)).await
}
