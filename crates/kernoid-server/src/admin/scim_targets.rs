// SPDX-License-Identifier: AGPL-3.0-or-later
//! Connected services of the tenant administered (KPR 0023, 9): what kernoid puts its people and groups into over SCIM
//! 2.0. Everything here needs `provisioning.manage`. A secret is never shown.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    AtMember, IdentityError,
    attributes::Source,
    page::Page,
    role::{Admin, Permission, Principal},
    version::Versioned,
};
use kernoid_passport::provisioning::{
    Mapping, default_mapping,
    preview::{Affected, Changes, Preview},
    settings::{
        Assignment, REMOVAL_LIMIT, Removal, TargetInfo, TargetLogin, TargetObject, TargetSettings, TargetUpdate,
    },
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, id, part, show, tenant::TenantHeader};
use crate::{
    AppState, Problem,
    errors::{Answer, Failure},
    graphql::DateTime,
};

const WHAT: &str = "the connected service";

/// How kernoid logs in at a connected service; its secret is given apart, and never shown.
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "ScimTargetAuth", input_name = "ScimTargetAuthInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct ScimTargetAuth {
    /// `bearer`: the secret is a token. `basic`: a user name and password. `oauth`: OAuth 2.0 client credentials.
    #[serde(rename = "type")]
    #[graphql(name = "type")]
    kind: String,
    /// `basic`: the user name; `oauth`: the client id.
    user: Option<String>,
    /// `oauth` only: where access tokens are given; HTTPS, to a public address.
    token_url: Option<String>,
    /// `oauth` only: the scopes to ask for, with spaces between them.
    scope: Option<String>,
}

impl ScimTargetAuth {
    fn login(self) -> Result<TargetLogin, IdentityError> {
        fn refused<T>(reason: &str, member: &str) -> Result<T, IdentityError> {
            Err(IdentityError::Refused(reason.into()).at(member))
        }
        let needed = |value: Option<String>, member: &str| match value {
            Some(value) => Ok(value),
            None => refused("it is needed", member),
        };
        let Self { kind, user, token_url, scope } = self;
        if kind != "oauth" {
            if token_url.is_some() {
                return refused("only oauth has one", "token_url");
            }
            if scope.is_some() {
                return refused("only oauth has one", "scope");
            }
        }
        match kind.as_str() {
            "bearer" if user.is_some() => refused("a bearer token has no user", "user"),
            "bearer" => Ok(TargetLogin::Bearer),
            "basic" => Ok(TargetLogin::Basic { user: needed(user, "user")? }),
            "oauth" => Ok(TargetLogin::OAuth {
                client_id: needed(user, "user")?,
                token_url: needed(token_url, "token_url")?,
                scope,
            }),
            _ => refused("bearer, basic or oauth", "type"),
        }
    }
}

impl From<TargetLogin> for ScimTargetAuth {
    fn from(login: TargetLogin) -> Self {
        let kind = login.as_str().to_owned();
        let (user, token_url, scope) = match login {
            TargetLogin::Bearer => (None, None, None),
            TargetLogin::Basic { user } => (Some(user), None, None),
            TargetLogin::OAuth { client_id, token_url, scope } => (Some(client_id), Some(token_url), scope),
        };
        Self { kind, user, token_url, scope }
    }
}

/// An attribute of a person at the service, and where kernoid takes its value from.
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "ScimTargetMapping", input_name = "ScimTargetMappingInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct ScimTargetMapping {
    /// `displayName`, `name.givenName`, `emails`, `title` … (RFC 7643, 4.1), or an attribute of an extension by its URN:
    /// `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department`.
    attribute: String,
    /// `account_id`, `login`, `username`, `email`, `display_name`, `given_name`, `family_name`, `language`,
    /// `external_id`, `groups` or `fixed`.
    source: String,
    /// The text of the source `fixed`; no other has one.
    value: Option<String>,
}

impl From<Mapping> for ScimTargetMapping {
    fn from(Mapping { attribute, source }: Mapping) -> Self {
        Self { attribute, source: source.as_str().to_owned(), value: source.fixed().map(str::to_owned) }
    }
}

fn mapping(list: Vec<ScimTargetMapping>) -> Result<Vec<Mapping>, IdentityError> {
    let one = |(position, one): (usize, ScimTargetMapping)| {
        let source = Source::parse(&one.source, one.value.as_deref()).at(format!("mapping/{position}/source"))?;
        Ok(Mapping { attribute: one.attribute, source })
    };
    list.into_iter().enumerate().map(one).collect()
}

fn removal(name: &str) -> Result<Removal, IdentityError> {
    let refused = || IdentityError::Refused("deactivate or delete".into()).at("removal");
    Removal::parse(name).ok_or_else(refused)
}

/// How many accounts and groups are in which state at a service.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTargetCounts")]
pub(crate) struct ScimTargetCounts {
    waiting: i64,
    synced: i64,
    /// Refused by the service.
    failed: i64,
    /// Something at the service is in the way.
    conflict: i64,
    /// Accounts kernoid keeps active there.
    accounts: i64,
    /// Of those, the ones that no longer belong there: what `held` waits with.
    accounts_to_remove: i64,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTarget")]
pub(crate) struct ScimTargetView {
    pub(crate) id: String,
    name: String,
    base_url: String,
    auth: ScimTargetAuth,
    /// Every person of the tenant goes there, not only the accounts and groups named for it.
    everyone: bool,
    /// What becomes of accounts there that no longer belong there: `deactivate` or `delete`.
    removal: String,
    /// Accounts and groups that are there already under the same name are taken over.
    adopt: bool,
    /// What the service is told beside `userName`, `active` and `externalId`.
    mapping: Vec<ScimTargetMapping>,
    /// More removals at once than this, and than a tenth of the accounts there, wait for a confirmation.
    removal_limit: u32,
    /// `draft` (never switched on), `on`, `off`, `held` (more is to be removed than its limit: that waits for a
    /// confirmation, everything else goes on) or `failing` (nothing went through for three days; it is still tried).
    state: String,
    created_at: DateTime,
    last_success_at: Option<DateTime>,
    failing_since: Option<DateTime>,
    /// Until when it is left alone after failures.
    resume_at: Option<DateTime>,
    /// The HTTP status and a word for the last failure: `unauthorized`, `forbidden`, `token` (no access token),
    /// `refused` (an address kernoid may not go to), `connect`, `tls`, `timeout`, `redirect`, `too_many_requests`,
    /// `too_large`, `answer` (not what SCIM has) …
    last_status: Option<i32>,
    last_error: Option<String>,
    /// When the service was last compared with what should be there; daily, or on request.
    reconciled_at: Option<DateTime>,
    /// Accounts found there that are not kernoid's; they are left alone.
    foreign_accounts: Option<i32>,
    objects: ScimTargetCounts,
}

impl From<TargetInfo> for ScimTargetView {
    fn from(info: TargetInfo) -> Self {
        let settings = info.settings;
        Self {
            id: info.id.to_string(),
            name: settings.name,
            base_url: settings.base_url,
            auth: settings.login.into(),
            everyone: settings.everyone,
            removal: settings.removal.as_str().to_owned(),
            adopt: settings.adopt,
            mapping: settings.mapping.into_iter().map(Into::into).collect(),
            removal_limit: settings.removal_limit,
            state: info.state.as_str().to_owned(),
            created_at: info.created_at.into(),
            last_success_at: info.last_success.map(Into::into),
            failing_since: info.failing_since.map(Into::into),
            resume_at: info.resume_at.map(Into::into),
            last_status: info.last_status,
            last_error: info.last_error,
            reconciled_at: info.reconciled_at.map(Into::into),
            foreign_accounts: info.foreign_accounts,
            objects: ScimTargetCounts {
                waiting: info.counts.waiting,
                synced: info.counts.synced,
                failed: info.counts.failed,
                conflict: info.counts.conflict,
                accounts: info.counts.present,
                accounts_to_remove: info.counts.to_remove,
            },
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewScimTarget {
    name: String,
    /// Where the service has its SCIM resources, without `/Users`; HTTPS, to a public address.
    base_url: String,
    auth: ScimTargetAuth,
    /// The token, password or client secret; stored sealed, never shown again.
    secret: String,
    /// Left out: no – only the accounts and groups named for it.
    #[serde(default)]
    #[graphql(default)]
    everyone: bool,
    /// `deactivate` (left out) or `delete`.
    removal: Option<String>,
    #[serde(default)]
    #[graphql(default)]
    adopt: bool,
    /// Left out: `displayName`, `name.givenName`, `name.familyName` and `emails`.
    mapping: Option<Vec<ScimTargetMapping>>,
    /// Left out: 10.
    removal_limit: Option<u32>,
}

/// What is left out stays.
#[derive(Default, Deserialize, utoipa::ToSchema, async_graphql::InputObject)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScimTargetChange {
    name: Option<String>,
    /// Another address needs the secret with it, and switches the service off.
    base_url: Option<String>,
    /// Another kind or token URL needs the secret with it.
    auth: Option<ScimTargetAuth>,
    secret: Option<String>,
    everyone: Option<bool>,
    removal: Option<String>,
    adopt: Option<bool>,
    mapping: Option<Vec<ScimTargetMapping>>,
    removal_limit: Option<u32>,
}

/// Who goes to a service.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTargetAssignment")]
pub(crate) struct ScimTargetAssignmentView {
    /// `account` or `group`.
    principal_kind: String,
    principal_id: String,
    /// The account's login name or the group's name.
    name: String,
    /// The group itself goes there, too, not only its members.
    as_group: bool,
}

impl ScimTargetAssignmentView {
    /// What it is told apart by in a list.
    pub(crate) fn key(&self) -> String {
        self.principal_id.clone()
    }
}

impl From<Assignment> for ScimTargetAssignmentView {
    fn from(one: Assignment) -> Self {
        Self {
            principal_kind: one.principal.kind().to_owned(),
            principal_id: one.principal.id().to_string(),
            name: one.name,
            as_group: one.as_group,
        }
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScimTargetAssign {
    /// A group: it goes there itself, too, not only its members.
    #[serde(default)]
    as_group: bool,
}

/// An account or a group at a service.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTargetObject")]
pub(crate) struct ScimTargetObjectView {
    /// `account` or `group`.
    kind: String,
    id: String,
    /// The account's login name or the group's name; empty once it is gone.
    name: String,
    /// Whether it is there – an account: and active.
    present: bool,
    /// `waiting`, `synced`, `failed` or `conflict`.
    state: String,
    last_attempt_at: Option<DateTime>,
    synced_at: Option<DateTime>,
    next_attempt_at: Option<DateTime>,
    /// The HTTP status the last attempt failed with.
    status: Option<i32>,
    /// Why: `exists` (somebody has the name there, and the service does not take over), `other_identifier` (it belongs
    /// to something else there), `several` (more than one fits), `same_id`, `no_user_name`, or what a request failed for.
    error: Option<String>,
}

impl From<TargetObject> for ScimTargetObjectView {
    fn from(one: TargetObject) -> Self {
        Self {
            kind: one.object.kind().to_owned(),
            id: one.object.id().to_string(),
            name: one.name,
            present: one.present,
            state: one.state,
            last_attempt_at: one.tried_at.map(Into::into),
            synced_at: one.synced_at.map(Into::into),
            next_attempt_at: one.next_attempt_at.map(Into::into),
            status: one.status,
            error: one.error,
        }
    }
}

/// How many something would happen to, and up to twenty of them by their ids.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTargetAffected")]
pub(crate) struct ScimTargetAffected {
    count: u32,
    first: Vec<String>,
}

impl From<Affected> for ScimTargetAffected {
    fn from(some: Affected) -> Self {
        Self { count: some.count, first: some.first.iter().map(Uuid::to_string).collect() }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTargetChanges")]
pub(crate) struct ScimTargetChanges {
    create: ScimTargetAffected,
    /// There already, and taken over.
    adopt: ScimTargetAffected,
    change: ScimTargetAffected,
    unchanged: ScimTargetAffected,
    deactivate: ScimTargetAffected,
    delete: ScimTargetAffected,
    /// There already under the same name, and not kernoid's to change.
    conflict: ScimTargetAffected,
    /// Without a name to log in with, so nothing can be sent.
    unusable: ScimTargetAffected,
}

impl From<Changes> for ScimTargetChanges {
    fn from(changes: Changes) -> Self {
        Self {
            create: changes.create.into(),
            adopt: changes.adopt.into(),
            change: changes.change.into(),
            unchanged: changes.unchanged.into(),
            deactivate: changes.deactivate.into(),
            delete: changes.delete.into(),
            conflict: changes.conflict.into(),
            unusable: changes.unusable.into(),
        }
    }
}

/// What switching a service on would do, found out by reading alone.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ScimTargetPreview")]
pub(crate) struct ScimTargetPreviewView {
    /// `running`, `done` or `failed`.
    state: String,
    started_at: DateTime,
    ended_at: Option<DateTime>,
    /// Why it failed, as a word.
    error: Option<String>,
    /// It is of the present settings and no older than a day: the service may be switched on.
    current: bool,
    accounts: Option<ScimTargetChanges>,
    /// Whether the members of groups that are there would change is not looked at.
    groups: Option<ScimTargetChanges>,
    /// Accounts there that kernoid has nothing to do with.
    foreign_accounts: Option<u32>,
}

impl From<Preview> for ScimTargetPreviewView {
    fn from(preview: Preview) -> Self {
        let foreign_accounts = preview.result.as_ref().map(|found| found.foreign_accounts);
        let (accounts, groups) = preview.result.map(|found| (found.accounts.into(), found.groups.into())).unzip();
        Self {
            state: preview.state,
            started_at: preview.started_at.into(),
            ended_at: preview.ended_at.map(Into::into),
            error: preview.error,
            current: preview.current,
            accounts,
            groups,
            foreign_accounts,
        }
    }
}

pub(crate) async fn all(state: &AppState, admin: &Admin) -> Answer<Vec<ScimTargetView>> {
    Ok(state.oidc.admin_scim_targets(admin).await?.into_iter().map(Into::into).collect())
}

pub(crate) async fn one(state: &AppState, admin: &Admin, target: Uuid) -> Answer<ScimTargetView> {
    Ok(state.oidc.admin_scim_target(admin, target).await?.into())
}

pub(crate) async fn make(state: &AppState, admin: &Admin, new: NewScimTarget) -> Answer<ScimTargetView> {
    // Without the permission nothing else is said.
    admin.require(Permission::ProvisioningManage)?;
    let settings = TargetSettings {
        name: new.name,
        base_url: new.base_url,
        login: new.auth.login().map_err(|error| within("auth", error))?,
        everyone: new.everyone,
        removal: new.removal.as_deref().map(removal).transpose()?.unwrap_or_default(),
        adopt: new.adopt,
        mapping: new.mapping.map(mapping).transpose()?.unwrap_or_else(default_mapping),
        removal_limit: new.removal_limit.unwrap_or(REMOVAL_LIMIT),
    };
    let id = state.oidc.admin_add_scim_target(admin, &settings, &new.secret).await?;
    one(state, admin, id).await
}

/// An error of a member of `outer`.
fn within(outer: &str, error: IdentityError) -> IdentityError {
    match error {
        IdentityError::At { member, error } => IdentityError::At { member: format!("{outer}/{member}"), error },
        error => error.at(outer),
    }
}

pub(crate) async fn set(
    state: &AppState,
    admin: &Admin,
    target: Uuid,
    change: ScimTargetChange,
) -> Answer<ScimTargetView> {
    state.oidc.admin_scim_target(admin, target).await?;
    let change = TargetUpdate {
        name: change.name,
        base_url: change.base_url,
        login: change.auth.map(ScimTargetAuth::login).transpose().map_err(|error| within("auth", error))?,
        secret: change.secret.map(Into::into),
        everyone: change.everyone,
        removal: change.removal.as_deref().map(removal).transpose()?,
        adopt: change.adopt,
        mapping: change.mapping.map(mapping).transpose()?,
        removal_limit: change.removal_limit,
    };
    state.oidc.admin_change_scim_target(admin, target, &change).await?;
    one(state, admin, target).await
}

pub(crate) async fn assigned(state: &AppState, admin: &Admin, target: Uuid) -> Answer<Vec<ScimTargetAssignmentView>> {
    Ok(state.oidc.admin_scim_assignments(admin, target).await?.into_iter().map(Into::into).collect())
}

pub(crate) async fn ask_preview(state: &AppState, admin: &Admin, target: Uuid) -> Answer<ScimTargetPreviewView> {
    state.oidc.admin_ask_scim_preview(admin, target).await?;
    last_preview(state, admin, target).await
}

pub(crate) async fn last_preview(state: &AppState, admin: &Admin, target: Uuid) -> Answer<ScimTargetPreviewView> {
    Ok(state.oidc.admin_scim_preview(admin, target).await?.into())
}

pub(crate) async fn there(
    state: &AppState,
    admin: &Admin,
    target: Uuid,
    wanted: Option<&str>,
    page: &Page,
) -> Answer<List<ScimTargetObjectView>> {
    Ok(List::of(state.oidc.admin_scim_objects(admin, target, wanted, page).await?))
}

/// The tenant's connected services: where kernoid keeps its people and groups over SCIM 2.0 (needs
/// `provisioning.manage`).
#[utoipa::path(get, path = "/v1/scim-targets", tag = "provisioning", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ScimTargetView>), (status = 403, body = Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<ScimTargetView, _>(&page, all(&state, &admin).await, |view| view.id.clone())
}

/// Connects a service as a draft, at most 20 for a tenant (needs `provisioning.manage`). Nothing is sent before it is
/// switched on, and that takes a preview.
#[utoipa::path(post, path = "/v1/scim-targets", tag = "provisioning", params(TenantHeader), request_body = NewScimTarget,
    responses((status = 201, body = ScimTargetView), (status = 400, body = Problem), (status = 403, body = Problem)))]
pub(crate) async fn add(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewScimTarget>,
) -> Answer<Response> {
    let made = make(&state, &admin, body).await?;
    let thing = Versioned::scim_target(id(&made.id, WHAT)?);
    show::<ScimTargetView, _, Failure>(&state, &admin, thing, StatusCode::CREATED, async { Ok(made) }).await
}

/// One connected service (needs `provisioning.manage`).
#[utoipa::path(get, path = "/v1/scim-targets/{id}", tag = "provisioning", params(TenantHeader),
    responses((status = 200, body = ScimTargetView), (status = 404, body = Problem)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(target): Path<String>,
) -> Answer<Response> {
    admin.require(Permission::ProvisioningManage)?;
    let target = id(&target, WHAT)?;
    let thing = Versioned::scim_target(target);
    show::<ScimTargetView, _, _>(&state, &admin, thing, StatusCode::OK, one(&state, &admin, target)).await
}

/// Changes a connected service (needs `provisioning.manage`). While it is on, what follows from the change is sent at
/// once.
#[utoipa::path(patch, path = "/v1/scim-targets/{id}", tag = "provisioning", params(TenantHeader, IfMatchHeader),
    request_body = ScimTargetChange,
    responses((status = 200, body = ScimTargetView), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(target): Path<String>,
    Json(body): Json<ScimTargetChange>,
) -> Answer<Response> {
    admin.require(Permission::ProvisioningManage)?;
    let target = id(&target, WHAT)?;
    let thing = Versioned::scim_target(target);
    let view = set(&known.on(&state, &admin, thing.clone()), &admin, target, body).await?;
    show::<ScimTargetView, _, Failure>(&state, &admin, thing, StatusCode::OK, async { Ok(view) }).await
}

/// Forgets a connected service (needs `provisioning.manage`). The accounts there stay as they are: to have them removed,
/// take away who goes there first.
#[utoipa::path(delete, path = "/v1/scim-targets/{id}", tag = "provisioning", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(target): Path<String>,
) -> Answer<StatusCode> {
    admin.require(Permission::ProvisioningManage)?;
    let target = id(&target, WHAT)?;
    let state = known.on(&state, &admin, Versioned::scim_target(target));
    state.oidc.admin_remove_scim_target(&admin, target).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Switches a connected service on (needs `provisioning.manage`, and a preview of its present settings no older than a
/// day).
#[utoipa::path(post, path = "/v1/scim-targets/{id}/activate", tag = "provisioning", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn activate(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(target): Path<String>,
) -> Answer<StatusCode> {
    switch(&state, &admin, known, &target, true).await
}

/// Switches a connected service off: nothing is sent any more, and nobody is removed there (needs `provisioning.manage`).
#[utoipa::path(post, path = "/v1/scim-targets/{id}/deactivate", tag = "provisioning", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn deactivate(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(target): Path<String>,
) -> Answer<StatusCode> {
    switch(&state, &admin, known, &target, false).await
}

async fn switch(state: &AppState, admin: &Admin, known: IfMatch, target: &str, on: bool) -> Answer<StatusCode> {
    admin.require(Permission::ProvisioningManage)?;
    let target = id(target, WHAT)?;
    let state = known.on(state, admin, Versioned::scim_target(target));
    state.oidc.admin_switch_scim_target(admin, target, on).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The accounts and groups named for a connected service (needs `provisioning.manage`).
#[utoipa::path(get, path = "/v1/scim-targets/{id}/assignments", tag = "provisioning", params(TenantHeader, PageParams),
    responses((status = 200, body = List<ScimTargetAssignmentView>), (status = 404, body = Problem)))]
pub(crate) async fn assignments(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(target): Path<String>,
) -> Answer<Response> {
    admin.require(Permission::ProvisioningManage)?;
    let list = assigned(&state, &admin, id(&target, WHAT)?).await;
    Ok(part::<ScimTargetAssignmentView, _>(&page, list, ScimTargetAssignmentView::key))
}

/// The accounts and groups named by a path.
fn named(admin: &Admin, target: &str, kind: &str, principal: &str) -> Result<(Uuid, Principal), IdentityError> {
    admin.require(Permission::ProvisioningManage)?;
    Ok((id(target, WHAT)?, super::principal(kind, principal, ["kind", "principal"])?))
}

/// Names an account, or the members of a group, for a connected service (needs `provisioning.manage`).
#[utoipa::path(put, path = "/v1/scim-targets/{id}/assignments/{kind}/{principal}", tag = "provisioning", params(
        TenantHeader, IfMatchHeader, ("kind" = String, Path, description = "`account` or `group`")),
    request_body = ScimTargetAssign,
    responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn assign(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path((target, kind, principal)): Path<(String, String, String)>,
    Json(body): Json<ScimTargetAssign>,
) -> Answer<StatusCode> {
    let (target, principal) = named(&admin, &target, &kind, &principal)?;
    let state = known.on(&state, &admin, Versioned::scim_target(target));
    state.oidc.admin_assign_scim_target(&admin, target, principal, body.as_group).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Takes an account or a group from a connected service: whoever is not named otherwise is removed there (needs
/// `provisioning.manage`).
#[utoipa::path(delete, path = "/v1/scim-targets/{id}/assignments/{kind}/{principal}", tag = "provisioning", params(
        TenantHeader, IfMatchHeader, ("kind" = String, Path, description = "`account` or `group`")),
    responses((status = 204), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn unassign(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path((target, kind, principal)): Path<(String, String, String)>,
) -> Answer<StatusCode> {
    let (target, principal) = named(&admin, &target, &kind, &principal)?;
    let state = known.on(&state, &admin, Versioned::scim_target(target));
    state.oidc.admin_unassign_scim_target(&admin, target, principal).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ScimTargetObjectsParams {
    /// Only `waiting`, `synced`, `failed` or `conflict` ones.
    state: Option<String>,
}

/// The accounts and groups kernoid keeps at a connected service, and how each fares (needs `provisioning.manage`).
#[utoipa::path(get, path = "/v1/scim-targets/{id}/objects", tag = "provisioning",
    params(TenantHeader, ScimTargetObjectsParams, PageParams),
    responses((status = 200, body = List<ScimTargetObjectView>), (status = 400, body = Problem),
        (status = 404, body = Problem)))]
pub(crate) async fn objects(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(target): Path<String>,
    Query(params): Query<ScimTargetObjectsParams>,
) -> Answer<Json<List<ScimTargetObjectView>>> {
    admin.require(Permission::ProvisioningManage)?;
    Ok(Json(there(&state, &admin, id(&target, WHAT)?, params.state.as_deref(), &page).await?))
}

/// The last preview of a connected service (needs `provisioning.manage`).
#[utoipa::path(get, path = "/v1/scim-targets/{id}/preview", tag = "provisioning", params(TenantHeader),
    responses((status = 200, body = ScimTargetPreviewView), (status = 404, body = Problem)))]
pub(crate) async fn preview(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(target): Path<String>,
) -> Answer<Json<ScimTargetPreviewView>> {
    admin.require(Permission::ProvisioningManage)?;
    Ok(Json(last_preview(&state, &admin, id(&target, WHAT)?).await?))
}

/// Has kernoid read a connected service and find out what switching it on would do (needs `provisioning.manage`).
/// Nothing is changed there; the answer is a preview that is `running`.
#[utoipa::path(post, path = "/v1/scim-targets/{id}/preview", tag = "provisioning", params(TenantHeader),
    responses((status = 202, body = ScimTargetPreviewView), (status = 404, body = Problem)))]
pub(crate) async fn start_preview(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(target): Path<String>,
) -> Answer<Response> {
    admin.require(Permission::ProvisioningManage)?;
    let started = ask_preview(&state, &admin, id(&target, WHAT)?).await?;
    Ok((StatusCode::ACCEPTED, Json(started)).into_response())
}

/// Compares a connected service that is on with what should be there now, and tries again what failed (needs
/// `provisioning.manage`). It happens daily by itself.
#[utoipa::path(post, path = "/v1/scim-targets/{id}/reconcile", tag = "provisioning", params(TenantHeader),
    responses((status = 202), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn reconcile(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(target): Path<String>,
) -> Answer<StatusCode> {
    admin.require(Permission::ProvisioningManage)?;
    state.oidc.admin_reconcile_scim_target(&admin, id(&target, WHAT)?).await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScimTargetConfirmation {
    /// How many accounts may be removed: at least as many as wait to be (`objects.accounts_to_remove`).
    accounts: u32,
}

/// Lets a connected service that is held remove the accounts that no longer belong there (needs `provisioning.manage`).
/// If more have joined them than `accounts`, nothing is confirmed.
#[utoipa::path(post, path = "/v1/scim-targets/{id}/confirm-removals", tag = "provisioning",
    params(TenantHeader, IfMatchHeader), request_body = ScimTargetConfirmation,
    responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn confirm_removals(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(target): Path<String>,
    Json(body): Json<ScimTargetConfirmation>,
) -> Answer<StatusCode> {
    admin.require(Permission::ProvisioningManage)?;
    let target = id(&target, WHAT)?;
    let state = known.on(&state, &admin, Versioned::scim_target(target));
    state.oidc.admin_confirm_scim_removals(&admin, target, body.accounts).await?;
    Ok(StatusCode::NO_CONTENT)
}
