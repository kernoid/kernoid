// SPDX-License-Identifier: AGPL-3.0-or-later
//! Groups and tenant roles of the tenant administered.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::Response,
};
use kernoid_accounts::{
    IdentityError,
    group::{GroupInfo, GroupUpdate},
    role::{Permission, Role, RoleInfo},
    version::Versioned,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AdminSession, AssignmentView, IfMatch, IfMatchHeader, List, PageParams, PageQuery, accounts::address, changed, id,
    listed, no_content, part, principal, respond, show, tenant::TenantHeader,
};
use crate::{AppState, Problem, errors::Answer};
use kernoid_accounts::AtMember;

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Group")]
pub(crate) struct GroupView {
    id: String,
    name: String,
    /// Account ids.
    members: Vec<String>,
    /// Addresses mail to the group arrives at; it goes to every member.
    addresses: Vec<String>,
    /// The members may send from these addresses.
    members_send_as: bool,
}

impl From<GroupInfo> for GroupView {
    fn from(group: GroupInfo) -> Self {
        Self {
            id: group.id.to_string(),
            name: group.name,
            members: group.members.iter().map(Uuid::to_string).collect(),
            addresses: group.addresses,
            members_send_as: group.members_send_as,
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupName {
    name: String,
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupChange {
    name: Option<String>,
    /// Whether the members may send from the group's addresses.
    members_send_as: Option<bool>,
    /// The account ids of all members, replacing those before.
    members: Option<Vec<String>>,
}

impl GroupChange {
    fn update(self) -> Result<GroupUpdate, IdentityError> {
        let member = |(position, member): (usize, &String)| {
            id(member, "the account").map_err(|error| error.at(format!("members/{position}")))
        };
        let members = self.members.map(|list| list.iter().enumerate().map(member).collect());
        Ok(GroupUpdate {
            name: self.name,
            members_send_as: self.members_send_as,
            members: members.transpose()?,
            ..GroupUpdate::default()
        })
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "RoleInfo")]
pub(crate) struct RoleView {
    /// E.g. `tenant_admin`, or a name the tenant chose.
    name: String,
    permissions: Vec<String>,
    /// Built in (the same in every tenant), or defined by the tenant.
    builtin: bool,
}

impl From<RoleInfo> for RoleView {
    fn from(info: RoleInfo) -> Self {
        Self {
            name: info.role.to_string(),
            permissions: info.permissions.iter().map(ToString::to_string).collect(),
            builtin: info.builtin,
        }
    }
}

impl RoleView {
    pub(crate) fn key(&self) -> String {
        self.name.clone()
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleDefinition {
    /// Tenant permissions, e.g. `directory.read`.
    permissions: Vec<String>,
}

pub(crate) fn permissions(names: &[String]) -> Result<BTreeSet<Permission>, IdentityError> {
    let permission = |(position, name): (usize, &String)| {
        name.parse().map_err(|error: IdentityError| error.at(format!("permissions/{position}")))
    };
    names.iter().enumerate().map(permission).collect()
}

/// The tenant's groups with their members (needs `directory.read`).
#[utoipa::path(get, path = "/v1/groups", tag = "groups", params(TenantHeader, PageParams), responses((status = 200, body = List<GroupView>)))]
pub(crate) async fn groups(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<GroupView, _>(state.identity.admin_groups(&admin, &page).await)
}

/// One group with its members (needs `directory.read`).
#[utoipa::path(get, path = "/v1/groups/{id}", tag = "groups", params(TenantHeader),
    responses((status = 200, body = GroupView), (status = 404, body = Problem)))]
pub(crate) async fn group(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(group): Path<String>,
) -> Answer<Response> {
    let group = id(&group, "the group")?;
    let load = state.identity.admin_group(&admin, group);
    show::<GroupView, _, _>(&state, &admin, Versioned::group(group), StatusCode::OK, load).await
}

/// Creates a group (needs `groups.manage`).
#[utoipa::path(post, path = "/v1/groups", tag = "groups", params(TenantHeader), request_body = GroupName,
    responses((status = 201, body = GroupView), (status = 403, body = Problem)))]
pub(crate) async fn add_group(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<GroupName>,
) -> Answer<Response> {
    let group = state.identity.admin_add_group(&admin, &body.name).await?;
    let maker = admin.reading();
    let load = state.identity.admin_group(&maker, group);
    show::<GroupView, _, _>(&state, &admin, Versioned::group(group), StatusCode::CREATED, load).await
}

/// Changes a group – all of it or nothing (needs `groups.manage`; to change the members of a group that holds roles, also
/// every permission those give).
#[utoipa::path(patch, path = "/v1/groups/{id}", tag = "groups", params(TenantHeader, IfMatchHeader),
    request_body = GroupChange, responses((status = 200, body = GroupView),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change_group(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(group): Path<String>,
    Json(body): Json<GroupChange>,
) -> Answer<Response> {
    let group = id(&group, "the group")?;
    let state = known.on(&state, &admin, Versioned::group(group));
    let change = body.update()?;
    let updated = state.identity.admin_update_group(&admin, group, &change).await;
    updated.map_err(|error| error.positioned("members", change.members.iter().flatten()))?;
    let load = state.identity.admin_group(&admin, group);
    changed::<GroupView, _, _>(&state, &admin, Versioned::group(group), load).await
}

#[cfg(feature = "data")]
/// Lets the group's members send from its addresses, or stops it (needs `groups.manage`).
#[utoipa::path(put, path = "/v1/groups/{id}/send-as", tag = "groups", params(TenantHeader), request_body = super::tenant::Switch,
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn set_send_as(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(group): Path<String>,
    Json(body): Json<super::tenant::Switch>,
) -> Response {
    let result = async {
        let change = GroupUpdate { members_send_as: Some(body.enabled), ..GroupUpdate::default() };
        state.identity.admin_update_group(&admin, id(&group, "the group")?, &change).await
    }
    .await;
    respond(result, no_content)
}

/// Removes a group; refused while it holds roles (needs `groups.manage`).
#[utoipa::path(delete, path = "/v1/groups/{id}", tag = "groups", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, description = "the group holds roles", body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_group(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(group): Path<String>,
) -> Response {
    let result = async {
        let group = id(&group, "the group")?;
        let state = known.on(&state, &admin, Versioned::group(group));
        state.identity.admin_remove_group(&admin, group).await
    };
    respond(result.await, no_content)
}

/// Adds an account to a group (needs `groups.manage`, and for a group holding roles the permission to assign them).
#[utoipa::path(put, path = "/v1/groups/{id}/members/{account}", tag = "groups", params(TenantHeader), responses(
    (status = 204),
    (status = 403, description = "needs groups.manage, and roles.manage etc. for a group with roles", body = Problem),
))]
pub(crate) async fn add_member(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((group, account)): Path<(String, String)>,
) -> Response {
    let result = async {
        let (group, account) = (id(&group, "the group")?, id(&account, "the account").at("account")?);
        state.identity.admin_add_group_member(&admin, group, account).await
    }
    .await;
    respond(result, no_content)
}

/// Removes an account from a group (needs the same as adding one).
#[utoipa::path(delete, path = "/v1/groups/{id}/members/{account}", tag = "groups", params(TenantHeader),
    responses((status = 204)))]
pub(crate) async fn remove_member(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((group, account)): Path<(String, String)>,
) -> Response {
    let result = async {
        let (group, account) = (id(&group, "the group")?, id(&account, "the account").at("account")?);
        state.identity.admin_remove_group_member(&admin, group, account).await
    }
    .await;
    respond(result, no_content)
}

/// Gives a group an address on a verified domain of the tenant; mail to it goes to every member (needs
/// `groups.manage`).
#[utoipa::path(put, path = "/v1/groups/{id}/addresses/{address}", tag = "groups", params(TenantHeader),
    responses((status = 204), (status = 409, description = "the address is taken", body = Problem)))]
pub(crate) async fn add_address(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((group, value)): Path<(String, String)>,
) -> Response {
    let result = async {
        let (group, value) = (id(&group, "the group")?, address(&value)?);
        state.identity.admin_add_group_address(&admin, group, &value).await
    }
    .await;
    respond(result, no_content)
}

/// Removes an address of a group (needs `groups.manage`).
#[utoipa::path(delete, path = "/v1/groups/{id}/addresses/{address}", tag = "groups", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn remove_address(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((group, value)): Path<(String, String)>,
) -> Response {
    let result = async {
        let (group, value) = (id(&group, "the group")?, address(&value)?);
        state.identity.admin_remove_group_address(&admin, group, &value).await
    }
    .await;
    respond(result, no_content)
}

/// The tenant's roles: built in and its own (needs `directory.read`).
#[utoipa::path(get, path = "/v1/roles", tag = "roles", params(TenantHeader, PageParams),
    responses((status = 200, body = List<RoleView>)))]
pub(crate) async fn roles(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<RoleView, _>(&page, state.identity.admin_tenant_roles(&admin).await, RoleView::key)
}

/// One role (needs `directory.read`).
#[utoipa::path(get, path = "/v1/roles/{role}", tag = "roles", params(TenantHeader),
    responses((status = 200, body = RoleView), (status = 404, body = Problem)))]
pub(crate) async fn role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(role): Path<String>,
) -> Answer<Response> {
    let thing = Versioned::tenant_role(admin.tenant(), &role);
    let role = Role::parse(&role)?;
    show::<RoleView, _, _>(&state, &admin, thing, StatusCode::OK, state.identity.admin_tenant_role(&admin, &role)).await
}

/// Who holds which role in the tenant (needs `directory.read`).
#[utoipa::path(get, path = "/v1/role-assignments", tag = "roles", params(TenantHeader, PageParams),
    responses((status = 200, body = List<AssignmentView>)))]
pub(crate) async fn assignments(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<AssignmentView, _>(&page, state.identity.admin_role_assignments(&admin).await, AssignmentView::key)
}

/// Defines a role of the tenant's own, or changes its permissions (needs `roles.manage`).
#[utoipa::path(put, path = "/v1/roles/{role}", tag = "roles", params(TenantHeader, IfMatchHeader), request_body = RoleDefinition,
    responses((status = 204), (status = 400, description = "a built-in role, or not tenant permissions", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn define_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(role): Path<String>,
    Json(body): Json<RoleDefinition>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::tenant_role(admin.tenant(), &role));
    let result = async {
        state.identity.admin_define_role(&admin, &Role::parse(&role)?, &permissions(&body.permissions)?).await
    }
    .await;
    respond(result, no_content)
}

/// Deletes a role of the tenant's own, once nobody holds it (needs `roles.manage`).
#[utoipa::path(delete, path = "/v1/roles/{role}", tag = "roles", params(TenantHeader, IfMatchHeader),
    responses((status = 204), (status = 400, description = "still assigned", body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn delete_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(role): Path<String>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::tenant_role(admin.tenant(), &role));
    let result = async { state.identity.admin_delete_role(&admin, &Role::parse(&role)?).await }.await;
    respond(result, no_content)
}

/// One role assignment: whether the account or group holds the role (needs `directory.read`).
#[utoipa::path(get, path = "/v1/roles/{role}/{kind}/{id}", tag = "roles", params(
    TenantHeader,
    ("role" = String, Path, description = "e.g. `user_manager`"),
    ("kind" = String, Path, description = "`account` or `group`"),
    ("id" = String, Path),
), responses((status = 200, body = AssignmentView), (status = 404, description = "it does not", body = Problem)))]
pub(crate) async fn assignment(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((role, kind, holder)): Path<(String, String, String)>,
) -> Answer<Json<AssignmentView>> {
    let (role, holder) = (Role::parse(&role)?, principal(&kind, &holder, ["kind", "id"])?);
    Ok(Json(state.identity.admin_role_assignment(&admin, holder, &role).await?.into()))
}

/// Assigns a role to an account or a group of the tenant (needs `roles.manage`).
#[utoipa::path(put, path = "/v1/roles/{role}/{kind}/{id}", tag = "roles", params(
    TenantHeader,
    ("role" = String, Path, description = "e.g. `user_manager`"),
    ("kind" = String, Path, description = "`account` or `group`"),
    ("id" = String, Path),
), responses((status = 204), (status = 403, description = "needs roles.manage", body = Problem)))]
pub(crate) async fn grant_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((role, kind, holder)): Path<(String, String, String)>,
) -> Response {
    let result = async {
        let role = Role::parse(&role)?;
        state.identity.admin_grant_role(&admin, principal(&kind, &holder, ["kind", "id"])?, &role).await
    }
    .await;
    respond(result, no_content)
}

/// Takes a role back; the tenant's last `tenant_admin` assignment cannot be revoked (needs `roles.manage`).
#[utoipa::path(delete, path = "/v1/roles/{role}/{kind}/{id}", tag = "roles", params(
    TenantHeader, ("role" = String, Path), ("kind" = String, Path), ("id" = String, Path),
), responses((status = 204), (status = 400, description = "the last tenant_admin assignment", body = Problem)))]
pub(crate) async fn revoke_role(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((role, kind, holder)): Path<(String, String, String)>,
) -> Response {
    let result = async {
        let role = Role::parse(&role)?;
        state.identity.admin_revoke_role(&admin, principal(&kind, &holder, ["kind", "id"])?, &role).await
    }
    .await;
    respond(result, no_content)
}
