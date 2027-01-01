// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a program reads of its own project (KPR 0001, 7.9), with the token of its service account.

use axum::{
    extract::State,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    InstanceInfo,
    page::{Page, Paged},
    project::{ACCESS_READ_ROLE, HeldRole, ProjectMember},
};
use kernoid_passport::OidcError;
use serde::Serialize;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    AppState, CurrentInstance, Problem,
    admin::{List, PageParams, PageQuery, listed},
    errors::{Answer, Code, Failure},
};

/// An account that holds roles in the program's project.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ProgramMember")]
pub(crate) struct ProgramMemberView {
    /// The account's id: the `sub` of its tokens.
    id: String,
    /// `person` or `service`.
    kind: String,
    display_name: String,
    /// Whether it may log in now; one that is deactivated keeps its roles.
    active: bool,
    /// The address a login gives as `email`. Null without the role `kernoid.access.email`, and if there is none.
    email: Option<String>,
    /// Its roles in the project, by key.
    roles: Vec<ProgramRoleView>,
}

/// A role an account holds in the program's project, and where it has it from.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ProgramMemberRole")]
pub(crate) struct ProgramRoleView {
    role: String,
    /// Given to the account itself.
    direct: bool,
    /// The groups through which the account has it. Its other groups are not named.
    groups: Vec<ProgramGroupView>,
}

/// A group that gives a role in the program's project.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "ProgramGroup")]
pub(crate) struct ProgramGroupView {
    id: String,
    name: String,
}

impl From<HeldRole> for ProgramRoleView {
    fn from(held: HeldRole) -> Self {
        let groups = held.groups.into_iter().map(|(id, name)| ProgramGroupView { id: id.to_string(), name });
        Self { role: held.role, direct: held.direct, groups: groups.collect() }
    }
}

impl From<ProjectMember> for ProgramMemberView {
    fn from(member: ProjectMember) -> Self {
        Self {
            id: member.id.to_string(),
            kind: if member.service { "service" } else { "person" }.into(),
            display_name: member.display_name,
            active: member.active,
            email: member.email,
            roles: member.roles.into_iter().map(Into::into).collect(),
        }
    }
}

pub(crate) fn rest() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(access))
}

/// Who holds roles in the project of a program's token – REST and GraphQL alike.
pub(crate) async fn members(
    state: &AppState,
    instance: &InstanceInfo,
    token: Option<&str>,
    page: &Page,
) -> Answer<Paged<ProjectMember>> {
    let unauthenticated = || Failure {
        bearer: true,
        ..Failure::new(Code::Unauthenticated, "a token of a program's service account for its project")
    };
    let token = token.ok_or_else(unauthenticated)?;
    match state.oidc.program_access(instance, token, page).await {
        Ok(Some(members)) => Ok(members),
        Ok(None) => Err(Failure::new(
            Code::Forbidden,
            format!("the service account itself was not given the role {ACCESS_READ_ROLE} in its project"),
        )),
        Err(OidcError::InvalidGrant(_)) => Err(unauthenticated()),
        Err(error) => Err(error.into()),
    }
}

/// Who holds which role in the program's own project: the accounts of the service account's tenant, with their roles
/// and the groups they have them from. Needs a service account's token for the project, and the project role
/// `kernoid.access.read` given to the service account itself; with `kernoid.access.email`, people's addresses too.
#[utoipa::path(get, path = "/v1/program/access", tag = "programs", security(("bearer" = [])), params(PageParams),
    responses(
        (status = 200, body = List<ProgramMemberView>),
        (status = 400, body = Problem),
        (status = 401, description = "no valid token of a service account for a project", body = Problem),
        (status = 403, description = "the service account was not given the role", body = Problem),
))]
pub(crate) async fn access(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: axum::http::HeaderMap,
    PageQuery(page): PageQuery,
) -> Response {
    let token = crate::sessions::bearer(&headers);
    match members(&state, &instance, token.as_deref(), &page).await {
        Ok(members) => listed::<ProgramMemberView, _>(Ok::<_, Failure>(members)),
        Err(failure) => failure.into_response(),
    }
}
