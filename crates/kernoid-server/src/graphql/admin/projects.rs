// SPDX-License-Identifier: AGPL-3.0-or-later
//! Projects, their roles and grants in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_accounts::project::ProjectUpdate;

use super::super::{error, paged};
use super::{admin, holder_error, principal, uuid, uuid_at};
use crate::admin::{
    List,
    projects::{AuthorizationView, GrantView, ProjectRoleView, ProjectView},
};

#[derive(Debug, Default)]
pub struct ProjectsQuery;

#[Object]
impl ProjectsQuery {
    /// The tenant's projects (needs `directory.read`).
    async fn projects(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ProjectView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(identity.admin_projects(&admin, &page).await.map_err(error)?))
    }

    /// One project (needs `directory.read`).
    async fn project(&self, context: &Context<'_>, id: String) -> async_graphql::Result<ProjectView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_project(&admin, uuid(&id, "the project")?).await.map_err(error)?.into())
    }

    /// One role of a project (needs `directory.read`).
    async fn project_role(
        &self,
        context: &Context<'_>,
        project: String,
        key: String,
    ) -> async_graphql::Result<ProjectRoleView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_project_role(&admin, uuid(&project, "the project")?, &key).await.map_err(error)?.into())
    }

    /// One authorization: whether the account or group holds the role of the project (needs `directory.read`).
    async fn project_authorization(
        &self,
        context: &Context<'_>,
        project: String,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<AuthorizationView> {
        let (identity, admin) = admin(context).await?;
        let (project, principal) = (uuid(&project, "the project")?, self::principal(&principal_kind, &principal_id)?);
        Ok(identity.admin_project_authorization(&admin, project, principal, &role).await.map_err(error)?.into())
    }

    /// One grant of a project, to the tenant with this id (needs `directory.read`).
    async fn project_grant(
        &self,
        context: &Context<'_>,
        project: String,
        tenant: String,
    ) -> async_graphql::Result<GrantView> {
        let (identity, admin) = admin(context).await?;
        let (project, tenant) = (uuid(&project, "the project")?, uuid_at(&tenant, "the tenant", "tenant")?);
        Ok(identity.admin_project_grant(&admin, project, tenant).await.map_err(error)?.into())
    }

    /// Who holds which role of a project – for a granted project only the tenant's own (needs `directory.read`).
    async fn project_authorizations(
        &self,
        context: &Context<'_>,
        project: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<AuthorizationView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list =
            identity.admin_project_authorizations(&admin, uuid(&project, "the project")?).await.map_err(error)?;
        Ok(List::part(&page, list, AuthorizationView::key))
    }

    /// The tenants a project is granted to (needs `directory.read`).
    async fn project_grants(
        &self,
        context: &Context<'_>,
        project: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<GrantView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_project_grants(&admin, uuid(&project, "the project")?).await.map_err(error)?;
        Ok(List::part(&page, list, GrantView::key))
    }

    /// The projects other tenants have granted to this one (needs `directory.read`).
    async fn granted_projects(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<GrantView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_granted_projects(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, GrantView::key))
    }
}

#[derive(Debug, Default)]
pub struct ProjectsMutation;

#[Object]
impl ProjectsMutation {
    /// Creates a project (needs `projects.manage`).
    async fn add_project(&self, context: &Context<'_>, name: String) -> async_graphql::Result<ProjectView> {
        let (identity, admin) = admin(context).await?;
        let project = identity.admin_add_project(&admin, &name).await.map_err(error)?;
        Ok(identity.admin_project(&admin.reading(), project).await.map_err(error)?.into())
    }

    /// Changes a project's name or settings – all of it or nothing (needs `projects.manage`).
    async fn update_project(
        &self,
        context: &Context<'_>,
        id: String,
        name: Option<String>,
        role_assertion: Option<bool>,
        role_check: Option<bool>,
    ) -> async_graphql::Result<ProjectView> {
        let (identity, admin) = admin(context).await?;
        let project = uuid(&id, "the project")?;
        let change = ProjectUpdate { name, role_assertion, role_check };
        identity.admin_update_project(&admin, project, &change).await.map_err(error)?;
        Ok(identity.admin_project(&admin.reading(), project).await.map_err(error)?.into())
    }

    /// Removes a project without applications and authorizations.
    async fn remove_project(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_remove_project(&admin, uuid(&id, "the project")?).await.map_err(error)?;
        Ok(true)
    }

    /// Adds a role to a project, or changes its display name and group (needs `projects.manage`).
    async fn set_project_role(
        &self,
        context: &Context<'_>,
        project: String,
        key: String,
        display_name: String,
        group: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let project = uuid(&project, "the project")?;
        identity.admin_set_project_role(&admin, project, &key, &display_name, group.as_deref()).await.map_err(error)?;
        Ok(true)
    }

    /// Removes a role of a project, and whoever holds it loses it.
    async fn remove_project_role(
        &self,
        context: &Context<'_>,
        project: String,
        key: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_remove_project_role(&admin, uuid(&project, "the project")?, &key).await.map_err(error)?;
        Ok(true)
    }

    /// Gives an account or group a role of a project (needs `authorizations.manage`).
    async fn grant_project_role(
        &self,
        context: &Context<'_>,
        project: String,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (project, principal) = (uuid(&project, "the project")?, self::principal(&principal_kind, &principal_id)?);
        identity.admin_grant_project_role(&admin, project, principal, &role).await.map_err(holder_error)?;
        Ok(true)
    }

    /// Takes a project role back (needs `authorizations.manage`).
    async fn revoke_project_role(
        &self,
        context: &Context<'_>,
        project: String,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (project, principal) = (uuid(&project, "the project")?, self::principal(&principal_kind, &principal_id)?);
        identity.admin_revoke_project_role(&admin, project, principal, &role).await.map_err(holder_error)?;
        Ok(true)
    }

    /// Grants a project to another tenant – by id or verified mail domain – with some of its roles (needs
    /// `projects.manage`).
    async fn grant_project(
        &self,
        context: &Context<'_>,
        project: String,
        tenant: String,
        roles: Vec<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let project = uuid(&project, "the project")?;
        let grantee = identity.admin_find_tenant(&admin, &tenant).await.map_err(error)?;
        let granted = identity.admin_grant_project(&admin, project, grantee, &roles.iter().cloned().collect()).await;
        granted.map_err(|failure| error(failure.positioned("roles", &roles)))?;
        Ok(true)
    }

    /// Takes a grant back, once that tenant holds none of the project's roles.
    async fn revoke_project_grant(
        &self,
        context: &Context<'_>,
        project: String,
        tenant: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let project = uuid(&project, "the project")?;
        let grantee = identity.admin_find_tenant(&admin, &tenant).await.map_err(error)?;
        identity.admin_revoke_project_grant(&admin, project, grantee).await.map_err(error)?;
        Ok(true)
    }
}
