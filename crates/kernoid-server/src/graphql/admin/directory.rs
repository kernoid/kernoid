// SPDX-License-Identifier: AGPL-3.0-or-later
//! Groups and roles in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_accounts::group::GroupUpdate;

use super::super::{error, paged};
use super::{address, admin, holder_error, principal, role, role_error, role_named, uuid, uuid_at};
use crate::admin::{
    AssignmentView, List,
    directory::{GroupView, RoleView},
};

#[derive(Debug, Default)]
pub struct DirectoryQuery;

#[Object]
impl DirectoryQuery {
    /// The tenant's groups (needs `directory.read`).
    async fn groups(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<GroupView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(identity.admin_groups(&admin, &page).await.map_err(error)?))
    }

    /// One group (needs `directory.read`).
    async fn group(&self, context: &Context<'_>, id: String) -> async_graphql::Result<GroupView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_group(&admin, uuid(&id, "the group")?).await.map_err(error)?.into())
    }

    /// The tenant's roles – built in and its own (needs `directory.read`).
    async fn roles(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<RoleView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_tenant_roles(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, RoleView::key))
    }

    /// One role of the tenant (needs `directory.read`).
    async fn role(&self, context: &Context<'_>, name: String) -> async_graphql::Result<RoleView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_tenant_role(&admin, &self::role(&name)?).await.map_err(error)?.into())
    }

    /// Who holds which role in the tenant (needs `directory.read`).
    async fn role_assignments(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<AssignmentView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_role_assignments(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, AssignmentView::key))
    }

    /// One role assignment: whether the account or group holds the role (needs `directory.read`).
    async fn role_assignment(
        &self,
        context: &Context<'_>,
        principal_kind: String,
        principal_id: String,
        role: String,
    ) -> async_graphql::Result<AssignmentView> {
        let (identity, admin) = admin(context).await?;
        let (principal, role) = (self::principal(&principal_kind, &principal_id)?, self::role(&role)?);
        Ok(identity.admin_role_assignment(&admin, principal, &role).await.map_err(error)?.into())
    }
}

#[derive(Debug, Default)]
pub struct DirectoryMutation;

#[Object]
impl DirectoryMutation {
    /// Creates a group (needs `groups.manage`).
    async fn add_group(&self, context: &Context<'_>, name: String) -> async_graphql::Result<GroupView> {
        let (identity, admin) = admin(context).await?;
        let group = identity.admin_add_group(&admin, &name).await.map_err(error)?;
        Ok(identity.admin_group(&admin.reading(), group).await.map_err(error)?.into())
    }

    /// Changes a group – all of it or nothing: its name, whether its members may send from its addresses, and its
    /// members, account ids that replace those before (needs `groups.manage`; to change the members of a group that
    /// holds roles, also every permission those give).
    async fn update_group(
        &self,
        context: &Context<'_>,
        id: String,
        name: Option<String>,
        members_send_as: Option<bool>,
        members: Option<Vec<String>>,
    ) -> async_graphql::Result<GroupView> {
        let (identity, admin) = admin(context).await?;
        let members = members.map(|list| {
            let member = |(n, member): (usize, &String)| uuid_at(member, "the account", &format!("members/{n}"));
            list.iter().enumerate().map(member).collect()
        });
        let change = GroupUpdate { name, members_send_as, members: members.transpose()?, ..GroupUpdate::default() };
        let group = uuid(&id, "the group")?;
        let updated = identity.admin_update_group(&admin, group, &change).await;
        updated.map_err(|failure| error(failure.positioned("members", change.members.iter().flatten())))?;
        Ok(identity.admin_group(&admin.reading(), group).await.map_err(error)?.into())
    }

    /// Removes a group; refused while it holds roles.
    async fn remove_group(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_remove_group(&admin, uuid(&id, "the group")?).await.map_err(error)?;
        Ok(true)
    }

    /// Adds an account to a group; for a group holding roles also the permission to assign them.
    async fn add_group_member(
        &self,
        context: &Context<'_>,
        group: String,
        account: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (group, account) = (uuid(&group, "the group")?, uuid_at(&account, "the account", "account")?);
        identity.admin_add_group_member(&admin, group, account).await.map_err(error)?;
        Ok(true)
    }

    /// Takes an account out of a group.
    async fn remove_group_member(
        &self,
        context: &Context<'_>,
        group: String,
        account: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (group, account) = (uuid(&group, "the group")?, uuid_at(&account, "the account", "account")?);
        identity.admin_remove_group_member(&admin, group, account).await.map_err(error)?;
        Ok(true)
    }

    /// Gives a group an address on a verified domain of the tenant; mail to it goes to every member.
    async fn add_group_address(
        &self,
        context: &Context<'_>,
        group: String,
        address: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (group, address) = (uuid(&group, "the group")?, self::address(&address)?);
        identity.admin_add_group_address(&admin, group, &address).await.map_err(error)?;
        Ok(true)
    }

    /// Removes a group's address.
    async fn remove_group_address(
        &self,
        context: &Context<'_>,
        group: String,
        address: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (group, address) = (uuid(&group, "the group")?, self::address(&address)?);
        identity.admin_remove_group_address(&admin, group, &address).await.map_err(error)?;
        Ok(true)
    }

    /// Defines a role of the tenant's own, or changes its permissions (needs `roles.manage`).
    async fn define_role(
        &self,
        context: &Context<'_>,
        name: String,
        permissions: Vec<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let permissions = crate::admin::directory::permissions(&permissions).map_err(error)?;
        identity.admin_define_role(&admin, &role_named(&name)?, &permissions).await.map_err(role_error)?;
        Ok(true)
    }

    /// Deletes a role of the tenant's own that nobody holds.
    async fn delete_role(&self, context: &Context<'_>, name: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_delete_role(&admin, &role_named(&name)?).await.map_err(role_error)?;
        Ok(true)
    }

    /// Assigns a role to an account or group of the tenant (needs `roles.manage`).
    async fn grant_role(
        &self,
        context: &Context<'_>,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let principal = self::principal(&principal_kind, &principal_id)?;
        identity.admin_grant_role(&admin, principal, &self::role(&role)?).await.map_err(holder_error)?;
        Ok(true)
    }

    /// Takes a role back; the tenant's last `tenant_admin` assignment cannot be revoked.
    async fn revoke_role(
        &self,
        context: &Context<'_>,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let principal = self::principal(&principal_kind, &principal_id)?;
        identity.admin_revoke_role(&admin, principal, &self::role(&role)?).await.map_err(holder_error)?;
        Ok(true)
    }
}
