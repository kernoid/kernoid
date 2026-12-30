// SPDX-License-Identifier: AGPL-3.0-or-later
//! Connected services (KPR 0023, 9), as the REST routes in `crate::admin::scim_targets` have them.

use async_graphql::{Context, Object};
use uuid::Uuid;

use super::{admin, uuid};
use crate::{
    AppState,
    admin::{
        List,
        scim_targets::{
            self, NewScimTarget, ScimTargetAssignmentView, ScimTargetChange, ScimTargetObjectView,
            ScimTargetPreviewView, ScimTargetView,
        },
    },
    errors::Failure,
    graphql::paged,
};

fn target(id: &str) -> async_graphql::Result<Uuid> {
    uuid(id, "the connected service")
}

fn failed(error: impl Into<Failure>) -> async_graphql::Error {
    error.into().into()
}

#[derive(Debug, Default)]
pub struct ScimTargetsQuery;

#[Object]
impl ScimTargetsQuery {
    /// The tenant's connected services: where kernoid keeps its people and groups over SCIM 2.0 (needs
    /// `provisioning.manage`).
    async fn scim_targets(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ScimTargetView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = scim_targets::all(context.data()?, &admin).await?;
        Ok(List::part(&page, list, |view: &ScimTargetView| view.id.clone()))
    }

    /// One connected service (needs `provisioning.manage`).
    async fn scim_target(&self, context: &Context<'_>, id: String) -> async_graphql::Result<ScimTargetView> {
        let (_, admin) = admin(context).await?;
        Ok(scim_targets::one(context.data()?, &admin, target(&id)?).await?)
    }

    /// The accounts and groups named for a connected service (needs `provisioning.manage`).
    async fn scim_target_assignments(
        &self,
        context: &Context<'_>,
        id: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ScimTargetAssignmentView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = scim_targets::assigned(context.data()?, &admin, target(&id)?).await?;
        Ok(List::part(&page, list, ScimTargetAssignmentView::key))
    }

    /// The accounts and groups kernoid keeps at a connected service, and how each fares; `state`: only `waiting`,
    /// `synced`, `failed` or `conflict` ones (needs `provisioning.manage`).
    async fn scim_target_objects(
        &self,
        context: &Context<'_>,
        id: String,
        state: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ScimTargetObjectView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(scim_targets::there(context.data()?, &admin, target(&id)?, state.as_deref(), &page).await?)
    }

    /// The last preview of a connected service (needs `provisioning.manage`).
    async fn scim_target_preview(
        &self,
        context: &Context<'_>,
        id: String,
    ) -> async_graphql::Result<ScimTargetPreviewView> {
        let (_, admin) = admin(context).await?;
        Ok(scim_targets::last_preview(context.data()?, &admin, target(&id)?).await?)
    }
}

#[derive(Debug, Default)]
pub struct ScimTargetsMutation;

#[Object]
impl ScimTargetsMutation {
    /// Connects a service as a draft (needs `provisioning.manage`). Nothing is sent before it is switched on.
    async fn add_scim_target(
        &self,
        context: &Context<'_>,
        target: NewScimTarget,
    ) -> async_graphql::Result<ScimTargetView> {
        let (_, admin) = admin(context).await?;
        Ok(scim_targets::make(context.data()?, &admin, target).await.map_err(|failure| failure.within("target"))?)
    }

    /// Changes a connected service; another address needs the secret with it, and switches it off (needs
    /// `provisioning.manage`).
    async fn update_scim_target(
        &self,
        context: &Context<'_>,
        id: String,
        change: ScimTargetChange,
    ) -> async_graphql::Result<ScimTargetView> {
        let (_, admin) = admin(context).await?;
        let set = scim_targets::set(context.data()?, &admin, target(&id)?, change).await;
        Ok(set.map_err(|failure| failure.within("change"))?)
    }

    /// Forgets a connected service; the accounts there stay as they are (needs `provisioning.manage`).
    async fn remove_scim_target(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        state.oidc.admin_remove_scim_target(&admin, target(&id)?).await.map_err(failed)?;
        Ok(true)
    }

    /// Switches a connected service on – after a preview of its present settings, no older than a day – or off (needs
    /// `provisioning.manage`).
    async fn set_scim_target_active(
        &self,
        context: &Context<'_>,
        id: String,
        active: bool,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        state.oidc.admin_switch_scim_target(&admin, target(&id)?, active).await.map_err(failed)?;
        Ok(true)
    }

    /// Names an account, or the members of a group, for a connected service; `asGroup`: the group itself, too (needs
    /// `provisioning.manage`).
    async fn assign_scim_target(
        &self,
        context: &Context<'_>,
        id: String,
        principal_kind: String,
        principal_id: String,
        #[graphql(default)] as_group: bool,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        let principal = super::principal(&principal_kind, &principal_id)?;
        state.oidc.admin_assign_scim_target(&admin, target(&id)?, principal, as_group).await.map_err(failed)?;
        Ok(true)
    }

    /// Takes an account or a group from a connected service (needs `provisioning.manage`).
    async fn unassign_scim_target(
        &self,
        context: &Context<'_>,
        id: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        let principal = super::principal(&principal_kind, &principal_id)?;
        state.oidc.admin_unassign_scim_target(&admin, target(&id)?, principal).await.map_err(failed)?;
        Ok(true)
    }

    /// Has kernoid find out what switching a connected service on would do, by reading alone (needs
    /// `provisioning.manage`).
    async fn preview_scim_target(
        &self,
        context: &Context<'_>,
        id: String,
    ) -> async_graphql::Result<ScimTargetPreviewView> {
        let (_, admin) = admin(context).await?;
        Ok(scim_targets::ask_preview(context.data()?, &admin, target(&id)?).await?)
    }

    /// Compares a connected service that is on with what should be there now, and tries again what failed (needs
    /// `provisioning.manage`).
    async fn reconcile_scim_target(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        state.oidc.admin_reconcile_scim_target(&admin, target(&id)?).await.map_err(failed)?;
        Ok(true)
    }

    /// Lets a connected service that is held remove up to `accounts` accounts that no longer belong there (needs
    /// `provisioning.manage`).
    async fn confirm_scim_target_removals(
        &self,
        context: &Context<'_>,
        id: String,
        accounts: u32,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        state.oidc.admin_confirm_scim_removals(&admin, target(&id)?, accounts).await.map_err(failed)?;
        Ok(true)
    }
}
