// SPDX-License-Identifier: AGPL-3.0-or-later
//! The instance in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_accounts::{InstanceUpdate, TenantUpdate};
use kernoid_passport::Oidc;

use super::super::{error, oidc_error, paged, state};
use super::{admin, domain, holder_error, principal, role, uuid};
#[cfg(feature = "saml")]
use crate::admin::instance::{SamlKeyView, new_saml_key};
use crate::admin::{
    AssignmentView, List,
    instance::{InstanceDetails, InstanceRoleView, SigningKeyView, TenantSummary, new_signing_key},
};

#[derive(Debug, Default)]
pub struct InstanceQuery;

#[Object]
impl InstanceQuery {
    /// The instance with all its domains (needs `instance.read`).
    async fn instance_details(&self, context: &Context<'_>) -> async_graphql::Result<InstanceDetails> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_instance(&admin).await.map_err(error)?.into())
    }

    /// The instance's tenants (needs `instance.read`).
    async fn tenants(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<TenantSummary>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(identity.admin_tenants(&admin, &page).await.map_err(error)?))
    }

    /// One tenant of the instance (needs `instance.read`).
    async fn instance_tenant(&self, context: &Context<'_>, id: String) -> async_graphql::Result<TenantSummary> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_instance_tenant(&admin, uuid(&id, "the tenant")?).await.map_err(error)?.into())
    }

    /// The instance roles (needs `instance.read`).
    async fn instance_roles(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<InstanceRoleView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_instance_roles(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, InstanceRoleView::key))
    }

    /// One instance role (needs `instance.read`).
    async fn instance_role(&self, context: &Context<'_>, name: String) -> async_graphql::Result<InstanceRoleView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_instance_role(&admin, &role(&name)?).await.map_err(error)?.into())
    }

    /// Who holds which instance role (needs `instance.read`).
    async fn instance_role_assignments(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<AssignmentView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_instance_role_assignments(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, AssignmentView::key))
    }

    /// One instance role assignment: whether the account or group holds the role (needs `instance.read`).
    async fn instance_role_assignment(
        &self,
        context: &Context<'_>,
        principal_kind: String,
        principal_id: String,
        role: String,
    ) -> async_graphql::Result<AssignmentView> {
        let (identity, admin) = admin(context).await?;
        let (principal, role) = (self::principal(&principal_kind, &principal_id)?, self::role(&role)?);
        Ok(identity.admin_instance_role_assignment(&admin, principal, &role).await.map_err(error)?.into())
    }

    /// The instance's signing keys (needs `instance.read`).
    async fn signing_keys(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<SigningKeyView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = context.data::<Oidc>()?.admin_signing_keys(&admin).await.map_err(oidc_error)?;
        Ok(List::part(&page, list, |view: &SigningKeyView| view.kid.clone()))
    }

    #[cfg(feature = "saml")]
    /// kernoid's SAML keys of the instance (needs `instance.read`).
    async fn saml_keys(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<SamlKeyView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = context.data::<Oidc>()?.admin_saml_keys(&admin).await.map_err(oidc_error)?;
        Ok(List::part(&page, list, |view: &SamlKeyView| view.id.clone()))
    }
}

#[derive(Debug, Default)]
pub struct InstanceMutation;

#[Object]
impl InstanceMutation {
    /// Renames the instance (needs `instance.manage`).
    async fn rename_instance(&self, context: &Context<'_>, name: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let change = InstanceUpdate { name: Some(name), ..InstanceUpdate::default() };
        identity.admin_update_instance(&admin, &change).await.map_err(error)?;
        Ok(true)
    }

    /// Adds a host the instance answers under (needs `instance.manage`).
    async fn add_instance_domain(&self, context: &Context<'_>, domain: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_add_instance_domain(&admin, &self::domain(&domain)?).await.map_err(error)?;
        Ok(true)
    }

    /// Removes a host of the instance (needs `instance.manage`).
    async fn remove_instance_domain(&self, context: &Context<'_>, domain: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_remove_instance_domain(&admin, &self::domain(&domain)?).await.map_err(error)?;
        Ok(true)
    }

    /// Makes a domain the primary one (needs `instance.manage`).
    async fn set_primary_domain(&self, context: &Context<'_>, domain: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_set_primary_domain(&admin, &self::domain(&domain)?).await.map_err(error)?;
        Ok(true)
    }

    /// Sends logins to a login UI of the instance's own (an HTTPS URL), or back to kernoid's (`null`); needs
    /// `instance.manage`.
    async fn set_login_ui(&self, context: &Context<'_>, url: Option<String>) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_set_login_ui(&admin, url.as_deref()).await.map_err(error)?;
        Ok(true)
    }

    /// Creates a tenant (needs `tenants.manage`).
    async fn add_tenant(&self, context: &Context<'_>, name: String) -> async_graphql::Result<TenantSummary> {
        let (identity, admin) = admin(context).await?;
        let tenant = identity.admin_add_tenant(&admin, &name).await.map_err(error)?;
        Ok(identity.admin_instance_tenant(&admin.reading(), tenant).await.map_err(error)?.into())
    }

    /// Renames, deactivates or reactivates a tenant (needs `tenants.manage`).
    async fn update_tenant(
        &self,
        context: &Context<'_>,
        id: String,
        name: Option<String>,
        active: Option<bool>,
    ) -> async_graphql::Result<TenantSummary> {
        let (identity, admin) = admin(context).await?;
        let change = TenantUpdate { name, active, ..TenantUpdate::default() };
        let tenant = uuid(&id, "the tenant")?;
        identity.admin_update_tenant(&admin, tenant, &change).await.map_err(error)?;
        Ok(identity.admin_instance_tenant(&admin.reading(), tenant).await.map_err(error)?.into())
    }

    /// Deletes a deactivated tenant for good, with everything it owns (needs `tenants.manage` and every permission its
    /// accounts hold in the instance). One that holds active accounts, drives or projects is refused unless
    /// `withContent` says that they go too.
    async fn remove_tenant(
        &self,
        context: &Context<'_>,
        id: String,
        #[graphql(default)] with_content: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let tenant = uuid(&id, "the tenant")?;
        let privacy = crate::privacy::of(state(context)?)?;
        crate::removal::admin_remove_tenant(identity, privacy, &admin, tenant, with_content).await.map_err(error)?;
        Ok(true)
    }

    /// Defines an instance role of the instance's own, or changes its permissions – instance permissions apply at the
    /// instance, tenant permissions in every tenant (needs `instance_roles.manage`).
    async fn define_instance_role(
        &self,
        context: &Context<'_>,
        name: String,
        permissions: Vec<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let permissions = crate::admin::directory::permissions(&permissions).map_err(error)?;
        identity.admin_define_instance_role(&admin, &role(&name)?, &permissions).await.map_err(error)?;
        Ok(true)
    }

    /// Deletes an instance role of the instance's own that nobody holds.
    async fn delete_instance_role(&self, context: &Context<'_>, name: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_delete_instance_role(&admin, &role(&name)?).await.map_err(error)?;
        Ok(true)
    }

    /// Binds passkeys to another RP ID: a domain of the instance or a parent domain of one (needs
    /// `instance.manage`). Passkeys registered under the former RP ID stop working.
    async fn set_passkey_rp_id(&self, context: &Context<'_>, rp_id: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity
            .admin_set_passkey_rp_id(&admin, &crate::admin::tenant::domain_at(&rp_id, "rp_id").map_err(error)?)
            .await
            .map_err(error)?;
        Ok(true)
    }

    /// Assigns an instance role (needs `instance_roles.manage`).
    async fn grant_instance_role(
        &self,
        context: &Context<'_>,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let principal = self::principal(&principal_kind, &principal_id)?;
        identity.admin_grant_instance_role(&admin, principal, &self::role(&role)?).await.map_err(holder_error)?;
        Ok(true)
    }

    /// Takes an instance role back; the last `instance_admin` stays.
    async fn revoke_instance_role(
        &self,
        context: &Context<'_>,
        role: String,
        principal_kind: String,
        principal_id: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let principal = self::principal(&principal_kind, &principal_id)?;
        identity.admin_revoke_instance_role(&admin, principal, &self::role(&role)?).await.map_err(holder_error)?;
        Ok(true)
    }

    /// Creates a signing key, not in use yet (needs `instance.manage`).
    async fn add_signing_key(&self, context: &Context<'_>) -> async_graphql::Result<SigningKeyView> {
        let (_, admin) = admin(context).await?;
        new_signing_key(context.data()?, &admin).await.map_err(oidc_error)
    }

    /// Signs with a key from now on (needs `instance.manage`).
    async fn activate_signing_key(&self, context: &Context<'_>, kid: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        context.data::<Oidc>()?.admin_activate_signing_key(&admin, &kid).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Removes a key that does not sign (needs `instance.manage`).
    async fn remove_signing_key(&self, context: &Context<'_>, kid: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        context.data::<Oidc>()?.admin_remove_signing_key(&admin, &kid).await.map_err(oidc_error)?;
        Ok(true)
    }

    #[cfg(feature = "saml")]
    /// Starts a change of kernoid's SAML key (needs `instance.manage`): a new key, in the metadata at once and signing
    /// once activated; if a key waits already, that one.
    async fn add_saml_key(&self, context: &Context<'_>) -> async_graphql::Result<SamlKeyView> {
        let (_, admin) = admin(context).await?;
        new_saml_key(context.data()?, &admin).await.map_err(oidc_error)
    }

    #[cfg(feature = "saml")]
    /// Signs with the waiting SAML key from now on; the active one leaves the metadata (needs `instance.manage`).
    async fn activate_saml_key(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let key = uuid(&id, "the key")?;
        context.data::<Oidc>()?.admin_activate_saml_key(&admin, key).await.map_err(oidc_error)?;
        Ok(true)
    }
}
