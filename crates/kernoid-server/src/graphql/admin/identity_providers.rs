// SPDX-License-Identifier: AGPL-3.0-or-later
//! Identity providers and provisioning in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_passport::{Oidc, federation::IdpSettings};

use super::super::{error, instance, oidc_error, paged};
use super::{admin, uuid};
use crate::{
    AppState,
    admin::{
        List,
        identity_providers::{ProviderChange, ProviderView, SamlView, update, view},
        provisioning::{ScimTokenCreated, ScimTokenView, new_token},
    },
};

#[derive(Debug, Default)]
pub struct IdentityProvidersQuery;

#[Object]
impl IdentityProvidersQuery {
    /// The tenant's identity providers (needs `directory.read`).
    async fn identity_providers(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ProviderView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let (state, instance) = (context.data::<AppState>()?, instance(context)?);
        let list = state.oidc.admin_identity_providers(&admin).await.map_err(oidc_error)?;
        let views = list.into_iter().map(|info| view(state, &instance, info)).collect();
        Ok(List::part(&page, views, |view: &ProviderView| view.id.clone()))
    }

    /// One identity provider (needs `directory.read`).
    async fn identity_provider(&self, context: &Context<'_>, id: String) -> async_graphql::Result<ProviderView> {
        let (_, admin) = admin(context).await?;
        let state = context.data::<AppState>()?;
        let idp = uuid(&id, "the identity provider")?;
        let info = state.oidc.admin_identity_provider(&admin, idp).await.map_err(oidc_error)?;
        Ok(view(state, &instance(context)?, info))
    }

    /// The tenant's SCIM tokens (needs `directory.read`).
    async fn scim_tokens(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ScimTokenView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_scim_tokens(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, |view: &ScimTokenView| view.id.clone()))
    }
}

#[derive(Debug, Default)]
pub struct IdentityProvidersMutation;

#[Object]
impl IdentityProvidersMutation {
    /// Connects an identity provider (needs `identity_providers.manage`; with `instanceWide`, for every tenant of the
    /// instance, `instance.manage`). Register the `redirectUri` of the answer at the provider.
    #[allow(clippy::too_many_arguments, reason = "each argument is a field of the GraphQL mutation")]
    async fn add_identity_provider(
        &self,
        context: &Context<'_>,
        name: String,
        issuer: String,
        #[graphql(default)] client_id: String,
        client_secret: Option<String>,
        #[graphql(default)] scopes: Vec<String>,
        #[graphql(default)] domains: Vec<String>,
        #[graphql(default)] auto_create: bool,
        #[graphql(default)] auto_link: bool,
        #[graphql(default)] sync_profile: bool,
        #[graphql(default)] register: bool,
        #[graphql(default)] instance_wide: bool,
        saml: Option<SamlView>,
    ) -> async_graphql::Result<ProviderView> {
        let (_, admin) = admin(context).await?;
        let settings = IdpSettings {
            name,
            issuer,
            client_id,
            scopes,
            domains,
            auto_create,
            auto_link,
            sync_profile,
            register,
            saml: saml.map(TryInto::try_into).transpose().map_err(oidc_error)?,
        };
        let state = context.data::<AppState>()?;
        let idp = state
            .oidc
            .admin_add_identity_provider(&admin, &settings, client_secret.as_deref(), instance_wide)
            .await
            .map_err(oidc_error)?;
        let info = state.oidc.admin_identity_provider(&admin.reading(), idp).await.map_err(oidc_error)?;
        Ok(view(state, &instance(context)?, info))
    }

    /// Changes an identity provider – all of it or nothing (needs `identity_providers.manage` and every permission the
    /// accounts linked to it hold).
    #[allow(clippy::too_many_arguments, reason = "each argument is a field of the GraphQL mutation")]
    async fn update_identity_provider(
        &self,
        context: &Context<'_>,
        id: String,
        name: Option<String>,
        issuer: Option<String>,
        client_id: Option<String>,
        scopes: Option<Vec<String>>,
        domains: Option<Vec<String>>,
        auto_create: Option<bool>,
        auto_link: Option<bool>,
        sync_profile: Option<bool>,
        register: Option<bool>,
        active: Option<bool>,
        saml: Option<SamlView>,
    ) -> async_graphql::Result<ProviderView> {
        let (_, admin) = admin(context).await?;
        let change = ProviderChange {
            name,
            issuer,
            client_id,
            scopes,
            domains,
            auto_create,
            auto_link,
            sync_profile,
            register,
            active,
            saml,
        };
        let idp = uuid(&id, "the identity provider")?;
        let state = context.data::<AppState>()?;
        update(state, &admin, idp, change).await.map_err(oidc_error)?;
        let info = state.oidc.admin_identity_provider(&admin.reading(), idp).await.map_err(oidc_error)?;
        Ok(view(state, &instance(context)?, info))
    }

    /// Sets the client secret, or removes it with null (needs `identity_providers.manage`).
    async fn set_identity_provider_secret(
        &self,
        context: &Context<'_>,
        id: String,
        client_secret: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let idp = uuid(&id, "the identity provider")?;
        let oidc = context.data::<Oidc>()?;
        oidc.admin_set_identity_provider_secret(&admin, idp, client_secret.as_deref()).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Disconnects a provider no account is linked to.
    async fn remove_identity_provider(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let oidc = context.data::<Oidc>()?;
        oidc.admin_remove_identity_provider(&admin, uuid(&id, "the identity provider")?).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Whether kernoid reaches the provider as configured.
    async fn check_identity_provider(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let oidc = context.data::<Oidc>()?;
        oidc.admin_check_identity_provider(&admin, uuid(&id, "the identity provider")?).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// A new SCIM token for the tenant's directory (needs `provisioning.manage` and what the token may do:
    /// `directory.read`, `accounts.manage`, `groups.manage`).
    async fn add_scim_token(&self, context: &Context<'_>, name: String) -> async_graphql::Result<ScimTokenCreated> {
        let (_, admin) = admin(context).await?;
        Ok(new_token(context.data()?, &instance(context)?, &admin, &name).await?)
    }

    /// Removes a SCIM token (needs `provisioning.manage`).
    async fn remove_scim_token(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_remove_scim_token(&admin, uuid(&id, "the SCIM token")?).await.map_err(error)?;
        Ok(true)
    }
}
