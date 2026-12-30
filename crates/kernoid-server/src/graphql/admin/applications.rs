// SPDX-License-Identifier: AGPL-3.0-or-later
//! Applications in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_passport::{
    Oidc,
    application::{ApplicationUpdate, NewApplication},
};

#[cfg(feature = "saml")]
use crate::admin::{
    instance::SamlKeyView,
    saml_applications::{SamlIdpView, load_idp, new_idp_key},
};

use super::super::{oidc_error, paged};
use super::{admin, uuid, uuid_at};
use crate::{
    admin::{
        List,
        applications::{ApplicationCreated, ApplicationView, OptionsView, kind, register, secret},
        saml_applications::SamlAppView,
    },
    idempotency::once,
};

#[derive(Debug, Default)]
pub struct ApplicationsQuery;

#[Object]
impl ApplicationsQuery {
    /// The tenant's applications (needs `directory.read`).
    async fn applications(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ApplicationView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(context.data::<Oidc>()?.admin_applications(&admin, &page).await.map_err(oidc_error)?))
    }

    /// One application (needs `directory.read`).
    async fn application(&self, context: &Context<'_>, id: String) -> async_graphql::Result<ApplicationView> {
        let (_, admin) = admin(context).await?;
        let oidc = context.data::<Oidc>()?;
        Ok(oidc.admin_application(&admin, uuid(&id, "the application")?).await.map_err(oidc_error)?.into())
    }

    #[cfg(feature = "saml")]
    /// The tenant as a SAML identity provider: its addresses and metadata, to give to services (needs `directory.read`).
    async fn saml_idp(&self, context: &Context<'_>) -> async_graphql::Result<SamlIdpView> {
        let (_, admin) = admin(context).await?;
        load_idp(context.data()?, &admin).await.map_err(oidc_error)
    }

    #[cfg(feature = "saml")]
    /// The tenant's keys as a SAML identity provider (needs `directory.read`).
    async fn saml_idp_keys(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<SamlKeyView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = context.data::<Oidc>()?.admin_saml_idp_keys(&admin).await.map_err(oidc_error)?;
        Ok(List::part(&page, list, |view: &SamlKeyView| view.id.clone()))
    }

    #[cfg(feature = "saml")]
    /// Reads a service's metadata into settings for an application; nothing is kept (needs `applications.manage`).
    async fn read_saml_metadata(&self, context: &Context<'_>, metadata: String) -> async_graphql::Result<SamlAppView> {
        let (_, admin) = admin(context).await?;
        let read = context.data::<Oidc>()?.admin_read_saml_metadata(&admin, metadata).await;
        Ok(read.map_err(oidc_error)?.into())
    }
}

#[derive(Debug, Default)]
pub struct ApplicationsMutation;

#[Object]
impl ApplicationsMutation {
    #[cfg(feature = "saml")]
    /// Starts a change of the tenant's SAML key (needs `applications.manage`): a new key, in the metadata at once and
    /// signing once activated. If a key waits already, that one.
    async fn add_saml_idp_key(&self, context: &Context<'_>) -> async_graphql::Result<SamlKeyView> {
        let (_, admin) = admin(context).await?;
        new_idp_key(context.data()?, &admin).await.map_err(oidc_error)
    }

    #[cfg(feature = "saml")]
    /// Signs with the tenant's waiting SAML key from now on (needs `applications.manage`).
    async fn activate_saml_idp_key(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let key = uuid(&id, "the key")?;
        context.data::<Oidc>()?.admin_activate_saml_idp_key(&admin, key).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Registers an application in a project (needs `applications.manage`). `secret` is the caller's own for a
    /// confidential application, 32 to 256 visible ASCII characters that look random; without it kernoid makes one.
    /// `saml` are the settings of an application of kind `saml`, which has neither a secret nor redirect URIs.
    #[allow(clippy::too_many_arguments, reason = "each argument is a field of the GraphQL mutation")]
    async fn add_application(
        &self,
        context: &Context<'_>,
        project: String,
        name: String,
        kind: String,
        #[graphql(default)] redirect_uris: Vec<String>,
        #[graphql(default)] post_logout_redirect_uris: Vec<String>,
        #[graphql(name = "secret")] chosen: Option<String>,
        saml: Option<SamlAppView>,
    ) -> async_graphql::Result<ApplicationCreated> {
        let (_, admin) = admin(context).await?;
        let new = NewApplication {
            project: uuid_at(&project, "the project", "project")?,
            name,
            kind: self::kind(&kind).map_err(oidc_error)?,
            redirect_uris,
            post_logout_redirect_uris,
            secret: secret(chosen.as_deref()).map_err(oidc_error)?,
            saml: saml.map(TryInto::try_into).transpose().map_err(oidc_error)?,
        };
        Ok(register(context.data()?, &admin, &new).await?.1)
    }

    /// Changes an application – all of it or nothing (needs `applications.manage`).
    #[allow(clippy::too_many_arguments, reason = "each argument is a field of the GraphQL mutation")]
    async fn update_application(
        &self,
        context: &Context<'_>,
        id: String,
        name: Option<String>,
        project: Option<String>,
        redirect_uris: Option<Vec<String>>,
        post_logout_redirect_uris: Option<Vec<String>>,
        active: Option<bool>,
        mfa_required: Option<bool>,
        options: Option<OptionsView>,
        saml: Option<SamlAppView>,
    ) -> async_graphql::Result<ApplicationView> {
        let (_, admin) = admin(context).await?;
        let change = ApplicationUpdate {
            name,
            project: project.as_deref().map(|project| uuid_at(project, "the project", "project")).transpose()?,
            redirect_uris,
            post_logout_redirect_uris,
            mfa_required,
            active,
            options: options.as_ref().map(OptionsView::options).transpose().map_err(oidc_error)?,
            saml: saml.map(TryInto::try_into).transpose().map_err(oidc_error)?,
        };
        let oidc = context.data::<Oidc>()?;
        let application = uuid(&id, "the application")?;
        oidc.admin_update_application(&admin, application, &change).await.map_err(oidc_error)?;
        Ok(oidc.admin_application(&admin.reading(), application).await.map_err(oidc_error)?.into())
    }

    /// Sets whether logins to one application need a second factor (needs `applications.manage`).
    async fn set_application_policy(
        &self,
        context: &Context<'_>,
        id: String,
        mfa_required: bool,
    ) -> async_graphql::Result<ApplicationView> {
        let (_, admin) = admin(context).await?;
        let change = ApplicationUpdate { mfa_required: Some(mfa_required), ..ApplicationUpdate::default() };
        let oidc = context.data::<Oidc>()?;
        let application = uuid(&id, "the application")?;
        oidc.admin_update_application(&admin, application, &change).await.map_err(oidc_error)?;
        Ok(oidc.admin_application(&admin.reading(), application).await.map_err(oidc_error)?.into())
    }

    /// Replaces an application's options (needs `applications.manage`).
    async fn set_application_options(
        &self,
        context: &Context<'_>,
        id: String,
        options: OptionsView,
    ) -> async_graphql::Result<ApplicationView> {
        let (_, admin) = admin(context).await?;
        let options = Some(options.options().map_err(oidc_error)?);
        let change = ApplicationUpdate { options, ..ApplicationUpdate::default() };
        let oidc = context.data::<Oidc>()?;
        let application = uuid(&id, "the application")?;
        oidc.admin_update_application(&admin, application, &change).await.map_err(oidc_error)?;
        Ok(oidc.admin_application(&admin.reading(), application).await.map_err(oidc_error)?.into())
    }

    /// Replaces the secret of a confidential application by the caller's, or without one by one kernoid makes: that one
    /// is returned, shown this once (needs `applications.manage`).
    async fn new_client_secret(
        &self,
        context: &Context<'_>,
        id: String,
        #[graphql(name = "secret")] chosen: Option<String>,
    ) -> async_graphql::Result<Option<String>> {
        let (_, admin) = admin(context).await?;
        let chosen = secret(chosen.as_deref()).map_err(oidc_error)?;
        let application = uuid(&id, "the application")?;
        let oidc = context.data::<Oidc>()?;
        let made = oidc.admin_new_client_secret(&admin, application, chosen.as_ref()).await.map_err(oidc_error)?;
        Ok(made.map(once))
    }

    /// Removes an application with its secret; the tokens, consents and logins it has end at once (needs
    /// `applications.manage`).
    async fn remove_application(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let application = uuid(&id, "the application")?;
        context.data::<Oidc>()?.admin_remove_application(&admin, application).await.map_err(oidc_error)?;
        Ok(true)
    }
}
