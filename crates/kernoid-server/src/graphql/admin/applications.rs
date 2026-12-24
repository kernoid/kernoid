// SPDX-License-Identifier: AGPL-3.0-or-later
//! Applications in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_passport::{
    Oidc,
    application::{ApplicationUpdate, NewApplication},
};

use super::super::{oidc_error, paged};
use super::{admin, uuid, uuid_at};
use crate::{
    admin::{
        List,
        applications::{ApplicationCreated, ApplicationView, OptionsView, kind, register, secret},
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
}

#[derive(Debug, Default)]
pub struct ApplicationsMutation;

#[Object]
impl ApplicationsMutation {
    /// Registers an application in a project (needs `applications.manage`). `secret` is the caller's own for a
    /// confidential application, 32 to 256 visible ASCII characters that look random; without it kernoid makes one.
    #[allow(clippy::too_many_arguments, reason = "each argument is a field of the GraphQL mutation")]
    async fn add_application(
        &self,
        context: &Context<'_>,
        project: String,
        name: String,
        kind: String,
        redirect_uris: Vec<String>,
        #[graphql(default)] post_logout_redirect_uris: Vec<String>,
        #[graphql(name = "secret")] chosen: Option<String>,
    ) -> async_graphql::Result<ApplicationCreated> {
        let (_, admin) = admin(context).await?;
        let new = NewApplication {
            project: uuid_at(&project, "the project", "project")?,
            name,
            kind: self::kind(&kind).map_err(oidc_error)?,
            redirect_uris,
            post_logout_redirect_uris,
            secret: secret(chosen.as_deref()).map_err(oidc_error)?,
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
