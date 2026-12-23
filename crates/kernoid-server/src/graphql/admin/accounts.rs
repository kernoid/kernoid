// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts and service accounts in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_accounts::{Identity, account::AccountUpdate, role::Admin};
use kernoid_passport::Oidc;

use super::super::{DateTime, error, instance, oidc_error, paged, state};
use super::{address, admin, uuid, uuid_at};
use crate::{
    admin::{
        List,
        accounts::{AccountDetails, AddressView, SessionSummaryView},
        identity_providers::LinkView,
        service_accounts::{NewServiceSecret, ServiceAccountView, ServiceSecretCreated, ServiceSecretView, new_secret},
    },
    consents::ConsentView,
};

async fn remove(
    context: &Context<'_>,
    identity: &Identity,
    admin: &Admin,
    account: uuid::Uuid,
    service: bool,
) -> async_graphql::Result<bool> {
    let privacy = crate::privacy::of(state(context)?)?;
    crate::removal::admin_remove_account(identity, privacy, admin, account, service).await.map_err(error)?;
    Ok(true)
}

#[derive(Debug, Default)]
pub struct AccountsQuery;

#[Object]
impl AccountsQuery {
    /// The tenant's accounts (needs `directory.read`).
    async fn accounts(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<AccountDetails>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(identity.admin_accounts(&admin, &page).await.map_err(error)?))
    }

    /// One account (needs `directory.read`).
    async fn account(&self, context: &Context<'_>, id: String) -> async_graphql::Result<AccountDetails> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_account(&admin, uuid(&id, "the account")?).await.map_err(error)?.into())
    }

    /// An account's addresses, the primary one first, then its aliases (needs `directory.read`).
    async fn account_addresses(
        &self,
        context: &Context<'_>,
        id: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<AddressView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_account_addresses(&admin, uuid(&id, "the account")?).await.map_err(error)?;
        Ok(List::part(&page, list, AddressView::key))
    }

    /// An account's valid sessions (needs `accounts.manage`).
    async fn account_sessions(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<SessionSummaryView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_account_sessions(&admin, uuid(&account, "the account")?).await.map_err(error)?;
        Ok(List::part(&page, list, |view: &SessionSummaryView| view.id.clone()))
    }

    /// The applications an account agreed to (needs `accounts.manage`).
    async fn account_consents(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ConsentView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = context
            .data::<Oidc>()?
            .admin_account_consents(&admin, uuid(&account, "the account")?)
            .await
            .map_err(oidc_error)?;
        Ok(List::part(&page, list, |view: &ConsentView| view.application.clone()))
    }

    /// The external identities linked to an account (needs `directory.read`).
    async fn account_links(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<LinkView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_account_links(&admin, uuid(&account, "the account")?).await.map_err(error)?;
        Ok(List::part(&page, list, LinkView::key))
    }

    /// The copy of an account's key in use for the tenant's recovery key, base64 – decrypted only with the recovery
    /// key's secret, which never reaches kernoid (needs `accounts.manage`).
    async fn account_recovery_copy(&self, context: &Context<'_>, id: String) -> async_graphql::Result<String> {
        let (identity, admin) = admin(context).await?;
        let (_, copy) = identity.admin_recovery_copy(&admin, uuid(&id, "the account")?).await.map_err(error)?;
        Ok(kernoid_codec::base64::STANDARD.encode(copy))
    }

    /// The tenant's service accounts (needs `directory.read`).
    async fn service_accounts(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ServiceAccountView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(identity.admin_service_accounts(&admin, &page).await.map_err(error)?))
    }

    /// One service account (needs `directory.read`).
    async fn service_account(&self, context: &Context<'_>, id: String) -> async_graphql::Result<ServiceAccountView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_service_account(&admin, uuid(&id, "the service account")?).await.map_err(error)?.into())
    }

    /// A service account's secrets (needs `accounts.manage`).
    async fn service_secrets(
        &self,
        context: &Context<'_>,
        id: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ServiceSecretView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_service_secrets(&admin, uuid(&id, "the service account")?).await.map_err(error)?;
        Ok(List::part(&page, list, |view: &ServiceSecretView| view.id.clone()))
    }
}

#[derive(Debug, Default)]
pub struct AccountsMutation;

#[Object]
impl AccountsMutation {
    /// Creates a service account (needs `accounts.manage`).
    async fn add_service_account(
        &self,
        context: &Context<'_>,
        name: String,
    ) -> async_graphql::Result<ServiceAccountView> {
        let (identity, admin) = admin(context).await?;
        let account = identity.admin_add_service(&admin, &name).await.map_err(error)?;
        Ok(identity.admin_service_account(&admin.reading(), account).await.map_err(error)?.into())
    }

    /// Adds a secret to a service account, at most five at a time (needs `accounts.manage`): one kernoid makes, or
    /// `secret` – `kss1.` and 32 random bytes in base64url –, which the answer does not show. The secret of an account
    /// with an instance role needs an `expiresAt`, at most a year ahead.
    async fn add_service_secret(
        &self,
        context: &Context<'_>,
        id: String,
        expires_at: Option<DateTime>,
        secret: Option<String>,
    ) -> async_graphql::Result<ServiceSecretCreated> {
        let (_, admin) = admin(context).await?;
        let account = uuid(&id, "the service account")?;
        let secret = secret.as_deref().map(Into::into);
        let new = NewServiceSecret { expires_at: expires_at.map(|at| at.0), secret };
        Ok(new_secret(context.data()?, &admin, account, new).await?)
    }

    /// Removes a secret of a service account (needs `accounts.manage`).
    async fn remove_service_secret(
        &self,
        context: &Context<'_>,
        id: String,
        secret: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity
            .admin_remove_service_secret(
                &admin,
                uuid(&id, "the service account")?,
                uuid_at(&secret, "the secret", "secret")?,
            )
            .await
            .map_err(error)?;
        Ok(true)
    }

    /// Creates an account (needs `accounts.manage`).
    async fn add_account(
        &self,
        context: &Context<'_>,
        address: String,
        display_name: String,
        password: Option<String>,
    ) -> async_graphql::Result<AccountDetails> {
        let (identity, admin) = admin(context).await?;
        let address = self::address(&address)?;
        let account =
            identity.admin_add_account(&admin, &address, &display_name, password.as_deref()).await.map_err(error)?;
        Ok(identity.admin_account(&admin.reading(), account).await.map_err(error)?.into())
    }

    /// Changes an account – all of it or nothing: display name, login name, active state, password (needs
    /// `accounts.manage`; for the last three also every permission the account holds).
    async fn update_account(
        &self,
        context: &Context<'_>,
        id: String,
        display_name: Option<String>,
        primary_address: Option<String>,
        active: Option<bool>,
        password: Option<String>,
    ) -> async_graphql::Result<AccountDetails> {
        let (identity, admin) = admin(context).await?;
        let primary_address = primary_address.as_deref().map(address).transpose()?;
        let change = AccountUpdate { display_name, primary_address, active, password, ..AccountUpdate::default() };
        let account = uuid(&id, "the account")?;
        identity.admin_update_account(&admin, account, &change).await.map_err(error)?;
        Ok(identity.admin_account(&admin.reading(), account).await.map_err(error)?.into())
    }

    /// Deletes a deactivated account for good; what it kept is erased right after (needs `accounts.manage` and every
    /// permission the account holds).
    async fn remove_account(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        remove(context, identity, &admin, uuid(&id, "the account")?, false).await
    }

    /// Deletes a deactivated service account for good, with its secrets and roles (needs `accounts.manage` and every
    /// permission it holds).
    async fn remove_service_account(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        remove(context, identity, &admin, uuid(&id, "the service account")?, true).await
    }

    /// Gives an account another address, an alias (needs `accounts.manage`).
    async fn add_alias(&self, context: &Context<'_>, account: String, address: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (account, address) = (uuid(&account, "the account")?, self::address(&address)?);
        identity.admin_add_alias(&admin, account, &address).await.map_err(error)?;
        Ok(true)
    }

    /// Removes an alias (needs `accounts.manage`).
    async fn remove_alias(
        &self,
        context: &Context<'_>,
        account: String,
        address: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (account, address) = (uuid(&account, "the account")?, self::address(&address)?);
        identity.admin_remove_alias(&admin, account, &address).await.map_err(error)?;
        Ok(true)
    }

    /// Sets an account's password and ends its sessions (needs `accounts.manage` and every permission it holds).
    async fn set_account_password(
        &self,
        context: &Context<'_>,
        account: String,
        password: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let change = AccountUpdate { password: Some(password), ..AccountUpdate::default() };
        identity.admin_update_account(&admin, uuid(&account, "the account")?, &change).await.map_err(error)?;
        Ok(true)
    }

    /// Sends the account a one-time link to set its password to its confirmed contact address (needs `accounts.manage`
    /// and every permission it holds).
    async fn send_password_link(&self, context: &Context<'_>, account: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let instance = instance(context)?;
        crate::password_link::issue(context.data()?, &instance, &admin, uuid(&account, "the account")?).await?;
        Ok(true)
    }

    /// Removes all second factors of an account (needs `accounts.manage` and every permission it holds).
    async fn reset_second_factors(&self, context: &Context<'_>, account: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_reset_second_factors(&admin, uuid(&account, "the account")?).await.map_err(error)?;
        Ok(true)
    }

    /// Ends a session of an account (needs `accounts.manage` and every permission it holds).
    async fn terminate_account_session(
        &self,
        context: &Context<'_>,
        account: String,
        session: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (account, session) = (uuid(&account, "the account")?, uuid_at(&session, "the session", "session")?);
        identity.admin_terminate_session(&admin, account, session).await.map_err(error)?;
        Ok(true)
    }

    /// Withdraws an account's consent to an application, and the application's tokens for it (needs
    /// `accounts.manage` and every permission the account holds).
    async fn revoke_consent(
        &self,
        context: &Context<'_>,
        account: String,
        application: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let oidc = context.data::<Oidc>()?;
        let (account, application) =
            (uuid(&account, "the account")?, uuid_at(&application, "the consent", "application")?);
        oidc.admin_revoke_consent(&admin, account, application).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Unlinks an external identity from an account (needs `accounts.manage`).
    async fn unlink_account(
        &self,
        context: &Context<'_>,
        account: String,
        identity_provider: String,
        subject: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let (account, idp) = (
            uuid(&account, "the account")?,
            uuid_at(&identity_provider, "the identity provider", "identity_provider")?,
        );
        identity.admin_unlink_account(&admin, account, idp, &subject).await.map_err(error)?;
        Ok(true)
    }
}
