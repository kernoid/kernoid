// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts, logins and services in GraphQL (KPR 0003) – the same operations and checks as the REST routes in
//! `crate::registration`, `crate::federation` and `crate::admin::logins`.

use std::time::Duration;

use async_graphql::{Context, Object, SimpleObject};
use kernoid_accounts::{
    Identity, IdentityError,
    registration::NewRegistration,
    services::{Assign, Service, ServicePolicy},
    session::ClientMeta,
};
use kernoid_passport::Oidc;

use super::{
    ExchangedIdpLogin, IdentityProviderSummary,
    admin::{admin, uuid, uuid_at},
    error, instance, oidc_error, paged, token,
};
use crate::{
    AppState, Client,
    admin::{
        List,
        accounts::AccountDetails,
        logins::{ContactView, LoginPolicyView, RegistrationView, ServicePolicyView, ServiceView},
    },
};

#[derive(Debug, SimpleObject)]
pub struct RegistrationOptions {
    /// People without an address of their own may register.
    open: bool,
    /// Domains on which new accounts may take an address – a mailbox.
    domains: Vec<String>,
    usernames: bool,
    /// kernoid can send the code; without it, registering works only with providers.
    by_email: bool,
}

#[derive(Debug, SimpleObject)]
pub struct LinkProposal {
    email: String,
    provider: String,
    may_register: bool,
    /// Started on the account's own page (`startIdpLink`): confirm it with that account's session.
    own: bool,
}

#[derive(Debug, Default)]
pub struct LoginsQuery;

#[Object]
impl LoginsQuery {
    /// What registering offers at this instance.
    async fn registration_options(&self, context: &Context<'_>) -> async_graphql::Result<RegistrationOptions> {
        let state = context.data::<AppState>()?;
        let options = state.identity.registration_options(instance(context)?.id).await.map_err(error)?;
        Ok(RegistrationOptions {
            open: options.open,
            domains: options.domains,
            usernames: options.usernames,
            by_email: state.sends_mail(),
        })
    }

    /// Whether one may ask for a link to set a new password, sent to the account's contact address.
    async fn password_link_offered(&self, context: &Context<'_>) -> async_graphql::Result<bool> {
        Ok(crate::password_link::is_offered(context.data()?, instance(context)?.id).await?)
    }

    /// The providers offered to everyone on the login page.
    async fn login_providers(&self, context: &Context<'_>) -> async_graphql::Result<Vec<IdentityProviderSummary>> {
        let oidc = context.data::<Oidc>()?;
        let list = oidc.open_providers(instance(context)?.id).await.map_err(oidc_error)?;
        Ok(list.into_iter().map(|idp| IdentityProviderSummary { id: idp.id.to_string(), name: idp.name }).collect())
    }

    /// What a provider login that found an account with its verified address proposes; does not use the code up.
    async fn link_proposal(&self, context: &Context<'_>, login: String) -> async_graphql::Result<LinkProposal> {
        let oidc = context.data::<Oidc>()?;
        let proposal = oidc.link_proposal(instance(context)?.id, &login, context.data()?).await.map_err(oidc_error)?;
        Ok(LinkProposal {
            email: proposal.email,
            provider: proposal.provider,
            may_register: proposal.may_register,
            own: proposal.own,
        })
    }

    /// The services of an account (needs `directory.read`).
    async fn account_services(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ServiceView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_services(&admin, uuid(&account, "the account")?).await.map_err(error)?;
        Ok(List::part(&page, list, |view: &ServiceView| view.service.clone()))
    }

    /// How the tenant's accounts log in (needs `directory.read`).
    async fn login_policy(&self, context: &Context<'_>) -> async_graphql::Result<LoginPolicyView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_login_policy(&admin).await.map_err(error)?.into())
    }

    /// Whether people may register with the tenant, and on which domains (needs `directory.read`).
    async fn tenant_registration(&self, context: &Context<'_>) -> async_graphql::Result<RegistrationView> {
        let (identity, admin) = admin(context).await?;
        let (allowed, domains) = identity.admin_registration(&admin).await.map_err(error)?;
        Ok(RegistrationView { allowed, domains })
    }

    /// The tenant where people without an address of a tenant register; null: nowhere (needs `instance.read`).
    async fn registration_tenant(&self, context: &Context<'_>) -> async_graphql::Result<Option<String>> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_registration_tenant(&admin).await.map_err(error)?.map(|tenant| tenant.to_string()))
    }

    /// The tenant's rules for each service (needs `directory.read`).
    async fn service_policies(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ServicePolicyView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_service_policies(&admin).await.map_err(error)?;
        Ok(List::part(&page, list, |view: &ServicePolicyView| view.service.clone()))
    }

    /// The tenant's rule for one service (needs `directory.read`).
    async fn service_policy(&self, context: &Context<'_>, service: String) -> async_graphql::Result<ServicePolicyView> {
        let (identity, admin) = admin(context).await?;
        let service = Service::parse(&service).map_err(error)?;
        Ok(identity.admin_service_policy(&admin, service).await.map_err(error)?.into())
    }

    /// An account's username; null: it has none (needs `accounts.manage`).
    async fn account_username(&self, context: &Context<'_>, account: String) -> async_graphql::Result<Option<String>> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_login_names(&admin, uuid(&account, "the account")?).await.map_err(error)?.username)
    }

    /// An account's contact address and whether it is confirmed (needs `accounts.manage`).
    async fn account_contact(&self, context: &Context<'_>, account: String) -> async_graphql::Result<ContactView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_login_names(&admin, uuid(&account, "the account")?).await.map_err(error)?.into())
    }
}

#[derive(Debug, Default)]
pub struct LoginsMutation;

#[Object]
impl LoginsMutation {
    /// Starts a registration and sends a code to the email address; returns the registration's id.
    async fn register(
        &self,
        context: &Context<'_>,
        email: String,
        password: String,
        display_name: String,
        native_address: Option<String>,
        username: Option<String>,
    ) -> async_graphql::Result<String> {
        let state = context.data::<AppState>()?;
        let client = context.data_opt::<Client>().map(|client| client.address);
        let new = NewRegistration {
            email: &email,
            password: &password,
            display_name: &display_name,
            native_address: native_address.as_deref(),
            username: username.as_deref(),
        };
        let id = crate::registration::begin(state, instance(context)?.id, new, client).await.map_err(error)?;
        Ok(id.to_string())
    }

    /// Finishes a registration with the code; returns the new account's id.
    async fn confirm_registration(
        &self,
        context: &Context<'_>,
        id: String,
        code: String,
    ) -> async_graphql::Result<String> {
        let identity = context.data::<Identity>()?;
        let id = uuid(&id, "the registration").map_err(|_| error(IdentityError::InvalidCode))?;
        let account = identity.finish_registration(instance(context)?.id, id, &code).await.map_err(error)?;
        Ok(account.to_string())
    }

    /// Asks for a link to set a new password; it goes to the account's confirmed contact address, if it may have one.
    /// The answer is the same either way.
    async fn request_password_link(&self, context: &Context<'_>, login: String) -> async_graphql::Result<bool> {
        let client = context.data_opt::<Client>().map(|client| client.address);
        crate::password_link::ask(context.data()?, &instance(context)?, login, client).await?;
        Ok(true)
    }

    /// Sets an account's password with a one-time link; returns what the account logs in with.
    async fn redeem_password_link(
        &self,
        context: &Context<'_>,
        token: String,
        password: String,
    ) -> async_graphql::Result<String> {
        let client = context.data_opt::<Client>().map(|client| client.address);
        Ok(crate::password_link::set(context.data()?, &instance(context)?, &token, &password, client).await?)
    }

    /// Links the provider login of a proposal to the bearer token's account.
    async fn confirm_idp_link(&self, context: &Context<'_>, login: String) -> async_graphql::Result<bool> {
        let oidc = context.data::<Oidc>()?;
        oidc.confirm_link(instance(context)?.id, &login, context.data()?, token(context)?).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Creates a separate account for the provider login of a proposal, where registration is open, and logs it in.
    async fn register_instead(
        &self,
        context: &Context<'_>,
        login: String,
        lifetime_seconds: Option<u64>,
    ) -> async_graphql::Result<ExchangedIdpLogin> {
        let oidc = context.data::<Oidc>()?;
        let meta = context.data::<ClientMeta>()?;
        let lifetime = lifetime_seconds.map(Duration::from_secs);
        let result = oidc
            .register_instead(instance(context)?.id, &login, context.data()?, lifetime, meta)
            .await
            .map_err(oidc_error)?;
        Ok(ExchangedIdpLogin { session: result.session.into(), auth_request: result.auth_request })
    }

    /// Starts linking a provider to the bearer token's account; returns where to send the browser.
    async fn start_idp_link(&self, context: &Context<'_>, identity_provider: String) -> async_graphql::Result<String> {
        let oidc = context.data::<Oidc>()?;
        let idp = uuid(&identity_provider, "the identity provider")?;
        oidc.start_idp_link(&instance(context)?, token(context)?, idp).await.map_err(oidc_error)
    }

    /// Creates an account without an address of the tenant (needs `accounts.manage`).
    async fn add_external_account(
        &self,
        context: &Context<'_>,
        display_name: String,
        email: Option<String>,
        username: Option<String>,
    ) -> async_graphql::Result<AccountDetails> {
        let (identity, admin) = admin(context).await?;
        let id = identity
            .admin_add_external_account(&admin, &display_name, email.as_deref(), username.as_deref())
            .await
            .map_err(error)?;
        Ok(identity.admin_account(&admin.reading(), id).await.map_err(error)?.into())
    }

    /// Grants a service – `mail`, `calendars` or `files` (needs `accounts.manage`). `mail` brings `calendars` while the
    /// tenant has no rule of its own for them.
    async fn grant_service(
        &self,
        context: &Context<'_>,
        account: String,
        service: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let service = Service::parse(&service).map_err(error)?;
        if !crate::services::runs(context.data::<AppState>()?.services, service) {
            return Err(crate::graphql::service_off(service.as_str()));
        }
        identity.admin_grant_service(&admin, uuid(&account, "the account")?, service).await.map_err(error)?;
        Ok(true)
    }

    /// Takes a service away (needs `accounts.manage`) – `mail` with its `calendars` while the tenant has no rule of its
    /// own for them.
    async fn revoke_service(
        &self,
        context: &Context<'_>,
        account: String,
        service: String,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let service = Service::parse(&service).map_err(error)?;
        identity.admin_revoke_service(&admin, uuid(&account, "the account")?, service).await.map_err(error)?;
        Ok(true)
    }

    /// Gives an account a username, or takes it away with null (needs `accounts.manage` and every permission the
    /// account holds).
    async fn set_username(
        &self,
        context: &Context<'_>,
        account: String,
        username: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity
            .admin_set_username(&admin, uuid(&account, "the account")?, username.as_deref())
            .await
            .map_err(error)?;
        Ok(true)
    }

    /// Sets an account's contact address (needs `accounts.manage` and every permission the account holds).
    async fn set_contact_email(
        &self,
        context: &Context<'_>,
        account: String,
        email: Option<String>,
        #[graphql(default)] verified: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let account = uuid(&account, "the account")?;
        identity.admin_set_contact_email(&admin, account, email.as_deref(), verified).await.map_err(error)?;
        Ok(true)
    }

    /// Sets how the tenant's accounts log in, and – unless left out – whether they may set a new password through their
    /// confirmed contact address (needs `policies.manage`).
    async fn set_login_policy(
        &self,
        context: &Context<'_>,
        usernames: bool,
        email_login: bool,
        password_reset: Option<bool>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        LoginPolicyView::set(context.data()?, &admin, (usernames, email_login, password_reset)).await?;
        Ok(true)
    }

    /// Opens or closes registration and names its domains (needs `policies.manage`).
    async fn set_tenant_registration(
        &self,
        context: &Context<'_>,
        allowed: bool,
        #[graphql(default)] domains: Vec<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let domains = domains
            .iter()
            .enumerate()
            .map(|(position, domain)| crate::admin::tenant::domain_at(domain, format!("domains/{position}")))
            .collect::<Result<Vec<_>, _>>()
            .map_err(error)?;
        let set = identity.admin_set_registration(&admin, allowed, &domains).await;
        set.map_err(|failure| error(failure.positioned("domains", &domains)))?;
        Ok(true)
    }

    /// Sets who gets a service when an account is created – `none`, `native`, `all`, for `calendars` also `with_mail`,
    /// its default –, and whether it needs approval (needs `policies.manage`).
    async fn set_service_policy(
        &self,
        context: &Context<'_>,
        service: String,
        assign: String,
        approval: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let service = Service::parse(&service).map_err(error)?;
        let rule = ServicePolicy { assign: Assign::parse(&assign).map_err(error)?, approval };
        identity.admin_set_service_policy(&admin, service, rule).await.map_err(error)?;
        Ok(true)
    }

    /// Names the tenant where people without an address of a tenant register (needs `instance.manage`).
    async fn set_registration_tenant(
        &self,
        context: &Context<'_>,
        tenant: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let tenant = tenant.as_deref().map(|tenant| uuid_at(tenant, "the tenant", "tenant")).transpose()?;
        identity.admin_set_registration_tenant(&admin, tenant).await.map_err(error)?;
        Ok(true)
    }
}
