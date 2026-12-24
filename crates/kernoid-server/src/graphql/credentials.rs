// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials in GraphQL (KPR 0022) – the same operations, checks and views as the REST routes in
//! `crate::credentials`; the wallet's endpoints are their own standards and only there.

use async_graphql::{Context, Json, Object};
use kernoid_accounts::{Identity, IdentityError, session::ClientMeta};
use kernoid_passport::{Oidc, credentials::keys::KeyPurpose};
use serde_json::Value;
use uuid::Uuid;

use super::{CreatedSession, admin::admin, error, instance, oidc_error, paged, token};
use crate::{
    admin::List,
    credentials::{
        AuthorizationInfoView, CheckResultView, CredentialKeyView, CredentialLinkView, DeferredView, IssuedView,
        IssuerSettingsView, LoginPurposeView, MadeOfferView, OfferView, PurposeBody, PurposeView, StartedView,
        StatusListView, TrustBody, TrustView, TypeBody, TypeView, new_key, new_purpose, new_trust, new_type,
        state_name,
    },
};

fn id(value: &str, what: &'static str) -> async_graphql::Result<Uuid> {
    Uuid::parse_str(value).map_err(|_| error(IdentityError::NotFound(what)))
}

fn account(value: Option<&str>) -> async_graphql::Result<Option<Uuid>> {
    value.map(|value| id(value, "the account")).transpose()
}

#[derive(Default)]
pub struct CredentialsQuery;

#[Object]
impl CredentialsQuery {
    /// The purposes of the instance's tenants that log in with a credential.
    async fn credential_logins(&self, context: &Context<'_>) -> async_graphql::Result<Vec<LoginPurposeView>> {
        let oidc = context.data::<Oidc>()?;
        let purposes = oidc.login_purposes(instance(context)?.id).await.map_err(oidc_error)?;
        Ok(purposes.into_iter().map(Into::into).collect())
    }

    /// Where a presentation stands: `waiting`, `sent`, `done` or `failed`.
    async fn presentation_state(
        &self,
        context: &Context<'_>,
        id: String,
        secret: String,
    ) -> async_graphql::Result<String> {
        let oidc = context.data::<Oidc>()?;
        let state = oidc
            .presentation_state(instance(context)?.id, self::id(&id, "the presentation")?, &secret)
            .await
            .map_err(oidc_error)?;
        Ok(state_name(state).into())
    }

    /// A wallet's authorization waiting for the person, by the handle the login UI got.
    async fn credential_authorization(
        &self,
        context: &Context<'_>,
        request: String,
    ) -> async_graphql::Result<AuthorizationInfoView> {
        let oidc = context.data::<Oidc>()?;
        let view = oidc.credential_authorization(instance(context)?.id, &request).await.map_err(oidc_error)?;
        Ok(view.into())
    }

    /// The tenant's settings as credential issuer (needs `directory.read`).
    async fn credential_issuer_settings(&self, context: &Context<'_>) -> async_graphql::Result<IssuerSettingsView> {
        let (_, admin) = admin(context).await?;
        let s = context.data::<Oidc>()?.admin_credential_issuer_settings(&admin).await.map_err(oidc_error)?;
        Ok(s.into())
    }

    /// The credentials linked to the bearer token's own account as logins.
    async fn my_credential_links(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialLinkView>> {
        let session =
            context.data::<Identity>()?.own_session(instance(context)?.id, token(context)?).await.map_err(error)?;
        let links = context.data::<Oidc>()?.credential_links(session.account.id).await.map_err(oidc_error)?;
        Ok(links.into_iter().map(Into::into).collect())
    }

    /// The credentials linked to an account as logins (needs `directory.read`).
    async fn credential_links(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<CredentialLinkView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let links = context
            .data::<Oidc>()?
            .admin_credential_links(&admin, id(&account, "the account")?)
            .await
            .map_err(oidc_error)?;
        Ok(List::part(&page, links, |view: &CredentialLinkView| view.id.clone()))
    }

    /// The instance's keys of credentials (needs `instance.read`).
    async fn credential_keys(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<CredentialKeyView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_credential_keys(&admin).await.map_err(oidc_error)?,
            |view: &CredentialKeyView| view.id.clone(),
        ))
    }

    /// The instance's trust configurations (needs `directory.read`).
    async fn credential_trusts(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<TrustView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_credential_trusts(&admin).await.map_err(oidc_error)?,
            |view: &TrustView| view.id.clone(),
        ))
    }

    /// The tenant's purposes (needs `directory.read`).
    async fn credential_purposes(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<PurposeView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_credential_purposes(&admin).await.map_err(oidc_error)?,
            |view: &PurposeView| view.id.clone(),
        ))
    }

    /// The tenant's credential types (needs `directory.read`).
    async fn credential_types(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<TypeView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_credential_types(&admin).await.map_err(oidc_error)?,
            |view: &TypeView| view.id.clone(),
        ))
    }

    /// The tenant's offers, of one account if named (needs `directory.read`).
    async fn credential_offers(
        &self,
        context: &Context<'_>,
        account: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<OfferView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let account = self::account(account.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_credential_offers(&admin, account).await.map_err(oidc_error)?,
            |view: &OfferView| view.id.clone(),
        ))
    }

    /// The credentials the tenant issued, of one account if named (needs `directory.read`).
    async fn issued_credentials(
        &self,
        context: &Context<'_>,
        account: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<IssuedView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let account = self::account(account.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_issued_credentials(&admin, account).await.map_err(oidc_error)?,
            |view: &IssuedView| view.id.clone(),
        ))
    }

    /// Credential requests of types that need approval, of one account if named (needs `directory.read`).
    async fn deferred_credential_requests(
        &self,
        context: &Context<'_>,
        account: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<DeferredView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let account = self::account(account.as_deref())?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_deferred_requests(&admin, account).await.map_err(oidc_error)?,
            |view: &DeferredView| view.id.clone(),
        ))
    }

    /// The instance's status lists (needs `instance.read`).
    async fn credential_status_lists(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<StatusListView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let instance = instance(context)?;
        Ok(List::part(
            &page,
            context.data::<Oidc>()?.admin_status_lists(&admin, &instance).await.map_err(oidc_error)?,
            |view: &StatusListView| view.id.clone(),
        ))
    }

    /// A certificate request (PEM) for a key of credentials (needs `instance.manage`).
    async fn credential_key_request(&self, context: &Context<'_>, id: String) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let instance = instance(context)?;
        context
            .data::<Oidc>()?
            .admin_credential_key_request(&admin, &instance, self::id(&id, "the key")?)
            .await
            .map_err(oidc_error)
    }
}

#[derive(Default)]
pub struct CredentialsMutation;

#[Object]
impl CredentialsMutation {
    /// Starts a presentation for a purpose; keep `secret`.
    async fn start_presentation(
        &self,
        context: &Context<'_>,
        purpose: String,
        #[graphql(default)] same_device: bool,
        redirect: Option<String>,
        #[graphql(default)] dc_api: bool,
    ) -> async_graphql::Result<StartedView> {
        let oidc = context.data::<Oidc>()?;
        let purpose = id(&purpose, "the purpose")?;
        let started = oidc
            .start_presentation(&instance(context)?, purpose, same_device, redirect.as_deref(), dc_api)
            .await
            .map_err(oidc_error)?;
        Ok(started.into())
    }

    /// Hands over the answer the browser got from the Digital Credentials API (its `data` object).
    async fn submit_dc_api_presentation(
        &self,
        context: &Context<'_>,
        id: String,
        secret: String,
        data: Json<serde_json::Map<String, Value>>,
    ) -> async_graphql::Result<bool> {
        let oidc = context.data::<Oidc>()?;
        let id = self::id(&id, "the presentation")?;
        oidc.receive_dc_api_presentation(&instance(context)?, id, &secret, &data.0).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// The bearer token's account agrees to a wallet's authorization; gives where to send the browser.
    async fn approve_credential_authorization(
        &self,
        context: &Context<'_>,
        request: String,
    ) -> async_graphql::Result<String> {
        let instance = instance(context)?;
        let session = context.data::<Identity>()?.data_session(instance.id, token(context)?).await.map_err(error)?;
        let oidc = context.data::<Oidc>()?;
        oidc.decide_credential_authorization(&instance, &request, Some(session.account.id)).await.map_err(oidc_error)
    }

    /// Declines a wallet's authorization; gives where to send the browser.
    async fn decline_credential_authorization(
        &self,
        context: &Context<'_>,
        request: String,
    ) -> async_graphql::Result<String> {
        let instance = instance(context)?;
        context.data::<Oidc>()?.decide_credential_authorization(&instance, &request, None).await.map_err(oidc_error)
    }

    /// Replaces the tenant's settings as credential issuer (needs `identity_providers.manage`).
    async fn set_credential_issuer_settings(
        &self,
        context: &Context<'_>,
        settings: IssuerSettingsView,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let settings = settings.try_into().map_err(oidc_error)?;
        context.data::<Oidc>()?.admin_set_credential_issuer_settings(&admin, &settings).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Reads a trust configuration's trusted list again now (needs `instance.manage`).
    async fn refresh_credential_trusted_list(
        &self,
        context: &Context<'_>,
        id: String,
    ) -> async_graphql::Result<TrustView> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the trust configuration")?;
        let trust = context.data::<Oidc>()?.admin_refresh_trusted_list(&admin, id).await.map_err(oidc_error)?;
        Ok(trust.into())
    }

    /// The claims of a check, once.
    async fn take_presentation_result(
        &self,
        context: &Context<'_>,
        id: String,
        secret: String,
        response_code: Option<String>,
    ) -> async_graphql::Result<CheckResultView> {
        let oidc = context.data::<Oidc>()?;
        let result = oidc
            .presentation_result(
                instance(context)?.id,
                self::id(&id, "the presentation")?,
                &secret,
                response_code.as_deref(),
            )
            .await
            .map_err(oidc_error)?;
        Ok(result.into())
    }

    /// A session for the account the presented credential is linked to – once.
    async fn create_session_with_presentation(
        &self,
        context: &Context<'_>,
        id: String,
        secret: String,
        response_code: Option<String>,
    ) -> async_graphql::Result<CreatedSession> {
        let oidc = context.data::<Oidc>()?;
        let meta = context.data::<ClientMeta>()?;
        let session = oidc
            .login_with_presentation(
                instance(context)?.id,
                self::id(&id, "the presentation")?,
                &secret,
                response_code.as_deref(),
                meta,
            )
            .await
            .map_err(oidc_error)?;
        Ok(session.into())
    }

    /// Links the credential of a finished login presentation to the own account (needs a recent login, with a second
    /// factor if the account has one).
    async fn link_my_credential(
        &self,
        context: &Context<'_>,
        presentation: String,
        secret: String,
        response_code: Option<String>,
    ) -> async_graphql::Result<String> {
        let instance = instance(context)?.id;
        let session = context.data::<Identity>()?.factor_session(instance, token(context)?).await.map_err(error)?;
        let account = session.account.id;
        let linked = context
            .data::<Oidc>()?
            .link_presentation(
                instance,
                account,
                id(&presentation, "the presentation")?,
                &secret,
                response_code.as_deref(),
                &account.to_string(),
            )
            .await
            .map_err(oidc_error)?;
        Ok(linked.to_string())
    }

    /// Removes a credential linked to the own account (needs a recent login, with a second
    /// factor if the account has one).
    async fn unlink_my_credential(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let instance = instance(context)?.id;
        let session = context.data::<Identity>()?.factor_session(instance, token(context)?).await.map_err(error)?;
        let account = session.account.id;
        context
            .data::<Oidc>()?
            .unlink_credential(account, self::id(&id, "the link")?, &account.to_string())
            .await
            .map_err(oidc_error)?;
        Ok(true)
    }

    /// Removes a credential linked to an account (needs `accounts.manage`).
    async fn unlink_credential(
        &self,
        context: &Context<'_>,
        account: String,
        link: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        context
            .data::<Oidc>()?
            .admin_unlink_credential(&admin, id(&account, "the account")?, id(&link, "the link")?)
            .await
            .map_err(oidc_error)?;
        Ok(true)
    }

    /// Adds a key of credentials, not active yet (needs `instance.manage`). `purpose`: `access` or `issuing`.
    async fn add_credential_key(
        &self,
        context: &Context<'_>,
        purpose: String,
    ) -> async_graphql::Result<CredentialKeyView> {
        let (_, admin) = admin(context).await?;
        let purpose = KeyPurpose::parse(&purpose)
            .ok_or_else(|| error(IdentityError::Refused("purpose is access or issuing".into())))?;
        let instance = instance(context)?;
        new_key(context.data()?, &admin, &instance, purpose).await.map_err(oidc_error)
    }

    /// Sets the certificate chain of a key, PEM, leaf first (needs `instance.manage`).
    async fn import_credential_chain(
        &self,
        context: &Context<'_>,
        id: String,
        chain: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        context
            .data::<Oidc>()?
            .admin_import_credential_chain(&admin, self::id(&id, "the key")?, &chain)
            .await
            .map_err(oidc_error)?;
        Ok(true)
    }

    /// Makes a key the active one of its purpose (needs `instance.manage`).
    async fn activate_credential_key(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        context
            .data::<Oidc>()?
            .admin_activate_credential_key(&admin, self::id(&id, "the key")?)
            .await
            .map_err(oidc_error)?;
        Ok(true)
    }

    /// Removes a key that is not active (needs `instance.manage`).
    async fn remove_credential_key(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        context
            .data::<Oidc>()?
            .admin_remove_credential_key(&admin, self::id(&id, "the key")?)
            .await
            .map_err(oidc_error)?;
        Ok(true)
    }

    /// Adds a trust configuration (needs `instance.manage`).
    async fn add_credential_trust(&self, context: &Context<'_>, trust: TrustBody) -> async_graphql::Result<TrustView> {
        let (_, admin) = admin(context).await?;
        new_trust(context.data()?, &admin, &trust.into()).await.map_err(oidc_error)
    }

    /// Replaces a trust configuration (needs `instance.manage`).
    async fn change_credential_trust(
        &self,
        context: &Context<'_>,
        id: String,
        trust: TrustBody,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the trust configuration")?;
        context.data::<Oidc>()?.admin_change_credential_trust(&admin, id, &trust.into()).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Removes a trust configuration (needs `instance.manage`).
    async fn remove_credential_trust(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the trust configuration")?;
        context.data::<Oidc>()?.admin_remove_credential_trust(&admin, id).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Adds a purpose (needs `identity_providers.manage`).
    async fn add_credential_purpose(
        &self,
        context: &Context<'_>,
        purpose: PurposeBody,
    ) -> async_graphql::Result<PurposeView> {
        let (_, admin) = admin(context).await?;
        new_purpose(context.data()?, &admin, purpose).await.map_err(oidc_error)
    }

    /// Replaces a purpose (needs `identity_providers.manage`).
    async fn change_credential_purpose(
        &self,
        context: &Context<'_>,
        id: String,
        purpose: PurposeBody,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let (id, settings) = (self::id(&id, "the purpose")?, purpose.try_into().map_err(oidc_error)?);
        context.data::<Oidc>()?.admin_change_credential_purpose(&admin, id, &settings).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Removes a purpose (needs `identity_providers.manage`).
    async fn remove_credential_purpose(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the purpose")?;
        context.data::<Oidc>()?.admin_remove_credential_purpose(&admin, id).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Adds a credential type (needs `identity_providers.manage`).
    async fn add_credential_type(
        &self,
        context: &Context<'_>,
        credential_type: TypeBody,
    ) -> async_graphql::Result<TypeView> {
        let (_, admin) = admin(context).await?;
        new_type(context.data()?, &admin, &credential_type.into()).await.map_err(oidc_error)
    }

    /// Replaces a credential type – its name stays (needs `identity_providers.manage`).
    async fn change_credential_type(
        &self,
        context: &Context<'_>,
        id: String,
        credential_type: TypeBody,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the credential type")?;
        context
            .data::<Oidc>()?
            .admin_change_credential_type(&admin, id, &credential_type.into())
            .await
            .map_err(oidc_error)?;
        Ok(true)
    }

    /// Removes a credential type (needs `identity_providers.manage`).
    async fn remove_credential_type(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the credential type")?;
        context.data::<Oidc>()?.admin_remove_credential_type(&admin, id).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Offers a credential of a type to an account's wallet (needs `accounts.manage`).
    async fn make_credential_offer(
        &self,
        context: &Context<'_>,
        account: String,
        credential_type: String,
        #[graphql(default)] tx_code: bool,
    ) -> async_graphql::Result<MadeOfferView> {
        let (_, admin) = admin(context).await?;
        let instance = instance(context)?;
        let made = context
            .data::<Oidc>()?
            .admin_make_credential_offer(
                &admin,
                &instance,
                id(&account, "the account")?,
                id(&credential_type, "the credential type")?,
                tx_code,
            )
            .await
            .map_err(oidc_error)?;
        Ok(made.into())
    }

    /// Withdraws an offer not redeemed yet (needs `accounts.manage`).
    async fn withdraw_credential_offer(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the offer")?;
        context.data::<Oidc>()?.admin_withdraw_credential_offer(&admin, id).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Revokes (1), suspends (2) or reinstates (0) an issued credential – revoked stays revoked (needs
    /// `accounts.manage`).
    async fn set_issued_credential_status(
        &self,
        context: &Context<'_>,
        id: String,
        status: u8,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the credential")?;
        context.data::<Oidc>()?.admin_set_issued_status(&admin, id, status).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Approves (`approve: true`) or declines a waiting credential request (needs `accounts.manage`).
    async fn decide_deferred_credential(
        &self,
        context: &Context<'_>,
        id: String,
        approve: bool,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let id = self::id(&id, "the waiting request")?;
        context.data::<Oidc>()?.admin_decide_deferred(&admin, id, approve).await.map_err(oidc_error)?;
        Ok(true)
    }
}
