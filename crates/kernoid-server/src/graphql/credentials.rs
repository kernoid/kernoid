// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials in GraphQL (KPR 0022) – the same operations and checks as the REST routes in
//! `crate::credentials`; the wallet's endpoints are their own standards and only there.

use async_graphql::{Context, InputObject, Json, Object, SimpleObject};
use kernoid_accounts::{Identity, IdentityError, session::ClientMeta};
use kernoid_passport::{
    Oidc,
    credentials::{
        config::{PurposeInfo, PurposeSettings, TrustInfo, TrustSettings, TypeInfo, TypeSettings, Use},
        issuer::{IssuedInfo, OfferInfo, StatusListInfo},
        keys::{CredentialKeyInfo, KeyPurpose},
        verifier::{CheckResult, CredentialLink, Presented, State},
    },
};
use serde_json::Value;
use uuid::Uuid;

use super::{CreatedSession, DateTime, admin::admin, error, instance, oidc_error, token};

fn id(value: &str, what: &'static str) -> async_graphql::Result<Uuid> {
    Uuid::parse_str(value).map_err(|_| error(IdentityError::NotFound(what)))
}

#[derive(SimpleObject)]
pub struct LoginPurpose {
    id: String,
    name: String,
}

#[derive(SimpleObject)]
pub struct StartedPresentation {
    id: String,
    /// Kept by the browser to read the result – never given to the wallet.
    secret: String,
    /// The wallet's link (`openid4vp://…`): opened on this device, or shown as a QR code.
    uri: String,
    expires_at: DateTime,
}

#[derive(SimpleObject)]
pub struct PresentedCredential {
    query_id: String,
    format: String,
    credential_type: String,
    issuer: String,
    /// Only the claims the purpose asked for.
    claims: Json<Value>,
}

impl From<Presented> for PresentedCredential {
    fn from(p: Presented) -> Self {
        Self {
            query_id: p.query_id,
            format: p.format,
            credential_type: p.credential_type,
            issuer: p.issuer,
            claims: Json(p.claims),
        }
    }
}

#[derive(SimpleObject)]
pub struct PresentationResult {
    purpose: String,
    credentials: Vec<PresentedCredential>,
    verified_at: DateTime,
}

impl From<CheckResult> for PresentationResult {
    fn from(r: CheckResult) -> Self {
        Self {
            purpose: r.purpose.to_string(),
            credentials: r.credentials.into_iter().map(Into::into).collect(),
            verified_at: r.verified_at.into(),
        }
    }
}

#[derive(SimpleObject)]
pub struct CredentialLinkObject {
    id: String,
    trust: String,
    trust_name: Option<String>,
    created_at: DateTime,
}

impl From<CredentialLink> for CredentialLinkObject {
    fn from(l: CredentialLink) -> Self {
        Self {
            id: l.id.to_string(),
            trust: l.trust.to_string(),
            trust_name: l.trust_name,
            created_at: l.created_at.into(),
        }
    }
}

#[derive(SimpleObject)]
pub struct CredentialKey {
    id: String,
    /// `access` or `issuing`.
    purpose: String,
    active: bool,
    created_at: DateTime,
    chain: Vec<String>,
    chain_pem: String,
    anchor_pem: Option<String>,
    leaf_hash: String,
}

impl From<CredentialKeyInfo> for CredentialKey {
    fn from(k: CredentialKeyInfo) -> Self {
        Self {
            id: k.id.to_string(),
            purpose: k.purpose.as_str().into(),
            active: k.active,
            created_at: k.created_at.into(),
            chain: k.chain,
            chain_pem: k.chain_pem,
            anchor_pem: k.anchor_pem,
            leaf_hash: k.leaf_hash,
        }
    }
}

#[derive(SimpleObject)]
pub struct CredentialTrust {
    id: String,
    name: String,
    format: String,
    credential_type: String,
    anchors: Vec<String>,
    subject_claims: Vec<Vec<String>>,
}

impl From<TrustInfo> for CredentialTrust {
    fn from(t: TrustInfo) -> Self {
        Self {
            id: t.id.to_string(),
            name: t.settings.name,
            format: t.settings.format,
            credential_type: t.settings.credential_type,
            anchors: t.settings.anchors,
            subject_claims: t.settings.subject_claims,
        }
    }
}

#[derive(Debug, InputObject)]
pub struct CredentialTrustInput {
    name: String,
    /// `dc+sd-jwt` or `mso_mdoc`.
    format: String,
    credential_type: String,
    /// The issuers' certification authorities in PEM.
    anchors: Vec<String>,
    #[graphql(default)]
    subject_claims: Vec<Vec<String>>,
}

impl From<CredentialTrustInput> for TrustSettings {
    fn from(i: CredentialTrustInput) -> Self {
        Self {
            name: i.name,
            format: i.format,
            credential_type: i.credential_type,
            anchors: i.anchors,
            subject_claims: i.subject_claims,
        }
    }
}

#[derive(SimpleObject)]
pub struct CredentialPurpose {
    id: String,
    name: String,
    /// `login` or `check`.
    #[graphql(name = "use")]
    use_: String,
    /// The DCQL query.
    query: Json<Value>,
    trust: Vec<String>,
}

impl From<PurposeInfo> for CredentialPurpose {
    fn from(p: PurposeInfo) -> Self {
        Self {
            id: p.id.to_string(),
            name: p.settings.name,
            use_: p.settings.use_.as_str().into(),
            query: Json(p.settings.query),
            trust: p.settings.trust.iter().map(Uuid::to_string).collect(),
        }
    }
}

#[derive(Debug, InputObject)]
pub struct CredentialPurposeInput {
    name: String,
    /// `login` or `check`.
    #[graphql(name = "use")]
    use_: String,
    query: Json<Value>,
    trust: Vec<String>,
}

impl CredentialPurposeInput {
    fn settings(self) -> async_graphql::Result<PurposeSettings> {
        let use_ = match self.use_.as_str() {
            "login" => Use::Login,
            "check" => Use::Check,
            _ => return Err(error(IdentityError::Refused("use is login or check".into()))),
        };
        let trust = self.trust.iter().map(|t| id(t, "the trust configuration")).collect::<Result<_, _>>()?;
        Ok(PurposeSettings { name: self.name, use_, query: self.query.0, trust })
    }
}

#[derive(SimpleObject)]
pub struct CredentialType {
    id: String,
    name: String,
    title: String,
    claims: Vec<String>,
    formats: Vec<String>,
    lifetime_secs: u32,
}

impl From<TypeInfo> for CredentialType {
    fn from(t: TypeInfo) -> Self {
        Self {
            id: t.id.to_string(),
            name: t.settings.name,
            title: t.settings.title,
            claims: t.settings.claims,
            formats: t.settings.formats,
            lifetime_secs: t.settings.lifetime_secs,
        }
    }
}

#[derive(Debug, InputObject)]
pub struct CredentialTypeInput {
    name: String,
    title: String,
    claims: Vec<String>,
    formats: Vec<String>,
    lifetime_secs: u32,
}

impl From<CredentialTypeInput> for TypeSettings {
    fn from(i: CredentialTypeInput) -> Self {
        Self { name: i.name, title: i.title, claims: i.claims, formats: i.formats, lifetime_secs: i.lifetime_secs }
    }
}

#[derive(SimpleObject)]
pub struct MadeCredentialOffer {
    id: String,
    uri: String,
    /// Shown this once.
    tx_code: Option<String>,
    expires_at: DateTime,
}

#[derive(SimpleObject)]
pub struct CredentialOffer {
    id: String,
    account: String,
    credential_type: String,
    created_at: DateTime,
    expires_at: DateTime,
    redeemed_at: Option<DateTime>,
    withdrawn: bool,
}

impl From<OfferInfo> for CredentialOffer {
    fn from(o: OfferInfo) -> Self {
        Self {
            id: o.id.to_string(),
            account: o.account.to_string(),
            credential_type: o.credential_type.to_string(),
            created_at: o.created_at.into(),
            expires_at: o.expires_at.into(),
            redeemed_at: o.redeemed_at.map(Into::into),
            withdrawn: o.withdrawn,
        }
    }
}

#[derive(SimpleObject)]
pub struct IssuedCredential {
    id: String,
    account: String,
    credential_type: String,
    format: String,
    /// 0 valid, 1 revoked, 2 suspended.
    status: u8,
    issued_at: DateTime,
    expires_at: DateTime,
}

impl From<IssuedInfo> for IssuedCredential {
    fn from(i: IssuedInfo) -> Self {
        Self {
            id: i.id.to_string(),
            account: i.account.to_string(),
            credential_type: i.credential_type.to_string(),
            format: i.format,
            status: i.status,
            issued_at: i.issued_at.into(),
            expires_at: i.expires_at.into(),
        }
    }
}

#[derive(SimpleObject)]
pub struct CredentialStatusList {
    id: String,
    size: u32,
    used: u32,
    updated_at: DateTime,
    uri: String,
}

impl From<StatusListInfo> for CredentialStatusList {
    fn from(s: StatusListInfo) -> Self {
        Self { id: s.id.to_string(), size: s.size, used: s.used, updated_at: s.updated_at.into(), uri: s.uri }
    }
}

fn list<T, U: From<T>>(items: Vec<T>) -> Vec<U> {
    items.into_iter().map(Into::into).collect()
}

#[derive(Default)]
pub struct CredentialsQuery;

#[Object]
impl CredentialsQuery {
    /// The purposes of the instance's tenants that log in with a credential.
    async fn credential_logins(&self, context: &Context<'_>) -> async_graphql::Result<Vec<LoginPurpose>> {
        let oidc = context.data::<Oidc>()?;
        let purposes = oidc.login_purposes(instance(context)?.id).await.map_err(oidc_error)?;
        Ok(purposes.into_iter().map(|(id, name)| LoginPurpose { id: id.to_string(), name }).collect())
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
        Ok(match state {
            State::Waiting => "waiting",
            State::Sent => "sent",
            State::Done => "done",
            State::Failed => "failed",
        }
        .into())
    }

    /// The credentials linked to the bearer token's own account as logins.
    async fn my_credential_links(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialLinkObject>> {
        let session =
            context.data::<Identity>()?.session(instance(context)?.id, token(context)?).await.map_err(error)?;
        let links = context.data::<Oidc>()?.credential_links(session.account.id).await.map_err(oidc_error)?;
        Ok(list(links))
    }

    /// The credentials linked to an account as logins (needs `directory.read`).
    async fn credential_links(
        &self,
        context: &Context<'_>,
        account: String,
    ) -> async_graphql::Result<Vec<CredentialLinkObject>> {
        let (_, admin) = admin(context).await?;
        let links = context
            .data::<Oidc>()?
            .admin_credential_links(&admin, id(&account, "the account")?)
            .await
            .map_err(oidc_error)?;
        Ok(list(links))
    }

    /// The instance's keys of credentials (needs `instance.read`).
    async fn credential_keys(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialKey>> {
        let (_, admin) = admin(context).await?;
        Ok(list(context.data::<Oidc>()?.admin_credential_keys(&admin).await.map_err(oidc_error)?))
    }

    /// The instance's trust configurations (needs `directory.read`).
    async fn credential_trusts(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialTrust>> {
        let (_, admin) = admin(context).await?;
        Ok(list(context.data::<Oidc>()?.admin_credential_trusts(&admin).await.map_err(oidc_error)?))
    }

    /// The tenant's purposes (needs `directory.read`).
    async fn credential_purposes(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialPurpose>> {
        let (_, admin) = admin(context).await?;
        Ok(list(context.data::<Oidc>()?.admin_credential_purposes(&admin).await.map_err(oidc_error)?))
    }

    /// The tenant's credential types (needs `directory.read`).
    async fn credential_types(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialType>> {
        let (_, admin) = admin(context).await?;
        Ok(list(context.data::<Oidc>()?.admin_credential_types(&admin).await.map_err(oidc_error)?))
    }

    /// The tenant's offers, of one account if named (needs `directory.read`).
    async fn credential_offers(
        &self,
        context: &Context<'_>,
        account: Option<String>,
    ) -> async_graphql::Result<Vec<CredentialOffer>> {
        let (_, admin) = admin(context).await?;
        let account = account.as_deref().map(|a| id(a, "the account")).transpose()?;
        Ok(list(context.data::<Oidc>()?.admin_credential_offers(&admin, account).await.map_err(oidc_error)?))
    }

    /// The credentials the tenant issued, of one account if named (needs `directory.read`).
    async fn issued_credentials(
        &self,
        context: &Context<'_>,
        account: Option<String>,
    ) -> async_graphql::Result<Vec<IssuedCredential>> {
        let (_, admin) = admin(context).await?;
        let account = account.as_deref().map(|a| id(a, "the account")).transpose()?;
        Ok(list(context.data::<Oidc>()?.admin_issued_credentials(&admin, account).await.map_err(oidc_error)?))
    }

    /// The instance's status lists (needs `instance.read`).
    async fn credential_status_lists(&self, context: &Context<'_>) -> async_graphql::Result<Vec<CredentialStatusList>> {
        let (_, admin) = admin(context).await?;
        let instance = instance(context)?;
        Ok(list(context.data::<Oidc>()?.admin_status_lists(&admin, &instance).await.map_err(oidc_error)?))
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
    ) -> async_graphql::Result<StartedPresentation> {
        let oidc = context.data::<Oidc>()?;
        let started = oidc
            .start_presentation(&instance(context)?, id(&purpose, "the purpose")?, same_device, redirect.as_deref())
            .await
            .map_err(oidc_error)?;
        Ok(StartedPresentation {
            id: started.id.to_string(),
            secret: started.secret,
            uri: started.uri,
            expires_at: started.expires_at.into(),
        })
    }

    /// The claims of a check, once.
    async fn take_presentation_result(
        &self,
        context: &Context<'_>,
        id: String,
        secret: String,
        response_code: Option<String>,
    ) -> async_graphql::Result<PresentationResult> {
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

    /// Links the credential of a finished login presentation to the own account (needs a recent login).
    async fn link_my_credential(
        &self,
        context: &Context<'_>,
        presentation: String,
        secret: String,
        response_code: Option<String>,
    ) -> async_graphql::Result<String> {
        let instance = instance(context)?.id;
        let session = context.data::<Identity>()?.recent_session(instance, token(context)?).await.map_err(error)?;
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

    /// Removes a credential linked to the own account (needs a recent login).
    async fn unlink_my_credential(&self, context: &Context<'_>, id: String) -> async_graphql::Result<bool> {
        let instance = instance(context)?.id;
        let session = context.data::<Identity>()?.recent_session(instance, token(context)?).await.map_err(error)?;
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
    async fn add_credential_key(&self, context: &Context<'_>, purpose: String) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let purpose = KeyPurpose::parse(&purpose)
            .ok_or_else(|| error(IdentityError::Refused("purpose is access or issuing".into())))?;
        let instance = instance(context)?;
        let id =
            context.data::<Oidc>()?.admin_add_credential_key(&admin, &instance, purpose).await.map_err(oidc_error)?;
        Ok(id.to_string())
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
    async fn add_credential_trust(
        &self,
        context: &Context<'_>,
        trust: CredentialTrustInput,
    ) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let id = context.data::<Oidc>()?.admin_add_credential_trust(&admin, &trust.into()).await.map_err(oidc_error)?;
        Ok(id.to_string())
    }

    /// Replaces a trust configuration (needs `instance.manage`).
    async fn change_credential_trust(
        &self,
        context: &Context<'_>,
        id: String,
        trust: CredentialTrustInput,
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
        purpose: CredentialPurposeInput,
    ) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let settings = purpose.settings()?;
        let id = context.data::<Oidc>()?.admin_add_credential_purpose(&admin, &settings).await.map_err(oidc_error)?;
        Ok(id.to_string())
    }

    /// Replaces a purpose (needs `identity_providers.manage`).
    async fn change_credential_purpose(
        &self,
        context: &Context<'_>,
        id: String,
        purpose: CredentialPurposeInput,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let (id, settings) = (self::id(&id, "the purpose")?, purpose.settings()?);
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
        credential_type: CredentialTypeInput,
    ) -> async_graphql::Result<String> {
        let (_, admin) = admin(context).await?;
        let id = context
            .data::<Oidc>()?
            .admin_add_credential_type(&admin, &credential_type.into())
            .await
            .map_err(oidc_error)?;
        Ok(id.to_string())
    }

    /// Replaces a credential type – its name stays (needs `identity_providers.manage`).
    async fn change_credential_type(
        &self,
        context: &Context<'_>,
        id: String,
        credential_type: CredentialTypeInput,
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
    ) -> async_graphql::Result<MadeCredentialOffer> {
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
        Ok(MadeCredentialOffer {
            id: made.id.to_string(),
            uri: made.uri,
            tx_code: made.tx_code,
            expires_at: made.expires_at.into(),
        })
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
}
