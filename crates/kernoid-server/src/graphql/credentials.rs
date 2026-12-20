// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials in GraphQL (KPR 0022) – the same operations and checks as the REST routes in
//! `crate::credentials`; the wallet's endpoints are their own standards and only there.

use async_graphql::{Context, InputObject, Json, Object, SimpleObject};
use kernoid_accounts::{Identity, IdentityError, session::ClientMeta};
use kernoid_passport::{
    Oidc,
    credentials::{
        authorization::{AuthorizationView, IssuerSettings, WalletAttestation},
        config::{
            PurposeInfo, PurposeSettings, TrustInfo, TrustSettings, TrustedListSource, TypeInfo, TypeSettings, Use,
        },
        deferred::DeferredInfo,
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
    /// The wallet's link (`openid4vp://…`): opened on this device, or shown as a QR code; none over the Digital
    /// Credentials API.
    uri: Option<String>,
    /// Over the Digital Credentials API: the signed request object for `navigator.credentials.get`.
    request: Option<String>,
    expires_at: DateTime,
}

/// A tenant's settings as credential issuer.
#[derive(SimpleObject)]
pub struct CredentialIssuerSettings {
    /// `off`, `optional` or `required`.
    wallet_attestation: String,
    /// The wallet providers' certification authorities (PEM).
    attesters: Vec<String>,
}

#[derive(Debug, InputObject)]
pub struct CredentialIssuerSettingsInput {
    /// `off`, `optional` or `required`.
    wallet_attestation: String,
    #[graphql(default)]
    attesters: Vec<String>,
}

/// A wallet's authorization waiting for the person.
#[derive(SimpleObject)]
pub struct CredentialAuthorization {
    tenant: String,
    tenant_name: String,
    credential_type: String,
    type_name: String,
    title: String,
    client_id: String,
    attested: bool,
    expires_at: DateTime,
}

impl From<AuthorizationView> for CredentialAuthorization {
    fn from(v: AuthorizationView) -> Self {
        Self {
            tenant: v.tenant.to_string(),
            tenant_name: v.tenant_name,
            credential_type: v.credential_type.to_string(),
            type_name: v.type_name,
            title: v.title,
            client_id: v.client_id,
            attested: v.attested,
            expires_at: v.expires_at.into(),
        }
    }
}

#[derive(SimpleObject)]
pub struct CredentialTrustedList {
    url: String,
    signers: Vec<String>,
    list_of_lists: bool,
    territories: Vec<String>,
    service_types: Vec<String>,
}

#[derive(Debug, InputObject)]
pub struct CredentialTrustedListInput {
    url: String,
    signers: Vec<String>,
    #[graphql(default)]
    list_of_lists: bool,
    #[graphql(default)]
    territories: Vec<String>,
    #[graphql(default)]
    service_types: Vec<String>,
}

#[derive(SimpleObject)]
pub struct CredentialTrustedListState {
    /// The anchors it gave, in PEM.
    anchors: Vec<String>,
    lists: i32,
    next_update: Option<DateTime>,
    fetched_at: Option<DateTime>,
    checked_at: DateTime,
    error: Option<String>,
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
    trusted_list: Option<CredentialTrustedList>,
    list_state: Option<CredentialTrustedListState>,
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
            trusted_list: t.settings.trusted_list.map(|l| CredentialTrustedList {
                url: l.url,
                signers: l.signers,
                list_of_lists: l.list_of_lists,
                territories: l.territories,
                service_types: l.service_types,
            }),
            list_state: t.list.map(|l| CredentialTrustedListState {
                anchors: l.anchors.iter().map(|d| kernoid_codec::x509::pem::encode("CERTIFICATE", d)).collect(),
                lists: l.lists,
                next_update: l.next_update.map(Into::into),
                fetched_at: l.fetched_at.map(Into::into),
                checked_at: l.checked_at.into(),
                error: l.error,
            }),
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
    /// A trusted list whose granted services are anchors too.
    trusted_list: Option<CredentialTrustedListInput>,
}

impl From<CredentialTrustInput> for TrustSettings {
    fn from(i: CredentialTrustInput) -> Self {
        Self {
            name: i.name,
            format: i.format,
            credential_type: i.credential_type,
            anchors: i.anchors,
            subject_claims: i.subject_claims,
            trusted_list: i.trusted_list.map(|l| TrustedListSource {
                url: l.url,
                signers: l.signers,
                list_of_lists: l.list_of_lists,
                territories: l.territories,
                service_types: l.service_types,
            }),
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
    /// Its registration certificate, sent to wallets in `verifier_info` (KPR 0022, 9.3).
    registration_certificate: Option<String>,
    /// Its registrar's dataset, sent to wallets in `verifier_info` (KPR 0022, 9.3).
    registrar_dataset: Option<Json<Value>>,
}

impl From<PurposeInfo> for CredentialPurpose {
    fn from(p: PurposeInfo) -> Self {
        Self {
            id: p.id.to_string(),
            name: p.settings.name,
            use_: p.settings.use_.as_str().into(),
            query: Json(p.settings.query),
            trust: p.settings.trust.iter().map(Uuid::to_string).collect(),
            registration_certificate: p.settings.registration_certificate,
            registrar_dataset: p.settings.registrar_dataset.map(Json),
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
    registration_certificate: Option<String>,
    registrar_dataset: Option<Json<Value>>,
}

impl CredentialPurposeInput {
    fn settings(self) -> async_graphql::Result<PurposeSettings> {
        let use_ = match self.use_.as_str() {
            "login" => Use::Login,
            "check" => Use::Check,
            _ => return Err(error(IdentityError::Refused("use is login or check".into()))),
        };
        let trust = self.trust.iter().map(|t| id(t, "the trust configuration")).collect::<Result<_, _>>()?;
        Ok(PurposeSettings {
            name: self.name,
            use_,
            query: self.query.0,
            trust,
            registration_certificate: self.registration_certificate.filter(|c| !c.trim().is_empty()),
            registrar_dataset: self.registrar_dataset.map(|d| d.0).filter(|d| !d.is_null()),
        })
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
    /// Whether an administrator approves each request first (KPR 0022, 10.2).
    approval: bool,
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
            approval: t.settings.approval,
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
    #[graphql(default)]
    approval: bool,
}

impl From<CredentialTypeInput> for TypeSettings {
    fn from(i: CredentialTypeInput) -> Self {
        Self {
            name: i.name,
            title: i.title,
            claims: i.claims,
            formats: i.formats,
            lifetime_secs: i.lifetime_secs,
            approval: i.approval,
        }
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

/// A credential request waiting for an administrator's approval (KPR 0022, 10.2).
#[derive(SimpleObject)]
pub struct DeferredCredentialRequest {
    id: String,
    account: String,
    credential_type: String,
    format: String,
    /// How many credentials it asks for, one per holder key.
    count: u32,
    /// `pending`, `approved` or `declined`.
    state: String,
    created_at: DateTime,
    expires_at: DateTime,
}

impl From<DeferredInfo> for DeferredCredentialRequest {
    fn from(d: DeferredInfo) -> Self {
        Self {
            id: d.id.to_string(),
            account: d.account.to_string(),
            credential_type: d.credential_type.to_string(),
            format: d.format,
            count: d.count,
            state: d.state,
            created_at: d.created_at.into(),
            expires_at: d.expires_at.into(),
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

    /// A wallet's authorization waiting for the person, by the handle the login UI got.
    async fn credential_authorization(
        &self,
        context: &Context<'_>,
        request: String,
    ) -> async_graphql::Result<CredentialAuthorization> {
        let oidc = context.data::<Oidc>()?;
        let view = oidc.credential_authorization(instance(context)?.id, &request).await.map_err(oidc_error)?;
        Ok(view.into())
    }

    /// The tenant's settings as credential issuer (needs `directory.read`).
    async fn credential_issuer_settings(
        &self,
        context: &Context<'_>,
    ) -> async_graphql::Result<CredentialIssuerSettings> {
        let (_, admin) = admin(context).await?;
        let s = context.data::<Oidc>()?.admin_credential_issuer_settings(&admin).await.map_err(oidc_error)?;
        Ok(CredentialIssuerSettings {
            wallet_attestation: s.wallet_attestation.as_str().into(),
            attesters: s.attesters,
        })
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

    /// Credential requests of types that need approval, of one account if named (needs `directory.read`).
    async fn deferred_credential_requests(
        &self,
        context: &Context<'_>,
        account: Option<String>,
    ) -> async_graphql::Result<Vec<DeferredCredentialRequest>> {
        let (_, admin) = admin(context).await?;
        let account = account.as_deref().map(|a| id(a, "the account")).transpose()?;
        Ok(list(context.data::<Oidc>()?.admin_deferred_requests(&admin, account).await.map_err(oidc_error)?))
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
        #[graphql(default)] dc_api: bool,
    ) -> async_graphql::Result<StartedPresentation> {
        let oidc = context.data::<Oidc>()?;
        let purpose = id(&purpose, "the purpose")?;
        let started = oidc
            .start_presentation(&instance(context)?, purpose, same_device, redirect.as_deref(), dc_api)
            .await
            .map_err(oidc_error)?;
        Ok(StartedPresentation {
            id: started.id.to_string(),
            secret: started.secret,
            uri: started.uri,
            request: started.request,
            expires_at: started.expires_at.into(),
        })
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
        let session = context.data::<Identity>()?.session(instance.id, token(context)?).await.map_err(error)?;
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
        settings: CredentialIssuerSettingsInput,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let wallet_attestation = match settings.wallet_attestation.as_str() {
            "off" => WalletAttestation::Off,
            "optional" => WalletAttestation::Optional,
            "required" => WalletAttestation::Required,
            _ => return Err(async_graphql::Error::new("wallet_attestation is off, optional or required")),
        };
        let settings = IssuerSettings { wallet_attestation, attesters: settings.attesters };
        context.data::<Oidc>()?.admin_set_credential_issuer_settings(&admin, &settings).await.map_err(oidc_error)?;
        Ok(true)
    }

    /// Reads a trust configuration's trusted list again now (needs `instance.manage`).
    async fn refresh_credential_trusted_list(
        &self,
        context: &Context<'_>,
        id: String,
    ) -> async_graphql::Result<CredentialTrust> {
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
