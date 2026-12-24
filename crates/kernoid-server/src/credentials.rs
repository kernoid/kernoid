// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials (KPR 0022) over HTTP: the administration and the account's links in REST (with their OpenAPI
//! description), the browser's side of a presentation, and the wallet's endpoints – OpenID4VP's request and response,
//! OpenID4VCI's metadata, token, nonce and credential, the status lists. The wallet's endpoints follow their own
//! standards and are outside the OpenAPI description. Permission checks are `kernoid_passport::credentials::admin`'s.

#![allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]

use std::collections::BTreeMap;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use kernoid_accounts::{IdentityError, InstanceInfo, role::Admin};
use kernoid_passport::{
    Oidc, OidcError,
    credentials::{
        authorization::{AuthorizationView, IssuerSettings, WalletAttestation, WalletHeaders},
        config::{
            ListState, PurposeInfo, PurposeSettings, TrustInfo, TrustSettings, TrustedListSource, TypeInfo,
            TypeSettings, Use,
        },
        deferred::DeferredInfo,
        issuer::{Issued, IssuedInfo, MadeOffer, OfferInfo, StatusListInfo, WalletError},
        keys::{CredentialKeyInfo, KeyPurpose},
        verifier::{CheckResult, CredentialLink, Presented, Started, State as TxState},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    AppState, Client, CurrentInstance, Problem,
    admin::{
        AdminSession, List, PageParams, PageQuery, id as uuid, no_content, part, respond_oidc, tenant::TenantHeader,
    },
    errors::{Answer, Code, Failure},
    graphql::DateTime,
    idempotency::once,
    oidc,
    sessions::{SessionCreated, SessionToken, client_meta},
};

/// The REST routes of credentials, with their OpenAPI description.
pub(crate) fn rest() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(logins))
        .routes(routes!(start))
        .routes(routes!(state))
        .routes(routes!(dc_api))
        .routes(routes!(authorization))
        .routes(routes!(approve_authorization))
        .routes(routes!(decline_authorization))
        .routes(routes!(refresh_trust))
        .routes(routes!(issuer, set_issuer))
        .routes(routes!(result))
        .routes(routes!(session))
        .routes(routes!(own_links, link_own))
        .routes(routes!(unlink_own))
        .routes(routes!(account_links))
        .routes(routes!(unlink_account))
        .routes(routes!(keys, add_key))
        .routes(routes!(key_request))
        .routes(routes!(import_chain))
        .routes(routes!(activate_key))
        .routes(routes!(remove_key))
        .routes(routes!(trusts, add_trust))
        .routes(routes!(change_trust, remove_trust))
        .routes(routes!(purposes, add_purpose))
        .routes(routes!(change_purpose, remove_purpose))
        .routes(routes!(types, add_type))
        .routes(routes!(change_type, remove_type))
        .routes(routes!(offers, make_offer))
        .routes(routes!(withdraw_offer))
        .routes(routes!(issued))
        .routes(routes!(set_status))
        .routes(routes!(deferred_requests))
        .routes(routes!(decide_deferred))
        .routes(routes!(status_lists))
}

/// The wallet's endpoints and the status lists – their own standards, called by wallets and verifiers anywhere.
pub(crate) fn protocol() -> Router<AppState> {
    Router::new()
        .route("/credentials/requests/{id}", get(request_object).post(request_object_posted))
        .route("/credentials/responses/{id}", post(response))
        .route("/credentials/status/{list}", get(status_list))
        .route("/credentials/{tenant}/par", post(par))
        .route("/credentials/{tenant}/authorize", get(authorize))
        .route("/credentials/{tenant}/token", post(token))
        .route("/credentials/{tenant}/nonce", post(nonce))
        .route("/credentials/{tenant}/credential", post(credential))
        .route("/credentials/{tenant}/deferred_credential", post(deferred_credential))
        .route("/credentials/{tenant}/challenge", post(attestation_challenge))
        .route("/.well-known/openid-credential-issuer/credentials/{tenant}", get(issuer_metadata))
        .route("/.well-known/oauth-authorization-server/credentials/{tenant}", get(server_metadata))
}

fn ok<T: Serialize>(value: T) -> Response {
    Json(value).into_response()
}

// ---- Views ----

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "LoginPurpose")]
pub(crate) struct LoginPurposeView {
    id: String,
    name: String,
}

impl From<(Uuid, String)> for LoginPurposeView {
    fn from((id, name): (Uuid, String)) -> Self {
        Self { id: id.to_string(), name }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartPresentation {
    purpose: String,
    /// The wallet is on this device: it sends the browser back to `redirect` with a response code.
    #[serde(default)]
    same_device: bool,
    /// Where the wallet sends the browser back on the same device: the login UI's or the instance's own address.
    redirect: Option<String>,
    /// The browser asks the wallet through the W3C Digital Credentials API: `request` is handed to
    /// `navigator.credentials.get` (protocol `openid4vp-v1-signed`), its answer to `…/dc-api`.
    #[serde(default)]
    dc_api: bool,
}

#[derive(Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "StartedPresentation")]
pub(crate) struct StartedView {
    id: String,
    /// Kept by the browser to read the result – never given to the wallet.
    secret: String,
    /// The wallet's link (`openid4vp://…`): opened on this device, or shown as a QR code across devices; none over
    /// the Digital Credentials API.
    uri: Option<String>,
    /// `uri` as a QR code for a wallet on another device: an SVG image as a `data:` URL, for an `<img>`.
    qr_code: Option<String>,
    /// Over the Digital Credentials API: the signed request object for `navigator.credentials.get`.
    request: Option<String>,
    expires_at: DateTime,
}

impl From<Started> for StartedView {
    fn from(s: Started) -> Self {
        Self {
            id: s.id.to_string(),
            secret: s.secret,
            qr_code: s.uri.as_deref().and_then(qr_code),
            uri: s.uri,
            request: s.request,
            expires_at: s.expires_at.into(),
        }
    }
}

/// `uri` as a QR code (error correction M), drawn as SVG in a `data:` URL – drawn here, so that a login UI needs no QR
/// library; none when the URI is too long for one.
fn qr_code(uri: &str) -> Option<String> {
    use kernoid_codec::base64::STANDARD;
    let code = kernoid_codec::qr::QrCode::encode(uri.as_bytes()).ok()?;
    Some(format!("data:image/svg+xml;base64,{}", STANDARD.encode(code.svg(240))))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DcApiResponse {
    secret: String,
    /// The `data` of the credential `navigator.credentials.get` returned (`{"response": "<JWE>"}`).
    #[schema(value_type = Object)]
    data: Map<String, Value>,
}

/// A tenant's settings as credential issuer (KPR 0022, 10.3).
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "CredentialIssuerSettings", input_name = "CredentialIssuerSettingsInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct IssuerSettingsView {
    /// `off`, `optional` or `required`: whether wallets must attest themselves.
    wallet_attestation: String,
    /// The certification authorities (PEM) of the wallet providers whose attestations are taken.
    #[serde(default)]
    #[graphql(default)]
    attesters: Vec<String>,
}

impl From<IssuerSettings> for IssuerSettingsView {
    fn from(s: IssuerSettings) -> Self {
        Self { wallet_attestation: s.wallet_attestation.as_str().into(), attesters: s.attesters }
    }
}

impl TryFrom<IssuerSettingsView> for IssuerSettings {
    type Error = OidcError;

    fn try_from(view: IssuerSettingsView) -> Result<Self, OidcError> {
        let wallet_attestation = match view.wallet_attestation.as_str() {
            "off" => WalletAttestation::Off,
            "optional" => WalletAttestation::Optional,
            "required" => WalletAttestation::Required,
            _ => return Err(OidcError::InvalidRequest("wallet_attestation is off, optional or required".into())),
        };
        Ok(Self { wallet_attestation, attesters: view.attesters })
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizationHandle {
    /// The handle the login UI got in its fragment (`#request=…`).
    request: String,
}

/// An authorization of a wallet waiting for the person (OpenID4VCI's authorization code flow).
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialAuthorization")]
pub(crate) struct AuthorizationInfoView {
    tenant: String,
    tenant_name: String,
    credential_type: String,
    type_name: String,
    title: String,
    /// What the wallet calls itself – unchecked unless `attested`.
    client_id: String,
    /// A wallet provider the tenant trusts attested the wallet.
    attested: bool,
    expires_at: DateTime,
}

impl From<AuthorizationView> for AuthorizationInfoView {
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

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct WalletRedirect {
    /// Where to send the browser: the wallet's redirect URI with the code or the error.
    redirect: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PresentationSecret {
    secret: String,
    /// On the same device: the `response_code` the wallet's redirect carried in its fragment.
    response_code: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct StateView {
    /// `waiting`, `sent` (the wallet fetched the request), `done` or `failed`.
    state: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PresentedCredential")]
pub(crate) struct PresentedView {
    query_id: String,
    /// `dc+sd-jwt` or `mso_mdoc`.
    format: String,
    /// The `vct` or doctype.
    credential_type: String,
    /// The issuer's certificate subject (or the `iss` of an SD-JWT VC).
    issuer: String,
    /// Only the claims the purpose asked for.
    #[schema(value_type = Object)]
    claims: Value,
}

impl From<Presented> for PresentedView {
    fn from(p: Presented) -> Self {
        Self {
            query_id: p.query_id,
            format: p.format,
            credential_type: p.credential_type,
            issuer: p.issuer,
            claims: p.claims,
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "PresentationResult")]
pub(crate) struct CheckResultView {
    purpose: String,
    credentials: Vec<PresentedView>,
    verified_at: DateTime,
}

impl From<CheckResult> for CheckResultView {
    fn from(r: CheckResult) -> Self {
        Self {
            purpose: r.purpose.to_string(),
            credentials: r.credentials.into_iter().map(Into::into).collect(),
            verified_at: r.verified_at.into(),
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PresentationLogin {
    secret: String,
    response_code: Option<String>,
    /// For browsers: keep the session in an HttpOnly cookie instead of answering with the token.
    #[serde(default)]
    cookie: bool,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkPresentation {
    /// The presentation of a login purpose, done.
    presentation: String,
    secret: String,
    response_code: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialLink")]
pub(crate) struct CredentialLinkView {
    pub(crate) id: String,
    trust: String,
    trust_name: Option<String>,
    created_at: DateTime,
}

impl From<CredentialLink> for CredentialLinkView {
    fn from(link: CredentialLink) -> Self {
        Self {
            id: link.id.to_string(),
            trust: link.trust.to_string(),
            trust_name: link.trust_name,
            created_at: link.created_at.into(),
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialKey")]
pub(crate) struct CredentialKeyView {
    pub(crate) id: String,
    /// `access` (signs requests to wallets) or `issuing` (signs credentials and status lists).
    purpose: String,
    active: bool,
    created_at: DateTime,
    /// The subjects of the chain, leaf first.
    chain: Vec<String>,
    chain_pem: String,
    /// The certification authority kernoid made for the key, until a chain is imported – what wallets or verifiers
    /// are told to trust.
    anchor_pem: Option<String>,
    /// SHA-256 of the leaf, base64url: the `x509_hash:` client identifier.
    leaf_hash: String,
}

impl From<CredentialKeyInfo> for CredentialKeyView {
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

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewCredentialKey {
    /// `access` or `issuing`.
    purpose: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct KeyRequestView {
    /// A PKCS #10 request (PEM) for the key, to be certified by the operator's certification authority.
    request: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainImport {
    /// The certificates in PEM, leaf first; the leaf must certify the key.
    chain: String,
}

/// What a trust configuration says (KPR 0022, 9.1).
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "CredentialTrustSettings", input_name = "CredentialTrustInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustBody {
    name: String,
    /// `dc+sd-jwt` or `mso_mdoc`.
    format: String,
    /// The `vct` or doctype trusted.
    credential_type: String,
    /// The issuers' certification authorities in PEM.
    anchors: Vec<String>,
    /// Claims (as paths) that name the person, for logins; empty for checks only.
    #[serde(default)]
    #[graphql(default)]
    subject_claims: Vec<Vec<String>>,
    /// A trusted list whose granted services are anchors too (KPR 0022, 9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_list: Option<TrustedListView>,
}

/// A trust configuration.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialTrust")]
pub(crate) struct TrustView {
    pub(crate) id: String,
    #[serde(flatten)]
    #[graphql(flatten)]
    settings: TrustBody,
    /// What the trusted list gave when it was read last.
    #[serde(skip_serializing_if = "Option::is_none")]
    list_state: Option<ListStateView>,
}

/// Where a trusted list is and whose signature it must carry (ETSI TS 119 612 with XAdES).
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "CredentialTrustedList", input_name = "CredentialTrustedListInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustedListView {
    /// The list's HTTPS address.
    url: String,
    /// The certificates (PEM) the list must be signed with.
    signers: Vec<String>,
    /// The list is a list of lists: the anchors come from the lists it points to.
    #[serde(default)]
    #[graphql(default)]
    list_of_lists: bool,
    /// Of a list of lists, the territories read (all when empty).
    #[serde(default)]
    #[graphql(default)]
    territories: Vec<String>,
    /// The service types whose certificates are anchors (all when empty).
    #[serde(default)]
    #[graphql(default)]
    service_types: Vec<String>,
}

/// The state of a trusted list.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialTrustedListState")]
pub(crate) struct ListStateView {
    /// The anchors it gave, in PEM.
    anchors: Vec<String>,
    /// How many lists were read.
    lists: i32,
    next_update: Option<DateTime>,
    fetched_at: Option<DateTime>,
    checked_at: DateTime,
    /// Why the last attempt failed; the anchors read before are used until `next_update`.
    error: Option<String>,
}

impl From<ListState> for ListStateView {
    fn from(l: ListState) -> Self {
        Self {
            anchors: l.anchors.iter().map(|d| kernoid_codec::x509::pem::encode("CERTIFICATE", d)).collect(),
            lists: l.lists,
            next_update: l.next_update.map(Into::into),
            fetched_at: l.fetched_at.map(Into::into),
            checked_at: l.checked_at.into(),
            error: l.error,
        }
    }
}

impl From<TrustInfo> for TrustView {
    fn from(t: TrustInfo) -> Self {
        let settings = TrustBody {
            name: t.settings.name,
            format: t.settings.format,
            credential_type: t.settings.credential_type,
            anchors: t.settings.anchors,
            subject_claims: t.settings.subject_claims,
            trusted_list: t.settings.trusted_list.map(|l| TrustedListView {
                url: l.url,
                signers: l.signers,
                list_of_lists: l.list_of_lists,
                territories: l.territories,
                service_types: l.service_types,
            }),
        };
        Self { id: t.id.to_string(), settings, list_state: t.list.map(ListStateView::from) }
    }
}

impl From<TrustBody> for TrustSettings {
    fn from(v: TrustBody) -> Self {
        Self {
            name: v.name,
            format: v.format,
            credential_type: v.credential_type,
            anchors: v.anchors,
            subject_claims: v.subject_claims,
            trusted_list: v.trusted_list.map(|l| TrustedListSource {
                url: l.url,
                signers: l.signers,
                list_of_lists: l.list_of_lists,
                territories: l.territories,
                service_types: l.service_types,
            }),
        }
    }
}

/// What a purpose of the tenant asks of a wallet, and why (KPR 0022, 9.2).
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "CredentialPurposeSettings", input_name = "CredentialPurposeInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct PurposeBody {
    name: String,
    /// `login` or `check`.
    #[serde(rename = "use")]
    #[graphql(name = "use")]
    use_: String,
    /// The DCQL query.
    #[schema(value_type = Object)]
    query: Value,
    /// The trust configurations its credentials are checked with.
    trust: Vec<String>,
    /// Its registration certificate (a JWT of `typ` `rc-wrp+jwt`), sent to wallets in `verifier_info`; the query may
    /// ask for nothing it does not register (KPR 0022, 9.3).
    #[serde(default)]
    registration_certificate: Option<String>,
    /// Its registrar's dataset, sent to wallets in `verifier_info` as `registrar_dataset` (KPR 0022, 9.3).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    registrar_dataset: Option<Value>,
}

/// A purpose of the tenant.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialPurpose")]
pub(crate) struct PurposeView {
    pub(crate) id: String,
    #[serde(flatten)]
    #[graphql(flatten)]
    settings: PurposeBody,
}

impl From<PurposeInfo> for PurposeView {
    fn from(p: PurposeInfo) -> Self {
        let settings = PurposeBody {
            name: p.settings.name,
            use_: p.settings.use_.as_str().into(),
            query: p.settings.query,
            trust: p.settings.trust.iter().map(Uuid::to_string).collect(),
            registration_certificate: p.settings.registration_certificate,
            registrar_dataset: p.settings.registrar_dataset,
        };
        Self { id: p.id.to_string(), settings }
    }
}

impl TryFrom<PurposeBody> for PurposeSettings {
    type Error = OidcError;

    fn try_from(body: PurposeBody) -> Result<Self, OidcError> {
        let use_ = match body.use_.as_str() {
            "login" => Use::Login,
            "check" => Use::Check,
            _ => return Err(OidcError::InvalidRequest("use is login or check".into())),
        };
        let trust = body.trust.iter().map(|t| uuid(t, "the trust configuration")).collect::<Result<_, _>>()?;
        Ok(Self {
            name: body.name,
            use_,
            query: body.query,
            trust,
            registration_certificate: body.registration_certificate.filter(|c| !c.trim().is_empty()),
            registrar_dataset: body.registrar_dataset.filter(|d| !d.is_null()),
        })
    }
}

/// What a credential type is (KPR 0022, 10.1).
#[derive(
    Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, async_graphql::SimpleObject, async_graphql::InputObject,
)]
#[graphql(name = "CredentialTypeSettings", input_name = "CredentialTypeInput")]
#[serde(deny_unknown_fields)]
pub(crate) struct TypeBody {
    /// A slug: lower-case letters, digits and `-`; part of `vct` and doctype, never changed.
    name: String,
    title: String,
    /// Of `tenant`, `name`, `email`, `roles`.
    claims: Vec<String>,
    /// Of `dc+sd-jwt`, `mso_mdoc`.
    formats: Vec<String>,
    /// How long a credential is valid, in seconds.
    lifetime_secs: u32,
    /// Whether an administrator approves each request first; the wallet fetches it from the deferred credential
    /// endpoint (KPR 0022, 10.2).
    #[serde(default)]
    #[graphql(default)]
    approval: bool,
}

/// A credential type the tenant issues.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialType")]
pub(crate) struct TypeView {
    pub(crate) id: String,
    #[serde(flatten)]
    #[graphql(flatten)]
    settings: TypeBody,
}

impl From<TypeInfo> for TypeView {
    fn from(t: TypeInfo) -> Self {
        let settings = TypeBody {
            name: t.settings.name,
            title: t.settings.title,
            claims: t.settings.claims,
            formats: t.settings.formats,
            lifetime_secs: t.settings.lifetime_secs,
            approval: t.settings.approval,
        };
        Self { id: t.id.to_string(), settings }
    }
}

impl From<TypeBody> for TypeSettings {
    fn from(v: TypeBody) -> Self {
        Self {
            name: v.name,
            title: v.title,
            claims: v.claims,
            formats: v.formats,
            lifetime_secs: v.lifetime_secs,
            approval: v.approval,
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewOffer {
    account: String,
    credential_type: String,
    /// Ask the wallet for a transaction code, shown once in the answer.
    #[serde(default)]
    tx_code: bool,
}

#[derive(Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "MadeCredentialOffer")]
pub(crate) struct MadeOfferView {
    id: String,
    /// `openid-credential-offer://…`: a link or a QR code for the wallet, shown this once.
    uri: Option<String>,
    /// Shown this once; to be told to the person apart from the offer.
    tx_code: Option<String>,
    expires_at: DateTime,
}

impl From<MadeOffer> for MadeOfferView {
    fn from(made: MadeOffer) -> Self {
        Self {
            id: made.id.to_string(),
            uri: Some(once(made.uri)),
            tx_code: made.tx_code.map(once),
            expires_at: made.expires_at.into(),
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialOffer")]
pub(crate) struct OfferView {
    pub(crate) id: String,
    account: String,
    credential_type: String,
    created_at: DateTime,
    expires_at: DateTime,
    redeemed_at: Option<DateTime>,
    withdrawn: bool,
}

impl From<OfferInfo> for OfferView {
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

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "IssuedCredential")]
pub(crate) struct IssuedView {
    pub(crate) id: String,
    account: String,
    credential_type: String,
    format: String,
    /// 0 valid, 1 revoked, 2 suspended.
    status: u8,
    issued_at: DateTime,
    expires_at: DateTime,
}

impl From<IssuedInfo> for IssuedView {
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
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "DeferredCredentialRequest")]
pub(crate) struct DeferredView {
    pub(crate) id: String,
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

impl From<DeferredInfo> for DeferredView {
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

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeferredDecision {
    /// Issue (`true`) or decline (`false`).
    approve: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusChange {
    /// 0 valid, 1 revoked (for good), 2 suspended.
    status: u8,
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "CredentialStatusList")]
pub(crate) struct StatusListView {
    pub(crate) id: String,
    size: u32,
    used: u32,
    updated_at: DateTime,
    uri: String,
}

impl From<StatusListInfo> for StatusListView {
    fn from(s: StatusListInfo) -> Self {
        Self { id: s.id.to_string(), size: s.size, used: s.used, updated_at: s.updated_at.into(), uri: s.uri }
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub(crate) struct AccountFilter {
    /// Only those of this account.
    account: Option<String>,
}

fn account_filter(filter: &AccountFilter) -> Result<Option<Uuid>, IdentityError> {
    filter.account.as_deref().map(|a| uuid(a, "the account")).transpose()
}

// ---- What both APIs answer after adding something: the object as it is listed ----

fn found<T, V: From<T>>(list: Vec<T>, is: impl Fn(&T) -> bool) -> Result<V, OidcError> {
    let item = list.into_iter().find(is);
    Ok(item.ok_or(OidcError::Identity(IdentityError::NotFound("the object")))?.into())
}

fn respond_created<V: Serialize>(result: Result<V, OidcError>) -> Response {
    respond_oidc(result, |view| (StatusCode::CREATED, Json(view)).into_response())
}

pub(crate) async fn new_key(
    oidc: &Oidc,
    admin: &Admin,
    instance: &InstanceInfo,
    purpose: KeyPurpose,
) -> Result<CredentialKeyView, OidcError> {
    let id = oidc.admin_add_credential_key(admin, instance, purpose).await?;
    found(oidc.admin_credential_keys(&admin.reading()).await?, |key| key.id == id)
}

pub(crate) async fn new_trust(oidc: &Oidc, admin: &Admin, settings: &TrustSettings) -> Result<TrustView, OidcError> {
    let id = oidc.admin_add_credential_trust(admin, settings).await?;
    found(oidc.admin_credential_trusts(&admin.reading()).await?, |trust| trust.id == id)
}

pub(crate) async fn new_purpose(oidc: &Oidc, admin: &Admin, body: PurposeBody) -> Result<PurposeView, OidcError> {
    let id = oidc.admin_add_credential_purpose(admin, &body.try_into()?).await?;
    found(oidc.admin_credential_purposes(&admin.reading()).await?, |purpose| purpose.id == id)
}

pub(crate) async fn new_type(oidc: &Oidc, admin: &Admin, settings: &TypeSettings) -> Result<TypeView, OidcError> {
    let id = oidc.admin_add_credential_type(admin, settings).await?;
    found(oidc.admin_credential_types(&admin.reading()).await?, |kind| kind.id == id)
}

// ---- Presentations in the browser ----

/// The purposes of the instance's tenants that log in with a credential – what the login UI offers.
#[utoipa::path(get, path = "/v1/credentials/logins", tag = "credentials", security(()),
    responses((status = 200, body = [LoginPurposeView])))]
pub(crate) async fn logins(State(state): State<AppState>, CurrentInstance(instance): CurrentInstance) -> Response {
    respond_oidc(state.oidc.login_purposes(instance.id).await, |list| {
        ok(list.into_iter().map(LoginPurposeView::from).collect::<Vec<_>>())
    })
}

/// Starts a presentation for a purpose: open `uri` on this device, or show it as a QR code; keep `secret`.
#[utoipa::path(post, path = "/v1/credentials/presentations", tag = "credentials", security(()), request_body = StartPresentation,
    responses((status = 201, body = StartedView), (status = 404, body = Problem)))]
pub(crate) async fn start(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Json(body): Json<StartPresentation>,
) -> Answer<Response> {
    let purpose = uuid(&body.purpose, "the purpose")?;
    Ok(respond_oidc(
        state
            .oidc
            .start_presentation(&instance, purpose, body.same_device, body.redirect.as_deref(), body.dc_api)
            .await,
        |s| (StatusCode::CREATED, Json(StartedView::from(s))).into_response(),
    ))
}

/// The answer the browser got from the Digital Credentials API, verified against the origins the request named.
#[utoipa::path(post, path = "/v1/credentials/presentations/{id}/dc-api", tag = "credentials", security(()),
    request_body = DcApiResponse, responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn dc_api(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
    Json(body): Json<DcApiResponse>,
) -> Answer<Response> {
    let id = uuid(&id, "the presentation")?;
    Ok(respond_oidc(state.oidc.receive_dc_api_presentation(&instance, id, &body.secret, &body.data).await, no_content))
}

/// A wallet's authorization waiting for the person – what the login UI shows before asking.
#[utoipa::path(post, path = "/v1/credentials/authorization", tag = "credentials", security(()), request_body = AuthorizationHandle,
    responses((status = 200, body = AuthorizationInfoView), (status = 404, body = Problem)))]
pub(crate) async fn authorization(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Json(body): Json<AuthorizationHandle>,
) -> Response {
    respond_oidc(state.oidc.credential_authorization(instance.id, &body.request).await, |v| {
        ok(AuthorizationInfoView::from(v))
    })
}

/// The session's account agrees: the wallet gets a code for a credential of it.
#[utoipa::path(post, path = "/v1/credentials/authorization/approve", tag = "credentials",
    request_body = AuthorizationHandle,
    responses((status = 200, body = WalletRedirect), (status = 401, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn approve_authorization(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Json(body): Json<AuthorizationHandle>,
) -> Answer<Response> {
    let session = state.identity.data_session(instance.id, &token).await?;
    let decided = state.oidc.decide_credential_authorization(&instance, &body.request, Some(session.account.id)).await;
    Ok(respond_oidc(decided, |redirect| ok(WalletRedirect { redirect })))
}

/// The person declines: the wallet gets `access_denied`.
#[utoipa::path(post, path = "/v1/credentials/authorization/decline", tag = "credentials", security(()),
    request_body = AuthorizationHandle, responses((status = 200, body = WalletRedirect), (status = 404, body = Problem)))]
pub(crate) async fn decline_authorization(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Json(body): Json<AuthorizationHandle>,
) -> Response {
    let decided = state.oidc.decide_credential_authorization(&instance, &body.request, None).await;
    respond_oidc(decided, |redirect| ok(WalletRedirect { redirect }))
}

pub(crate) fn state_name(state: TxState) -> &'static str {
    match state {
        TxState::Waiting => "waiting",
        TxState::Sent => "sent",
        TxState::Done => "done",
        TxState::Failed => "failed",
    }
}

/// Where a presentation stands – for the browser waiting for the wallet.
#[utoipa::path(post, path = "/v1/credentials/presentations/{id}/state", tag = "credentials", security(()),
    request_body = PresentationSecret, responses((status = 200, body = StateView), (status = 404, body = Problem)))]
pub(crate) async fn state(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
    Json(body): Json<PresentationSecret>,
) -> Answer<Response> {
    let id = uuid(&id, "the presentation")?;
    Ok(respond_oidc(state.oidc.presentation_state(instance.id, id, &body.secret).await, |s| {
        ok(StateView { state: state_name(s).into() })
    }))
}

/// The claims of a check, once.
#[utoipa::path(post, path = "/v1/credentials/presentations/{id}/result", tag = "credentials", security(()),
    request_body = PresentationSecret, responses((status = 200, body = CheckResultView), (status = 404, body = Problem)))]
pub(crate) async fn result(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
    Json(body): Json<PresentationSecret>,
) -> Answer<Response> {
    let id = uuid(&id, "the presentation")?;
    Ok(respond_oidc(
        state.oidc.presentation_result(instance.id, id, &body.secret, body.response_code.as_deref()).await,
        |r| ok(CheckResultView::from(r)),
    ))
}

/// A session for the account the presented credential is linked to – once.
#[utoipa::path(post, path = "/v1/credentials/presentations/{id}/session", tag = "credentials", security(()),
    request_body = PresentationLogin, responses(
        (status = 201, body = SessionCreated),
        (status = 401, description = "no account is linked to the credential", body = Problem),
    ))]
pub(crate) async fn session(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PresentationLogin>,
) -> Answer<Response> {
    let id = uuid(&id, "the presentation")?;
    let meta = client_meta(client.as_ref().map(|c| &c.0), &headers);
    Ok(
        match state
            .oidc
            .login_with_presentation(instance.id, id, &body.secret, body.response_code.as_deref(), &meta)
            .await
        {
            Ok(new) => {
                let set = body.cookie.then(|| crate::cookie::set(&state, &new.token, new.expires_at));
                let mut session = SessionCreated::from(new);
                if set.is_some() {
                    session = session.without_token();
                }
                let mut response = (StatusCode::CREATED, Json(session)).into_response();
                if let Some(set) = set {
                    response.headers_mut().insert(header::SET_COOKIE, set);
                }
                response
            }
            Err(error) => oidc::problem(error),
        },
    )
}

// ---- The account's own links ----

/// The credentials linked to the session's account as logins.
#[utoipa::path(get, path = "/v1/account/credential-links", tag = "account",
    responses((status = 200, body = [CredentialLinkView]), (status = 401, body = Problem)))]
pub(crate) async fn own_links(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
) -> Answer<Response> {
    let session = state.identity.own_session(instance.id, &token).await?;
    Ok(respond_oidc(state.oidc.credential_links(session.account.id).await, |list| {
        ok(list.into_iter().map(CredentialLinkView::from).collect::<Vec<_>>())
    }))
}

/// Links the credential of a finished login presentation to the session's account (needs a recent login, with a second factor if
/// the account has one).
#[utoipa::path(post, path = "/v1/account/credential-links", tag = "account", request_body = LinkPresentation,
    responses((status = 201, body = CredentialLinkView), (status = 401, body = Problem)))]
pub(crate) async fn link_own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Json(body): Json<LinkPresentation>,
) -> Answer<Response> {
    let session = state.identity.factor_session(instance.id, &token).await?;
    let id = uuid(&body.presentation, "the presentation")?;
    let account = session.account.id;
    let creator = account.to_string();
    let linked = state
        .oidc
        .link_presentation(instance.id, account, id, &body.secret, body.response_code.as_deref(), &creator)
        .await;
    let linked = match linked {
        Ok(linked) => state.oidc.credential_links(account).await.map(|list| list.into_iter().find(|l| l.id == linked)),
        Err(error) => Err(error),
    };
    let missing = || IdentityError::NotFound("the link").into();
    Ok(respond_oidc(linked.and_then(|link| link.ok_or_else(missing)), |link| {
        (StatusCode::CREATED, Json(CredentialLinkView::from(link))).into_response()
    }))
}

/// Removes a credential linked to the session's account (needs a recent login, with a second factor if
/// the account has one).
#[utoipa::path(delete, path = "/v1/account/credential-links/{id}", tag = "account",
    responses((status = 204), (status = 401, body = Problem), (status = 404, body = Problem)))]
pub(crate) async fn unlink_own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Path(id): Path<String>,
) -> Answer<Response> {
    let session = state.identity.factor_session(instance.id, &token).await?;
    let id = uuid(&id, "the link")?;
    let account = session.account.id;
    Ok(respond_oidc(state.oidc.unlink_credential(account, id, &account.to_string()).await, no_content))
}

// ---- Administration ----

/// The credentials linked to an account as logins (needs `directory.read`).
#[utoipa::path(get, path = "/v1/accounts/{id}/credential-links", tag = "credentials", params(TenantHeader, PageParams),
    responses((status = 200, body = List<CredentialLinkView>)))]
pub(crate) async fn account_links(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Answer<Response> {
    let account = uuid(&account, "the account")?;
    Ok(part::<CredentialLinkView, _>(&page, state.oidc.admin_credential_links(&admin, account).await, |view| {
        view.id.clone()
    }))
}

/// Removes a credential linked to an account (needs `accounts.manage`).
#[utoipa::path(delete, path = "/v1/accounts/{id}/credential-links/{link}", tag = "credentials", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn unlink_account(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, link)): Path<(String, String)>,
) -> Answer<Response> {
    let (account, link) = (uuid(&account, "the account")?, uuid(&link, "the link")?);
    Ok(respond_oidc(state.oidc.admin_unlink_credential(&admin, account, link).await, no_content))
}

/// The instance's keys of credentials (needs `instance.read`).
#[utoipa::path(get, path = "/v1/credentials/keys", tag = "credentials", params(PageParams),
    responses((status = 200, body = List<CredentialKeyView>)))]
pub(crate) async fn keys(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<CredentialKeyView, _>(&page, state.oidc.admin_credential_keys(&admin).await, |view| view.id.clone())
}

/// Adds a key, not active yet (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/credentials/keys", tag = "credentials", request_body = NewCredentialKey,
    responses((status = 201, body = CredentialKeyView), (status = 400, body = Problem)))]
pub(crate) async fn add_key(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewCredentialKey>,
) -> Response {
    let Some(purpose) = KeyPurpose::parse(&body.purpose) else {
        return Failure::new(Code::BadRequest, "purpose is access or issuing").at("purpose").into_response();
    };
    respond_created(new_key(&state.oidc, &admin, &instance, purpose).await)
}

/// A certificate request for a key, for the operator's certification authority (needs `instance.manage`).
#[utoipa::path(get, path = "/v1/credentials/keys/{id}/request", tag = "credentials",
    responses((status = 200, body = KeyRequestView), (status = 404, body = Problem)))]
pub(crate) async fn key_request(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the key")?;
    Ok(respond_oidc(state.oidc.admin_credential_key_request(&admin, &instance, id).await, |request| {
        ok(KeyRequestView { request })
    }))
}

/// Sets the certificate chain of a key, leaf first (needs `instance.manage`).
#[utoipa::path(put, path = "/v1/credentials/keys/{id}/chain", tag = "credentials", request_body = ChainImport,
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn import_chain(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
    Json(body): Json<ChainImport>,
) -> Answer<Response> {
    let id = uuid(&id, "the key")?;
    Ok(respond_oidc(state.oidc.admin_import_credential_chain(&admin, id, &body.chain).await, no_content))
}

/// Makes a key the active one of its purpose (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/credentials/keys/{id}/activate", tag = "credentials",
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn activate_key(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the key")?;
    Ok(respond_oidc(state.oidc.admin_activate_credential_key(&admin, id).await, no_content))
}

/// Removes a key that is not active (needs `instance.manage`).
#[utoipa::path(delete, path = "/v1/credentials/keys/{id}", tag = "credentials",
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn remove_key(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the key")?;
    Ok(respond_oidc(state.oidc.admin_remove_credential_key(&admin, id).await, no_content))
}

/// The instance's trust configurations (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/trust", tag = "credentials", params(PageParams), responses((status = 200, body = List<TrustView>)))]
pub(crate) async fn trusts(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<TrustView, _>(&page, state.oidc.admin_credential_trusts(&admin).await, |view| view.id.clone())
}

/// Adds a trust configuration (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/credentials/trust", tag = "credentials", request_body = TrustBody,
    responses((status = 201, body = TrustView), (status = 400, body = Problem)))]
pub(crate) async fn add_trust(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<TrustBody>,
) -> Response {
    respond_created(new_trust(&state.oidc, &admin, &body.into()).await)
}

/// Replaces a trust configuration (needs `instance.manage`).
#[utoipa::path(put, path = "/v1/credentials/trust/{id}", tag = "credentials", request_body = TrustBody,
    responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn change_trust(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
    Json(body): Json<TrustBody>,
) -> Answer<Response> {
    let id = uuid(&id, "the trust configuration")?;
    Ok(respond_oidc(state.oidc.admin_change_credential_trust(&admin, id, &body.into()).await, no_content))
}

/// Removes a trust configuration (needs `instance.manage`).
#[utoipa::path(delete, path = "/v1/credentials/trust/{id}", tag = "credentials",
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn remove_trust(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the trust configuration")?;
    Ok(respond_oidc(state.oidc.admin_remove_credential_trust(&admin, id).await, no_content))
}

/// Reads a trust configuration's trusted list again now (needs `instance.manage`).
#[utoipa::path(post, path = "/v1/credentials/trust/{id}/refresh", tag = "credentials",
    responses((status = 200, body = TrustView), (status = 404, body = Problem)))]
pub(crate) async fn refresh_trust(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the trust configuration")?;
    Ok(respond_oidc(state.oidc.admin_refresh_trusted_list(&admin, id).await, |t| ok(TrustView::from(t))))
}

/// The tenant's settings as credential issuer (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/issuer", tag = "credentials", params(TenantHeader),
    responses((status = 200, body = IssuerSettingsView)))]
pub(crate) async fn issuer(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Response {
    respond_oidc(state.oidc.admin_credential_issuer_settings(&admin).await, |s| ok(IssuerSettingsView::from(s)))
}

/// Replaces the tenant's settings as credential issuer (needs `identity_providers.manage`).
#[utoipa::path(put, path = "/v1/credentials/issuer", tag = "credentials", params(TenantHeader),
    request_body = IssuerSettingsView, responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn set_issuer(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<IssuerSettingsView>,
) -> Answer<Response> {
    let settings = body.try_into()?;
    Ok(respond_oidc(state.oidc.admin_set_credential_issuer_settings(&admin, &settings).await, no_content))
}

/// The tenant's purposes (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/purposes", tag = "credentials", params(TenantHeader, PageParams),
    responses((status = 200, body = List<PurposeView>)))]
pub(crate) async fn purposes(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<PurposeView, _>(&page, state.oidc.admin_credential_purposes(&admin).await, |view| view.id.clone())
}

/// Adds a purpose (needs `identity_providers.manage`).
#[utoipa::path(post, path = "/v1/credentials/purposes", tag = "credentials", params(TenantHeader),
    request_body = PurposeBody, responses((status = 201, body = PurposeView), (status = 400, body = Problem)))]
pub(crate) async fn add_purpose(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<PurposeBody>,
) -> Response {
    respond_created(new_purpose(&state.oidc, &admin, body).await)
}

/// Replaces a purpose (needs `identity_providers.manage`).
#[utoipa::path(put, path = "/v1/credentials/purposes/{id}", tag = "credentials", params(TenantHeader),
    request_body = PurposeBody, responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn change_purpose(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
    Json(body): Json<PurposeBody>,
) -> Answer<Response> {
    let (id, settings) = (uuid(&id, "the purpose")?, body.try_into()?);
    Ok(respond_oidc(state.oidc.admin_change_credential_purpose(&admin, id, &settings).await, no_content))
}

/// Removes a purpose (needs `identity_providers.manage`).
#[utoipa::path(delete, path = "/v1/credentials/purposes/{id}", tag = "credentials", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn remove_purpose(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the purpose")?;
    Ok(respond_oidc(state.oidc.admin_remove_credential_purpose(&admin, id).await, no_content))
}

/// The tenant's credential types (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/types", tag = "credentials", params(TenantHeader, PageParams),
    responses((status = 200, body = List<TypeView>)))]
pub(crate) async fn types(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<TypeView, _>(&page, state.oidc.admin_credential_types(&admin).await, |view| view.id.clone())
}

/// Adds a credential type (needs `identity_providers.manage`).
#[utoipa::path(post, path = "/v1/credentials/types", tag = "credentials", params(TenantHeader), request_body = TypeBody,
    responses((status = 201, body = TypeView), (status = 400, body = Problem)))]
pub(crate) async fn add_type(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<TypeBody>,
) -> Response {
    respond_created(new_type(&state.oidc, &admin, &body.into()).await)
}

/// Replaces a credential type – its name stays (needs `identity_providers.manage`).
#[utoipa::path(put, path = "/v1/credentials/types/{id}", tag = "credentials", params(TenantHeader),
    request_body = TypeBody, responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn change_type(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
    Json(body): Json<TypeBody>,
) -> Answer<Response> {
    let id = uuid(&id, "the credential type")?;
    Ok(respond_oidc(state.oidc.admin_change_credential_type(&admin, id, &body.into()).await, no_content))
}

/// Removes a credential type (needs `identity_providers.manage`).
#[utoipa::path(delete, path = "/v1/credentials/types/{id}", tag = "credentials", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn remove_type(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the credential type")?;
    Ok(respond_oidc(state.oidc.admin_remove_credential_type(&admin, id).await, no_content))
}

/// The tenant's offers (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/offers", tag = "credentials", params(TenantHeader, AccountFilter, PageParams),
    responses((status = 200, body = List<OfferView>)))]
pub(crate) async fn offers(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Query(filter): Query<AccountFilter>,
) -> Answer<Response> {
    let account = account_filter(&filter)?;
    Ok(part::<OfferView, _>(&page, state.oidc.admin_credential_offers(&admin, account).await, |view| view.id.clone()))
}

/// Offers a credential of a type to an account's wallet (needs `accounts.manage`).
#[utoipa::path(post, path = "/v1/credentials/offers", tag = "credentials", params(TenantHeader), request_body = NewOffer,
    responses((status = 201, body = MadeOfferView), (status = 404, body = Problem)))]
pub(crate) async fn make_offer(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewOffer>,
) -> Answer<Response> {
    let (account, kind) = (uuid(&body.account, "the account")?, uuid(&body.credential_type, "the type")?);
    Ok(respond_oidc(
        state.oidc.admin_make_credential_offer(&admin, &instance, account, kind, body.tx_code).await,
        |made| (StatusCode::CREATED, Json(MadeOfferView::from(made))).into_response(),
    ))
}

/// Withdraws an offer not redeemed yet (needs `accounts.manage`).
#[utoipa::path(delete, path = "/v1/credentials/offers/{id}", tag = "credentials", params(TenantHeader),
    responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn withdraw_offer(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
) -> Answer<Response> {
    let id = uuid(&id, "the offer")?;
    Ok(respond_oidc(state.oidc.admin_withdraw_credential_offer(&admin, id).await, no_content))
}

/// The credentials the tenant issued (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/issued", tag = "credentials", params(TenantHeader, AccountFilter, PageParams),
    responses((status = 200, body = List<IssuedView>)))]
pub(crate) async fn issued(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Query(filter): Query<AccountFilter>,
) -> Answer<Response> {
    let account = account_filter(&filter)?;
    Ok(part::<IssuedView, _>(&page, state.oidc.admin_issued_credentials(&admin, account).await, |view| view.id.clone()))
}

/// Revokes, suspends or reinstates an issued credential – revoked stays revoked (needs `accounts.manage`).
#[utoipa::path(put, path = "/v1/credentials/issued/{id}/status", tag = "credentials", params(TenantHeader),
    request_body = StatusChange, responses((status = 204), (status = 400, body = Problem)))]
pub(crate) async fn set_status(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
    Json(body): Json<StatusChange>,
) -> Answer<Response> {
    let id = uuid(&id, "the credential")?;
    Ok(respond_oidc(state.oidc.admin_set_issued_status(&admin, id, body.status).await, no_content))
}

/// Credential requests of types that need approval (needs `directory.read`).
#[utoipa::path(get, path = "/v1/credentials/deferred", tag = "credentials", params(TenantHeader, AccountFilter, PageParams),
    responses((status = 200, body = List<DeferredView>)))]
pub(crate) async fn deferred_requests(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Query(filter): Query<AccountFilter>,
) -> Answer<Response> {
    let account = account_filter(&filter)?;
    Ok(part::<DeferredView, _>(&page, state.oidc.admin_deferred_requests(&admin, account).await, |view| {
        view.id.clone()
    }))
}

/// Approves or declines a waiting credential request; the wallet fetches what was approved (needs
/// `accounts.manage`).
#[utoipa::path(post, path = "/v1/credentials/deferred/{id}/decision", tag = "credentials", params(TenantHeader),
    request_body = DeferredDecision, responses((status = 204), (status = 400, body = Problem),
    (status = 404, body = Problem)))]
pub(crate) async fn decide_deferred(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(id): Path<String>,
    Json(body): Json<DeferredDecision>,
) -> Answer<Response> {
    let id = uuid(&id, "the waiting request")?;
    Ok(respond_oidc(state.oidc.admin_decide_deferred(&admin, id, body.approve).await, no_content))
}

/// The instance's status lists (needs `instance.read`).
#[utoipa::path(get, path = "/v1/credentials/status-lists", tag = "credentials", params(PageParams),
    responses((status = 200, body = List<StatusListView>)))]
pub(crate) async fn status_lists(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    part::<StatusListView, _>(&page, state.oidc.admin_status_lists(&admin, &instance).await, |view| view.id.clone())
}

// ---- The wallet's endpoints ----

fn wallet_problem(error: OidcError) -> Response {
    // OpenID4VP's endpoints answer as OAuth does, without details beyond the message.
    let status = match &error {
        OidcError::Internal(_) => return oidc::problem(error),
        OidcError::Identity(error) if matches!(error.cause(), kernoid_accounts::IdentityError::NotFound(_)) => {
            StatusCode::NOT_FOUND
        }
        _ => StatusCode::BAD_REQUEST,
    };
    let body = serde_json::json!({"error": "invalid_request", "error_description": error.to_string()});
    (status, Json(body)).into_response()
}

fn wallet_error(error: WalletError) -> Response {
    let status = StatusCode::from_u16(error.status).unwrap_or(StatusCode::BAD_REQUEST);
    let mut response = (status, Json(error.body())).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // A fresh attestation challenge (draft-ietf-oauth-attestation-based-client-auth-12, 6.1).
    if let Some(challenge) = error.challenge.as_deref().and_then(|c| HeaderValue::from_str(c).ok()) {
        response.headers_mut().insert(CHALLENGE_HEADER, challenge);
    }
    response
}

const CHALLENGE_HEADER: header::HeaderName = header::HeaderName::from_static("oauth-client-attestation-challenge");

fn jwt(typ: &'static str, body: impl Into<axum::body::Body>) -> Response {
    let mut response = Response::new(body.into());
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(typ));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// OpenID4VP 1.0, 5.10: the signed request object, by GET.
async fn request_object(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else { return StatusCode::NOT_FOUND.into_response() };
    match state.oidc.presentation_request(&instance, id, None).await {
        Ok(object) => jwt("application/oauth-authz-req+jwt", object),
        Err(error) => wallet_problem(error),
    }
}

/// OpenID4VP 1.0, 5.10.1: the request object by POST (`request_uri_method=post`), with the wallet's nonce.
async fn request_object_posted(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else { return StatusCode::NOT_FOUND.into_response() };
    let form = std::str::from_utf8(&body)
        .ok()
        .and_then(|f| kernoid_passport::credentials::kit::openid4vp::form_decode(f).ok());
    let wallet_nonce = form.and_then(|mut f| f.remove("wallet_nonce"));
    match state.oidc.presentation_request(&instance, id, wallet_nonce).await {
        Ok(object) => jwt("application/oauth-authz-req+jwt", object),
        Err(error) => wallet_problem(error),
    }
}

/// OpenID4VP 1.0, 8.2: the wallet's response (`direct_post.jwt`); on the same device, where to send the browser.
async fn response(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else { return StatusCode::NOT_FOUND.into_response() };
    let Some(form) = std::str::from_utf8(&body)
        .ok()
        .and_then(|f| kernoid_passport::credentials::kit::openid4vp::form_decode(f).ok())
    else {
        return wallet_problem(OidcError::InvalidRequest("the body is no form".into()));
    };
    let params: Map<String, Value> = form.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
    match state.oidc.receive_presentation(&instance, id, &params).await {
        Ok(Some(redirect)) => Json(serde_json::json!({"redirect_uri": redirect})).into_response(),
        Ok(None) => Json(serde_json::json!({})).into_response(),
        Err(error) => wallet_problem(error),
    }
}

/// A status list of the instance, as `statuslist+jwt` or – asked for by `Accept` – `statuslist+cwt`.
async fn status_list(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(list): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(list) = Uuid::parse_str(&list) else { return StatusCode::NOT_FOUND.into_response() };
    let cwt = headers
        .get(header::ACCEPT)
        .and_then(|a| a.to_str().ok())
        .is_some_and(|a| a.contains("application/statuslist+cwt"));
    match state.oidc.status_list_token(&instance, list, cwt).await {
        Ok(token) => {
            let mut response =
                jwt(if cwt { "application/statuslist+cwt" } else { "application/statuslist+jwt" }, token);
            // Verifiers may keep it until the token's `ttl` (KPR 0022, 10.4).
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=3600"));
            response
        }
        Err(error) => wallet_problem(error),
    }
}

fn tenant(value: &str) -> Result<Uuid, Response> {
    Uuid::parse_str(value).map_err(|_| StatusCode::NOT_FOUND.into_response())
}

/// OpenID4VCI 1.0, 12.2: the credential issuer's metadata.
async fn issuer_metadata(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.oidc.credential_issuer_metadata(&instance, t).await {
        Ok(metadata) => Json(metadata).into_response(),
        Err(error) => wallet_problem(error),
    }
}

/// RFC 8414: the metadata of the tenant's authorization server – the issuer is its own.
async fn server_metadata(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.oidc.credential_server_metadata(&instance, t).await {
        Ok(metadata) => Json(metadata).into_response(),
        Err(error) => wallet_problem(error),
    }
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn wallet_headers(headers: &HeaderMap) -> WalletHeaders<'_> {
    WalletHeaders {
        attestation: header_text(headers, "oauth-client-attestation"),
        pop: header_text(headers, "oauth-client-attestation-pop"),
    }
}

fn form_of(body: &Bytes) -> Result<BTreeMap<String, String>, Response> {
    std::str::from_utf8(body)
        .ok()
        .and_then(|f| kernoid_passport::credentials::kit::openid4vp::form_decode(f).ok())
        .map(|form| form.into_iter().collect())
        .ok_or_else(|| wallet_error(WalletError::new(400, "invalid_request", "no form")))
}

/// RFC 9126: the pushed authorization request of OpenID4VCI's authorization code flow (PKCE, wallet attestation).
async fn par(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (t, form) = match (tenant(&t), form_of(&body)) {
        (Ok(t), Ok(form)) => (t, form),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match state.oidc.push_credential_authorization(&instance, t, &form, wallet_headers(&headers)).await {
        Ok(answer) => {
            let mut response = (StatusCode::CREATED, Json(answer)).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => wallet_error(error),
    }
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    client_id: Option<String>,
    request_uri: Option<String>,
}

/// RFC 6749, 4.1.1 with RFC 9126: the browser at the authorization endpoint, sent on to the login UI.
async fn authorize(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.oidc.credential_authorize(&instance, t, query.client_id.as_deref(), query.request_uri.as_deref()).await
    {
        Ok(target) => {
            let mut response = Redirect::to(&target).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        // Without a valid request there is no redirect URI to trust: the error stays here.
        Err(error) => wallet_error(error),
    }
}

/// OpenID4VCI 1.0, 6: the token endpoint (pre-authorized or authorization code, DPoP, wallet attestation).
async fn token(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let form: BTreeMap<String, String> = match std::str::from_utf8(&body)
        .ok()
        .and_then(|f| kernoid_passport::credentials::kit::openid4vp::form_decode(f).ok())
    {
        Some(form) => form.into_iter().collect(),
        None => {
            return wallet_error(WalletError::new(400, "invalid_request", "no form"));
        }
    };
    let wallet = wallet_headers(&headers);
    match state.oidc.credential_token(&instance, t, &form, header_text(&headers, "dpop"), wallet).await {
        Ok(answer) => {
            let mut response = Json(answer).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => wallet_error(error),
    }
}

/// OpenID4VCI 1.0, 7: the nonce endpoint.
async fn nonce(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.oidc.credential_nonce(&instance, t).await {
        Ok(answer) => {
            let mut response = Json(answer).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => wallet_error(error),
    }
}

/// OpenID4VCI 1.0, 8: the credential endpoint.
async fn credential(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return wallet_error(WalletError::new(400, "invalid_credential_request", "the body is no JSON"));
    };
    let authorization = header_text(&headers, header::AUTHORIZATION.as_str());
    issued_answer(state.oidc.issue_credentials(&instance, t, authorization, header_text(&headers, "dpop"), &body).await)
}

/// The credentials (200) or the transaction to ask for again (202, OpenID4VCI 1.0, 8.3), never cached.
fn issued_answer(answer: Result<Issued, WalletError>) -> Response {
    let (status, body) = match answer {
        Ok(Issued::Now(body)) => (StatusCode::OK, body),
        Ok(Issued::Deferred(body)) => (StatusCode::ACCEPTED, body),
        Err(error) => return wallet_error(error),
    };
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// OpenID4VCI 1.0, 9: the deferred credential endpoint.
async fn deferred_credential(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return wallet_error(WalletError::new(400, "invalid_credential_request", "the body is no JSON"));
    };
    let authorization = header_text(&headers, header::AUTHORIZATION.as_str());
    issued_answer(
        state.oidc.deferred_credentials(&instance, t, authorization, header_text(&headers, "dpop"), &body).await,
    )
}

/// draft-ietf-oauth-attestation-based-client-auth-12, 6.3: the challenge endpoint.
async fn attestation_challenge(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(t): Path<String>,
) -> Response {
    let t = match tenant(&t) {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.oidc.attestation_challenge(&instance, t).await {
        Ok(answer) => {
            let mut response = Json(answer).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => wallet_error(error),
    }
}
