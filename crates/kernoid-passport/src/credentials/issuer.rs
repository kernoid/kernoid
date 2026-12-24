// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as issuer (KPR 0022, 10): each tenant is a credential issuer at `https://<host>/credentials/<tenant>` with
//! the credential types it defines, issued by OpenID4VCI's **pre-authorized code** flow from offers an administrator
//! makes for an account, or by the **authorization code** flow a wallet begins (`authorization`) – DPoP-bound access
//! tokens, `c_nonce`s from the nonce endpoint, one credential per proof key – as SD-JWT VC and mdoc, signed with the
//! instance's issuing key, each with an entry of a status list of the instance.
//!
//! Offers and status changes are events; codes, tokens, nonces, DPoP proofs seen and the record of what was issued are
//! tables – wallets are anonymous.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx as _;
use kernoid_accounts::{InstanceInfo, role::Principal};
use kernoid_codec::{base64::URL_SAFE_NO_PAD, cbor};
use kernoid_credentials::{
    attestation, mdoc,
    openid4vci::{self, Configuration, DpopCheck, Offer, ProofCheck, TxCode, VciError},
    sdjwt::Step,
    status::{self, Reference, StatusList},
    vc,
};
use kernoid_crypt::jose::{Algorithm, PublicKey};
use kernoid_crypt::secret;
use kernoid_store::events::{
    Error, Event, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    inline,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    BATCH_SIZE, OFFER_LIFETIME, TOKEN_LIFETIME,
    authorization::{WalletAttestation, WalletHeaders},
    command_error,
    config::TypeInfo,
    keys::{ActiveKey, KeyPurpose},
    not_found, now, refused,
};
use crate::{Oidc, OidcError, Result, internal};

/// Entries of one status list: 2 bits each, 4 KiB of list.
pub const STATUS_LIST_SIZE: usize = 16384;
/// A new list is begun when this share of a list is taken, so that an index is never guessable from its neighbours.
const STATUS_LIST_FILL: usize = STATUS_LIST_SIZE * 3 / 4;
/// How long a status list token is valid, and how long a verifier may keep it.
const STATUS_TOKEN_LIFETIME: i64 = 24 * 3600;
const STATUS_TOKEN_TTL: i64 = 3600;
/// Leeway and largest age of DPoP proofs and proofs of possession, in seconds.
const LEEWAY: i64 = 60;
const MAX_AGE: i64 = 5 * 60;
/// The namespace of kernoid's mdoc elements.
pub const MDOC_NAMESPACE: &str = "dev.kernoid.1";

/// Why a wallet's request is refused, with the OAuth error code and the HTTP status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {description}")]
pub struct WalletError {
    pub status: u16,
    pub code: &'static str,
    pub description: String,
    /// A fresh attestation challenge, sent in the header `OAuth-Client-Attestation-Challenge` (draft-12, 6.1).
    pub challenge: Option<String>,
}

impl WalletError {
    pub fn new(status: u16, code: &'static str, description: impl Into<String>) -> Self {
        Self { status, code, description: description.into(), challenge: None }
    }

    fn grant(description: &str) -> Self {
        Self::new(400, "invalid_grant", description)
    }

    fn token() -> Self {
        Self::new(401, "invalid_token", "the access token is unknown or expired")
    }

    /// The response body.
    pub fn body(&self) -> Value {
        json!({"error": self.code, "error_description": self.description})
    }
}

/// What the credential endpoint answers: the credentials (200), or a transaction to ask again for (202).
#[derive(Debug, Clone, PartialEq)]
pub enum Issued {
    Now(Value),
    Deferred(Value),
}

impl From<VciError> for WalletError {
    fn from(error: VciError) -> Self {
        let status = if matches!(error, VciError::InvalidDpop(_)) { 401 } else { 400 };
        Self::new(status, error.code(), error.to_string())
    }
}

impl From<OidcError> for WalletError {
    fn from(error: OidcError) -> Self {
        tracing::warn!(%error, "a wallet's request failed");
        Self::new(500, "server_error", "the request could not be served")
    }
}

/// What a credential is made of ([`Oidc::prepare_issuance`]).
pub(crate) struct Issuance<'a> {
    pub(crate) instance: &'a InstanceInfo,
    pub(crate) tenant: Uuid,
    pub(crate) account: Uuid,
    pub(crate) t: &'a TypeInfo,
    pub(crate) format: &'a str,
    claims: Map<String, Value>,
    signing: ActiveKey,
}

pub(crate) type WalletResult<T> = std::result::Result<T, WalletError>;

/// The hash a code, token or nonce is stored and found by (`kernoid_crypt::secret::lookup_hash`).
fn hash(text: &str) -> Vec<u8> {
    secret::lookup_hash(text).to_vec()
}

/// The configuration id of a type in a format.
pub(crate) fn configuration_id(name: &str, format: &str) -> String {
    match format {
        mdoc::FORMAT => format!("{name}_mdoc"),
        _ => format!("{name}_sd_jwt"),
    }
}

/// The ISO docType of a type: `dev.kernoid.<type>.1`.
pub fn doctype(name: &str) -> String {
    format!("dev.kernoid.{name}.1")
}

// ---- Offers and issued credentials as events ----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum OfferEvent {
    /// The codes are in `credential_offers` only, as hashes.
    #[serde(rename = "credential_offer.made")]
    Made { account: Uuid, credential_type: Uuid, expires_at: Timestamp, tx_code: bool },
    #[serde(rename = "credential_offer.withdrawn")]
    Withdrawn,
}

impl DomainEvent for OfferEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CredentialOffer {
    pub account: Option<Uuid>,
    pub withdrawn: bool,
}

impl Aggregate for CredentialOffer {
    const TYPE: &'static str = "credential_offer";
    type Event = OfferEvent;

    fn apply(&mut self, event: OfferEvent) {
        match event {
            OfferEvent::Made { account, .. } => self.account = Some(account),
            OfferEvent::Withdrawn => self.withdrawn = true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum IssuedEvent {
    /// An administrator set the status of a credential kernoid issued (0 valid, 1 revoked, 2 suspended).
    #[serde(rename = "issued_credential.status_set")]
    StatusSet { status: u8 },
}

impl DomainEvent for IssuedEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IssuedCredential {
    pub status: u8,
}

impl Aggregate for IssuedCredential {
    const TYPE: &'static str = "issued_credential";
    type Event = IssuedEvent;

    fn apply(&mut self, event: IssuedEvent) {
        match event {
            IssuedEvent::StatusSet { status } => self.status = status,
        }
    }
}

fn aggregate_id(event: &Event) -> std::result::Result<Uuid, Error> {
    Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
        event_type: event.event_type.clone(),
        revision: event.revision,
        message: format!("id: {error}"),
    })
}

async fn project_withdrawn(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        if let OfferEvent::Withdrawn = OfferEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            sqlx::query!(
                "UPDATE credential_offers SET withdrawn = true, code_hash = NULL WHERE id = $1",
                aggregate_id(event)?
            )
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}

/// Sets an issued credential's status and its entry of the status list.
async fn project_status(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let IssuedEvent::StatusSet { status: value } =
            IssuedEvent::decode(&event.event_type, event.revision, event.payload.clone())?;
        let id = aggregate_id(event)?;
        let row = sqlx::query!(
            "UPDATE issued_credentials SET status = $2 WHERE id = $1 RETURNING status_list, status_index",
            id,
            i16::from(value),
        )
        .fetch_one(&mut *connection)
        .await?;
        let bytes =
            sqlx::query_scalar!("SELECT bytes FROM credential_status_lists WHERE id = $1 FOR UPDATE", row.status_list)
                .fetch_one(&mut *connection)
                .await?;
        let bytes = set_entry(bytes, row.status_index as usize, value);
        sqlx::query!(
            "UPDATE credential_status_lists SET bytes = $2, updated_at = now() WHERE id = $1",
            row.status_list,
            bytes,
        )
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Two bits per entry, the first entry in the least significant bits (KPR 0022, 7).
fn set_entry(mut bytes: Vec<u8>, index: usize, value: u8) -> Vec<u8> {
    let (byte, shift) = (index / 4, (index % 4) * 2);
    if let Some(b) = bytes.get_mut(byte) {
        *b = (*b & !(0b11 << shift)) | ((value & 0b11) << shift);
    }
    bytes
}

fn list_from_bytes(bytes: &[u8]) -> Result<StatusList> {
    let mut list = StatusList::new(2, bytes.len() * 4).map_err(internal)?;
    for (i, byte) in bytes.iter().enumerate() {
        for j in 0..4 {
            let value = (byte >> (j * 2)) & 0b11;
            if value != 0 {
                list.set(i * 4 + j, value).map_err(internal)?;
            }
        }
    }
    Ok(list)
}

/// An offer made.
#[derive(Clone)]
pub struct MadeOffer {
    pub id: Uuid,
    /// `openid-credential-offer://?credential_offer=…`, for a QR code or a link.
    pub uri: String,
    /// The transaction code the person enters in the wallet – to be told apart from the offer, once.
    pub tx_code: Option<String>,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for MadeOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MadeOffer").field("id", &self.id).field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

/// An offer as administrators see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferInfo {
    pub id: Uuid,
    pub account: Uuid,
    pub credential_type: Uuid,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub redeemed_at: Option<Timestamp>,
    pub withdrawn: bool,
}

/// A credential kernoid issued, as administrators and the account see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedInfo {
    pub id: Uuid,
    pub account: Uuid,
    pub credential_type: Uuid,
    pub format: String,
    pub status: u8,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

/// A status list of the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListInfo {
    pub id: Uuid,
    pub size: u32,
    pub used: u32,
    pub updated_at: Timestamp,
    pub uri: String,
}

impl Oidc {
    /// The credential issuer of a tenant: `https://<host>/credentials/<tenant>`.
    pub fn credential_issuer(&self, instance: &InstanceInfo, tenant: Uuid) -> String {
        format!("{}/credentials/{tenant}", self.issuer(&instance.primary_domain))
    }

    fn status_uri(&self, instance: &InstanceInfo, list: Uuid) -> String {
        format!("{}/credentials/status/{list}", self.issuer(&instance.primary_domain))
    }

    /// The vct of a tenant's credential type.
    pub fn vct(&self, instance: &InstanceInfo, tenant: Uuid, name: &str) -> String {
        format!("{}/{name}", self.credential_issuer(instance, tenant))
    }

    pub(crate) async fn tenant_of_instance(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<()> {
        match self.identity.tenant_instance(tenant).await {
            Ok(found) if found == instance.id => Ok(()),
            _ => Err(not_found("the tenant")),
        }
    }

    fn configurations(&self, instance: &InstanceInfo, types: &[TypeInfo]) -> Vec<Configuration> {
        let mut out = Vec::new();
        for t in types {
            for format in &t.settings.formats {
                let claims: Vec<Value> = t
                    .settings
                    .claims
                    .iter()
                    .map(|c| {
                        let path = if format == mdoc::FORMAT { json!([MDOC_NAMESPACE, c]) } else { json!([c]) };
                        json!({"path": path})
                    })
                    .collect();
                out.push(Configuration {
                    id: configuration_id(&t.settings.name, format),
                    format: format.clone(),
                    credential_type: if format == mdoc::FORMAT {
                        doctype(&t.settings.name)
                    } else {
                        self.vct(instance, t.tenant, &t.settings.name)
                    },
                    scope: t.settings.name.clone(),
                    credential_metadata: json!({"display": [{"name": t.settings.title}], "claims": claims}),
                });
            }
        }
        out
    }

    /// The tenant's credential issuer metadata (OpenID4VCI 1.0, 12.2).
    pub async fn credential_issuer_metadata(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<Value> {
        self.tenant_of_instance(instance, tenant).await?;
        let types = self.credential_types(tenant).await?;
        let issuer = self.credential_issuer(instance, tenant);
        // The deferred credential endpoint is named when a type needs approval (OpenID4VCI 1.0, 12.2.4).
        let deferred = types.iter().any(|t| t.settings.approval);
        Ok(openid4vci::issuer_metadata(
            &issuer,
            &self.configurations(instance, &types),
            Some(BATCH_SIZE as u32),
            deferred,
        ))
    }

    /// The metadata of the issuer's authorization server – itself (RFC 8414): both flows, pushed authorization
    /// requests required, PKCE with S256, and wallet attestation as the tenant set it.
    pub async fn credential_server_metadata(&self, instance: &InstanceInfo, tenant: Uuid) -> Result<Value> {
        self.tenant_of_instance(instance, tenant).await?;
        let issuer = self.credential_issuer(instance, tenant);
        let types = self.credential_types(tenant).await?;
        let settings = self.credential_issuer_settings(tenant).await?;
        let algorithms = ["ES256", "ES384", "ES512", "EdDSA"];
        let mut methods = Vec::new();
        if settings.wallet_attestation != WalletAttestation::Required {
            methods.push("none");
        }
        if settings.wallet_attestation != WalletAttestation::Off {
            methods.extend([attestation::METHOD, attestation::METHOD_DPOP]);
        }
        let mut metadata = json!({
            "issuer": issuer,
            "token_endpoint": format!("{issuer}/token"),
            "authorization_endpoint": format!("{issuer}/authorize"),
            "pushed_authorization_request_endpoint": format!("{issuer}/par"),
            "require_pushed_authorization_requests": true,
            "grant_types_supported": [openid4vci::PRE_AUTHORIZED, openid4vci::AUTHORIZATION_CODE],
            "pre-authorized_grant_anonymous_access_supported":
                settings.wallet_attestation != WalletAttestation::Required,
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_details_types_supported": [openid4vci::OPENID_CREDENTIAL],
            "authorization_response_iss_parameter_supported": true,
            "scopes_supported": types.iter().map(|t| t.settings.name.clone()).collect::<Vec<_>>(),
            "dpop_signing_alg_values_supported": algorithms,
            "token_endpoint_auth_methods_supported": methods,
        });
        if settings.wallet_attestation != WalletAttestation::Off {
            metadata["client_attestation_signing_alg_values_supported"] = json!(algorithms);
            metadata["client_attestation_pop_signing_alg_values_supported"] = json!(algorithms);
            metadata[attestation::CHALLENGE_ENDPOINT] = json!(format!("{issuer}/challenge"));
        }
        Ok(metadata)
    }

    // ---- Offers ----

    /// An offer of `credential_type` to `account` of the tenant, with a six-digit transaction code when `tx_code`.
    pub async fn make_credential_offer(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        account: Uuid,
        credential_type: Uuid,
        tx_code: bool,
        creator: &str,
    ) -> Result<MadeOffer> {
        let info = self.identity.account(account).await?;
        if info.tenant != tenant || !info.active || info.shared || info.drive || info.service {
            return Err(refused("credentials are offered to active people of the tenant"));
        }
        let t = self.credential_type(tenant, credential_type).await?;
        let id = Uuid::now_v7();
        let code = secret::token_of(32)?;
        let tx = if tx_code { Some(six_digits()?) } else { None };
        let expires_at = Timestamp::now() + SignedDuration::try_from(OFFER_LIFETIME).map_err(internal)?;
        let (code_hash, tx_hash) = (hash(&code), tx.as_deref().map(hash));
        self.events
            .execute_with(
                instance.id,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialOffer| {
                    if state.account.is_some() {
                        return Err(refused("it exists already"));
                    }
                    Ok(vec![OfferEvent::Made { account, credential_type, expires_at, tx_code }])
                },
                inline(move |connection, _| {
                    let (instance, code_hash, tx_hash) = (instance.id, code_hash.clone(), tx_hash.clone());
                    Box::pin(async move {
                        sqlx::query!(
                            "INSERT INTO credential_offers (id, instance_id, tenant_id, account_id, type_id, code_hash,
                                 tx_code_hash, expires_at)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                            id,
                            instance,
                            tenant,
                            account,
                            credential_type,
                            code_hash,
                            tx_hash,
                            expires_at.to_sqlx(),
                        )
                        .execute(&mut *connection)
                        .await?;
                        Ok(())
                    }) as InlineFuture<'_>
                }),
            )
            .await
            .map_err(command_error)?;
        let offer = Offer {
            credential_issuer: self.credential_issuer(instance, tenant),
            configuration_ids: t.settings.formats.iter().map(|f| configuration_id(&t.settings.name, f)).collect(),
            pre_authorized: Some((
                code,
                tx_code.then_some(TxCode { numeric: true, length: Some(6), description: None }),
            )),
            authorization_code: None,
        };
        Ok(MadeOffer { id, uri: offer.uri(), tx_code: tx, expires_at })
    }

    pub async fn withdraw_credential_offer(&self, tenant: Uuid, offer: Uuid, creator: &str) -> Result<()> {
        let instance = self.identity.tenant_instance(tenant).await?;
        if !self.credential_offers(tenant, None).await?.iter().any(|o| o.id == offer) {
            return Err(not_found("the offer"));
        }
        self.events
            .execute_with(
                instance,
                tenant,
                &offer.to_string(),
                creator,
                |state: &CredentialOffer| match (state.account, state.withdrawn) {
                    (None, _) => Err(not_found("the offer")),
                    (Some(_), true) => Ok(Vec::new()),
                    (Some(_), false) => Ok(vec![OfferEvent::Withdrawn]),
                },
                inline(|c, e| Box::pin(project_withdrawn(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    /// The tenant's offers, or one account's.
    pub async fn credential_offers(&self, tenant: Uuid, account: Option<Uuid>) -> Result<Vec<OfferInfo>> {
        let rows = sqlx::query!(
            "SELECT id, account_id, type_id, created_at, expires_at, redeemed_at, withdrawn FROM credential_offers
             WHERE tenant_id = $1 AND ($2::uuid IS NULL OR account_id = $2) ORDER BY created_at DESC, id DESC",
            tenant,
            account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|r| OfferInfo {
                id: r.id,
                account: r.account_id,
                credential_type: r.type_id,
                created_at: r.created_at.to_jiff(),
                expires_at: r.expires_at.to_jiff(),
                redeemed_at: r.redeemed_at.map(|t| t.to_jiff()),
                withdrawn: r.withdrawn,
            })
            .collect())
    }

    // ---- Wallet endpoints ----

    /// Checks a DPoP proof and remembers its `jti` until it is too old to be taken again.
    pub(crate) async fn dpop(
        &self,
        proof: Option<&str>,
        method: &str,
        uri: &str,
        token: Option<&str>,
    ) -> WalletResult<Vec<u8>> {
        let proof = proof.ok_or_else(|| WalletError::new(400, "invalid_dpop_proof", "DPoP is required"))?;
        let checked = openid4vci::check_dpop(
            proof,
            &DpopCheck { method, uri, access_token: token, nonce: None, now: now(), max_age: MAX_AGE, leeway: LEEWAY },
        )?;
        let expires = Timestamp::from_second(now() + MAX_AGE + LEEWAY).map_err(internal)?;
        let fresh = sqlx::query!(
            "INSERT INTO credential_dpop_proofs (jti_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            hash(&format!("{}\0{}", URL_SAFE_NO_PAD.encode(&checked.thumbprint), checked.jti)),
            expires.to_sqlx(),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        if fresh.rows_affected() == 0 {
            return Err(WalletError::new(401, "invalid_dpop_proof", "the proof was used before"));
        }
        Ok(checked.thumbprint)
    }

    /// The token endpoint: a pre-authorized code (and its transaction code) or an authorization code (with its
    /// verifier) for a DPoP-bound access token, once; the wallet attests itself as the tenant's setting says.
    pub async fn credential_token(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        form: &BTreeMap<String, String>,
        dpop: Option<&str>,
        headers: WalletHeaders<'_>,
    ) -> WalletResult<Value> {
        let endpoint = format!("{}/token", self.credential_issuer(instance, tenant));
        let thumbprint = self.dpop(dpop, "POST", &endpoint, None).await?;
        let request = openid4vci::read_token_grant(form).map_err(|e| match e {
            VciError::InvalidRequest("grant_type") => {
                WalletError::new(400, "unsupported_grant_type", "the grant type is not supported")
            }
            e => WalletError::new(400, "invalid_request", e.to_string()),
        })?;
        let client_id = match &request {
            openid4vci::TokenRequest::AuthorizationCode { client_id, .. } => client_id.as_deref(),
            openid4vci::TokenRequest::PreAuthorized { .. } => form.get("client_id").map(String::as_str),
        };
        let attested = self.attested_wallet(instance, tenant, headers, Some(&thumbprint), client_id).await?;
        let (offer, account, credential_type) = match &request {
            openid4vci::TokenRequest::PreAuthorized { code, tx_code } => {
                let (offer, account, credential_type) =
                    self.redeem_offer(instance, tenant, code, tx_code.as_deref()).await?;
                (Some(offer), account, credential_type)
            }
            openid4vci::TokenRequest::AuthorizationCode { .. } => {
                let (account, credential_type) =
                    self.redeem_credential_code(instance, tenant, &request, attested.as_ref()).await?;
                (None, account, credential_type)
            }
        };
        let token = crate::random_secret("kat1.")?;
        let expires = Timestamp::from_second(now() + TOKEN_LIFETIME.as_secs() as i64).map_err(internal)?;
        sqlx::query!(
            "INSERT INTO credential_access_tokens (token_hash, offer_id, account_id, type_id, dpop_thumbprint, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
            hash(&token),
            offer,
            account,
            credential_type,
            thumbprint,
            expires.to_sqlx(),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(json!({"access_token": token, "token_type": "DPoP", "expires_in": TOKEN_LIFETIME.as_secs()}))
    }

    /// A pre-authorized code and its transaction code: the offer, its account and type.
    async fn redeem_offer(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        code: &str,
        tx_code: Option<&str>,
    ) -> WalletResult<(Uuid, Uuid, Uuid)> {
        // The code is used up whether the transaction code is right or not: no guessing of the six digits.
        let offer = sqlx::query!(
            "UPDATE credential_offers SET redeemed_at = now(), code_hash = NULL
             WHERE code_hash = $1 AND instance_id = $2 AND tenant_id = $3 AND NOT withdrawn AND redeemed_at IS NULL
                 AND expires_at > now()
             RETURNING id, account_id, type_id, tx_code_hash",
            hash(code),
            instance.id,
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| WalletError::grant("the code is unknown, used or expired"))?;
        match (offer.tx_code_hash, tx_code) {
            (None, None) => {}
            (Some(expected), Some(given)) if kernoid_crypt::secret::eq(&expected, &hash(given)) => {}
            _ => return Err(WalletError::grant("the transaction code is missing or wrong")),
        }
        Ok((offer.id, offer.account_id, offer.type_id))
    }

    /// The nonce endpoint: a fresh `c_nonce`.
    pub async fn credential_nonce(&self, instance: &InstanceInfo, tenant: Uuid) -> WalletResult<Value> {
        self.tenant_of_instance(instance, tenant).await.map_err(|_| WalletError::new(404, "not_found", "no issuer"))?;
        let nonce = secret::token_of(32).map_err(OidcError::from)?;
        let expires = Timestamp::from_second(now() + TOKEN_LIFETIME.as_secs() as i64).map_err(internal)?;
        sqlx::query!(
            "INSERT INTO credential_nonces (nonce_hash, instance_id, expires_at) VALUES ($1, $2, $3)",
            hash(&nonce),
            instance.id,
            expires.to_sqlx(),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(json!({"c_nonce": nonce}))
    }

    /// The credential endpoint: one credential per proof, for the offer the access token was given for – or, for a
    /// type that needs approval, a transaction id for the deferred credential endpoint (OpenID4VCI 1.0, 8.3).
    pub async fn issue_credentials(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        authorization: Option<&str>,
        dpop: Option<&str>,
        body: &Value,
    ) -> WalletResult<Issued> {
        let issuer = self.credential_issuer(instance, tenant);
        let token = authorization.and_then(|a| a.strip_prefix("DPoP ")).ok_or_else(WalletError::token)?;
        let thumbprint = self.dpop(dpop, "POST", &format!("{issuer}/credential"), Some(token)).await?;
        // A token of a withdrawn offer issues nothing; one of an authorization names its tenant by the type.
        let grant = sqlx::query!(
            "SELECT t.account_id, t.type_id, t.dpop_thumbprint FROM credential_access_tokens t
             JOIN credential_types ty ON ty.id = t.type_id
             LEFT JOIN credential_offers o ON o.id = t.offer_id
             WHERE t.token_hash = $1 AND t.expires_at > now() AND ty.instance_id = $2 AND ty.tenant_id = $3
                 AND (o.id IS NULL OR NOT o.withdrawn)",
            hash(token),
            instance.id,
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(WalletError::token)?;
        if !kernoid_crypt::secret::eq(&grant.dpop_thumbprint, &thumbprint) {
            return Err(WalletError::token());
        }
        kernoid_accounts::recognised::mark();
        let request = openid4vci::read_credential_request(body, BATCH_SIZE)?;
        let t = self.credential_type(tenant, grant.type_id).await.map_err(|_| VciError::UnknownConfiguration)?;
        let id = request.configuration_id.ok_or(VciError::UnknownIdentifier)?;
        let format = t
            .settings
            .formats
            .iter()
            .find(|f| configuration_id(&t.settings.name, f) == id)
            .cloned()
            .ok_or(VciError::UnknownConfiguration)?;
        if request.proofs.is_empty() {
            return Err(VciError::InvalidProof("a proof is required").into());
        }
        let check = ProofCheck {
            issuer: &issuer,
            now: now(),
            max_age: MAX_AGE,
            leeway: LEEWAY,
            algorithms: Algorithm::DEFAULT,
        };
        let mut keys = Vec::new();
        for proof in &request.proofs {
            let (nonce, key) = openid4vci::check_proof(proof, &check)?;
            let used = sqlx::query!(
                "DELETE FROM credential_nonces WHERE nonce_hash = $1 AND instance_id = $2 AND expires_at > now()",
                hash(&nonce),
                instance.id,
            )
            .execute(self.pool())
            .await
            .map_err(internal)?;
            // One nonce serves every proof of one request: they were made together.
            if used.rows_affected() == 0 && !keys.iter().any(|(n, _): &(String, PublicKey)| *n == nonce) {
                return Err(VciError::InvalidNonce.into());
            }
            if keys.iter().any(|(_, k)| *k == key) {
                return Err(VciError::InvalidProof("one key per credential").into());
            }
            keys.push((nonce, key));
        }
        let keys: Vec<PublicKey> = keys.into_iter().map(|(_, key)| key).collect();
        // The account must be one that may get it now; what needs approval is looked up again when it is issued.
        let issuance = self.prepare_issuance(instance, tenant, grant.account_id, &t, &format).await?;
        // The token is spent with what it is spent for: one credential request per offer – issued now, or once an
        // administrator approved it. Of several requests with it one gets here first; if issuing fails, none did.
        let mut transaction = self.pool().begin().await.map_err(internal)?;
        let spent = sqlx::query!("DELETE FROM credential_access_tokens WHERE token_hash = $1", hash(token))
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        if spent.rows_affected() == 0 {
            return Err(WalletError::token());
        }
        let issued = if t.settings.approval {
            super::deferred::defer_credentials(&mut transaction, &issuance, &keys, token, &thumbprint).await?
        } else {
            let credentials = self.issue_to_keys(&mut transaction, &issuance, &keys).await?;
            Issued::Now(openid4vci::credential_response(&credentials, None))
        };
        transaction.commit().await.map_err(internal)?;
        Ok(issued)
    }

    /// What issuing a credential of type `t` in `format` to an account takes: read before the transaction it is issued
    /// in, which then needs no second connection.
    pub(crate) async fn prepare_issuance<'a>(
        &self,
        instance: &'a InstanceInfo,
        tenant: Uuid,
        account: Uuid,
        t: &'a TypeInfo,
        format: &'a str,
    ) -> Result<Issuance<'a>> {
        let claims = self.credential_claims(tenant, account, t).await?;
        let signing = self.active_credential_key(instance, KeyPurpose::Issuing).await?;
        Ok(Issuance { instance, tenant, account, t, format, claims, signing })
    }

    /// Signs one credential per holder key, recording each with its status.
    pub(crate) async fn issue_to_keys(
        &self,
        connection: &mut PgConnection,
        issuance: &Issuance<'_>,
        keys: &[PublicKey],
    ) -> WalletResult<Vec<String>> {
        let Issuance { instance, tenant, account, t, format, claims, signing } = issuance;
        let (tenant, account, format) = (*tenant, *account, *format);
        let issuer = self.credential_issuer(instance, tenant);
        let lifetime = i64::from(t.settings.lifetime_secs);
        let mut credentials = Vec::new();
        for key in keys {
            let (record, reference) = self.allocate_status(&mut *connection, instance).await?;
            let iat = now();
            let credential = if format == mdoc::FORMAT {
                let elements = claims
                    .iter()
                    .map(|(name, value)| Ok((name.clone(), json_to_cbor(value)?)))
                    .collect::<Result<Vec<_>>>()?;
                let bytes = mdoc::issue(
                    &signing.key,
                    mdoc::Issue {
                        doctype: &doctype(&t.settings.name),
                        namespaces: vec![(MDOC_NAMESPACE.into(), elements)],
                        device_key: key,
                        signed: iat,
                        valid_from: iat,
                        valid_until: iat + lifetime,
                        x5chain: signing.chain.clone(),
                        status: Some(reference.clone()),
                        decoys: 2,
                    },
                )
                .map_err(internal)?;
                URL_SAFE_NO_PAD.encode(bytes)
            } else {
                let vct = self.vct(instance, tenant, &t.settings.name);
                vc::issue(
                    &signing.key,
                    vc::Issue {
                        iss: &issuer,
                        vct: &vct,
                        iat,
                        exp: Some(iat + lifetime),
                        holder: Some(key),
                        status: Some(reference.clone()),
                        claims: claims.clone(),
                        disclosable: claims.keys().map(|k| vec![Step::Name(k.clone())]).collect(),
                        x5c: signing.chain.clone(),
                        kid: None,
                        decoys: 2,
                    },
                )
                .map_err(internal)?
            };
            let expires = Timestamp::from_second(iat + lifetime).map_err(internal)?;
            sqlx::query!(
                "INSERT INTO issued_credentials (id, instance_id, tenant_id, account_id, type_id, format, status_list,
                     status_index, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                Uuid::now_v7(),
                instance.id,
                tenant,
                account,
                t.id,
                format,
                record,
                reference.index as i32,
                expires.to_sqlx(),
            )
            .execute(&mut *connection)
            .await
            .map_err(internal)?;
            credentials.push(credential);
        }
        Ok(credentials)
    }

    /// The claims of a type for an account (KPR 0022, 10.1).
    async fn credential_claims(&self, tenant: Uuid, account: Uuid, t: &TypeInfo) -> Result<Map<String, Value>> {
        let info = self.identity.account(account).await?;
        if info.tenant != tenant || !info.active {
            return Err(refused("the account is not active"));
        }
        let mut claims = Map::new();
        for claim in &t.settings.claims {
            match claim.as_str() {
                "tenant" => {
                    let state = self.identity.tenant(info.instance, tenant).await?.state;
                    claims.insert("tenant".into(), json!({"id": tenant.to_string(), "name": state.name}));
                }
                "name" => {
                    claims.insert("name".into(), info.display_name.clone().into());
                }
                // A verified address only: the primary address on a domain of the tenant (KPR 0003, 1).
                "email" if info.native => {
                    claims.insert("email".into(), info.address.clone().into());
                }
                "roles" => {
                    let roles: Vec<String> = self
                        .identity
                        .role_assignments(tenant)
                        .await?
                        .into_iter()
                        .filter(|a| a.principal == Principal::Account(account))
                        .map(|a| a.role.to_string())
                        .collect();
                    claims.insert("roles".into(), roles.into());
                }
                _ => {}
            }
        }
        Ok(claims)
    }

    /// A random free entry of a status list of the instance – a new list when the open one is three quarters full.
    /// The list stays locked until the caller's transaction ends, with the credential recorded: no two get one entry.
    async fn allocate_status(
        &self,
        connection: &mut PgConnection,
        instance: &InstanceInfo,
    ) -> Result<(Uuid, Reference)> {
        let open = sqlx::query!(
            "SELECT id, size FROM credential_status_lists WHERE instance_id = $1 AND used < $2
             ORDER BY updated_at DESC LIMIT 1 FOR UPDATE",
            instance.id,
            STATUS_LIST_FILL as i32,
        )
        .fetch_optional(&mut *connection)
        .await
        .map_err(internal)?;
        let (list, size) = match open {
            Some(row) => (row.id, row.size as usize),
            None => {
                let id = Uuid::now_v7();
                sqlx::query!(
                    "INSERT INTO credential_status_lists (id, instance_id, size, bytes) VALUES ($1, $2, $3, $4)",
                    id,
                    instance.id,
                    STATUS_LIST_SIZE as i32,
                    vec![0u8; STATUS_LIST_SIZE / 4],
                )
                .execute(&mut *connection)
                .await
                .map_err(internal)?;
                (id, STATUS_LIST_SIZE)
            }
        };
        let taken: std::collections::BTreeSet<i32> =
            sqlx::query_scalar!("SELECT status_index FROM issued_credentials WHERE status_list = $1", list)
                .fetch_all(&mut *connection)
                .await
                .map_err(internal)?
                .into_iter()
                .collect();
        let index = loop {
            let index = secret::below(size as u32)? as i32;
            if !taken.contains(&index) {
                break index;
            }
        };
        sqlx::query!("UPDATE credential_status_lists SET used = used + 1 WHERE id = $1", list)
            .execute(&mut *connection)
            .await
            .map_err(internal)?;
        Ok((list, Reference { index: index as usize, uri: self.status_uri(instance, list) }))
    }

    /// A status list token: JWT, or CWT when `cwt` – signed with the issuing key at each request.
    pub async fn status_list_token(&self, instance: &InstanceInfo, list: Uuid, cwt: bool) -> Result<Vec<u8>> {
        let bytes = sqlx::query_scalar!(
            "SELECT bytes FROM credential_status_lists WHERE id = $1 AND instance_id = $2",
            list,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the status list"))?;
        let list_value = list_from_bytes(&bytes)?;
        let signing = self.active_credential_key(instance, KeyPurpose::Issuing).await?;
        let uri = self.status_uri(instance, list);
        let iat = now();
        let exp = iat + STATUS_TOKEN_LIFETIME;
        if cwt {
            list_value
                .sign_cwt(&signing.key, &uri, iat, Some(exp), Some(STATUS_TOKEN_TTL), &signing.chain)
                .map_err(internal)
        } else {
            let mut header = Map::new();
            let x5c: Vec<Value> =
                signing.chain.iter().map(|c| kernoid_codec::base64::STANDARD.encode(c).into()).collect();
            header.insert("x5c".into(), x5c.into());
            Ok(list_value.sign(&signing.key, header, &uri, iat, Some(exp), Some(STATUS_TOKEN_TTL)).into_bytes())
        }
    }

    pub async fn status_lists(&self, instance: &InstanceInfo) -> Result<Vec<StatusListInfo>> {
        let rows = sqlx::query!(
            "SELECT id, size, used, updated_at FROM credential_status_lists WHERE instance_id = $1 ORDER BY id",
            instance.id,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|r| StatusListInfo {
                id: r.id,
                size: r.size as u32,
                used: r.used as u32,
                updated_at: r.updated_at.to_jiff(),
                uri: self.status_uri(instance, r.id),
            })
            .collect())
    }

    // ---- Issued credentials ----

    /// What the tenant issued, or one account's.
    pub async fn issued_credentials(&self, tenant: Uuid, account: Option<Uuid>) -> Result<Vec<IssuedInfo>> {
        let rows = sqlx::query!(
            "SELECT id, account_id, type_id, format, status, issued_at, expires_at FROM issued_credentials
             WHERE tenant_id = $1 AND ($2::uuid IS NULL OR account_id = $2) ORDER BY issued_at DESC, id DESC",
            tenant,
            account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|r| IssuedInfo {
                id: r.id,
                account: r.account_id,
                credential_type: r.type_id,
                format: r.format,
                status: r.status as u8,
                issued_at: r.issued_at.to_jiff(),
                expires_at: r.expires_at.to_jiff(),
            })
            .collect())
    }

    /// Sets an issued credential's status: valid (0), revoked (1) – final – or suspended (2).
    pub async fn set_issued_status(&self, tenant: Uuid, id: Uuid, value: u8, creator: &str) -> Result<()> {
        if ![status::VALID, status::INVALID, status::SUSPENDED].contains(&value) {
            return Err(refused("a status is valid, revoked or suspended"));
        }
        let instance = self.identity.tenant_instance(tenant).await?;
        let known = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM issued_credentials WHERE id = $1 AND tenant_id = $2) AS "known!""#,
            id,
            tenant,
        )
        .fetch_one(self.pool())
        .await
        .map_err(internal)?;
        if !known {
            return Err(not_found("the credential"));
        }
        self.events
            .execute_with(
                instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &IssuedCredential| {
                    // Decided on the state the event is added to: a revocation that came first is seen.
                    if state.status == value {
                        return Ok(Vec::new());
                    }
                    if state.status == status::INVALID {
                        return Err(refused("a revoked credential stays revoked"));
                    }
                    Ok(vec![IssuedEvent::StatusSet { status: value }])
                },
                inline(|c, e| Box::pin(project_status(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    /// Revokes every credential issued to `account` – when it is deactivated or erased (KPR 0022, 10.4).
    pub async fn revoke_account_credentials(&self, account: Uuid, creator: &str) -> Result<usize> {
        let info = self.identity.account(account).await?;
        let mut n = 0;
        for c in self.issued_credentials(info.tenant, Some(account)).await? {
            if c.status != status::INVALID {
                self.set_issued_status(info.tenant, c.id, status::INVALID, creator).await?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Removes expired codes, tokens, nonces and DPoP proofs.
    pub async fn clean_up_issuance(&self) -> Result<()> {
        let pool = self.pool();
        sqlx::query!("DELETE FROM credential_access_tokens WHERE expires_at < now()")
            .execute(pool)
            .await
            .map_err(internal)?;
        sqlx::query!("DELETE FROM credential_nonces WHERE expires_at < now()").execute(pool).await.map_err(internal)?;
        sqlx::query!("DELETE FROM credential_dpop_proofs WHERE expires_at < now()")
            .execute(pool)
            .await
            .map_err(internal)?;
        sqlx::query!("DELETE FROM credential_attestation_challenges WHERE expires_at < now()")
            .execute(pool)
            .await
            .map_err(internal)?;
        sqlx::query!(
            "UPDATE credential_offers SET code_hash = NULL WHERE expires_at < now() AND code_hash IS NOT NULL"
        )
        .execute(pool)
        .await
        .map_err(internal)?;
        Ok(())
    }
}

/// Six random digits.
fn six_digits() -> Result<String> {
    Ok(secret::code(b"0123456789", 6)?)
}

/// A claim's JSON as CBOR for an mdoc element: strings, numbers, booleans, arrays and maps with text keys.
fn json_to_cbor(value: &Value) -> Result<cbor::Value> {
    Ok(match value {
        Value::Null => cbor::Value::Null,
        Value::Bool(b) => cbor::Value::Bool(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => cbor::Value::Int(i128::from(i)),
            None => cbor::Value::Float(n.as_f64().ok_or_else(|| internal("a number"))?),
        },
        Value::String(s) => cbor::Value::Text(s.clone()),
        Value::Array(a) => cbor::Value::Array(a.iter().map(json_to_cbor).collect::<Result<_>>()?),
        Value::Object(o) => cbor::Value::Map(
            o.iter().map(|(k, v)| Ok((cbor::Value::Text(k.clone()), json_to_cbor(v)?))).collect::<Result<_>>()?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_two_bits_from_the_least_significant() {
        let bytes = set_entry(vec![0; 2], 1, 1);
        assert_eq!(bytes, vec![0b0000_0100, 0]);
        let bytes = set_entry(bytes, 7, 2);
        assert_eq!(bytes, vec![0b0000_0100, 0b1000_0000]);
        let bytes = set_entry(bytes, 1, 0);
        assert_eq!(bytes, vec![0, 0b1000_0000]);
        let list = list_from_bytes(&bytes).unwrap();
        assert_eq!(list.get(7).unwrap(), 2);
        assert_eq!(list.get(1).unwrap(), 0);
    }

    #[test]
    fn configuration_ids_and_doctypes() {
        assert_eq!(configuration_id("member", mdoc::FORMAT), "member_mdoc");
        assert_eq!(configuration_id("member", vc::FORMAT), "member_sd_jwt");
        assert_eq!(doctype("member"), "dev.kernoid.member.1");
    }
}
