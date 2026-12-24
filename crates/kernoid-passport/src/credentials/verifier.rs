// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as verifier (KPR 0022, 5): a **transaction** asks a wallet for what a purpose names, by a signed request
//! object fetched from `request_uri`, and takes the encrypted response at `response_uri`. The result is sealed in the
//! transaction until the browser that started it reads it – with the secret it got at the start and, on the same
//! device, the response code the wallet's redirect carried – once.
//!
//! What a result is used for is the purpose's: a **check** hands the claims to the caller; a **login** makes a session
//! for the account the credential is linked to, or links it to the account logged in (`credential_links`). Wallets are
//! anonymous: nothing they do writes events.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx as _;
use kernoid_accounts::{InstanceInfo, session::ClientMeta, session::NewSession};
use kernoid_credentials::{
    dcql::Query,
    mdoc,
    openid4vp::{self, Request, ResponseMode, Verification, VerifiedCredential},
    registration::{self, RegistrationCertificate},
    status::{self, Reference},
    trust::{Anchors, check_chain, x509_hash},
    vc::IssuerKeys,
};
use kernoid_crypt::jose::{AgreementKey, Algorithm, Curve, Encryption, Jws, PublicKey};
use kernoid_crypt::secret;
use kernoid_store::{
    PgPool, Purpose,
    events::{
        Error, Event, InlineFuture,
        aggregate::{Aggregate, DomainEvent},
        inline,
    },
    rewrap::{Again, Place, Sealed},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    TRANSACTION_LIFETIME, command_error,
    config::{PurposeInfo, PurposeSettings, TrustInfo, Use, trust_fits},
    keys::KeyPurpose,
    not_found, now, refused,
};
use crate::{Oidc, OidcError, Result, internal, random_secret};

/// Prefix of a transaction's browser secret.
const SECRET_PREFIX: &str = "kvp1.";
/// Leeway for validity times of credentials, in seconds.
const LEEWAY: i64 = 60;
/// How old a key binding JWT may be, in seconds.
const MAX_AGE: i64 = 5 * 60;
/// Largest status list token kernoid fetches.
const MAX_STATUS_TOKEN: usize = 4 << 20;

/// A transaction started.
#[derive(Clone)]
pub struct Started {
    pub id: Uuid,
    /// What the browser keeps to read the result; never shown to the wallet.
    pub secret: String,
    /// `openid4vp://?client_id=…&request_uri=…&request_uri_method=post` – a link on the same device, a QR code across;
    /// none over the Digital Credentials API.
    pub uri: Option<String>,
    /// Over the Digital Credentials API: the signed request object the browser hands to
    /// `navigator.credentials.get` (protocol `openid4vp-v1-signed`).
    pub request: Option<String>,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for Started {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Started")
            .field("id", &self.id)
            .field("uri", &self.uri)
            .field("request", &self.request)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Where a transaction stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Waiting for the wallet.
    Waiting,
    /// The wallet fetched the request.
    Sent,
    /// Verified; the result waits to be read.
    Done,
    /// Refused, expired or used.
    Failed,
}

impl State {
    fn parse(text: &str) -> Self {
        match text {
            "waiting" => Self::Waiting,
            "sent" => Self::Sent,
            "done" => Self::Done,
            _ => Self::Failed,
        }
    }
}

/// A credential of a result: only the claims the purpose asked for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Presented {
    pub query_id: String,
    pub format: String,
    pub credential_type: String,
    pub issuer: String,
    pub claims: Value,
}

/// What a verified response gives, sealed in the transaction until it is read.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Outcome {
    purpose: Uuid,
    tenant: Uuid,
    #[serde(rename = "use")]
    use_: Use,
    credentials: Vec<Presented>,
    /// For a login: the trust configuration and the subject key of the credential.
    trust: Option<Uuid>,
    subject_key: Option<Vec<u8>>,
    verified_at: i64,
}

/// The result of a check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckResult {
    pub purpose: Uuid,
    pub credentials: Vec<Presented>,
    pub verified_at: Timestamp,
}

/// A credential linked to an account as a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialLink {
    pub id: Uuid,
    pub account: Uuid,
    pub trust: Uuid,
    pub trust_name: Option<String>,
    pub created_at: Timestamp,
}

fn transaction_context(transaction: Uuid, what: &str) -> Vec<u8> {
    format!("kernoid/credential-transaction/v1/{transaction}/{what}").into_bytes()
}

/// The hash a secret is stored and found by (`kernoid_crypt::secret::lookup_hash`).
fn hash(text: &str) -> Vec<u8> {
    secret::lookup_hash(text).to_vec()
}

/// The subject key (KPR 0022, 5.6): HMAC-SHA-256 under the instance's secret of keyed hashes over issuer, type and the
/// subject claims' JSON, separated by zero bytes.
fn subject_key(secret: &[u8], issuer: &str, credential_type: &str, values: &[Value]) -> Vec<u8> {
    let mut input = format!("{issuer}\0{credential_type}");
    for value in values {
        input.push('\0');
        input.push_str(&value.to_string());
    }
    secret::keyed(secret, input.as_bytes()).to_vec()
}

/// The values at the subject claims' paths, all present.
fn subject_values(claims: &Value, paths: &[Vec<String>]) -> Option<Vec<Value>> {
    paths
        .iter()
        .map(|path| path.iter().try_fold(claims, |at, name| at.get(name)).filter(|v| !v.is_null()).cloned())
        .collect()
}

// ---- Links as events ----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum LinkEvent {
    /// The subject key is in `credential_links` only.
    #[serde(rename = "credential_link.added")]
    Added { account: Uuid, trust: Uuid },
    #[serde(rename = "credential_link.removed")]
    Removed,
}

impl DomainEvent for LinkEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CredentialLinkState {
    pub account: Option<Uuid>,
}

impl Aggregate for CredentialLinkState {
    const TYPE: &'static str = "credential_link";
    type Event = LinkEvent;

    fn apply(&mut self, event: LinkEvent) {
        match event {
            LinkEvent::Added { account, .. } => self.account = Some(account),
            LinkEvent::Removed => self.account = None,
        }
    }
}

fn link_id(event: &Event) -> std::result::Result<Uuid, Error> {
    Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
        event_type: event.event_type.clone(),
        revision: event.revision,
        message: format!("id: {error}"),
    })
}

async fn project_removed_link(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        if let LinkEvent::Removed = LinkEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            sqlx::query!("DELETE FROM credential_links WHERE id = $1", link_id(event)?)
                .execute(&mut *connection)
                .await?;
        }
    }
    Ok(())
}

/// What the verifier says of itself in a purpose's requests (OpenID4VP 1.0, 5.1; KPR 0022, 9.3): its registration
/// certificate and its registrar's dataset, when the purpose has them.
fn verifier_info(purpose: &PurposeSettings) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    if let Some(text) = &purpose.registration_certificate {
        out.push(RegistrationCertificate::read(text).map_err(internal)?.verifier_info());
    }
    if let Some(data) = &purpose.registrar_dataset {
        out.push(registration::dataset_info(data).map_err(internal)?);
    }
    Ok(out)
}

impl Oidc {
    fn credential_base(&self, instance: &InstanceInfo) -> String {
        format!("{}/credentials", self.issuer(&instance.primary_domain))
    }

    /// The origins a request over the Digital Credentials API may come from: the instance's and its login UI's.
    fn expected_origins(&self, instance: &InstanceInfo) -> Vec<String> {
        let mut origins = vec![self.issuer(&instance.primary_domain)];
        if let Ok(url) = url::Url::parse(&self.login_url(instance)) {
            let origin = url.origin().ascii_serialization();
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
        origins
    }

    /// Starts a presentation for `purpose` of a tenant of `instance`. `redirect` is where the wallet sends the browser
    /// back on the same device – the login UI's or the instance's own address, by default the login UI. With `dc_api`
    /// the browser asks the wallet through the W3C Digital Credentials API (KPR 0022, 5.3): the request object comes
    /// with the answer and the response goes back through [`Oidc::receive_dc_api_presentation`].
    pub async fn start_presentation(
        &self,
        instance: &InstanceInfo,
        purpose: Uuid,
        same_device: bool,
        redirect: Option<&str>,
        dc_api: bool,
    ) -> Result<Started> {
        let info = self
            .credential_purpose_any(purpose)
            .await?
            .filter(|p| p.instance == instance.id)
            .ok_or_else(|| not_found("the purpose"))?;
        let login = self.login_url(instance);
        let own = self.issuer(&instance.primary_domain);
        let redirect = match redirect {
            None => format!("{login}/"),
            Some(r) if r.starts_with(&format!("{login}/")) || r.starts_with(&format!("{own}/")) => r.to_owned(),
            Some(_) => return Err(refused("the redirect must be the instance's own address")),
        };
        let id = Uuid::now_v7();
        let secret = random_secret(SECRET_PREFIX)?;
        let nonce = secret::token_of(32)?;
        let key = AgreementKey::generate(Curve::P256).map_err(internal)?;
        let sealed = self
            .main
            .seal_secret(Purpose::CredentialTransaction, &transaction_context(id, "key"), &key.scalar())
            .map_err(internal)?;
        let expires_at = Timestamp::now() + SignedDuration::try_from(TRANSACTION_LIFETIME).map_err(internal)?;
        sqlx::query!(
            "INSERT INTO credential_transactions (id, instance_id, purpose_id, nonce, browser_hash, response_key,
                 same_device, redirect, expires_at, dc_api, state)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            id,
            instance.id,
            info.id,
            nonce,
            hash(&secret),
            sealed,
            same_device && !dc_api,
            redirect,
            expires_at.to_sqlx(),
            dc_api,
            // Over the API, the request is handed over now.
            if dc_api { "sent" } else { "waiting" },
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        if dc_api {
            let request = self
                .request_object(instance, id, &info.settings, &nonce, &key, expires_at.as_second(), None, true)
                .await?;
            return Ok(Started { id, secret, uri: None, request: Some(request), expires_at });
        }
        let access = self.active_credential_key(instance, KeyPurpose::Access).await?;
        let client_id = format!("x509_hash:{}", x509_hash(&access.chain[0]));
        let request_uri = format!("{}/requests/{id}", self.credential_base(instance));
        let uri = openid4vp::authorization_uri("openid4vp://", &client_id, &request_uri);
        Ok(Started { id, secret, uri: Some(uri), request: None, expires_at })
    }

    /// A transaction's signed request object: by `request_uri` with `direct_post.jwt`, or over the Digital
    /// Credentials API with `dc_api.jwt` and the origins it may come from.
    #[allow(clippy::too_many_arguments)]
    async fn request_object(
        &self,
        instance: &InstanceInfo,
        id: Uuid,
        purpose: &PurposeSettings,
        nonce: &str,
        key: &AgreementKey,
        expires: i64,
        wallet_nonce: Option<String>,
        dc_api: bool,
    ) -> Result<String> {
        let access = self.active_credential_key(instance, KeyPurpose::Access).await?;
        let request = Request {
            client_id: format!("x509_hash:{}", x509_hash(&access.chain[0])),
            response_mode: if dc_api { ResponseMode::DcApiJwt } else { ResponseMode::DirectPostJwt },
            response_uri: (!dc_api).then(|| format!("{}/responses/{id}", self.credential_base(instance))),
            nonce: nonce.to_owned(),
            // `state` is not defined for the Digital Credentials API (OpenID4VP 1.0, A.2): the browser keeps the
            // response to its request.
            state: (!dc_api).then(|| id.to_string()),
            dcql_query: purpose.query.clone(),
            encryption_key: Some((key.public_key(), id.to_string())),
            encryption_values: vec![Encryption::A128Gcm, Encryption::A256Gcm],
            vp_formats_supported: openid4vp::formats_supported(),
            verifier_info: verifier_info(purpose)?,
            wallet_nonce,
            expected_origins: if dc_api { self.expected_origins(instance) } else { Vec::new() },
            aud: openid4vp::SELF_ISSUED.into(),
            iat: now(),
            exp: expires,
        };
        Ok(request.sign(&access.key, &access.chain))
    }

    /// The signed request object of a transaction, for the wallet at `request_uri` (with its `wallet_nonce` when it
    /// posted one).
    pub async fn presentation_request(
        &self,
        instance: &InstanceInfo,
        id: Uuid,
        wallet_nonce: Option<String>,
    ) -> Result<String> {
        let row = sqlx::query!(
            "UPDATE credential_transactions SET state = 'sent'
             WHERE id = $1 AND instance_id = $2 AND state IN ('waiting', 'sent') AND expires_at > now() AND NOT dc_api
             RETURNING purpose_id, nonce, response_key, expires_at",
            id,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the transaction"))?;
        let purpose = self.credential_purpose_any(row.purpose_id).await?.ok_or_else(|| not_found("the purpose"))?;
        let (scalar, _) =
            self.main.open_secret(&transaction_context(id, "key"), &row.response_key).map_err(internal)?;
        let key = AgreementKey::from_scalar(Curve::P256, &scalar).map_err(internal)?;
        let expires = row.expires_at.to_jiff().as_second();
        self.request_object(instance, id, &purpose.settings, &row.nonce, &key, expires, wallet_nonce, false).await
    }

    /// Takes the wallet's response (its form parameters) and verifies it; gives the address to send the wallet's
    /// browser to on the same device. A refused response ends the transaction.
    pub async fn receive_presentation(
        &self,
        instance: &InstanceInfo,
        id: Uuid,
        params: &Map<String, Value>,
    ) -> Result<Option<String>> {
        let row = sqlx::query!(
            "SELECT purpose_id, nonce, response_key, same_device, redirect FROM credential_transactions
             WHERE id = $1 AND instance_id = $2 AND state = 'sent' AND expires_at > now() AND NOT dc_api",
            id,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the transaction"))?;
        let verified =
            self.verify_presentation(instance, id, row.purpose_id, &row.nonce, &row.response_key, params, false).await;
        let (result, error) = self.seal_outcome(id, verified)?;
        let code = match (&result, row.same_device) {
            (Some(_), true) => Some(secret::token_of(32)?),
            _ => None,
        };
        let updated = sqlx::query!(
            "UPDATE credential_transactions SET state = $3, result = $4, error = $5, code_hash = $6
             WHERE id = $1 AND instance_id = $2 AND state = 'sent'",
            id,
            instance.id,
            if result.is_some() { "done" } else { "failed" },
            result,
            error.as_ref().map(|e| e.to_string()),
            code.as_deref().map(hash),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        if updated.rows_affected() == 0 {
            return Err(not_found("the transaction"));
        }
        if let Some(error) = error {
            return Err(error);
        }
        Ok(code.map(|code| {
            let separator = if row.redirect.contains('#') { '&' } else { '#' };
            format!("{}{separator}credential={id}&response_code={code}", row.redirect)
        }))
    }

    /// Takes a response the browser got from the Digital Credentials API – its `data` object, with the transaction's
    /// secret – and verifies it against the origins the request named. The result is then read as any other.
    pub async fn receive_dc_api_presentation(
        &self,
        instance: &InstanceInfo,
        id: Uuid,
        secret: &str,
        data: &Map<String, Value>,
    ) -> Result<()> {
        let row = sqlx::query!(
            "SELECT purpose_id, nonce, response_key FROM credential_transactions
             WHERE id = $1 AND instance_id = $2 AND state = 'sent' AND expires_at > now() AND dc_api
                 AND browser_hash = $3",
            id,
            instance.id,
            hash(secret),
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the transaction"))?;
        let verified =
            self.verify_presentation(instance, id, row.purpose_id, &row.nonce, &row.response_key, data, true).await;
        let (result, error) = self.seal_outcome(id, verified)?;
        let updated = sqlx::query!(
            "UPDATE credential_transactions SET state = $3, result = $4, error = $5
             WHERE id = $1 AND instance_id = $2 AND state = 'sent' AND dc_api",
            id,
            instance.id,
            if result.is_some() { "done" } else { "failed" },
            result,
            error.as_ref().map(|e| e.to_string()),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        if updated.rows_affected() == 0 {
            return Err(not_found("the transaction"));
        }
        error.map_or(Ok(()), Err)
    }

    /// A verified outcome sealed for the transaction, or the error that ended it.
    fn seal_outcome(&self, id: Uuid, verified: Result<Outcome>) -> Result<(Option<Vec<u8>>, Option<OidcError>)> {
        Ok(match verified {
            Ok(outcome) => {
                let bytes = serde_json::to_vec(&outcome).map_err(internal)?;
                (
                    Some(
                        self.main
                            .seal_secret(Purpose::CredentialTransaction, &transaction_context(id, "result"), &bytes)
                            .map_err(internal)?,
                    ),
                    None,
                )
            }
            Err(error) => (None, Some(error)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_presentation(
        &self,
        instance: &InstanceInfo,
        id: Uuid,
        purpose: Uuid,
        nonce: &str,
        sealed_key: &[u8],
        params: &Map<String, Value>,
        dc_api: bool,
    ) -> Result<Outcome> {
        let purpose = self.credential_purpose_any(purpose).await?.ok_or_else(|| not_found("the purpose"))?;
        let query = Query::parse(&purpose.settings.query).map_err(internal)?;
        let (scalar, _) = self.main.open_secret(&transaction_context(id, "key"), sealed_key).map_err(internal)?;
        let key = AgreementKey::from_scalar(Curve::P256, &scalar).map_err(internal)?;
        let kid = id.to_string();
        let response =
            openid4vp::read_response(params, Some((&key, &kid)), &[Encryption::A128Gcm, Encryption::A256Gcm])
                .map_err(|e| refused(format!("the response: {e}")))?;
        // By `response_uri`, `state` names the transaction; over the Digital Credentials API there is none
        // (OpenID4VP 1.0, A.2) – the response is bound by its audience, the origin, and the key it is encrypted to.
        let state_ok = if dc_api { response.state.is_none() } else { response.state.as_deref() == Some(kid.as_str()) };
        if !state_ok {
            return Err(refused("the response names another transaction"));
        }
        let trusts: Vec<TrustInfo> = self
            .credential_trusts(instance.id)
            .await?
            .into_iter()
            .filter(|t| purpose.settings.trust.contains(&t.id))
            .collect();
        // Per credential query and type, the anchors of every trust configuration of the purpose that answers it.
        let mut anchors: BTreeMap<(String, String), Anchors> = BTreeMap::new();
        for q in &query.credentials {
            let fitting: Vec<&TrustInfo> = trusts.iter().filter(|t| trust_fits(&t.settings, q)).collect();
            let at = Timestamp::now();
            let ders: Vec<Vec<u8>> = fitting.iter().flat_map(|t| t.anchor_ders(at)).collect();
            if ders.is_empty() {
                continue;
            }
            for t in fitting {
                anchors
                    .insert((q.id.clone(), t.settings.credential_type.clone()), Anchors::new(&ders).map_err(internal)?);
            }
        }
        let access = self.active_credential_key(instance, KeyPurpose::Access).await?;
        let audience = format!("x509_hash:{}", x509_hash(&access.chain[0]));
        let response_uri = format!("{}/responses/{id}", self.credential_base(instance));
        // In a block of its own: the closure is not `Sync`, and the future must stay `Send` across the awaits below.
        let verified = {
            let origins = if dc_api { self.expected_origins(instance) } else { Vec::new() };
            let audiences: Vec<String> = origins.iter().map(|o| openid4vp::dc_api_audience(o)).collect();
            let issuer_keys = |q: &kernoid_credentials::dcql::CredentialQuery, t: &str| {
                anchors.get(&(q.id.clone(), t.to_owned())).map(IssuerKeys::X5c)
            };
            let verification = Verification {
                query: &query,
                audience: &audience,
                nonce,
                now: now(),
                leeway: LEEWAY,
                max_age: MAX_AGE,
                algorithms: Algorithm::DEFAULT,
                issuer_keys: &issuer_keys,
                response_uri: Some(&response_uri),
                origin: None,
            };
            if dc_api {
                // Bound to the origin the browser named to the wallet (OpenID4VP 1.0, appendix A.4) – one the request
                // allowed; a response made for another origin verifies with none of them.
                let mut last = None;
                let mut found = None;
                for (origin, audience) in origins.iter().zip(&audiences) {
                    let over_api = Verification { audience, response_uri: None, origin: Some(origin), ..verification };
                    match openid4vp::verify_response(&response, &over_api) {
                        Ok(verified) => {
                            found = Some(verified);
                            break;
                        }
                        Err(e) => last = Some(e),
                    }
                }
                found.ok_or_else(|| {
                    refused(format!("the presentation: {}", last.map(|e| e.to_string()).unwrap_or_default()))
                })?
            } else {
                openid4vp::verify_response(&response, &verification)
                    .map_err(|e| refused(format!("the presentation: {e}")))?
            }
        };
        for credential in &verified {
            if let Some(reference) = &credential.status {
                let anchors = anchors
                    .get(&(credential.query_id.clone(), credential.credential_type.clone()))
                    .ok_or_else(|| refused("no anchors for the status list"))?;
                self.check_credential_status(credential, reference, anchors).await?;
            }
        }
        let (mut trust, mut key) = (None, None);
        if purpose.settings.use_ == Use::Login {
            let credential = verified.first().ok_or_else(|| refused("no credential was presented"))?;
            let q = query.credential(&credential.query_id).ok_or_else(|| refused("no such query"))?;
            let t = trusts
                .iter()
                .find(|t| trust_fits(&t.settings, q) && t.settings.credential_type == credential.credential_type)
                .ok_or_else(|| refused("no trust configuration for the credential"))?;
            let values = subject_values(&credential.claims, &t.settings.subject_claims)
                .ok_or_else(|| refused("the credential lacks a subject claim"))?;
            let secret = kernoid_platform::privacy::SubjectKeys::new(self.pool().clone(), self.main.clone())
                .secret(instance.id)
                .await
                .map_err(internal)?;
            trust = Some(t.id);
            key = Some(subject_key(&secret, &credential.issuer, &credential.credential_type, &values));
        }
        Ok(Outcome {
            purpose: purpose.id,
            tenant: purpose.tenant,
            use_: purpose.settings.use_,
            credentials: verified
                .into_iter()
                .map(|c| Presented {
                    query_id: c.query_id,
                    format: c.format,
                    credential_type: c.credential_type,
                    issuer: c.issuer,
                    claims: c.claims,
                })
                .collect(),
            trust,
            subject_key: key,
            verified_at: now(),
        })
    }

    /// Fetches the status list a credential names and refuses the credential unless its entry is valid (KPR 0022, 7):
    /// the list must be signed by a key whose chain leads to the credential's anchors.
    async fn check_credential_status(
        &self,
        credential: &VerifiedCredential,
        reference: &Reference,
        anchors: &Anchors,
    ) -> Result<()> {
        let url = url::Url::parse(&reference.uri).map_err(|_| refused("the status list's address"))?;
        crate::outbound::check_url(&url, self.allow_private).map_err(refused)?;
        let is_mdoc = credential.format == mdoc::FORMAT;
        let accept = if is_mdoc { "application/statuslist+cwt" } else { "application/statuslist+jwt" };
        let response = self
            .outbound
            .get(url)
            .header("accept", accept)
            .send()
            .await
            .map_err(|_| refused("the status list could not be fetched"))?;
        if !response.status().is_success() {
            return Err(refused("the status list could not be fetched"));
        }
        let body = response.bytes(MAX_STATUS_TOKEN).await.map_err(|error| match error.kind() {
            kernoid_http::Kind::TooLarge => refused("the status list is too large"),
            _ => refused("the status list could not be fetched"),
        })?;
        let at = kernoid_codec::time::Time::from_unix(now());
        let list = if is_mdoc {
            let chain = status::cwt_x5chain(&body).map_err(|e| refused(format!("the status list: {e}")))?;
            let key = check_chain(&chain, anchors, at).map_err(|e| refused(format!("the status list: {e}")))?.key;
            status::verify_cwt(&body, &key, Algorithm::DEFAULT, &reference.uri, now())
                .map_err(|e| refused(format!("the status list: {e}")))?
                .list
        } else {
            let text = std::str::from_utf8(&body).map_err(|_| refused("the status list is not text"))?.trim();
            let jws = Jws::decode(text).map_err(|e| refused(format!("the status list: {e}")))?;
            let chain = jws.x5c().map_err(|e| refused(format!("the status list: {e}")))?;
            let key: PublicKey =
                check_chain(&chain, anchors, at).map_err(|e| refused(format!("the status list: {e}")))?.key;
            status::verify_token(text, &key, Algorithm::DEFAULT, &reference.uri, now())
                .map_err(|e| refused(format!("the status list: {e}")))?
                .list
        };
        match list.get(reference.index).map_err(|e| refused(format!("the status list: {e}")))? {
            status::VALID => Ok(()),
            status::SUSPENDED => Err(refused("the credential is suspended")),
            _ => Err(refused("the credential is revoked")),
        }
    }

    /// Where a transaction stands, for the browser that started it.
    pub async fn presentation_state(&self, instance: Uuid, id: Uuid, secret: &str) -> Result<State> {
        let row = sqlx::query!(
            r#"SELECT state, browser_hash, (expires_at <= now()) AS "expired!", used_at FROM credential_transactions
               WHERE id = $1 AND instance_id = $2"#,
            id,
            instance,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the transaction"))?;
        if !kernoid_crypt::secret::eq(&row.browser_hash, &hash(secret)) {
            return Err(not_found("the transaction"));
        }
        Ok(if row.expired || row.used_at.is_some() { State::Failed } else { State::parse(&row.state) })
    }

    /// Takes a transaction's result, once: the browser's secret and, on the same device, the response code.
    async fn take_outcome(&self, instance: Uuid, id: Uuid, secret: &str, code: Option<&str>) -> Result<Outcome> {
        let row = sqlx::query!(
            "UPDATE credential_transactions t SET used_at = now(), result = NULL
             FROM (SELECT id, result, code_hash FROM credential_transactions
                   WHERE id = $1 AND instance_id = $2 AND state = 'done' AND used_at IS NULL AND expires_at > now()
                       AND browser_hash = $3
                   FOR UPDATE) old
             WHERE t.id = old.id
             RETURNING old.result, old.code_hash",
            id,
            instance,
            hash(secret),
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the result"))?;
        if let Some(expected) = row.code_hash
            && !code.is_some_and(|code| kernoid_crypt::secret::eq(&expected, &hash(code)))
        {
            return Err(refused("the response code is missing or wrong"));
        }
        let sealed = row.result.ok_or_else(|| not_found("the result"))?;
        let (bytes, _) = self.main.open_secret(&transaction_context(id, "result"), &sealed).map_err(internal)?;
        serde_json::from_slice(&bytes).map_err(internal)
    }

    /// The claims of a check, once.
    pub async fn presentation_result(
        &self,
        instance: Uuid,
        id: Uuid,
        secret: &str,
        code: Option<&str>,
    ) -> Result<CheckResult> {
        let outcome = self.take_outcome(instance, id, secret, code).await?;
        if outcome.use_ != Use::Check {
            return Err(refused("the purpose is a login"));
        }
        Ok(CheckResult {
            purpose: outcome.purpose,
            credentials: outcome.credentials,
            verified_at: Timestamp::from_second(outcome.verified_at).map_err(internal)?,
        })
    }

    /// A session for the account the presented credential is linked to.
    pub async fn login_with_presentation(
        &self,
        instance: Uuid,
        id: Uuid,
        secret: &str,
        code: Option<&str>,
        client: &ClientMeta,
    ) -> Result<NewSession> {
        let outcome = self.take_outcome(instance, id, secret, code).await?;
        let (Use::Login, Some(key)) = (outcome.use_, outcome.subject_key) else {
            return Err(refused("the purpose is no login"));
        };
        let account = sqlx::query_scalar!(
            "SELECT account_id FROM credential_links WHERE instance_id = $1 AND tenant_id = $2 AND subject_key = $3",
            instance,
            outcome.tenant,
            key,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or(OidcError::Identity(kernoid_accounts::IdentityError::InvalidCredentials))?;
        Ok(self.identity.create_credential_session(instance, account, client).await?)
    }

    /// Links the presented credential to `account` as a login; the account must be of the purpose's tenant.
    pub async fn link_presentation(
        &self,
        instance: Uuid,
        account: Uuid,
        id: Uuid,
        secret: &str,
        code: Option<&str>,
        creator: &str,
    ) -> Result<Uuid> {
        let info = self.identity.account(account).await?;
        let outcome = self.take_outcome(instance, id, secret, code).await?;
        let (Use::Login, Some(key), Some(trust)) = (outcome.use_, outcome.subject_key, outcome.trust) else {
            return Err(refused("the purpose is no login"));
        };
        if info.tenant != outcome.tenant || info.instance != instance {
            return Err(refused("the purpose is another tenant's"));
        }
        let link = Uuid::now_v7();
        let tenant = info.tenant;
        self.events
            .execute_with(
                instance,
                tenant,
                &link.to_string(),
                creator,
                |state: &CredentialLinkState| {
                    if state.account.is_some() {
                        return Err(refused("it exists already"));
                    }
                    Ok(vec![LinkEvent::Added { account, trust }])
                },
                inline(move |connection, _events| {
                    let key = key.clone();
                    Box::pin(async move {
                        sqlx::query!(
                            "INSERT INTO credential_links (id, instance_id, tenant_id, account_id, trust_id, subject_key)
                             VALUES ($1, $2, $3, $4, $5, $6)",
                            link,
                            instance,
                            tenant,
                            account,
                            trust,
                            key,
                        )
                        .execute(&mut *connection)
                        .await?;
                        Ok(())
                    }) as InlineFuture<'_>
                }),
            )
            .await
            .map_err(|e| match command_error(e) {
                OidcError::Internal(message) if message.contains("credential_links_instance_id_subject_key_key") => {
                    refused("the credential is linked to an account already")
                }
                other => other,
            })?;
        Ok(link)
    }

    pub async fn credential_links(&self, account: Uuid) -> Result<Vec<CredentialLink>> {
        let rows = sqlx::query!(
            "SELECT l.id, l.account_id, l.trust_id, l.created_at, t.name AS \"trust_name?\"
             FROM credential_links l LEFT JOIN credential_trust t ON t.id = l.trust_id
             WHERE l.account_id = $1 ORDER BY l.created_at",
            account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|r| CredentialLink {
                id: r.id,
                account: r.account_id,
                trust: r.trust_id,
                trust_name: r.trust_name,
                created_at: r.created_at.to_jiff(),
            })
            .collect())
    }

    pub async fn unlink_credential(&self, account: Uuid, link: Uuid, creator: &str) -> Result<()> {
        let info = self.identity.account(account).await?;
        if !self.credential_links(account).await?.iter().any(|l| l.id == link) {
            return Err(not_found("the link"));
        }
        self.events
            .execute_with(
                info.instance,
                info.tenant,
                &link.to_string(),
                creator,
                |state: &CredentialLinkState| match state.account {
                    Some(_) => Ok(vec![LinkEvent::Removed]),
                    None => Err(not_found("the link")),
                },
                inline(|c, e| Box::pin(project_removed_link(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    /// Ends transactions that expired, with their results.
    pub async fn clean_up_presentations(&self) -> Result<u64> {
        let removed = sqlx::query!("DELETE FROM credential_transactions WHERE expires_at < now() - interval '1 hour'")
            .execute(self.pool())
            .await
            .map_err(internal)?;
        Ok(removed.rows_affected())
    }
}

/// The purposes of a tenant a browser may start, for the login UI: id, name and use.
pub fn public_purposes(purposes: &[PurposeInfo]) -> Vec<(Uuid, String, Use)> {
    purposes.iter().map(|p| (p.id, p.settings.name.clone(), p.settings.use_)).collect()
}

/// The keys and results of presentations under way, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::CredentialTransaction,
        |pool| async move {
            let rows =
                sqlx::query!("SELECT id, response_key, result FROM credential_transactions").fetch_all(&pool).await?;
            let sealed = |id, what, sealed| Sealed { key: (id, what), context: transaction_context(id, what), sealed };
            Ok(rows
                .into_iter()
                .flat_map(|row| {
                    let result = row.result.map(|result| sealed(row.id, "result", result));
                    std::iter::once(sealed(row.id, "key", row.response_key)).chain(result)
                })
                .collect())
        },
        |pool, again: Again<(Uuid, &'static str)>| async move {
            let (id, what) = again.key;
            Ok(sqlx::query!(
                "UPDATE credential_transactions
                 SET response_key = CASE WHEN $2 = 'key' THEN $3 ELSE response_key END,
                     result = CASE WHEN $2 = 'result' THEN $3 ELSE result END
                 WHERE id = $1 AND CASE WHEN $2 = 'key' THEN response_key ELSE result END = $4",
                id,
                what,
                again.new,
                again.old,
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Logins linked before keep finding their account: HMAC-SHA-256 over issuer, type and the claims' JSON.
    #[test]
    fn subject_keys_stay_as_they_were() {
        let key = subject_key(
            b"instance-secret",
            "https://issuer.example",
            "urn:eu.europa.ec.eudi:pid:1",
            &[Value::from("Ada"), serde_json::json!({ "year": 1815 })],
        );
        assert_eq!(
            key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "0802d9ba8aede48655e1fac24da5837c6bd5de86b8f4c84c803aff0dc323ab04"
        );
    }

    #[test]
    fn subject_keys_differ_by_issuer_type_and_claims() {
        let a = subject_key(b"s", "iss", "type", &[Value::from("1")]);
        assert_eq!(a, subject_key(b"s", "iss", "type", &[Value::from("1")]));
        assert_ne!(a, subject_key(b"t", "iss", "type", &[Value::from("1")]));
        assert_ne!(a, subject_key(b"s", "iss2", "type", &[Value::from("1")]));
        assert_ne!(a, subject_key(b"s", "iss", "type2", &[Value::from("1")]));
        assert_ne!(a, subject_key(b"s", "iss", "type", &[Value::from(1)]));
        // A separator can not be moved between the parts.
        assert_ne!(subject_key(b"s", "a", "bc", &[]), subject_key(b"s", "ab", "c", &[]));
    }

    #[test]
    fn subject_values_need_every_path() {
        let claims = serde_json::json!({"a": {"b": "x"}, "c": null});
        assert_eq!(subject_values(&claims, &[vec!["a".into(), "b".into()]]), Some(vec![Value::from("x")]));
        assert_eq!(subject_values(&claims, &[vec!["c".into()]]), None);
        assert_eq!(subject_values(&claims, &[vec!["a".into(), "b".into()], vec!["d".into()]]), None);
    }
}
