// SPDX-License-Identifier: MIT
//! OpenID for Verifiable Credential Issuance 1.0 (KPR 0022, 10): credential offers, issuer metadata, proofs of
//! possession, credential requests and responses, the token request of the pre-authorized code flow – and DPoP
//! proofs (RFC 9449), which the high-assurance profile requires of issuance.

use serde_json::{Map, Value, json};

use crate::openid4vp::form_encode;
use kernoid_crypt::jose::{self, Algorithm, JoseError, Jws, PublicKey, SigningKey, b64, sha256};

/// The `typ` of a proof JWT.
pub const PROOF_TYP: &str = "openid4vci-proof+jwt";
/// The grant type of the pre-authorized code flow.
pub const PRE_AUTHORIZED: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/// Why a message is refused – each with the error code the specification gives for it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VciError {
    #[error("invalid_credential_request: {0}")]
    InvalidRequest(&'static str),
    #[error("unknown_credential_configuration")]
    UnknownConfiguration,
    #[error("unknown_credential_identifier")]
    UnknownIdentifier,
    #[error("invalid_proof: {0}")]
    InvalidProof(&'static str),
    #[error("invalid_nonce")]
    InvalidNonce,
    #[error("invalid_dpop_proof: {0}")]
    InvalidDpop(&'static str),
    /// A deferred credential request names no pending transaction (OpenID4VCI 1.0, 9.3).
    #[error("invalid_transaction_id")]
    InvalidTransactionId,
    /// The issuer will not issue what a deferred request waits for (9.3): the wallet stops asking.
    #[error("credential_request_denied")]
    Denied,
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
}

impl VciError {
    /// The `error` value of the response.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) | Self::Jose(_) => "invalid_credential_request",
            Self::UnknownConfiguration => "unknown_credential_configuration",
            Self::UnknownIdentifier => "unknown_credential_identifier",
            Self::InvalidProof(_) => "invalid_proof",
            Self::InvalidNonce => "invalid_nonce",
            Self::InvalidDpop(_) => "invalid_dpop_proof",
            Self::InvalidTransactionId => "invalid_transaction_id",
            Self::Denied => "credential_request_denied",
        }
    }
}

type Result<T> = std::result::Result<T, VciError>;

/// A transaction code the holder must enter with a pre-authorized code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCode {
    pub numeric: bool,
    pub length: Option<u32>,
    pub description: Option<String>,
}

/// A credential offer.
#[derive(Clone, PartialEq, Eq)]
pub struct Offer {
    pub credential_issuer: String,
    pub configuration_ids: Vec<String>,
    /// The pre-authorized code and its transaction code.
    pub pre_authorized: Option<(String, Option<TxCode>)>,
    /// The authorization code flow, with the issuer's state.
    pub authorization_code: Option<Option<String>>,
}

impl std::fmt::Debug for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Offer")
            .field("credential_issuer", &self.credential_issuer)
            .field("configuration_ids", &self.configuration_ids)
            .finish_non_exhaustive()
    }
}

impl Offer {
    /// The offer as JSON.
    pub fn to_json(&self) -> Value {
        let mut grants = Map::new();
        if let Some((code, tx)) = &self.pre_authorized {
            let mut g = json!({"pre-authorized_code": code});
            if let Some(tx) = tx {
                let mut t = json!({"input_mode": if tx.numeric { "numeric" } else { "text" }});
                if let Some(l) = tx.length {
                    t["length"] = l.into();
                }
                if let Some(d) = &tx.description {
                    t["description"] = d.clone().into();
                }
                g["tx_code"] = t;
            }
            grants.insert(PRE_AUTHORIZED.into(), g);
        }
        if let Some(state) = &self.authorization_code {
            let mut g = json!({});
            if let Some(s) = state {
                g["issuer_state"] = s.clone().into();
            }
            grants.insert("authorization_code".into(), g);
        }
        json!({"credential_issuer": self.credential_issuer, "credential_configuration_ids": self.configuration_ids, "grants": grants})
    }

    /// Reads an offer.
    pub fn from_json(value: &Value) -> Result<Self> {
        let issuer = value.get("credential_issuer").and_then(Value::as_str).filter(|i| crate::secure_url(i));
        let issuer = issuer.ok_or(VciError::InvalidRequest("credential_issuer"))?;
        let ids = value
            .get("credential_configuration_ids")
            .and_then(Value::as_array)
            .filter(|l| !l.is_empty())
            .ok_or(VciError::InvalidRequest("credential_configuration_ids"))?
            .iter()
            .map(|v| v.as_str().map(String::from).ok_or(VciError::InvalidRequest("configuration id")))
            .collect::<Result<Vec<_>>>()?;
        let grants = value.get("grants").cloned().unwrap_or(json!({}));
        let pre_authorized = grants
            .get(PRE_AUTHORIZED)
            .map(|g| -> Result<_> {
                let code = g
                    .get("pre-authorized_code")
                    .and_then(Value::as_str)
                    .ok_or(VciError::InvalidRequest("pre-authorized_code"))?;
                let tx = g.get("tx_code").map(|t| TxCode {
                    numeric: t.get("input_mode").and_then(Value::as_str) != Some("text"),
                    length: t.get("length").and_then(Value::as_u64).map(|l| l as u32),
                    description: t.get("description").and_then(Value::as_str).map(String::from),
                });
                Ok((code.to_string(), tx))
            })
            .transpose()?;
        let authorization_code =
            grants.get("authorization_code").map(|g| g.get("issuer_state").and_then(Value::as_str).map(String::from));
        Ok(Self { credential_issuer: issuer.into(), configuration_ids: ids, pre_authorized, authorization_code })
    }

    /// The offer's link by value: `openid-credential-offer://?credential_offer=…`.
    pub fn uri(&self) -> String {
        format!("openid-credential-offer://?{}", form_encode(&[("credential_offer", &self.to_json().to_string())]))
    }

    /// The offer's link by reference.
    pub fn uri_by_reference(offer_uri: &str) -> String {
        format!("openid-credential-offer://?{}", form_encode(&[("credential_offer_uri", offer_uri)]))
    }
}

/// One credential configuration of an issuer.
#[derive(Debug, Clone, PartialEq)]
pub struct Configuration {
    pub id: String,
    /// `dc+sd-jwt` or `mso_mdoc`.
    pub format: String,
    /// `vct` or `doctype`.
    pub credential_type: String,
    pub scope: String,
    /// Display and claims metadata, as given.
    pub credential_metadata: Value,
}

/// Issuer metadata (`/.well-known/openid-credential-issuer`).
/// `deferred` advertises the deferred credential endpoint `<issuer>/deferred_credential` (OpenID4VCI 1.0, 9 and
/// 12.2.4). No notification endpoint is advertised: kernoid's issuer has none (KPR 0022, 10.2).
pub fn issuer_metadata(
    issuer: &str,
    configurations: &[Configuration],
    batch_size: Option<u32>,
    deferred: bool,
) -> Value {
    let mut configs = Map::new();
    for c in configurations {
        let mut entry = json!({
            "format": c.format,
            "scope": c.scope,
            "cryptographic_binding_methods_supported": [if c.format == "mso_mdoc" { "cose_key" } else { "jwk" }],
            "credential_signing_alg_values_supported": if c.format == "mso_mdoc" { json!([-7]) } else { json!(["ES256"]) },
            "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256", "ES384", "ES512", "EdDSA"]}},
            "credential_metadata": c.credential_metadata,
        });
        entry[if c.format == "mso_mdoc" { "doctype" } else { "vct" }] = c.credential_type.clone().into();
        configs.insert(c.id.clone(), entry);
    }
    let mut m = json!({
        "credential_issuer": issuer,
        "authorization_servers": [issuer],
        "credential_endpoint": format!("{issuer}/credential"),
        "nonce_endpoint": format!("{issuer}/nonce"),
        "credential_configurations_supported": configs,
    });
    if deferred {
        m["deferred_credential_endpoint"] = format!("{issuer}/deferred_credential").into();
    }
    if let Some(size) = batch_size.filter(|s| *s >= 2) {
        m["batch_credential_issuance"] = json!({"batch_size": size});
    }
    m
}

/// The URL of the issuer metadata of `issuer`.
pub fn metadata_url(issuer: &str) -> Option<String> {
    crate::well_known(issuer, "openid-credential-issuer")
}

/// A proof JWT the holder makes for the key `key`.
pub fn proof(key: &SigningKey, issuer: &str, nonce: &str, iat: i64, client_id: Option<&str>) -> String {
    let mut header = Map::new();
    header.insert("typ".into(), PROOF_TYP.into());
    header.insert("jwk".into(), key.public_key().to_jwk());
    let mut claims = json!({"aud": issuer, "iat": iat, "nonce": nonce});
    if let Some(c) = client_id {
        claims["iss"] = c.into();
    }
    jose::sign(key, header, &claims)
}

/// What a proof must say.
#[derive(Debug, Clone)]
pub struct ProofCheck<'a> {
    pub issuer: &'a str,
    pub now: i64,
    pub max_age: i64,
    pub leeway: i64,
    pub algorithms: &'a [Algorithm],
}

/// Checks a proof JWT and gives its `nonce` (for the caller to use up) and the key to bind the credential to; only
/// `jwk` in the header is taken (no `kid`, no `x5c`).
pub fn check_proof(jwt: &str, check: &ProofCheck<'_>) -> Result<(String, PublicKey)> {
    let jws = Jws::decode(jwt).map_err(|_| VciError::InvalidProof("not a JWS"))?;
    if jws.typ() != Some(PROOF_TYP) {
        return Err(VciError::InvalidProof("typ"));
    }
    let header = jws.header();
    if header.contains_key("kid") || header.contains_key("x5c") || header.contains_key("trust_chain") {
        return Err(VciError::InvalidProof("only jwk is taken"));
    }
    let key = PublicKey::from_jwk(header.get("jwk").ok_or(VciError::InvalidProof("no jwk"))?)
        .map_err(|_| VciError::InvalidProof("jwk"))?;
    jws.verify(&key, check.algorithms).map_err(|_| VciError::InvalidProof("signature"))?;
    let claims = jws.claims()?;
    if claims.get("aud").and_then(Value::as_str) != Some(check.issuer) {
        return Err(VciError::InvalidProof("aud"));
    }
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or(VciError::InvalidProof("iat"))?;
    if iat > check.now + check.leeway || iat < check.now - check.max_age {
        return Err(VciError::InvalidProof("iat"));
    }
    let nonce = claims.get("nonce").and_then(Value::as_str).ok_or(VciError::InvalidNonce)?;
    Ok((nonce.into(), key))
}

/// A credential request as the issuer read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    /// `credential_configuration_id`, or the `credential_identifier` of the token response.
    pub configuration_id: Option<String>,
    pub identifier: Option<String>,
    /// The proof JWTs, one credential each.
    pub proofs: Vec<String>,
}

/// Reads a credential request: exactly one of `credential_identifier` and `credential_configuration_id`, proofs as
/// `proofs.jwt` (at most `batch` of them).
pub fn read_credential_request(body: &Value, batch: usize) -> Result<CredentialRequest> {
    let text = |name| {
        body.get(name)
            .map(|v: &Value| v.as_str().map(String::from).ok_or(VciError::InvalidRequest("not a string")))
            .transpose()
    };
    let configuration_id = text("credential_configuration_id")?;
    let identifier = text("credential_identifier")?;
    if configuration_id.is_some() == identifier.is_some() {
        return Err(VciError::InvalidRequest("one of credential_identifier and credential_configuration_id"));
    }
    if body.get("proof").is_some() {
        return Err(VciError::InvalidRequest("proof is gone; proofs"));
    }
    let proofs = match body.get("proofs") {
        None => Vec::new(),
        Some(p) => {
            let p = p.as_object().filter(|o| o.len() == 1).ok_or(VciError::InvalidRequest("proofs: one type"))?;
            let list = p
                .get("jwt")
                .and_then(Value::as_array)
                .filter(|l| !l.is_empty())
                .ok_or(VciError::InvalidProof("only jwt proofs"))?;
            list.iter()
                .map(|j| j.as_str().map(String::from).ok_or(VciError::InvalidProof("not a string")))
                .collect::<Result<_>>()?
        }
    };
    if proofs.len() > batch.max(1) {
        return Err(VciError::InvalidRequest("more proofs than the batch size"));
    }
    Ok(CredentialRequest { configuration_id, identifier, proofs })
}

/// The credential response: the credentials (strings – SD-JWT VC, or base64url of an mdoc's `IssuerSigned`).
pub fn credential_response(credentials: &[String], notification_id: Option<&str>) -> Value {
    let mut r = json!({"credentials": credentials.iter().map(|c| json!({"credential": c})).collect::<Vec<_>>()});
    if let Some(n) = notification_id {
        r["notification_id"] = n.into();
    }
    r
}

/// The answer to a credential request – or a deferred credential request – whose credentials are not issued yet
/// (OpenID4VCI 1.0, 8.3 and 9.2): sent with HTTP 202, the wallet asks the deferred credential endpoint again with
/// `transaction_id` after `interval` seconds at the earliest.
pub fn deferred_response(transaction_id: &str, interval: u32) -> Value {
    json!({"transaction_id": transaction_id, "interval": interval})
}

/// Reads a deferred credential request (OpenID4VCI 1.0, 9.1): its `transaction_id`. Encrypted requests
/// (`credential_response_encryption`) are refused – kernoid's issuer offers no encryption of its responses.
pub fn read_deferred_request(body: &Value) -> Result<String> {
    let object = body.as_object().ok_or(VciError::InvalidRequest("not an object"))?;
    if object.contains_key("credential_response_encryption") {
        return Err(VciError::InvalidRequest("credential_response_encryption is not supported"));
    }
    object
        .get("transaction_id")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(String::from)
        .ok_or(VciError::InvalidRequest("transaction_id"))
}

/// The token request of the pre-authorized code flow: the code and the transaction code, if any.
pub fn read_token_request(form: &std::collections::BTreeMap<String, String>) -> Result<(String, Option<String>)> {
    if form.get("grant_type").map(String::as_str) != Some(PRE_AUTHORIZED) {
        return Err(VciError::InvalidRequest("grant_type"));
    }
    let code = form.get("pre-authorized_code").ok_or(VciError::InvalidRequest("pre-authorized_code"))?;
    Ok((code.clone(), form.get("tx_code").cloned()))
}

/// The grant type of the authorization code flow.
pub const AUTHORIZATION_CODE: &str = "authorization_code";
/// The `type` of an authorization detail that asks for a credential (OpenID4VCI 1.0, 5.1.1).
pub const OPENID_CREDENTIAL: &str = "openid_credential";
/// The prefix of a `request_uri` a pushed authorization request gives (RFC 9126, 2.2).
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// A token request: of the pre-authorized code flow or of the authorization code flow.
#[derive(Clone, PartialEq, Eq)]
pub enum TokenRequest {
    PreAuthorized {
        code: String,
        tx_code: Option<String>,
    },
    /// RFC 6749, 4.1.3 with PKCE (RFC 7636, 4.5); `client_id` when the client sent it.
    AuthorizationCode {
        code: String,
        code_verifier: String,
        redirect_uri: String,
        client_id: Option<String>,
    },
}

impl std::fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenRequest::PreAuthorized { .. } => f.debug_struct("PreAuthorized").finish_non_exhaustive(),
            TokenRequest::AuthorizationCode { redirect_uri, client_id, .. } => f
                .debug_struct("AuthorizationCode")
                .field("redirect_uri", redirect_uri)
                .field("client_id", client_id)
                .finish_non_exhaustive(),
        }
    }
}

/// Reads a token request of either flow; the code verifier must have the form RFC 7636 gives it.
pub fn read_token_grant(form: &std::collections::BTreeMap<String, String>) -> Result<TokenRequest> {
    let get =
        |name: &'static str| form.get(name).filter(|v| !v.is_empty()).cloned().ok_or(VciError::InvalidRequest(name));
    match form.get("grant_type").map(String::as_str) {
        Some(PRE_AUTHORIZED) => {
            let (code, tx_code) = read_token_request(form)?;
            Ok(TokenRequest::PreAuthorized { code, tx_code })
        }
        Some(AUTHORIZATION_CODE) => {
            let code_verifier = get("code_verifier")?;
            if !kernoid_crypt::pkce::valid(&code_verifier) {
                return Err(VciError::InvalidRequest("code_verifier"));
            }
            Ok(TokenRequest::AuthorizationCode {
                code: get("code")?,
                code_verifier,
                redirect_uri: get("redirect_uri")?,
                client_id: form.get("client_id").cloned(),
            })
        }
        _ => Err(VciError::InvalidRequest("grant_type")),
    }
}

/// An authorization request of the authorization code flow, as a pushed authorization request carries it
/// (RFC 9126; OpenID4VCI 1.0, 5.1): PKCE with `S256` only, the credentials asked for by `scope` or by
/// `authorization_details` of type `openid_credential`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: Option<String>,
    /// The scope values (credential configurations' `scope`).
    pub scopes: Vec<String>,
    /// The configuration ids of `authorization_details`.
    pub configuration_ids: Vec<String>,
    /// The `issuer_state` of an offer, when the flow began with one.
    pub issuer_state: Option<String>,
}

/// Reads a pushed authorization request's form. A `request_uri` inside it, `response_type` other than `code`, a
/// challenge method other than `S256`, a redirect URI that is not HTTPS (or an app's own scheme, as wallets use), and a
/// request that names no credential are refused.
pub fn read_authorization_request(form: &std::collections::BTreeMap<String, String>) -> Result<AuthorizationRequest> {
    let get =
        |name: &'static str| form.get(name).filter(|v| !v.is_empty()).cloned().ok_or(VciError::InvalidRequest(name));
    if form.contains_key("request_uri") || form.contains_key("request") {
        return Err(VciError::InvalidRequest("request_uri"));
    }
    if form.get("response_type").map(String::as_str) != Some("code") {
        return Err(VciError::InvalidRequest("response_type"));
    }
    if form.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return Err(VciError::InvalidRequest("code_challenge_method"));
    }
    let code_challenge = get("code_challenge")?;
    if !kernoid_crypt::pkce::valid(&code_challenge) || code_challenge.len() != 43 {
        return Err(VciError::InvalidRequest("code_challenge"));
    }
    let redirect_uri = get("redirect_uri")?;
    if !redirect_allowed(&redirect_uri) {
        return Err(VciError::InvalidRequest("redirect_uri"));
    }
    let scopes: Vec<String> = form
        .get("scope")
        .map(|s| s.split(' ').filter(|s| !s.is_empty()).map(String::from).collect())
        .unwrap_or_default();
    let mut configuration_ids = Vec::new();
    if let Some(details) = form.get("authorization_details") {
        let list: Value =
            serde_json::from_str(details).map_err(|_| VciError::InvalidRequest("authorization_details"))?;
        for detail in list.as_array().ok_or(VciError::InvalidRequest("authorization_details"))? {
            if detail.get("type").and_then(Value::as_str) != Some(OPENID_CREDENTIAL) {
                return Err(VciError::InvalidRequest("authorization_details"));
            }
            let id = detail
                .get("credential_configuration_id")
                .and_then(Value::as_str)
                .ok_or(VciError::InvalidRequest("credential_configuration_id"))?;
            configuration_ids.push(id.to_owned());
        }
    }
    if scopes.is_empty() && configuration_ids.is_empty() {
        return Err(VciError::InvalidRequest("scope"));
    }
    Ok(AuthorizationRequest {
        client_id: get("client_id")?,
        redirect_uri,
        code_challenge,
        state: form.get("state").cloned(),
        scopes,
        configuration_ids,
        issuer_state: form.get("issuer_state").cloned(),
    })
}

/// Where a wallet may be sent back: HTTPS (or HTTP to this machine), or a scheme of its own (an app's link, RFC 8252,
/// 7.1) – never `javascript:`, `data:`, `file:` or the like, never with a fragment, and never with a userinfo.
pub fn redirect_allowed(uri: &str) -> bool {
    if uri.contains('#') {
        return false;
    }
    if crate::secure_url(uri) {
        return true;
    }
    let Some((scheme, rest)) = uri.split_once(':') else { return false };
    let own = scheme.len() > 1
        && scheme.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && scheme.contains('.');
    // `scheme://user@host`: the host is another than it seems.
    let authority = rest.strip_prefix("//").map_or("", |rest| rest.split(['/', '?']).next().unwrap_or(""));
    let hidden = |c: char| c == '\\' || c.is_whitespace() || c.is_control();
    own && !rest.is_empty() && !authority.contains('@') && !rest.contains(hidden)
}

/// The authorization request a wallet pushes, as form parameters.
pub fn authorization_request_form(request: &AuthorizationRequest) -> String {
    let details = (!request.configuration_ids.is_empty()).then(|| {
        Value::from(
            request
                .configuration_ids
                .iter()
                .map(|id| json!({"type": OPENID_CREDENTIAL, "credential_configuration_id": id}))
                .collect::<Vec<_>>(),
        )
        .to_string()
    });
    let scope = request.scopes.join(" ");
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", request.client_id.as_str()),
        ("redirect_uri", request.redirect_uri.as_str()),
        ("code_challenge", request.code_challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    if !scope.is_empty() {
        pairs.push(("scope", scope.as_str()));
    }
    if let Some(d) = &details {
        pairs.push(("authorization_details", d.as_str()));
    }
    if let Some(s) = &request.state {
        pairs.push(("state", s.as_str()));
    }
    if let Some(s) = &request.issuer_state {
        pairs.push(("issuer_state", s.as_str()));
    }
    form_encode(&pairs)
}

/// A DPoP proof (RFC 9449) as checked: the key's thumbprint and the `jti` for the caller's replay check.
#[derive(Debug, Clone)]
pub struct Dpop {
    pub thumbprint: Vec<u8>,
    pub jti: String,
}

/// What a DPoP proof must say.
#[derive(Clone)]
pub struct DpopCheck<'a> {
    pub method: &'a str,
    /// The URI without query and fragment.
    pub uri: &'a str,
    /// With an access token, its hash must be `ath`.
    pub access_token: Option<&'a str>,
    /// The server's nonce, when it gave one.
    pub nonce: Option<&'a str>,
    pub now: i64,
    pub max_age: i64,
    pub leeway: i64,
}

impl std::fmt::Debug for DpopCheck<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopCheck")
            .field("method", &self.method)
            .field("uri", &self.uri)
            .field("nonce", &self.nonce)
            .field("now", &self.now)
            .field("max_age", &self.max_age)
            .field("leeway", &self.leeway)
            .finish_non_exhaustive()
    }
}

/// Checks a DPoP proof (RFC 9449, 4.3).
pub fn check_dpop(jwt: &str, check: &DpopCheck<'_>) -> Result<Dpop> {
    let jws = Jws::decode(jwt).map_err(|_| VciError::InvalidDpop("not a JWS"))?;
    if jws.typ() != Some("dpop+jwt") {
        return Err(VciError::InvalidDpop("typ"));
    }
    let key = PublicKey::from_jwk(jws.header().get("jwk").ok_or(VciError::InvalidDpop("jwk"))?)
        .map_err(|_| VciError::InvalidDpop("jwk"))?;
    jws.verify(&key, Algorithm::DEFAULT).map_err(|_| VciError::InvalidDpop("signature"))?;
    let claims = jws.claims()?;
    let text = |name| claims.get(name).and_then(Value::as_str);
    if text("htm") != Some(check.method) || text("htu") != Some(check.uri) {
        return Err(VciError::InvalidDpop("htm or htu"));
    }
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or(VciError::InvalidDpop("iat"))?;
    if iat > check.now + check.leeway || iat < check.now - check.max_age {
        return Err(VciError::InvalidDpop("iat"));
    }
    if let Some(token) = check.access_token
        && text("ath") != Some(b64(sha256(token.as_bytes())).as_str())
    {
        return Err(VciError::InvalidDpop("ath"));
    }
    if check.nonce.is_some() && text("nonce") != check.nonce {
        return Err(VciError::InvalidDpop("nonce"));
    }
    let jti = text("jti").filter(|j| !j.is_empty()).ok_or(VciError::InvalidDpop("jti"))?;
    Ok(Dpop { thumbprint: key.thumbprint(), jti: jti.into() })
}

/// A DPoP proof the client makes.
pub fn dpop(
    key: &SigningKey,
    method: &str,
    uri: &str,
    iat: i64,
    jti: &str,
    access_token: Option<&str>,
    nonce: Option<&str>,
) -> String {
    let mut header = Map::new();
    header.insert("typ".into(), "dpop+jwt".into());
    header.insert("jwk".into(), key.public_key().to_jwk());
    let mut claims = json!({"htm": method, "htu": uri, "iat": iat, "jti": jti});
    if let Some(t) = access_token {
        claims["ath"] = b64(sha256(t.as_bytes())).into();
    }
    if let Some(n) = nonce {
        claims["nonce"] = n.into();
    }
    jose::sign(key, header, &claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let request = TokenRequest::AuthorizationCode {
            code: "c-secret".into(),
            code_verifier: "v-secret".into(),
            redirect_uri: "https://wallet.example/cb".into(),
            client_id: None,
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("wallet.example") && !shown.contains("secret"), "{shown}");
    }

    #[test]
    fn offers() {
        let offer = Offer {
            credential_issuer: "https://kernoid.example".into(),
            configuration_ids: vec!["membership".into()],
            pre_authorized: Some(("code-1".into(), Some(TxCode { numeric: true, length: Some(6), description: None }))),
            authorization_code: None,
        };
        assert_eq!(Offer::from_json(&offer.to_json()).unwrap(), offer);
        assert!(offer.uri().starts_with("openid-credential-offer://?credential_offer=%7B"));
        assert!(
            Offer::from_json(&json!({"credential_issuer": "http://x", "credential_configuration_ids": ["a"]})).is_err()
        );
        assert_eq!(
            metadata_url("https://kernoid.example/t/1").unwrap(),
            "https://kernoid.example/.well-known/openid-credential-issuer/t/1"
        );
    }

    #[test]
    fn proofs_and_requests() {
        let holder = SigningKey::generate(Algorithm::Es256).unwrap();
        let jwt = proof(&holder, "https://kernoid.example", "n1", 1000, None);
        let check = ProofCheck {
            issuer: "https://kernoid.example",
            now: 1005,
            max_age: 300,
            leeway: 30,
            algorithms: Algorithm::DEFAULT,
        };
        let (nonce, key) = check_proof(&jwt, &check).unwrap();
        assert_eq!((nonce.as_str(), key), ("n1", holder.public_key()));
        assert!(check_proof(&jwt, &ProofCheck { issuer: "https://other", ..check.clone() }).is_err());
        assert!(check_proof(&jwt, &ProofCheck { now: 99_999, ..check.clone() }).is_err());
        let body = json!({"credential_configuration_id": "membership", "proofs": {"jwt": [jwt]}});
        let req = read_credential_request(&body, 1).unwrap();
        assert_eq!(req.proofs.len(), 1);
        for bad in [
            json!({"proofs": {"jwt": ["x"]}}),
            json!({"credential_configuration_id": "a", "credential_identifier": "b"}),
            json!({"credential_configuration_id": "a", "proof": {"proof_type": "jwt"}}),
            json!({"credential_configuration_id": "a", "proofs": {"jwt": ["x", "y"]}}),
            json!({"credential_configuration_id": "a", "proofs": {"attestation": ["x"]}}),
        ] {
            assert!(read_credential_request(&bad, 1).is_err(), "{bad}");
        }
    }

    #[test]
    fn authorization_requests() {
        use std::collections::BTreeMap;
        let verifier = kernoid_crypt::pkce::verifier().unwrap();
        let request = AuthorizationRequest {
            client_id: "wallet".into(),
            redirect_uri: "https://wallet.example/cb".into(),
            code_challenge: kernoid_crypt::pkce::challenge(&verifier),
            state: Some("s".into()),
            scopes: vec!["member".into()],
            configuration_ids: vec!["member_sd_jwt".into()],
            issuer_state: None,
        };
        let form: BTreeMap<String, String> =
            crate::openid4vp::form_decode(&authorization_request_form(&request)).unwrap().into_iter().collect();
        assert_eq!(read_authorization_request(&form).unwrap(), request);
        let refuse = |name: &str, value: Option<&str>| {
            let mut f = form.clone();
            match value {
                Some(v) => f.insert(name.into(), v.into()),
                None => f.remove(name),
            };
            assert!(read_authorization_request(&f).is_err(), "{name}={value:?}");
        };
        refuse("code_challenge_method", Some("plain"));
        refuse("code_challenge_method", None);
        refuse("code_challenge", Some("short"));
        refuse("response_type", Some("token"));
        refuse("redirect_uri", Some("javascript:alert(1)"));
        refuse("redirect_uri", Some("http://wallet.example/cb"));
        refuse("redirect_uri", Some("https://wallet.example/cb#x"));
        refuse("request_uri", Some("urn:x"));
        refuse("authorization_details", Some("[{\"type\":\"other\"}]"));
        let mut bare = form.clone();
        bare.remove("scope");
        bare.remove("authorization_details");
        assert!(read_authorization_request(&bare).is_err());
        assert!(redirect_allowed("eu.europa.ec.eudi.wallet:/authorization"));
        for bad in [
            "data:text/html,x",
            "https://wallet.example@evil.example/cb",
            "http://127.0.0.1:80@evil.example/cb",
            "http://[::1]@evil.example/cb",
            "https://wallet.example\\@evil.example/cb",
            "org.example.wallet://user@host/cb",
            "org.example.wallet:/cb\n",
        ] {
            assert!(!redirect_allowed(bad), "{bad}");
        }

        let mut token: BTreeMap<String, String> = BTreeMap::new();
        token.insert("grant_type".into(), AUTHORIZATION_CODE.into());
        token.insert("code".into(), "c".into());
        token.insert("redirect_uri".into(), request.redirect_uri.clone());
        token.insert("code_verifier".into(), verifier.clone());
        assert_eq!(
            read_token_grant(&token).unwrap(),
            TokenRequest::AuthorizationCode {
                code: "c".into(),
                code_verifier: verifier,
                redirect_uri: request.redirect_uri.clone(),
                client_id: None
            }
        );
        token.insert("code_verifier".into(), "too-short".into());
        assert!(read_token_grant(&token).is_err());
        token.insert("grant_type".into(), "password".into());
        assert!(read_token_grant(&token).is_err());
    }

    #[test]
    fn dpop_proofs() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let p = dpop(&key, "POST", "https://kernoid.example/credential", 1000, "j1", Some("at"), Some("sn"));
        let check = DpopCheck {
            method: "POST",
            uri: "https://kernoid.example/credential",
            access_token: Some("at"),
            nonce: Some("sn"),
            now: 1001,
            max_age: 60,
            leeway: 5,
        };
        let d = check_dpop(&p, &check).unwrap();
        assert_eq!(d.thumbprint, key.public_key().thumbprint());
        for wrong in [
            DpopCheck { method: "GET", ..check.clone() },
            DpopCheck { uri: "https://kernoid.example/token", ..check.clone() },
            DpopCheck { access_token: Some("other"), ..check.clone() },
            DpopCheck { nonce: Some("old"), ..check.clone() },
            DpopCheck { now: 5000, ..check.clone() },
        ] {
            assert!(check_dpop(&p, &wrong).is_err());
        }
    }

    /// OpenID4VCI 1.0, 9: the deferred credential endpoint in the metadata only when offered, its request's
    /// `transaction_id`, the 202 answer with `interval`, and the errors of 9.3.
    #[test]
    fn deferred_issuance() {
        let m = issuer_metadata("https://i.example", &[], None, true);
        assert_eq!(m["deferred_credential_endpoint"], "https://i.example/deferred_credential");
        assert!(m.get("notification_endpoint").is_none());
        assert!(issuer_metadata("https://i.example", &[], None, false).get("deferred_credential_endpoint").is_none());
        assert_eq!(read_deferred_request(&json!({"transaction_id": "t1"})).unwrap(), "t1");
        for wrong in [
            json!({}),
            json!({"transaction_id": ""}),
            json!({"transaction_id": 7}),
            json!("t1"),
            json!({"transaction_id": "t1", "credential_response_encryption": {}}),
        ] {
            assert!(read_deferred_request(&wrong).is_err(), "{wrong}");
        }
        assert_eq!(deferred_response("t1", 60), json!({"transaction_id": "t1", "interval": 60}));
        assert_eq!(VciError::InvalidTransactionId.code(), "invalid_transaction_id");
        assert_eq!(VciError::Denied.code(), "credential_request_denied");
    }
}
