// SPDX-License-Identifier: MIT
//! OpenID for Verifiable Presentations 1.0 (KPR 0022, 5): the verifier's signed request object and its reading of
//! the response, the wallet's checks of a request and its encrypted response – messages and checks without I/O.

use std::collections::BTreeMap;

use kernoid_codec::percent::{self, form};
use serde_json::{Map, Value, json};

use crate::{
    dcql::{self, DcqlError, Presented, Query},
    sdjwt::Binding,
    status::Reference,
    trust::{Anchors, TrustError, check_chain, check_client_id},
    vc::{self, IssuerKeys, VcError},
};
use kernoid_crypt::jose::{self, AgreementKey, Algorithm, Encryption, JoseError, Jws, PublicKey, SigningKey};

/// The `typ` of a request object.
pub const REQUEST_TYP: &str = "oauth-authz-req+jwt";
/// The audience of a request object for wallets found without metadata.
pub const SELF_ISSUED: &str = "https://self-issued.me/v2";

/// Why a request or a response is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VpError {
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
    #[error("trust: {0}")]
    Trust(#[from] TrustError),
    #[error("DCQL: {0}")]
    Dcql(#[from] DcqlError),
    #[error("credential {0}: {1}")]
    Credential(String, VcError),
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// The wallet answered with an error.
    #[error("the wallet answered {0}")]
    Wallet(String),
    /// A format kernoid does not read (yet).
    #[error("format not supported: {0}")]
    Format(String),
    #[error("mdoc {0}: {1}")]
    Mdoc(String, String),
}

type Result<T> = std::result::Result<T, VpError>;

/// A `vp_token`: per credential query id, the presentations.
pub type VpToken = BTreeMap<String, Vec<Value>>;

/// How the wallet sends the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseMode {
    DirectPost,
    DirectPostJwt,
    DcApi,
    DcApiJwt,
}

impl ResponseMode {
    /// The `response_mode` value.
    pub fn name(self) -> &'static str {
        match self {
            Self::DirectPost => "direct_post",
            Self::DirectPostJwt => "direct_post.jwt",
            Self::DcApi => "dc_api",
            Self::DcApiJwt => "dc_api.jwt",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [Self::DirectPost, Self::DirectPostJwt, Self::DcApi, Self::DcApiJwt].into_iter().find(|m| m.name() == name)
    }

    /// Whether the response is encrypted.
    pub fn encrypted(self) -> bool {
        matches!(self, Self::DirectPostJwt | Self::DcApiJwt)
    }
}

/// What the verifier puts into a request.
#[derive(Debug, Clone)]
pub struct Request {
    pub client_id: String,
    pub response_mode: ResponseMode,
    /// Where the wallet posts the response; `None` over the Digital Credentials API.
    pub response_uri: Option<String>,
    pub nonce: String,
    pub state: Option<String>,
    pub dcql_query: Value,
    /// The key the response is encrypted to, with its `kid`.
    pub encryption_key: Option<(PublicKey, String)>,
    pub encryption_values: Vec<Encryption>,
    pub vp_formats_supported: Value,
    /// `verifier_info` entries (registration certificates and the like), sent as given.
    pub verifier_info: Vec<Value>,
    /// The wallet's nonce, when it posted to the `request_uri`.
    pub wallet_nonce: Option<String>,
    /// Over the Digital Credentials API, signed: the origins the request may come from.
    pub expected_origins: Vec<String>,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
}

/// The `vp_formats_supported` of kernoid as verifier: SD-JWT VC and mdoc with ES256/384/512 and EdDSA.
pub fn formats_supported() -> Value {
    json!({
        "dc+sd-jwt": {"sd-jwt_alg_values": ["ES256", "ES384", "ES512", "EdDSA"], "kb-jwt_alg_values": ["ES256", "ES384", "ES512", "EdDSA"]},
        "mso_mdoc": {"issuerauth_alg_values": [-7, -35, -36, -8, -9], "deviceauth_alg_values": [-7, -35, -36, -8, -9]}
    })
}

impl Request {
    /// The claims of the request object.
    pub fn claims(&self) -> Value {
        let mut c = json!({
            "response_type": "vp_token",
            "client_id": self.client_id,
            "response_mode": self.response_mode.name(),
            "nonce": self.nonce,
            "dcql_query": self.dcql_query,
            "aud": self.aud,
            "iat": self.iat,
            "exp": self.exp,
        });
        let mut metadata = json!({"vp_formats_supported": self.vp_formats_supported});
        if let Some((key, kid)) = &self.encryption_key {
            let mut jwk = key.to_jwk();
            jwk["kid"] = kid.clone().into();
            jwk["use"] = "enc".into();
            jwk["alg"] = "ECDH-ES".into();
            metadata["jwks"] = json!({"keys": [jwk]});
            metadata["encrypted_response_enc_values_supported"] =
                self.encryption_values.iter().map(|e| e.name()).collect::<Vec<_>>().into();
        }
        c["client_metadata"] = metadata;
        if let Some(uri) = &self.response_uri {
            c["response_uri"] = uri.clone().into();
        }
        if let Some(state) = &self.state {
            c["state"] = state.clone().into();
        }
        if !self.verifier_info.is_empty() {
            c["verifier_info"] = self.verifier_info.clone().into();
        }
        if let Some(n) = &self.wallet_nonce {
            c["wallet_nonce"] = n.clone().into();
        }
        if !self.expected_origins.is_empty() {
            c["expected_origins"] = self.expected_origins.clone().into();
        }
        c
    }

    /// The signed request object, with the access certificate's chain (DER, leaf first, no anchor) as `x5c`.
    pub fn sign(&self, key: &SigningKey, x5c: &[Vec<u8>]) -> String {
        let mut header = Map::new();
        header.insert("typ".into(), REQUEST_TYP.into());
        let list: Vec<Value> = x5c.iter().map(|c| kernoid_codec::base64::STANDARD.encode(c).into()).collect();
        if !list.is_empty() {
            header.insert("x5c".into(), list.into());
        }
        jose::sign(key, header, &self.claims())
    }
}

/// application/x-www-form-urlencoded, as `URLSearchParams` writes it.
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    form::encode(pairs.iter().copied())
}

/// Reads application/x-www-form-urlencoded; a name given twice is refused.
pub fn form_decode(body: &str) -> Result<BTreeMap<String, String>> {
    let dec = |s: &str| -> Result<String> {
        form::decode_component_strict(s).map_err(|error| match error {
            percent::Error::Escape(_) => VpError::Malformed("percent-encoding"),
            percent::Error::NotUtf8 => VpError::Malformed("not UTF-8"),
        })
    };
    let mut map = BTreeMap::new();
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if map.insert(dec(k)?, dec(v)?).is_some() {
            return Err(VpError::Malformed("a parameter twice"));
        }
    }
    Ok(map)
}

/// The URI that starts a presentation by reference – a link on the same device or a QR code across devices:
/// `<scheme>?client_id=…&request_uri=…&request_uri_method=post`.
pub fn authorization_uri(scheme: &str, client_id: &str, request_uri: &str) -> String {
    format!(
        "{scheme}?{}",
        form_encode(&[("client_id", client_id), ("request_uri", request_uri), ("request_uri_method", "post")])
    )
}

/// A response as the verifier received it.
#[derive(Debug, Clone)]
pub struct Response {
    /// Per credential query id, the presentations as sent: strings (SD-JWT VC, base64url mdoc) or objects.
    pub vp_token: BTreeMap<String, Vec<Value>>,
    pub state: Option<String>,
    /// The thumbprint of the key the response was encrypted to – part of an mdoc's session transcript.
    pub encryption_thumbprint: Option<Vec<u8>>,
}

fn read_payload(payload: &Map<String, Value>) -> Result<(VpToken, Option<String>)> {
    if let Some(error) = payload.get("error").and_then(Value::as_str) {
        return Err(VpError::Wallet(error.into()));
    }
    let token = payload.get("vp_token").and_then(Value::as_object).ok_or(VpError::Malformed("vp_token"))?;
    let mut out = BTreeMap::new();
    for (id, list) in token {
        let list = list.as_array().filter(|l| !l.is_empty()).ok_or(VpError::Malformed("vp_token entry"))?;
        out.insert(id.clone(), list.clone());
    }
    let state = payload.get("state").and_then(Value::as_str).map(String::from);
    Ok((out, state))
}

/// Reads a response posted to `response_uri` (form parameters) or handed over by the Digital Credentials API (its
/// `data` as JSON object) – encrypted when `key` is given, which then is required.
pub fn read_response(
    params: &Map<String, Value>,
    key: Option<(&AgreementKey, &str)>,
    allowed: &[Encryption],
) -> Result<Response> {
    if let Some(error) = params.get("error").and_then(Value::as_str) {
        return Err(VpError::Wallet(error.into()));
    }
    let (payload, thumbprint) = match key {
        Some((key, kid)) => {
            let jwe =
                params.get("response").and_then(Value::as_str).ok_or(VpError::Malformed("no encrypted response"))?;
            let decrypted = jose::decrypt(key, jwe, allowed)?;
            // The verifier's key has a `kid`, so the JWE must name it (OpenID4VP 1.0, 8.3).
            if decrypted.header.get("kid").and_then(Value::as_str) != Some(kid) {
                return Err(VpError::Malformed("the kid of the verifier's key"));
            }
            let payload: Map<String, Value> =
                serde_json::from_slice(&decrypted.plaintext).map_err(|_| VpError::Malformed("response payload"))?;
            (payload, Some(key.public_key().thumbprint()))
        }
        None => {
            let mut payload = params.clone();
            // In a form, vp_token is a JSON string.
            if let Some(Value::String(text)) = payload.get("vp_token") {
                let parsed: Value = serde_json::from_str(text).map_err(|_| VpError::Malformed("vp_token"))?;
                payload.insert("vp_token".into(), parsed);
            }
            (payload, None)
        }
    };
    let (vp_token, state) = read_payload(&payload)?;
    Ok(Response { vp_token, state, encryption_thumbprint: thumbprint })
}

/// How the verifier checks the presentations of a response.
pub struct Verification<'a> {
    pub query: &'a Query,
    /// The client identifier the KB-JWT's `aud` must name (or `origin:<origin>` over the Digital Credentials API).
    pub audience: &'a str,
    pub nonce: &'a str,
    pub now: i64,
    pub leeway: i64,
    /// How old a KB-JWT may be.
    pub max_age: i64,
    pub algorithms: &'a [Algorithm],
    /// The issuer keys accepted for a credential query and type – `None` refuses the type. mdocs take only
    /// [`IssuerKeys::X5c`].
    pub issuer_keys: &'a dyn Fn(&dcql::CredentialQuery, &str) -> Option<IssuerKeys<'a>>,
    /// The request's `response_uri` – part of an mdoc's session transcript (with the response's encryption key).
    pub response_uri: Option<&'a str>,
    /// Over the Digital Credentials API: the origin the browser named – the mdoc's session transcript is then
    /// that of the API.
    pub origin: Option<&'a str>,
}

impl std::fmt::Debug for Verification<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verification").field("audience", &self.audience).finish_non_exhaustive()
    }
}

/// One verified credential of a response.
#[derive(Debug, Clone)]
pub struct VerifiedCredential {
    pub query_id: String,
    pub format: String,
    pub credential_type: String,
    pub issuer: String,
    pub issuer_subject: Option<String>,
    /// Only the claims the query asked for.
    pub claims: Value,
    /// To be checked by the caller before the result is used (KPR 0022, 7).
    pub status: Option<Reference>,
}

/// Verifies every presentation of a response and checks it against the query; any failure refuses the whole
/// response (KPR 0022, 5.5). Status lists are left to the caller, which fetches them.
pub fn verify_response(response: &Response, v: &Verification<'_>) -> Result<Vec<VerifiedCredential>> {
    let mut presented: BTreeMap<String, Vec<Presented>> = BTreeMap::new();
    let mut details = Vec::new();
    for (id, list) in &response.vp_token {
        let query =
            v.query.credential(id).ok_or(VpError::Dcql(DcqlError::Unsatisfied(format!("{id} was not asked for"))))?;
        for item in list {
            match query.format.as_str() {
                vc::FORMAT => {
                    let text = item.as_str().ok_or(VpError::Malformed("an SD-JWT VC is a string"))?;
                    // The type is read before the signature to find the keys; it is checked again by `vc::verify`.
                    let unverified =
                        crate::sdjwt::SdJwt::parse(text).map_err(|e| VpError::Credential(id.clone(), e.into()))?;
                    let vct = unverified
                        .issuer_jwt()
                        .claims()?
                        .get("vct")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .ok_or_else(|| VpError::Credential(id.clone(), VcError::Claim("vct")))?;
                    let keys = (v.issuer_keys)(query, &vct)
                        .ok_or_else(|| VpError::Credential(id.clone(), VcError::IssuerKey))?;
                    let binding = Binding {
                        audience: v.audience,
                        nonce: v.nonce,
                        now: v.now,
                        max_age: v.max_age,
                        leeway: v.leeway,
                        algorithms: v.algorithms,
                    };
                    let policy = vc::Policy {
                        algorithms: v.algorithms,
                        now: v.now,
                        leeway: v.leeway,
                        vct_values: &query.vct_values,
                        binding: query.require_cryptographic_holder_binding.then_some(binding),
                    };
                    let verified = vc::verify(text, keys, &policy).map_err(|e| VpError::Credential(id.clone(), e))?;
                    presented.entry(id.clone()).or_default().push(Presented {
                        format: vc::FORMAT.into(),
                        credential_type: verified.vct.clone(),
                        claims: Value::Object(verified.claims.clone()),
                        holder_bound: verified.key_binding.is_some(),
                    });
                    details.push((id.clone(), verified.vct, verified.iss, verified.issuer_subject, verified.status));
                }
                #[cfg(feature = "mdoc")]
                crate::mdoc::FORMAT => {
                    use crate::mdoc;
                    let text = item.as_str().ok_or(VpError::Malformed("an mdoc is a base64url string"))?;
                    let bytes = kernoid_crypt::jose::unb64(text)?;
                    let thumbprint = response.encryption_thumbprint.as_deref();
                    let transcript = match (v.origin, v.response_uri) {
                        (Some(origin), _) => mdoc::dc_api_transcript(origin, v.nonce, thumbprint),
                        (None, Some(uri)) => mdoc::openid4vp_transcript(v.audience, v.nonce, thumbprint, uri),
                        (None, None) => return Err(VpError::Malformed("an mdoc needs response_uri or origin")),
                    }
                    .map_err(|e| VpError::Mdoc(id.clone(), e.to_string()))?;
                    let anchors = |doctype: &str| match (v.issuer_keys)(query, doctype) {
                        Some(IssuerKeys::X5c(a)) => Some(a.clone()),
                        _ => None,
                    };
                    let documents =
                        mdoc::verify_device_response(&bytes, &transcript, &anchors, v.now, v.leeway, v.algorithms)
                            .map_err(|e| VpError::Mdoc(id.clone(), e.to_string()))?;
                    for d in documents {
                        presented.entry(id.clone()).or_default().push(Presented {
                            format: mdoc::FORMAT.into(),
                            credential_type: d.doctype.clone(),
                            claims: d.claims,
                            holder_bound: true,
                        });
                        details.push((
                            id.clone(),
                            d.doctype,
                            d.issuer_subject.clone(),
                            Some(d.issuer_subject),
                            d.status,
                        ));
                    }
                }
                other => return Err(VpError::Format(other.into())),
            }
        }
    }
    let kept = dcql::check_response(v.query, &presented)?;
    let mut out = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    for (id, credential_type, issuer, issuer_subject, status) in details {
        let n = index.entry(id.clone()).or_default();
        let claims = kept[&id][*n].clone();
        *n += 1;
        let format = v.query.credential(&id).map(|q| q.format.clone()).unwrap_or_default();
        out.push(VerifiedCredential { query_id: id, format, credential_type, issuer, issuer_subject, claims, status });
    }
    Ok(out)
}

/// A request as a wallet read and checked it.
#[derive(Debug, Clone)]
pub struct ReceivedRequest {
    pub client_id: String,
    pub response_mode: ResponseMode,
    pub response_uri: Option<String>,
    pub nonce: String,
    pub state: Option<String>,
    pub query: Query,
    /// The key to encrypt the response to, with its `kid`, and the `enc` values the verifier takes.
    pub encryption_key: Option<(PublicKey, Option<String>)>,
    pub encryption_values: Vec<Encryption>,
    pub verifier_info: Vec<Value>,
    /// The verifier's certificate, its subject.
    pub verifier: String,
    pub claims: Map<String, Value>,
}

/// Checks a signed request object as a wallet: `typ`, the client identifier against the `x5c` leaf (`x509_hash:` or
/// `x509_san_dns:`) chained to `anchors` (the access certificate authorities the wallet trusts), the signature, the
/// `client_id` of the URI, the wallet's nonce, `exp`, and the DCQL query.
pub fn read_request(
    jwt: &str,
    client_id: &str,
    anchors: &Anchors,
    wallet_nonce: Option<&str>,
    now: i64,
) -> Result<ReceivedRequest> {
    let jws = Jws::decode(jwt)?;
    if jws.typ() != Some(REQUEST_TYP) {
        return Err(VpError::Malformed("typ"));
    }
    let x5c = jws.x5c()?;
    let leaf = x5c.first().ok_or(VpError::Malformed("no x5c"))?;
    check_client_id(client_id, leaf)?;
    let trusted = check_chain(&x5c, anchors, kernoid_codec::time::Time::from_unix(now))?;
    jws.verify(&trusted.key, Algorithm::DEFAULT)?;
    let claims = jws.claims()?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str).map(String::from);
    if text("client_id").as_deref() != Some(client_id) {
        return Err(VpError::Malformed("client_id differs"));
    }
    if text("response_type").as_deref() != Some("vp_token") {
        return Err(VpError::Malformed("response_type"));
    }
    if let Some(n) = wallet_nonce
        && text("wallet_nonce").as_deref() != Some(n)
    {
        return Err(VpError::Malformed("wallet_nonce"));
    }
    if claims.get("exp").and_then(Value::as_i64).is_some_and(|exp| exp <= now) {
        return Err(VpError::Malformed("expired"));
    }
    let response_mode =
        text("response_mode").and_then(|m| ResponseMode::from_name(&m)).ok_or(VpError::Malformed("response_mode"))?;
    let nonce = text("nonce").filter(|n| !n.is_empty()).ok_or(VpError::Malformed("nonce"))?;
    let query = Query::parse(claims.get("dcql_query").ok_or(VpError::Malformed("dcql_query"))?)?;
    let metadata = claims.get("client_metadata").cloned().unwrap_or(Value::Null);
    let encryption_key = metadata
        .get("jwks")
        .and_then(|j| j.get("keys"))
        .and_then(Value::as_array)
        .and_then(|keys| keys.iter().find(|k| k.get("alg").and_then(Value::as_str) == Some("ECDH-ES")))
        .map(|jwk| {
            let mut public = jwk.clone();
            for m in ["kid", "use", "alg"] {
                public.as_object_mut().map(|o| o.remove(m));
            }
            PublicKey::from_jwk(&public).map(|k| (k, jwk.get("kid").and_then(Value::as_str).map(String::from)))
        })
        .transpose()?;
    if response_mode.encrypted() && encryption_key.is_none() {
        return Err(VpError::Malformed("an encrypted response mode without a key"));
    }
    let encryption_values = match metadata.get("encrypted_response_enc_values_supported").and_then(Value::as_array) {
        None => vec![Encryption::A128Gcm],
        Some(list) => list.iter().filter_map(|e| e.as_str().and_then(Encryption::from_name)).collect(),
    };
    let response_uri = text("response_uri");
    if matches!(response_mode, ResponseMode::DirectPost | ResponseMode::DirectPostJwt)
        && !response_uri.as_deref().is_some_and(crate::secure_url)
    {
        return Err(VpError::Malformed("response_uri"));
    }
    Ok(ReceivedRequest {
        client_id: client_id.into(),
        response_mode,
        response_uri,
        nonce,
        state: text("state"),
        query,
        encryption_key,
        encryption_values,
        verifier_info: claims.get("verifier_info").and_then(Value::as_array).cloned().unwrap_or_default(),
        verifier: trusted.subject(),
        claims,
    })
}

/// Checks a signed request handed over by the W3C Digital Credentials API (protocol `openid4vp-v1-signed`, OpenID4VP
/// 1.0, appendix A.3): as [`read_request`], the client identifier taken from the request object itself; the response
/// mode must be `dc_api` or `dc_api.jwt`, and `expected_origins` must name `origin` – the origin the browser gives
/// the wallet, never one the page claims.
pub fn read_dc_api_request(jwt: &str, origin: &str, anchors: &Anchors, now: i64) -> Result<ReceivedRequest> {
    let unverified = Jws::decode(jwt)?.claims()?;
    let client_id = unverified.get("client_id").and_then(Value::as_str).ok_or(VpError::Malformed("client_id"))?;
    let request = read_request(jwt, client_id, anchors, None, now)?;
    if !matches!(request.response_mode, ResponseMode::DcApi | ResponseMode::DcApiJwt) {
        return Err(VpError::Malformed("response_mode"));
    }
    let origins = request.claims.get("expected_origins").and_then(Value::as_array);
    if !origins.is_some_and(|list| list.iter().any(|o| o.as_str() == Some(origin))) {
        return Err(VpError::Malformed("expected_origins"));
    }
    Ok(request)
}

/// The audience of a key binding over the Digital Credentials API: `origin:<origin>` (OpenID4VP 1.0, appendix A.4).
pub fn dc_api_audience(origin: &str) -> String {
    format!("origin:{origin}")
}

impl ReceivedRequest {
    /// The response over the Digital Credentials API: the `data` of the credential the wallet hands the platform
    /// (OpenID4VP 1.0, A.4) – `{"response": <JWE>}` with `dc_api.jwt`, else `{"vp_token": …}`; no `state`, which the
    /// API does not define (A.2).
    pub fn dc_api_data(&self, vp_token: &BTreeMap<String, Vec<Value>>) -> Result<Value> {
        let mut data = Map::new();
        for (name, value) in self.respond(vp_token)? {
            match name.as_str() {
                "response" => {
                    data.insert(name, value.into());
                }
                "vp_token" => {
                    data.insert(name, serde_json::from_str(&value).map_err(|_| VpError::Malformed("vp_token"))?);
                }
                _ => {}
            }
        }
        Ok(Value::Object(data))
    }

    /// The response's body as form parameters: `response=<JWE>` when encrypted, else `vp_token` and `state`.
    pub fn respond(&self, vp_token: &BTreeMap<String, Vec<Value>>) -> Result<Vec<(String, String)>> {
        let mut payload = json!({"vp_token": vp_token});
        if let Some(state) = &self.state {
            payload["state"] = state.clone().into();
        }
        if self.response_mode.encrypted() {
            let (key, kid) = self.encryption_key.as_ref().ok_or(VpError::Malformed("no key"))?;
            // A256GCM when the verifier takes it, as the high-assurance profile prefers.
            let enc = if self.encryption_values.contains(&Encryption::A256Gcm) {
                Encryption::A256Gcm
            } else {
                Encryption::A128Gcm
            };
            let mut header = Map::new();
            if let Some(kid) = kid {
                header.insert("kid".into(), kid.clone().into());
            }
            let jwe = jose::encrypt(key, enc, header, &serde_json::to_vec(&payload).expect("JSON serialises"))?;
            Ok(vec![("response".into(), jwe)])
        } else {
            let mut out = vec![("vp_token".into(), serde_json::to_string(vp_token).expect("JSON serialises"))];
            if let Some(state) = &self.state {
                out.push(("state".into(), state.clone()));
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        path,
        sdjwt::SdJwt,
        testing::TestCa,
        trust::x509_hash,
        vc::{Issue, issue},
    };
    use kernoid_crypt::jose::Curve;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn the_specifications_encrypted_response() {
        // OpenID4VP 1.0, 8.3: the example response and the key that decrypts it.
        let jwe = concat!(
            "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOEdDTSIsImtpZCI6ImFjIiwiZXBrIjp7Imt",
            "0eSI6IkVDIiwieCI6Im5ubVZwbTNWM2piaGNhZlFhUkJrU1ZOSGx3Wkh3dC05ck9wSnVmeVlJdWsiLCJ5I",
            "joicjRmakRxd0p5czlxVU9QLV9iM21SNVNaRy0tQ3dPMm1pYzVWU05UWU45ZyIsImNydiI6IlAtMjU2In1",
            "9..uAYcHRUSSn2X0WPX.yVzlGSYG4qbg0bq18JcUiDRw56yVnbKR8E7S7YlEtzT00RqE3Pw5oTpUG3hdLN",
            "4taHZ9gC1kwak8JOnJgQ.1wR024_3-qtAlx1oFIUpQQ"
        );
        let d = jose::unb64("Et-3ce0omz8_TuZ96Df9lp0GAaaDoUnDe6X-CRO7Aww").unwrap();
        let key = AgreementKey::from_scalar(Curve::P256, &d).unwrap();
        let mut params = Map::new();
        params.insert("response".into(), jwe.into());
        let response = read_response(&params, Some((&key, "ac")), &[Encryption::A128Gcm]).unwrap();
        assert_eq!(response.vp_token["example_credential_id"], vec![json!("eyJhb...YMetA")]);
        assert!(read_response(&params, Some((&key, "other")), &[Encryption::A128Gcm]).is_err());
    }

    #[test]
    fn form_round_trip() {
        let body = form_encode(&[("a b", "x&y=z~ä"), ("c", "")]);
        let map = form_decode(&body).unwrap();
        assert_eq!(map["a b"], "x&y=z~ä");
        assert!(form_decode("a=1&a=2").is_err());
        assert!(form_decode("a=%zz").is_err());
    }

    #[test]
    fn a_whole_presentation() {
        // The verifier's access certificate, the issuer's certificate, the holder's key.
        let access_ca = TestCa::new("Access CA");
        let verifier_key = SigningKey::generate(Algorithm::Es256).unwrap();
        let verifier_cert = access_ca.issue("Verifier", &verifier_key.public_key(), &["verifier.example"]);
        let issuer_ca = TestCa::new("Issuer CA");
        let issuer_key = SigningKey::generate(Algorithm::Es256).unwrap();
        let issuer_cert = issuer_ca.issue("Issuer", &issuer_key.public_key(), &[]);
        let holder = SigningKey::generate(Algorithm::Es256).unwrap();
        let credential = issue(
            &issuer_key,
            Issue {
                iss: "https://issuer.example",
                vct: "urn:example:membership",
                iat: NOW - 100,
                exp: Some(NOW + 10_000),
                holder: Some(&holder.public_key()),
                status: None,
                claims: json!({"member_of": "Example e.V.", "since": 2020}).as_object().unwrap().clone(),
                disclosable: vec![path!["member_of"], path!["since"]],
                x5c: vec![issuer_cert],
                kid: None,
                decoys: 1,
            },
        )
        .unwrap();

        // The verifier makes its request.
        let client_id = format!("x509_hash:{}", x509_hash(&verifier_cert));
        let transaction_key = AgreementKey::generate(Curve::P256).unwrap();
        let query = json!({"credentials": [{"id": "membership", "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:example:membership"]}, "claims": [{"path": ["member_of"]}]}]});
        let request = Request {
            client_id: client_id.clone(),
            response_mode: ResponseMode::DirectPostJwt,
            response_uri: Some("https://verifier.example/vp/response/t1".into()),
            nonce: "nonce-1".into(),
            state: Some("state-1".into()),
            dcql_query: query,
            encryption_key: Some((transaction_key.public_key(), "t1".into())),
            encryption_values: vec![Encryption::A128Gcm, Encryption::A256Gcm],
            vp_formats_supported: formats_supported(),
            verifier_info: vec![],
            wallet_nonce: Some("wn".into()),
            expected_origins: vec![],
            aud: SELF_ISSUED.into(),
            iat: NOW,
            exp: NOW + 300,
        };
        let jwt = request.sign(&verifier_key, std::slice::from_ref(&verifier_cert));

        // The wallet checks it, presents and encrypts.
        let wallet_anchors = Anchors::new(&[access_ca.certificate()]).unwrap();
        let received = read_request(&jwt, &client_id, &wallet_anchors, Some("wn"), NOW + 1).unwrap();
        assert_eq!(received.verifier, "CN=Verifier");
        assert!(read_request(&jwt, "x509_san_dns:evil.example", &wallet_anchors, Some("wn"), NOW).is_err());
        assert!(read_request(&jwt, &client_id, &wallet_anchors, Some("other"), NOW).is_err());
        assert!(
            read_request(&jwt, &client_id, &Anchors::new(&[issuer_ca.certificate()]).unwrap(), Some("wn"), NOW)
                .is_err()
        );
        let q = &received.query.credentials[0];
        let sd = SdJwt::parse(&credential).unwrap();
        let (claims, _) = sd.reconstruct().unwrap();
        let chosen = dcql::choose(&Value::Object(claims.clone()), q).unwrap();
        let reveal = dcql::paths_to_reveal(&Value::Object(claims), &chosen);
        let shown = sd.present(&reveal, Some((&holder, &received.client_id, &received.nonce, NOW + 2))).unwrap();
        let mut token = BTreeMap::new();
        token.insert("membership".to_string(), vec![Value::String(shown)]);
        let body = received.respond(&token).unwrap();

        // The verifier reads and verifies it.
        let params: Map<String, Value> = body.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
        let response =
            read_response(&params, Some((&transaction_key, "t1")), &[Encryption::A128Gcm, Encryption::A256Gcm])
                .unwrap();
        assert_eq!(response.state.as_deref(), Some("state-1"));
        let issuer_anchors = Anchors::new(&[issuer_ca.certificate()]).unwrap();
        let keys = |_: &dcql::CredentialQuery, _: &str| Some(IssuerKeys::X5c(&issuer_anchors));
        let parsed = Query::parse(&request.dcql_query).unwrap();
        let v = Verification {
            query: &parsed,
            audience: &client_id,
            nonce: "nonce-1",
            now: NOW + 3,
            leeway: 30,
            max_age: 300,
            algorithms: Algorithm::DEFAULT,
            issuer_keys: &keys,
            response_uri: None,
            origin: None,
        };
        let out = verify_response(&response, &v).unwrap();
        assert_eq!(out[0].claims, json!({"member_of": "Example e.V."}));
        assert_eq!(out[0].issuer_subject.as_deref(), Some("CN=Issuer"));
        // A replay into another transaction (another nonce) is refused.
        let other = Verification { nonce: "nonce-2", ..v };
        assert!(verify_response(&response, &other).is_err());
        // Unencrypted where encryption is required: refused.
        assert!(read_response(&Map::new(), Some((&transaction_key, "t1")), &[Encryption::A128Gcm]).is_err());
        let mut error = Map::new();
        error.insert("error".into(), "access_denied".into());
        assert_eq!(read_response(&error, None, &[]).unwrap_err(), VpError::Wallet("access_denied".into()));
    }
}
