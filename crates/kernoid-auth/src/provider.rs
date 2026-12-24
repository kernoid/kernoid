// SPDX-License-Identifier: AGPL-3.0-or-later
//! The client of an OpenID provider (OpenID Connect Core 1.0, Discovery 1.0): what logging in with one needs – its
//! discovery document, the code exchange with PKCE, and tokens verified against its published keys. kernoid uses it
//! for the external providers of its tenants (`kernoid_passport::external`), other programs to log in with their kernoid
//! (`crate::relying`). JWS, JWKs and the registered claims through kernoid-crypt's `jose` (signatures by aws-lc-rs);
//! what OpenID Connect adds – audience and authorized party, nonce, subject – is checked here.

use kernoid_crypt::jose::{Algorithm, Jws, jwt};
use kernoid_http::{Client, Kind, Response, Status};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::outbound::{MAX_BODY, check_url};

/// Seconds of clock difference accepted when checking `exp` and `iat`.
const LEEWAY: i64 = 120;

#[derive(Debug, thiserror::Error)]
pub enum ExternalError {
    #[error("the identity provider cannot be reached: {0}")]
    Unreachable(String),
    #[error("the identity provider answered something unexpected: {0}")]
    Invalid(String),
    #[error("the identity provider refused: {0}")]
    Refused(String),
}

type Result<T> = std::result::Result<T, ExternalError>;

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// Where a login ends at the provider (OpenID Connect RP-Initiated Logout 1.0), if it says.
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    /// Where a resource server asks about a token (RFC 7662), if it says.
    #[serde(default)]
    pub introspection_endpoint: Option<String>,
    /// Where it says more about a person than in the ID token (OpenID Connect Core 1.0, 5.3), if it says.
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
}

/// Reads an answer of at most `MAX_BODY` bytes as JSON.
async fn json<T: serde::de::DeserializeOwned>(response: Response) -> Result<(Status, T)> {
    let status = response.status();
    let value = response.json(MAX_BODY).await.map_err(|error| match error.kind() {
        Kind::TooLarge => ExternalError::Invalid("the answer is too large".into()),
        Kind::Decode => ExternalError::Invalid(error.to_string()),
        _ => ExternalError::Unreachable(error.to_string()),
    })?;
    Ok((status, value))
}

fn endpoint(value: &str, allow_private: bool) -> Result<Url> {
    let url = Url::parse(value).map_err(|e| ExternalError::Invalid(format!("{value}: {e}")))?;
    check_url(&url, allow_private).map_err(ExternalError::Invalid)?;
    Ok(url)
}

/// The provider's discovery document; its `issuer` must be the one asked for (OpenID Connect Discovery 1.0, 4.3).
pub async fn discover(client: &Client, issuer: &str, allow_private: bool) -> Result<ProviderMetadata> {
    let url = endpoint(&format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')), allow_private)?;
    let response = client.get(url).send().await.map_err(|e| ExternalError::Unreachable(e.to_string()))?;
    let (status, metadata): (_, ProviderMetadata) = json(response).await?;
    if !status.is_success() {
        return Err(ExternalError::Invalid(format!("discovery answered {status}")));
    }
    if metadata.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(ExternalError::Invalid(format!("the provider calls itself {}", metadata.issuer)));
    }
    for url in [&metadata.authorization_endpoint, &metadata.token_endpoint, &metadata.jwks_uri] {
        endpoint(url, allow_private)?;
    }
    // Userinfo is checked where it is asked: without it, a login only lacks the name.
    for url in [&metadata.end_session_endpoint, &metadata.introspection_endpoint].into_iter().flatten() {
        endpoint(url, allow_private)?;
    }
    Ok(metadata)
}

/// The provider's signing keys.
pub async fn keys(client: &Client, metadata: &ProviderMetadata, allow_private: bool) -> Result<Vec<Value>> {
    let response = client
        .get(endpoint(&metadata.jwks_uri, allow_private)?)
        .send()
        .await
        .map_err(|e| ExternalError::Unreachable(e.to_string()))?;
    let (status, jwks): (_, Value) = json(response).await?;
    if !status.is_success() {
        return Err(ExternalError::Invalid(format!("the keys answered {status}")));
    }
    jwks["keys"].as_array().cloned().ok_or_else(|| ExternalError::Invalid("no keys".into()))
}

/// What the code exchange gives.
#[derive(Clone, Deserialize)]
pub struct TokenSet {
    pub id_token: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Seconds the access token lasts.
    #[serde(default)]
    pub expires_in: Option<u64>,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet").field("expires_in", &self.expires_in).finish_non_exhaustive()
    }
}

/// Exchanges an authorization code (with the PKCE verifier) at the provider's token endpoint; kernoid authenticates
/// with `client_secret_post`.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_code(
    client: &Client,
    metadata: &ProviderMetadata,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    client_id: &str,
    client_secret: Option<&str>,
    allow_private: bool,
) -> Result<TokenSet> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
        ("client_id", client_id),
    ];
    if let Some(secret) = client_secret {
        form.push(("client_secret", secret));
    }
    let response = client
        .post(endpoint(&metadata.token_endpoint, allow_private)?)
        .form(&form)
        .send()
        .await
        .map_err(|e| ExternalError::Unreachable(e.to_string()))?;
    let (status, body): (_, Value) = json(response).await?;
    if !status.is_success() {
        let error = body["error"].as_str().unwrap_or("unknown error");
        return Err(ExternalError::Refused(format!("{error} ({status})")));
    }
    serde_json::from_value(body).map_err(|e| ExternalError::Invalid(format!("no ID token: {e}")))
}

/// What the provider says about the person `subject` whose access token this is (OpenID Connect Core 1.0, 5.3) – an
/// answer about anyone else is refused (5.3.2).
pub async fn userinfo(
    client: &Client,
    metadata: &ProviderMetadata,
    access_token: &str,
    subject: &str,
    allow_private: bool,
) -> Result<Value> {
    let url = metadata
        .userinfo_endpoint
        .as_deref()
        .ok_or_else(|| ExternalError::Invalid("the provider has no userinfo endpoint".into()))?;
    let response = client
        .get(endpoint(url, allow_private)?)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| ExternalError::Unreachable(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(ExternalError::Refused(format!("userinfo answered {status}")));
    }
    let (_, claims): (_, Value) = json(response).await?;
    if claims["sub"].as_str() != Some(subject) {
        return Err(ExternalError::Invalid("userinfo is about someone else".into()));
    }
    Ok(claims)
}

/// Adds the name and the address to the claims of a verified ID token where `scopes` asked for them and the token does
/// not have them: with the code flow a provider may leave them to userinfo (OpenID Connect Core 1.0, 5.4), as kernoid
/// does. Who logged in is known without them: a provider that does not answer leaves them out and ends no login.
pub async fn add_profile(
    client: &Client,
    metadata: &ProviderMetadata,
    claims: &mut Value,
    access_token: Option<&str>,
    scopes: &[String],
    allow_private: bool,
) {
    let asked = |scope: &str| scopes.iter().any(|asked| asked == scope);
    let lacks = |claim: &str| claims[claim].is_null();
    let name = asked("profile") && lacks("name");
    let email = asked("email") && (lacks("email") || lacks("email_verified"));
    let (Some(token), Some(subject)) = (access_token, claims["sub"].as_str()) else { return };
    if !(name || email) || metadata.userinfo_endpoint.is_none() {
        return;
    }
    let said = match userinfo(client, metadata, token, subject, allow_private).await {
        Ok(said) => said,
        Err(error) => {
            tracing::warn!(%error, "a login without the person's name or address");
            return;
        }
    };
    if name && said["name"].is_string() {
        claims["name"] = said["name"].clone();
    }
    // The address and whether it was checked belong together: never the word about one address for another.
    if email && said["email"].is_string() && (claims["email"].is_null() || claims["email"] == said["email"]) {
        claims["email"] = said["email"].clone();
        claims["email_verified"] = said["email_verified"].clone();
    }
}

/// Asks the provider about a token (RFC 7662), as a confidential client: what it says of one that counts, `None` for
/// any other.
pub async fn introspect(
    client: &Client,
    metadata: &ProviderMetadata,
    token: &str,
    client_id: &str,
    client_secret: &str,
    allow_private: bool,
) -> Result<Option<Value>> {
    let url = metadata
        .introspection_endpoint
        .as_deref()
        .ok_or_else(|| ExternalError::Invalid("the provider answers no questions about tokens".into()))?;
    let response = client
        .post(endpoint(url, allow_private)?)
        .form(&[("token", token), ("client_id", client_id), ("client_secret", client_secret)])
        .send()
        .await
        .map_err(|e| ExternalError::Unreachable(e.to_string()))?;
    let (status, body): (_, Value) = json(response).await?;
    if !status.is_success() {
        let error = body["error"].as_str().unwrap_or("unknown error");
        return Err(ExternalError::Refused(format!("{error} ({status})")));
    }
    Ok((body["active"] == Value::Bool(true)).then_some(body))
}

/// What kernoid expects of an ID token.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    /// Seconds since the epoch.
    pub now: i64,
}

/// Verifies an ID token: the signature with one of `keys` (by `kid`, or any fitting key without one), then issuer,
/// audience, authorized party, expiry, issue time and nonce. Returns its claims.
pub fn verify_id_token(token: &str, keys: &[Value], expected: Expected<'_>) -> Result<Value> {
    let invalid = |why: &str| ExternalError::Invalid(format!("the ID token {why}"));
    let (_, claims) = verify_signature(token, keys).map_err(|why| invalid(&why))?;
    let Value::Object(object) = &claims else { return Err(invalid("has no JSON claims")) };
    if claims["iss"].as_str().map(|iss| iss.trim_end_matches('/')) != Some(expected.issuer.trim_end_matches('/')) {
        return Err(invalid("comes from another issuer"));
    }
    let checked = jwt::Expected {
        issuer: None,
        audience: Some(expected.client_id),
        now: expected.now,
        leeway: LEEWAY,
        require_expiry: true,
    };
    jwt::check(object, &checked).map_err(|why| match why {
        jwt::ClaimError::Audience => invalid("is for another client"),
        why => invalid(&why.to_string()),
    })?;
    if jwt::audiences(object).len() > 1 && claims["azp"].as_str() != Some(expected.client_id) {
        return Err(invalid("is for several clients, and kernoid is not the authorized party"));
    }
    if claims["nonce"].as_str() != Some(expected.nonce) {
        return Err(invalid("has another nonce"));
    }
    if claims["sub"].as_str().is_none_or(str::is_empty) {
        return Err(invalid("has no subject"));
    }
    Ok(claims)
}

/// The algorithms of ID and logout tokens: RSA (RS256/384/512, PS256) or EC (ES256 on P-256, ES384 on P-384).
const ALGORITHMS: &[Algorithm] = Algorithm::OPENID;

/// The header and claims of a JWS whose signature one of `keys` verifies – by `kid`, or any fitting key without one;
/// why not, else. It checks nothing of the claims.
pub fn verify_signature(token: &str, keys: &[Value]) -> std::result::Result<(Value, Value), String> {
    let jws = Jws::decode(token).map_err(|why| format!("is not a JWS kernoid takes ({why})"))?;
    if jws.verify_with_set(keys, ALGORITHMS).is_err() {
        return Err(format!("has no valid signature ({})", jws.algorithm().name()));
    }
    let claims = jws.claims().map_err(|_| "has no JSON claims".to_owned())?;
    Ok((Value::Object(jws.header().clone()), Value::Object(claims)))
}

/// Whether a JWS names a key `keys` does not have – then the provider may have a new one.
pub fn names_unknown_key(token: &str, keys: &[Value]) -> bool {
    let Ok(head) = Jws::header_of(token) else { return false };
    head.get("kid").and_then(Value::as_str).is_some_and(|kid| !keys.iter().any(|key| key["kid"].as_str() == Some(kid)))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        rand::SystemRandom,
        rsa::{KeyPair as RsaKeyPair, KeySize},
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256},
    };
    use kernoid_codec::base64::URL_SAFE_NO_PAD;
    use serde_json::json;

    use super::*;

    fn token(header: &Value, claims: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
        );
        let signature = sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn claims(now: i64) -> Value {
        json!({ "iss": "https://idp.example", "aud": "kernoid", "sub": "user-1", "exp": now + 300, "iat": now, "nonce": "n1" })
    }

    fn expected(now: i64) -> Expected<'static> {
        Expected { issuer: "https://idp.example/", client_id: "kernoid", nonce: "n1", now }
    }

    #[test]
    fn rs256_and_es256_tokens_verify() {
        let now = 1_800_000_000;
        let rsa = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = rsa.public_key();
        let rsa_jwk = json!({ "kty": "RSA", "kid": "r1",
            "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()) });
        let signed = token(&json!({ "alg": "RS256", "kid": "r1" }), &claims(now), |input| {
            let mut signature = vec![0; rsa.public_modulus_len()];
            rsa.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input, &mut signature).unwrap();
            signature
        });
        assert_eq!(verify_id_token(&signed, std::slice::from_ref(&rsa_jwk), expected(now)).unwrap()["sub"], "user-1");

        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let ec = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let point = ec.public_key().as_ref();
        let ec_jwk = json!({ "kty": "EC", "crv": "P-256", "kid": "e1",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..65]) });
        let signed = token(&json!({ "alg": "ES256", "kid": "e1" }), &claims(now), |input| {
            ec.sign(&SystemRandom::new(), input).unwrap().as_ref().to_vec()
        });
        assert!(verify_id_token(&signed, &[rsa_jwk.clone(), ec_jwk], expected(now)).is_ok());

        // Wrong key, other audience, expired, other nonce, alg none.
        let wrong = json!({ "kty": "RSA", "kid": "e1", "n": "AQAB", "e": "AQAB" });
        assert!(verify_id_token(&signed, &[wrong], expected(now)).is_err());
        assert!(verify_id_token(&signed, std::slice::from_ref(&rsa_jwk), expected(now)).is_err());
        let rs = |claims: &Value| {
            token(&json!({ "alg": "RS256", "kid": "r1" }), claims, |input| {
                let mut signature = vec![0; rsa.public_modulus_len()];
                rsa.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input, &mut signature).unwrap();
                signature
            })
        };
        for (field, value) in
            [("aud", json!("other")), ("exp", json!(now - 600)), ("nonce", json!("n2")), ("iss", json!("https://evil"))]
        {
            let mut changed = claims(now);
            changed[field] = value;
            assert!(verify_id_token(&rs(&changed), std::slice::from_ref(&rsa_jwk), expected(now)).is_err(), "{field}");
        }
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims(now)).unwrap())
        );
        assert!(verify_id_token(&unsigned, &[rsa_jwk], expected(now)).is_err());
    }
}
