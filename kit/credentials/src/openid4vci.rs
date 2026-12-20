// SPDX-License-Identifier: MIT
//! OpenID for Verifiable Credential Issuance 1.0 (KPR 0022, 10): credential offers, issuer metadata, proofs of
//! possession, credential requests and responses, the token request of the pre-authorized code flow – and DPoP
//! proofs (RFC 9449), which the high-assurance profile requires of issuance.

use serde_json::{Map, Value, json};

use crate::{
    jose::{self, Algorithm, JoseError, Jws, PublicKey, SigningKey, b64, sha256},
    openid4vp::form_encode,
};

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub credential_issuer: String,
    pub configuration_ids: Vec<String>,
    /// The pre-authorized code and its transaction code.
    pub pre_authorized: Option<(String, Option<TxCode>)>,
    /// The authorization code flow, with the issuer's state.
    pub authorization_code: Option<Option<String>>,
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
        let issuer = value.get("credential_issuer").and_then(Value::as_str).filter(|i| i.starts_with("https://"));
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
pub fn issuer_metadata(issuer: &str, configurations: &[Configuration], batch_size: Option<u32>) -> Value {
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
        "notification_endpoint": format!("{issuer}/notification"),
        "credential_configurations_supported": configs,
    });
    if let Some(size) = batch_size.filter(|s| *s >= 2) {
        m["batch_credential_issuance"] = json!({"batch_size": size});
    }
    m
}

/// The URL of the issuer metadata of `issuer`.
pub fn metadata_url(issuer: &str) -> Option<String> {
    let rest = issuer.strip_prefix("https://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = path.trim_end_matches('/');
    Some(if path.is_empty() {
        format!("https://{host}/.well-known/openid-credential-issuer")
    } else {
        format!("https://{host}/.well-known/openid-credential-issuer/{path}")
    })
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

/// The token request of the pre-authorized code flow: the code and the transaction code, if any.
pub fn read_token_request(form: &std::collections::BTreeMap<String, String>) -> Result<(String, Option<String>)> {
    if form.get("grant_type").map(String::as_str) != Some(PRE_AUTHORIZED) {
        return Err(VciError::InvalidRequest("grant_type"));
    }
    let code = form.get("pre-authorized_code").ok_or(VciError::InvalidRequest("pre-authorized_code"))?;
    Ok((code.clone(), form.get("tx_code").cloned()))
}

/// A DPoP proof (RFC 9449) as checked: the key's thumbprint and the `jti` for the caller's replay check.
#[derive(Debug, Clone)]
pub struct Dpop {
    pub thumbprint: Vec<u8>,
    pub jti: String,
}

/// What a DPoP proof must say.
#[derive(Debug, Clone)]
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
}
