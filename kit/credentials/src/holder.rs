// SPDX-License-Identifier: MIT
//! The holder (KPR 0022, 11): credentials an app keeps, which of them answer a request, and the response with only
//! what was asked for – pure functions; where credentials are stored and how requests arrive is the app's.
//!
//! An app holds attestations whose issuers accept a wallet that is not certified; it never holds person
//! identification data (KPR 0022, 11.1). Each credential has a key of its own.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    dcql::{self, CredentialQuery},
    jose::SigningKey,
    openid4vp::{ReceivedRequest, VpError, VpToken},
    sdjwt::{SdJwt, SdJwtError},
    vc,
};

/// A credential as an app keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Held {
    /// The app's id for it.
    pub id: String,
    /// `dc+sd-jwt` (mdoc: OPEN until kernoid reads CBOR in the kit).
    pub format: String,
    /// The credential as issued.
    pub credential: String,
    /// `vct`.
    pub credential_type: String,
    pub issuer: String,
    /// All claims, for display and matching.
    pub claims: Value,
    /// The holder key's PKCS #8 – secret; the app keeps it in its sealed store or the system's key store.
    pub key: Vec<u8>,
    /// Display metadata of the issuer, as given.
    pub display: Value,
}

impl Held {
    /// Reads an SD-JWT VC the app received, without checking the issuer (the app trusts the issuer it asked).
    pub fn from_sd_jwt_vc(id: &str, credential: &str, key: &SigningKey, display: Value) -> Result<Self, SdJwtError> {
        let sd = SdJwt::parse(credential)?;
        let (claims, _) = sd.reconstruct()?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
        let bound = claims.get("cnf").and_then(|c| c.get("jwk")).map(crate::jose::PublicKey::from_jwk);
        if !matches!(bound, Some(Ok(k)) if k == key.public_key()) {
            return Err(SdJwtError::KeyBinding("the credential is not bound to this key"));
        }
        Ok(Self {
            id: id.into(),
            format: vc::FORMAT.into(),
            credential: credential.into(),
            credential_type: text("vct"),
            issuer: text("iss"),
            claims: Value::Object(claims),
            key: key.to_pkcs8().to_vec(),
            display,
        })
    }

    /// Whether it is the kind `query` asks for and holds the claims of one of its claim sets.
    pub fn answers(&self, query: &CredentialQuery) -> bool {
        query.format == self.format
            && (query.vct_values.is_empty() || query.vct_values.contains(&self.credential_type))
            && dcql::choose(&self.claims, query).is_some()
    }
}

/// For each credential query of a request, the held credentials that answer it.
pub fn candidates<'a>(request: &ReceivedRequest, held: &'a [Held]) -> BTreeMap<String, Vec<&'a Held>> {
    request.query.credentials.iter().map(|q| (q.id.clone(), held.iter().filter(|h| h.answers(q)).collect())).collect()
}

/// The claims a presentation of `held` for `query` would show – for the app to show the person before they agree.
pub fn would_show(held: &Held, query: &CredentialQuery) -> Value {
    dcql::choose(&held.claims, query).map(|chosen| dcql::restrict(&held.claims, &chosen)).unwrap_or(Value::Null)
}

/// The `vp_token` for the credentials the person chose (credential query id → held credential): only the claims
/// asked for, each with a KB-JWT over the request's nonce and client identifier.
pub fn present(request: &ReceivedRequest, chosen: &BTreeMap<String, &Held>, now: i64) -> Result<VpToken, VpError> {
    let mut token = VpToken::new();
    for (id, held) in chosen {
        let query = request.query.credential(id).ok_or(VpError::Malformed("a credential that was not asked for"))?;
        if !held.answers(query) {
            return Err(VpError::Malformed("the credential does not answer the query"));
        }
        let key = SigningKey::from_pkcs8(&held.key)?;
        let sd = SdJwt::parse(&held.credential).map_err(|e| VpError::Credential(id.clone(), e.into()))?;
        let chosen_claims = dcql::choose(&held.claims, query).expect("answers");
        let reveal = dcql::paths_to_reveal(&held.claims, &chosen_claims);
        let shown = sd
            .present(&reveal, Some((&key, &request.client_id, &request.nonce, now)))
            .map_err(|e| VpError::Credential(id.clone(), e.into()))?;
        token.insert(id.clone(), vec![Value::String(shown)]);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        jose::{AgreementKey, Algorithm, Curve, Encryption},
        openid4vp::{self, Request, ResponseMode, Verification, read_request, read_response, verify_response},
        path,
        testing::TestCa,
        trust::{Anchors, x509_hash},
        vc::{Issue, IssuerKeys, issue},
    };
    use serde_json::{Map, json};

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn hold_match_present() {
        let issuer_ca = TestCa::new("Issuer CA");
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let issuer_cert = issuer_ca.issue("kernoid.example", &issuer.public_key(), &[]);
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let credential = issue(
            &issuer,
            Issue {
                iss: "https://kernoid.example",
                vct: "https://kernoid.example/credentials/membership",
                iat: NOW - 10,
                exp: None,
                holder: Some(&key.public_key()),
                status: None,
                claims: json!({"tenant": "Example e.V.", "roles": ["board"], "email": "ada@example.org"})
                    .as_object()
                    .unwrap()
                    .clone(),
                disclosable: vec![path!["tenant"], path!["roles"], path!["email"]],
                x5c: vec![issuer_cert],
                kid: None,
                decoys: 0,
            },
        )
        .unwrap();
        let held = Held::from_sd_jwt_vc("c1", &credential, &key, Value::Null).unwrap();
        assert!(
            Held::from_sd_jwt_vc("c1", &credential, &SigningKey::generate(Algorithm::Es256).unwrap(), Value::Null)
                .is_err()
        );
        let other = Held { id: "c2".into(), credential_type: "other".into(), ..held.clone() };

        let access_ca = TestCa::new("Access CA");
        let verifier = SigningKey::generate(Algorithm::Es256).unwrap();
        let cert = access_ca.issue("Shop", &verifier.public_key(), &[]);
        let client_id = format!("x509_hash:{}", x509_hash(&cert));
        let response_key = AgreementKey::generate(Curve::P256).unwrap();
        let request = Request {
            client_id: client_id.clone(),
            response_mode: ResponseMode::DirectPostJwt,
            response_uri: Some("https://shop.example/response".into()),
            nonce: "n".into(),
            state: None,
            dcql_query: json!({"credentials": [{"id": "m", "format": "dc+sd-jwt",
                "meta": {"vct_values": ["https://kernoid.example/credentials/membership"]},
                "claims": [{"path": ["tenant"]}]}]}),
            encryption_key: Some((response_key.public_key(), "k".into())),
            encryption_values: vec![Encryption::A256Gcm],
            vp_formats_supported: openid4vp::formats_supported(),
            verifier_info: vec![],
            wallet_nonce: None,
            expected_origins: vec![],
            aud: openid4vp::SELF_ISSUED.into(),
            iat: NOW,
            exp: NOW + 60,
        };
        let jwt = request.sign(&verifier, &[cert]);
        let received =
            read_request(&jwt, &client_id, &Anchors::new(&[access_ca.certificate()]).unwrap(), None, NOW).unwrap();

        let all = [held.clone(), other];
        let found = candidates(&received, &all);
        assert_eq!(found["m"].iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["c1"]);
        assert_eq!(would_show(&held, &received.query.credentials[0]), json!({"tenant": "Example e.V."}));
        let mut chosen = BTreeMap::new();
        chosen.insert("m".to_string(), &held);
        let token = present(&received, &chosen, NOW + 1).unwrap();
        let body = received.respond(&token).unwrap();
        let params: Map<String, Value> = body.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
        let response = read_response(&params, Some((&response_key, "k")), &[Encryption::A256Gcm]).unwrap();
        let anchors = Anchors::new(&[issuer_ca.certificate()]).unwrap();
        let keys = |_: &CredentialQuery, _: &str| Some(IssuerKeys::X5c(&anchors));
        let query = dcql::Query::parse(&request.dcql_query).unwrap();
        let out = verify_response(
            &response,
            &Verification {
                query: &query,
                audience: &client_id,
                nonce: "n",
                now: NOW + 2,
                leeway: 5,
                max_age: 60,
                algorithms: Algorithm::DEFAULT,
                issuer_keys: &keys,
            },
        )
        .unwrap();
        assert_eq!(out[0].claims, json!({"tenant": "Example e.V."}));
        // The e-mail address was never sent: not even its disclosure.
        assert!(!token["m"][0].as_str().unwrap().contains(&held.claims["email"].as_str().unwrap().replace('@', "")));
    }
}
