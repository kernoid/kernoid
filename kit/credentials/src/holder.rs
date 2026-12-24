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
    openid4vp::{ReceivedRequest, VpError, VpToken},
    sdjwt::{SdJwt, SdJwtError},
    vc,
};
use kernoid_crypt::jose::SigningKey;

/// A credential as an app keeps it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Held {
    /// The app's id for it.
    pub id: String,
    /// `dc+sd-jwt`, or `mso_mdoc` (feature `mdoc`).
    pub format: String,
    /// The credential as issued: the SD-JWT VC, or the mdoc's `IssuerSigned` in base64url.
    pub credential: String,
    /// `vct`, or the mdoc's `docType`.
    pub credential_type: String,
    pub issuer: String,
    /// All claims, for display and matching.
    pub claims: Value,
    /// The holder key's PKCS #8 – secret; the app keeps it in its sealed store or the system's key store.
    pub key: Vec<u8>,
    /// Display metadata of the issuer, as given.
    pub display: Value,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("id", &self.id)
            .field("format", &self.format)
            .field("credential_type", &self.credential_type)
            .field("issuer", &self.issuer)
            .field("display", &self.display)
            .finish_non_exhaustive()
    }
}

impl Held {
    /// Reads an SD-JWT VC the app received, without checking the issuer (the app trusts the issuer it asked).
    pub fn from_sd_jwt_vc(id: &str, credential: &str, key: &SigningKey, display: Value) -> Result<Self, SdJwtError> {
        let sd = SdJwt::parse(credential)?;
        let (claims, _) = sd.reconstruct()?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
        let bound = claims.get("cnf").and_then(|c| c.get("jwk")).map(kernoid_crypt::jose::PublicKey::from_jwk);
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

    /// Reads an mdoc's `IssuerSigned` (base64url) the app received; its device key must be `key`. The issuer is
    /// named by the subject of its certificate, unchecked (the app trusts the issuer it asked).
    #[cfg(feature = "mdoc")]
    pub fn from_mdoc(id: &str, credential: &str, key: &SigningKey, display: Value) -> Result<Self, VpError> {
        use kernoid_codec::cbor;
        let mdoc_error = |e: crate::mdoc::MdocError| VpError::Mdoc(id.into(), e.to_string());
        let bytes = kernoid_crypt::jose::unb64(credential)?;
        let value = cbor::decode_with(&bytes, &cbor::Options::ALL).map_err(|e| mdoc_error(e.into()))?;
        let read = crate::mdoc::IssuerSigned::read(&value).map_err(mdoc_error)?;
        if read.device_key != key.public_key() {
            return Err(VpError::Malformed("the mdoc is not bound to this key"));
        }
        let issuer = read
            .issuer_auth
            .x5chain
            .first()
            .and_then(|der| kernoid_codec::x509::Certificate::read(der).ok())
            .map(|c| c.subject().to_string())
            .unwrap_or_default();
        Ok(Self {
            id: id.into(),
            format: crate::mdoc::FORMAT.into(),
            credential: credential.into(),
            credential_type: read.doctype.clone(),
            issuer,
            claims: read.claims(),
            key: key.to_pkcs8().to_vec(),
            display,
        })
    }

    /// Whether it is the kind `query` asks for and holds the claims of one of its claim sets.
    pub fn answers(&self, query: &CredentialQuery) -> bool {
        let kind = if self.format == "mso_mdoc" {
            query.doctype_value.as_deref() == Some(self.credential_type.as_str())
        } else {
            query.vct_values.is_empty() || query.vct_values.contains(&self.credential_type)
        };
        query.format == self.format && kind && dcql::choose(&self.claims, query).is_some()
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
    present_to(request, chosen, now, None)
}

/// As [`present`], for a request of the Digital Credentials API from `origin` (read with
/// [`crate::openid4vp::read_dc_api_request`]): key bindings name `origin:<origin>`, mdocs sign the API's session
/// transcript.
pub fn present_over_dc_api(
    request: &ReceivedRequest,
    chosen: &BTreeMap<String, &Held>,
    now: i64,
    origin: &str,
) -> Result<VpToken, VpError> {
    present_to(request, chosen, now, Some(origin))
}

fn present_to(
    request: &ReceivedRequest,
    chosen: &BTreeMap<String, &Held>,
    now: i64,
    origin: Option<&str>,
) -> Result<VpToken, VpError> {
    let audience = origin.map(crate::openid4vp::dc_api_audience).unwrap_or_else(|| request.client_id.clone());
    let mut token = VpToken::new();
    for (id, held) in chosen {
        let query = request.query.credential(id).ok_or(VpError::Malformed("a credential that was not asked for"))?;
        if !held.answers(query) {
            return Err(VpError::Malformed("the credential does not answer the query"));
        }
        let key = SigningKey::from_pkcs8(&held.key)?;
        let chosen_claims = dcql::choose(&held.claims, query).expect("answers");
        let reveal = dcql::paths_to_reveal(&held.claims, &chosen_claims);
        #[cfg(feature = "mdoc")]
        if held.format == crate::mdoc::FORMAT {
            token.insert(id.clone(), vec![Value::String(present_mdoc(request, id, held, &key, &reveal, origin)?)]);
            continue;
        }
        let sd = SdJwt::parse(&held.credential).map_err(|e| VpError::Credential(id.clone(), e.into()))?;
        let shown = sd
            .present(&reveal, Some((&key, &audience, &request.nonce, now)))
            .map_err(|e| VpError::Credential(id.clone(), e.into()))?;
        token.insert(id.clone(), vec![Value::String(shown)]);
    }
    Ok(token)
}

/// An mdoc's `DeviceResponse` (base64url) with the elements of `reveal` (paths `[namespace, element]`), signed over
/// the request's session transcript (KPR 0022, 8.4).
#[cfg(feature = "mdoc")]
fn present_mdoc(
    request: &ReceivedRequest,
    id: &str,
    held: &Held,
    key: &SigningKey,
    reveal: &[crate::sdjwt::Path],
    origin: Option<&str>,
) -> Result<String, VpError> {
    use crate::{mdoc, sdjwt::Step};
    use kernoid_codec::cbor;
    let failed = |e: mdoc::MdocError| VpError::Mdoc(id.into(), e.to_string());
    let elements = reveal
        .iter()
        .map(|p| match p.as_slice() {
            [Step::Name(ns), Step::Name(element)] => Ok((ns.clone(), element.clone())),
            _ => Err(VpError::Malformed("an mdoc claim path is [namespace, element]")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let thumbprint =
        request.response_mode.encrypted().then(|| request.encryption_key.as_ref().map(|(k, _)| k.thumbprint()));
    let thumbprint = thumbprint.flatten();
    let transcript = match origin {
        Some(origin) => mdoc::dc_api_transcript(origin, &request.nonce, thumbprint.as_deref()),
        None => {
            let uri = request.response_uri.as_deref().ok_or(VpError::Malformed("no response_uri"))?;
            mdoc::openid4vp_transcript(&request.client_id, &request.nonce, thumbprint.as_deref(), uri)
        }
    }
    .map_err(failed)?;
    let bytes = kernoid_crypt::jose::unb64(&held.credential)?;
    let value = cbor::decode_with(&bytes, &cbor::Options::ALL).map_err(|e| failed(e.into()))?;
    let document =
        mdoc::IssuerSigned::read(&value).map_err(failed)?.present(&elements, key, &transcript).map_err(failed)?;
    Ok(kernoid_crypt::jose::b64(mdoc::device_response(vec![document]).map_err(failed)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        openid4vp::{self, Request, ResponseMode, Verification, read_request, read_response, verify_response},
        path,
        testing::TestCa,
        trust::{Anchors, x509_hash},
        vc::{Issue, IssuerKeys, issue},
    };
    use kernoid_crypt::jose::{AgreementKey, Algorithm, Curve, Encryption};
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
                response_uri: None,
                origin: None,
            },
        )
        .unwrap();
        assert_eq!(out[0].claims, json!({"tenant": "Example e.V."}));
        // The e-mail address was never sent: not even its disclosure.
        assert!(!token["m"][0].as_str().unwrap().contains(&held.claims["email"].as_str().unwrap().replace('@', "")));
    }

    /// The same round trip with an mdoc: the session transcript binds the device signature to this request and the
    /// key the response was encrypted to.
    #[cfg(feature = "mdoc")]
    #[test]
    fn hold_match_present_an_mdoc() {
        use crate::mdoc;
        use kernoid_codec::cbor::Value as Cbor;
        const NS: &str = "dev.kernoid.membership.1";
        let issuer_ca = TestCa::new("IACA");
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let issuer_cert = issuer_ca.issue("Document Signer", &issuer.public_key(), &[]);
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let issued = mdoc::issue(
            &issuer,
            mdoc::Issue {
                doctype: NS,
                namespaces: vec![(
                    NS.into(),
                    vec![
                        ("tenant".into(), Cbor::Text("Example e.V.".into())),
                        ("email".into(), Cbor::Text("ada@example.org".into())),
                    ],
                )],
                device_key: &key.public_key(),
                signed: NOW - 10,
                valid_from: NOW - 10,
                valid_until: NOW + 3600,
                x5chain: vec![issuer_cert],
                status: None,
                decoys: 1,
            },
        )
        .unwrap();
        let held = Held::from_mdoc("d1", &kernoid_crypt::jose::b64(&issued), &key, Value::Null).unwrap();
        assert_eq!(held.issuer, "CN=Document Signer");
        assert!(
            Held::from_mdoc("d1", &held.credential, &SigningKey::generate(Algorithm::Es256).unwrap(), Value::Null)
                .is_err()
        );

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
            dcql_query: json!({"credentials": [{"id": "m", "format": "mso_mdoc",
                "meta": {"doctype_value": NS}, "claims": [{"path": [NS, "tenant"]}]}]}),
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
        assert_eq!(candidates(&received, std::slice::from_ref(&held))["m"].len(), 1);
        let mut chosen = BTreeMap::new();
        chosen.insert("m".to_string(), &held);
        let token = present(&received, &chosen, NOW + 1).unwrap();
        let body = received.respond(&token).unwrap();
        let params: Map<String, Value> = body.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
        let response = read_response(&params, Some((&response_key, "k")), &[Encryption::A256Gcm]).unwrap();
        let anchors = Anchors::new(&[issuer_ca.certificate()]).unwrap();
        let keys = |_: &CredentialQuery, _: &str| Some(IssuerKeys::X5c(&anchors));
        let query = dcql::Query::parse(&request.dcql_query).unwrap();
        let v = Verification {
            query: &query,
            audience: &client_id,
            nonce: "n",
            now: NOW + 2,
            leeway: 5,
            max_age: 60,
            algorithms: Algorithm::DEFAULT,
            issuer_keys: &keys,
            response_uri: Some("https://shop.example/response"),
            origin: None,
        };
        let out = verify_response(&response, &v).unwrap();
        assert_eq!(out[0].claims, json!({NS: {"tenant": "Example e.V."}}));
        assert_eq!(out[0].format, "mso_mdoc");
        // Another response URI, another nonce: another transcript, refused.
        assert!(
            verify_response(&response, &Verification { response_uri: Some("https://evil.example/r"), ..v }).is_err()
        );
        assert!(verify_response(&response, &Verification { nonce: "m", ..v }).is_err());
    }

    /// Over the Digital Credentials API: the request names the origins it may come from, key bindings name the
    /// origin, mdocs sign the API's transcript – and a response made for another origin is refused.
    #[cfg(feature = "mdoc")]
    #[test]
    fn present_over_the_digital_credentials_api() {
        use crate::mdoc;
        use kernoid_codec::cbor::Value as Cbor;
        const NS: &str = "dev.kernoid.membership.1";
        const ORIGIN: &str = "https://login.example";
        let issuer_ca = TestCa::new("Issuer CA");
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let issuer_cert = issuer_ca.issue("Issuer", &issuer.public_key(), &[]);
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let sd = issue(
            &issuer,
            Issue {
                iss: "https://kernoid.example",
                vct: "urn:example:membership",
                iat: NOW - 10,
                exp: None,
                holder: Some(&key.public_key()),
                status: None,
                claims: json!({"tenant": "Example e.V."}).as_object().unwrap().clone(),
                disclosable: vec![path!["tenant"]],
                x5c: vec![issuer_cert.clone()],
                kid: None,
                decoys: 0,
            },
        )
        .unwrap();
        let doc = mdoc::issue(
            &issuer,
            mdoc::Issue {
                doctype: NS,
                namespaces: vec![(NS.into(), vec![("tenant".into(), Cbor::Text("Example e.V.".into()))])],
                device_key: &key.public_key(),
                signed: NOW - 10,
                valid_from: NOW - 10,
                valid_until: NOW + 3600,
                x5chain: vec![issuer_cert],
                status: None,
                decoys: 0,
            },
        )
        .unwrap();
        let held = [
            Held::from_sd_jwt_vc("s", &sd, &key, Value::Null).unwrap(),
            Held::from_mdoc("d", &kernoid_crypt::jose::b64(&doc), &key, Value::Null).unwrap(),
        ];

        let access_ca = TestCa::new("Access CA");
        let verifier = SigningKey::generate(Algorithm::Es256).unwrap();
        let cert = access_ca.issue("Login", &verifier.public_key(), &[]);
        let client_id = format!("x509_hash:{}", x509_hash(&cert));
        let response_key = AgreementKey::generate(Curve::P256).unwrap();
        let request = Request {
            client_id: client_id.clone(),
            response_mode: ResponseMode::DcApiJwt,
            response_uri: None,
            nonce: "n".into(),
            state: None,
            dcql_query: json!({"credentials": [
                {"id": "s", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:example:membership"]},
                 "claims": [{"path": ["tenant"]}]},
                {"id": "d", "format": "mso_mdoc", "meta": {"doctype_value": NS}, "claims": [{"path": [NS, "tenant"]}]}]}),
            encryption_key: Some((response_key.public_key(), "k".into())),
            encryption_values: vec![Encryption::A128Gcm],
            vp_formats_supported: openid4vp::formats_supported(),
            verifier_info: vec![],
            wallet_nonce: None,
            expected_origins: vec![ORIGIN.into()],
            aud: openid4vp::SELF_ISSUED.into(),
            iat: NOW,
            exp: NOW + 60,
        };
        let jwt = request.sign(&verifier, &[cert]);
        let wallet_anchors = Anchors::new(&[access_ca.certificate()]).unwrap();
        assert!(openid4vp::read_dc_api_request(&jwt, "https://evil.example", &wallet_anchors, NOW).is_err());
        let received = openid4vp::read_dc_api_request(&jwt, ORIGIN, &wallet_anchors, NOW).unwrap();
        // A request meant for direct_post is no request of the API.
        let posted = Request {
            response_mode: ResponseMode::DirectPostJwt,
            response_uri: Some("https://x.example/r".into()),
            ..request.clone()
        };
        assert!(
            openid4vp::read_dc_api_request(
                &posted.sign(&verifier, &[access_ca.issue("Login", &verifier.public_key(), &[])]),
                ORIGIN,
                &wallet_anchors,
                NOW
            )
            .is_err()
        );

        let chosen: BTreeMap<String, &Held> = [("s".to_string(), &held[0]), ("d".to_string(), &held[1])].into();
        let token = present_over_dc_api(&received, &chosen, NOW + 1, ORIGIN).unwrap();
        // The credential's `data` (OpenID4VP 1.0, A.4): only the encrypted response, no `state`.
        let data = received.dc_api_data(&token).unwrap();
        let params = data.as_object().unwrap().clone();
        assert_eq!(params.keys().collect::<Vec<_>>(), ["response"]);
        // The JWE names the verifier's key (8.3); a JWE without it, or of another kid, is refused.
        assert!(read_response(&params, Some((&response_key, "other")), &[Encryption::A128Gcm]).is_err());
        let response = read_response(&params, Some((&response_key, "k")), &[Encryption::A128Gcm]).unwrap();
        let anchors = Anchors::new(&[issuer_ca.certificate()]).unwrap();
        let keys = |_: &CredentialQuery, _: &str| Some(IssuerKeys::X5c(&anchors));
        let query = dcql::Query::parse(&request.dcql_query).unwrap();
        let audience = openid4vp::dc_api_audience(ORIGIN);
        let v = Verification {
            query: &query,
            audience: &audience,
            nonce: "n",
            now: NOW + 2,
            leeway: 5,
            max_age: 60,
            algorithms: Algorithm::DEFAULT,
            issuer_keys: &keys,
            response_uri: None,
            origin: Some(ORIGIN),
        };
        assert_eq!(verify_response(&response, &v).unwrap().len(), 2);
        let other = openid4vp::dc_api_audience("https://evil.example");
        assert!(
            verify_response(&response, &Verification { audience: &other, origin: Some("https://evil.example"), ..v })
                .is_err()
        );
        assert!(
            verify_response(
                &response,
                &Verification { audience: &client_id, origin: None, response_uri: Some("https://x.example/r"), ..v }
            )
            .is_err()
        );
    }
}
