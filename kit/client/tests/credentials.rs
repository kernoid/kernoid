// SPDX-License-Identifier: MIT
//! A wallet against an issuer and a verifier that live in the test (KPR 0022, 10 and 5): an offer redeemed by its
//! pre-authorized code with DPoP – the token endpoint first asks for a nonce –, the credential kept, a request fetched
//! by POST with the wallet's nonce, the response encrypted to the verifier, who checks it and sees only what it asked.

#![cfg(feature = "credentials")]

#[allow(dead_code, reason = "the server's helpers serve other tests too")]
mod support;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use kernoid_client::credentials::Wallet;
use kernoid_credentials::{
    dcql::{CredentialQuery, Query},
    holder::{self, Held},
    jose::{AgreementKey, Algorithm, Curve, Encryption, SigningKey},
    openid4vci::{self, Configuration, DpopCheck, Offer, ProofCheck, TxCode},
    openid4vp::{self, Request, ResponseMode, Verification, form_decode, read_response, verify_response},
    path,
    testing::TestCa,
    trust::{Anchors, x509_hash},
    vc::{self, IssuerKeys},
};
use serde_json::{Map, Value, json};
use support::{Answer, Server};

const VCT: &str = "https://kernoid.example/credentials/membership";

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn form(body: &[u8]) -> BTreeMap<String, String> {
    form_decode(std::str::from_utf8(body).unwrap()).unwrap()
}

fn query() -> Value {
    json!({"credentials": [{"id": "m", "format": "dc+sd-jwt", "meta": {"vct_values": [VCT]},
        "claims": [{"path": ["tenant"]}]}]})
}

#[tokio::test]
async fn an_offer_redeemed_and_a_presentation() {
    let issuer_ca = TestCa::new("Issuer CA");
    let issuer_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let issuer_cert = issuer_ca.issue("Issuer", &issuer_key.public_key(), &[]);
    let access_ca = TestCa::new("Access CA");
    let verifier_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let verifier_cert = access_ca.issue("Verifier", &verifier_key.public_key(), &[]);
    let client_id = format!("x509_hash:{}", x509_hash(&verifier_cert));
    let response_key = Arc::new(AgreementKey::generate(Curve::P256).unwrap());

    let origin: Arc<OnceLock<String>> = Arc::default();
    let dpop_nonce_asked = Arc::new(Mutex::new(false));
    let posted: Arc<Mutex<Option<BTreeMap<String, String>>>> = Arc::default();
    let server = {
        let (origin, asked, posted) = (origin.clone(), dpop_nonce_asked.clone(), posted.clone());
        let (client_id, response_key) = (client_id.clone(), response_key.clone());
        Server::start(move |r| {
            let o = origin.get().unwrap().clone();
            let path = r.path.split('?').next().unwrap();
            match (r.method.as_str(), path) {
                ("GET", "/.well-known/openid-credential-issuer") => {
                    let config = Configuration {
                        id: "membership".into(),
                        format: "dc+sd-jwt".into(),
                        credential_type: VCT.into(),
                        scope: "membership".into(),
                        credential_metadata: json!({}),
                    };
                    let mut m = openid4vci::issuer_metadata(&o, &[config], Some(2));
                    m["credential_endpoint"] = format!("{o}/credential").into();
                    m["nonce_endpoint"] = format!("{o}/nonce").into();
                    Answer::json(200, m)
                }
                ("GET", "/.well-known/oauth-authorization-server") => {
                    Answer::json(200, json!({"issuer": o, "token_endpoint": format!("{o}/token")}))
                }
                ("POST", "/token") => {
                    let f = form(&r.body);
                    assert_eq!(openid4vci::read_token_request(&f).unwrap(), ("code-1".into(), Some("4711".into())));
                    let mut a = asked.lock().unwrap();
                    let token_uri = format!("{o}/token");
                    let check = |nonce| DpopCheck {
                        method: "POST",
                        uri: &token_uri,
                        access_token: None,
                        nonce,
                        now: now(),
                        max_age: 60,
                        leeway: 5,
                    };
                    if !*a {
                        *a = true;
                        openid4vci::check_dpop(r.header("dpop").unwrap(), &check(None)).unwrap();
                        let mut answer = Answer::json(400, json!({"error": "use_dpop_nonce"}));
                        answer.headers.push(("DPoP-Nonce".into(), "dn".into()));
                        return answer;
                    }
                    openid4vci::check_dpop(r.header("dpop").unwrap(), &check(Some("dn"))).unwrap();
                    Answer::json(200, json!({"access_token": "AT", "token_type": "DPoP", "expires_in": 60}))
                }
                ("POST", "/nonce") => Answer::json(200, json!({"c_nonce": "cn"})),
                ("POST", "/credential") => {
                    assert_eq!(r.header("authorization"), Some("DPoP AT"));
                    let credential_uri = format!("{o}/credential");
                    let check = DpopCheck {
                        method: "POST",
                        uri: &credential_uri,
                        access_token: Some("AT"),
                        // A nonce of the token endpoint is that server's alone (RFC 9449, 8).
                        nonce: None,
                        now: now(),
                        max_age: 60,
                        leeway: 5,
                    };
                    openid4vci::check_dpop(r.header("dpop").unwrap(), &check).unwrap();
                    let request = openid4vci::read_credential_request(&r.json(), 2).unwrap();
                    assert_eq!(request.configuration_id.as_deref(), Some("membership"));
                    let proof_check =
                        ProofCheck { issuer: &o, now: now(), max_age: 60, leeway: 5, algorithms: Algorithm::DEFAULT };
                    let credentials: Vec<String> = request
                        .proofs
                        .iter()
                        .map(|p| {
                            let (nonce, key) = openid4vci::check_proof(p, &proof_check).unwrap();
                            assert_eq!(nonce, "cn");
                            let claims = json!({"tenant": "Example e.V.", "email": "ada@example.org"});
                            vc::issue(
                                &issuer_key,
                                vc::Issue {
                                    iss: &o,
                                    vct: VCT,
                                    iat: now(),
                                    exp: Some(now() + 3600),
                                    holder: Some(&key),
                                    status: None,
                                    claims: claims.as_object().unwrap().clone(),
                                    disclosable: vec![path!["tenant"], path!["email"]],
                                    x5c: vec![issuer_cert.clone()],
                                    kid: None,
                                    decoys: 1,
                                },
                            )
                            .unwrap()
                        })
                        .collect();
                    Answer::json(200, openid4vci::credential_response(&credentials, None))
                }
                ("POST", "/request") => {
                    let f = form(&r.body);
                    let request = Request {
                        client_id: client_id.clone(),
                        response_mode: ResponseMode::DirectPostJwt,
                        response_uri: Some(format!("{o}/response")),
                        nonce: "vn".into(),
                        state: Some("st".into()),
                        dcql_query: query(),
                        encryption_key: Some((response_key.public_key(), "k".into())),
                        encryption_values: vec![Encryption::A256Gcm],
                        vp_formats_supported: openid4vp::formats_supported(),
                        verifier_info: vec![],
                        wallet_nonce: f.get("wallet_nonce").cloned(),
                        expected_origins: vec![],
                        aud: openid4vp::SELF_ISSUED.into(),
                        iat: now(),
                        exp: now() + 60,
                    };
                    let mut a =
                        Answer::bytes(request.sign(&verifier_key, std::slice::from_ref(&verifier_cert)).as_bytes());
                    a.headers = vec![("content-type".into(), "application/oauth-authz-req+jwt".into())];
                    a
                }
                ("POST", "/response") => {
                    *posted.lock().unwrap() = Some(form(&r.body));
                    Answer::json(200, json!({"redirect_uri": format!("{o}/done")}))
                }
                _ => Answer::json(404, json!({})),
            }
        })
    };
    let o = server.origin.clone();
    origin.set(o.clone()).unwrap();

    let wallet = Wallet::new(Anchors::new(&[access_ca.certificate()]).unwrap(), "test").unwrap();

    // Issuing.
    let offer = Offer {
        credential_issuer: o.clone(),
        configuration_ids: vec!["membership".into()],
        pre_authorized: Some(("code-1".into(), Some(TxCode { numeric: true, length: Some(4), description: None }))),
        authorization_code: None,
    };
    let read = wallet.offer(&offer.uri()).await.unwrap();
    assert_eq!(read, offer);
    assert!(wallet.redeem(&read, None, &[]).await.is_err(), "the offer asks for a transaction code");
    let keys = [SigningKey::generate(Algorithm::Es256).unwrap(), SigningKey::generate(Algorithm::Es256).unwrap()];
    let received = wallet.redeem(&read, Some("4711"), &[&keys[0], &keys[1]]).await.unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].credentials.len(), 2);
    assert!(*dpop_nonce_asked.lock().unwrap());
    let held: Vec<Held> = received[0]
        .credentials
        .iter()
        .zip(&keys)
        .enumerate()
        .map(|(i, (c, k))| Held::from_sd_jwt_vc(&format!("c{i}"), c, k, Value::Null).unwrap())
        .collect();

    // Presenting.
    let uri = format!(
        "openid4vp://?{}",
        openid4vp::form_encode(&[
            ("client_id", &client_id),
            ("request_uri", &format!("{o}/request")),
            ("request_uri_method", "post"),
        ])
    );
    let request = wallet.request(&uri).await.unwrap();
    assert_eq!(request.verifier, "CN=Verifier");
    let candidates = holder::candidates(&request, &held);
    assert_eq!(candidates["m"].len(), 2);
    let chosen = BTreeMap::from([("m".to_string(), candidates["m"][1])]);
    let redirect = wallet.respond(&request, &chosen).await.unwrap();
    assert_eq!(redirect, Some(format!("{o}/done")));

    // The verifier's side.
    let posted = posted.lock().unwrap().take().unwrap();
    let params: Map<String, Value> = posted.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
    let response = read_response(&params, Some((&response_key, "k")), &[Encryption::A256Gcm]).unwrap();
    let query = Query::parse(&query()).unwrap();
    let anchors = Anchors::new(&[issuer_ca.certificate()]).unwrap();
    let keys_of = |_: &CredentialQuery, _: &str| Some(IssuerKeys::X5c(&anchors));
    let verified = verify_response(
        &response,
        &Verification {
            query: &query,
            audience: &client_id,
            nonce: "vn",
            now: now(),
            leeway: 5,
            max_age: 60,
            algorithms: Algorithm::DEFAULT,
            issuer_keys: &keys_of,
        },
    )
    .unwrap();
    assert_eq!(verified[0].claims, json!({"tenant": "Example e.V."}));
    assert_eq!(response.state.as_deref(), Some("st"));
}
