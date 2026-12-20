// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials (KPR 0022) against PostgreSQL: kernoid issues a tenant's credentials to a wallet played by the
//! kit's functions, then verifies them – SD-JWT VC and mdoc, the status list fetched from kernoid itself (served on
//! `127.0.0.1` for `kernoid.localhost`) –, logs in with a linked credential, and refuses what it must.

use std::collections::BTreeMap;

use axum::{
    Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::get,
};
use kernoid_accounts::{Address, DomainName, Identity, InstanceInfo, session::ClientMeta};
use kernoid_credentials::{
    holder::{self, Held},
    openid4vci::{self, Offer, PRE_AUTHORIZED},
    openid4vp,
    trust::Anchors,
};
use kernoid_crypt::jose::{Algorithm, SigningKey};
use kernoid_passport::{
    Oidc,
    credentials::{
        config::{PurposeSettings, TrustSettings, TypeSettings, Use},
        keys::KeyPurpose,
        verifier::State as TxState,
    },
};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, crypto::Key};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use uuid::Uuid;

struct Setup {
    oidc: Oidc,
    identity: Identity,
    instance: InstanceInfo,
    tenant: Uuid,
    alice: Uuid,
}

#[derive(Clone)]
struct Served {
    oidc: Oidc,
    instance: InstanceInfo,
}

async fn status(State(s): State<Served>, Path(list): Path<Uuid>, headers: HeaderMap) -> Vec<u8> {
    let cwt = headers.get("accept").and_then(|a| a.to_str().ok()).is_some_and(|a| a.contains("cwt"));
    s.oidc.status_list_token(&s.instance, list, cwt).await.unwrap()
}

async fn setup(pool: &PgPool) -> Setup {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let oidc = Oidc::new(events, main, "http").public_port(Some(port)).allow_private_networks(true);
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let id = identity.add_instance("Firma", &domain("kernoid.localhost"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", "test").await.unwrap();
    let instance = identity.instance_by_host("kernoid.localhost").await.unwrap().unwrap();
    let served = Served { oidc: oidc.clone(), instance: instance.clone() };
    let app = Router::new().route("/credentials/status/{list}", get(status)).with_state(served);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Setup { oidc, identity, instance, tenant, alice }
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

fn random() -> String {
    Uuid::new_v4().to_string()
}

/// The credential type "member" in both formats.
async fn member_type(s: &Setup) -> Uuid {
    let settings = TypeSettings {
        name: "member".into(),
        title: "Member of Firma".into(),
        claims: vec!["tenant".into(), "name".into(), "email".into(), "roles".into()],
        formats: vec!["dc+sd-jwt".into(), "mso_mdoc".into()],
        lifetime_secs: 3600,
    };
    s.oidc.add_credential_type(s.tenant, &settings, "test").await.unwrap()
}

/// What a wallet does with an offer: token with DPoP, a nonce, one proof per copy, the credential endpoint.
async fn redeem(
    s: &Setup,
    uri: &str,
    tx_code: Option<&str>,
    configuration: &str,
    copies: usize,
) -> Vec<(String, SigningKey)> {
    let offer = Offer::from_json(&serde_json::from_str(&query_param(uri, "credential_offer")).unwrap()).unwrap();
    let issuer = offer.credential_issuer.clone();
    assert_eq!(issuer, s.oidc.credential_issuer(&s.instance, s.tenant));
    let metadata = s.oidc.credential_issuer_metadata(&s.instance, s.tenant).await.unwrap();
    assert!(metadata["credential_configurations_supported"].get(configuration).is_some());
    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let (code, _) = offer.pre_authorized.clone().unwrap();
    let mut form = BTreeMap::from([
        ("grant_type".to_owned(), PRE_AUTHORIZED.to_owned()),
        ("pre-authorized_code".to_owned(), code),
    ]);
    if let Some(t) = tx_code {
        form.insert("tx_code".into(), t.into());
    }
    let token_uri = format!("{issuer}/token");
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    let token = s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof)).await.unwrap();
    let access = token["access_token"].as_str().unwrap().to_owned();
    let nonce = s.oidc.credential_nonce(&s.instance, s.tenant).await.unwrap()["c_nonce"].as_str().unwrap().to_owned();
    let keys: Vec<SigningKey> = (0..copies).map(|_| SigningKey::generate(Algorithm::Es256).unwrap()).collect();
    let proofs: Vec<String> = keys.iter().map(|k| openid4vci::proof(k, &issuer, &nonce, now(), None)).collect();
    let body = json!({"credential_configuration_id": configuration, "proofs": {"jwt": proofs}});
    let credential_uri = format!("{issuer}/credential");
    let proof = openid4vci::dpop(&dpop_key, "POST", &credential_uri, now(), &random(), Some(&access), None);
    let authorization = format!("DPoP {access}");
    let answer =
        s.oidc.issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &body).await.unwrap();
    let credentials: Vec<String> = answer["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["credential"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(credentials.len(), copies);
    credentials.into_iter().zip(keys).collect()
}

fn query_param(uri: &str, name: &str) -> String {
    let query = uri.split_once('?').unwrap().1;
    openid4vp::form_decode(query).unwrap()[name].clone()
}

/// The access certificate authority kernoid made for its access key – what a wallet is told to trust here.
async fn access_anchors(s: &Setup) -> Anchors {
    s.oidc.active_credential_key(&s.instance, KeyPurpose::Access).await.unwrap();
    let keys = s.oidc.credential_keys(s.instance.id).await.unwrap();
    let access = keys.iter().find(|k| k.purpose == KeyPurpose::Access && k.active).unwrap();
    Anchors::new(&[access.anchor_pem.clone().unwrap().into_bytes()]).unwrap()
}

/// The issuing key's certificate authority, for a trust configuration.
async fn issuing_anchor(s: &Setup) -> String {
    s.oidc.active_credential_key(&s.instance, KeyPurpose::Issuing).await.unwrap();
    let keys = s.oidc.credential_keys(s.instance.id).await.unwrap();
    keys.iter().find(|k| k.purpose == KeyPurpose::Issuing && k.active).unwrap().anchor_pem.clone().unwrap()
}

/// A wallet's answer to a transaction: fetch the request object (posting a wallet nonce), check it, present `held`.
async fn answer(s: &Setup, uri: &str, held: &Held) -> Map<String, Value> {
    let client_id = query_param(uri, "client_id");
    let request_uri = query_param(uri, "request_uri");
    let id = Uuid::parse_str(request_uri.rsplit('/').next().unwrap()).unwrap();
    let wallet_nonce = random();
    let jwt = s.oidc.presentation_request(&s.instance, id, Some(wallet_nonce.clone())).await.unwrap();
    let request =
        openid4vp::read_request(&jwt, &client_id, &access_anchors(s).await, Some(&wallet_nonce), now()).unwrap();
    let candidates = holder::candidates(&request, std::slice::from_ref(held));
    let (query_id, found) = candidates.iter().next().unwrap();
    assert_eq!(found.len(), 1, "the held credential answers the query");
    let chosen = BTreeMap::from([(query_id.clone(), found[0])]);
    let token = holder::present(&request, &chosen, now()).unwrap();
    request.respond(&token).unwrap().into_iter().map(|(k, v)| (k, Value::String(v))).collect()
}

fn fragment(redirect: &str) -> BTreeMap<String, String> {
    openid4vp::form_decode(redirect.split_once('#').unwrap().1).unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn issued_credentials_log_in_once_linked(pool: PgPool) {
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, true, "test").await.unwrap();
    let tx = made.tx_code.clone().unwrap();
    assert_eq!(tx.len(), 6);
    let mut issued = redeem(&s, &made.uri, Some(&tx), "member_sd_jwt", 2).await;
    assert_eq!(s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap().len(), 2);
    let (credential, key) = issued.remove(0);
    let held = Held::from_sd_jwt_vc("c1", &credential, &key, Value::Null).unwrap();
    assert_eq!(held.claims["email"], "alice@firma.de");
    assert_eq!(held.claims["tenant"]["name"], "Firma");

    // Trust kernoid's own issuing CA for its "member" type, and log in with the email as subject claim.
    let vct = s.oidc.vct(&s.instance, s.tenant, "member");
    let trust = TrustSettings {
        name: "Firma members".into(),
        format: "dc+sd-jwt".into(),
        credential_type: vct.clone(),
        anchors: vec![issuing_anchor(&s).await],
        subject_claims: vec![vec!["email".into()]],
    };
    let trust = s.oidc.add_credential_trust(s.instance.id, &trust, "test").await.unwrap();
    let query = json!({"credentials": [{"id": "member", "format": "dc+sd-jwt", "meta": {"vct_values": [vct]},
        "claims": [{"path": ["email"]}]}]});
    let purpose = PurposeSettings { name: "Login".into(), use_: Use::Login, query, trust: vec![trust] };
    let purpose = s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.unwrap();

    // Not linked yet: no login.
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None).await.unwrap();
    assert!(started.uri.starts_with("openid4vp://?client_id=x509_hash%3A"));
    let params = answer(&s, &started.uri, &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code = fragment(&redirect)["response_code"].clone();
    assert_eq!(s.oidc.presentation_state(s.instance.id, started.id, &started.secret).await.unwrap(), TxState::Done);
    let client = ClientMeta::default();
    let refused = s
        .oidc
        .login_with_presentation(s.instance.id, started.id, &started.secret, Some(&code), &client)
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("is wrong"), "not linked: {refused}");
    // The result was taken – once.
    assert_eq!(s.oidc.presentation_state(s.instance.id, started.id, &started.secret).await.unwrap(), TxState::Failed);

    // Linked while logged in, then a login.
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None).await.unwrap();
    let params = answer(&s, &started.uri, &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code = fragment(&redirect)["response_code"].clone();
    let refused = s
        .oidc
        .link_presentation(s.instance.id, s.alice, started.id, "kvp1.wrong", Some(&code), "test")
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("result"), "only the browser that started it reads the result: {refused}");
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None).await.unwrap();
    let params = answer(&s, &started.uri, &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code = fragment(&redirect)["response_code"].clone();
    let refused =
        s.oidc.link_presentation(s.instance.id, s.alice, started.id, &started.secret, None, "test").await.unwrap_err();
    assert!(refused.to_string().contains("response code"), "the same device's result needs the code: {refused}");
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None).await.unwrap();
    let params = answer(&s, &started.uri, &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code2 = fragment(&redirect)["response_code"].clone();
    assert_ne!(code, code2);
    s.oidc.link_presentation(s.instance.id, s.alice, started.id, &started.secret, Some(&code2), "test").await.unwrap();
    assert_eq!(s.oidc.credential_links(s.alice).await.unwrap().len(), 1);

    let started = s.oidc.start_presentation(&s.instance, purpose, false, None).await.unwrap();
    let params = answer(&s, &started.uri, &held).await;
    assert_eq!(s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap(), None);
    let session =
        s.oidc.login_with_presentation(s.instance.id, started.id, &started.secret, None, &client).await.unwrap();
    let info = s.identity.session(s.instance.id, &session.token).await.unwrap();
    assert_eq!(info.account.id, s.alice);
    assert_eq!(info.checks, vec!["credential".to_owned()]);

    // A response is taken once: the wallet can not send it again.
    assert!(s.oidc.receive_presentation(&s.instance, started.id, &params).await.is_err());

    // Revoked: the status list says so, and the presentation is refused.
    let issued = s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap();
    for c in &issued {
        s.oidc.set_issued_status(s.tenant, c.id, 1, "test").await.unwrap();
    }
    assert!(s.oidc.set_issued_status(s.tenant, issued[0].id, 0, "test").await.is_err(), "revoked stays revoked");
    let started = s.oidc.start_presentation(&s.instance, purpose, false, None).await.unwrap();
    let params = answer(&s, &started.uri, &held).await;
    let refused = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap_err();
    assert!(refused.to_string().contains("revoked"), "{refused}");
    assert_eq!(s.oidc.presentation_state(s.instance.id, started.id, &started.secret).await.unwrap(), TxState::Failed);

    // Unlinked: no login again.
    let link = s.oidc.credential_links(s.alice).await.unwrap()[0].id;
    s.oidc.unlink_credential(s.alice, link, "test").await.unwrap();
    assert!(s.oidc.credential_links(s.alice).await.unwrap().is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_mdoc_is_checked_and_only_what_was_asked_is_handed_over(pool: PgPool) {
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap();
    assert!(made.tx_code.is_none());
    let (credential, key) = redeem(&s, &made.uri, None, "member_mdoc", 1).await.remove(0);
    let held = Held::from_mdoc("m1", &credential, &key, Value::Null).unwrap();
    let doctype = kernoid_passport::credentials::issuer::doctype("member");
    let trust = TrustSettings {
        name: "Firma members (mdoc)".into(),
        format: "mso_mdoc".into(),
        credential_type: doctype.clone(),
        anchors: vec![issuing_anchor(&s).await],
        subject_claims: vec![],
    };
    let trust = s.oidc.add_credential_trust(s.instance.id, &trust, "test").await.unwrap();
    let query = json!({"credentials": [{"id": "m", "format": "mso_mdoc", "meta": {"doctype_value": doctype},
        "claims": [{"path": ["dev.kernoid.1", "name"]}]}]});
    // A login needs subject claims; this configuration has none.
    let login = PurposeSettings { name: "Login".into(), use_: Use::Login, query: query.clone(), trust: vec![trust] };
    assert!(s.oidc.add_credential_purpose(s.tenant, &login, "test").await.is_err());
    let check = PurposeSettings { name: "Name".into(), use_: Use::Check, query, trust: vec![trust] };
    let purpose = s.oidc.add_credential_purpose(s.tenant, &check, "test").await.unwrap();

    let started = s.oidc.start_presentation(&s.instance, purpose, false, None).await.unwrap();
    assert_eq!(s.oidc.presentation_state(s.instance.id, started.id, &started.secret).await.unwrap(), TxState::Waiting);
    let params = answer(&s, &started.uri, &held).await;
    s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap();
    let result = s.oidc.presentation_result(s.instance.id, started.id, &started.secret, None).await.unwrap();
    assert_eq!(result.credentials.len(), 1);
    assert_eq!(result.credentials[0].claims, json!({"dev.kernoid.1": {"name": "Alice"}}));
    assert!(s.oidc.presentation_result(s.instance.id, started.id, &started.secret, None).await.is_err(), "once");

    // Another tenant's offer, a used code, a wrong transaction code.
    assert!(s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, Uuid::now_v7(), false, "test").await.is_err());
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, true, "test").await.unwrap();
    let offer = Offer::from_json(&serde_json::from_str(&query_param(&made.uri, "credential_offer")).unwrap()).unwrap();
    let (code, _) = offer.pre_authorized.unwrap();
    let form = BTreeMap::from([
        ("grant_type".to_owned(), PRE_AUTHORIZED.to_owned()),
        ("pre-authorized_code".to_owned(), code),
        ("tx_code".to_owned(), "000000x".to_owned()),
    ]);
    let token_uri = format!("{}/token", offer.credential_issuer);
    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    assert_eq!(
        s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof)).await.unwrap_err().code,
        "invalid_grant"
    );
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    let mut right = form.clone();
    right.insert("tx_code".into(), made.tx_code.unwrap());
    assert_eq!(
        s.oidc.credential_token(&s.instance, s.tenant, &right, Some(&proof)).await.unwrap_err().code,
        "invalid_grant",
        "a wrong transaction code used the code up"
    );
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn wallets_requests_are_refused_without_dpop_or_with_a_replayed_proof(pool: PgPool) {
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap();
    let offer = Offer::from_json(&serde_json::from_str(&query_param(&made.uri, "credential_offer")).unwrap()).unwrap();
    let (code, _) = offer.pre_authorized.unwrap();
    let form = BTreeMap::from([
        ("grant_type".to_owned(), PRE_AUTHORIZED.to_owned()),
        ("pre-authorized_code".to_owned(), code),
    ]);
    assert_eq!(
        s.oidc.credential_token(&s.instance, s.tenant, &form, None).await.unwrap_err().code,
        "invalid_dpop_proof"
    );
    let token_uri = format!("{}/token", offer.credential_issuer);
    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let wrong = openid4vci::dpop(&dpop_key, "POST", "http://elsewhere.localhost/token", now(), &random(), None, None);
    assert!(s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&wrong)).await.is_err());
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    let token = s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof)).await.unwrap();
    let access = token["access_token"].as_str().unwrap();

    // The access token is bound to the DPoP key; another key's proof is refused.
    let issuer = &offer.credential_issuer;
    let nonce = s.oidc.credential_nonce(&s.instance, s.tenant).await.unwrap()["c_nonce"].as_str().unwrap().to_owned();
    let holder = SigningKey::generate(Algorithm::Es256).unwrap();
    let body = json!({"credential_configuration_id": "member_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, issuer, &nonce, now(), None)]}});
    let thief = SigningKey::generate(Algorithm::Es256).unwrap();
    let credential_uri = format!("{issuer}/credential");
    let authorization = format!("DPoP {access}");
    let stolen = openid4vci::dpop(&thief, "POST", &credential_uri, now(), &random(), Some(access), None);
    assert_eq!(
        s.oidc
            .issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&stolen), &body)
            .await
            .unwrap_err()
            .code,
        "invalid_token"
    );
    // A proof with a nonce kernoid did not give.
    let made_up = json!({"credential_configuration_id": "member_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, issuer, "made-up", now(), None)]}});
    let proof = openid4vci::dpop(&dpop_key, "POST", &credential_uri, now(), &random(), Some(access), None);
    assert_eq!(
        s.oidc
            .issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &made_up)
            .await
            .unwrap_err()
            .code,
        "invalid_nonce"
    );
    // The right one, then the same DPoP proof again.
    let proof = openid4vci::dpop(&dpop_key, "POST", &credential_uri, now(), &random(), Some(access), None);
    s.oidc.issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &body).await.unwrap();
    assert!(s.oidc.issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &body).await.is_err());
}
