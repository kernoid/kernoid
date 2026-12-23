// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials (KPR 0022) against PostgreSQL: kernoid issues a tenant's credentials to a wallet played by the
//! kit's functions, then verifies them – SD-JWT VC and mdoc, the status list fetched from kernoid itself (served on
//! `127.0.0.1` for `kernoid.localhost`) –, logs in with a linked credential, and refuses what it must.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::get,
};
use kernoid_accounts::{Address, DomainName, Identity, InstanceInfo, session::ClientMeta};
use kernoid_credentials::{
    attestation,
    holder::{self, Held},
    openid4vci::{self, AuthorizationRequest, Offer, PRE_AUTHORIZED},
    openid4vp,
    testing::TestCa,
    trust::Anchors,
};
use kernoid_crypt::jose::{Algorithm, SigningKey};
use kernoid_passport::{
    Oidc,
    credentials::{
        authorization::{IssuerSettings, WalletAttestation, WalletHeaders},
        config::{PurposeSettings, TrustSettings, TrustedListSource, TypeSettings, Use},
        issuer::Issued,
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
    port: u16,
    list: Arc<Mutex<String>>,
}

#[derive(Clone)]
struct Served {
    oidc: Oidc,
    instance: InstanceInfo,
    /// The trusted list served at `/tl.xml`.
    list: Arc<Mutex<String>>,
}

async fn trusted_list(State(s): State<Served>) -> String {
    s.list.lock().unwrap().clone()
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
    let list = Arc::new(Mutex::new(String::new()));
    let served = Served { oidc: oidc.clone(), instance: instance.clone(), list: list.clone() };
    let app = Router::new()
        .route("/credentials/status/{list}", get(status))
        .route("/tl.xml", get(trusted_list))
        .with_state(served);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Setup { oidc, identity, instance, tenant, alice, port, list }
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
        approval: false,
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
    let token = s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof), Default::default()).await.unwrap();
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
    let Issued::Now(answer) = answer else { panic!("deferred") };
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
        trusted_list: None,
    };
    let trust = s.oidc.add_credential_trust(s.instance.id, &trust, "test").await.unwrap();
    let query = json!({"credentials": [{"id": "member", "format": "dc+sd-jwt", "meta": {"vct_values": [vct]},
        "claims": [{"path": ["email"]}]}]});
    let purpose = PurposeSettings {
        name: "Login".into(),
        use_: Use::Login,
        query,
        trust: vec![trust],
        registration_certificate: None,
        registrar_dataset: None,
    };
    let purpose = s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.unwrap();

    // Not linked yet: no login.
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None, false).await.unwrap();
    assert!(started.uri.as_deref().unwrap().starts_with("openid4vp://?client_id=x509_hash%3A"));
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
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
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None, false).await.unwrap();
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code = fragment(&redirect)["response_code"].clone();
    let refused = s
        .oidc
        .link_presentation(s.instance.id, s.alice, started.id, "kvp1.wrong", Some(&code), "test")
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("result"), "only the browser that started it reads the result: {refused}");
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None, false).await.unwrap();
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code = fragment(&redirect)["response_code"].clone();
    let refused =
        s.oidc.link_presentation(s.instance.id, s.alice, started.id, &started.secret, None, "test").await.unwrap_err();
    assert!(refused.to_string().contains("response code"), "the same device's result needs the code: {refused}");
    let started = s.oidc.start_presentation(&s.instance, purpose, true, None, false).await.unwrap();
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
    let redirect = s.oidc.receive_presentation(&s.instance, started.id, &params).await.unwrap().unwrap();
    let code2 = fragment(&redirect)["response_code"].clone();
    assert_ne!(code, code2);
    s.oidc.link_presentation(s.instance.id, s.alice, started.id, &started.secret, Some(&code2), "test").await.unwrap();
    assert_eq!(s.oidc.credential_links(s.alice).await.unwrap().len(), 1);

    let started = s.oidc.start_presentation(&s.instance, purpose, false, None, false).await.unwrap();
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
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
    let started = s.oidc.start_presentation(&s.instance, purpose, false, None, false).await.unwrap();
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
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
        trusted_list: None,
    };
    let trust = s.oidc.add_credential_trust(s.instance.id, &trust, "test").await.unwrap();
    let query = json!({"credentials": [{"id": "m", "format": "mso_mdoc", "meta": {"doctype_value": doctype},
        "claims": [{"path": ["dev.kernoid.1", "name"]}]}]});
    // A login needs subject claims; this configuration has none.
    let login = PurposeSettings {
        name: "Login".into(),
        use_: Use::Login,
        query: query.clone(),
        trust: vec![trust],
        registration_certificate: None,
        registrar_dataset: None,
    };
    assert!(s.oidc.add_credential_purpose(s.tenant, &login, "test").await.is_err());
    let check = PurposeSettings {
        name: "Name".into(),
        use_: Use::Check,
        query,
        trust: vec![trust],
        registration_certificate: None,
        registrar_dataset: None,
    };
    let purpose = s.oidc.add_credential_purpose(s.tenant, &check, "test").await.unwrap();

    let started = s.oidc.start_presentation(&s.instance, purpose, false, None, false).await.unwrap();
    assert_eq!(s.oidc.presentation_state(s.instance.id, started.id, &started.secret).await.unwrap(), TxState::Waiting);
    let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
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
        s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof), Default::default()).await.unwrap_err().code,
        "invalid_grant"
    );
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    let mut right = form.clone();
    right.insert("tx_code".into(), made.tx_code.unwrap());
    assert_eq!(
        s.oidc
            .credential_token(&s.instance, s.tenant, &right, Some(&proof), Default::default())
            .await
            .unwrap_err()
            .code,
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
        s.oidc.credential_token(&s.instance, s.tenant, &form, None, Default::default()).await.unwrap_err().code,
        "invalid_dpop_proof"
    );
    let token_uri = format!("{}/token", offer.credential_issuer);
    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let wrong = openid4vci::dpop(&dpop_key, "POST", "http://elsewhere.localhost/token", now(), &random(), None, None);
    assert!(s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&wrong), Default::default()).await.is_err());
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    let token = s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof), Default::default()).await.unwrap();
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

/// The credential endpoint for an access token: one credential of `configuration`.
async fn credential(s: &Setup, dpop_key: &SigningKey, access: &str, configuration: &str) -> Result<String, String> {
    let issuer = s.oidc.credential_issuer(&s.instance, s.tenant);
    let nonce = s.oidc.credential_nonce(&s.instance, s.tenant).await.unwrap()["c_nonce"].as_str().unwrap().to_owned();
    let key = SigningKey::generate(Algorithm::Es256).unwrap();
    let body = json!({"credential_configuration_id": configuration,
        "proofs": {"jwt": [openid4vci::proof(&key, &issuer, &nonce, now(), None)]}});
    let proof =
        openid4vci::dpop(dpop_key, "POST", &format!("{issuer}/credential"), now(), &random(), Some(access), None);
    let authorization = format!("DPoP {access}");
    s.oidc
        .issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &body)
        .await
        .map_err(|e| e.code.to_owned())
        .and_then(|answer| match answer {
            Issued::Now(answer) => Ok(answer["credentials"][0]["credential"].as_str().unwrap().to_owned()),
            Issued::Deferred(_) => Err("deferred".into()),
        })
}

/// A wallet of a provider: the provider's CA, the attestation of one wallet instance, its key.
struct Wallet {
    provider_ca: TestCa,
    key: SigningKey,
    attestation: String,
}

fn wallet(client_id: &str) -> Wallet {
    let provider_ca = TestCa::new("Wallet provider CA");
    let provider = SigningKey::generate(Algorithm::Es256).unwrap();
    let certificate = provider_ca.issue("Wallet provider", &provider.public_key(), &[]);
    let key = SigningKey::generate(Algorithm::Es256).unwrap();
    let attestation =
        attestation::attestation(&provider, &[certificate], client_id, &key.public_key(), now(), now() + 3600);
    Wallet { provider_ca, key, attestation }
}

/// A pushed authorization request of `wallet` for the type "member": its form and code verifier.
fn authorization_form(client_id: &str) -> (BTreeMap<String, String>, String) {
    let verifier = kernoid_crypt::pkce::verifier().unwrap();
    let request = AuthorizationRequest {
        client_id: client_id.into(),
        redirect_uri: "https://wallet.example/callback".into(),
        code_challenge: kernoid_crypt::pkce::challenge(&verifier),
        state: Some("wallet-state".into()),
        scopes: vec![],
        configuration_ids: vec!["member_sd_jwt".into()],
        issuer_state: None,
    };
    let form = openid4vp::form_decode(&openid4vci::authorization_request_form(&request)).unwrap().into_iter().collect();
    (form, verifier)
}

fn redirect_query(redirect: &str) -> BTreeMap<String, String> {
    url::Url::parse(redirect).unwrap().query_pairs().into_owned().collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_attested_wallet_gets_a_credential_by_the_authorization_code_flow(pool: PgPool) {
    let s = setup(&pool).await;
    member_type(&s).await;
    let issuer = s.oidc.credential_issuer(&s.instance, s.tenant);
    let w = wallet("wallet-1");
    // Each PoP carries a challenge of the challenge endpoint (draft-12, 6.3).
    let pop = async |key: &SigningKey| {
        let challenge = s.oidc.attestation_challenge(&s.instance, s.tenant).await.unwrap();
        attestation::pop(key, &issuer, &random(), now(), challenge["attestation_challenge"].as_str())
    };

    // Required without attesters is refused; then the tenant requires attestation by this provider.
    let none = IssuerSettings { wallet_attestation: WalletAttestation::Required, attesters: vec![] };
    assert!(s.oidc.set_credential_issuer_settings(s.tenant, &none, "test").await.is_err());
    let settings = IssuerSettings {
        wallet_attestation: WalletAttestation::Required,
        attesters: vec![kernoid_codec::x509::pem::encode("CERTIFICATE", w.provider_ca.certificate())],
    };
    s.oidc.set_credential_issuer_settings(s.tenant, &settings, "test").await.unwrap();
    assert_eq!(s.oidc.credential_issuer_settings(s.tenant).await.unwrap(), settings);
    let metadata = s.oidc.credential_server_metadata(&s.instance, s.tenant).await.unwrap();
    assert_eq!(metadata["require_pushed_authorization_requests"], true);
    assert_eq!(
        metadata["token_endpoint_auth_methods_supported"],
        json!(["attest_jwt_client_auth", "attest_jwt_client_auth_dpop"])
    );

    assert_eq!(metadata["challenge_endpoint"], format!("{issuer}/challenge"));

    // A PoP without a challenge, with one never given, or with one used before: refused with a fresh challenge.
    let (form, _) = authorization_form("wallet-1");
    for challenge in [None, Some("never-given")] {
        let p = attestation::pop(&w.key, &issuer, &random(), now(), challenge);
        let headers = WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) };
        let refused = s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap_err();
        assert_eq!((refused.status, refused.code), (400, "use_attestation_challenge"));
        assert!(refused.challenge.is_some(), "a fresh challenge in the header");
    }
    let given = s.oidc.attestation_challenge(&s.instance, s.tenant).await.unwrap();
    let given = given["attestation_challenge"].as_str().unwrap();
    let p = attestation::pop(&w.key, &issuer, &random(), now(), Some(given));
    let headers = WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) };
    s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap();
    let p = attestation::pop(&w.key, &issuer, &random(), now(), Some(given));
    let headers = WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) };
    let refused = s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap_err();
    assert_eq!(refused.code, "use_attestation_challenge", "a challenge is used once");

    // Without an attestation, with another provider's, with the PoP of another key, for another client: refused.
    let (form, verifier) = authorization_form("wallet-1");
    assert_eq!(
        s.oidc
            .push_credential_authorization(&s.instance, s.tenant, &form, WalletHeaders::default())
            .await
            .unwrap_err()
            .code,
        "invalid_client"
    );
    let stranger = wallet("wallet-1");
    let p = pop(&stranger.key).await;
    let headers = WalletHeaders { attestation: Some(&stranger.attestation), pop: Some(&p) };
    assert_eq!(
        s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap_err().code,
        "invalid_client_attestation"
    );
    let p = pop(&stranger.key).await;
    let headers = WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) };
    assert_eq!(
        s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap_err().code,
        "invalid_client_attestation"
    );
    let other_client = wallet("wallet-2");
    let (other_form, _) = authorization_form("wallet-1");
    let p = pop(&other_client.key).await;
    let headers = WalletHeaders { attestation: Some(&other_client.attestation), pop: Some(&p) };
    assert!(s.oidc.push_credential_authorization(&s.instance, s.tenant, &other_form, headers).await.is_err());
    // A PoP replayed.
    let p = pop(&w.key).await;
    let headers = WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) };
    let pushed = s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap();
    assert_eq!(
        s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, headers).await.unwrap_err().code,
        "invalid_client_attestation",
        "replayed"
    );
    let request_uri = pushed["request_uri"].as_str().unwrap();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));

    // The browser at the authorization endpoint – once –, then the login UI with a handle of its own.
    let login = s.oidc.credential_authorize(&s.instance, s.tenant, Some("wallet-1"), Some(request_uri)).await.unwrap();
    assert!(s.oidc.credential_authorize(&s.instance, s.tenant, Some("wallet-1"), Some(request_uri)).await.is_err());
    let handle = login.split_once("#request=").unwrap().1.to_owned();
    let view = s.oidc.credential_authorization(s.instance.id, &handle).await.unwrap();
    assert_eq!((view.type_name.as_str(), view.client_id.as_str(), view.attested), ("member", "wallet-1", true));
    let redirect = s.oidc.decide_credential_authorization(&s.instance, &handle, Some(s.alice)).await.unwrap();
    assert!(redirect.starts_with("https://wallet.example/callback?"));
    let answer = redirect_query(&redirect);
    assert_eq!(answer["state"], "wallet-state");
    assert_eq!(answer["iss"], issuer);
    assert!(s.oidc.credential_authorization(s.instance.id, &handle).await.is_err(), "decided once");

    // The token in the combined mode: the DPoP key is the attested key.
    let token_uri = format!("{issuer}/token");
    let token_form = |verifier: &str, code: &str| {
        BTreeMap::from([
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("code".to_owned(), code.to_owned()),
            ("redirect_uri".to_owned(), "https://wallet.example/callback".to_owned()),
            ("code_verifier".to_owned(), verifier.to_owned()),
        ])
    };
    let attested = WalletHeaders { attestation: Some(&w.attestation), pop: None };
    // A DPoP key that is not the attested one.
    let other_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let proof = openid4vci::dpop(&other_key, "POST", &token_uri, now(), &random(), None, None);
    let refused = s
        .oidc
        .credential_token(&s.instance, s.tenant, &token_form(&verifier, &answer["code"]), Some(&proof), attested)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "invalid_client_attestation");
    let proof = openid4vci::dpop(&w.key, "POST", &token_uri, now(), &random(), None, None);
    let token = s
        .oidc
        .credential_token(&s.instance, s.tenant, &token_form(&verifier, &answer["code"]), Some(&proof), attested)
        .await
        .unwrap();
    let access = token["access_token"].as_str().unwrap();
    let issued = credential(&s, &w.key, access, "member_sd_jwt").await.unwrap();
    let held = Held::from_sd_jwt_vc("c", &issued, &SigningKey::generate(Algorithm::Es256).unwrap(), Value::Null);
    assert!(held.is_err(), "bound to the proof's key, not another");
    assert_eq!(s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap().len(), 1);
    // The code was used.
    let proof = openid4vci::dpop(&w.key, "POST", &token_uri, now(), &random(), None, None);
    let again = s
        .oidc
        .credential_token(&s.instance, s.tenant, &token_form(&verifier, &answer["code"]), Some(&proof), attested)
        .await;
    assert_eq!(again.unwrap_err().code, "invalid_grant");

    // A wrong verifier uses the code up; a declined authorization gives access_denied.
    let p = pop(&w.key).await;
    let pushed = s
        .oidc
        .push_credential_authorization(
            &s.instance,
            s.tenant,
            &form,
            WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) },
        )
        .await
        .unwrap();
    let login = s.oidc.credential_authorize(&s.instance, s.tenant, None, pushed["request_uri"].as_str()).await.unwrap();
    let handle = login.split_once("#request=").unwrap().1.to_owned();
    let code = redirect_query(
        &s.oidc.decide_credential_authorization(&s.instance, &handle, Some(s.alice)).await.unwrap(),
    )["code"]
        .clone();
    let wrong = kernoid_crypt::pkce::verifier().unwrap();
    let proof = openid4vci::dpop(&w.key, "POST", &token_uri, now(), &random(), None, None);
    let refused =
        s.oidc.credential_token(&s.instance, s.tenant, &token_form(&wrong, &code), Some(&proof), attested).await;
    assert_eq!(refused.unwrap_err().code, "invalid_grant");
    let proof = openid4vci::dpop(&w.key, "POST", &token_uri, now(), &random(), None, None);
    let refused =
        s.oidc.credential_token(&s.instance, s.tenant, &token_form(&verifier, &code), Some(&proof), attested).await;
    assert_eq!(refused.unwrap_err().code, "invalid_grant", "used up by the wrong verifier");
    let p = pop(&w.key).await;
    let pushed = s
        .oidc
        .push_credential_authorization(
            &s.instance,
            s.tenant,
            &form,
            WalletHeaders { attestation: Some(&w.attestation), pop: Some(&p) },
        )
        .await
        .unwrap();
    let login = s.oidc.credential_authorize(&s.instance, s.tenant, None, pushed["request_uri"].as_str()).await.unwrap();
    let handle = login.split_once("#request=").unwrap().1.to_owned();
    let declined = redirect_query(&s.oidc.decide_credential_authorization(&s.instance, &handle, None).await.unwrap());
    assert_eq!(declined["error"], "access_denied");
    assert!(!declined.contains_key("code"));

    // The pre-authorized code flow needs an attestation too, now.
    let member = s.oidc.credential_types(s.tenant).await.unwrap()[0].id;
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap();
    let offer = Offer::from_json(&serde_json::from_str(&query_param(&made.uri, "credential_offer")).unwrap()).unwrap();
    let form = BTreeMap::from([
        ("grant_type".to_owned(), PRE_AUTHORIZED.to_owned()),
        ("pre-authorized_code".to_owned(), offer.pre_authorized.unwrap().0),
    ]);
    let proof = openid4vci::dpop(&w.key, "POST", &token_uri, now(), &random(), None, None);
    let refused = s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof), WalletHeaders::default()).await;
    assert_eq!(refused.unwrap_err().code, "invalid_client");

    // Off again: attestations are ignored, the request needs none.
    s.oidc.set_credential_issuer_settings(s.tenant, &IssuerSettings::default(), "test").await.unwrap();
    let (form, _) = authorization_form("anyone");
    s.oidc.push_credential_authorization(&s.instance, s.tenant, &form, WalletHeaders::default()).await.unwrap();
    // Unknown types and plain PKCE are refused.
    let mut unknown = form.clone();
    unknown.insert(
        "authorization_details".into(),
        json!([{"type": "openid_credential",
        "credential_configuration_id": "nothing"}])
        .to_string(),
    );
    assert!(
        s.oidc.push_credential_authorization(&s.instance, s.tenant, &unknown, WalletHeaders::default()).await.is_err()
    );
    let mut plain = form.clone();
    plain.insert("code_challenge_method".into(), "plain".into());
    assert!(
        s.oidc.push_credential_authorization(&s.instance, s.tenant, &plain, WalletHeaders::default()).await.is_err()
    );
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_presentation_over_the_digital_credentials_api_is_bound_to_the_origin(pool: PgPool) {
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap();
    let (credential, key) = redeem(&s, &made.uri, None, "member_sd_jwt", 1).await.remove(0);
    let held = Held::from_sd_jwt_vc("c1", &credential, &key, Value::Null).unwrap();
    let vct = s.oidc.vct(&s.instance, s.tenant, "member");
    let trust = TrustSettings {
        name: "Firma members".into(),
        format: "dc+sd-jwt".into(),
        credential_type: vct.clone(),
        anchors: vec![issuing_anchor(&s).await],
        subject_claims: vec![],
        trusted_list: None,
    };
    let trust = s.oidc.add_credential_trust(s.instance.id, &trust, "test").await.unwrap();
    let query = json!({"credentials": [{"id": "member", "format": "dc+sd-jwt", "meta": {"vct_values": [vct]},
        "claims": [{"path": ["email"]}]}]});
    // A registration certificate that registers the e-mail alone, and the registrar's dataset (KPR 0022, 9.3).
    let registered = |claim: &str| {
        let ca = TestCa::new("Registrar CA");
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let leaf = ca.issue("Registrar", &key.public_key(), &[]);
        let mut header = Map::new();
        header.insert("typ".into(), "rc-wrp+jwt".into());
        header.insert("x5c".into(), json!([kernoid_codec::base64::STANDARD.encode(&leaf)]));
        let claims = json!({"sub": "LEIXG-1", "name": "Firma", "iat": now(), "exp": now() + 3600,
            "credentials": [{"format": "dc+sd-jwt", "meta": {"vct_values": [vct]}, "claim": [{"path": [claim]}]}]});
        kernoid_crypt::jose::sign(&key, header, &claims)
    };
    let dataset = json!({"identifier": "LEIXG-1", "srvDescription": [{"lang": "en", "value": "Shop"}],
        "registryURI": "https://registrar.example/api", "intendedUseIdentifier": "use-1",
        "purpose": [{"lang": "en", "value": "Contact"}], "policyURI": "https://firma.de/privacy"});
    let mut purpose = PurposeSettings {
        name: "E-mail".into(),
        use_: Use::Check,
        query,
        trust: vec![trust],
        registration_certificate: Some(registered("name")),
        registrar_dataset: Some(dataset.clone()),
    };
    // Asking for more than is registered, a broken certificate, an incomplete dataset: refused.
    assert!(s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.is_err());
    purpose.registration_certificate = Some("not.a.jwt".into());
    assert!(s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.is_err());
    purpose.registration_certificate = Some(registered("email"));
    purpose.registrar_dataset = Some(json!({"identifier": "LEIXG-1"}));
    assert!(s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.is_err());
    purpose.registrar_dataset = Some(dataset);
    let purpose = s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.unwrap();
    let origin = s.oidc.issuer(&s.instance.primary_domain);

    let started = s.oidc.start_presentation(&s.instance, purpose, false, None, true).await.unwrap();
    assert!(started.uri.is_none());
    let request = started.request.clone().unwrap();
    // A wallet in another origin's page refuses the request; the request object is not served by request_uri.
    let anchors = access_anchors(&s).await;
    assert!(openid4vp::read_dc_api_request(&request, "https://evil.example", &anchors, now()).is_err());
    assert!(s.oidc.presentation_request(&s.instance, started.id, None).await.is_err());
    // An answer made for another origin is refused, and ends the transaction.
    let received = openid4vp::read_dc_api_request(&request, &origin, &anchors, now()).unwrap();
    // No `state` over the Digital Credentials API (OpenID4VP 1.0, A.2); the verifier says who it is.
    assert!(received.state.is_none());
    let formats: Vec<&str> = received.verifier_info.iter().map(|e| e["format"].as_str().unwrap()).collect();
    assert_eq!(formats, ["registration_cert", "registrar_dataset"]);
    let certificate =
        kernoid_credentials::registration::RegistrationCertificate::from_verifier_info(&received.verifier_info)
            .unwrap()
            .unwrap();
    assert!(certificate.beyond(&received.query).is_empty());
    let chosen = BTreeMap::from([("member".to_owned(), &held)]);
    let forged = holder::present_over_dc_api(&received, &chosen, now(), "https://evil.example").unwrap();
    let data: Map<String, Value> =
        received.respond(&forged).unwrap().into_iter().map(|(k, v)| (k, Value::String(v))).collect();
    assert!(s.oidc.receive_dc_api_presentation(&s.instance, started.id, &started.secret, &data).await.is_err());
    assert_eq!(s.oidc.presentation_state(s.instance.id, started.id, &started.secret).await.unwrap(), TxState::Failed);

    let started = s.oidc.start_presentation(&s.instance, purpose, false, None, true).await.unwrap();
    let received =
        openid4vp::read_dc_api_request(started.request.as_deref().unwrap(), &origin, &anchors, now()).unwrap();
    let token = holder::present_over_dc_api(&received, &chosen, now(), &origin).unwrap();
    let data: Map<String, Value> =
        received.respond(&token).unwrap().into_iter().map(|(k, v)| (k, Value::String(v))).collect();
    // Only the browser that started it hands the answer over; not by direct_post either.
    assert!(s.oidc.receive_dc_api_presentation(&s.instance, started.id, "kvp1.wrong", &data).await.is_err());
    assert!(s.oidc.receive_presentation(&s.instance, started.id, &data).await.is_err());
    s.oidc.receive_dc_api_presentation(&s.instance, started.id, &started.secret, &data).await.unwrap();
    let result = s.oidc.presentation_result(s.instance.id, started.id, &started.secret, None).await.unwrap();
    assert_eq!(result.credentials[0].claims, json!({"email": "alice@firma.de"}));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn anchors_come_from_a_signed_trusted_list(pool: PgPool) {
    use kernoid_crypt::pki::issue::{Algorithm as KeyAlgorithm, KeyPair, Params};
    use kernoid_passport::credentials::trusted_list::{GRANTED, TSL, sign_for_tests};
    use kernoid_passport::xml::keys::SigningKey as XmlKey;
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let made = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap();
    let (credential, key) = redeem(&s, &made.uri, None, "member_sd_jwt", 1).await.remove(0);
    let held = Held::from_sd_jwt_vc("c1", &credential, &key, Value::Null).unwrap();

    // The scheme operator's key; a list naming kernoid's issuing CA as a granted PID provider.
    let pair = KeyPair::generate(KeyAlgorithm::EcdsaP256).unwrap();
    let operator = Params::new(["tl.example"]).self_signed(&pair).unwrap().der().to_vec();
    let operator_key = XmlKey::from_pkcs8(pair.pkcs8_der()).unwrap();
    let issuing = kernoid_codec::x509::pem::decode_all(issuing_anchor(&s).await.as_bytes(), "CERTIFICATE").unwrap();
    let pid = "http://uri.etsi.org/Svc/Svctype/Provider/PID";
    let list = |next: &str| {
        format!(
            "<tsl:TrustServiceStatusList xmlns:tsl=\"{TSL}\"><tsl:SchemeInformation>\
             <tsl:TSLSequenceNumber>1</tsl:TSLSequenceNumber><tsl:SchemeTerritory>DE</tsl:SchemeTerritory>\
             <tsl:NextUpdate><tsl:dateTime>{next}</tsl:dateTime></tsl:NextUpdate></tsl:SchemeInformation>\
             <tsl:TrustServiceProviderList><tsl:TrustServiceProvider><tsl:TSPServices><tsl:TSPService>\
             <tsl:ServiceInformation><tsl:ServiceTypeIdentifier>{pid}</tsl:ServiceTypeIdentifier>\
             <tsl:ServiceDigitalIdentity><tsl:DigitalId><tsl:X509Certificate>{}</tsl:X509Certificate></tsl:DigitalId>\
             </tsl:ServiceDigitalIdentity><tsl:ServiceStatus>{GRANTED}</tsl:ServiceStatus></tsl:ServiceInformation>\
             </tsl:TSPService></tsl:TSPServices></tsl:TrustServiceProvider></tsl:TrustServiceProviderList>\
             </tsl:TrustServiceStatusList>",
            kernoid_codec::base64::STANDARD.encode(&issuing[0]),
        )
    };
    let signed = sign_for_tests(&list("2099-01-01T00:00:00Z"), &operator_key, &operator, &operator).unwrap();
    *s.list.lock().unwrap() = signed.clone();

    let vct = s.oidc.vct(&s.instance, s.tenant, "member");
    let source = TrustedListSource {
        url: format!("http://127.0.0.1:{}/tl.xml", s.port),
        signers: vec![kernoid_codec::x509::pem::encode("CERTIFICATE", &operator)],
        list_of_lists: false,
        territories: vec![],
        service_types: vec![pid.into()],
    };
    let settings = TrustSettings {
        name: "PID providers".into(),
        format: "dc+sd-jwt".into(),
        credential_type: vct.clone(),
        anchors: vec![],
        subject_claims: vec![],
        trusted_list: Some(source.clone()),
    };
    // Plain HTTP to a public name is refused; a list without signers too.
    let mut public = settings.clone();
    public.trusted_list.as_mut().unwrap().url = "http://tl.example/tl.xml".into();
    assert!(s.oidc.add_credential_trust(s.instance.id, &public, "test").await.is_err());
    let mut unsigned = settings.clone();
    unsigned.trusted_list.as_mut().unwrap().signers.clear();
    assert!(s.oidc.add_credential_trust(s.instance.id, &unsigned, "test").await.is_err());
    let trust = s.oidc.add_credential_trust(s.instance.id, &settings, "test").await.unwrap();
    let query = json!({"credentials": [{"id": "member", "format": "dc+sd-jwt", "meta": {"vct_values": [vct]},
        "claims": [{"path": ["email"]}]}]});
    let purpose = PurposeSettings {
        name: "E-mail".into(),
        use_: Use::Check,
        query,
        trust: vec![trust],
        registration_certificate: None,
        registrar_dataset: None,
    };
    let purpose = s.oidc.add_credential_purpose(s.tenant, &purpose, "test").await.unwrap();
    let check = || async {
        let started = s.oidc.start_presentation(&s.instance, purpose, false, None, false).await.unwrap();
        let params = answer(&s, started.uri.as_deref().unwrap(), &held).await;
        s.oidc.receive_presentation(&s.instance, started.id, &params).await
    };

    // Not read yet: no anchors, refused.
    assert!(check().await.is_err());
    assert_eq!(s.oidc.refresh_trusted_lists().await.unwrap(), 1);
    let info = s.oidc.credential_trust(s.instance.id, trust).await.unwrap();
    let state = info.list.clone().unwrap();
    assert_eq!((state.anchors, state.lists, state.error), (vec![issuing[0].clone()], 1, None));
    check().await.unwrap();
    // Not due again right away.
    assert_eq!(s.oidc.refresh_trusted_lists().await.unwrap(), 0);

    // A changed list fails its signature: the error is kept with the anchors read before.
    *s.list.lock().unwrap() = signed.replace("<tsl:TSLSequenceNumber>1<", "<tsl:TSLSequenceNumber>2<");
    s.oidc.refresh_trusted_list(s.instance.id, trust).await.unwrap();
    let state = s.oidc.credential_trust(s.instance.id, trust).await.unwrap().list.unwrap();
    assert!(state.error.unwrap().contains("changed"));
    assert_eq!(state.anchors.len(), 1);
    // A list past its NextUpdate gives no anchors.
    *s.list.lock().unwrap() =
        sign_for_tests(&list("2020-01-01T00:00:00Z"), &operator_key, &operator, &operator).unwrap();
    s.oidc.refresh_trusted_list(s.instance.id, trust).await.unwrap();
    assert!(
        s.oidc.credential_trust(s.instance.id, trust).await.unwrap().list.unwrap().error.unwrap().contains("current")
    );
    // A list signed by someone else.
    let other = KeyPair::generate(KeyAlgorithm::EcdsaP256).unwrap();
    let other_cert = Params::new(["evil.example"]).self_signed(&other).unwrap().der().to_vec();
    let other_key = XmlKey::from_pkcs8(other.pkcs8_der()).unwrap();
    *s.list.lock().unwrap() =
        sign_for_tests(&list("2099-01-01T00:00:00Z"), &other_key, &other_cert, &other_cert).unwrap();
    s.oidc.refresh_trusted_list(s.instance.id, trust).await.unwrap();
    assert!(s.oidc.credential_trust(s.instance.id, trust).await.unwrap().list.unwrap().error.is_some());

    // The same operator's list as a LoTE of ETSI TS 119 602 in JSON, with its compact JAdES signature.
    let lote = json!({"LoTE": {
        "ListAndSchemeInformation": {"LoTEVersionIdentifier": 1, "LoTESequenceNumber": 2,
            "SchemeOperatorName": [{"lang": "en", "value": "Operator"}], "SchemeTerritory": "DE",
            "ListIssueDateTime": "2026-12-01T00:00:00Z", "NextUpdate": "2099-01-01T00:00:00Z"},
        "TrustedEntitiesList": [{"TrustedEntityInformation": {"TEName": [{"lang": "en", "value": "kernoid"}]},
            "TrustedEntityServices": [{"ServiceInformation": {
                "ServiceName": [{"lang": "en", "value": "PID"}], "ServiceTypeIdentifier": pid,
                "ServiceDigitalIdentity": {"X509Certificates": [{"val": kernoid_codec::base64::STANDARD.encode(&issuing[0])}]}}}]}]
    }});
    let jose_key = SigningKey::from_pkcs8(pair.pkcs8_der()).unwrap();
    *s.list.lock().unwrap() = kernoid_passport::credentials::trusted_list::sign_lote_for_tests(
        &lote,
        &jose_key,
        &operator,
        Default::default(),
    );
    s.oidc.refresh_trusted_list(s.instance.id, trust).await.unwrap();
    let state = s.oidc.credential_trust(s.instance.id, trust).await.unwrap().list.unwrap();
    assert_eq!((state.anchors, state.error), (vec![issuing[0].clone()], None));
    check().await.unwrap();
}

/// A wallet's token for an offer of `credential_type` to alice: the access token and its DPoP key.
async fn access_token(s: &Setup, credential_type: Uuid) -> (String, SigningKey) {
    let made =
        s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, credential_type, false, "test").await.unwrap();
    let offer = Offer::from_json(&serde_json::from_str(&query_param(&made.uri, "credential_offer")).unwrap()).unwrap();
    let (code, _) = offer.pre_authorized.unwrap();
    let form = BTreeMap::from([
        ("grant_type".to_owned(), PRE_AUTHORIZED.to_owned()),
        ("pre-authorized_code".to_owned(), code),
    ]);
    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let token_uri = format!("{}/token", offer.credential_issuer);
    let proof = openid4vci::dpop(&dpop_key, "POST", &token_uri, now(), &random(), None, None);
    let token = s.oidc.credential_token(&s.instance, s.tenant, &form, Some(&proof), Default::default()).await.unwrap();
    (token["access_token"].as_str().unwrap().to_owned(), dpop_key)
}

/// The deferred credential endpoint with `access` and its DPoP key.
async fn deferred(
    s: &Setup,
    dpop_key: &SigningKey,
    access: &str,
    transaction: &str,
) -> Result<Issued, kernoid_passport::credentials::issuer::WalletError> {
    let issuer = s.oidc.credential_issuer(&s.instance, s.tenant);
    let proof = openid4vci::dpop(
        dpop_key,
        "POST",
        &format!("{issuer}/deferred_credential"),
        now(),
        &random(),
        Some(access),
        None,
    );
    let authorization = format!("DPoP {access}");
    let body = json!({"transaction_id": transaction});
    s.oidc.deferred_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &body).await
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn credentials_that_need_approval_come_later_and_inactive_accounts_lose_theirs(pool: PgPool) {
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let settings = TypeSettings {
        name: "badge".into(),
        title: "Badge".into(),
        claims: vec!["name".into()],
        formats: vec!["dc+sd-jwt".into()],
        lifetime_secs: 3600,
        approval: true,
    };
    let badge = s.oidc.add_credential_type(s.tenant, &settings, "test").await.unwrap();
    let issuer = s.oidc.credential_issuer(&s.instance, s.tenant);
    let metadata = s.oidc.credential_issuer_metadata(&s.instance, s.tenant).await.unwrap();
    assert_eq!(metadata["deferred_credential_endpoint"], format!("{issuer}/deferred_credential"));
    assert!(metadata.get("notification_endpoint").is_none());

    // The credential endpoint answers with a transaction; nothing is issued yet.
    let (access, dpop_key) = access_token(&s, badge).await;
    let nonce = s.oidc.credential_nonce(&s.instance, s.tenant).await.unwrap()["c_nonce"].as_str().unwrap().to_owned();
    let holder = SigningKey::generate(Algorithm::Es256).unwrap();
    let body = json!({"credential_configuration_id": "badge_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, &issuer, &nonce, now(), None)]}});
    let proof =
        openid4vci::dpop(&dpop_key, "POST", &format!("{issuer}/credential"), now(), &random(), Some(&access), None);
    let authorization = format!("DPoP {access}");
    let Issued::Deferred(answer) =
        s.oidc.issue_credentials(&s.instance, s.tenant, Some(&authorization), Some(&proof), &body).await.unwrap()
    else {
        panic!("issued at once");
    };
    assert_eq!(answer["interval"], 60);
    let transaction = answer["transaction_id"].as_str().unwrap().to_owned();
    assert!(s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap().is_empty());

    // While it waits: the same transaction again. Another key, another token, an unknown id: refused.
    assert!(matches!(deferred(&s, &dpop_key, &access, &transaction).await.unwrap(), Issued::Deferred(_)));
    let thief = SigningKey::generate(Algorithm::Es256).unwrap();
    assert_eq!(deferred(&s, &thief, &access, &transaction).await.unwrap_err().code, "invalid_token");
    assert_eq!(deferred(&s, &dpop_key, "kat1.other", &transaction).await.unwrap_err().code, "invalid_token");
    assert_eq!(deferred(&s, &dpop_key, &access, "unknown").await.unwrap_err().code, "invalid_transaction_id");

    // Approved: issued to the proof's key, once.
    let waiting = s.oidc.deferred_requests(s.tenant, None).await.unwrap();
    assert_eq!((waiting.len(), waiting[0].state.as_str(), waiting[0].count), (1, "pending", 1));
    s.oidc.decide_deferred(s.tenant, waiting[0].id, true).await.unwrap();
    assert!(s.oidc.decide_deferred(s.tenant, waiting[0].id, false).await.is_err(), "decided once");
    let Issued::Now(answer) = deferred(&s, &dpop_key, &access, &transaction).await.unwrap() else {
        panic!("still waiting");
    };
    let credential = answer["credentials"][0]["credential"].as_str().unwrap();
    Held::from_sd_jwt_vc("b", credential, &holder, Value::Null).unwrap();
    assert_eq!(s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap().len(), 1);
    assert_eq!(
        deferred(&s, &dpop_key, &access, &transaction).await.unwrap_err().code,
        "invalid_transaction_id",
        "answered once"
    );

    // Declined: denied.
    let (access, dpop_key) = access_token(&s, badge).await;
    let nonce = s.oidc.credential_nonce(&s.instance, s.tenant).await.unwrap()["c_nonce"].as_str().unwrap().to_owned();
    let body = json!({"credential_configuration_id": "badge_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, &issuer, &nonce, now(), None)]}});
    let proof =
        openid4vci::dpop(&dpop_key, "POST", &format!("{issuer}/credential"), now(), &random(), Some(&access), None);
    let Issued::Deferred(answer) = s
        .oidc
        .issue_credentials(&s.instance, s.tenant, Some(&format!("DPoP {access}")), Some(&proof), &body)
        .await
        .unwrap()
    else {
        panic!("issued at once");
    };
    let declined = answer["transaction_id"].as_str().unwrap().to_owned();
    let id = s.oidc.deferred_requests(s.tenant, None).await.unwrap()[0].id;
    s.oidc.decide_deferred(s.tenant, id, false).await.unwrap();
    assert_eq!(deferred(&s, &dpop_key, &access, &declined).await.unwrap_err().code, "credential_request_denied");

    // Deactivated: what alice holds is revoked – also after she is active again –, and her waiting request declined.
    redeem(
        &s,
        &s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap().uri,
        None,
        "member_sd_jwt",
        1,
    )
    .await;
    let (access, dpop_key) = access_token(&s, badge).await;
    let nonce = s.oidc.credential_nonce(&s.instance, s.tenant).await.unwrap()["c_nonce"].as_str().unwrap().to_owned();
    let body = json!({"credential_configuration_id": "badge_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, &issuer, &nonce, now(), None)]}});
    let proof =
        openid4vci::dpop(&dpop_key, "POST", &format!("{issuer}/credential"), now(), &random(), Some(&access), None);
    let Issued::Deferred(answer) = s
        .oidc
        .issue_credentials(&s.instance, s.tenant, Some(&format!("DPoP {access}")), Some(&proof), &body)
        .await
        .unwrap()
    else {
        panic!("issued at once");
    };
    let waiting = answer["transaction_id"].as_str().unwrap().to_owned();
    assert_eq!(s.oidc.revoke_inactive_credentials().await.unwrap(), 0, "alice is active");
    s.identity.set_account_active(s.alice, false, "test").await.unwrap();
    assert_eq!(s.oidc.revoke_inactive_credentials().await.unwrap(), 2);
    assert_eq!(s.oidc.revoke_inactive_credentials().await.unwrap(), 0, "once");
    s.identity.set_account_active(s.alice, true, "test").await.unwrap();
    let issued = s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap();
    assert!(issued.iter().all(|c| c.status == kernoid_credentials::status::INVALID), "{issued:?}");
    assert_eq!(deferred(&s, &dpop_key, &access, &waiting).await.unwrap_err().code, "credential_request_denied");
}

/// One token issues once, however many requests bring it at the same moment.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_access_token_issues_once_at_the_same_time_too(pool: PgPool) {
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let (access, dpop_key) = access_token(&s, member).await;
    let one = || credential(&s, &dpop_key, &access, "member_sd_jwt");
    let (a, b, c, d) = tokio::join!(one(), one(), one(), one());
    let answers = [a, b, c, d];
    assert_eq!(answers.iter().filter(|a| a.is_ok()).count(), 1, "{answers:?}");
    assert!(answers.iter().all(|a| a.as_ref().err().is_none_or(|e| e == "invalid_token")), "{answers:?}");
    assert_eq!(s.oidc.issued_credentials(s.tenant, Some(s.alice)).await.unwrap().len(), 1);
}

/// Revoked is final, also when somebody sets another status in the same moment.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_revocation_is_not_lost_to_another_change(pool: PgPool) {
    use kernoid_credentials::status;
    let s = setup(&pool).await;
    let member = member_type(&s).await;
    let offer = s.oidc.make_credential_offer(&s.instance, s.tenant, s.alice, member, false, "test").await.unwrap();
    redeem(&s, &offer.uri, None, "member_sd_jwt", 5).await;
    for credential in s.oidc.issued_credentials(s.tenant, None).await.unwrap() {
        let set = |value| s.oidc.set_issued_status(s.tenant, credential.id, value, "test");
        let (revoked, ..) = tokio::join!(
            set(status::INVALID),
            set(status::SUSPENDED),
            set(status::VALID),
            set(status::SUSPENDED),
            set(status::VALID)
        );
        // Revoking may lose to the others and be asked for again; once it was done, it stays.
        if revoked.is_err() {
            set(status::INVALID).await.unwrap();
        }
        assert!(set(status::VALID).await.is_err());
        let all = s.oidc.issued_credentials(s.tenant, None).await.unwrap();
        assert_eq!(all.iter().find(|c| c.id == credential.id).unwrap().status, status::INVALID);
    }
}
