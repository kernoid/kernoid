// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials over HTTP (KPR 0022): the administration in REST and GraphQL with its permissions, and a wallet
//! – the kit's functions – taking a credential through the issuer's endpoints and finding its status list; against
//! PostgreSQL, set `DATABASE_URL` as for the other tests.
#![cfg(feature = "eudi")]

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Principal, Role},
};
use kernoid_config::{Blob, Http};
use kernoid_credentials::{
    holder::Held,
    openid4vci::{self, AuthorizationRequest, Offer, PRE_AUTHORIZED},
    openid4vp::{form_decode, form_encode},
};
use kernoid_crypt::jose::{Algorithm, SigningKey, unb64};
use kernoid_passport::Oidc;
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

struct Setup {
    app: Router,
    tenant: Uuid,
    bob: Uuid,
}

async fn setup(pool: &PgPool) -> Setup {
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let mut accounts = Vec::new();
    for address in ["alice@firma.de", "bob@firma.de"] {
        let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, "test").await.unwrap();
        identity.set_password(account, PASSWORD, "test").await.unwrap();
        accounts.push(account);
    }
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(accounts[0]), &admin, "test").await.unwrap();
    let oidc = Oidc::new(events, main.clone(), "https");
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main));
    let state = AppState::new(pool.clone(), BlobStore::from_config(&Blob::Memory, keys).unwrap(), identity, oidc);
    Setup { app: router(state, Router::new(), &Http::default()), tenant, bob: accounts[1] }
}

/// A request to the app: its status, headers and body.
async fn send(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, String)>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(path).header("host", HOST);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = match body {
        Some((kind, body)) => request.header(header::CONTENT_TYPE, kind).body(Body::from(body)),
        None => request.body(Body::empty()),
    };
    let response = app.clone().oneshot(request.unwrap()).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    (status, headers, response.into_body().collect().await.unwrap().to_bytes().to_vec())
}

async fn json_call(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let bearer = token.map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = bearer.iter().map(|b| ("authorization", b.as_str())).collect();
    let (status, _, bytes) = send(app, method, path, &headers, body.map(|b| ("application/json", b.to_string()))).await;
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn login(app: &Router, address: &str) -> String {
    let body = json!({ "address": address, "password": PASSWORD });
    let (_, session) = json_call(app, "POST", "/v1/sessions", None, Some(body)).await;
    session["token"].as_str().unwrap().to_owned()
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_wallet_takes_a_credential_the_tenant_offers(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = login(&s.app, "alice@firma.de").await;
    let bob = login(&s.app, "bob@firma.de").await;

    // Types: the administrator adds one, an ordinary account may not.
    let kind = json!({"name": "member", "title": "Member of Firma", "claims": ["tenant", "name", "email"],
        "formats": ["dc+sd-jwt", "mso_mdoc"], "lifetime_secs": 3600});
    assert_eq!(
        json_call(&s.app, "POST", "/v1/credentials/types", Some(&bob), Some(kind.clone())).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, created) = json_call(&s.app, "POST", "/v1/credentials/types", Some(&alice), Some(kind)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let kind = created["id"].as_str().unwrap().to_owned();
    let bad = json!({"name": "Not A Slug", "title": "x", "claims": ["password"], "formats": ["dc+sd-jwt"], "lifetime_secs": 3600});
    assert_eq!(
        json_call(&s.app, "POST", "/v1/credentials/types", Some(&alice), Some(bad)).await.0,
        StatusCode::BAD_REQUEST
    );

    // GraphQL lists the same.
    let query = json!({"query": "{ credentialTypes { items { id name formats } } }"});
    let (_, answer) = json_call(&s.app, "POST", "/graphql", Some(&alice), Some(query)).await;
    assert_eq!(answer["data"]["credentialTypes"]["items"][0]["id"], kind.as_str(), "{answer}");

    // An offer for Bob.
    let offer = json!({"account": s.bob.to_string(), "credential_type": kind, "tx_code": false});
    assert_eq!(
        json_call(&s.app, "POST", "/v1/credentials/offers", Some(&bob), Some(offer.clone())).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, made) = json_call(&s.app, "POST", "/v1/credentials/offers", Some(&alice), Some(offer)).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert!(made["tx_code"].is_null());
    let uri = made["uri"].as_str().unwrap();
    let query = form_decode(uri.split_once('?').unwrap().1).unwrap();
    let offer = Offer::from_json(&serde_json::from_str(&query["credential_offer"]).unwrap()).unwrap();
    let issuer = offer.credential_issuer.clone();
    assert_eq!(issuer, format!("https://{HOST}/credentials/{}", s.tenant));
    let path = |endpoint: &str| format!("/credentials/{}/{endpoint}", s.tenant);

    // The wallet: metadata, token with DPoP, nonce, credential.
    let (status, metadata) = json_call(
        &s.app,
        "GET",
        &format!("/.well-known/openid-credential-issuer/credentials/{}", s.tenant),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(metadata["credential_issuer"], issuer.as_str());
    assert_eq!(metadata["credential_endpoint"], format!("{issuer}/credential"));
    let (_, server) = json_call(
        &s.app,
        "GET",
        &format!("/.well-known/oauth-authorization-server/credentials/{}", s.tenant),
        None,
        None,
    )
    .await;
    assert_eq!(server["token_endpoint"], format!("{issuer}/token"));

    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let (code, _) = offer.pre_authorized.unwrap();
    let form = form_encode(&[("grant_type", PRE_AUTHORIZED), ("pre-authorized_code", &code)]);
    let form_type = "application/x-www-form-urlencoded";
    let (status, _, body) = send(&s.app, "POST", &path("token"), &[], Some((form_type, form.clone()))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no DPoP");
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["error"], "invalid_dpop_proof");
    let proof =
        openid4vci::dpop(&dpop_key, "POST", &format!("{issuer}/token"), now(), &Uuid::new_v4().to_string(), None, None);
    let (status, headers, body) =
        send(&s.app, "POST", &path("token"), &[("dpop", &proof)], Some((form_type, form.clone()))).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let token: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(token["token_type"], "DPoP");
    let access = token["access_token"].as_str().unwrap().to_owned();
    // The code was used.
    let proof =
        openid4vci::dpop(&dpop_key, "POST", &format!("{issuer}/token"), now(), &Uuid::new_v4().to_string(), None, None);
    assert_eq!(
        send(&s.app, "POST", &path("token"), &[("dpop", &proof)], Some((form_type, form))).await.0,
        StatusCode::BAD_REQUEST
    );

    let (status, nonce) = json_call(&s.app, "POST", &path("nonce"), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let nonce = nonce["c_nonce"].as_str().unwrap();
    let holder = SigningKey::generate(Algorithm::Es256).unwrap();
    let request = json!({"credential_configuration_id": "member_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, &issuer, nonce, now(), None)]}});
    let proof = openid4vci::dpop(
        &dpop_key,
        "POST",
        &format!("{issuer}/credential"),
        now(),
        &Uuid::new_v4().to_string(),
        Some(&access),
        None,
    );
    let authorization = format!("DPoP {access}");
    let (status, _, body) = send(
        &s.app,
        "POST",
        &path("credential"),
        &[("authorization", &authorization), ("dpop", &proof)],
        Some(("application/json", request.to_string())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let answer: Value = serde_json::from_slice(&body).unwrap();
    let credential = answer["credentials"][0]["credential"].as_str().unwrap();
    let held = Held::from_sd_jwt_vc("c", credential, &holder, Value::Null).unwrap();
    assert_eq!(held.claims["email"], "bob@firma.de");

    // Its status list, as JWT and CWT.
    let payload = credential.split('~').next().unwrap().split('.').nth(1).unwrap();
    let payload: Value = serde_json::from_slice(&unb64(payload).unwrap()).unwrap();
    let list = payload["status"]["status_list"]["uri"].as_str().unwrap();
    let list = list.strip_prefix(&format!("https://{HOST}")).unwrap();
    let (status, headers, _) = send(&s.app, "GET", list, &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/statuslist+jwt");
    let (status, headers, _) = send(&s.app, "GET", list, &[("accept", "application/statuslist+cwt")], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/statuslist+cwt");

    // The administration sees it and suspends it; Bob may not.
    let (_, issued) =
        json_call(&s.app, "GET", &format!("/v1/credentials/issued?account={}", s.bob), Some(&alice), None).await;
    let id = issued["items"][0]["id"].as_str().unwrap().to_owned();
    let status_path = format!("/v1/credentials/issued/{id}/status");
    assert_eq!(
        json_call(&s.app, "PUT", &status_path, Some(&bob), Some(json!({"status": 1}))).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_call(&s.app, "PUT", &status_path, Some(&alice), Some(json!({"status": 2}))).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, issued) = json_call(&s.app, "GET", "/v1/credentials/issued", Some(&alice), None).await;
    assert_eq!(issued["items"][0]["status"], 2);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn unknown_transactions_and_purposes_are_not_found(pool: PgPool) {
    let s = setup(&pool).await;
    let unknown = Uuid::now_v7();
    assert_eq!(
        send(&s.app, "GET", &format!("/credentials/requests/{unknown}"), &[], None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(send(&s.app, "GET", "/credentials/requests/not-an-id", &[], None).await.0, StatusCode::NOT_FOUND);
    let form = ("application/x-www-form-urlencoded", "response=x".to_owned());
    assert_eq!(
        send(&s.app, "POST", &format!("/credentials/responses/{unknown}"), &[], Some(form)).await.0,
        StatusCode::NOT_FOUND
    );
    let start = json!({"purpose": unknown.to_string()});
    assert_eq!(
        json_call(&s.app, "POST", "/v1/credentials/presentations", None, Some(start)).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, logins) = json_call(&s.app, "GET", "/v1/credentials/logins", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(logins, json!([]));
    // The instance's keys need `instance.read`; a tenant administrator has none.
    let alice = login(&s.app, "alice@firma.de").await;
    assert_eq!(json_call(&s.app, "GET", "/v1/credentials/keys", Some(&alice), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(json_call(&s.app, "GET", "/v1/account/credential-links", Some(&alice), None).await.1, json!([]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_wallet_is_authorized_by_the_person_through_the_login_ui(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = login(&s.app, "alice@firma.de").await;
    let bob = login(&s.app, "bob@firma.de").await;
    let kind = json!({"name": "member", "title": "Member of Firma", "claims": ["email"],
        "formats": ["dc+sd-jwt"], "lifetime_secs": 3600});
    assert_eq!(
        json_call(&s.app, "POST", "/v1/credentials/types", Some(&alice), Some(kind)).await.0,
        StatusCode::CREATED
    );

    // The issuer's settings: Bob may not change them, required needs attesters, REST and GraphQL agree.
    let (status, settings) = json_call(&s.app, "GET", "/v1/credentials/issuer", Some(&alice), None).await;
    assert_eq!((status, settings), (StatusCode::OK, json!({"wallet_attestation": "off", "attesters": []})));
    let required = json!({"wallet_attestation": "required"});
    assert_eq!(
        json_call(&s.app, "PUT", "/v1/credentials/issuer", Some(&bob), Some(required.clone())).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_call(&s.app, "PUT", "/v1/credentials/issuer", Some(&alice), Some(required)).await.0,
        StatusCode::BAD_REQUEST
    );
    let query = json!({"query": "{ credentialIssuerSettings { walletAttestation attesters } }"});
    let (_, answer) = json_call(&s.app, "POST", "/graphql", Some(&alice), Some(query)).await;
    assert_eq!(answer["data"]["credentialIssuerSettings"]["walletAttestation"], "off", "{answer}");

    // The wallet pushes its request, the browser goes to the login UI.
    let issuer = format!("https://{HOST}/credentials/{}", s.tenant);
    let (_, server) = json_call(
        &s.app,
        "GET",
        &format!("/.well-known/oauth-authorization-server/credentials/{}", s.tenant),
        None,
        None,
    )
    .await;
    assert_eq!(server["pushed_authorization_request_endpoint"], format!("{issuer}/par"));
    assert_eq!(server["code_challenge_methods_supported"], json!(["S256"]));
    let verifier = kernoid_crypt::pkce::verifier().unwrap();
    let request = AuthorizationRequest {
        client_id: "wallet".into(),
        redirect_uri: "https://wallet.example/cb".into(),
        code_challenge: kernoid_crypt::pkce::challenge(&verifier),
        state: Some("s1".into()),
        scopes: vec![],
        configuration_ids: vec!["member_sd_jwt".into()],
        issuer_state: None,
    };
    let form_type = "application/x-www-form-urlencoded";
    let path = |endpoint: &str| format!("/credentials/{}/{endpoint}", s.tenant);
    let form = openid4vci::authorization_request_form(&request);
    let (status, _, body) = send(&s.app, "POST", &path("par"), &[], Some((form_type, form))).await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let pushed: Value = serde_json::from_slice(&body).unwrap();
    let request_uri = pushed["request_uri"].as_str().unwrap();
    let authorize = format!(
        "{}?client_id=wallet&request_uri={}",
        path("authorize"),
        form_encode(&[("x", request_uri)]).split_once('=').unwrap().1
    );
    let (status, headers, _) = send(&s.app, "GET", &authorize, &[], None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers[header::LOCATION].to_str().unwrap();
    let handle = location.split_once("/login/wallet#request=").unwrap().1;
    // Used once.
    assert_eq!(send(&s.app, "GET", &authorize, &[], None).await.0, StatusCode::BAD_REQUEST);

    // The login UI shows it; approving needs a session.
    let (status, view) =
        json_call(&s.app, "POST", "/v1/credentials/authorization", None, Some(json!({"request": handle}))).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!((view["type_name"].as_str(), view["attested"].as_bool()), (Some("member"), Some(false)));
    let approve = json!({"request": handle});
    assert_eq!(
        json_call(&s.app, "POST", "/v1/credentials/authorization/approve", None, Some(approve.clone())).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, decided) =
        json_call(&s.app, "POST", "/v1/credentials/authorization/approve", Some(&bob), Some(approve)).await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let redirect = decided["redirect"].as_str().unwrap();
    let answer = form_decode(redirect.split_once('?').unwrap().1).unwrap();
    assert_eq!((answer["state"].as_str(), answer["iss"].as_str()), ("s1", issuer.as_str()));

    // The token for the code, then Bob's credential.
    let dpop_key = SigningKey::generate(Algorithm::Es256).unwrap();
    let form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &answer["code"]),
        ("redirect_uri", "https://wallet.example/cb"),
        ("code_verifier", &verifier),
    ]);
    let proof =
        openid4vci::dpop(&dpop_key, "POST", &format!("{issuer}/token"), now(), &Uuid::new_v4().to_string(), None, None);
    let (status, _, body) = send(&s.app, "POST", &path("token"), &[("dpop", &proof)], Some((form_type, form))).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let access = serde_json::from_slice::<Value>(&body).unwrap()["access_token"].as_str().unwrap().to_owned();
    let (_, nonce) = json_call(&s.app, "POST", &path("nonce"), None, None).await;
    let holder = SigningKey::generate(Algorithm::Es256).unwrap();
    let body = json!({"credential_configuration_id": "member_sd_jwt",
        "proofs": {"jwt": [openid4vci::proof(&holder, &issuer, nonce["c_nonce"].as_str().unwrap(), now(), None)]}});
    let proof = openid4vci::dpop(
        &dpop_key,
        "POST",
        &format!("{issuer}/credential"),
        now(),
        &Uuid::new_v4().to_string(),
        Some(&access),
        None,
    );
    let authorization = format!("DPoP {access}");
    let (status, _, body) = send(
        &s.app,
        "POST",
        &path("credential"),
        &[("authorization", &authorization), ("dpop", &proof)],
        Some(("application/json", body.to_string())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let answer: Value = serde_json::from_slice(&body).unwrap();
    let held =
        Held::from_sd_jwt_vc("c", answer["credentials"][0]["credential"].as_str().unwrap(), &holder, Value::Null);
    assert_eq!(held.unwrap().claims["email"], "bob@firma.de");
}
