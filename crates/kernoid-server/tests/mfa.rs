// SPDX-License-Identifier: AGPL-3.0-or-later
//! TOTP and passkeys over HTTP, against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::sync::Arc;

use aws_lc_rs::hmac;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::passkey::{soft::SoftPasskey, webauthn::ES256};
use kernoid_accounts::{Address, DomainName, Identity};
use kernoid_config::{Blob, Http};
use kernoid_passport::Oidc;
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

async fn app(pool: &PgPool) -> (Router, uuid::Uuid) {
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let oidc = Oidc::new(events, main, "https");
    let state = AppState::new(pool.clone(), BlobStore::from_config(&Blob::Memory, keys).unwrap(), identity, oidc);
    (router(state, Router::new(), &Http::default()), alice)
}

async fn call(app: &Router, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path).header("host", HOST);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.clone().oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn login(app: &Router) -> String {
    let (_, body) =
        call(app, "POST", "/v1/sessions", None, Some(json!({ "address": "alice@firma.de", "password": PASSWORD })))
            .await;
    body["token"].as_str().unwrap().to_owned()
}

fn totp(secret: &str, offset: i64) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buffer, mut bits, mut key) = (0u32, 0, Vec::new());
    for c in secret.chars() {
        buffer = (buffer << 5) | ALPHABET.find(c).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((buffer >> bits) as u8);
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 30;
    let mac = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key),
        &((now as i64 + offset) as u64).to_be_bytes(),
    );
    let mac = mac.as_ref();
    let at = usize::from(mac[19] & 0x0f);
    format!("{:06}", u32::from_be_bytes([mac[at] & 0x7f, mac[at + 1], mac[at + 2], mac[at + 3]]) % 1_000_000)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn totp_over_http(pool: PgPool) {
    let (app, _) = app(&pool).await;
    let token = login(&app).await;
    let (status, setup) = call(&app, "POST", "/v1/account/totp", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let secret = setup["secret"].as_str().unwrap();
    assert!(setup["uri"].as_str().unwrap().starts_with("otpauth://totp/Firma%3Aalice%40firma.de?"));

    let (status, _) =
        call(&app, "POST", "/v1/account/totp/confirm", Some(&token), Some(json!({ "code": "000000" }))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) =
        call(&app, "POST", "/v1/account/totp/confirm", Some(&token), Some(json!({ "code": totp(secret, 0) }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // A new login checks the second factor: before that it reaches nothing of the account's.
    let second = login(&app).await;
    for path in ["/v1/account/consents", "/v1/account/app-passwords", "/v1/sessions"] {
        let (status, problem) = call(&app, "GET", path, Some(&second), None).await;
        let asked = (StatusCode::UNAUTHORIZED, Some("urn:kernoid:problem:mfa-required"));
        assert_eq!((status, problem["type"].as_str()), asked, "{path}");
    }
    let (status, problem) = call(&app, "GET", "/jmap/session", Some(&second), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(problem["type"], "urn:kernoid:problem:mfa-required", "the data say it, too");
    assert_eq!(call(&app, "GET", "/v1/sessions/current", Some(&second), None).await.0, StatusCode::OK);
    let (status, session) =
        call(&app, "POST", "/v1/sessions/current/totp", Some(&second), Some(json!({ "code": totp(secret, 1) }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(session["checks"], json!(["password", "totp"]));

    // Changing how one logs in needs a recent session.
    sqlx::query!("UPDATE sessions SET created_at = now() - interval '20 minutes'").execute(&pool).await.unwrap();
    let (status, problem) = call(&app, "DELETE", "/v1/account/totp", Some(&second), None).await;
    assert_eq!(
        (status, problem["type"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("urn:kernoid:problem:login-required"))
    );
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn passkeys_over_http(pool: PgPool) {
    let (app, alice) = app(&pool).await;
    let token = login(&app).await;
    let origin = "https://login.firma.de";
    let mut authenticator = SoftPasskey::new(ES256);

    let (status, start) = call(&app, "POST", "/v1/account/passkeys/start", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(start["options"]["publicKey"]["rp"]["id"], HOST, "the instance is the relying party");
    let credential = authenticator.register(origin, &start["options"]);
    let answer = json!({ "challenge_id": start["challenge_id"], "name": "Laptop", "credential": credential });
    let (status, created) = call(&app, "POST", "/v1/account/passkeys/finish", Some(&token), Some(answer)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, list) = call(&app, "GET", "/v1/account/passkeys", Some(&token), None).await;
    assert_eq!(list[0]["name"], "Laptop");
    assert_eq!(list[0]["id"], created["id"]);

    // Logging in with the passkey alone.
    let (_, start) = call(&app, "POST", "/v1/sessions/passkey/start", None, None).await;
    assert_eq!(start["options"]["publicKey"]["allowCredentials"], json!([]));
    assert_eq!(start["options"]["mediation"], "conditional");
    // A discoverable passkey sends the handle it was registered with: the account's id.
    let assertion = authenticator.authenticate(origin, &start["options"]);
    assert_eq!(assertion["response"]["userHandle"], kernoid_accounts::passkey::webauthn::encode(alice.as_bytes()));
    let answer = json!({ "challenge_id": start["challenge_id"], "credential": assertion });
    let (status, session) = call(&app, "POST", "/v1/sessions/passkey/finish", None, Some(answer.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, current) = call(&app, "GET", "/v1/sessions/current", Some(session["token"].as_str().unwrap()), None).await;
    assert_eq!(current["checks"], json!(["passkey"]));
    // The same answer again: the challenge is gone.
    assert_eq!(call(&app, "POST", "/v1/sessions/passkey/finish", None, Some(answer)).await.0, StatusCode::UNAUTHORIZED);

    // The password alone does not remove what is asked for beside it.
    let passkey = format!("/v1/account/passkeys/{}", created["id"].as_str().unwrap());
    let weak = login(&app).await;
    let (status, problem) = call(&app, "DELETE", &passkey, Some(&weak), None).await;
    assert_eq!(
        (status, problem["type"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("urn:kernoid:problem:mfa-required"))
    );
    let strong = session["token"].as_str();
    assert_eq!(call(&app, "DELETE", &passkey, strong, None).await.0, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn openapi_lists_the_mfa_routes(pool: PgPool) {
    let (app, _) = app(&pool).await;
    let (_, openapi) = call(&app, "GET", "/openapi.json", None, None).await;
    for path in
        ["/v1/account/totp", "/v1/account/passkeys/start", "/v1/sessions/passkey/finish", "/v1/sessions/current/totp"]
    {
        assert!(openapi["paths"][path].is_object(), "{path}");
    }
}
