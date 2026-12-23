// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a service account's token to administer opens over HTTP, and what it does not (KPR 0024, 6), against
//! PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Principal, Role},
};
use kernoid_config::{Blob, Http};
use kernoid_passport::Oidc;
use kernoid_server::{
    AppState,
    notify::{AccountRecipients, TenantSealer},
    router,
};
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key, events::EventStore};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const HOST: &str = "login.firma.de";
const NOBODY: &str = "01900000-0000-7000-8000-000000000000";

struct Setup {
    app: Router,
    identity: Identity,
    tenant: Uuid,
    alice: Uuid,
    robot: Uuid,
    secret: String,
}

async fn setup(pool: &PgPool) -> Setup {
    kernoid_platform::notify::migrate(&pool.clone().into()).await.unwrap();
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let address = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice", "test").await.unwrap();
    let robot = identity.add_service(tenant, "Robot", "test").await.unwrap();
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(robot), &admin, "test").await.unwrap();
    let (_, secret) = identity.add_service_secret(robot, None, "test").await.unwrap();
    let oidc = Oidc::new(events, main.clone(), "https");
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys.clone()).unwrap();
    let recipients = Arc::new(AccountRecipients::new(pool.clone(), "https", None));
    let sealer = Arc::new(TenantSealer::new(keys, main));
    let notify = kernoid_platform::notify::Notify::new(pool.clone(), recipients, sealer);
    let state = AppState::new(pool.clone(), blobs, identity.clone(), oidc).with_notify(notify);
    Setup { app: router(state, Router::new(), &Http::default()), identity, tenant, alice, robot, secret }
}

async fn send(app: &Router, request: Request<Body>) -> (u16, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn token(s: &Setup, scope: &str) -> String {
    let form = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
        s.robot,
        s.secret,
        scope.replace(':', "%3A").replace(' ', "+")
    );
    let request = Request::post("/oauth/v2/token")
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (status, body) = send(&s.app, request).await;
    assert_eq!(status, 200, "{body}");
    body["access_token"].as_str().unwrap().to_owned()
}

async fn call(s: &Setup, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("content-type", "application/json");
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    send(&s.app, request.body(body).unwrap()).await
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn it_administers_over_rest_and_graphql(pool: PgPool) {
    let s = setup(&pool).await;
    let token = token(&s, "urn:kernoid:admin").await;
    let (status, accounts) = call(&s, &token, "GET", "/v1/accounts", Value::Null).await;
    assert_eq!(status, 200, "{accounts}");
    let (status, _) = call(&s, &token, "POST", "/v1/groups", json!({ "name": "Sales" })).await;
    assert_eq!(status, 201);
    let query = json!({ "query": "{ groups { items { name } next } }" });
    let (_, answer) = call(&s, &token, "POST", "/graphql", query).await;
    assert_eq!(answer["data"]["groups"], json!({ "items": [{ "name": "Sales" }], "next": null }), "{answer}");
    // The audit log names the service account.
    let creator = sqlx::query_scalar!("SELECT creator FROM events WHERE event_type = 'group.added'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(creator, format!("account:{}", s.robot));
    // A tenant's administrator is none of the instance.
    assert_eq!(call(&s, &token, "GET", "/v1/instance/tenants", Value::Null).await.0, 403);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn it_opens_nothing_else(pool: PgPool) {
    let s = setup(&pool).await;
    let token = token(&s, "urn:kernoid:admin").await;
    // An account's own things and its sessions – every operation the API describes for them.
    let description = serde_json::to_value(kernoid_server::openapi()).unwrap();
    let mut tried = 0;
    for (path, operations) in description["paths"].as_object().unwrap() {
        let own = ["/v1/account", "/v1/sessions/current", "/v1/avatars"];
        if path != "/v1/sessions" && !own.iter().any(|own| path == own || path.starts_with(&format!("{own}/"))) {
            continue;
        }
        let path = path.split('/').map(|part| if part.starts_with('{') { NOBODY } else { part });
        let path = path.collect::<Vec<_>>().join("/");
        for (method, operation) in operations.as_object().unwrap() {
            let (status, body) = call(&s, &token, &method.to_uppercase(), &path, Value::Null).await;
            // What lacks a body or a parameter may be refused for that first.
            let needs = |parameter: &Value| parameter["in"] == "query" && parameter["required"] == true;
            let incomplete = !operation["requestBody"].is_null()
                || operation["parameters"].as_array().is_some_and(|parameters| parameters.iter().any(needs));
            assert!(status == 401 || incomplete && status / 100 == 4, "{method} {path}: {status} {body}");
            tried += 1;
        }
    }
    assert!(tried > 40, "only {tried} operations");
    for (method, path, body) in [
        ("PATCH", "/v1/account", json!({ "display_name": "Mine" })),
        ("POST", "/v1/account/app-passwords", json!({ "name": "Mine" })),
        ("PUT", "/v1/account/language", json!({ "language": "de" })),
        // Data and other protocols.
        ("GET", "/jmap/session", Value::Null),
        ("POST", "/jmap/api", json!({ "using": [], "methodCalls": [] })),
        ("GET", "/oidc/v1/userinfo", Value::Null),
        ("GET", "/scim/v2/Users", Value::Null),
        ("PROPFIND", "/dav/", Value::Null),
        ("PROPFIND", "/webdav/", Value::Null),
    ] {
        let (status, body) = call(&s, &token, method, path, body).await;
        assert_eq!(status, 401, "{method} {path}: {body}");
    }
    let me = json!({ "query": "{ me { id } }" });
    let (_, answer) = call(&s, &token, "POST", "/graphql", me).await;
    assert!(answer["errors"].is_array(), "{answer}");
    // Nor is it a password or a cookie.
    let basic = kernoid_codec::base64::STANDARD.encode(format!("alice@firma.de:{token}"));
    let cookie = Request::get("/v1/accounts")
        .header("host", HOST)
        .header("cookie", format!("__Host-kernoid-session={token}"))
        .header("kernoid-csrf", "1")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&s.app, cookie).await.0, 401);
    let password = Request::get("/jmap/session")
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&s.app, password).await.0, 401);
    // It logs in as nobody, and gets itself nothing that lasts longer.
    let body = json!({ "address": s.robot.to_string(), "password": s.secret });
    assert_eq!(call(&s, &token, "POST", "/v1/sessions", body).await.0, 401);
    let own = format!("/v1/service-accounts/{}/secrets", s.robot);
    assert_eq!(call(&s, &token, "POST", &own, json!({})).await.0, 400);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn it_ends_with_what_it_hangs_on(pool: PgPool) {
    let s = setup(&pool).await;
    let bearer = token(&s, "urn:kernoid:admin urn:kernoid:admin:permission:directory.read").await;
    let status = async || call(&s, &bearer, "GET", "/v1/accounts", Value::Null).await.0;
    assert_eq!(status().await, 200);
    assert_eq!(call(&s, &bearer, "POST", "/v1/groups", json!({ "name": "Sales" })).await.0, 403);
    let admin = Role::parse("tenant_admin").unwrap();
    // The person takes over as the administrator; the program loses its role.
    s.identity.grant_role(s.tenant, Principal::Account(s.alice), &admin, "test").await.unwrap();
    s.identity.revoke_role(s.tenant, Principal::Account(s.robot), &admin, "test").await.unwrap();
    assert_eq!(status().await, 403);
    s.identity.grant_role(s.tenant, Principal::Account(s.robot), &admin, "test").await.unwrap();
    assert_eq!(status().await, 200);
    let secret = s.identity.service_secrets(s.robot).await.unwrap()[0].id;
    s.identity.remove_service_secret(s.robot, secret, "test").await.unwrap();
    assert_eq!(status().await, 401);
}
