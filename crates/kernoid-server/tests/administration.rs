// SPDX-License-Identifier: AGPL-3.0-or-later
//! The conventions of the administration API over HTTP (KPR 0024, 4) – lists in parts, idempotency keys, versions,
//! objects by id – and a new password through the contact address (KPR 0003, 14), against PostgreSQL; set
//! `DATABASE_URL` as for the other crates' tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Principal, Role},
};
use kernoid_config::{Blob, Http};
use kernoid_passport::Oidc;
use kernoid_server::{AppState, router};
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key, events::EventStore};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

struct Setup {
    app: Router,
    identity: Identity,
    instance: Uuid,
    tenant: Uuid,
    alice: Uuid,
    token: String,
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
    let address = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(alice), &admin, "test").await.unwrap();
    let oidc = Oidc::new(events, main.clone(), "https");
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main));
    let blobs = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    // A sender and a relay nobody answers at: what is sent is lost, that it is offered is what counts here.
    let relay = kernoid_config::SmtpRelay {
        host: "127.0.0.1".into(),
        port: 9,
        implicit_tls: false,
        username: None,
        password: None,
    };
    let state = AppState::new(pool.clone(), blobs, identity.clone(), oidc)
        .with_notifications("no-reply@firma.de".into())
        .with_notification_relay(&relay);
    let mut s = Setup {
        app: router(state, Router::new(), &Http::default()),
        identity,
        instance,
        tenant,
        alice,
        token: String::new(),
    };
    s.token = login(&s, PASSWORD).await.1["token"].as_str().unwrap().to_owned();
    s
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

async fn call(s: &Setup, method: &str, path: &str, headers: &[(&str, &str)], body: Value) -> Answer {
    let mut request = Request::builder().method(method).uri(path).header("host", HOST);
    if !s.token.is_empty() {
        request = request.header(header::AUTHORIZATION, format!("Bearer {}", s.token));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    let request = request.header("content-type", "application/json").body(body).unwrap();
    let response = s.app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Answer { status: parts.status.as_u16(), headers: parts.headers, body }
}

async fn login(s: &Setup, password: &str) -> (u16, Value) {
    let body = json!({ "address": "alice@firma.de", "password": password });
    let answer = call(s, "POST", "/v1/sessions", &[], body).await;
    (answer.status, answer.body)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn lists_come_in_parts(pool: PgPool) {
    let s = setup(&pool).await;
    for number in 0..5 {
        s.identity.add_group(s.tenant, &format!("Group {number}"), "test").await.unwrap();
    }
    let mut names = Vec::new();
    let mut path = "/v1/groups?limit=2".to_owned();
    let mut parts = 0;
    loop {
        let answer = call(&s, "GET", &path, &[], Value::Null).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        let items = answer.body["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        names.extend(items.iter().map(|group| group["name"].as_str().unwrap().to_owned()));
        parts += 1;
        // The last part names no next one.
        let Some(next) = answer.body["next"].as_str() else { break };
        path = format!("/v1/groups?limit=2&cursor={next}");
    }
    names.sort();
    assert_eq!((parts, names), (3, (0..5).map(|n| format!("Group {n}")).collect()));
    // GraphQL cuts the same way, and its cursor is the same.
    let query = "{ groups(limit: 4) { items { id } next } }";
    let first = call(&s, "POST", "/graphql", &[], json!({ "query": query })).await.body;
    let next = first["data"]["groups"]["next"].as_str().unwrap();
    let rest = call(&s, "GET", &format!("/v1/groups?cursor={next}"), &[], Value::Null).await.body;
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    // Lists without an order of their own in the database are cut as well.
    let roles = call(&s, "GET", "/v1/roles?limit=1", &[], Value::Null).await.body;
    assert_eq!(roles["items"].as_array().unwrap().len(), 1);
    let next = roles["next"].as_str().unwrap();
    let second = call(&s, "GET", &format!("/v1/roles?limit=1&cursor={next}"), &[], Value::Null).await.body;
    assert_ne!(roles["items"], second["items"]);
    for bad in ["limit=0", "limit=501", "cursor=nonsense"] {
        assert_eq!(call(&s, "GET", &format!("/v1/groups?{bad}"), &[], Value::Null).await.status, 400, "{bad}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_repeated_request_creates_nothing_twice(pool: PgPool) {
    let s = setup(&pool).await;
    let key = [("idempotency-key", "one")];
    let first = call(&s, "POST", "/v1/groups", &key, json!({ "name": "Sales" })).await;
    assert_eq!(first.status, 201);
    let again = call(&s, "POST", "/v1/groups", &key, json!({ "name": "Sales" })).await;
    assert_eq!((again.status, &again.body), (201, &first.body));
    assert_eq!((again.header("idempotent-replayed"), again.header("etag")), (Some("true"), first.header("etag")));
    assert!(first.header("idempotent-replayed").is_none());
    let groups = call(&s, "GET", "/v1/groups", &[], Value::Null).await.body;
    assert_eq!(groups["items"].as_array().unwrap().len(), 1);
    // The key belongs to that request: another body or path is refused.
    assert_eq!(call(&s, "POST", "/v1/groups", &key, json!({ "name": "Other" })).await.status, 409);
    assert_eq!(call(&s, "POST", "/v1/projects", &key, json!({ "name": "Sales" })).await.status, 409);
    for bad in ["", "a b", &"x".repeat(129)] {
        let answer = call(&s, "POST", "/v1/groups", &[("idempotency-key", bad)], json!({ "name": "B" })).await;
        assert_eq!(answer.status, 400, "{bad:?}");
    }

    // What failed may be sent again.
    let key = [("idempotency-key", "two")];
    assert_eq!(call(&s, "POST", "/v1/groups", &key, json!({ "name": "" })).await.status, 400);
    assert_eq!(call(&s, "POST", "/v1/groups", &key, json!({ "name": "Support" })).await.status, 201);

    // GraphQL takes the key too.
    let key = [("idempotency-key", "three")];
    let query = json!({ "query": "mutation { addGroup(name: \"Board\") { id } }" });
    let first = call(&s, "POST", "/graphql", &key, query.clone()).await.body;
    assert!(first["data"]["addGroup"]["id"].is_string(), "{first}");
    assert_eq!(call(&s, "POST", "/graphql", &key, query).await.body, first);

    // Nobody repeats a request without still being allowed to ask.
    let mut stranger = setup_stranger(&s).await;
    let answer = call(&stranger, "POST", "/v1/groups", &[("idempotency-key", "one")], json!({ "name": "Sales" })).await;
    assert_eq!(answer.status, 403);
    stranger.token = "ks1.nothing".into();
    let answer = call(&stranger, "POST", "/v1/groups", &[("idempotency-key", "one")], json!({ "name": "Sales" })).await;
    assert_eq!(answer.status, 401);
}

/// The same instance, as somebody without a role.
async fn setup_stranger(s: &Setup) -> Setup {
    let address = Address::parse("mallory@firma.de").unwrap();
    let account = s.identity.add_account(s.tenant, &address, "Mallory", "test").await.unwrap();
    s.identity.set_password(account, PASSWORD, "test").await.unwrap();
    let body = json!({ "address": "mallory@firma.de", "password": PASSWORD });
    let answer = call(s, "POST", "/v1/sessions", &[], body).await;
    Setup {
        app: s.app.clone(),
        identity: s.identity.clone(),
        instance: s.instance,
        tenant: s.tenant,
        alice: s.alice,
        token: answer.body["token"].as_str().unwrap().to_owned(),
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_repeated_answer_keeps_no_secret(pool: PgPool) {
    let s = setup(&pool).await;
    let robot = call(&s, "POST", "/v1/service-accounts", &[], json!({ "name": "Robot" })).await.body;
    let path = format!("/v1/service-accounts/{}/secrets", robot["id"].as_str().unwrap());
    let key = [("idempotency-key", "secret")];
    let first = call(&s, "POST", &path, &key, json!({})).await;
    let secret = first.body["secret"].as_str().unwrap().to_owned();
    let again = call(&s, "POST", &path, &key, json!({})).await;
    assert_eq!((again.status, &again.body["id"]), (201, &first.body["id"]));
    assert!(again.body.get("secret").is_none(), "{}", again.body);
    let kept = sqlx::query_scalar!(r#"SELECT body AS "body!" FROM idempotent_requests WHERE key = 'secret'"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!String::from_utf8(kept).unwrap().contains(&secret));

    // An account's own things are not kept at all: a login, an app password.
    let body = json!({ "address": "alice@firma.de", "password": PASSWORD });
    assert_eq!(call(&s, "POST", "/v1/sessions", &[("idempotency-key", "login")], body).await.status, 201);
    let query = format!(
        r#"mutation {{ addGroup(name: "X") {{ id }} createSession(address: "alice@firma.de", password: "{PASSWORD}") {{ token }} }}"#
    );
    let answer = call(&s, "POST", "/graphql", &[("idempotency-key", "both")], json!({ "query": query })).await.body;
    assert!(answer["data"]["createSession"]["token"].is_string(), "{answer}");
    let left =
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM idempotent_requests WHERE key IN ('login', 'both')"#)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_of_two_same_requests_works(pool: PgPool) {
    let s = setup(&pool).await;
    let key = [("idempotency-key", "race")];
    let body = json!({ "name": "Sales" });
    let (a, b) = tokio::join!(
        call(&s, "POST", "/v1/groups", &key, body.clone()),
        call(&s, "POST", "/v1/groups", &key, body.clone()),
    );
    // The other waits for its turn, or was late enough to get the answer.
    assert!([a.status, b.status].contains(&201));
    assert!([a.status, b.status].iter().all(|status| [201, 409].contains(status)));
    let groups = call(&s, "GET", "/v1/groups", &[], Value::Null).await.body;
    assert_eq!(groups["items"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_can_name_the_version_it_knows(pool: PgPool) {
    let s = setup(&pool).await;
    let created = call(&s, "POST", "/v1/projects", &[], json!({ "name": "Shop" })).await;
    let path = format!("/v1/projects/{}", created.body["id"].as_str().unwrap());
    let tag = created.header("etag").unwrap().to_owned();
    assert_eq!(call(&s, "GET", &path, &[], Value::Null).await.header("etag"), Some(tag.as_str()));
    let known = [("if-match", tag.as_str())];
    let changed = call(&s, "PATCH", &path, &known, json!({ "name": "Store", "role_check": true })).await;
    assert_eq!((changed.status, &changed.body["name"]), (200, &json!("Store")), "{}", changed.body);
    assert_eq!(changed.body["role_check"], true);
    assert_ne!(changed.header("etag"), Some(tag.as_str()));
    assert_eq!(call(&s, "PATCH", &path, &known, json!({ "name": "Late" })).await.status, 412);
    assert_eq!(call(&s, "DELETE", &path, &known, Value::Null).await.status, 412);
    assert_eq!(call(&s, "GET", &path, &[], Value::Null).await.body["name"], "Store");
    // All of it or nothing: a part that is refused takes the rest with it.
    let account = format!("/v1/accounts/{}", s.alice);
    let body = json!({ "display_name": "Alicia", "primary_address": "alice@elsewhere.example" });
    assert_eq!(call(&s, "PATCH", &account, &[], body).await.status, 404, "no address of the account");
    assert_eq!(call(&s, "GET", &account, &[], Value::Null).await.body["display_name"], "Alice");
    // Without the header, the last one wins.
    assert_eq!(call(&s, "PATCH", &path, &[], json!({ "name": "Late" })).await.status, 200);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn objects_are_read_by_their_id(pool: PgPool) {
    let s = setup(&pool).await;
    let group = call(&s, "POST", "/v1/groups", &[], json!({ "name": "Sales" })).await.body;
    let robot = call(&s, "POST", "/v1/service-accounts", &[], json!({ "name": "Robot" })).await.body;
    let drive = call(&s, "POST", "/v1/drives", &[], json!({ "name": "Shared" })).await.body;
    for (path, made) in [
        (format!("/v1/groups/{}", group["id"].as_str().unwrap()), &group),
        (format!("/v1/service-accounts/{}", robot["id"].as_str().unwrap()), &robot),
        (format!("/v1/drives/{}", drive["id"].as_str().unwrap()), &drive),
    ] {
        let read = call(&s, "GET", &path, &[], Value::Null).await;
        assert_eq!((read.status, &read.body), (200, made), "{path}");
    }
    assert_eq!(call(&s, "GET", "/v1/roles/tenant_admin", &[], Value::Null).await.body["builtin"], true);
    assert_eq!(call(&s, "GET", "/v1/roles/nothing", &[], Value::Null).await.status, 404);
    // The record that proves a domain is told once it is verified, too.
    let domain = call(&s, "GET", "/v1/tenant/domains/firma.de", &[], Value::Null).await.body;
    assert_eq!(domain["verified"], true);
    assert!(domain["record"]["value"].is_string(), "{domain}");
    for path in ["/v1/groups", "/v1/service-accounts", "/v1/drives"] {
        assert_eq!(call(&s, "GET", &format!("{path}/{}", Uuid::now_v7()), &[], Value::Null).await.status, 404);
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn applications_come_with_their_own_secret_and_go(pool: PgPool) {
    let s = setup(&pool).await;
    let project = call(&s, "POST", "/v1/projects", &[], json!({ "name": "Shop" })).await.body;
    let application = |secret: Value| {
        json!({
            "project": project["id"], "name": "Shop", "kind": "confidential",
            "redirect_uris": ["https://shop.firma.de/callback"], "client_secret": secret,
        })
    };
    for weak in ["short", &"a".repeat(64), "correct horse battery staple and more"] {
        let answer = call(&s, "POST", "/v1/applications", &[], application(json!(weak))).await;
        assert_eq!(answer.status, 400, "{weak}: {}", answer.body);
    }
    let own = "Zk3vR9wQ1xT7bN5mL8pD2sF6hJ4gC0yA";
    let made = call(&s, "POST", "/v1/applications", &[], application(json!(own))).await;
    assert_eq!(made.status, 201, "{}", made.body);
    // The caller knows it; kernoid does not say it back.
    assert!(!made.body.to_string().contains(own));
    let id = made.body["id"].as_str().unwrap().to_owned();
    let basic = kernoid_codec::base64::STANDARD.encode(format!("{id}:{own}"));
    let introspect = |basic: String| {
        Request::post("/oauth/v2/introspect")
            .header("host", HOST)
            .header(header::AUTHORIZATION, format!("Basic {basic}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("token=nothing"))
            .unwrap()
    };
    assert_eq!(s.app.clone().oneshot(introspect(basic.clone())).await.unwrap().status(), 200);
    let path = format!("/v1/applications/{id}");
    assert_eq!(call(&s, "DELETE", &path, &[], Value::Null).await.status, 204);
    assert_eq!(call(&s, "GET", &path, &[], Value::Null).await.status, 404);
    assert_eq!(s.app.clone().oneshot(introspect(basic)).await.unwrap().status(), 401);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn drives_are_changed_and_removed(pool: PgPool) {
    let s = setup(&pool).await;
    let drive = call(&s, "POST", "/v1/drives", &[], json!({ "name": "Shared" })).await.body;
    let path = format!("/v1/drives/{}", drive["id"].as_str().unwrap());
    let changed = call(&s, "PATCH", &path, &[], json!({ "name": "Board", "quota": 1_000_000 })).await;
    assert_eq!((changed.status, &changed.body["quota"]), (200, &json!(1_000_000)), "{}", changed.body);
    let back = call(&s, "PATCH", &path, &[], json!({ "quota": null })).await;
    assert_eq!((&back.body["name"], &back.body["quota"]), (&json!("Board"), &Value::Null), "{}", back.body);
    assert_eq!(call(&s, "DELETE", &path, &[], Value::Null).await.status, 204);
    assert_eq!(call(&s, "GET", &path, &[], Value::Null).await.status, 404);
    // An account is no drive.
    assert_eq!(call(&s, "DELETE", &format!("/v1/drives/{}", s.alice), &[], Value::Null).await.status, 404);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_forgotten_password_is_set_anew(pool: PgPool) {
    let mut s = setup(&pool).await;
    s.identity.set_contact_email(s.alice, Some("alice@home.example"), true, "test").await.unwrap();
    let ask = |login: &str| json!({ "login": login });
    // Off until the tenant switches it on.
    assert_eq!(call(&s, "GET", "/v1/password-links", &[], Value::Null).await.body, json!({ "offered": false }));
    assert_eq!(call(&s, "POST", "/v1/password-links", &[], ask("alice@firma.de")).await.status, 400);
    let policy = json!({ "usernames": false, "email_login": false, "password_reset": true });
    let answer = call(&s, "PUT", "/v1/tenant/login-policy", &[], policy).await;
    assert!([200, 204].contains(&answer.status), "{}", answer.body);
    let policy = call(&s, "GET", "/v1/tenant/login-policy", &[], Value::Null).await.body;
    assert_eq!(policy["password_reset"], true, "{policy}");
    assert_eq!(call(&s, "GET", "/v1/password-links", &[], Value::Null).await.body, json!({ "offered": true }));

    // Whoever asks for whomever learns the same: nothing.
    let known = call(&s, "POST", "/v1/password-links", &[], ask("alice@firma.de")).await;
    let unknown = call(&s, "POST", "/v1/password-links", &[], ask("nobody@firma.de")).await;
    assert_eq!((known.status, &known.body), (202, &unknown.body));
    assert_eq!(unknown.status, 202);

    // The first request makes its link in the background, and a later one replaces it: wait, or it replaces the test's.
    for _ in 0..200 {
        if sqlx::query_scalar!("SELECT count(*) FROM password_links WHERE account_id = $1", s.alice)
            .fetch_one(&pool)
            .await
            .unwrap()
            .is_some_and(|links| links > 0)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // The link as the mail carries it.
    let reset = s.identity.request_password_link(s.instance, "alice@firma.de").await.unwrap().unwrap();
    assert_eq!(reset.email, "alice@home.example");
    let token = reset.link.token.expose();
    let confirm = |token: &str, password: &str| json!({ "token": token, "password": password });
    let path = "/v1/password-links/redeem";
    assert_eq!(call(&s, "POST", path, &[], confirm("kpl1.wrong", "a new long password")).await.status, 401);
    assert_eq!(call(&s, "POST", path, &[], confirm(token, "short")).await.status, 400);
    assert_eq!(call(&s, "POST", path, &[], confirm(token, "a new long password")).await.status, 200);
    assert_eq!(call(&s, "POST", path, &[], confirm(token, "yet another password")).await.status, 401);
    // Every session ended, the old password too.
    assert_eq!(call(&s, "GET", "/v1/sessions/current", &[], Value::Null).await.status, 401);
    s.token.clear();
    assert_eq!(login(&s, PASSWORD).await.0, 401);
    assert_eq!(login(&s, "a new long password").await.0, 201);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_administrator_has_a_password_link_sent(pool: PgPool) {
    let s = setup(&pool).await;
    let bob = json!({ "address": "bob@firma.de", "display_name": "Bob" });
    let bob = call(&s, "POST", "/v1/accounts", &[], bob).await.body["id"].as_str().unwrap().to_owned();
    let path = format!("/v1/accounts/{bob}/password-link");
    // Not without a confirmed contact address.
    assert_eq!(call(&s, "POST", &path, &[], Value::Null).await.status, 400);
    s.identity.set_contact_email(bob.parse().unwrap(), Some("bob@home.example"), true, "test").await.unwrap();
    let sent = call(&s, "POST", &path, &[], Value::Null).await;
    assert_eq!(sent.status, 202, "{}", sent.body);
    assert!(!sent.body.to_string().contains("kpl1."), "the administrator does not see it");
}
