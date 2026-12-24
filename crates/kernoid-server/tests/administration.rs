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
use kernoid_config::{Blob, Http, Services};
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
    setup_sending(pool, Services::default(), false).await.0
}

/// With `jmap`, there are the stores behind it, and with the service `mail` kernoid's own messages wait in their queue.
async fn setup_sending(pool: &PgPool, services: Services, jmap: bool) -> (Setup, BlobStore) {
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
    let mut state = AppState::new(pool.clone(), blobs.clone(), identity.clone(), oidc)
        .with_notifications("no-reply@firma.de".into())
        .with_notification_relay(&relay)
        .with_services(services);
    if jmap {
        let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
        let jmap = kernoid_jmap::Jmap::new(mail, 1_000_000, jiff::SignedDuration::from_hours(24));
        state = state.with_jmap(jmap, kernoid_store::feed::Feed::default());
    }
    let mut s = Setup {
        app: router(state, Router::new(), &Http::default()),
        identity,
        instance,
        tenant,
        alice,
        token: String::new(),
    };
    s.token = login(&s, PASSWORD).await.1["token"].as_str().unwrap().to_owned();
    (s, blobs)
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
            "redirect_uris": ["https://shop.firma.de/callback"], "secret": secret,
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
async fn people_confirm_their_contact_address_themselves(pool: PgPool) {
    let (mut s, blobs) = setup_sending(&pool, Services::default(), true).await;
    let (path, send, confirm) = ("/v1/account/contact", "/v1/account/contact/code", "/v1/account/contact/confirm");
    let own = |email: Option<&str>, verified: bool, can_confirm: bool| json!({ "email": email, "verified": verified, "can_confirm": can_confirm });
    assert_eq!(call(&s, "GET", path, &[], Value::Null).await.body, own(None, false, false));
    assert_eq!(call(&s, "POST", send, &[], Value::Null).await.status, 400);

    let home = "alice@home.example";
    s.identity.set_contact_email(s.alice, Some(home), false, "test").await.unwrap();
    assert_eq!(call(&s, "GET", path, &[], Value::Null).await.body, own(Some(home), false, true));
    let sent = call(&s, "POST", send, &[], Value::Null).await;
    assert_eq!(sent.status, 202, "{}", sent.body);
    let code = json!({ "code": "no code" });
    assert_eq!(call(&s, "POST", confirm, &[], code).await.status, 401);
    // The mail goes to the address and carries the code.
    let queued = sqlx::query!(
        "SELECT m.id, m.tenant_id, r.address FROM outbound_messages m JOIN outbound_recipients r ON r.message_id = m.id"
    );
    let queued = queued.fetch_one(&pool).await.unwrap();
    assert_eq!(queued.address, home);
    let raw = blobs.get(queued.tenant_id, &format!("outbound/{}", queued.id)).await.unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert!(raw.contains(HOST), "{raw}");
    let code = raw.split_once("Subject: =?utf-8?B?").unwrap().1.split_once("?=").unwrap().0;
    let subject = String::from_utf8(kernoid_codec::base64::STANDARD.decode(code).unwrap()).unwrap();
    let code = subject.split(' ').next().unwrap();
    assert!(raw.contains(code), "{raw}");
    assert_eq!(call(&s, "POST", confirm, &[], json!({ "code": code })).await.status, 204);
    assert_eq!(call(&s, "GET", path, &[], Value::Null).await.body, own(Some(home), true, false));
    // Once.
    assert_eq!(call(&s, "POST", confirm, &[], json!({ "code": code })).await.status, 401);
    assert_eq!(call(&s, "POST", send, &[], Value::Null).await.status, 400);

    // Another account's address is not said to be one before the code came back.
    let bob = json!({ "address": "bob@firma.de", "display_name": "Bob" });
    let bob = call(&s, "POST", "/v1/accounts", &[], bob).await.body["id"].as_str().unwrap().parse().unwrap();
    s.identity.set_contact_email(bob, Some("ours@home.example"), true, "test").await.unwrap();
    s.identity.set_contact_email(s.alice, Some("ours@home.example"), false, "test").await.unwrap();
    assert_eq!(call(&s, "POST", send, &[], Value::Null).await.status, 202);
    let code = s.identity.start_own_contact(s.instance, &s.token).await.unwrap().code;
    assert_eq!(call(&s, "POST", confirm, &[], json!({ "code": code })).await.status, 409);

    s.token.clear();
    for (method, path) in [("GET", path), ("POST", send)] {
        assert_eq!(call(&s, method, path, &[], Value::Null).await.status, 401);
    }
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

/// How many of kernoid's messages wait in the queue after an administrator had a password link sent.
async fn queued_by_a_password_link(pool: &PgPool, services: Services) -> i64 {
    let (s, _) = setup_sending(pool, services, true).await;
    s.identity.set_contact_email(s.alice, Some("alice@home.example"), true, "test").await.unwrap();
    let sent = call(&s, "POST", &format!("/v1/accounts/{}/password-link", s.alice), &[], Value::Null).await;
    assert_eq!(sent.status, 202, "{}", sent.body);
    // It is sent after the answer.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM outbound_messages"#).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn with_mail_a_password_link_waits_in_the_queue(pool: PgPool) {
    assert_eq!(queued_by_a_password_link(&pool, Services::default()).await, 1);
}

/// JMAP serves files without the service `mail`, but nobody works through the queue then: the relay takes it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_mail_a_password_link_goes_through_the_relay(pool: PgPool) {
    assert_eq!(queued_by_a_password_link(&pool, Services { files: true, ..Services::NONE }).await, 0);
}

/// The type of a problem after `urn:kernoid:problem:`, and what its first error names.
fn kind(answer: &Answer) -> (u16, &str, Value) {
    let name = answer.body["type"].as_str().unwrap_or_default();
    let mut place = answer.body["errors"][0].clone();
    if let Some(fault) = place.as_object_mut() {
        assert!(fault.remove("detail").is_some_and(|detail| detail.is_string()), "{}", answer.body);
    }
    (answer.status, name.strip_prefix("urn:kernoid:problem:").unwrap_or(name), place)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn problems_say_what_is_wrong_with_which_member(pool: PgPool) {
    let s = setup(&pool).await;
    let group = call(&s, "POST", "/v1/groups", &[], json!({ "name": "Sales" })).await.body;
    let group = format!("/v1/groups/{}", group["id"].as_str().unwrap());
    let project = call(&s, "POST", "/v1/projects", &[], json!({ "name": "Shop" })).await.body;
    let project = project["id"].as_str().unwrap().to_owned();
    let (alice, nobody) = (s.alice, Uuid::now_v7());
    let app = |uris: Value| json!({ "name": "A", "kind": "public", "project": project, "redirect_uris": uris });
    let provider = |change: Value| {
        let mut body = json!({ "name": "P", "issuer": "https://idp.example", "client_id": "x", "scopes": [],
            "domains": [], "auto_create": false, "auto_link": false });
        body.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        body
    };
    let pointer = |place: &str| json!({ "pointer": place });
    let parameter = |name: &str| json!({ "parameter": name });
    let account = json!({ "address": "bob@elsewhere.example", "display_name": "Bob" });
    let taken = json!({ "address": "alice@firma.de", "display_name": "Alice" });
    let cases = [
        ("POST", "/v1/groups".to_owned(), json!({ "name": "" }), (400, "invalid", pointer("#/name"))),
        ("POST", "/v1/accounts".into(), account, (400, "invalid", pointer("#/address"))),
        ("POST", "/v1/accounts".into(), taken, (409, "exists", pointer("#/address"))),
        ("PATCH", format!("/v1/accounts/{alice}"), json!({ "password": "x" }), (400, "invalid", pointer("#/password"))),
        // A reference to something that is not there, in a list by its position.
        ("PATCH", group.clone(), json!({ "members": [alice, nobody] }), (404, "not-found", pointer("#/members/1"))),
        ("PATCH", group.clone(), json!({ "members": [alice, "x"] }), (404, "not-found", pointer("#/members/1"))),
        // In the path: a parameter. The object addressed itself needs no naming.
        ("PUT", format!("{group}/members/{nobody}"), Value::Null, (404, "not-found", parameter("account"))),
        ("GET", format!("/v1/groups/{nobody}"), Value::Null, (404, "not-found", Value::Null)),
        ("PUT", format!("/v1/roles/tenant_admin/account/{nobody}"), Value::Null, (404, "not-found", parameter("id"))),
        ("PUT", format!("/v1/roles/tenant_admin/robot/{alice}"), Value::Null, (400, "invalid", parameter("kind"))),
        ("PUT", format!("/v1/roles/nothing/account/{alice}"), Value::Null, (404, "not-found", parameter("role"))),
        (
            "PUT",
            "/v1/roles/clerk".into(),
            json!({ "permissions": ["directory.read", "x"] }),
            (400, "invalid", pointer("#/permissions/1")),
        ),
        (
            "PUT",
            format!("/v1/projects/{project}/authorizations/x/account/{alice}"),
            Value::Null,
            (404, "not-found", parameter("role")),
        ),
        (
            "PUT",
            format!("/v1/projects/{project}/grants/{nobody}"),
            json!({ "roles": ["x"] }),
            (404, "not-found", parameter("tenant")),
        ),
        (
            "POST",
            "/v1/applications".into(),
            app(json!(["https://a.example/cb", "nonsense"])),
            (400, "invalid", pointer("#/redirect_uris/1")),
        ),
        (
            "POST",
            "/v1/identity-providers".into(),
            provider(json!({ "issuer": "nonsense" })),
            (400, "invalid", pointer("#/issuer")),
        ),
        (
            "POST",
            "/v1/identity-providers".into(),
            provider(json!({ "domains": ["elsewhere.example"] })),
            (400, "invalid", pointer("#/domains/0")),
        ),
        (
            "PUT",
            "/v1/tenant/registration".into(),
            json!({ "allowed": true, "domains": ["firma.de", "x.example"] }),
            (400, "invalid", pointer("#/domains/1")),
        ),
        (
            "PUT",
            "/v1/tenant/service-policies/cinema".into(),
            json!({ "service": "mail", "assign": "all", "approval": false }),
            (400, "invalid", parameter("service")),
        ),
        ("GET", "/v1/groups?limit=0".into(), Value::Null, (400, "invalid", parameter("limit"))),
        ("GET", "/v1/groups?cursor=nonsense".into(), Value::Null, (400, "invalid", parameter("cursor"))),
        // What is no request at all.
        ("POST", "/v1/groups".into(), json!({}), (422, "malformed", pointer("#/name"))),
        ("POST", "/v1/groups".into(), json!({ "name": 1 }), (422, "malformed", pointer("#/name"))),
        ("DELETE", "/v1/groups".into(), Value::Null, (405, "method-not-allowed", Value::Null)),
        ("GET", "/v1/nothing".into(), Value::Null, (404, "unknown-path", Value::Null)),
        // No member is at fault, but how things are.
        ("DELETE", format!("/v1/roles/tenant_admin/account/{alice}"), Value::Null, (400, "refused", Value::Null)),
    ];
    for (method, path, body, expected) in cases {
        let answer = call(&s, method, &path, &[], body.clone()).await;
        assert_eq!(kind(&answer), expected, "{method} {path} {body}: {}", answer.body);
        assert_eq!(answer.header("content-type"), Some("application/problem+json"), "{method} {path}");
    }
    let answer = call(&s, "GET", "/v1/tenant", &[("kernoid-tenant", "x")], Value::Null).await;
    assert_eq!(kind(&answer), (404, "not-found", json!({ "header": "kernoid-tenant" })));
    let answer = call(&s, "POST", "/v1/groups", &[("idempotency-key", "a b")], json!({ "name": "B" })).await;
    assert_eq!(kind(&answer), (400, "invalid", json!({ "header": "idempotency-key" })));
    let key = [("idempotency-key", "one")];
    call(&s, "POST", "/v1/groups", &key, json!({ "name": "B" })).await;
    let answer = call(&s, "POST", "/v1/groups", &key, json!({ "name": "C" })).await;
    assert_eq!(kind(&answer), (409, "idempotency-key-reused", Value::Null));
    let answer = call(&s, "PATCH", &group, &[("if-match", "\"0\"")], json!({ "name": "C" })).await;
    assert_eq!(kind(&answer), (412, "changed", Value::Null));

    // GraphQL names the argument.
    let query = |text: String| json!({ "query": text });
    let extensions = |answer: Answer| answer.body["errors"][0]["extensions"].clone();
    let text =
        format!(r#"mutation {{ grantRole(role: "tenant_admin", principalKind: "account", principalId: "{nobody}") }}"#);
    let said = extensions(call(&s, "POST", "/graphql", &[], query(text)).await);
    assert_eq!((&said["code"], &said["type"]), (&json!("NOT_FOUND"), &json!("urn:kernoid:problem:not-found")));
    assert_eq!(said["errors"][0]["pointer"], "#/principalId", "{said}");
    let text = format!(r#"mutation {{ updateGroup(id: "{}", members: ["{nobody}"]) {{ id }} }}"#, &group[11..]);
    let said = extensions(call(&s, "POST", "/graphql", &[], query(text)).await);
    assert_eq!(said["errors"][0]["pointer"], "#/members/0", "{said}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_may_not_learns_not_what_there_is(pool: PgPool) {
    let s = setup(&pool).await;
    let group = s.identity.add_group(s.tenant, "Sales", "test").await.unwrap();
    let project = s.identity.add_project(s.tenant, "Shop", "test").await.unwrap();
    let stranger = setup_stranger(&s).await;
    let (alice, tenant, nobody) = (s.alice, s.tenant, Uuid::now_v7());
    let paths = [
        ("GET", "/v1/accounts/{}".to_owned(), alice),
        ("PATCH", "/v1/accounts/{}".into(), alice),
        // This installation has no privacy here, which is told only to who may delete.
        ("DELETE", "/v1/accounts/{}".into(), alice),
        ("DELETE", "/v1/service-accounts/{}".into(), alice),
        ("DELETE", "/v1/instance/tenants/{}".into(), tenant),
        ("GET", "/v1/groups/{}".into(), group),
        ("PATCH", "/v1/groups/{}".into(), group),
        ("DELETE", "/v1/groups/{}".into(), group),
        ("GET", "/v1/projects/{}".into(), project),
        ("DELETE", "/v1/projects/{}".into(), project),
        ("DELETE", "/v1/applications/{}".into(), alice),
        ("DELETE", "/v1/identity-providers/{}".into(), alice),
        ("PUT", format!("/v1/groups/{group}/members/{{}}"), alice),
        ("PUT", "/v1/roles/tenant_admin/account/{}".into(), alice),
        ("DELETE", "/v1/roles/tenant_admin/account/{}".into(), alice),
        ("DELETE", format!("/v1/projects/{project}/grants/{{}}"), tenant),
        ("PUT", "/v1/instance/roles/instance_admin/account/{}".into(), alice),
        ("GET", "/v1/instance/tenants/{}".into(), tenant),
    ];
    for (method, path, there) in paths {
        let body = match (method, path.starts_with("/v1/accounts")) {
            ("PATCH", true) => json!({ "display_name": "x" }),
            ("PATCH", false) => json!({ "name": "x" }),
            _ => Value::Null,
        };
        let mut answers = Vec::new();
        for id in [there, nobody] {
            let answer = call(&stranger, method, &path.replace("{}", &id.to_string()), &[], body.clone()).await;
            assert_eq!(kind(&answer), (403, "forbidden", Value::Null), "{method} {path}: {}", answer.body);
            assert!(answer.body["permission"].is_string(), "{}", answer.body);
            answers.push(answer.body);
        }
        assert_eq!(answers[0], answers[1], "{method} {path}");
    }
}

/// Reads `path`, changes it with the version it had (`change` answers with 2xx), and has a change that names the old
/// version refused; returns what it read first.
async fn is_versioned(s: &Setup, path: &str, change: (&str, Value)) -> Value {
    let read = call(s, "GET", path, &[], Value::Null).await;
    assert_eq!(read.status, 200, "{path}: {}", read.body);
    let tag = read.header("etag").unwrap_or_else(|| panic!("{path} has no version")).to_owned();
    let known = [("if-match", tag.as_str())];
    let (method, body) = change;
    let changed = call(s, method, path, &known, body.clone()).await;
    assert!((200..300).contains(&changed.status), "{method} {path}: {}", changed.body);
    let late = call(s, method, path, &known, body).await;
    assert_eq!((late.status, late.body["type"].as_str()), (412, Some("urn:kernoid:problem:changed")), "{path}");
    let now = call(s, "GET", path, &[], Value::Null).await;
    assert_ne!(now.header("etag"), Some(tag.as_str()), "{path}");
    read.body
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn settings_and_parts_have_versions(pool: PgPool) {
    let s = setup(&pool).await;
    let owner = Role::parse("instance_admin").unwrap();
    s.identity.grant_instance_role(s.instance, Principal::Account(s.alice), &owner, "test").await.unwrap();

    // A setting nobody set is at version 0: the first who sets it can say so.
    let answer = call(&s, "GET", "/v1/tenant/language", &[], Value::Null).await;
    assert_eq!((answer.status, answer.header("etag")), (200, Some("\"0\"")));
    let settings = [
        ("/v1/tenant/language", json!({ "language": "de" })),
        ("/v1/tenant/login-policy", json!({ "email_login": true, "usernames": true })),
        ("/v1/tenant/registration", json!({ "allowed": true, "domains": [] })),
        ("/v1/tenant/service-policies/files", json!({ "assign": "native", "approval": true })),
        ("/v1/instance/registration-tenant", json!({ "tenant": s.tenant })),
    ];
    for (path, body) in settings {
        is_versioned(&s, path, ("PUT", body)).await;
    }
    let policy = json!({ "mfa_required": false, "mfa_grace_days": 3 });
    let known = [("if-match", "\"0\"")];
    assert_eq!(call(&s, "PUT", "/v1/tenant/policy", &known, policy.clone()).await.status, 412);
    let tenant = call(&s, "GET", "/v1/tenant", &[], Value::Null).await;
    let known = [("if-match", tenant.header("etag").unwrap())];
    assert_eq!(call(&s, "PUT", "/v1/tenant/policy", &known, policy).await.status, 200);

    // Roles, domains, project roles and grants, identity providers.
    let role = json!({ "permissions": ["directory.read"] });
    assert_eq!(call(&s, "PUT", "/v1/roles/readers", &[("if-match", "*")], role.clone()).await.status, 412);
    assert_eq!(call(&s, "PUT", "/v1/roles/readers", &[], role).await.status, 204);
    is_versioned(&s, "/v1/roles/readers", ("PUT", json!({ "permissions": ["roles.manage"] }))).await;
    let path = "/v1/roles/readers";
    let tag = call(&s, "GET", path, &[], Value::Null).await.header("etag").unwrap().to_owned();
    assert_eq!(call(&s, "DELETE", path, &[("if-match", "\"1\"")], Value::Null).await.status, 412);
    assert_eq!(call(&s, "DELETE", path, &[("if-match", &tag)], Value::Null).await.status, 204);
    // Made again it is another one: what was known of the first does not fit.
    let role = json!({ "permissions": ["directory.read"] });
    assert_eq!(call(&s, "PUT", path, &[("if-match", &tag)], role.clone()).await.status, 412);
    assert_eq!(call(&s, "PUT", path, &[], role).await.status, 204);
    assert_ne!(call(&s, "GET", path, &[], Value::Null).await.header("etag"), Some(tag.as_str()));
    let builtin = call(&s, "GET", "/v1/roles/tenant_admin", &[], Value::Null).await;
    assert_eq!((builtin.status, builtin.header("etag")), (200, None));
    let role = json!({ "permissions": ["instance.read"] });
    assert_eq!(call(&s, "PUT", "/v1/instance/roles/watchers", &[], role).await.status, 204);
    is_versioned(&s, "/v1/instance/roles/watchers", ("PUT", json!({ "permissions": ["directory.read"] }))).await;

    let claimed = call(&s, "POST", "/v1/tenant/domains", &[], json!({ "domain": "firma.net" })).await;
    assert_eq!(claimed.status, 201);
    let before = claimed.header("etag").unwrap().to_owned();
    let verify = "/v1/tenant/domains/firma.net/verify";
    assert_eq!(call(&s, "POST", verify, &[("if-match", &before)], json!({ "trust": true })).await.status, 204);
    let gone = call(&s, "DELETE", "/v1/tenant/domains/firma.net", &[("if-match", &before)], Value::Null).await;
    assert_eq!(gone.status, 412);

    let project = call(&s, "POST", "/v1/projects", &[], json!({ "name": "Shop" })).await.body;
    let project = format!("/v1/projects/{}", project["id"].as_str().unwrap());
    let path = format!("{project}/roles/buyer");
    assert_eq!(call(&s, "PUT", &path, &[], json!({ "display_name": "Buyer" })).await.status, 204);
    is_versioned(&s, &path, ("PUT", json!({ "display_name": "Buyers" }))).await;
    let other = s.identity.add_tenant(s.instance, "Other", "test").await.unwrap();
    let path = format!("{project}/grants/{other}");
    assert_eq!(call(&s, "PUT", &path, &[], json!({ "roles": ["buyer"] })).await.status, 204);
    let seller = format!("{project}/roles/seller");
    assert_eq!(call(&s, "PUT", &seller, &[], json!({ "display_name": "Seller" })).await.status, 204);
    is_versioned(&s, &path, ("PUT", json!({ "roles": ["buyer", "seller"] }))).await;

    let provider = json!({ "name": "Other", "issuer": "https://id.example.org", "client_id": "kernoid" });
    let made = call(&s, "POST", "/v1/identity-providers", &[], provider).await;
    assert_eq!(made.status, 201, "{}", made.body);
    let path = format!("/v1/identity-providers/{}", made.body["id"].as_str().unwrap());
    let read = call(&s, "GET", &path, &[], Value::Null).await;
    assert_eq!(read.header("etag"), made.header("etag"));
    is_versioned(&s, &path, ("PATCH", json!({ "name": "Another" }))).await;
    let gone = call(&s, "DELETE", &path, &[("if-match", made.header("etag").unwrap())], Value::Null).await;
    assert_eq!(gone.status, 412);

    // Who may not change it learns that, not whether the version is right.
    let stranger = setup_stranger(&s).await;
    let answer = call(&stranger, "PUT", "/v1/tenant/language", &[("if-match", "\"0\"")], json!({ "language": "en" }));
    assert_eq!(answer.await.status, 403);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn changes_of_different_parts_do_not_refuse_each_other(pool: PgPool) {
    let s = setup(&pool).await;
    let tag =
        async |path: &str| call(&s, "GET", path, &[], Value::Null).await.header("etag").unwrap_or_default().to_owned();
    let account = format!("/v1/accounts/{}", s.alice);
    let project = call(&s, "POST", "/v1/projects", &[], json!({ "name": "Shop" })).await.body;
    let project = format!("/v1/projects/{}", project["id"].as_str().unwrap());
    let known = (tag("/v1/tenant").await, tag(&account).await, tag(&project).await);

    // Aliases, roles held, grants and settings beside them leave the version of what they belong to as it is.
    let alias = format!("{account}/aliases/a.lice@firma.de");
    assert!(call(&s, "PUT", &alias, &[], Value::Null).await.status < 300);
    let role = json!({ "permissions": ["directory.read"] });
    assert_eq!(call(&s, "PUT", "/v1/roles/readers", &[], role).await.status, 204);
    assert_eq!(call(&s, "PUT", &format!("/v1/roles/readers/account/{}", s.alice), &[], Value::Null).await.status, 204);
    assert_eq!(call(&s, "PUT", "/v1/tenant/language", &[], json!({ "language": "de" })).await.status, 204);
    assert_eq!((tag("/v1/tenant").await, tag(&account).await, tag(&project).await), known);

    // Two domains, two roles: each change names the version of its own.
    for name in ["one", "two"] {
        let body = json!({ "permissions": ["directory.read"] });
        assert_eq!(call(&s, "PUT", &format!("/v1/roles/{name}"), &[], body).await.status, 204);
    }
    let (one, two) = (tag("/v1/roles/one").await, tag("/v1/roles/two").await);
    for (name, tag) in [("one", one), ("two", two)] {
        let body = json!({ "permissions": ["roles.manage"] });
        let answer = call(&s, "PUT", &format!("/v1/roles/{name}"), &[("if-match", &tag)], body).await;
        assert_eq!(answer.status, 204, "{name}");
    }

    // A group shows its members, so they are part of its version; adding one needs none.
    let group = call(&s, "POST", "/v1/groups", &[], json!({ "name": "Sales" })).await;
    let path = format!("/v1/groups/{}", group.body["id"].as_str().unwrap());
    assert!(call(&s, "PUT", &format!("{path}/members/{}", s.alice), &[], Value::Null).await.status < 300);
    let late = call(&s, "PATCH", &path, &[("if-match", group.header("etag").unwrap())], json!({ "name": "B" })).await;
    assert_eq!(late.status, 412);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_listed_is_read_alone(pool: PgPool) {
    let s = setup(&pool).await;
    let read = async |path: String| {
        let answer = call(&s, "GET", &path, &[], Value::Null).await;
        (answer.status, answer.body)
    };
    // Role assignments: the one there is, and one there is not.
    let held = read(format!("/v1/roles/tenant_admin/account/{}", s.alice)).await;
    assert_eq!((held.0, held.1["role"].as_str()), (200, Some("tenant_admin")));
    assert_eq!(read(format!("/v1/roles/auditor/account/{}", s.alice)).await.0, 404);
    let path = format!("/v1/instance/roles/instance_admin/account/{}", s.alice);
    assert_eq!(read(path.clone()).await.0, 403);
    let owner = Role::parse("instance_admin").unwrap();
    s.identity.grant_instance_role(s.instance, Principal::Account(s.alice), &owner, "test").await.unwrap();
    assert_eq!(read(path).await.0, 200);

    let project = s.identity.add_project(s.tenant, "Shop", "test").await.unwrap();
    let base = format!("/v1/projects/{project}");
    let other = s.identity.add_tenant(s.instance, "Other", "test").await.unwrap();
    for missing in
        ["roles/buyer".to_owned(), format!("authorizations/buyer/account/{}", s.alice), format!("grants/{other}")]
    {
        assert_eq!(read(format!("{base}/{missing}")).await.0, 404, "{missing}");
    }
    assert_eq!(
        call(&s, "PUT", &format!("{base}/roles/buyer"), &[], json!({ "display_name": "Buyer" })).await.status,
        204
    );
    let path = format!("{base}/authorizations/buyer/account/{}", s.alice);
    assert_eq!(call(&s, "PUT", &path, &[], Value::Null).await.status, 204);
    assert_eq!(read(path).await.1["role"], "buyer");
    assert_eq!(read(format!("{base}/roles/buyer")).await.1["display_name"], "Buyer");

    let policy = read("/v1/tenant/service-policies/mail".into()).await;
    assert_eq!((policy.0, policy.1["service"].as_str()), (200, Some("mail")));
    assert_eq!(read("/v1/tenant/service-policies/fax".into()).await.0, 400);

    // Username and contact address, with whether it is confirmed.
    let account = format!("/v1/accounts/{}", s.alice);
    assert_eq!(read(format!("{account}/username")).await, (200, json!({ "username": null })));
    assert_eq!(read(format!("{account}/contact")).await, (200, json!({ "email": null, "verified": false })));
    let login = json!({ "email_login": true, "usernames": true });
    assert_eq!(call(&s, "PUT", "/v1/tenant/login-policy", &[], login).await.status, 204);
    is_versioned(&s, &format!("{account}/username"), ("PUT", json!({ "username": "alice" }))).await;
    let contact = json!({ "email": "alice@example.org", "verified": true });
    is_versioned(&s, &format!("{account}/contact"), ("PUT", contact.clone())).await;
    assert_eq!(read(format!("{account}/username")).await.1["username"], "alice");
    assert_eq!(read(format!("{account}/contact")).await.1, contact);
    let query = format!(
        "{{ accountUsername(account: \"{0}\") accountContact(account: \"{0}\") {{ email verified }}
            roleAssignment(principalKind: \"account\", principalId: \"{0}\", role: \"tenant_admin\") {{ role }}
            projectRole(project: \"{project}\", key: \"buyer\") {{ displayName }} }}",
        s.alice
    );
    let data = call(&s, "POST", "/graphql", &[], json!({ "query": query })).await.body;
    assert_eq!(data["data"]["accountUsername"], "alice", "{data}");
    assert_eq!(data["data"]["accountContact"], contact);

    // Whoever may read the directory but not manage accounts sees neither.
    let stranger = setup_stranger(&s).await;
    for path in [
        format!("{account}/username"),
        format!("{account}/contact"),
        format!("/v1/roles/tenant_admin/account/{}", s.alice),
    ] {
        assert_eq!(call(&stranger, "GET", &path, &[], Value::Null).await.status, 403, "{path}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_service_accounts_secret_may_be_chosen(pool: PgPool) {
    let s = setup(&pool).await;
    let made = call(&s, "POST", "/v1/service-accounts", &[], json!({ "name": "Builder" })).await.body;
    let path = format!("/v1/service-accounts/{}/secrets", made["id"].as_str().unwrap());
    let secret = format!("kss1.{}", kernoid_crypt::secret::token().unwrap());

    let key = [("idempotency-key", "one")];
    let body = json!({ "secret": secret });
    let first = call(&s, "POST", &path, &key, body.clone()).await;
    assert_eq!((first.status, &first.body["secret"]), (201, &Value::Null), "{}", first.body);
    assert!(!first.body.to_string().contains(&secret));
    // The first answer was lost: the same request again says the same, and the caller has a secret that works.
    let again = call(&s, "POST", &path, &key, body.clone()).await;
    assert_eq!((again.status, again.header("idempotent-replayed")), (201, Some("true")));
    assert_eq!(again.body["id"], first.body["id"]);
    let known = s.identity.authenticate_service(s.instance, made["id"].as_str().unwrap(), &secret).await.unwrap();
    assert_eq!(known.secret.to_string(), first.body["id"]);

    // Nowhere kept or told: no table and no event has it, nor a plain hash of the request.
    let events: Vec<Value> = sqlx::query_scalar!("SELECT payload FROM events").fetch_all(&pool).await.unwrap();
    assert!(!json!(events).to_string().contains(&secret));
    let kept = sqlx::query!(r#"SELECT request_hash, body AS "body!" FROM idempotent_requests"#);
    let kept = kept.fetch_one(&pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&kept.body).contains(&secret));
    let asked = [&(path.len() as u64).to_be_bytes(), path.as_bytes(), body.to_string().as_bytes()].concat();
    assert_ne!(kept.request_hash, kernoid_crypt::secret::lookup_hash(asked));

    // Not one that is easy to guess, of another form, or in use already.
    for weak in ["kss1.short".to_owned(), format!("kss1.{}", "a".repeat(43)), secret["kss1.".len()..].to_owned()] {
        let answer = call(&s, "POST", &path, &[], json!({ "secret": weak })).await;
        assert_eq!(kind(&answer), (400, "invalid", json!({ "pointer": "#/secret" })), "{}", answer.body);
        assert!(!answer.body.to_string().contains(&weak));
    }
    let taken = call(&s, "POST", &path, &[], body).await;
    assert_eq!(kind(&taken), (409, "exists", json!({ "pointer": "#/secret" })));

    // The rules for accounts with an instance role hold for chosen ones too.
    let robot = Principal::Account(made["id"].as_str().unwrap().parse().unwrap());
    call(&s, "DELETE", &format!("{path}/{}", first.body["id"].as_str().unwrap()), &[], Value::Null).await;
    let role = Role::parse("instance_auditor").unwrap();
    s.identity.grant_instance_role(s.instance, robot, &role, "test").await.unwrap();
    let owner = Role::parse("instance_admin").unwrap();
    s.identity.grant_instance_role(s.instance, Principal::Account(s.alice), &owner, "test").await.unwrap();
    let lasting = json!({ "secret": format!("kss1.{}", kernoid_crypt::secret::token().unwrap()) });
    assert_eq!(call(&s, "POST", &path, &[], lasting).await.status, 400);
}
