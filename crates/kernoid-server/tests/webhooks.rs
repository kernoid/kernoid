// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks (KPR 0024, 3) from the administration API to a receiver over HTTP and back: a whole kernoid with its worker,
//! built in (KPR 0008, 9), against PostgreSQL; set `DATABASE_URL` as for the other tests.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    routing::post,
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName,
    role::{Principal, Role},
};
use kernoid_config::Config;
use kernoid_crypt::webhook::{Secret, verify};
use kernoid_server::embedded::Embedded;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio_util::sync::{CancellationToken, DropGuard};
use tower::ServiceExt;
use uuid::Uuid;

const HOST: &str = "login.example.org";

struct Setup {
    kernoid: Embedded,
    app: Router,
    tenant: Uuid,
    instance: Uuid,
    /// The sessions of the tenant's administrator and of an account without a role.
    admin: String,
    nobody: String,
    _running: DropGuard,
}

async fn setup(pool: &PgPool, outbound: &str) -> Setup {
    let admin = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let name = pool.connect_options().get_database().unwrap().to_owned();
    let url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    let config = format!(
        r#"
        [services]
        mail = false
        calendars = false
        files = false
        [database]
        url = "{url}"
        [blob]
        kind = "database"
        [encryption]
        main_key = "{}"
        {outbound}
        "#,
        "11".repeat(32)
    );
    let shutdown = CancellationToken::new();
    let running = shutdown.clone().drop_guard();
    let kernoid = Embedded::start(Config::from_sources(&config, []).unwrap(), shutdown).await.unwrap();
    let identity = &kernoid.state().identity;
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Example", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "School", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    for name in ["ada", "bob"] {
        let address = Address::parse(&format!("{name}@school.example")).unwrap();
        let account = identity.add_account(tenant, &address, name, "test").await.unwrap();
        identity.set_password(account, "correct horse battery staple", "test").await.unwrap();
        if name == "ada" {
            let role = Role::parse("tenant_admin").unwrap();
            identity.grant_role(tenant, Principal::Account(account), &role, "test").await.unwrap();
        }
    }
    let app = kernoid.router(Router::new());
    let mut setup =
        Setup { kernoid, app, tenant, instance, admin: String::new(), nobody: String::new(), _running: running };
    setup.admin = login(&setup, "ada").await;
    setup.nobody = login(&setup, "bob").await;
    setup
}

async fn login(s: &Setup, name: &str) -> String {
    let body = json!({ "address": format!("{name}@school.example"), "password": "correct horse battery staple" });
    let (status, body) = call(s, "", "POST", "/v1/sessions", body).await;
    assert_eq!(status, 201, "{body}");
    body["token"].as_str().unwrap().to_owned()
}

async fn call(s: &Setup, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, _, answer) = call_with(s, token, method, path, &[], body).await;
    (status, answer)
}

/// The same with headers, and the `ETag` of the answer.
async fn call_with(
    s: &Setup,
    token: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (u16, Option<String>, Value) {
    let mut request = Request::builder().method(method).uri(path).header("host", HOST);
    if !token.is_empty() {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    let request = request.header(header::CONTENT_TYPE, "application/json").body(body).unwrap();
    let response = s.app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let version = response.headers().get(header::ETAG).map(|tag| tag.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, version, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// A service outside: keeps what it gets and answers with `says`.
#[derive(Clone)]
struct Receiver {
    got: Arc<Mutex<Vec<(HeaderMap, String)>>>,
    says: Arc<Mutex<StatusCode>>,
}

impl Receiver {
    async fn start() -> (Receiver, String) {
        let receiver = Receiver { got: Arc::default(), says: Arc::new(Mutex::new(StatusCode::NO_CONTENT)) };
        let take = |State(receiver): State<Receiver>, headers: HeaderMap, body: Bytes| async move {
            receiver.got.lock().unwrap().push((headers, String::from_utf8(body.to_vec()).unwrap()));
            *receiver.says.lock().unwrap()
        };
        let app = Router::new().route("/hook", post(take)).with_state(receiver.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (receiver, url)
    }

    /// The message with this number, once it is there.
    async fn message(&self, number: usize) -> (HeaderMap, String) {
        for _ in 0..300 {
            if let Some(message) = self.got.lock().unwrap().get(number) {
                return message.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("message {number} did not arrive");
    }
}

fn signed(secret: &str, (headers, body): &(HeaderMap, String)) -> bool {
    let header = |name: &str| headers[name].to_str().unwrap();
    let secret = Secret::parse(secret).unwrap();
    let (id, at, signature) = (header("webhook-id"), header("webhook-timestamp"), header("webhook-signature"));
    let now = jiff::Timestamp::now().as_second();
    verify(&[secret], id, at, signature, body.as_bytes(), now).is_ok()
}

#[sqlx::test(migrations = false)]
async fn a_service_outside_hears_of_the_administration(pool: PgPool) {
    let s = setup(&pool, "[outbound]\nallow_private_networks = true").await;
    let (receiver, url) = Receiver::start().await;
    let hook = json!({ "name": "Directory", "url": url, "events": ["group.added", "group.removed"] });
    let (status, made) = call(&s, &s.admin, "POST", "/v1/webhooks", hook).await;
    assert_eq!(status, 201, "{made}");
    let (id, secret) = (made["id"].as_str().unwrap(), made["secret"].as_str().unwrap());
    assert_eq!((made["scope"].as_str(), made["state"].as_str()), (Some("tenant"), Some("on")));
    let path = format!("/v1/webhooks/{id}");
    let (_, read) = call(&s, &s.admin, "GET", &path, Value::Null).await;
    assert!(read.get("secret").is_none(), "shown once: {read}");

    // What was asked for arrives signed, with ids and nothing else about it.
    let (status, group) = call(&s, &s.admin, "POST", "/v1/groups", json!({ "name": "Teachers" })).await;
    assert_eq!(status, 201, "{group}");
    let first = receiver.message(0).await;
    assert!(signed(secret, &first));
    let body: Value = serde_json::from_str(&first.1).unwrap();
    assert_eq!(body["type"], "group.added");
    assert_eq!(body["data"]["tenant"], s.tenant.to_string());
    assert!(first.1.contains(group["id"].as_str().unwrap()) && !first.1.contains("Teachers"), "{}", first.1);

    // A new secret: for a while both sign.
    let (status, changed) = call(&s, &s.admin, "POST", &format!("{path}/secret"), json!({ "overlap_hours": 1 })).await;
    assert_eq!(status, 201, "{changed}");
    let new_secret = changed["secret"].as_str().unwrap();
    assert_ne!(new_secret, secret);
    let (status, sent) = call(&s, &s.admin, "POST", &format!("{path}/test"), Value::Null).await;
    assert_eq!((status, sent["event"].as_str()), (202, Some("webhook.test")), "{sent}");
    let second = receiver.message(1).await;
    assert!(signed(secret, &second) && signed(new_secret, &second));

    // The log, and a delivery once more: the same message.
    let deliveries = format!("{path}/deliveries?state=delivered&limit=1");
    let mut log = Value::Null;
    for _ in 0..100 {
        log = call(&s, &s.admin, "GET", &deliveries, Value::Null).await.1;
        if log["items"][0]["event"] == "webhook.test" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(log["items"][0]["status"], 204, "{log}");
    let next = format!("{deliveries}&cursor={}", log["next"].as_str().unwrap());
    let (_, rest) = call(&s, &s.admin, "GET", &next, Value::Null).await;
    assert_eq!(rest["items"][0]["event"], "group.added", "{rest}");
    let delivery = rest["items"][0]["id"].as_str().unwrap();
    let single = format!("{path}/deliveries/{delivery}");
    assert_eq!(call(&s, &s.admin, "GET", &single, Value::Null).await, (200, rest["items"][0].clone()));
    assert_eq!(call(&s, &s.nobody, "GET", &single, Value::Null).await.0, 403);
    let gone = format!("{path}/deliveries/{}", Uuid::now_v7());
    assert_eq!(call(&s, &s.admin, "GET", &gone, Value::Null).await.0, 404);
    let query = json!({ "query": format!(r#"{{ webhookDelivery(id: "{id}", delivery: "{delivery}") {{ event }} }}"#) });
    let (_, answer) = call(&s, &s.admin, "POST", "/graphql", query).await;
    assert_eq!(answer["data"]["webhookDelivery"]["event"], "group.added", "{answer}");
    let again = format!("{single}/redeliver");
    assert_eq!(call(&s, &s.admin, "POST", &again, Value::Null).await.0, 202);
    let third = receiver.message(2).await;
    assert_eq!((&third.0["webhook-id"], &third.1), (&first.0["webhook-id"], &first.1));

    // GraphQL sees the same.
    let query = json!({ "query": "{ webhooks { items { id name events state formerSecretUntil } } }" });
    let (_, answer) = call(&s, &s.admin, "POST", "/graphql", query).await;
    let seen = &answer["data"]["webhooks"]["items"][0];
    assert_eq!((seen["id"].as_str(), seen["state"].as_str()), (Some(id), Some("on")), "{answer}");
    assert!(seen["formerSecretUntil"].is_string());

    // A receiver that is gone for good: the webhook goes off, and who administers it is told.
    *receiver.says.lock().unwrap() = StatusCode::GONE;
    assert_eq!(call(&s, &s.admin, "POST", &format!("{path}/test"), Value::Null).await.0, 202);
    let mut inbox = Value::Null;
    for _ in 0..300 {
        inbox = call(&s, &s.admin, "GET", "/v1/account/notifications", Value::Null).await.1;
        if inbox.to_string().contains("webhook.paused") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(inbox.to_string().contains("Directory"), "{inbox}");
    assert_eq!(call(&s, &s.admin, "GET", &path, Value::Null).await.1["state"], "off");
    let (_, others) = call(&s, &s.nobody, "GET", "/v1/account/notifications", Value::Null).await;
    assert!(!others.to_string().contains("webhook.paused"), "{others}");

    assert_eq!(call(&s, &s.admin, "DELETE", &path, Value::Null).await.0, 204);
    assert_eq!(call(&s, &s.admin, "GET", &path, Value::Null).await.0, 404);
}

#[sqlx::test(migrations = false)]
async fn webhooks_are_for_those_who_may_and_go_only_outside(pool: PgPool) {
    let s = setup(&pool, "").await;
    let hook = |url: &str| json!({ "name": "x", "url": url, "events": ["*"] });
    let fine = "https://hooks.example/in";
    for (token, body, expected) in [
        (&s.nobody, hook(fine), 403),
        (&s.admin, json!({ "scope": "instance", "name": "x", "url": fine, "events": ["*"] }), 403),
        // Nothing inside the server's own network, and nothing in the clear.
        (&s.admin, hook("https://127.0.0.1/in"), 400),
        (&s.admin, hook("https://localhost/in"), 400),
        (&s.admin, hook("https://[::ffff:10.0.0.1]/in"), 400),
        (&s.admin, hook("http://hooks.example/in"), 400),
        (&s.admin, hook("not a URL"), 400),
        (&s.admin, json!({ "name": "x", "url": fine, "events": ["account.password_set"] }), 400),
        (&s.admin, json!({ "name": "x", "url": fine, "events": [] }), 400),
    ] {
        let (status, answer) = call(&s, token, "POST", "/v1/webhooks", body.clone()).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
    let made = call(&s, &s.admin, "POST", "/v1/webhooks", hook(fine)).await.1;
    let path = format!("/v1/webhooks/{}", made["id"].as_str().unwrap());
    let (status, answer) = call(&s, &s.admin, "PATCH", &path, json!({ "url": "https://192.168.0.1/" })).await;
    assert_eq!(status, 400, "{answer}");
    for (method, path) in [
        ("GET", path.clone()),
        ("PATCH", path.clone()),
        ("DELETE", path.clone()),
        ("POST", format!("{path}/test")),
        ("GET", format!("{path}/deliveries")),
        ("GET", "/v1/webhooks".to_owned()),
        ("GET", "/v1/webhooks?scope=instance".to_owned()),
    ] {
        assert_eq!(call(&s, &s.nobody, method, &path, json!({})).await.0, 403, "{method} {path}");
    }
    assert_eq!(call(&s, "", "GET", &path, Value::Null).await.0, 401);
    // The instance's webhooks are hidden from a tenant's administrator, also by their ids.
    let settings = kernoid_accounts::webhooks::WebhookSettings {
        name: "Fleet".into(),
        url: fine.into(),
        events: vec!["*".into()],
    };
    let owner = kernoid_accounts::webhooks::WebhookOwner::Instance(s.instance);
    let (fleet, _) = s.kernoid.state().identity.add_webhook(owner, settings, true, "test").await.unwrap();
    let hidden = call(&s, &s.admin, "GET", &format!("/v1/webhooks/{fleet}"), Value::Null).await;
    assert_eq!(hidden.0, 404, "{hidden:?}");
    // Who may not learns nothing, not even that there is none.
    let nothing = format!("/v1/webhooks/{}", Uuid::now_v7());
    assert_eq!(call(&s, &s.nobody, "GET", &nothing, Value::Null).await.0, 403);
    let (_, types) = call(&s, &s.admin, "GET", "/v1/webhook-event-types", Value::Null).await;
    assert!(types.as_array().unwrap().contains(&json!("account.added")));
}

#[sqlx::test(migrations = false)]
async fn webhooks_keep_the_conventions_of_the_administration(pool: PgPool) {
    let s = setup(&pool, "").await;
    let secret = Secret::generate().unwrap().to_text().to_string();
    let hook = json!({ "name": "x", "url": "https://hooks.example/in", "events": ["*"], "secret": secret });
    // With a secret of the caller's the answer to a repeated request lacks nothing.
    let key = [("idempotency-key", "one")];
    let (status, version, made) = call_with(&s, &s.admin, "POST", "/v1/webhooks", &key, hook.clone()).await;
    assert_eq!(status, 201, "{made}");
    assert!(made["secret"].is_null() && !made.to_string().contains(&secret), "{made}");
    let (status, _, again) = call_with(&s, &s.admin, "POST", "/v1/webhooks", &key, hook.clone()).await;
    assert_eq!((status, &again["id"]), (201, &made["id"]), "{again}");
    let (path, version) = (format!("/v1/webhooks/{}", made["id"].as_str().unwrap()), version.unwrap());
    let (_, read, _) = call_with(&s, &s.admin, "GET", &path, &[], Value::Null).await;
    assert_eq!(read.as_ref(), Some(&version));

    let known = [("if-match", version.as_str())];
    let (status, second, set) = call_with(&s, &s.admin, "PATCH", &path, &known, json!({ "name": "y" })).await;
    assert_eq!((status, set["name"].as_str()), (200, Some("y")), "{set}");
    let changes = [
        ("PATCH", path.clone(), json!({ "name": "z" })),
        ("DELETE", path.clone(), Value::Null),
        ("POST", format!("{path}/secret"), json!({})),
    ];
    for (method, path, body) in changes {
        let (status, _, answer) = call_with(&s, &s.admin, method, &path, &known, body).await;
        assert_eq!((status, answer["type"].as_str()), (412, Some("urn:kernoid:problem:changed")), "{method} {path}");
    }
    let second = second.unwrap();
    let chosen = json!({ "secret": Secret::generate().unwrap().to_text().to_string() });
    let to_secret = format!("{path}/secret");
    let known = [("if-match", second.as_str())];
    let (status, third, changed) = call_with(&s, &s.admin, "POST", &to_secret, &known, chosen).await;
    assert_eq!(status, 201, "{changed}");
    assert!(changed["secret"].is_null() && changed["former_secret_until"].is_string(), "{changed}");
    assert_ne!(third.as_ref(), Some(&second));

    // Each refusal names the member.
    let with = |member: &str, value: Value| {
        let mut body = hook.clone();
        body[member] = value;
        body
    };
    for (method, path, body, pointer) in [
        ("POST", "/v1/webhooks", with("name", json!("")), "#/name"),
        ("POST", "/v1/webhooks", with("url", json!("https://127.0.0.1/")), "#/url"),
        ("POST", "/v1/webhooks", with("url", json!("nowhere")), "#/url"),
        ("POST", "/v1/webhooks", with("events", json!(["*", "nothing"])), "#/events/1"),
        ("POST", "/v1/webhooks", with("secret", json!("whsec_AAAA")), "#/secret"),
        ("PATCH", &path, json!({ "events": [] }), "#/events"),
        ("PATCH", &path, json!({ "url": "https://10.0.0.1/" }), "#/url"),
        ("POST", &to_secret, json!({ "overlap_hours": 721 }), "#/overlap_hours"),
    ] {
        let (status, answer) = call(&s, &s.admin, method, path, body).await;
        assert_eq!((status, answer["type"].as_str()), (400, Some("urn:kernoid:problem:invalid")), "{answer}");
        assert_eq!(answer["errors"][0]["pointer"], pointer, "{answer}");
    }
    let odd = format!("{path}/deliveries?state=odd");
    let (_, answer) = call(&s, &s.admin, "GET", &odd, Value::Null).await;
    assert_eq!(answer["errors"][0]["parameter"], "state", "{answer}");
    let query = r#"mutation { addWebhook(webhook: { name: "x", url: "nowhere", events: ["*"] }) { id } }"#;
    let (_, answer) = call(&s, &s.admin, "POST", "/graphql", json!({ "query": query })).await;
    assert_eq!(answer["errors"][0]["extensions"]["errors"][0]["pointer"], "#/webhook/url", "{answer}");

    let known = third.unwrap();
    let gone = call_with(&s, &s.admin, "DELETE", &path, &[("if-match", known.as_str())], Value::Null).await;
    assert_eq!(gone.0, 204);
    let (status, version, _) = call_with(&s, &s.admin, "GET", &path, &[], Value::Null).await;
    assert_eq!((status, version), (404, None));
}
