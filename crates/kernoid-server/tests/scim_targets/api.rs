// SPDX-License-Identifier: AGPL-3.0-or-later
//! The administration API over HTTP and in GraphQL, and a whole kernoid with its worker that provisions into another
//! tenant's SCIM service – kernoid's own.

use axum::http::{Request, header};
use kernoid_accounts::account::NewAccount;
use kernoid_config::Config;
use kernoid_server::embedded::Embedded;
use tokio_util::sync::{CancellationToken, DropGuard};
use tower::ServiceExt;

use super::*;

const PASSWORD: &str = "correct horse battery staple";
const OTHER_HOST: &str = "login.other.example";

struct Whole {
    kernoid: Embedded,
    app: Router,
    tenant: Uuid,
    /// A tenant of another instance.
    other: Uuid,
    /// The sessions of the tenant's administrator, of an account without a role, and of the other's administrator.
    admin: String,
    nobody: String,
    stranger: String,
    _running: DropGuard,
}

async fn whole(pool: &PgPool) -> Whole {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let name = pool.connect_options().get_database().unwrap().to_owned();
    let config = format!(
        "[services]\nmail = false\ncalendars = false\nfiles = false\n[database]\nurl = \"{}/{name}\"\n\
         [blob]\nkind = \"database\"\n[outbound]\nallow_private_networks = true\n[encryption]\nmain_key = \"{}\"\n",
        url.rsplit_once('/').unwrap().0,
        "11".repeat(32)
    );
    let shutdown = CancellationToken::new();
    let running = shutdown.clone().drop_guard();
    let kernoid = Embedded::start(Config::from_sources(&config, []).unwrap(), shutdown).await.unwrap();
    let identity = &kernoid.state().identity;
    let mut tenants = Vec::new();
    for (host, domain) in [(HOST, "firma.de"), (OTHER_HOST, "other.example")] {
        let instance = identity.add_instance(host, &DomainName::parse(host).unwrap(), WHO).await.unwrap();
        let tenant = identity.add_tenant(instance, domain, WHO).await.unwrap();
        let domain = DomainName::parse(domain).unwrap();
        identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
        identity.trust_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
        let policy = kernoid_accounts::tenant::LoginPolicyUpdate { usernames: Some(true), ..Default::default() };
        identity.change_login_policy(tenant, policy, WHO).await.unwrap();
        for name in ["admin", "nobody"] {
            let address = Address::parse(&format!("{name}@{domain}")).unwrap();
            let account = identity.add_account(tenant, &address, name, WHO).await.unwrap();
            identity.set_password(account, PASSWORD, WHO).await.unwrap();
            if name == "admin" {
                let role = Role::parse("tenant_admin").unwrap();
                identity.grant_role(tenant, Principal::Account(account), &role, WHO).await.unwrap();
            }
        }
        tenants.push(tenant);
    }
    let app = kernoid.router(Router::new());
    let mut whole = Whole {
        kernoid,
        app,
        tenant: tenants[0],
        other: tenants[1],
        admin: String::new(),
        nobody: String::new(),
        stranger: String::new(),
        _running: running,
    };
    whole.admin = whole.login(HOST, "admin@firma.de").await;
    whole.nobody = whole.login(HOST, "nobody@firma.de").await;
    whole.stranger = whole.login(OTHER_HOST, "admin@other.example").await;
    whole
}

impl Whole {
    async fn login(&self, host: &str, address: &str) -> String {
        let body = json!({ "address": address, "password": PASSWORD });
        let (status, body, _) = self.ask(host, "", "POST", "/v1/sessions", &[], body).await;
        assert_eq!(status, 201, "{body}");
        body["token"].as_str().unwrap().to_owned()
    }

    async fn ask(
        &self,
        host: &str,
        token: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (u16, Value, Option<String>) {
        let mut request = Request::builder().method(method).uri(path).header("host", host);
        if !token.is_empty() {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        let request = request.header(header::CONTENT_TYPE, "application/json").body(body).unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let version = response.headers().get(header::ETAG).map(|tag| tag.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), version)
    }

    async fn call(&self, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let host = if token == self.stranger { OTHER_HOST } else { HOST };
        let (status, body, _) = self.ask(host, token, method, path, &[], body).await;
        (status, body)
    }

    async fn query(&self, token: &str, query: String) -> Value {
        self.call(token, "POST", "/graphql", json!({ "query": query })).await.1
    }

    /// `path`, once `is` says it is as expected.
    async fn once(&self, path: &str, is: impl Fn(&Value) -> bool) -> Value {
        let mut last = Value::Null;
        for _ in 0..600 {
            last = self.call(&self.admin, "GET", path, Value::Null).await.1;
            if is(&last) {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{path}: {last}");
    }

    /// The other instance over HTTP, whatever name it is asked by; returns the base URL of its SCIM service.
    async fn serve_other(&self) -> String {
        let app = self.app.clone();
        let named = Router::new().fallback(move |mut request: Request<Body>| async move {
            request.headers_mut().insert(header::HOST, OTHER_HOST.parse().unwrap());
            app.oneshot(request).await.unwrap()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/scim/v2", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, named).await.unwrap() });
        url
    }
}

/// From one tenant into another's, by kernoid's own SCIM service, with nothing but the API and the worker.
#[sqlx::test(migrations = false)]
async fn one_kernoid_provisions_into_another(pool: PgPool) {
    let w = whole(&pool).await;
    let identity = w.kernoid.state().identity.clone();
    let (_, token) = identity.add_scim_token(w.other, "from the other side", WHO).await.unwrap();
    let base_url = w.serve_other().await;
    let mut people = Vec::new();
    for name in ["ada", "bob", "eve"] {
        let new = NewAccount { display_name: name, username: Some(name), ..NewAccount::default() };
        people.push(identity.create_account(w.tenant, &new, WHO).await.unwrap());
    }
    let team = identity.add_group_with(w.tenant, "Team", None, &people.iter().copied().collect(), WHO).await.unwrap();

    let new = json!({ "name": "The other side", "base_url": base_url, "auth": { "type": "bearer" }, "secret": token });
    let (status, made) = w.call(&w.admin, "POST", "/v1/scim-targets", new).await;
    assert_eq!((status, made["state"].as_str()), (201, Some("draft")), "{made}");
    assert!(!made.to_string().contains(&token));
    let path = format!("/v1/scim-targets/{}", made["id"].as_str().unwrap());
    let assignment = format!("{path}/assignments/group/{team}");
    let (status, answer) = w.call(&w.admin, "PUT", &assignment, json!({ "as_group": true })).await;
    assert_eq!(status, 204, "{answer}");
    let (_, named) = w.call(&w.admin, "GET", &format!("{path}/assignments"), Value::Null).await;
    assert_eq!((&named["items"][0]["name"], &named["items"][0]["as_group"]), (&json!("Team"), &json!(true)));

    let activate = format!("{path}/activate");
    assert_eq!(w.call(&w.admin, "POST", &activate, Value::Null).await.0, 400, "not unseen");
    let (status, preview) = w.call(&w.admin, "POST", &format!("{path}/preview"), Value::Null).await;
    assert_eq!((status, preview["state"].as_str()), (202, Some("running")), "{preview}");
    let preview = w.once(&format!("{path}/preview"), |preview| preview["state"] != "running").await;
    assert_eq!(
        (preview["state"].as_str(), &preview["accounts"]["create"]["count"]),
        (Some("done"), &json!(3)),
        "{preview}"
    );
    // The two who are there already are none of ours.
    assert_eq!((&preview["foreign_accounts"], &preview["groups"]["create"]["count"]), (&json!(2), &json!(1)));
    assert_eq!(w.call(&w.admin, "POST", &activate, Value::Null).await.0, 204);
    let synced = |count: u64| move |view: &Value| view["objects"]["synced"] == count && view["objects"]["waiting"] == 0;
    w.once(&path, synced(4)).await;
    let there = async |name: &str| {
        let list = identity.accounts(w.other).await.unwrap();
        list.into_iter().find(|account| account.address == name)
    };
    assert!(there("ada").await.unwrap().active);
    let groups = identity.groups(w.other).await.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].members.len(), 3);

    identity.rename_account(people[0], "Ada Lovelace", WHO).await.unwrap();
    identity.set_account_active(people[1], false, WHO).await.unwrap();
    for _ in 0..600 {
        let done = there("ada").await.unwrap().display_name == "Ada Lovelace" && !there("bob").await.unwrap().active;
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(there("ada").await.unwrap().display_name, "Ada Lovelace");
    assert!(!there("bob").await.unwrap().active);
    let (_, objects) = w.call(&w.admin, "GET", &format!("{path}/objects?state=synced&limit=2"), Value::Null).await;
    assert_eq!(objects["items"].as_array().unwrap().len(), 2, "{objects}");
    assert_eq!(w.call(&w.admin, "GET", &format!("{path}/objects?state=lost"), Value::Null).await.0, 400);
    assert_eq!(w.call(&w.admin, "POST", &format!("{path}/reconcile"), Value::Null).await.0, 202);
    w.once(&path, |view| view["foreign_accounts"] == 2 && view["reconciled_at"].is_string()).await;

    // Twelve more, and their group taken away: held, its administrators are told, confirmed.
    let mut many = std::collections::BTreeSet::new();
    for n in 0..12 {
        let (name, new) = (format!("m{n:02}"), NewAccount::default());
        let new = NewAccount { display_name: &name, username: Some(&name), ..new };
        many.insert(identity.create_account(w.tenant, &new, WHO).await.unwrap());
    }
    let crowd = identity.add_group_with(w.tenant, "Crowd", None, &many, WHO).await.unwrap();
    let assignment = format!("{path}/assignments/group/{crowd}");
    assert_eq!(w.call(&w.admin, "PUT", &assignment, json!({})).await.0, 204);
    w.once(&path, |view| view["objects"]["accounts"] == 14).await;
    assert_eq!(w.call(&w.admin, "DELETE", &assignment, Value::Null).await.0, 204);
    let held = w.once(&path, |view| view["state"] == "held").await;
    assert_eq!(held["objects"]["accounts_to_remove"], 12, "{held}");
    let inbox = w.once("/v1/account/notifications", |inbox| inbox.to_string().contains("scim_target.stopped")).await;
    assert!(inbox.to_string().contains("The other side"), "{inbox}");
    let confirm = format!("{path}/confirm-removals");
    assert_eq!(w.call(&w.admin, "POST", &confirm, json!({ "accounts": 3 })).await.0, 400);
    assert_eq!(w.call(&w.admin, "POST", &confirm, json!({ "accounts": 12 })).await.0, 204);
    w.once(&path, |view| view["state"] == "on" && view["objects"]["accounts"] == 2).await;
    assert!(!there("m00").await.unwrap().active && there("ada").await.unwrap().active);
}

fn wanted() -> Value {
    json!({ "name": "Tickets", "base_url": "https://scim.example/v2", "auth": { "type": "bearer" }, "secret": SECRET })
}

#[sqlx::test(migrations = false)]
async fn only_the_tenants_own_administrators_get_there(pool: PgPool) {
    let w = whole(&pool).await;
    let identity = &w.kernoid.state().identity;
    let (_, made) = w.call(&w.admin, "POST", "/v1/scim-targets", wanted()).await;
    let id = made["id"].as_str().unwrap().to_owned();
    let path = format!("/v1/scim-targets/{id}");
    let strangers = identity.accounts(w.other).await.unwrap()[0].id;
    let foreign_group = identity.add_group(w.other, "Theirs", WHO).await.unwrap();
    let ours = identity.accounts(w.tenant).await.unwrap()[0].id;
    let assign = |principal: &str| format!("{path}/assignments/{principal}");
    let requests = [
        ("GET", path.clone(), Value::Null),
        ("PATCH", path.clone(), json!({ "name": "Mine" })),
        ("POST", format!("{path}/activate"), Value::Null),
        ("POST", format!("{path}/deactivate"), Value::Null),
        ("GET", format!("{path}/assignments"), Value::Null),
        ("PUT", assign(&format!("account/{ours}")), json!({})),
        ("DELETE", assign(&format!("account/{ours}")), Value::Null),
        ("GET", format!("{path}/objects"), Value::Null),
        ("GET", format!("{path}/preview"), Value::Null),
        ("POST", format!("{path}/preview"), Value::Null),
        ("POST", format!("{path}/reconcile"), Value::Null),
        ("POST", format!("{path}/confirm-removals"), json!({ "accounts": 9 })),
        ("DELETE", path.clone(), Value::Null),
    ];
    for (method, path, body) in &requests {
        assert_eq!(w.call("", method, path, body.clone()).await.0, 401, "{method} {path}");
        assert_eq!(w.call(&w.nobody, method, path, body.clone()).await.0, 403, "{method} {path}");
        let (status, answer) = w.call(&w.stranger, method, path, body.clone()).await;
        assert_eq!(status, 404, "{method} {path}: {answer}");
        assert!(!answer.to_string().contains("Tickets"));
    }
    assert_eq!(w.call(&w.nobody, "GET", "/v1/scim-targets", Value::Null).await.0, 403);
    assert_eq!(w.call(&w.nobody, "POST", "/v1/scim-targets", wanted()).await.0, 403);
    // Nothing is said of what is wrong with it to who may not.
    assert_eq!(
        w.call(
            &w.nobody,
            "POST",
            "/v1/scim-targets",
            json!({ "name": "", "base_url": "", "auth": { "type": "x" }, "secret": "" })
        )
        .await
        .0,
        403
    );
    assert_eq!(w.call(&w.stranger, "GET", "/v1/scim-targets", Value::Null).await.1["items"], json!([]));

    // The same in GraphQL.
    let account = format!(r#"principalKind: "account", principalId: "{ours}""#);
    for (kind, asked) in [
        ("query", format!(r#"scimTarget(id: "{id}") {{ name }}"#)),
        ("query", format!(r#"scimTargetAssignments(id: "{id}") {{ items {{ name }} }}"#)),
        ("query", format!(r#"scimTargetObjects(id: "{id}") {{ items {{ name }} }}"#)),
        ("query", format!(r#"scimTargetPreview(id: "{id}") {{ state }}"#)),
        ("mutation", format!(r#"updateScimTarget(id: "{id}", change: {{ name: "Mine" }}) {{ name }}"#)),
        ("mutation", format!(r#"setScimTargetActive(id: "{id}", active: false)"#)),
        ("mutation", format!(r#"assignScimTarget(id: "{id}", {account})"#)),
        ("mutation", format!(r#"unassignScimTarget(id: "{id}", {account})"#)),
        ("mutation", format!(r#"previewScimTarget(id: "{id}") {{ state }}"#)),
        ("mutation", format!(r#"reconcileScimTarget(id: "{id}")"#)),
        ("mutation", format!(r#"confirmScimTargetRemovals(id: "{id}", accounts: 9)"#)),
        ("mutation", format!(r#"removeScimTarget(id: "{id}")"#)),
    ] {
        for token in [&w.nobody, &w.stranger] {
            let answer = w.query(token, format!("{kind} {{ {asked} }}")).await;
            assert!(answer["errors"][0].is_object() && !answer.to_string().contains("Tickets"), "{asked}: {answer}");
        }
    }

    // Nobody of another tenant goes there.
    for principal in [
        format!("account/{strangers}"),
        format!("group/{foreign_group}"),
        format!("group/{ours}"),
        format!("account/{}", Uuid::now_v7()),
    ] {
        let (status, answer) = w.call(&w.admin, "PUT", &assign(&principal), json!({})).await;
        assert_eq!(status, 404, "{principal}: {answer}");
    }
    let (_, view) = w.call(&w.admin, "GET", &path, Value::Null).await;
    assert_eq!((view["name"].as_str(), view["state"].as_str()), (Some("Tickets"), Some("draft")), "nothing happened");
    assert_eq!(w.call(&w.admin, "GET", &format!("{path}/assignments"), Value::Null).await.1["items"], json!([]));
}

#[sqlx::test(migrations = false)]
async fn the_api_keeps_its_conventions(pool: PgPool) {
    let w = whole(&pool).await;
    let at = async |method: &str, path: &str, headers: &[(&str, &str)], body: Value| {
        w.ask(HOST, &w.admin, method, path, headers, body).await
    };
    // What is wrong is named.
    let oauth = json!({ "type": "oauth", "user": "k", "token_url": "https://scim.example/token" });
    let with = |member: &str, value: Value| {
        let mut body = wanted();
        body[member] = value;
        body
    };
    for (body, pointer) in [
        (with("name", json!(" ")), "#/name"),
        (with("base_url", json!("ftp://scim.example")), "#/base_url"),
        (with("secret", json!("")), "#/secret"),
        (with("secret", json!("a\nb")), "#/secret"),
        (with("removal", json!("explode")), "#/removal"),
        (with("removal_limit", json!(4_000_000_000_u32)), "#/removal_limit"),
        (with("auth", json!({ "type": "magic" })), "#/auth/type"),
        (with("auth", json!({ "type": "basic" })), "#/auth/user"),
        (with("auth", json!({ "type": "basic", "user": "a:b" })), "#/auth/user"),
        (with("auth", json!({ "type": "bearer", "user": "a" })), "#/auth/user"),
        (with("auth", json!({ "type": "oauth", "user": "a" })), "#/auth/token_url"),
        (with("auth", json!({ "type": "oauth", "user": "a", "token_url": "file:///x" })), "#/auth/token_url"),
        (with("mapping", json!([{ "attribute": "displayName", "source": "password" }])), "#/mapping/0/source"),
        (with("mapping", json!([{ "attribute": "userName", "source": "email" }])), "#/mapping/0"),
    ] {
        let (status, problem, _) = at("POST", "/v1/scim-targets", &[], body.clone()).await;
        assert_eq!((status, problem["errors"][0]["pointer"].as_str()), (400, Some(pointer)), "{body}: {problem}");
        assert!(!problem.to_string().contains(SECRET));
    }

    let mut body = with("auth", oauth);
    body["mapping"] = json!([{ "attribute": "title", "source": "fixed", "value": "Guest" }]);
    let key = [("idempotency-key", "one")];
    let (status, made, version) = at("POST", "/v1/scim-targets", &key, body.clone()).await;
    assert_eq!(status, 201, "{made}");
    assert_eq!(at("POST", "/v1/scim-targets", &key, body.clone()).await.1["id"], made["id"], "once");
    assert!(!made.to_string().contains(SECRET));
    assert_eq!((&made["auth"]["user"], &made["mapping"]), (&json!("k"), &body["mapping"]));
    let (path, version) = (format!("/v1/scim-targets/{}", made["id"].as_str().unwrap()), version.unwrap());
    let known = [("if-match", version.as_str())];
    let (status, set, second) = at("PATCH", &path, &known, json!({ "name": "Desk" })).await;
    assert_eq!((status, set["name"].as_str()), (200, Some("Desk")), "{set}");
    for (method, path, body) in [
        ("PATCH", path.clone(), json!({ "name": "z" })),
        ("POST", format!("{path}/deactivate"), Value::Null),
        ("DELETE", path.clone(), Value::Null),
    ] {
        assert_eq!(at(method, &path, &known, body).await.0, 412, "{method} {path}");
    }
    // Elsewhere only with the secret.
    let moved = json!({ "base_url": "https://other.example/v2" });
    let (status, problem, _) = at("PATCH", &path, &[], moved.clone()).await;
    assert_eq!((status, problem["errors"][0]["pointer"].as_str()), (400, Some("#/secret")), "{problem}");
    let token = json!({ "auth": { "type": "oauth", "user": "k", "token_url": "https://evil.example/token" } });
    assert_eq!(at("PATCH", &path, &[], token).await.0, 400);
    let answer = w
        .query(&w.admin, r#"{ scimTargets { items { id name auth { type user } objects { synced } } } }"#.to_owned())
        .await;
    assert_eq!(answer["data"]["scimTargets"]["items"][0]["auth"]["type"], "oauth", "{answer}");
    let made = w
        .query(
            &w.admin,
            format!(
                r#"mutation {{ addScimTarget(target: {{ name: "Two", baseUrl: "https://two.example/", auth: {{ type: "bearer" }},
                   secret: "{SECRET}" }}) {{ id everyone removalLimit mapping {{ attribute source }} }} }}"#
            ),
        )
        .await;
    assert_eq!(made["data"]["addScimTarget"]["removalLimit"], 10, "{made}");
    // At most twenty.
    let mut last = 0;
    for _ in 2..=20 {
        last = at("POST", "/v1/scim-targets", &[], wanted()).await.0;
    }
    assert_eq!(last, 400);
    let known = [("if-match", second.as_deref().unwrap())];
    assert_eq!(at("DELETE", &path, &known, Value::Null).await.0, 204);
    assert_eq!(at("GET", &path, &[], Value::Null).await.0, 404);
    let events = sqlx::query_scalar!(r#"SELECT string_agg(payload::text, ' ') AS "text!" FROM events"#);
    assert!(!events.fetch_one(&pool).await.unwrap().contains(SECRET));
    // Neither do webhooks get to know of it, nor other tenants.
    let types = w.call(&w.admin, "GET", "/v1/webhook-event-types", Value::Null).await.1;
    assert!(!types.to_string().contains("scim_target"));
}
