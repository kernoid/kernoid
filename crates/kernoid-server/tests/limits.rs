// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits over HTTP (KPR 0021): who may set and see them, what they stop, and what callers without a login are told – as
//! the server runs, with the rights of its runtime role. Set `DATABASE_URL` as for the other tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, header},
    response::Response,
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName,
    file_link::LinkRights,
    role::{Permission, Principal, Role},
    services::Service,
    session::ClientMeta,
};
use kernoid_files::{FileAccess, NewNode, SetOptions};
use kernoid_mail::{MailError, sending::LimitError};
use kernoid_server::{AppState, router, stores::Stores};
use kernoid_store::{BlobStore, TenantKeys, events::EventStore};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

const WHO: &str = "test";
const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

struct World {
    app: Router,
    stores: Stores,
    instance: Uuid,
    tenant: Uuid,
    /// Holds `tenant_admin`.
    root: Uuid,
    alice: Uuid,
    /// Of another tenant of the instance.
    eve: Uuid,
}

async fn world(owner: &PgPool, limits: &str) -> World {
    let _ = sqlx::query!("CREATE ROLE kernoid_test_runtime NOLOGIN").execute(owner).await;
    sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime('kernoid_test_runtime')"#)
        .fetch_one(owner)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .after_connect(|connection, _| {
            Box::pin(async move { sqlx::query!("SET ROLE kernoid_test_runtime").execute(connection).await.map(drop) })
        })
        .connect_with((*owner.connect_options()).clone())
        .await
        .unwrap();
    let toml = format!(
        "[database]\nurl = \"postgres://kernoid_test_runtime@unused/kernoid\"\n[blob]\nkind = \"memory\"\n\
         [encryption]\nmain_key = \"{}\"\n[limits]\n{limits}\n",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    kernoid_server::stores::migrate_parts(owner, &config, true).await.unwrap();
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events = EventStore::new(pool.clone());
    let stores = Stores { config: config.clone(), db: pool.clone(), main_keys, keys, blobs, events };

    let identity = stores.identity();
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), WHO).await.unwrap();
    let mut accounts = Vec::new();
    let mut tenants = Vec::new();
    for (name, locals) in [("firma.de", &["root", "alice"][..]), ("andere.de", &["eve"])] {
        let tenant = identity.add_tenant(instance, name, WHO).await.unwrap();
        identity.add_tenant_domain(instance, tenant, &domain(name), WHO).await.unwrap();
        identity.trust_tenant_domain(instance, tenant, &domain(name), WHO).await.unwrap();
        tenants.push(tenant);
        for local in locals {
            let address = Address::parse(&format!("{local}@{name}")).unwrap();
            let account = identity.add_account(tenant, &address, local, WHO).await.unwrap();
            identity.set_password(account, PASSWORD, WHO).await.unwrap();
            identity.grant_service(account, Service::Files, WHO).await.unwrap();
            accounts.push(account);
        }
    }
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenants[0], Principal::Account(accounts[0]), &admin, WHO).await.unwrap();

    let jmap = kernoid_jmap::Jmap::new(stores.mail(), 1_000_000, stores.queue_lifetime()).with_files(stores.files());
    let state = AppState::new(pool, stores.blobs.clone(), identity, stores.oidc())
        .with_limits(stores.limits())
        .with_jmap(jmap, kernoid_store::feed::Feed::default());
    let app = router(state, Router::new(), &config.http);
    let [root, alice, eve] = accounts.try_into().unwrap();
    World { app, stores, instance, tenant: tenants[0], root, alice, eve }
}

impl World {
    async fn login(&self, address: &str) -> String {
        let identity = self.stores.identity();
        identity.create_session(self.instance, address, PASSWORD, None, &ClientMeta::default()).await.unwrap().token
    }

    async fn send(&self, from: &str, token: Option<&str>, method: &str, path: &str, body: Value) -> Response {
        let mut request =
            Request::builder().method(method).uri(path).header("host", HOST).header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        let mut request = request.body(body).unwrap();
        let peer: std::net::SocketAddr = format!("{from}:40000").parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn call(&self, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let response = self.send("192.0.2.1", Some(token), method, path, body).await;
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// A call with `If-Match`, and the `ETag` it answers with.
    async fn at(
        &self,
        token: &str,
        method: &str,
        path: &str,
        version: Option<&str>,
        body: Value,
    ) -> (u16, Option<String>, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("content-type", "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(version) = version {
            request = request.header(header::IF_MATCH, version);
        }
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        let response = self.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status().as_u16();
        let version = response.headers().get(header::ETAG).map(|value| value.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, version, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// Whether the account may send to that many recipients: `None`, or whether it is blocked.
    async fn refused(&self, account: Uuid, recipients: usize) -> Option<bool> {
        match self.stores.mail().count_sent(account, recipients).await {
            Ok(()) => None,
            Err(MailError::Sending(LimitError::Refused(refusal))) => Some(refusal.blocked),
            Err(error) => panic!("{error}"),
        }
    }
}

fn retry_after(response: &Response) -> Option<u64> {
    response.headers().get(header::RETRY_AFTER)?.to_str().ok()?.parse().ok()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_sets_a_limit_and_how_far(owner: PgPool) {
    let w = world(&owner, "mail_per_account = 100").await;
    let (root, alice) = (w.login("root@firma.de").await, w.login("alice@firma.de").await);
    let own = format!("/v1/limits/mail.sent/{}", w.alice);
    let most = |most: u64| json!({ "most": most });

    assert_eq!(w.call(&alice, "GET", "/v1/limits", Value::Null).await.0, 403);
    assert_eq!(w.call(&alice, "PUT", "/v1/limits/mail.sent/accounts", most(1)).await.0, 403);
    let (status, list) = w.call(&root, "GET", "/v1/limits", Value::Null).await;
    assert_eq!((status, list["items"].as_array().unwrap().len()), (200, 3), "{list}");
    assert_eq!((&list["items"][0]["scope"], &list["items"][0]["most"]), (&json!("tenant"), &Value::Null));

    // Up to what the next wider limit allows, a tenant decides; beyond it, the installation.
    assert_eq!(w.call(&root, "PUT", "/v1/limits/mail.sent/accounts", most(101)).await.0, 403);
    assert_eq!(w.call(&root, "PUT", "/v1/limits/mail.sent/accounts", json!({ "unlimited": true })).await.0, 403);
    assert_eq!(w.call(&root, "PUT", "/v1/limits/mail.sent/accounts", json!({})).await.0, 400);
    assert_eq!(w.call(&root, "PUT", "/v1/limits/mail.sent/accounts", most(10)).await.0, 200);
    assert_eq!(w.call(&root, "PUT", &own, most(11)).await.0, 403);
    let (status, set) = w.call(&root, "PUT", &own, most(3)).await;
    assert_eq!((status, &set["most"], &set["set_by"]), (200, &json!(3), &json!("tenant")), "{set}");
    assert_eq!(w.refused(w.alice, 3).await, None);
    assert_eq!(w.refused(w.alice, 1).await, Some(false));
    let (_, one) = w.call(&root, "GET", &own, Value::Null).await;
    assert_eq!(one["count"], 3, "{one}");
    // Without one of its own, the tenant's for all its accounts holds.
    assert_eq!(w.refused(w.root, 11).await, Some(false));
    assert_eq!(w.call(&root, "DELETE", &own, Value::Null).await.0, 204);
    assert_eq!(w.refused(w.alice, 7).await, None);

    // What the installation set stays.
    let (identity, defaults) = (w.stores.identity(), w.stores.limits().defaults);
    let scope = kernoid_accounts::limits::LimitScope::Account(w.alice);
    identity.set_limit(w.tenant, ("mail.sent", scope), Some(None), defaults, true, WHO).await.unwrap();
    assert_eq!(w.refused(w.alice, 5000).await, None);
    assert_eq!(w.call(&root, "PUT", &own, most(3)).await.0, 403);
    assert_eq!(w.call(&root, "DELETE", &own, Value::Null).await.0, 403);

    // Another tenant's account is unknown, and so is a meter that is none.
    let other = format!("/v1/limits/mail.sent/{}", w.eve);
    for (method, body) in [("GET", Value::Null), ("PUT", most(1)), ("DELETE", Value::Null)] {
        assert_eq!(w.call(&root, method, &other, body).await.0, 404, "{method}");
    }
    assert_eq!(w.call(&root, "PUT", "/v1/limits/mail.read/tenant", most(1)).await.0, 404);
    assert_eq!(w.call(&root, "PUT", "/v1/limits/mail.recipients_refused/tenant", most(1)).await.0, 400);
    assert_eq!(w.refused(w.eve, 100).await, None);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_administrator_stops_an_accounts_sending(owner: PgPool) {
    let w = world(&owner, "").await;
    // A role that manages accounts, and holds less than root does.
    let identity = w.stores.identity();
    let desk = Role::parse("desk").unwrap();
    let permissions = [Permission::DirectoryRead, Permission::AccountsManage].into();
    identity.define_role(w.tenant, &desk, &permissions, WHO).await.unwrap();
    identity.grant_role(w.tenant, Principal::Account(w.alice), &desk, WHO).await.unwrap();
    let (root, alice) = (w.login("root@firma.de").await, w.login("alice@firma.de").await);
    let of = |account: Uuid| format!("/v1/limits/blocks/{account}");

    assert_eq!(w.call(&alice, "PUT", &of(w.root), json!({})).await.0, 403);
    assert_eq!(w.call(&root, "PUT", &of(w.eve), json!({})).await.0, 404);
    assert_eq!(w.call(&root, "PUT", &of(w.alice), json!({ "until": "2001-01-01T00:00:00Z" })).await.0, 400);
    let (status, blocked) = w.call(&root, "PUT", &of(w.alice), json!({})).await;
    assert_eq!((status, &blocked["reason"]), (200, &json!("administrator")), "{blocked}");
    assert_eq!((w.refused(w.alice, 1).await, w.refused(w.root, 1).await), (Some(true), None));
    let (_, list) = w.call(&root, "GET", "/v1/limits/blocks", Value::Null).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["account"], json!(w.alice), "{list}");
    assert_eq!((&list["items"][0]["reason"], &list["items"][0]["until"]), (&json!("administrator"), &Value::Null));
    assert_eq!(w.call(&root, "DELETE", &of(w.alice), Value::Null).await.0, 204);
    assert_eq!(w.refused(w.alice, 1).await, None);

    // GraphQL does the same.
    let query = format!("mutation {{ blockSending(account: \"{}\") {{ account until }} }}", w.alice);
    let (_, answer) = w.call(&root, "POST", "/graphql", json!({ "query": query })).await;
    assert_eq!(answer["data"]["blockSending"], json!({ "account": w.alice, "until": null }), "{answer}");
    let query = "{ sendingBlocks { items { account } } limits { items { meter scope most setBy } } }";
    let (_, answer) = w.call(&root, "POST", "/graphql", json!({ "query": query })).await;
    assert_eq!(answer["data"]["sendingBlocks"]["items"][0]["account"], json!(w.alice), "{answer}");
    assert_eq!(answer["data"]["limits"]["items"][2]["most"], 2000, "{answer}");
}

/// The conventions of the administration API (KPR 0024, 4), where limits have something of their own to say.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn limits_and_blocks_have_versions_and_name_what_is_wrong(owner: PgPool) {
    let w = world(&owner, "mail_per_account = 100").await;
    let (root, alice) = (w.login("root@firma.de").await, w.login("alice@firma.de").await);
    let accounts = "/v1/limits/mail.sent/accounts";
    let own = format!("/v1/limits/mail.sent/{}", w.alice);
    let most = |most: u64| json!({ "most": most });

    // A limit nobody set is at version 0, so the first to set it can say so; the next one cannot.
    let (status, unset, _) = w.at(&root, "GET", accounts, None, Value::Null).await;
    assert_eq!((status, unset.as_deref()), (200, Some("\"0\"")));
    let tenant = w.at(&root, "GET", "/v1/tenant", None, Value::Null).await.1;
    let (status, first, _) = w.at(&root, "PUT", accounts, unset.as_deref(), most(10)).await;
    assert_eq!(status, 200);
    assert_ne!(first, unset);
    let (status, _, problem) = w.at(&root, "PUT", accounts, unset.as_deref(), most(20)).await;
    assert_eq!((status, &problem["type"]), (412, &json!("urn:kernoid:problem:changed")), "{problem}");
    // Another limit, a block and what is counted change neither this one nor the tenant.
    assert_eq!(w.at(&root, "PUT", &own, Some("\"0\""), most(5)).await.0, 200);
    assert_eq!(w.refused(w.alice, 2).await, None);
    let block = format!("/v1/limits/blocks/{}", w.alice);
    let (status, blocked, _) = w.at(&root, "PUT", &block, None, json!({ "until": "2999-01-01T00:00:00Z" })).await;
    assert_eq!(status, 200);
    assert_eq!(w.at(&root, "GET", accounts, None, Value::Null).await.1, first);
    assert_eq!(w.at(&root, "GET", "/v1/tenant", None, Value::Null).await.1, tenant);

    // A block is read by itself, changed and lifted at the version one knows; gone, it is not found.
    let (status, version, shown) = w.at(&root, "GET", &block, None, Value::Null).await;
    assert_eq!((status, &version, &shown["until"]), (200, &blocked, &json!("2999-01-01T00:00:00Z")), "{shown}");
    let (_, longer, _) = w.at(&root, "PUT", &block, blocked.as_deref(), json!({})).await;
    assert_ne!(longer, blocked);
    assert_eq!(w.at(&root, "DELETE", &block, blocked.as_deref(), Value::Null).await.0, 412);
    assert_eq!(w.refused(w.alice, 1).await, Some(true));
    assert_eq!(w.at(&root, "DELETE", &block, longer.as_deref(), Value::Null).await.0, 204);
    for method in ["GET", "DELETE"] {
        assert_eq!(w.at(&root, method, &block, None, Value::Null).await.0, 404, "{method}");
    }
    // The same for a limit: removed, the wider one holds and is shown; there is nothing to remove a second time.
    assert_eq!(w.at(&root, "DELETE", &own, first.as_deref(), Value::Null).await.0, 412);
    assert_eq!(w.at(&root, "DELETE", &own, None, Value::Null).await.0, 204);
    assert_eq!(w.at(&root, "DELETE", &own, None, Value::Null).await.0, 404);
    assert_eq!(w.at(&root, "GET", &own, None, Value::Null).await.2["most"], 10);

    // Another tenant's account is the same as none, blocked or not.
    w.stores.identity().block_sending(w.eve, None, WHO).await.unwrap();
    for account in [w.eve, Uuid::now_v7()] {
        let path = format!("/v1/limits/blocks/{account}");
        for (method, body) in [("GET", Value::Null), ("PUT", json!({})), ("DELETE", Value::Null)] {
            let (status, _, problem) = w.at(&root, method, &path, None, body).await;
            assert_eq!((status, &problem["detail"]), (404, &json!("the account does not exist")), "{method}");
        }
    }

    // What is at fault is named, where it is.
    for (path, body, fault) in [
        (accounts, json!({}), json!({ "pointer": "#/most" })),
        (accounts, json!({ "most": 1, "unlimited": true }), json!({ "pointer": "#/unlimited" })),
        ("/v1/limits/mail.sent/everyone", most(1), json!({ "parameter": "scope" })),
        ("/v1/limits/mail.recipients_refused/tenant", most(1), json!({ "parameter": "scope" })),
        (&block, json!({ "until": "tomorrow" }), json!({ "pointer": "#/until" })),
        (&block, json!({ "until": "2001-01-01T00:00:00Z" }), json!({ "pointer": "#/until" })),
    ] {
        let (status, _, problem) = w.at(&root, "PUT", path, None, body.clone()).await;
        assert_eq!((status, &problem["type"]), (400, &json!("urn:kernoid:problem:invalid")), "{problem}");
        for (place, name) in fault.as_object().unwrap() {
            assert_eq!(&problem["errors"][0][place], name, "{path} {body}: {problem}");
        }
    }
    let query = r#"mutation { setLimit(meter: "mail.sent", scope: "accounts", new: {}) { most } }"#;
    let (_, answer) = w.call(&root, "POST", "/graphql", json!({ "query": query })).await;
    assert_eq!(answer["errors"][0]["extensions"]["errors"][0]["pointer"], "#/new/most", "{answer}");

    // Who may not, learns nothing: not whether the meter, the scope, the account or the body is any good.
    for (method, path, body) in [
        ("GET", "/v1/limits/mail.read/tenant", Value::Null),
        ("PUT", "/v1/limits/mail.read/tenant", json!({})),
        ("DELETE", "/v1/limits/mail.sent/everyone", Value::Null),
        ("GET", "/v1/limits/blocks/nobody", Value::Null),
        ("PUT", "/v1/limits/blocks/nobody", json!({ "until": "tomorrow" })),
        ("DELETE", "/v1/limits/blocks/nobody", Value::Null),
    ] {
        assert_eq!(w.at(&alice, method, path, Some("\"1\""), body).await.0, 403, "{method} {path}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn requests_without_a_login_are_bounded_per_address(owner: PgPool) {
    let w = world(&owner, "anonymous_burst = 3\nanonymous_per_second = 1").await;
    let root = w.login("root@firma.de").await;
    let ask = async |from: &str, token: Option<&str>, path: &str| w.send(from, token, "GET", path, Value::Null).await;

    // Those with a login that holds, static files and checks cost nothing.
    for _ in 0..5 {
        assert_eq!(ask("192.0.2.7", Some(&root), "/v1/limits").await.status(), 200);
        assert_ne!(ask("192.0.2.7", None, "/healthz").await.status(), 429);
    }
    for _ in 0..3 {
        assert_eq!(ask("192.0.2.7", None, "/v1/limits").await.status(), 401);
    }
    let refused = ask("192.0.2.7", None, "/v1/limits").await;
    assert_eq!(refused.status(), 429);
    assert!(retry_after(&refused).is_some_and(|wait| (1..=2).contains(&wait)));
    // Tokens that do not hold count, too; whoever has one that does shares the address unharmed.
    assert_eq!(ask("192.0.2.7", Some("ks1.no.no"), "/v1/limits").await.status(), 429);
    assert_eq!(ask("192.0.2.7", Some(&root), "/v1/limits").await.status(), 200);
    assert_eq!(ask("192.0.2.8", None, "/v1/limits").await.status(), 401);

    // A program's token for tasks alone (KPR 0004, 21) is a login like any: free while it holds, counted once it ended.
    let project = w.stores.identity().add_project(w.tenant, "Tasks", WHO).await.unwrap();
    let redirect = ["https://app.firma.de/callback".to_owned()];
    let kind = kernoid_passport::application::Kind::Public;
    let (application, _) =
        w.stores.oidc().add_application(w.tenant, project, "Tasks", kind, &redirect, &[], WHO).await.unwrap();
    sqlx::query!(
        "INSERT INTO access_tokens (token_hash, instance_id, application_id, account_id, scopes, expires_at)
         VALUES ($1, $2, $3, $4, ARRAY[$5::text], now() + interval '1 hour')",
        &kernoid_crypt::secret::lookup_hash("a-token-for-tasks")[..],
        w.instance,
        application,
        w.alice,
        kernoid_accounts::app_password::TASKS_SCOPE,
    )
    .execute(&owner)
    .await
    .unwrap();
    let tasks = async || ask("192.0.2.9", Some("a-token-for-tasks"), "/jmap/session").await.status().as_u16();
    for _ in 0..5 {
        assert_eq!(tasks().await, 200);
    }
    sqlx::query!("UPDATE access_tokens SET expires_at = now()").execute(&owner).await.unwrap();
    assert_eq!([tasks().await, tasks().await, tasks().await, tasks().await], [401, 401, 401, 429]);
}

/// What a request says of its login counts for nothing until the login is recognised.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_invented_login_does_not_lift_the_bound(owner: PgPool) {
    let w = world(&owner, "anonymous_burst = 3\nanonymous_per_second = 1").await;
    let query = json!({ "query": "{ __typename }" });
    let login = json!({});
    let mut from = 20;
    // Routes that ask for no login, and GraphQL, which answers 200 whatever the login.
    for (path, body) in [("/graphql", &query), ("/v1/sessions", &login)] {
        for token in ["x", "ks1.0193a2b4-0000-7000-8000-000000000001.abc", "a.b.c"] {
            from += 1;
            let address = format!("192.0.2.{from}");
            let mut told = Vec::new();
            for _ in 0..5 {
                told.push(w.send(&address, Some(token), "POST", path, body.clone()).await.status().as_u16());
            }
            assert!(told[..3].iter().all(|status| *status != 429), "{path} {token}: {told:?}");
            assert_eq!(told[4], 429, "{path} {token}: {told:?}");
        }
    }
    // A bounded address: whoever is logged in there goes on, also who was not seen before, whatever they ask for.
    let (root, alice) = (w.login("root@firma.de").await, w.login("alice@firma.de").await);
    let from = "192.0.2.21";
    for _ in 0..3 {
        for token in [&root, &alice] {
            // Used up right before: what follows meets an address that is refused.
            let mut asked = 0;
            while w.send(from, None, "POST", "/graphql", query.clone()).await.status() != 429 {
                asked += 1;
                assert!(asked < 50, "never refused");
            }
            assert_eq!(w.send(from, Some("x"), "POST", "/graphql", query.clone()).await.status(), 429);
            let account = json!({ "query": "{ me { id } }" });
            assert_eq!(w.send(from, Some(token), "POST", "/graphql", account).await.status(), 200);
            assert_eq!(w.send(from, Some(token), "GET", "/v1/account/app-passwords", Value::Null).await.status(), 200);
        }
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_link_takes_so_many_files_an_hour(owner: PgPool) {
    let w = world(&owner, "link_uploads = 2").await;
    let files = w.stores.files();
    let access = FileAccess::own(w.alice);
    let mut tokens = Vec::new();
    for name in ["Box", "Other"] {
        let made = files.create(&access, NewNode::directory(None, name), &SetOptions::default()).await.unwrap();
        let rights = LinkRights { read: false, download: false, add: true };
        let identity = w.stores.identity();
        tokens.push(identity.add_file_link(w.alice, made.node.id, rights, None, None, WHO).await.unwrap().1);
    }
    let add = async |token: &str, name: &str| {
        w.send("192.0.2.9", None, "POST", &format!("/v1/links/{token}/files?name={name}"), json!("content")).await
    };
    assert_eq!(add(&tokens[0], "a").await.status(), 201);
    assert_eq!(add(&tokens[0], "b").await.status(), 201);
    let refused = add(&tokens[0], "c").await;
    assert_eq!(refused.status(), 429);
    assert!(retry_after(&refused).is_some_and(|wait| wait <= 3600));
    assert_eq!(files.nodes(w.alice).await.unwrap().iter().filter(|node| node.size.is_some()).count(), 2);
    assert_eq!(add(&tokens[1], "c").await.status(), 201);
}
