// SPDX-License-Identifier: AGPL-3.0-or-later
//! The server does what its OpenAPI description says of every operation (KPR 0024, 4): who may call it, what a body and
//! a query may hold, and that every refusal is a problem. Set `DATABASE_URL` as for the other tests.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Router,
    body::Body,
    http::{Request, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DnsResolver, DomainName,
    role::{Principal, Role},
    session::ClientMeta,
};
use kernoid_server::{AppState, router, stores::Stores};
use kernoid_store::{BlobStore, TenantKeys, events::EventStore};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const WHO: &str = "test";
const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

struct World {
    app: Router,
    /// The token of an account that administers the tenant and the instance.
    root: String,
    /// The token of an account without any role.
    alice: String,
}

/// An installation with every service.
async fn world(pool: &PgPool) -> World {
    let toml = format!(
        "[database]\nurl = \"postgres://unused/kernoid\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    kernoid_server::stores::migrate_parts(pool, &config, false).await.unwrap();
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events = EventStore::new(pool.clone());
    let stores = Stores { config: config.clone(), db: pool.clone(), main_keys, keys, blobs, events };

    let identity = stores.identity();
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), WHO).await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), WHO).await.unwrap();
    let mut accounts = Vec::new();
    for name in ["root", "alice"] {
        let address = Address::parse(&format!("{name}@firma.de")).unwrap();
        let account = identity.add_account(tenant, &address, name, WHO).await.unwrap();
        identity.set_password(account, PASSWORD, WHO).await.unwrap();
        accounts.push(account);
    }
    let role = |name: &str| Role::parse(name).unwrap();
    identity.grant_role(tenant, Principal::Account(accounts[0]), &role("tenant_admin"), WHO).await.unwrap();
    identity
        .grant_instance_role(instance, Principal::Account(accounts[0]), &role("instance_admin"), WHO)
        .await
        .unwrap();
    let login = |address: &'static str| {
        let identity = stores.identity();
        async move {
            identity.create_session(instance, address, PASSWORD, None, &ClientMeta::default()).await.unwrap().token
        }
    };
    let (root, alice) = (login("root@firma.de").await, login("alice@firma.de").await);
    let notify = stores.notify().await.unwrap();
    let state = AppState::new(pool.clone(), stores.blobs.clone(), identity, stores.oidc())
        .with_dns(DnsResolver::from_system().unwrap())
        .with_privacy(stores.privacy().unwrap())
        .with_limits(stores.limits())
        .with_services(config.services)
        .with_relay(stores.serving_relay().await.unwrap())
        .with_jmap(stores.jmap(Some(&notify)), kernoid_store::feed::Feed::default())
        .with_dav(kernoid_dav::Dav::new(stores.groupware()))
        .with_notifications("kernoid@firma.de".to_owned())
        .with_notify(notify);
    World { app: router(state, Router::new(), &config.http), root, alice }
}

impl World {
    async fn call(&self, token: Option<&str>, method: &str, path: &str, body: Option<&str>) -> (u16, String, Value) {
        let mut request = Request::builder().method(method).uri(path).header("host", HOST);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request.body(Body::from(body.unwrap_or_default().to_owned())).unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let kind = response.headers().get(header::CONTENT_TYPE).map(|kind| kind.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, kind.unwrap_or_default(), serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

struct Operation {
    name: String,
    method: String,
    /// With something that does not exist in every place.
    path: String,
    statuses: BTreeSet<String>,
    anyone: bool,
    administrative: bool,
    takes_json: bool,
    needs_query: bool,
}

/// Something that could stand at a parameter of a path, but does not exist.
fn nothing(parameter: &str) -> String {
    let found = match parameter {
        "address" => "nobody@firma.de",
        "domain" => "nothing.firma.de",
        "service" => "mail",
        "kind" => "account",
        "role" => "nobody",
        "version" => "1",
        _ => return Uuid::now_v7().to_string(),
    };
    found.to_owned()
}

fn operations() -> Vec<Operation> {
    let openapi = serde_json::to_value(kernoid_server::openapi()).unwrap();
    let mut operations = Vec::new();
    for (path, item) in openapi["paths"].as_object().unwrap() {
        if !path.starts_with("/v1/") {
            continue;
        }
        let parts = path.split('/').map(|part| match part.strip_prefix('{').and_then(|part| part.strip_suffix('}')) {
            Some(parameter) => nothing(parameter),
            None => part.to_owned(),
        });
        let filled = parts.collect::<Vec<_>>().join("/");
        for (method, operation) in item.as_object().unwrap() {
            let parameters = operation["parameters"].as_array().into_iter().flatten();
            let is = |parameter: &&Value, name: &str| parameter["name"] == name;
            let needed = |parameter: &Value| parameter["in"] == "query" && parameter["required"] == true;
            operations.push(Operation {
                name: format!("{method} {path}"),
                method: method.to_uppercase(),
                path: filled.clone(),
                statuses: operation["responses"].as_object().unwrap().keys().cloned().collect(),
                anyone: operation["security"].as_array().unwrap().contains(&json!({})),
                administrative: parameters.clone().any(|parameter| is(&parameter, "kernoid-tenant")),
                takes_json: operation["requestBody"]["content"]["application/json"].is_object(),
                needs_query: parameters.clone().any(needed),
            });
        }
    }
    operations
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn every_operation_answers_as_described(pool: PgPool) {
    /// What an account may ask or do without any role: its own permissions, no change, a fixed list.
    const HARMLESS: &[&str] = &["get /v1/tenant/permissions", "patch /v1/tenant", "get /v1/webhook-event-types"];
    let world = world(&pool).await;
    let mut wrong = Vec::new();
    for operation in operations() {
        let Operation { name, method, path, .. } = &operation;
        let mut calls = vec![(None, path.clone(), None)];
        if operation.administrative {
            calls.push((Some(&world.alice), path.clone(), Some("{}")));
        }
        if operation.takes_json {
            calls.push((Some(&world.root), path.clone(), Some(r#"{ "no_such_member": true }"#)));
        }
        calls.push((Some(&world.root), format!("{path}?no_such_parameter=1"), None));
        for (token, path, body) in calls {
            let (status, kind, problem) = world.call(token.map(String::as_str), method, &path, body).await;
            let right = match (token, body) {
                (None, _) => (status == 401) != operation.anyone,
                (_, Some("{}")) if HARMLESS.contains(&name.as_str()) => status < 300,
                (_, Some("{}")) => status == 403 || status == 422 || (status == 400 && operation.needs_query),
                (_, Some(_)) => status == 422,
                (_, None) => status == 400 && problem["errors"][0]["parameter"] == "no_such_parameter",
            };
            let told = status < 400 || kind == "application/problem+json";
            if !right || !told || !operation.statuses.contains(&status.to_string()) {
                wrong.push(format!("{name} with {body:?} on {path}: {status} {kind} {problem}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A member that is not known is named, also in a body that is right without it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_unknown_member_is_named(pool: PgPool) {
    let world = world(&pool).await;
    let (status, _, project) =
        world.call(Some(&world.root), "POST", "/v1/projects", Some(r#"{ "name": "Shop" }"#)).await;
    assert_eq!(status, 201, "{project}");
    let mut application = json!({
        "project": project["id"], "name": "Shop", "kind": "confidential", "redirect_uris": ["https://shop.firma.de/callback"],
        "client_secret": "wq3kJ7-Zc0vXyB5tN2mLr8HsQe4uGd6PaF1iOo9TbRk"
    });
    let body = application.to_string();
    let (status, kind, problem) = world.call(Some(&world.root), "POST", "/v1/applications", Some(&body)).await;
    assert_eq!((status, kind.as_str()), (422, "application/problem+json"), "{problem}");
    assert_eq!(problem["errors"][0]["pointer"], "#/client_secret", "{problem}");
    let secret = application.as_object_mut().unwrap().remove("client_secret").unwrap();
    application["secret"] = secret.clone();
    let (status, _, made) =
        world.call(Some(&world.root), "POST", "/v1/applications", Some(&application.to_string())).await;
    assert_eq!(status, 201, "{made}");
}

/// The relay's limit is a setting like others: with a version, and what is taken beside it (KPR 0012, 14).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_relays_limit_has_a_version(pool: PgPool) {
    let world = world(&pool).await;
    let at = async |method: &str, version: Option<&str>, body: Option<Value>| {
        let mut request = Request::builder()
            .method(method)
            .uri("/v1/relay/quota")
            .header("host", HOST)
            .header(header::AUTHORIZATION, format!("Bearer {}", world.root))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(version) = version {
            request = request.header(header::IF_MATCH, version);
        }
        let body = Body::from(body.map(|body| body.to_string()).unwrap_or_default());
        let response = world.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let version = response.headers().get(header::ETAG).map(|tag| tag.to_str().unwrap().to_owned());
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, version, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
    };
    let (status, first, quota) = at("GET", None, None).await;
    assert_eq!((status, quota), (200, json!({ "bytes": null, "used": 0 })));
    let first = first.unwrap();
    assert_eq!(at("PUT", None, Some(json!({ "bytes": 5, "used": 1 }))).await.0, 422);
    assert_eq!(at("PUT", Some(&first), Some(json!({ "bytes": 5000 }))).await.0, 204);
    assert_eq!(at("PUT", Some(&first), Some(json!({ "bytes": 6000 }))).await.0, 412);
    let (_, second, quota) = at("GET", None, None).await;
    assert_eq!(quota, json!({ "bytes": 5000, "used": 0 }));
    assert_ne!(second.unwrap(), first);
}
