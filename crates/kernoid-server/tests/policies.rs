// SPDX-License-Identifier: AGPL-3.0-or-later
//! Policies over HTTP (KPR 0027): who sets what at which level, and that each rule holds on every way in – as the
//! server runs, with the rights of its runtime role. Set `DATABASE_URL` as for the other tests.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::ConnectInfo,
    http::{Request, header},
    response::Response,
};
use http_body_util::BodyExt;
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{
    Address, DomainName, IdentityError,
    file_link::LinkRights,
    policies::PolicyScope,
    role::{Permission, Principal, Role},
    services::Service,
    session::ClientMeta,
};
use kernoid_codec::base64::STANDARD;
use kernoid_files::{FileAccess, FilesError, NewNode, NodeUpdate, SetOptions};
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
    /// Holds `tenant_admin`, and `instance_admin`.
    root: Uuid,
    alice: Uuid,
}

async fn world(owner: &PgPool) -> World {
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
         [encryption]\nmain_key = \"{}\"\n",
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
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), WHO).await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), WHO).await.unwrap();
    let mut accounts = Vec::new();
    for local in ["root", "alice"] {
        let address = Address::parse(&format!("{local}@firma.de")).unwrap();
        let account = identity.add_account(tenant, &address, local, WHO).await.unwrap();
        identity.set_password(account, PASSWORD, WHO).await.unwrap();
        for service in [Service::Mail, Service::Files] {
            identity.grant_service(account, service, WHO).await.unwrap();
        }
        accounts.push(account);
    }
    let root = Principal::Account(accounts[0]);
    identity.grant_role(tenant, root, &Role::tenant_admin(), WHO).await.unwrap();
    identity.grant_instance_role(instance, root, &Role::instance_admin(), WHO).await.unwrap();

    let jmap = kernoid_jmap::Jmap::new(stores.mail(), 1_000_000, stores.queue_lifetime())
        .with_files(stores.files())
        .with_identity(identity.clone());
    let state = AppState::new(pool, stores.blobs.clone(), identity, stores.oidc())
        .with_limits(stores.limits())
        .with_jmap(jmap, kernoid_store::feed::Feed::default());
    let app = router(state, Router::new(), &config.http);
    World { app, stores, instance, tenant, root: accounts[0], alice: accounts[1] }
}

impl World {
    async fn try_login(&self, address: &str) -> Result<String, IdentityError> {
        let identity = self.stores.identity();
        let session = identity.create_session(self.instance, address, PASSWORD, None, &ClientMeta::default()).await?;
        Ok(session.token)
    }

    async fn login(&self, name: &str) -> String {
        self.try_login(&format!("{name}@firma.de")).await.unwrap()
    }

    async fn send(&self, authorization: Option<&str>, method: &str, path: &str, kind: &str, body: Body) -> Response {
        let mut request = Request::builder().method(method).uri(path).header("host", HOST);
        request = request.header(header::CONTENT_TYPE, kind);
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let mut request = request.body(body).unwrap();
        let peer: std::net::SocketAddr = "192.0.2.1:40000".parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn call(&self, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        let bearer = format!("Bearer {token}");
        let response = self.send(Some(&bearer), method, path, "application/json", body).await;
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn set(&self, token: &str, path: &str, value: Value) -> u16 {
        self.call(token, "PUT", path, json!({ "value": value })).await.0
    }

    async fn jmap(&self, token: &str, method: &str, arguments: Value) -> Value {
        let using =
            ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode", "https://kernoid.dev/jmap/file-links"];
        let request = json!({ "using": using, "methodCalls": [[method, arguments, "0"]] });
        let (status, answer) = self.call(token, "POST", "/jmap/api", request).await;
        assert_eq!(status, 200, "{answer}");
        answer["methodResponses"][0][1].clone()
    }

    async fn file(&self, parent: Option<Uuid>, name: &str, kind: &str, text: &str) -> Result<Uuid, FilesError> {
        let files = self.stores.files();
        let content = files.store_bytes(self.alice, Bytes::from(text.to_owned())).await?;
        let new = NewNode::file(parent, name, content, Some(kind.into()));
        Ok(files.create(&FileAccess::own(self.alice), new, &SetOptions::default()).await?.node.id)
    }

    async fn directory(&self, name: &str) -> Uuid {
        let new = NewNode::directory(None, name);
        let files = self.stores.files();
        files.create(&FileAccess::own(self.alice), new, &SetOptions::default()).await.unwrap().node.id
    }

    async fn link(&self, node: Uuid, rights: LinkRights) -> (Uuid, String) {
        self.stores.identity().add_file_link(self.alice, node, rights, None, None, WHO).await.unwrap()
    }

    /// What people with a link get, without a login: the status, the headers asked for, the text.
    async fn open(&self, path: &str) -> (u16, String, String, String) {
        let response = self.send(None, "GET", path, "text/plain", Body::empty()).await;
        let status = response.status().as_u16();
        let header =
            |name| response.headers().get(name).map(|value| value.to_str().unwrap().to_owned()).unwrap_or_default();
        let (kind, disposition) = (header(header::CONTENT_TYPE), header(header::CONTENT_DISPOSITION));
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, kind, disposition, String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn each_level_is_only_ever_stricter(owner: PgPool) {
    let w = world(&owner).await;
    let (root, alice) = (w.login("root").await, w.login("alice").await);
    let of_instance = "/v1/instance/policies/links.max_days";
    let of_tenant = "/v1/tenant/policies/links.max_days";
    let of_store = format!("{of_tenant}?place=store:{}", w.alice);

    for path in ["/v1/tenant/policies", "/v1/instance/policies", "/v1/tenant/links", "/v1/tenant/security"] {
        assert_eq!(w.call(&alice, "GET", path, Value::Null).await.0, 403, "{path}");
        assert_eq!(w.call(&root, "GET", path, Value::Null).await.0, 200, "{path}");
    }
    assert_eq!(w.set(&alice, of_tenant, json!(1)).await, 403);
    // Whoever manages accounts sets no policies, and whoever does for a tenant does not for the instance.
    let identity = w.stores.identity();
    let desk = Role::parse("desk").unwrap();
    let permissions = [Permission::DirectoryRead, Permission::PoliciesManage].into();
    identity.define_role(w.tenant, &desk, &permissions, WHO).await.unwrap();
    identity.grant_role(w.tenant, Principal::Account(w.alice), &desk, WHO).await.unwrap();
    assert_eq!(w.set(&alice, of_instance, json!(1)).await, 403);
    assert_eq!(w.set(&alice, of_tenant, json!(200)).await, 200);

    let (status, set) = w.call(&root, "PUT", of_instance, json!({ "value": 90 })).await;
    assert_eq!((status, &set["effective"]), (200, &json!({ "value": 90, "origin": "operator" })), "{set}");
    // What the tenant set before stays, bounded.
    let (_, now) = w.call(&root, "GET", of_tenant, Value::Null).await;
    assert_eq!((&now["set"], &now["value"]), (&json!(true), &json!(200)), "{now}");
    assert_eq!(now["effective"], json!({ "value": 90, "origin": "operator" }));
    let (status, refused) = w.call(&root, "PUT", of_tenant, json!({ "value": 91 })).await;
    assert_eq!((status, &refused["errors"][0]["pointer"]), (400, &json!("#/value")), "{refused}");
    assert!(refused["detail"].as_str().unwrap().contains("operator"), "{refused}");
    assert_eq!(w.set(&root, of_tenant, Value::Null).await, 400);
    assert_eq!(w.set(&root, of_tenant, json!(30)).await, 200);
    assert_eq!(w.set(&root, &of_store, json!(31)).await, 400);
    let (_, store) = w.call(&root, "PUT", &of_store, json!({ "value": 7 })).await;
    assert_eq!(store["effective"], json!({ "value": 7, "origin": "place" }), "{store}");
    assert_eq!(store["above"], json!({ "value": 30, "origin": "tenant" }));
    // A store of its own; the tenant's version and setting are another thing.
    let (_, tenant) = w.call(&root, "GET", of_tenant, Value::Null).await;
    assert_eq!(tenant["effective"]["value"], 30);

    // Nothing that is none: places, names, values, levels.
    for (path, value, status) in [
        (format!("{of_tenant}?place=store:{}", Uuid::now_v7()), json!(5), 404),
        (format!("{of_tenant}?place=shelf:{}", w.alice), json!(5), 400),
        ("/v1/tenant/policies/links.colour".into(), json!(5), 404),
        (of_tenant.into(), json!("many"), 400),
        (of_tenant.into(), json!(0), 400),
        (format!("/v1/tenant/policies/sessions.max_hours?place=store:{}", w.alice), json!(5), 400),
    ] {
        assert_eq!(w.set(&root, &path, value).await, status, "{path}");
    }

    assert_eq!(w.call(&root, "DELETE", of_tenant, Value::Null).await.0, 204);
    let (_, now) = w.call(&root, "GET", of_tenant, Value::Null).await;
    assert_eq!((&now["set"], &now["effective"]["value"]), (&json!(false), &json!(90)), "{now}");

    // Every change is in the audit log of its level.
    for (path, kind, times) in [
        ("/v1/audit?aggregate_type=tenant", "tenant.policy_set", 3),
        ("/v1/audit?aggregate_type=tenant", "tenant.policy_removed", 1),
        ("/v1/audit?scope=instance", "instance.policy_set", 1),
    ] {
        let (status, log) = w.call(&root, "GET", path, Value::Null).await;
        let found =
            log["items"].as_array().map(|items| items.iter().filter(|entry| entry["event_type"] == kind).count());
        assert_eq!((status, found), (200, Some(times)), "{path}: {log}");
    }

    // GraphQL says and does the same.
    let query = |query: &str| json!({ "query": query });
    let change = "mutation { setPolicy(name: \"links.max_days\", value: 10) }";
    let (_, answer) = w.call(&root, "POST", "/graphql", query(change)).await;
    assert_eq!(answer["data"]["setPolicy"], true, "{answer}");
    let (_, answer) = w
        .call(
            &root,
            "POST",
            "/graphql",
            query("{ policy(name: \"links.max_days\") { value effective { value origin } } }"),
        )
        .await;
    assert_eq!(answer["data"]["policy"]["effective"], json!({ "value": 10, "origin": "tenant" }), "{answer}");
    let (_, answer) = w
        .call(
            &alice,
            "POST",
            "/graphql",
            query("mutation { setPolicy(name: \"links.allowed\", value: false, wholeInstance: true) }"),
        )
        .await;
    assert_eq!(answer["errors"][0]["extensions"]["code"], "FORBIDDEN", "{answer}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_names_the_version_it_is_of(owner: PgPool) {
    let w = world(&owner).await;
    let root = format!("Bearer {}", w.login("root").await);
    let path = "/v1/tenant/policies/links.max_days";
    let put = async |path: &str, version: Option<&str>, value: u64| {
        let mut request = Request::put(path).header("host", HOST).header(header::CONTENT_TYPE, "application/json");
        request = request.header(header::AUTHORIZATION, &root);
        if let Some(version) = version {
            request = request.header(header::IF_MATCH, version);
        }
        let request = request.body(Body::from(json!({ "value": value }).to_string())).unwrap();
        let response = w.app.clone().oneshot(request).await.unwrap();
        let tag = response.headers().get(header::ETAG).map(|tag| tag.to_str().unwrap().to_owned());
        (response.status().as_u16(), tag)
    };
    let (status, first) = put(path, None, 30).await;
    assert_eq!(status, 200);
    // Another place's setting is no change of this one.
    assert_eq!(put(&format!("{path}?place=store:{}", w.alice), None, 3).await.0, 200);
    let (status, second) = put(path, first.as_deref(), 20).await;
    assert_eq!(status, 200);
    assert_ne!(first, second);
    assert_eq!(put(path, first.as_deref(), 10).await.0, 412);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn links_keep_to_the_rules_in_force(owner: PgPool) {
    let w = world(&owner).await;
    let (root, alice) = (w.login("root").await, w.login("alice").await);
    let identity = w.stores.identity();
    let directory = w.directory("Box").await;
    w.file(Some(directory), "note.txt", "text/plain", "hello").await.unwrap();
    let both = LinkRights { read: true, download: true, add: true };
    let (id, token) = w.link(directory, both).await;
    let here = format!("/v1/links/{token}");
    let policy = |name: &str| format!("/v1/tenant/policies/links.{name}");
    let add = async || w.send(None, "POST", &format!("{here}/files?name=x.txt"), "text/plain", Body::from("x")).await;
    assert_eq!(w.open(&here).await.0, 200);
    assert_eq!(add().await.status(), 201);

    // What it would mean is said before; the setting changes nothing yet.
    let (status, preview) =
        w.call(&root, "POST", &format!("{}/preview", policy("password_required")), json!({ "value": true })).await;
    let touched = json!({ "closed": 1, "shortened": 0, "narrowed": 0, "opened": 0 });
    assert_eq!((status, &preview["links"]), (200, &touched), "{preview}");
    assert_eq!(w.open(&here).await.0, 200);

    // Then the link is closed, and open again when the rule goes – at each level.
    for (path, value) in [
        (policy("password_required"), json!(true)),
        (policy("expiry_required"), json!(true)),
        (policy("allowed"), json!(false)),
        (format!("{}?place=store:{}", policy("allowed"), w.alice), json!(false)),
        ("/v1/instance/policies/links.allowed".into(), json!(false)),
    ] {
        assert_eq!(w.set(&root, &path, value).await, 200, "{path}");
        let (status, _, _, body) = w.open(&here).await;
        assert_eq!(status, 404, "{path}");
        assert!(!body.contains("links."), "a stranger learns of no rule: {body}");
        assert_eq!(add().await.status(), 404, "{path}");
        let made = identity.add_file_link(w.alice, directory, both, None, None, WHO).await;
        assert!(matches!(made, Err(IdentityError::Policy { .. })), "{path}: {made:?}");
        let (_, list) = w.call(&root, "GET", "/v1/tenant/links", Value::Null).await;
        assert_eq!(list["items"][0]["open"], false, "{list}");
        assert_eq!(list["items"][0]["closed_by"], path[path.find("links.").unwrap()..].split('?').next().unwrap());
        assert_eq!(w.call(&root, "DELETE", &path, Value::Null).await.0, 204, "{path}");
        assert_eq!(w.open(&here).await.0, 200, "{path}");
    }

    // A drop box no longer takes files, and still shows what it may.
    assert_eq!(w.set(&root, &policy("drop_box"), json!(false)).await, 200);
    assert_ne!(add().await.status(), 201);
    assert_eq!(w.open(&here).await.0, 200);
    assert_eq!(w.call(&root, "DELETE", &policy("drop_box"), Value::Null).await.0, 204);

    // The longest duration: who names no end gets it, who names a later one is told which rule says no.
    assert_eq!(w.set(&root, &policy("max_days"), json!(10)).await, 200);
    let made = w
        .jmap(&alice, "FileLink/set", json!({ "accountId": w.alice, "create": {
            "short": { "nodeId": directory },
            "long": { "nodeId": directory, "expires": (Timestamp::now() + SignedDuration::from_hours(24 * 11)).to_string() },
        } }))
        .await;
    assert!(made["created"]["short"].is_object(), "{made}");
    let refused = &made["notCreated"]["long"];
    assert_eq!((&refused["type"], &refused["policy"]), (&json!("forbidden"), &json!("links.max_days")), "{made}");
    assert_eq!(refused["origin"], "tenant");
    let (_, list) = w.call(&root, "GET", "/v1/tenant/links", Value::Null).await;
    for link in list["items"].as_array().unwrap() {
        let ends: Timestamp = link["ends_at"].as_str().unwrap().parse().unwrap();
        let days = ends.duration_since(Timestamp::now()).as_hours() / 24;
        assert!((9..=10).contains(&days), "{link}");
        // What people call their own files is not told.
        assert_eq!((&link["name"], &link["owner_name"]), (&Value::Null, &json!("alice")));
    }

    // An administrator closes one for good.
    assert_eq!(w.call(&alice, "DELETE", &format!("/v1/tenant/links/{id}"), Value::Null).await.0, 403);
    assert_eq!(w.call(&root, "DELETE", &format!("/v1/tenant/links/{id}"), Value::Null).await.0, 204);
    assert_eq!(w.call(&root, "DELETE", &format!("/v1/tenant/links/{id}"), Value::Null).await.0, 404);
    assert_eq!(w.open(&here).await.0, 404);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_link_to_look_at_lets_nobody_save(owner: PgPool) {
    let w = world(&owner).await;
    let root = w.login("root").await;
    let directory = w.directory("Box").await;
    let text = w.file(Some(directory), "note.txt", "text/plain", "hello").await.unwrap();
    let archive = w.file(Some(directory), "all.zip", "application/zip", "PK").await.unwrap();
    let long = format!("<p>{}</p>", "x".repeat(4 * 1024 * 1024));
    let long = w.file(Some(directory), "long.html", "text/html", &long).await.unwrap();
    let (_, looking) = w.link(directory, LinkRights { read: true, download: false, add: false }).await;
    let (_, saving) = w.link(directory, LinkRights::default()).await;
    let at = |token: &str, node: Uuid| format!("/v1/links/{token}/download/{node}");

    let (_, _, _, view) = w.open(&format!("/v1/links/{looking}")).await;
    assert_eq!(serde_json::from_str::<Value>(&view).unwrap()["mayDownload"], false, "{view}");
    // Whatever is asked for, what a browser shows is shown, and nothing else is sent.
    for query in ["", "?inline=1", "?inline=0"] {
        let (status, _, disposition, body) = w.open(&format!("{}{query}", at(&looking, text))).await;
        assert_eq!((status, body.as_str()), (200, "hello"), "{query}");
        assert!(disposition.starts_with("inline"), "{disposition}");
        let (status, _, _, body) = w.open(&format!("{}{query}", at(&looking, archive))).await;
        assert_eq!((status, body.contains("PK")), (403, false), "{query}");
    }
    assert!(w.open(&at(&saving, archive)).await.2.starts_with("attachment"));
    // The rule does the same to links that may.
    assert_eq!(w.set(&root, "/v1/tenant/policies/links.download", json!(false)).await, 200);
    assert_eq!(w.open(&at(&saving, archive)).await.0, 403);
    assert!(w.open(&at(&saving, text)).await.2.starts_with("inline"));
    // A page too long to be written anew would be saved as it is: nobody gets it, and the list says so.
    assert_eq!(w.set(&root, "/v1/instance/policies/files.active_content", json!("show")).await, 200);
    let (status, _, _, body) = w.open(&at(&looking, long)).await;
    assert_eq!((status, body.contains("xxxx")), (403, false));
    let (_, _, _, list) = w.open(&format!("/v1/links/{looking}/nodes")).await;
    let list: Value = serde_json::from_str(&list).unwrap();
    let nodes = list.as_array().or_else(|| list["nodes"].as_array()).unwrap();
    let shown = |name: &str| nodes.iter().find(|node| node["name"] == name).unwrap()["shown"].clone();
    assert_eq!((shown("note.txt"), shown("long.html")), (json!(true), json!(false)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_can_carry_programs_is_never_shown_as_it_is(owner: PgPool) {
    let w = world(&owner).await;
    let (root, alice) = (w.login("root").await, w.login("alice").await);
    let directory = w.directory("Box").await;
    let page = "<p onclick=\"x()\">Hi</p><script>alert(1)</script>";
    let html = w.file(Some(directory), "page.html", "text/html", page).await.unwrap();
    let drawing = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
    let svg = w.file(Some(directory), "drawing.svg", "image/svg+xml", drawing).await.unwrap();
    let (_, token) = w.link(directory, LinkRights::default()).await;
    let at = |node: Uuid| format!("/v1/links/{token}/download/{node}?inline=1");
    let blob = async |node: Uuid, kind: &str| {
        let got = w.jmap(&alice, "FileNode/get", json!({ "accountId": w.alice, "ids": [node] })).await;
        let blob = got["list"][0]["blobId"].as_str().unwrap().to_owned();
        let path = format!("/jmap/download/{}/{blob}/file?accept={kind}&inline=1", w.alice);
        let response = w.send(Some(&format!("Bearer {alice}")), "GET", &path, "text/plain", Body::empty()).await;
        let header = |name| response.headers().get(name).map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default();
        let (kind, disposition) = (header(header::CONTENT_TYPE), header(header::CONTENT_DISPOSITION));
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (kind, disposition, String::from_utf8_lossy(&bytes).into_owned())
    };

    // By default it is only saved, as before there was a rule.
    for node in [html, svg] {
        assert!(w.open(&at(node)).await.2.starts_with("attachment"));
    }
    assert!(blob(html, "text/html").await.1.starts_with("attachment"));
    // Shown, it is written anew – and only the operator may loosen the default.
    let path = "/v1/tenant/policies/files.active_content";
    assert_eq!(w.set(&root, path, json!("show")).await, 400);
    assert_eq!(w.set(&root, "/v1/instance/policies/files.active_content", json!("show")).await, 200);
    let (_, kind, disposition, body) = w.open(&at(html)).await;
    assert!(kind.starts_with("text/html") && disposition.starts_with("inline"), "{kind} {disposition}");
    assert!(body.contains("Hi") && !body.contains("script") && !body.contains("onclick"), "{body}");
    let (_, kind, disposition, body) = w.open(&at(svg)).await;
    assert!(kind.starts_with("text/plain") && disposition.starts_with("inline"), "{kind} {disposition}");
    assert_eq!(body, drawing);
    let (kind, disposition, body) = blob(html, "text/html").await;
    assert!(kind.starts_with("text/html") && disposition.starts_with("inline"), "{kind} {disposition}");
    assert!(!body.contains("script"), "{body}");
    // What is not one type is no HTML, and neither a page nor text: it is saved, as a file of unknown type.
    for odd in
        ["text/html,%20image/png", "image/png,text/html", "text/html;%20a=b,%20text/plain", "image/svg%2Bxml,a/b"]
    {
        let (kind, disposition, _) = blob(html, odd).await;
        assert_eq!(kind, "application/octet-stream", "{odd}");
        assert!(disposition.starts_with("attachment"), "{odd}: {disposition}");
    }
    // Hidden, people with a link do not even see it; who logs in saves it.
    assert_eq!(w.set(&root, path, json!("hide")).await, 200);
    assert_eq!(w.open(&at(html)).await.0, 404);
    let (_, _, _, list) = w.open(&format!("/v1/links/{token}/nodes")).await;
    assert!(!list.contains("page.html") && !list.contains("drawing.svg"), "{list}");
    assert!(blob(html, "text/html").await.1.starts_with("attachment"));
    // What counts is the type it has now, also for what is sent.
    let other = NodeUpdate { media_type: Some("application/octet-stream".into()), ..NodeUpdate::default() };
    w.stores.files().update(&FileAccess::own(w.alice), html, other, &SetOptions::default()).await.unwrap();
    let (status, kind, disposition, _) = w.open(&at(html)).await;
    assert_eq!((status, kind.as_str()), (200, "application/octet-stream"));
    assert!(disposition.starts_with("attachment"), "{disposition}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn uploads_keep_to_the_rules_on_every_way_in(owner: PgPool) {
    let w = world(&owner).await;
    let (root, alice) = (w.login("root").await, w.login("alice").await);
    let directory = w.directory("Box").await;
    let old = w.file(Some(directory), "old.exe", "application/octet-stream", "MZ").await.unwrap();
    let plain = w.file(Some(directory), "plain.txt", "text/plain", "12345678").await.unwrap();
    let (_, token) = w.link(directory, LinkRights { read: true, download: true, add: true }).await;
    assert_eq!(w.set(&root, "/v1/tenant/policies/uploads.blocked_types", json!([".EXE", "video/*"])).await, 200);
    assert_eq!(w.set(&root, "/v1/tenant/policies/uploads.max_bytes", json!(8)).await, 200);

    let refused =
        |error: &FilesError, name: &str| matches!(error, FilesError::Policy { policy, .. } if *policy == name);
    for (name, kind, text, policy) in [
        ("new.exe", "application/octet-stream", "MZ", "uploads.blocked_types"),
        ("clip", "video/mp4", "x", "uploads.blocked_types"),
        ("long.txt", "text/plain", "123456789", "uploads.max_bytes"),
    ] {
        let error = w.file(Some(directory), name, kind, text).await.unwrap_err();
        assert!(refused(&error, policy), "{name}: {error}");
    }
    let (files, me) = (w.stores.files(), FileAccess::own(w.alice));
    let options = SetOptions::default();
    let rename = NodeUpdate { name: Some("plain.exe".into()), ..NodeUpdate::default() };
    let error = files.update(&me, plain, rename, &options).await.unwrap_err();
    assert!(refused(&error, "uploads.blocked_types"), "{error}");
    // What is there stays: it can be moved and thrown away.
    let to_top = NodeUpdate { parent: Some(None), ..NodeUpdate::default() };
    files.update(&me, old, to_top, &options).await.unwrap();
    let thrown = files.trash(&me, old).await.unwrap();
    // But it gets no such name on the way there.
    let renamed = NodeUpdate { parent: Some(thrown.parent), name: Some("x.exe".into()), ..NodeUpdate::default() };
    let error = files.update(&me, plain, renamed, &options).await.unwrap_err();
    assert!(refused(&error, "uploads.blocked_types"), "{error}");

    // WebDAV, a link and JMAP.
    let (_, secret) = w.stores.identity().add_app_password(w.alice, "Files", WHO).await.unwrap();
    let basic = format!("Basic {}", STANDARD.encode(format!("alice@firma.de:{secret}")));
    let dav = async |name: &str, text: &str| {
        let path = format!("/webdav/alice@firma.de/{name}");
        w.send(Some(&basic), "PUT", &path, "text/plain", Body::from(text.to_owned())).await.status().as_u16()
    };
    let paths = w.send(Some(&basic), "PROPFIND", "/webdav/", "text/xml", Body::empty()).await;
    assert_eq!(paths.status().as_u16(), 207);
    let home = String::from_utf8(paths.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert_eq!(dav("ok.txt", "1234").await, 201, "{home}");
    assert_eq!(dav("bad.exe", "1234").await, 403);
    assert_eq!(dav("big.txt", "123456789").await, 413);
    let add = async |name: &str, text: &str| {
        let path = format!("/v1/links/{token}/files?name={name}");
        w.send(None, "POST", &path, "text/plain", Body::from(text.to_owned())).await.status().as_u16()
    };
    assert_eq!((add("a.txt", "1").await, add("a.exe", "1").await, add("b.txt", "123456789").await), (201, 403, 413));
    let change = json!({ "accountId": w.alice, "update": { plain.to_string(): { "name": "plain.exe" } } });
    let answer = w.jmap(&alice, "FileNode/set", change).await;
    assert_eq!(answer["notUpdated"][plain.to_string()]["policy"], "uploads.blocked_types", "{answer}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn sessions_end_by_the_rules(owner: PgPool) {
    let w = world(&owner).await;
    let (root, alice) = (w.login("root").await, w.login("alice").await);
    let works = async |token: &str| w.call(token, "GET", "/v1/sessions/current", Value::Null).await.0;
    let age = async |column: &str| {
        // The owner of the database, since no session's beginning changes otherwise.
        let statement = match column {
            "created_at" => sqlx::query!(
                "UPDATE sessions SET created_at = now() - interval '3 hours' WHERE account_id = $1",
                w.alice
            ),
            _ => sqlx::query!(
                "UPDATE sessions SET last_used_at = now() - interval '20 minutes' WHERE account_id = $1",
                w.alice
            ),
        };
        statement.execute(&owner).await.unwrap();
    };
    assert_eq!(works(&alice).await, 200);
    age("created_at").await;
    assert_eq!(works(&alice).await, 200);
    assert_eq!(w.set(&root, "/v1/tenant/policies/sessions.max_hours", json!(2)).await, 200);
    assert_eq!(works(&alice).await, 401, "older than the rule allows");
    assert_eq!(works(&root).await, 200);
    let alice = w.login("alice").await;
    age("last_used_at").await;
    assert_eq!(works(&alice).await, 200);
    age("last_used_at").await;
    assert_eq!(w.set(&root, "/v1/instance/policies/sessions.idle_minutes", json!(15)).await, 200);
    assert_eq!(works(&alice).await, 401, "nobody used it");
    // Use keeps it: what was noted a while ago is noted anew.
    let alice = w.login("alice").await;
    sqlx::query!("UPDATE sessions SET last_used_at = now() - interval '10 minutes' WHERE account_id = $1", w.alice)
        .execute(&owner)
        .await
        .unwrap();
    assert_eq!(works(&alice).await, 200);
    let used = sqlx::query_scalar!(
        r#"SELECT max(last_used_at) > now() - interval '1 minute' AS "used!" FROM sessions WHERE account_id = $1"#,
        w.alice
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert!(used);
}

/// The view that says when a session ends computes what `kernoid_core::policy` does, whatever the levels set.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_database_and_the_rules_agree_on_sessions(owner: PgPool) {
    let w = world(&owner).await;
    w.login("alice").await;
    // As one that was to last as long as any.
    sqlx::query!("UPDATE sessions SET expires_at = created_at + interval '720 hours' WHERE account_id = $1", w.alice)
        .execute(&owner)
        .await
        .unwrap();
    let identity = w.stores.identity();
    let (operator, tenant) = (PolicyScope::Instance(w.instance), PolicyScope::Tenant(w.tenant, None));
    for (above, below) in [(None, None), (Some(300), None), (Some(300), Some(40)), (None, Some(40))] {
        for (scope, hours) in [(tenant, None), (operator, above), (tenant, below)] {
            let value = hours.map(|hours: u64| json!(hours));
            identity.set_policy(scope, "sessions.max_hours", value.as_ref(), WHO).await.unwrap();
        }
        let ends = sqlx::query_scalar!(
            r#"SELECT round(extract(epoch FROM ends_at - created_at) / 3600)::bigint AS "hours!"
               FROM live_sessions WHERE account_id = $1"#,
            w.alice,
        )
        .fetch_one(&owner)
        .await
        .unwrap();
        let rules = identity.policies_at(tenant).await.unwrap();
        assert_eq!(Some(ends as u64), rules.get("sessions.max_hours").value.number(), "{above:?} {below:?}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn logins_and_passwords_keep_to_the_rules(owner: PgPool) {
    let w = world(&owner).await;
    let root = w.login("root").await;
    let identity = w.stores.identity();
    let policy = |name: &str| format!("/v1/tenant/policies/{name}");

    // Nobody locks the last administrators out: none of them has a passkey.
    let (status, problem) = w.call(&root, "PUT", &policy("login.methods"), json!({ "value": ["passkey"] })).await;
    assert_eq!(status, 400, "{problem}");
    assert!(problem["detail"].as_str().unwrap().contains("log in"), "{problem}");
    assert!(w.try_login("alice@firma.de").await.is_ok());

    // Nor those of the instance who live in the tenant, where one of its own has a passkey.
    let (admin, operator) = (Role::tenant_admin(), Role::instance_admin());
    let alice = Principal::Account(w.alice);
    identity.grant_role(w.tenant, alice, &admin, WHO).await.unwrap();
    sqlx::query!(
        "INSERT INTO account_passkeys (id, account_id, name, credential_id, credential) VALUES ($1, $2, 'Key', 'k', '{}')",
        Uuid::now_v7(),
        w.alice,
    )
    .execute(&owner)
    .await
    .unwrap();
    assert_eq!(w.set(&root, &policy("login.methods"), json!(["passkey"])).await, 400);
    identity.grant_instance_role(w.instance, alice, &operator, WHO).await.unwrap();
    assert_eq!(w.set(&root, &policy("login.methods"), json!(["passkey"])).await, 200);
    assert!(w.try_login("alice@firma.de").await.is_err());
    // While it holds, the last who can log in keeps the role, though another has it.
    assert!(identity.revoke_role(w.tenant, alice, &admin, WHO).await.is_err());
    assert_eq!(w.call(&root, "DELETE", &policy("login.methods"), Value::Null).await.0, 204);
    identity.revoke_role(w.tenant, alice, &admin, WHO).await.unwrap();

    // App passwords stop, and work again.
    let (_, secret) = identity.add_app_password(w.alice, "Mail", WHO).await.unwrap();
    assert!(identity.mail_login("alice@firma.de", &secret, None).await.is_ok());
    assert_eq!(w.set(&root, &policy("app_passwords.allowed"), json!(false)).await, 200);
    assert!(identity.mail_login("alice@firma.de", &secret, None).await.is_err());
    let made = identity.add_app_password(w.alice, "Phone", WHO).await;
    assert!(matches!(made, Err(IdentityError::Policy { .. })), "{made:?}");
    assert_eq!(w.call(&root, "DELETE", &policy("app_passwords.allowed"), Value::Null).await.0, 204);
    assert!(identity.mail_login("alice@firma.de", &secret, None).await.is_ok());

    // New passwords.
    for weak in ["alice@firma.de", "aaaaaaaaaaaaaa", "abcdefghijklmnop", "1234567890123"] {
        assert!(identity.set_password(w.alice, weak, WHO).await.is_err(), "{weak}");
    }
    assert_eq!(w.set(&root, &policy("passwords.min_length"), json!(11)).await, 400);
    assert_eq!(w.set(&root, &policy("passwords.min_length"), json!(40)).await, 200);
    assert!(identity.set_password(w.alice, PASSWORD, WHO).await.is_err());
    assert!(w.try_login("alice@firma.de").await.is_ok(), "the password there is stays good");

    // A second factor for everybody.
    assert!(!identity.tenant_requires_mfa(w.tenant).await.unwrap());
    assert_eq!(w.set(&root, "/v1/instance/policies/login.second_factor", json!(true)).await, 200);
    assert!(identity.tenant_requires_mfa(w.tenant).await.unwrap());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_goes_outside_only_where_it_may(owner: PgPool) {
    let w = world(&owner).await;
    let root = w.login("root").await;
    let mail = w.stores.mail();
    let script = "redirect \"someone@elsewhere.example\"; redirect \"root@firma.de\";";
    mail.put_sieve_script(w.alice, "on", script, true).await.unwrap();
    let hints = async || w.call(&root, "GET", "/v1/tenant/security", Value::Null).await.1["hints"].to_string();
    assert!(hints().await.contains("forwarding_allowed"));
    let deliver = async |n: u32| {
        let raw = format!("From: a@b.example\r\nTo: alice@firma.de\r\nMessage-ID: <{n}@b.example>\r\n\r\nHi\r\n");
        let delivery = kernoid_mail::Delivery { from: "a@b.example", to: "alice@firma.de", junk: false };
        let stored = mail.deliver(w.alice, Bytes::from(raw), delivery).await.unwrap();
        let sent = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM outbound_recipients"#).fetch_one(&owner).await;
        (matches!(stored, kernoid_mail::Delivered::Stored(_)), sent.unwrap())
    };
    assert_eq!(deliver(1).await, (false, 2));
    assert_eq!(w.set(&root, "/v1/tenant/policies/mail.forwarding", json!(false)).await, 200);
    // To the tenant's own addresses it still goes; what would have gone outside is kept.
    assert_eq!(deliver(2).await, (true, 3));
    assert!(!hints().await.contains("forwarding_allowed"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn programs_declare_and_ask(owner: PgPool) {
    let w = world(&owner).await;
    let root = w.login("root").await;
    let identity = w.stores.identity();
    let project = identity.add_project(w.tenant, "Boards", WHO).await.unwrap();
    identity.set_project_role(w.tenant, project, "policies", "Policies", None, WHO).await.unwrap();
    let robot = identity.add_service(w.tenant, "Boards", WHO).await.unwrap();
    let (_, secret) = identity.add_service_secret(robot, None, WHO).await.unwrap();
    let form = format!(
        "grant_type=client_credentials&client_id={robot}&client_secret={}&scope=urn:kernoid:project:id:{project}",
        kernoid_codec::percent::encode(&secret, &kernoid_codec::percent::FORM),
    );
    let token = async || {
        let kind = "application/x-www-form-urlencoded";
        let answer = w.send(None, "POST", "/oauth/v2/token", kind, Body::from(form.clone())).await;
        let bytes = answer.into_body().collect().await.unwrap().to_bytes();
        let answer: Value = serde_json::from_slice(&bytes).unwrap();
        answer["access_token"].as_str().unwrap_or_else(|| panic!("{answer}")).to_owned()
    };
    let policy = |name: &str| {
        json!({ "name": name, "kind": { "type": "at_most", "unit": "count", "least": 1, "most": 50 }, "default": 20,
                "levels": ["operator", "tenant", "place"], "title": { "en": "Boards" }, "about": { "en": "So many." } })
    };
    let declare = |policies: Value| json!({ "program": "boards", "policies": policies });
    let asked = format!("/v1/policies/effective?tenant={}", w.tenant);

    // Without the role nobody declares or asks.
    let before = token().await;
    let path = "/v1/policies/declarations";
    assert_eq!(w.call(&before, "PUT", path, declare(json!([policy("boards.most")]))).await.0, 401);
    assert_eq!(w.call(&root, "GET", &asked, Value::Null).await.0, 401);
    identity.grant_project_role(w.tenant, project, Principal::Account(robot), "policies", WHO).await.unwrap();
    let robot = token().await;
    for wrong in ["links.most", "other.most", "boards", "boards.Most"] {
        assert_eq!(w.call(&robot, "PUT", path, declare(json!([policy(wrong)]))).await.0, 400, "{wrong}");
    }
    let (status, said) = w.call(&robot, "PUT", path, declare(json!([policy("boards.most")]))).await;
    assert_eq!(status, 204, "{said}");

    // Administrators find and set it beside kernoid's.
    let (_, shown) = w.call(&root, "PUT", "/v1/tenant/policies/boards.most", json!({ "value": 5 })).await;
    assert_eq!((&shown["program"], &shown["effective"]["value"]), (&json!("boards"), &json!(5)), "{shown}");
    let bearer = format!("Bearer {robot}");
    let answer = w.send(Some(&bearer), "GET", &asked, "text/plain", Body::empty()).await;
    let tag = answer.headers()[header::ETAG].clone();
    let held: Value = serde_json::from_slice(&answer.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(held["policies"]["boards.most"], json!({ "value": 5, "origin": "tenant" }), "{held}");
    assert_eq!(held["policies"]["links.allowed"], json!({ "value": true, "origin": null }));

    // It hears of a change, and that there is none.
    let ask = |wait: u32| {
        let request = Request::get(format!("{asked}&wait={wait}")).header("host", HOST);
        let request = request.header(header::AUTHORIZATION, &bearer).header(header::IF_NONE_MATCH, &tag);
        w.app.clone().oneshot(request.body(Body::empty()).unwrap())
    };
    assert_eq!(ask(0).await.unwrap().status(), 304);
    let change = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        w.set(&root, "/v1/tenant/policies/links.allowed", json!(false)).await
    };
    let (answer, changed) = tokio::join!(ask(10), change);
    assert_eq!((answer.unwrap().status().as_u16(), changed), (200, 200));
    // Another tenant is none of the program's.
    let other = identity.add_tenant(w.instance, "Other", WHO).await.unwrap();
    let path = format!("/v1/policies/effective?tenant={other}");
    assert_eq!(w.call(&robot, "GET", &path, Value::Null).await.0, 404);

    // No longer declared, it is no longer shown; declared again, what was set holds again.
    let path = "/v1/policies/declarations";
    assert_eq!(w.call(&robot, "PUT", path, declare(json!([]))).await.0, 204);
    assert_eq!(w.call(&root, "GET", "/v1/tenant/policies/boards.most", Value::Null).await.0, 404);
    assert_eq!(w.call(&robot, "PUT", path, declare(json!([policy("boards.most")]))).await.0, 204);
    let (_, shown) = w.call(&root, "GET", "/v1/tenant/policies/boards.most", Value::Null).await;
    assert_eq!(shown["effective"]["value"], 5, "{shown}");
    // A project has one name, and a program kernoid runs in takes its own back.
    let second = json!({ "program": "lists", "policies": [policy("lists.most")] });
    assert_eq!(w.call(&robot, "PUT", path, second).await.0, 400);
    let own = vec![serde_json::from_value(policy("boards.most")).unwrap()];
    identity.declare_policies("boards", None, &own).await.unwrap();
    assert_eq!(w.call(&robot, "PUT", path, declare(json!([policy("boards.most")]))).await.0, 409);
    assert_eq!(w.call(&root, "GET", "/v1/tenant/policies/boards.most", Value::Null).await.1["effective"]["value"], 5);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_could_be_stronger_is_named(owner: PgPool) {
    let w = world(&owner).await;
    let root = w.login("root").await;
    let directory = w.directory("Box").await;
    w.link(directory, LinkRights::default()).await;
    w.stores.identity().add_app_password(w.alice, "Mail", WHO).await.unwrap();
    let (_, overview) = w.call(&root, "GET", "/v1/tenant/security", Value::Null).await;
    let count = |kind: &str| {
        let hints = overview["hints"].as_array().unwrap();
        hints.iter().find(|hint| hint["kind"] == kind).map(|hint| hint["count"].as_u64().unwrap())
    };
    for (kind, expected) in [
        ("admins_without_factor", Some(1)),
        ("one_administrator", Some(1)),
        ("factor_not_required", Some(2)),
        ("links_without_end", Some(1)),
        ("links_without_password", Some(1)),
        ("app_passwords", Some(1)),
        // They are new.
        ("unused_accounts", None),
    ] {
        assert_eq!(count(kind), expected, "{kind}: {overview}");
    }
    let administrator = &overview["administrators"][0];
    assert_eq!((&administrator["account"], &administrator["roles"]), (&json!(w.root), &json!(["tenant_admin"])));

    sqlx::query!("UPDATE accounts SET created_at = now() - interval '1 year'").execute(&owner).await.unwrap();
    let (_, overview) = w.call(&root, "GET", "/v1/tenant/security", Value::Null).await;
    let unused = overview["hints"].as_array().unwrap().iter().find(|hint| hint["kind"] == "unused_accounts").cloned();
    // Root has just logged in.
    assert_eq!(unused.map(|hint| hint["count"].clone()), Some(json!(1)), "{overview}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_was_set_for_a_space_goes_with_it(owner: PgPool) {
    let w = world(&owner).await;
    let root = w.login("root").await;
    let space = Uuid::now_v7();
    let path = format!("/v1/tenant/policies/links.max_days?place=space:{space}");
    // Only for a space the tenant's relay keeps.
    assert_eq!(w.set(&root, &path, json!(7)).await, 404);
    sqlx::query!(
        "INSERT INTO relay_spaces (space, domain, tenant_id, account_id) VALUES ($1, 'kernoid', $2, $3)",
        space.to_string(),
        w.tenant,
        w.alice,
    )
    .execute(&owner)
    .await
    .unwrap();
    assert!(matches!(w.set(&root, &path, json!(7)).await, 200 | 204));
    assert!(matches!(w.set(&root, "/v1/tenant/policies/links.max_days", json!(30)).await, 200 | 204));
    let kept = async || {
        sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM policies WHERE policy = 'links.max_days'"#)
            .fetch_one(&owner)
            .await
            .unwrap()
    };
    let identity = w.stores.identity();
    identity.clean_up().await.unwrap();
    assert_eq!(kept().await, 2);
    sqlx::query!("DELETE FROM relay_spaces WHERE space = $1", space.to_string()).execute(&owner).await.unwrap();
    identity.clean_up().await.unwrap();
    assert_eq!(kept().await, 1, "the tenant's own stays");
}
