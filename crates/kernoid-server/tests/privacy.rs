// SPDX-License-Identifier: AGPL-3.0-or-later
//! Privacy over REST and GraphQL (KPR 0020; KPR 0024, 4 and 5): who may ask for what about whom, and what is refused –
//! as the server runs, with the rights of its runtime role. Set `DATABASE_URL` as for the other tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, header},
};
use http_body_util::BodyExt;
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{
    Address, DomainName,
    role::{Permission, Principal, Role},
    services::Service,
    session::ClientMeta,
};
use kernoid_files::{FileAccess, NewNode, SetOptions};
use kernoid_platform::privacy::Privacy;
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
    privacy: Privacy,
    instance: Uuid,
    tenant: Uuid,
    /// Holds `tenant_admin`.
    root: Uuid,
    /// Holds a role with nothing but `privacy.manage`.
    officer: Uuid,
    alice: Uuid,
    /// Of another tenant of the instance.
    eve: Uuid,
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
        "[database]\nurl = \"postgres://unused\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events =
        EventStore::new(pool.clone()).with_erasure(kernoid_platform::privacy::erasure(pool.clone(), main_keys.clone()));
    let stores = Stores { config: config.clone(), db: pool.clone(), main_keys, keys, blobs, events };

    let identity = stores.identity();
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), WHO).await.unwrap();
    let mut tenants = Vec::new();
    for name in ["firma.de", "andere.de"] {
        let tenant = identity.add_tenant(instance, name, WHO).await.unwrap();
        identity.add_tenant_domain(instance, tenant, &domain(name), WHO).await.unwrap();
        identity.trust_tenant_domain(instance, tenant, &domain(name), WHO).await.unwrap();
        tenants.push(tenant);
    }
    let mut accounts = Vec::new();
    for (tenant, address) in [
        (tenants[0], "root@firma.de"),
        (tenants[0], "officer@firma.de"),
        (tenants[0], "alice@firma.de"),
        (tenants[1], "eve@andere.de"),
    ] {
        let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, WHO).await.unwrap();
        identity.set_password(account, PASSWORD, WHO).await.unwrap();
        identity.grant_service(account, Service::Files, WHO).await.unwrap();
        accounts.push(account);
    }
    let tenant = tenants[0];
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(accounts[0]), &admin, WHO).await.unwrap();
    let officers = Role::parse("privacy_officer").unwrap();
    identity.define_role(tenant, &officers, &[Permission::PrivacyManage].into(), WHO).await.unwrap();
    identity.grant_role(tenant, Principal::Account(accounts[1]), &officers, WHO).await.unwrap();

    let privacy = stores.privacy().unwrap();
    let state = AppState::new(pool, stores.blobs.clone(), identity, stores.oidc()).with_privacy(privacy.clone());
    let app = router(state, Router::new(), &config.http);
    let [root, officer, alice, eve] = accounts.try_into().unwrap();
    World { app, stores, privacy, instance, tenant, root, officer, alice, eve }
}

impl World {
    async fn login(&self, address: &str) -> String {
        let identity = self.stores.identity();
        identity.create_session(self.instance, address, PASSWORD, None, &ClientMeta::default()).await.unwrap().token
    }

    async fn raw(&self, token: &str, method: &str, path: &str, body: Value) -> (u16, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("content-type", "application/json");
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        let response = self.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status().as_u16();
        (status, response.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    async fn call(&self, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let (status, bytes) = self.raw(token, method, path, body).await;
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn ask(&self, token: &str, account: Uuid, kind: &str) -> (u16, Value) {
        self.call(token, "POST", "/v1/privacy/requests", json!({ "account": account, "kind": kind })).await
    }

    /// The worker's runs, `days` from now, until nothing moves.
    async fn work(&self, days: i64) {
        for _ in 0..6 {
            let progress =
                self.privacy.run_due(Timestamp::now() + SignedDuration::from_hours(24 * days)).await.unwrap();
            assert_eq!(progress.failed, 0);
        }
    }

    async fn active(&self, account: Uuid) -> bool {
        self.stores.identity().account(account).await.unwrap().active
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_may_ask_about_whom(owner: PgPool) {
    let w = world(&owner).await;
    let (root, officer, alice) =
        (w.login("root@firma.de").await, w.login("officer@firma.de").await, w.login("alice@firma.de").await);

    // Without the permission, nothing.
    for (method, path) in [
        ("GET", "/v1/privacy/requests"),
        ("GET", "/v1/privacy/holds"),
        ("GET", "/v1/privacy/retention"),
        ("GET", "/v1/privacy/periods"),
        ("GET", "/v1/privacy/consent-texts"),
        ("GET", "/v1/privacy/erasures"),
        ("GET", "/v1/privacy/kinds"),
    ] {
        assert_eq!(w.call(&alice, method, path, Value::Null).await.0, 403, "{path}");
        assert_eq!(w.call(&officer, method, path, Value::Null).await.0, 200, "{path}");
    }
    assert_eq!(w.ask(&alice, w.officer, "erase").await.0, 403);
    // Nobody acts on someone who holds more, whatever they ask for.
    for kind in ["export", "erase", "restrict", "release"] {
        assert_eq!(w.ask(&officer, w.root, kind).await.0, 403, "{kind}");
    }
    // An account of another tenant does not exist; what belongs to the tenant is no person.
    assert_eq!(w.ask(&root, w.eve, "erase").await.0, 404);
    assert_eq!(w.ask(&root, Uuid::now_v7(), "erase").await.0, 404);
    let drive = w.stores.identity().add_drive(w.tenant, "Team", WHO).await.unwrap();
    assert_eq!(w.ask(&root, drive, "erase").await.0, 400);
    assert_eq!(w.ask(&root, w.alice, "forget").await.0, 400);
    // The last administrator stays.
    assert_eq!(w.ask(&root, w.root, "erase").await.0, 400);
    w.work(60).await;
    for account in [w.root, w.officer, w.alice, w.eve, drive] {
        assert!(w.active(account).await);
    }

    // What is asked is answered whole, and is in the audit log under the name of who asked.
    let (status, asked) = w.ask(&officer, w.alice, "erase").await;
    assert_eq!(status, 201, "{asked}");
    assert_eq!((asked["state"].as_str(), asked["account"].as_str()), (Some("requested"), Some(&*w.alice.to_string())));
    let creator = sqlx::query_scalar!("SELECT creator FROM events WHERE event_type = 'privacy.requested'");
    assert_eq!(creator.fetch_one(&owner).await.unwrap(), format!("account:{}", w.officer));
    assert_eq!(w.ask(&officer, w.alice, "erase").await.0, 400, "asked for already");
    // Nor does a request of one tenant exist for another.
    let id = asked["id"].as_str().unwrap();
    let (_, listed) = w.call(&officer, "GET", "/v1/privacy/requests?open=true", Value::Null).await;
    assert_eq!(listed["items"][0]["id"].as_str(), Some(id));

    // In its grace period the account is out of use; withdrawn, it is as before.
    w.work(0).await;
    assert!(!w.active(w.alice).await || w.login_fails("alice@firma.de").await);
    let path = format!("/v1/privacy/requests/{id}");
    assert_eq!(w.call(&officer, "GET", &path, Value::Null).await.1["state"], "waiting");
    let (status, withdrawn) = w.call(&officer, "POST", &format!("{path}/withdraw"), json!({})).await;
    assert_eq!((status, withdrawn["state"].as_str()), (200, Some("withdrawn")), "{withdrawn}");
    w.login("alice@firma.de").await;
    assert_eq!(w.call(&officer, "POST", &format!("{path}/withdraw"), json!({})).await.0, 200, "nothing more to do");
}

impl World {
    async fn login_fails(&self, address: &str) -> bool {
        let identity = self.stores.identity();
        identity.create_session(self.instance, address, PASSWORD, None, &ClientMeta::default()).await.is_err()
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_account_asks_for_itself(owner: PgPool) {
    let w = world(&owner).await;
    let files = w.stores.files();
    let access = FileAccess::own(w.alice);
    files.create(&access, NewNode::directory(None, "own"), &SetOptions::default()).await.unwrap();

    let (alice, root) = (w.login("alice@firma.de").await, w.login("root@firma.de").await);
    let own = "/v1/account/privacy/requests";
    assert_eq!(w.call(&alice, "POST", own, json!({ "kind": "restrict" })).await.0, 400);
    let (status, export) = w.call(&alice, "POST", own, json!({ "kind": "export" })).await;
    assert_eq!(status, 201, "{export}");
    w.work(0).await;
    let archive = format!("{own}/{}/export", export["id"].as_str().unwrap());
    let (status, zip) = w.raw(&alice, "GET", &archive, Value::Null).await;
    assert_eq!((status, &zip[..2]), (200, &b"PK"[..]));
    // Nobody else's, not even an administrator's own way.
    assert_eq!(w.call(&root, "GET", &archive, Value::Null).await.0, 404);
    // An administrator who may gets it, and that is noted.
    let theirs = format!("/v1/privacy/requests/{}/export", export["id"].as_str().unwrap());
    assert_eq!(w.raw(&root, "GET", &theirs, Value::Null).await.0, 200);
    let collected = sqlx::query_scalar!(
        "SELECT creator FROM events WHERE event_type = 'privacy.export_collected' ORDER BY position"
    );
    let collected = collected.fetch_all(&owner).await.unwrap();
    assert_eq!(collected, [format!("account:{}", w.alice), format!("account:{}", w.root)]);

    // A login of this morning is not enough for what leaves kernoid or cannot be undone.
    sqlx::query!("UPDATE sessions SET created_at = created_at - interval '1 hour'").execute(&owner).await.unwrap();
    for (method, path, body) in [
        ("POST", own, json!({ "kind": "erase" })),
        ("POST", own, json!({ "kind": "export" })),
        ("GET", &archive, Value::Null),
    ] {
        let (status, problem) = w.call(&alice, method, path, body).await;
        assert_eq!((status, problem["type"].as_str()), (401, Some("urn:kernoid:problem:login-required")), "{path}");
    }
    assert_eq!(w.call(&root, "GET", &theirs, Value::Null).await.0, 401);

    // Erasure: asked for, withdrawn by oneself before it began, asked for again, done.
    let alice = w.login("alice@firma.de").await;
    let (_, asked) = w.call(&alice, "POST", own, json!({ "kind": "erase" })).await;
    let withdraw = format!("{own}/{}/withdraw", asked["id"].as_str().unwrap());
    assert_eq!(w.call(&alice, "POST", &withdraw, json!({})).await.1["state"], "withdrawn");
    let (_, asked) = w.call(&alice, "POST", own, json!({ "kind": "erase" })).await;
    w.work(0).await;
    assert!(w.login_fails("alice@firma.de").await);
    assert_eq!(w.call(&alice, "GET", own, Value::Null).await.0, 401);
    w.work(20).await;
    assert!(w.stores.identity().account(w.alice).await.unwrap().removed);
    let root = w.login("root@firma.de").await;
    let (_, records) = w.call(&root, "GET", "/v1/privacy/erasures", Value::Null).await;
    assert_eq!(records["items"][0]["request"], asked["id"], "{records}");
    assert!(!records.to_string().contains(&w.alice.to_string()));
    // Its export went with it, though its link had not expired.
    assert_ne!(w.raw(&root, "GET", &theirs, Value::Null).await.0, 200);
    // What someone else asked for is not the account's to withdraw.
    let officer = w.login("officer@firma.de").await;
    let (_, other) = w.ask(&root, w.officer, "erase").await;
    let withdraw = format!("{own}/{}/withdraw", other["id"].as_str().unwrap());
    assert_eq!(w.call(&officer, "POST", &withdraw, json!({})).await.0, 400);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn holds_retention_and_periods(owner: PgPool) {
    let w = world(&owner).await;
    let officer = w.login("officer@firma.de").await;
    let holds = "/v1/privacy/holds";
    // A hold that would hold nothing is refused rather than believed.
    for body in [
        json!({ "kind": "mails", "reason": "a dispute" }),
        json!({ "account": w.eve, "reason": "a dispute" }),
        json!({ "account": w.alice, "kind": "mail", "reason": "a dispute" }),
        json!({ "reason": "a dispute" }),
        json!({ "account": w.alice, "reason": " " }),
        json!({ "account": w.alice, "reason": "a dispute", "end": "2020-01-01T00:00:00Z" }),
    ] {
        let (status, _) = w.call(&officer, "POST", holds, body.clone()).await;
        assert!(status == 400 || status == 404, "{status}: {body}");
    }
    let (status, hold) = w.call(&officer, "POST", holds, json!({ "account": w.alice, "reason": "a dispute" })).await;
    assert_eq!(status, 201, "{hold}");

    // Periods: no grace, and a due date.
    let periods = json!({ "erase_due_days": 1, "grace_days": 0, "link_days": 3, "warn_days": 2 });
    let (status, set) = w.call(&officer, "PUT", "/v1/privacy/periods", periods).await;
    assert_eq!((status, set["erase_due_days"].as_u64()), (200, Some(1)), "{set}");
    let too_long = json!({ "grace_days": 0, "link_days": 4000, "warn_days": 2 });
    assert_eq!(w.call(&officer, "PUT", "/v1/privacy/periods", too_long).await.0, 400);

    let (_, asked) = w.ask(&officer, w.alice, "erase").await;
    assert_eq!(asked["standing"], "due_soon", "{asked}");
    w.work(30).await;
    let path = format!("/v1/privacy/requests/{}", asked["id"].as_str().unwrap());
    assert_eq!(w.call(&officer, "GET", &path, Value::Null).await.1["state"], "restricted");
    let hold = format!("{holds}/{}", hold["id"].as_str().unwrap());
    assert_eq!(w.call(&officer, "GET", &hold, Value::Null).await.1["reason"], "a dispute");
    assert_eq!(w.call(&officer, "DELETE", &hold, Value::Null).await.0, 204);
    assert_eq!(w.call(&officer, "DELETE", &hold, Value::Null).await.0, 404);
    w.work(30).await;
    assert_eq!(w.call(&officer, "GET", &path, Value::Null).await.1["state"], "done");

    // Retention: kernoid's own rules are the tenant's settings, wherever they are set; what nobody applies is refused.
    let rule = |kind: &str| format!("/v1/privacy/retention/{kind}");
    assert_eq!(w.call(&officer, "PUT", &rule("mail.trash"), json!({ "maximum_days": 30 })).await.0, 204);
    assert_eq!(w.stores.identity().mail_retention(w.tenant).await.unwrap(), (Some(30), None));
    assert_eq!(w.call(&officer, "PUT", &rule("mail.trash"), json!({ "minimum_days": 3 })).await.0, 400);
    assert_eq!(w.call(&officer, "PUT", &rule("mail"), json!({ "maximum_days": 30 })).await.0, 400);
    assert_eq!(
        w.call(&officer, "PUT", &rule("crm.deals"), json!({ "minimum_days": 9, "maximum_days": 3 })).await.0,
        400
    );
    assert_eq!(w.call(&officer, "PUT", &rule("crm.deals"), json!({ "minimum_days": 3 })).await.0, 204);
    let (_, rules) = w.call(&officer, "GET", "/v1/privacy/retention", Value::Null).await;
    let kinds: Vec<&str> = rules["items"].as_array().unwrap().iter().map(|r| r["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["crm.deals", "mail.trash"]);
    assert_eq!(w.call(&officer, "DELETE", &rule("mail.trash"), Value::Null).await.0, 204);
    assert_eq!(w.stores.identity().mail_retention(w.tenant).await.unwrap(), (None, None));
}

/// A hold keeps also what the trash would lose to its retention, for the person it covers and nobody else.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_outlasts_the_retention_of_the_trash(owner: PgPool) {
    let w = world(&owner).await;
    let files = w.stores.files();
    let mut trashed = Vec::new();
    for account in [w.alice, w.officer] {
        let access = FileAccess::own(account);
        files.create(&access, NewNode::directory(None, "kept"), &SetOptions::default()).await.unwrap();
        let nodes = files.nodes(account).await.unwrap();
        let trash = nodes.iter().find(|node| node.role == Some(kernoid_files::Role::Trash)).unwrap().id;
        files.create(&access, NewNode::directory(Some(trash), "old"), &SetOptions::default()).await.unwrap();
        trashed.push(account);
    }
    w.stores.identity().set_files_retention(w.tenant, Some(1), WHO).await.unwrap();
    sqlx::query!("UPDATE file_nodes SET changed = changed - interval '3 days'").execute(&owner).await.unwrap();
    let officer = w.login("officer@firma.de").await;
    let body = json!({ "account": w.alice, "reason": "a dispute" });
    let (_, hold) = w.call(&officer, "POST", "/v1/privacy/holds", body).await;
    assert_eq!(files.apply_trash_retention(10).await.unwrap(), 1);
    let old = async |account| files.nodes(account).await.unwrap().iter().any(|node| node.name == "old");
    assert!(old(trashed[0]).await);
    assert!(!old(trashed[1]).await);
    let hold = format!("/v1/privacy/holds/{}", hold["id"].as_str().unwrap());
    w.call(&officer, "DELETE", &hold, Value::Null).await;
    assert_eq!(files.apply_trash_retention(10).await.unwrap(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn consents_and_a_program_over_graphql(owner: PgPool) {
    let w = world(&owner).await;
    // A service account with the permission does the same as a person with it.
    let identity = w.stores.identity();
    let robot = identity.add_service(w.tenant, "Portal", WHO).await.unwrap();
    let officers = Role::parse("privacy_officer").unwrap();
    identity.grant_role(w.tenant, Principal::Account(robot), &officers, WHO).await.unwrap();
    let (_, secret) = identity.add_service_secret(robot, None, WHO).await.unwrap();
    let form =
        format!("grant_type=client_credentials&client_id={robot}&client_secret={secret}&scope=urn%3Akernoid%3Aadmin");
    let request = Request::post("/oauth/v2/token")
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let answer = w.app.clone().oneshot(request).await.unwrap().into_body().collect().await.unwrap().to_bytes();
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    let robot = answer["access_token"].as_str().unwrap();

    let query = async |token: &str, query: &str| w.call(token, "POST", "/graphql", json!({ "query": query })).await.1;
    let publish = r#"mutation { publishConsentText(text: { id: "photos", texts: { de: "Fotos?", en: "Photos?" }, covers: ["photos"] }) { version } }"#;
    assert_eq!(query(robot, publish).await["data"]["publishConsentText"]["version"], 1);
    assert_eq!(query(robot, publish).await["data"]["publishConsentText"]["version"], 2);

    let alice = w.login("alice@firma.de").await;
    let own = "/v1/account/privacy/consents";
    let (_, texts) = w.call(&alice, "GET", own, Value::Null).await;
    assert_eq!((&texts[0]["text"]["version"], &texts[0]["agreed"]), (&json!(2), &Value::Null), "{texts}");
    let agree = json!({ "text": "photos", "version": 2, "given": true });
    assert_eq!(w.call(&alice, "POST", own, agree).await.0, 204);
    assert_eq!(w.call(&alice, "POST", own, json!({ "text": "photos", "version": 3, "given": true })).await.0, 400);
    assert_eq!(w.call(&alice, "GET", own, Value::Null).await.1[0]["agreed"], 2);
    // Someone else decides for the account: only with the permission, and it says who.
    let theirs = format!("/v1/accounts/{}/consent-decisions", w.alice);
    let withdraw = json!({ "text": "photos", "version": 2, "given": false, "by": "Mum" });
    assert_eq!(w.call(&alice, "POST", &theirs, withdraw.clone()).await.0, 403);
    assert_eq!(w.call(robot, "POST", &theirs, withdraw).await.0, 204);
    let list = format!(r#"{{ consentDecisions(account: "{}") {{ version given by }} }}"#, w.alice);
    assert_eq!(
        query(robot, &list).await["data"]["consentDecisions"],
        json!([{ "version": 2, "given": true, "by": null }, { "version": 2, "given": false, "by": "Mum" }])
    );
    assert_eq!(w.call(&alice, "GET", own, Value::Null).await.1[0]["agreed"], Value::Null);

    let ask = |account: Uuid| {
        format!(
            r#"mutation {{ addPrivacyRequest(request: {{ account: "{account}", kind: "erase" }}) {{ id state }} }}"#
        )
    };
    assert_eq!(query(robot, &ask(w.alice)).await["data"]["addPrivacyRequest"]["state"], "requested");
    let refused = query(robot, &ask(w.root)).await;
    assert_eq!(refused["errors"][0]["extensions"]["code"], "FORBIDDEN", "{refused}");
    let refused = query(robot, &ask(w.eve)).await;
    assert_eq!(refused["errors"][0]["extensions"]["code"], "NOT_FOUND", "{refused}");
    // No program asks for itself.
    assert!(query(robot, r#"mutation { requestMyPrivacy(kind: "erase") { id } }"#).await["errors"].is_array());
}
