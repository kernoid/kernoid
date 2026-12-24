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
use kernoid_platform::privacy::{Privacy, PrivacyError, kernoid_privacy::request::Kind};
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
        "[database]\nurl = \"postgres://kernoid_test_runtime@unused\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events =
        EventStore::new(pool.clone()).with_erasure(kernoid_platform::privacy::erasure(pool.clone(), main_keys.clone()));
    kernoid_server::stores::migrate_parts(owner, &config, true).await.unwrap();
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

    /// The same with `If-Match`, if given; answers the `ETag`, too.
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
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("content-type", "application/json");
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

    async fn graphql(&self, token: &str, query: &str) -> Value {
        self.call(token, "POST", "/graphql", json!({ "query": query })).await.1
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
    // The worker is to look at once.
    let waiting = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM queue_jobs WHERE kind = 'kernoid.privacy.requests' AND state = 'ready'"#
    );
    assert_eq!(waiting.fetch_one(&owner).await.unwrap(), 1);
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

/// A login at a provider reaches the data without the account's own factor, but does not erase them (KPR 0020, 4.1).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn erasing_oneself_needs_the_accounts_own_factor(owner: PgPool) {
    let w = world(&owner).await;
    let alice = w.login("alice@firma.de").await;
    sqlx::query!("INSERT INTO account_totp (account_id, secret_sealed, confirmed_at) VALUES ($1, '', now())", w.alice)
        .execute(&owner)
        .await
        .unwrap();
    let passed = async |checks: &[&str]| {
        let checks: Vec<String> = checks.iter().map(|check| (*check).to_owned()).collect();
        sqlx::query!("UPDATE sessions SET checks = $1 WHERE account_id = $2", &checks, w.alice)
            .execute(&owner)
            .await
            .unwrap();
    };
    let ask = async |kind: &str| {
        let (status, answer) = w.call(&alice, "POST", "/v1/account/privacy/requests", json!({ "kind": kind })).await;
        (status, answer["type"].as_str().map(str::to_owned))
    };
    let refused = (401, Some("urn:kernoid:problem:mfa-required".to_owned()));
    passed(&["idp"]).await;
    assert_eq!(ask("export").await, (201, None));
    assert_eq!(ask("erase").await, refused);
    passed(&["idp", "idp_mfa"]).await;
    assert_eq!(ask("erase").await, refused, "the provider's factor is not the account's");
    passed(&["idp", "totp"]).await;
    assert_eq!(ask("erase").await, (201, None));
}

/// A tenant may leave erasing to its administrators (KPR 0020, 4.1).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_tenant_switches_off_that_people_ask_for_their_erasure(owner: PgPool) {
    let w = world(&owner).await;
    let officer = w.login("officer@firma.de").await;
    let (alice, eve) = (w.login("alice@firma.de").await, w.login("eve@andere.de").await);
    let (setting, own, requests) = ("/v1/privacy/own-requests", "/v1/account/privacy", "/v1/account/privacy/requests");
    let erase = || json!({ "kind": "erase" });

    // Allowed, unless somebody says otherwise.
    let (status, unset, view) = w.at(&officer, "GET", setting, None, Value::Null).await;
    assert_eq!((status, unset.as_deref(), view), (200, Some("\"0\""), json!({ "erasure": true })));
    assert_eq!(
        w.call(&alice, "GET", own, Value::Null).await,
        (200, json!({ "can_request_erasure": true, "grace_days": 14 }))
    );
    let (status, before) = w.call(&alice, "POST", requests, erase()).await;
    assert_eq!((status, &before["can_withdraw"]), (201, &json!(true)), "{before}");

    // Who may not manage privacy changes nothing, and nobody over what someone else changed.
    let off = json!({ "erasure": false });
    for (method, body) in [("GET", Value::Null), ("PUT", off.clone())] {
        assert_eq!(w.at(&alice, method, setting, None, body).await.0, 403, "{method}");
    }
    let periods = w.at(&officer, "GET", "/v1/privacy/periods", None, Value::Null).await;
    let (status, set, view) = w.at(&officer, "PUT", setting, unset.as_deref(), off.clone()).await;
    assert_eq!((status, &view), (200, &off));
    assert_ne!(set, unset);
    assert_eq!(w.at(&officer, "PUT", setting, unset.as_deref(), json!({ "erasure": true })).await.0, 412);
    assert_eq!(w.at(&officer, "GET", setting, None, Value::Null).await, (200, set, off));
    // The periods are another setting, still the defaults.
    assert_eq!(w.at(&officer, "GET", "/v1/privacy/periods", None, Value::Null).await, periods);

    // What was asked for before is still there, and can be withdrawn; asking again is refused, saying whom to ask –
    // and not only after another login.
    assert_eq!(
        w.call(&alice, "GET", own, Value::Null).await.1,
        json!({ "can_request_erasure": false, "grace_days": 14 })
    );
    let withdraw = format!("{requests}/{}/withdraw", before["id"].as_str().unwrap());
    assert_eq!(w.call(&alice, "POST", &withdraw, json!({})).await.1["state"], "withdrawn");
    sqlx::query!("UPDATE sessions SET created_at = created_at - interval '1 hour' WHERE account_id = $1", w.alice)
        .execute(&owner)
        .await
        .unwrap();
    let (status, problem) = w.call(&alice, "POST", requests, erase()).await;
    assert_eq!((status, &problem["type"]), (403, &json!("urn:kernoid:problem:own-erasure-off")), "{problem}");
    assert!(problem["detail"].as_str().unwrap().contains("ask an administrator"), "{problem}");
    let alice = w.login("alice@firma.de").await;
    let answer = w.graphql(&alice, r#"mutation { requestMyPrivacy(kind: "erase") { id } }"#).await;
    let extensions = &answer["errors"][0]["extensions"];
    assert_eq!(extensions["type"], "urn:kernoid:problem:own-erasure-off", "{answer}");
    assert_eq!(extensions["code"], "FORBIDDEN", "{answer}");
    // Switched off in between, it is refused in the transaction that writes, too.
    let late = w.privacy.request_own(w.instance, w.tenant, w.alice, Kind::Erase, Timestamp::now()).await;
    assert!(matches!(late, Err(PrivacyError::OwnErasureOff(_))), "{late:?}");

    // Her export she gets all the same, and people of another tenant are not concerned.
    let (status, export) = w.call(&alice, "POST", requests, json!({ "kind": "export" })).await;
    assert_eq!(status, 201, "{export}");
    w.work(0).await;
    let archive = format!("{requests}/{}/export", export["id"].as_str().unwrap());
    assert_eq!(w.raw(&alice, "GET", &archive, Value::Null).await.0, 200);
    assert_eq!(w.call(&eve, "GET", own, Value::Null).await.1, json!({ "can_request_erasure": true, "grace_days": 14 }));
    assert_eq!(w.call(&eve, "POST", requests, erase()).await.0, 201);

    // An administrator erases as before; and on again, people ask again.
    let (status, asked) = w.ask(&officer, w.alice, "erase").await;
    assert_eq!(status, 201, "{asked}");
    let withdraw = format!("/v1/privacy/requests/{}/withdraw", asked["id"].as_str().unwrap());
    assert_eq!(w.call(&officer, "POST", &withdraw, json!({})).await.0, 200);
    let query = "mutation { setPrivacyOwnRequests(ownRequests: { erasure: true }) { erasure } }";
    assert_eq!(w.graphql(&officer, query).await["data"]["setPrivacyOwnRequests"]["erasure"], true);
    assert_eq!(
        w.graphql(&officer, "{ privacyOwnRequests { erasure } }").await["data"]["privacyOwnRequests"]["erasure"],
        true
    );
    assert_eq!(
        w.graphql(&alice, "{ myPrivacy { canRequestErasure } }").await["data"]["myPrivacy"]["canRequestErasure"],
        true
    );
    let (status, asked) = w.call(&alice, "POST", requests, erase()).await;
    assert_eq!(status, 201, "{asked}");

    // Accepted, it runs to its end though it is switched off meanwhile.
    assert_eq!(w.at(&officer, "PUT", setting, None, json!({ "erasure": false })).await.0, 200);
    w.work(0).await;
    w.work(20).await;
    assert!(w.stores.identity().account(w.alice).await.unwrap().removed);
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
        json!({ "object": Uuid::now_v7(), "reason": "a dispute" }),
        json!({ "object": "nothing", "reason": "a dispute" }),
        json!({ "account": w.alice, "object": w.alice, "reason": "a dispute" }),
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
    // Without a grace period it cannot be withdrawn, not even before the worker's first look.
    assert_eq!(asked["can_withdraw"], false, "{asked}");
    let withdraw = format!("/v1/privacy/requests/{}/withdraw", asked["id"].as_str().unwrap());
    let (status, refused) = w.call(&officer, "POST", &withdraw, json!({})).await;
    assert_eq!(status, 400, "{refused}");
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
    assert_eq!(w.call(&officer, "PUT", &rule("mail.trash"), json!({ "maximum_days": 30 })).await.0, 200);
    assert_eq!(w.stores.identity().mail_retention(w.tenant).await.unwrap(), (Some(30), None));
    assert_eq!(w.call(&officer, "PUT", &rule("mail.trash"), json!({ "minimum_days": 3 })).await.0, 400);
    assert_eq!(w.call(&officer, "PUT", &rule("mail"), json!({ "maximum_days": 30 })).await.0, 400);
    assert_eq!(
        w.call(&officer, "PUT", &rule("crm.deals"), json!({ "minimum_days": 9, "maximum_days": 3 })).await.0,
        400
    );
    assert_eq!(w.call(&officer, "PUT", &rule("crm.deals"), json!({ "minimum_days": 3 })).await.0, 200);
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
    assert_eq!(w.call(&alice, "POST", own, json!({ "text": "photos", "version": 3, "given": true })).await.0, 404);
    assert_eq!(w.call(&alice, "GET", own, Value::Null).await.1[0]["agreed"], 2);
    // Someone else decides for the account: only with the permission, and it says who.
    let theirs = format!("/v1/accounts/{}/consent-decisions", w.alice);
    let withdraw = json!({ "text": "photos", "version": 2, "given": false, "by": "Mum" });
    assert_eq!(w.call(&alice, "POST", &theirs, withdraw.clone()).await.0, 403);
    assert_eq!(w.call(robot, "POST", &theirs, withdraw).await.0, 204);
    let list = format!(r#"{{ consentDecisions(account: "{}") {{ items {{ version given by }} }} }}"#, w.alice);
    assert_eq!(
        query(robot, &list).await["data"]["consentDecisions"]["items"],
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

/// The conventions of the administration API (KPR 0024, 4), where privacy has something of its own to say.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn requests_holds_rules_and_periods_have_versions(owner: PgPool) {
    let w = world(&owner).await;
    let officer = w.login("officer@firma.de").await;
    let old = Some("\"1\"");

    // A request: withdrawn only as the caller knows it.
    let body = json!({ "account": w.alice, "kind": "erase" });
    let (status, asked, request) = w.at(&officer, "POST", "/v1/privacy/requests", None, body).await;
    assert_eq!(status, 201, "{request}");
    let path = format!("/v1/privacy/requests/{}", request["id"].as_str().unwrap());
    assert_eq!(w.at(&officer, "GET", &path, None, Value::Null).await.1, asked);
    w.work(0).await;
    let (_, waiting, _) = w.at(&officer, "GET", &path, None, Value::Null).await;
    assert_ne!(waiting, asked);
    let withdraw = format!("{path}/withdraw");
    assert_eq!(w.at(&officer, "POST", &withdraw, asked.as_deref(), json!({})).await.0, 412);
    assert_eq!(w.at(&officer, "GET", &path, None, Value::Null).await.2["state"], "waiting");
    let (status, withdrawn, view) = w.at(&officer, "POST", &withdraw, waiting.as_deref(), json!({})).await;
    assert_eq!((status, &view["state"]), (200, &json!("withdrawn")), "{view}");
    assert_ne!(withdrawn, waiting);
    w.login("alice@firma.de").await;

    // A hold.
    let body = json!({ "account": w.alice, "reason": "a dispute" });
    let (_, set, hold) = w.at(&officer, "POST", "/v1/privacy/holds", None, body).await;
    let hold = format!("/v1/privacy/holds/{}", hold["id"].as_str().unwrap());
    assert_eq!(w.at(&officer, "GET", &hold, None, Value::Null).await.1, set);
    assert_eq!(w.at(&officer, "DELETE", &hold, Some("\"9\""), Value::Null).await.0, 412);
    assert_eq!(w.at(&officer, "DELETE", &hold, set.as_deref(), Value::Null).await.0, 204);
    assert_eq!(w.at(&officer, "GET", &hold, None, Value::Null).await.0, 404);

    // Rules: a program's, and those that are settings of the tenant.
    for kind in ["crm.deals", "mail.trash", "files.trash"] {
        let rule = format!("/v1/privacy/retention/{kind}");
        for method in ["GET", "DELETE"] {
            assert_eq!(w.at(&officer, method, &rule, None, Value::Null).await.0, 404, "{method} {kind}");
        }
        let (status, first, view) = w.at(&officer, "PUT", &rule, None, json!({ "maximum_days": 30 })).await;
        assert_eq!((status, &view["maximum_days"], &view["kind"]), (200, &json!(30), &json!(kind)), "{view}");
        assert_eq!(w.at(&officer, "GET", &rule, None, Value::Null).await.1, first);
        let (_, second, _) = w.at(&officer, "PUT", &rule, first.as_deref(), json!({ "maximum_days": 40 })).await;
        assert_ne!(second, first);
        assert_eq!(w.at(&officer, "PUT", &rule, first.as_deref(), json!({ "maximum_days": 50 })).await.0, 412);
        assert_eq!(w.at(&officer, "DELETE", &rule, first.as_deref(), Value::Null).await.0, 412);
        assert_eq!(w.at(&officer, "GET", &rule, None, Value::Null).await.2["maximum_days"], 40);
        assert_eq!(w.at(&officer, "DELETE", &rule, second.as_deref(), Value::Null).await.0, 204);
    }
    // Both of mail at the same time: neither takes the other back.
    let rule = |kind: &str| format!("/v1/privacy/retention/{kind}");
    let (trash, junk) = (rule("mail.trash"), rule("mail.junk"));
    let (trash, junk) = tokio::join!(
        w.at(&officer, "PUT", &trash, None, json!({ "maximum_days": 3 })),
        w.at(&officer, "PUT", &junk, None, json!({ "maximum_days": 4 })),
    );
    assert_eq!((trash.0, junk.0), (200, 200));
    assert_eq!(w.stores.identity().mail_retention(w.tenant).await.unwrap(), (Some(3), Some(4)));

    // Periods: never set, they are at 0.
    let periods = "/v1/privacy/periods";
    let (_, unset, view) = w.at(&officer, "GET", periods, None, Value::Null).await;
    assert_eq!(unset.as_deref(), Some("\"0\""));
    let (status, set, _) = w.at(&officer, "PUT", periods, unset.as_deref(), view.clone()).await;
    assert_eq!(status, 200);
    assert_ne!(set, unset);
    assert_eq!(w.at(&officer, "PUT", periods, unset.as_deref(), view.clone()).await.0, 412);
    assert_eq!(w.at(&officer, "PUT", periods, old, view).await.0, 412);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn privacy_names_what_is_wrong_and_tells_nothing_without_the_permission(owner: PgPool) {
    let w = world(&owner).await;
    let (officer, alice) = (w.login("officer@firma.de").await, w.login("alice@firma.de").await);
    let (requests, holds, texts) = ("/v1/privacy/requests", "/v1/privacy/holds", "/v1/privacy/consent-texts");
    let (retention, periods) = ("/v1/privacy/retention/crm.deals", "/v1/privacy/periods");
    let decisions = format!("/v1/accounts/{}/consent-decisions", w.alice);
    let text = json!({ "id": "photos", "texts": { "en": "Photos?" }, "covers": ["photos"] });
    let (status, _, published) = w.at(&officer, "POST", texts, None, text).await;
    assert_eq!((status, &published["version"]), (201, &json!(1)), "{published}");

    let nobody = Uuid::now_v7();
    for (method, path, body, status, pointer) in [
        ("POST", requests, json!({ "account": w.alice, "kind": "forget" }), 400, "#/kind"),
        ("POST", requests, json!({ "account": w.eve, "kind": "erase" }), 404, "#/account"),
        ("POST", requests, json!({ "account": "alice", "kind": "erase" }), 404, "#/account"),
        ("POST", holds, json!({ "account": nobody, "reason": "a dispute" }), 404, "#/account"),
        ("POST", holds, json!({ "account": w.alice, "reason": " " }), 400, "#/reason"),
        ("POST", holds, json!({ "account": w.alice, "reason": "a dispute", "end": "later" }), 400, "#/end"),
        ("POST", holds, json!({ "account": w.alice, "kind": "mail", "reason": "a dispute" }), 400, "#/kind"),
        ("POST", holds, json!({ "kind": "mails", "reason": "a dispute" }), 400, "#/kind"),
        ("POST", holds, json!({ "reason": "a dispute" }), 400, "#/account"),
        ("PUT", retention, json!({ "minimum_days": 0 }), 400, "#/minimum_days"),
        ("PUT", retention, json!({ "minimum_days": 9, "maximum_days": 3 }), 400, "#/maximum_days"),
        ("PUT", retention, json!({}), 400, "#/maximum_days"),
        ("PUT", periods, json!({ "grace_days": 0, "link_days": 0, "warn_days": 2 }), 400, "#/link_days"),
        (
            "PUT",
            periods,
            json!({ "grace_days": 0, "link_days": 1, "warn_days": 2, "export_due_days": 0 }),
            400,
            "#/export_due_days",
        ),
        ("POST", texts, json!({ "id": "a b", "texts": { "en": "?" } }), 400, "#/id"),
        ("POST", texts, json!({ "id": "a", "texts": {} }), 400, "#/texts"),
        ("POST", &decisions, json!({ "text": "films", "version": 1, "given": true }), 404, "#/text"),
        ("POST", &decisions, json!({ "text": "photos", "version": 2, "given": true }), 404, "#/version"),
        ("POST", &decisions, json!({ "text": "photos", "version": 1, "given": true, "by": "" }), 400, "#/by"),
    ] {
        let (got, _, problem) = w.at(&officer, method, path, None, body.clone()).await;
        assert_eq!((got, &problem["errors"][0]["pointer"]), (status, &json!(pointer)), "{path} {body}: {problem}");
    }
    let (_, _, problem) = w.at(&officer, "PUT", "/v1/privacy/retention/mail", None, json!({ "maximum_days": 3 })).await;
    assert_eq!(problem["errors"][0]["parameter"], "kind", "{problem}");
    let query = r#"mutation { addPrivacyRequest(request: { account: "x", kind: "forget" }) { id } }"#;
    let answer = w.graphql(&officer, query).await;
    assert_eq!(answer["errors"][0]["extensions"]["errors"][0]["pointer"], "#/request/kind", "{answer}");

    // Whatever is listed can be read by itself, and what is not there is not found.
    assert_eq!(w.at(&officer, "GET", &format!("{texts}/photos/1"), None, Value::Null).await.2, published);
    let (_, _, kinds) = w.at(&officer, "GET", "/v1/privacy/kinds?limit=500", None, Value::Null).await;
    let kinds = kinds["items"].as_array().unwrap();
    let names: std::collections::BTreeSet<&str> = kinds.iter().map(|kind| kind["kind"].as_str().unwrap()).collect();
    assert_eq!(names.len(), kinds.len(), "a kind has one name");
    let kind = format!("/v1/privacy/kinds/{}", kinds[0]["kind"].as_str().unwrap());
    assert_eq!(&w.at(&officer, "GET", &kind, None, Value::Null).await.2, &kinds[0]);
    let missing = [
        format!("{texts}/photos/2"),
        format!("{texts}/films/1"),
        "/v1/privacy/kinds/none".into(),
        format!("/v1/privacy/erasures/{nobody}"),
        format!("{requests}/{nobody}"),
        format!("{requests}/nothing"),
        format!("{holds}/{nobody}"),
        retention.into(),
    ];
    for path in &missing {
        assert_eq!(w.at(&officer, "GET", path, None, Value::Null).await.0, 404, "{path}");
        // Without the permission it is the same whether it is there or not.
        assert_eq!(w.at(&alice, "GET", path, None, Value::Null).await.0, 403, "{path}");
    }
    for (method, path, body) in [
        ("POST", requests.to_owned(), json!({ "account": "nobody", "kind": "forget" })),
        ("POST", format!("{requests}/nothing/withdraw"), json!({})),
        ("GET", format!("{requests}/nothing/export"), Value::Null),
        ("POST", holds.to_owned(), json!({ "reason": "", "end": "later" })),
        ("DELETE", format!("{holds}/nothing"), Value::Null),
        ("PUT", "/v1/privacy/retention/mail".into(), json!({})),
        ("DELETE", retention.to_owned(), Value::Null),
        ("PUT", periods.to_owned(), json!({ "grace_days": 0, "link_days": 0, "warn_days": 2 })),
        ("POST", texts.to_owned(), json!({ "id": "", "texts": {} })),
        ("GET", "/v1/accounts/nobody/consent-decisions".into(), Value::Null),
        ("POST", "/v1/accounts/nobody/consent-decisions".into(), json!({ "text": "", "version": 1, "given": true })),
    ] {
        assert_eq!(w.at(&alice, method, &path, Some("\"1\""), body).await.0, 403, "{method} {path}");
    }

    // Decisions come in pages, oldest first.
    for given in [true, false, true] {
        let body = json!({ "text": "photos", "version": 1, "given": given });
        assert_eq!(w.at(&officer, "POST", &decisions, None, body).await.0, 204);
    }
    let (_, _, first) = w.at(&officer, "GET", &format!("{decisions}?limit=2"), None, Value::Null).await;
    assert_eq!((&first["items"][0]["given"], &first["items"][1]["given"]), (&json!(true), &json!(false)), "{first}");
    let next = format!("{decisions}?limit=2&cursor={}", first["next"].as_str().unwrap());
    let (_, _, rest) = w.at(&officer, "GET", &next, None, Value::Null).await;
    assert_eq!((rest["items"].as_array().unwrap().len(), &rest["next"]), (1, &Value::Null), "{rest}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_may_delete_an_account_and_when(owner: PgPool) {
    let w = world(&owner).await;
    let identity = w.stores.identity();
    let helpers = Role::parse("helpers").unwrap();
    identity
        .define_role(w.tenant, &helpers, &[Permission::AccountsManage, Permission::DirectoryRead].into(), WHO)
        .await
        .unwrap();
    let helper = Address::parse("helper@firma.de").unwrap();
    let helper = identity.add_account(w.tenant, &helper, "Helper", WHO).await.unwrap();
    identity.set_password(helper, PASSWORD, WHO).await.unwrap();
    identity.grant_role(w.tenant, Principal::Account(helper), &helpers, WHO).await.unwrap();
    let (root, officer) = (w.login("root@firma.de").await, w.login("officer@firma.de").await);
    let helper = w.login("helper@firma.de").await;
    let path = |account: Uuid| format!("/v1/accounts/{account}");
    let delete = async |token: &str, path: &str| w.call(token, "DELETE", path, Value::Null).await;

    // Without the permission nothing, not even whether there is such an account.
    for account in [w.alice, w.eve, Uuid::now_v7()] {
        assert_eq!(delete(&officer, &path(account)).await.0, 403);
    }
    // Another tenant's does not exist, and is still there afterwards.
    assert_eq!(delete(&root, &path(w.eve)).await.0, 404);
    // Active: refused. Nobody deletes themselves, or who holds more.
    let (status, refused) = delete(&root, &path(w.alice)).await;
    assert_eq!((status, refused["type"].as_str().unwrap().ends_with("refused")), (400, true), "{refused}");
    assert_eq!(delete(&root, &path(w.root)).await.0, 400);
    identity.set_account_active(w.officer, false, WHO).await.unwrap();
    assert_eq!(delete(&helper, &path(w.officer)).await.0, 403, "the officer may what the helper may not");
    // A service account under the address of accounts is one; an account under that of service accounts is not.
    assert_eq!(delete(&root, &format!("/v1/service-accounts/{}", w.alice)).await.0, 404);
    let service = identity.add_service(w.tenant, "Backup", WHO).await.unwrap();
    identity.set_account_active(service, false, WHO).await.unwrap();
    assert_eq!(delete(&helper, &format!("/v1/service-accounts/{service}")).await.0, 204);
    assert_eq!(w.call(&root, "GET", &format!("/v1/service-accounts/{service}"), Value::Null).await.0, 404);

    // Deactivated, then deleted – as long as it is as it was read.
    let (_, old, _) = w.at(&root, "GET", &path(w.alice), None, Value::Null).await;
    let off = json!({ "active": false });
    let (status, version, _) = w.at(&root, "PATCH", &path(w.alice), old.as_deref(), off).await;
    assert_eq!(status, 200);
    assert_ne!(old, version);
    assert_eq!(w.at(&root, "DELETE", &path(w.alice), old.as_deref(), Value::Null).await.0, 412);
    // A hold keeps it.
    let hold = json!({ "account": w.alice, "reason": "a dispute" });
    let (status, held) = w.call(&root, "POST", "/v1/privacy/holds", hold).await;
    assert_eq!(status, 201, "{held}");
    let (status, refused) = delete(&root, &path(w.alice)).await;
    assert_eq!(status, 400, "{refused}");
    assert!(refused["detail"].as_str().unwrap().contains("hold"), "{refused}");
    let held = format!("/v1/privacy/holds/{}", held["id"].as_str().unwrap());
    assert_eq!(w.call(&root, "DELETE", &held, Value::Null).await.0, 204);
    assert_eq!(w.at(&root, "DELETE", &path(w.alice), version.as_deref(), Value::Null).await.0, 204);

    // Gone at once, wherever one looks; the address is free.
    assert_eq!(w.call(&root, "GET", &path(w.alice), Value::Null).await.0, 404);
    assert_eq!(delete(&root, &path(w.alice)).await.0, 404);
    assert_eq!(w.call(&root, "PATCH", &path(w.alice), json!({ "active": true })).await.0, 404);
    let (_, listed) = w.call(&root, "GET", "/v1/accounts", Value::Null).await;
    assert!(!listed.to_string().contains(&w.alice.to_string()));
    let again = json!({ "address": "alice@firma.de", "display_name": "Another" });
    assert_eq!(w.call(&root, "POST", "/v1/accounts", again).await.0, 201);
    // Its erasure can be watched, and is not to be withdrawn.
    let (_, requests) = w.call(&root, "GET", "/v1/privacy/requests", Value::Null).await;
    let request = requests["items"].as_array().unwrap().iter().find(|r| r["account"] == json!(w.alice)).unwrap();
    assert_eq!((request["kind"].as_str(), request["state"].as_str()), (Some("erase"), Some("erasing")));
    let shown = format!("/v1/privacy/requests/{}", request["id"].as_str().unwrap());
    assert_eq!(w.call(&root, "POST", &format!("{shown}/withdraw"), Value::Null).await.0, 400);
    w.work(0).await;
    assert_eq!(w.call(&root, "GET", &shown, Value::Null).await.1["state"].as_str(), Some("done"));
    // The audit log says who deleted what, and nothing of the person.
    let event = sqlx::query!(
        "SELECT creator, payload::text FROM events WHERE event_type = 'account.erased' AND aggregate_id = $1",
        w.alice.to_string()
    );
    let event = event.fetch_one(&owner).await.unwrap();
    assert_eq!(event.creator, format!("account:{}", w.root));
    assert!(!event.payload.unwrap().contains("alice"));

    // GraphQL has the same.
    let mutation = format!("mutation {{ removeAccount(id: \"{}\") }}", w.officer);
    let refused = w.graphql(&helper, &mutation).await;
    assert_eq!(refused["errors"][0]["extensions"]["code"].as_str(), Some("FORBIDDEN"), "{refused}");
    assert_eq!(w.graphql(&root, &mutation).await["data"]["removeAccount"], json!(true));
    let none = w.graphql(&root, &mutation).await;
    assert_eq!(none["errors"][0]["extensions"]["code"].as_str(), Some("NOT_FOUND"), "{none}");
    assert!(w.active(w.eve).await && w.active(w.root).await);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_may_delete_a_tenant_and_when(owner: PgPool) {
    let w = world(&owner).await;
    let identity = w.stores.identity();
    // Someone with nothing but `tenants.manage`, and the operator's administrator of the other tenant.
    let keepers = Role::parse("tenant_keepers").unwrap();
    identity.define_instance_role(w.instance, &keepers, &[Permission::TenantsManage].into(), WHO).await.unwrap();
    identity.grant_instance_role(w.instance, Principal::Account(w.alice), &keepers, WHO).await.unwrap();
    let everything = Role::parse("instance_admin").unwrap();
    identity.grant_instance_role(w.instance, Principal::Account(w.root), &everything, WHO).await.unwrap();
    let (alice, root, officer) =
        (w.login("alice@firma.de").await, w.login("root@firma.de").await, w.login("officer@firma.de").await);
    let other = identity.account(w.eve).await.unwrap().tenant;
    let path = format!("/v1/instance/tenants/{other}");
    let delete = async |token: &str, path: &str| w.call(token, "DELETE", path, Value::Null).await;

    for path in [path.clone(), format!("/v1/instance/tenants/{}", Uuid::now_v7())] {
        assert_eq!(delete(&officer, &path).await.0, 403);
    }
    let own = format!("/v1/instance/tenants/{}?with_content=true", w.tenant);
    assert_eq!(delete(&root, &own).await.0, 400, "one's own");
    let foreign = identity.add_instance("Elsewhere", &DomainName::parse("login.elsewhere.de").unwrap(), WHO).await;
    let foreign = identity.add_tenant(foreign.unwrap(), "Elsewhere", WHO).await.unwrap();
    assert_eq!(delete(&root, &format!("/v1/instance/tenants/{foreign}")).await.0, 404);
    assert_eq!(delete(&root, &path).await.0, 400, "still active");
    let (status, version, _) = w.at(&root, "PATCH", &path, None, json!({ "active": false })).await;
    assert_eq!(status, 200);
    let (status, refused) = delete(&root, &path).await;
    assert_eq!(status, 400);
    assert!(refused["detail"].as_str().unwrap().contains("active accounts"), "{refused}");
    // Who administers the instance is not deleted by someone who does not.
    let all = format!("{path}?with_content=true");
    identity.grant_instance_role(w.instance, Principal::Account(w.eve), &everything, WHO).await.unwrap();
    assert_eq!(delete(&alice, &all).await.0, 403);
    identity.revoke_instance_role(w.instance, Principal::Account(w.eve), &everything, WHO).await.unwrap();
    assert_eq!(w.at(&root, "DELETE", &all, Some("\"1\""), Value::Null).await.0, 412);
    assert_eq!(w.at(&alice, "DELETE", &all, version.as_deref(), Value::Null).await.0, 204);

    assert_eq!(w.call(&root, "GET", &path, Value::Null).await.0, 404);
    assert_eq!(delete(&root, &all).await.0, 404);
    let (_, listed) = w.call(&root, "GET", "/v1/instance/tenants", Value::Null).await;
    assert!(!listed.to_string().contains(&other.to_string()));
    let client = ClientMeta::default();
    identity.create_session(w.instance, "eve@andere.de", PASSWORD, None, &client).await.unwrap_err();
    // Its domain is another's at once.
    let domain = DomainName::parse("andere.de").unwrap();
    identity.add_tenant_domain(w.instance, w.tenant, &domain, WHO).await.unwrap();
    identity.trust_tenant_domain(w.instance, w.tenant, &domain, WHO).await.unwrap();
    // GraphQL has the same.
    let empty = identity.add_tenant(w.instance, "Empty", WHO).await.unwrap();
    let mutation = format!("mutation {{ removeTenant(id: \"{empty}\") }}");
    let refused = w.graphql(&root, &mutation).await;
    assert_eq!(refused["errors"][0]["extensions"]["code"].as_str(), Some("BAD_REQUEST"), "{refused}");
    identity.set_tenant_active(w.instance, empty, false, WHO).await.unwrap();
    assert_eq!(w.graphql(&root, &mutation).await["data"]["removeTenant"], json!(true));
}

/// A hold on one object, named by the id JMAP names it with: there it must be, in the tenant; then nobody deletes it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn holds_on_objects(owner: PgPool) {
    let w = world(&owner).await;
    let officer = w.login("officer@firma.de").await;
    let holds = "/v1/privacy/holds";
    let files = w.stores.files();
    let directory = async |account: Uuid, name: &str| {
        let new = NewNode::directory(None, name);
        files.create(&FileAccess::own(account), new, &SetOptions::default()).await.unwrap().node.id
    };
    let (hers, others) = (directory(w.alice, "Case").await, directory(w.eve, "Case").await);
    let mail = w.stores.mail();
    mail.ensure_account(w.alice).await.unwrap();
    let mailbox = mail.mailboxes(w.alice).await.unwrap()[0].id;
    let groupware = w.stores.groupware();
    let calendar = groupware.default_calendar(w.alice).await.unwrap().id;
    let book = groupware.addressbooks(w.alice).await.unwrap()[0].id;

    // Another tenant's is not there.
    let (status, problem) = w.call(&officer, "POST", holds, json!({ "object": others, "reason": "a dispute" })).await;
    assert_eq!((status, &problem["errors"][0]["pointer"]), (404, &json!("#/object")), "{problem}");
    for (object, kind) in [(mailbox, "mail"), (calendar, "calendars"), (book, "contacts")] {
        let (status, set) = w.call(&officer, "POST", holds, json!({ "object": object, "reason": "a dispute" })).await;
        assert_eq!((status, &set["object"], &set["object_kind"]), (201, &json!(object), &json!(kind)), "{set}");
    }
    let query = format!(
        r#"mutation {{ addPrivacyHold(hold: {{ object: "{hers}", reason: "a dispute" }}) {{ id object objectKind }} }}"#
    );
    let set = w.graphql(&officer, &query).await["data"]["addPrivacyHold"].clone();
    assert_eq!((&set["object"], &set["objectKind"]), (&json!(hers), &json!("files")), "{set}");
    // One set while no store knew the object has none.
    let hold = format!("{holds}/{}", set["id"].as_str().unwrap());
    sqlx::query!("UPDATE privacy_holds SET object_kind = NULL WHERE covers_id = $1", hers.to_string())
        .execute(&owner)
        .await
        .unwrap();
    assert_eq!(w.call(&officer, "GET", &hold, Value::Null).await.1["object_kind"], Value::Null);
    let access = FileAccess::own(w.alice);
    assert!(matches!(files.destroy(&access, hers, true).await, Err(kernoid_files::FilesError::Held)));
    assert_eq!(w.call(&officer, "DELETE", &hold, Value::Null).await.0, 204);
    files.destroy(&access, hers, true).await.unwrap();
}
