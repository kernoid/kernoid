// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications over HTTP (KPR 0019, 4 and 5): a program declares kinds and sends notices with a token of its service
//! account (KPR 0023, 5: made over REST, the token from the client credentials grant),
//! accounts read and mark them over REST, GraphQL and JMAP, a tenant's administrators set defaults – each with the
//! checks of `kernoid_server::notify`. Set `DATABASE_URL` as for the other tests.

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
use kernoid_codec::base64::STANDARD;
use kernoid_config::{Blob, Http};
use kernoid_passport::{Oidc, application::Kind};
use kernoid_server::{
    AppState,
    notify::{AccountRecipients, TenantSealer},
    router,
};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

struct Setup {
    app: Router,
    identity: Identity,
    alice: uuid::Uuid,
    dave: uuid::Uuid,
    /// The bearer token of the program's service account.
    program: String,
    project: uuid::Uuid,
    pool: PgPool,
}

/// Alice administers Firma, Bob is an account of it, Dave one of Other; Firma's project “Tickets” has an application
/// at tickets.firma.de and a service account with the role `notify`, which Alice makes over REST.
async fn setup(pool: &PgPool) -> Setup {
    kernoid_platform::notify::migrate(&pool.clone().into()).await.unwrap();
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let mut tenants = Vec::new();
    for (name, mail) in [("Firma", "firma.de"), ("Other", "other.de")] {
        let tenant = identity.add_tenant(instance, name, "test").await.unwrap();
        identity.add_tenant_domain(instance, tenant, &domain(mail), "test").await.unwrap();
        identity.trust_tenant_domain(instance, tenant, &domain(mail), "test").await.unwrap();
        tenants.push(tenant);
    }
    let mut accounts = Vec::new();
    for (tenant, address) in
        [(tenants[0], "alice@firma.de"), (tenants[0], "bob@firma.de"), (tenants[1], "dave@other.de")]
    {
        let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, "test").await.unwrap();
        identity.set_password(account, PASSWORD, "test").await.unwrap();
        accounts.push(account);
    }
    identity
        .grant_role(tenants[0], Principal::Account(accounts[0]), &Role::parse("tenant_admin").unwrap(), "test")
        .await
        .unwrap();
    let oidc = Oidc::new(events, main.clone(), "https");
    let project = identity.add_project(tenants[0], "Tickets", "test").await.unwrap();
    let callback = ["https://tickets.firma.de/callback".to_owned()];
    oidc.add_application(tenants[0], project, "Tickets", Kind::Confidential, &callback, &[], "test").await.unwrap();
    identity.set_project_role(tenants[0], project, "notify", "Sends notices", None, "test").await.unwrap();
    let directory = identity.clone();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys.clone()).unwrap();
    let notify = kernoid_platform::notify::Notify::new(
        pool.clone(),
        Arc::new(AccountRecipients::new(pool.clone(), "https", None)),
        Arc::new(TenantSealer::new(keys, main)),
    );
    notify
        .declare(kernoid_platform::notify::KERNOID, "kernoid", &kernoid_server::notify::kernoid_kinds(), true)
        .await
        .unwrap();
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
    let jmap = kernoid_jmap::Jmap::new(mail, 1_000_000, jiff::SignedDuration::from_hours(24))
        .with_identity(identity.clone())
        .with_notify(notify.clone());
    let state = AppState::new(pool.clone(), blobs, identity, oidc)
        .with_jmap(jmap, kernoid_store::feed::Feed::default())
        .with_notify(notify);
    let app = router(state, Router::new(), &Http::default());
    let program = service_token(&app, &directory, tenants[0], project).await;
    Setup { app, identity: directory, alice: accounts[0], dave: accounts[2], program, project, pool: pool.clone() }
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut request = Request::builder().method(method).uri(path).header("host", HOST);
    if let Some(authorization) = authorization {
        request = request.header(header::AUTHORIZATION, authorization);
    }
    let request = match body {
        Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    let response = app.clone().oneshot(request.unwrap()).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes))))
}

/// Alice makes the service account and a secret over REST and gives it the role `notify`; the account takes a token
/// with the client credentials grant.
async fn service_token(app: &Router, identity: &Identity, tenant: uuid::Uuid, project: uuid::Uuid) -> String {
    let alice = login(app, "alice@firma.de").await;
    let bob = login(app, "bob@firma.de").await;
    let body = Some(json!({ "name": "Tickets" }));
    assert_eq!(call(app, "POST", "/v1/service-accounts", Some(&bob), body.clone()).await.0, 403);
    let (status, created) = call(app, "POST", "/v1/service-accounts", Some(&alice), body).await;
    assert_eq!(status, 201, "{created}");
    let robot = created["id"].as_str().unwrap().to_owned();
    let (_, list) = call(app, "GET", "/v1/service-accounts", Some(&alice), None).await;
    assert_eq!(list["items"][0]["id"], robot.as_str());
    let path = format!("/v1/service-accounts/{robot}/secrets");
    let (status, secret) = call(app, "POST", &path, Some(&alice), Some(json!({}))).await;
    assert_eq!(status, 201, "{secret}");
    assert_eq!(secret["client_id"], robot.as_str());
    let secret = secret["secret"].as_str().unwrap();
    let (_, secrets) = call(app, "GET", &path, Some(&alice), None).await;
    assert_eq!(secrets["items"].as_array().unwrap().len(), 1);
    assert!(!secrets.to_string().contains(secret));
    let account = Principal::Account(robot.parse().unwrap());
    identity.grant_project_role(tenant, project, account, "notify", "test").await.unwrap();

    let form = format!("grant_type=client_credentials&scope=urn%3Akernoid%3Aproject%3Aid%3A{project}");
    let request = Request::post("/oauth/v2/token")
        .header("host", HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, format!("Basic {}", STANDARD.encode(format!("{robot}:{secret}"))))
        .body(Body::from(form))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let tokens: Value = serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(tokens.get("id_token").is_none() && tokens.get("refresh_token").is_none());
    format!("Bearer {}", tokens["access_token"].as_str().unwrap())
}

async fn login(app: &Router, address: &str) -> String {
    let body = json!({ "address": address, "password": PASSWORD });
    let (_, session) = call(app, "POST", "/v1/sessions", None, Some(body)).await;
    format!("Bearer {}", session["token"].as_str().unwrap())
}

fn kind() -> Value {
    json!({ "name": "ticket.assigned", "title": { "en": "Tickets assigned to you" },
            "channels": ["push"], "mayBeMandatory": true, "group": { "en": "{n} tickets", "de": "{n} Tickets" } })
}

fn notice(recipient: uuid::Uuid, link: &str) -> Value {
    json!({
        "recipient": recipient.to_string(),
        "kind": "ticket.assigned",
        "subject": "ticket:42",
        "texts": { "en": { "title": "Ticket 42 is yours" }, "de": { "title": "Ticket 42 gehört Ihnen" } },
        "link": link,
    })
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn programs_send_and_accounts_read(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = login(&s.app, "alice@firma.de").await;
    let bob = login(&s.app, "bob@firma.de").await;
    let program = Some(s.program.as_str());

    // Only the program's service account declares and sends.
    let declare = Some(json!({ "kinds": [kind()] }));
    assert_eq!(call(&s.app, "POST", "/v1/notify/kinds", None, declare.clone()).await.0, 401);
    assert_eq!(call(&s.app, "POST", "/v1/notify/kinds", Some(&bob), declare.clone()).await.0, 401);
    let wrong = "Bearer not-a-token".to_owned();
    assert_eq!(call(&s.app, "POST", "/v1/notify/kinds", Some(&wrong), declare.clone()).await.0, 401);
    assert_eq!(call(&s.app, "POST", "/v1/notify/kinds", program, declare).await.0, 204);
    // A program's kinds are never security kinds.
    let security = Some(json!({ "kinds": [{ "name": "login.new", "security": true, "group": { "en": "{n}" } }] }));
    assert_eq!(call(&s.app, "POST", "/v1/notify/kinds", program, security).await.0, 400);

    // Links only to the program's hosts; recipients only of tenants that may use it.
    let link = "https://tickets.firma.de/t/42";
    let (status, _) =
        call(&s.app, "POST", "/v1/notify/notices", program, Some(notice(s.alice, "https://evil.example/"))).await;
    assert_eq!(status, 400);
    let (status, _) = call(&s.app, "POST", "/v1/notify/notices", program, Some(notice(s.dave, link))).await;
    assert_eq!(status, 403);
    let (status, sent) = call(&s.app, "POST", "/v1/notify/notices", program, Some(notice(s.alice, link))).await;
    assert_eq!(status, 201, "{sent}");
    let id = sent["id"].as_str().unwrap().to_owned();

    // Alice reads it over REST; Bob has none and cannot change hers.
    let (status, inbox) = call(&s.app, "GET", "/v1/account/notifications", Some(&alice), None).await;
    assert_eq!(status, 200, "{inbox}");
    assert_eq!(inbox["total"], 1);
    assert_eq!(inbox["notices"][0]["title"], "Ticket 42 is yours");
    assert_eq!(inbox["notices"][0]["program"], s.project.to_string());
    // No push here: the inbox is its only channel.
    assert_eq!(inbox["notices"][0]["delivery"], json!({}));
    let (_, empty) = call(&s.app, "GET", "/v1/account/notifications", Some(&bob), None).await;
    assert_eq!(empty["total"], 0);
    let read = Some(json!({ "isRead": true }));
    let path = format!("/v1/account/notifications/{id}");
    assert_eq!(call(&s.app, "PUT", &path, Some(&bob), read.clone()).await.0, 404);
    assert_eq!(call(&s.app, "PUT", &path, Some(&alice), read).await.0, 204);
    assert_eq!(call(&s.app, "GET", "/v1/account/notifications", None, None).await.0, 401);
    let (_, unread) = call(&s.app, "GET", "/v1/account/notifications?unread=true", Some(&alice), None).await;
    assert_eq!(unread["total"], 0);

    // Preferences: one's own, without the tenant's words.
    let program_id = s.project.to_string();
    let own = json!({ "program": program_id, "kind": "ticket.assigned", "setting": { "channels": ["mail"] } });
    assert_eq!(call(&s.app, "PUT", "/v1/account/notification-preferences", Some(&alice), Some(own)).await.0, 204);
    let mandatory = json!({ "program": program_id, "kind": "ticket.assigned", "setting": { "mandatory": true } });
    let (status, _) =
        call(&s.app, "PUT", "/v1/account/notification-preferences", Some(&alice), Some(mandatory.clone())).await;
    assert_eq!(status, 400);
    let (_, preferences) = call(&s.app, "GET", "/v1/account/notification-preferences", Some(&alice), None).await;
    assert_eq!(preferences["preferences"][0]["setting"]["channels"], json!(["mail"]));
    assert!(preferences["kinds"].as_array().unwrap().iter().any(|k| k["spec"]["name"] == "link.arrivals"));
    let title = |name: &str| {
        let kinds = preferences["kinds"].as_array().unwrap();
        kinds.iter().find(|k| k["spec"]["name"] == name).unwrap()["spec"]["title"].clone()
    };
    assert_eq!(title("ticket.assigned"), json!({ "en": "Tickets assigned to you" }));
    assert_eq!(title("task.alert")["de"], "Erinnerungen an Aufgaben");

    // The tenant's defaults: its administrator, not Bob.
    assert_eq!(call(&s.app, "PUT", "/v1/tenant/notify/defaults", Some(&bob), Some(mandatory.clone())).await.0, 403);
    let zone = json!({ "program": "", "kind": "", "setting": { "timeZone": "Mars/Olympus" } });
    assert_eq!(call(&s.app, "PUT", "/v1/tenant/notify/defaults", Some(&alice), Some(zone)).await.0, 400);
    let own_kind = json!({ "program": "kernoid", "kind": "link.arrivals", "setting": { "mandatory": true } });
    let (status, refused) = call(&s.app, "PUT", "/v1/tenant/notify/defaults", Some(&alice), Some(own_kind)).await;
    assert_eq!(status, 400, "a kind that may not be mandatory: {refused}");
    assert_eq!(call(&s.app, "PUT", "/v1/tenant/notify/defaults", Some(&alice), Some(mandatory)).await.0, 204);
    let (_, preferences) = call(&s.app, "GET", "/v1/account/notification-preferences", Some(&alice), None).await;
    let kinds = preferences["kinds"].as_array().unwrap();
    let assigned = kinds.iter().find(|k| k["spec"]["name"] == "ticket.assigned").unwrap();
    assert_eq!(assigned["required"], json!(["push"]));
    let off = json!({ "program": program_id, "kind": "ticket.assigned", "setting": { "channels": [] } });
    let (status, refused) = call(&s.app, "PUT", "/v1/account/notification-preferences", Some(&alice), Some(off)).await;
    assert_eq!(status, 403, "what the tenant requires stays: {refused}");
    let (status, defaults) = call(&s.app, "GET", "/v1/tenant/notify/defaults", Some(&alice), None).await;
    assert_eq!(status, 200);
    assert_eq!(defaults["items"][0]["setting"]["mandatory"], true);
    let row = sqlx::query_scalar!("SELECT count(*) FROM events WHERE event_type = 'tenant.notify_default_set'")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(row, Some(1), "a tenant's default is an event");

    // GraphQL: the same, with the same checks.
    let graphql = |authorization: Option<String>, query: String| {
        let app = s.app.clone();
        async move {
            let (status, body) =
                call(&app, "POST", "/graphql", authorization.as_deref(), Some(json!({ "query": query }))).await;
            assert_eq!(status, 200);
            body
        }
    };
    let page = graphql(Some(alice.clone()), "{ notifications(archived: true) { total state notices } }".into()).await;
    assert_eq!(page["data"]["notifications"]["total"], 1, "{page}");
    let denied = graphql(Some(bob.clone()), "{ tenantNotifyDefaults { items { program } } }".into()).await;
    assert_eq!(denied["errors"][0]["extensions"]["code"], "FORBIDDEN", "{denied}");
    let sent = graphql(
        Some(s.program.clone()),
        format!(
            "mutation {{ sendNotification(notice: {}) }}",
            graphql_value(&notice(s.alice, "https://tickets.firma.de/t/43"))
        ),
    )
    .await;
    let second = sent["data"]["sendNotification"].as_str().expect("an id");
    let foreign = graphql(
        Some(s.program.clone()),
        format!(
            "mutation {{ sendNotification(notice: {}) }}",
            graphql_value(&notice(s.dave, "https://tickets.firma.de/"))
        ),
    )
    .await;
    assert_eq!(foreign["errors"][0]["extensions"]["code"], "FORBIDDEN", "{foreign}");
    let archived =
        graphql(Some(alice.clone()), format!(r#"mutation {{ markNotification(id: "{second}", isArchived: true) }}"#))
            .await;
    assert_eq!(archived["data"]["markNotification"], true, "{archived}");

    // JMAP: the inbox of the apps.
    let jmap = |calls: Value| {
        let (app, alice) = (s.app.clone(), alice.clone());
        async move {
            let body = json!({ "using": ["urn:ietf:params:jmap:core", "https://kernoid.dev/jmap/notifications"], "methodCalls": calls });
            let (status, response) = call(&app, "POST", "/jmap/api", Some(&alice), Some(body)).await;
            assert_eq!(status, 200, "{response}");
            response["methodResponses"].clone()
        }
    };
    let account = s.alice.to_string();
    let query = jmap(json!([
        ["Notification/query", { "accountId": account, "filter": { "isArchived": true } }, "q"],
        ["Notification/get", { "accountId": account, "#ids": { "resultOf": "q", "name": "Notification/query", "path": "/ids" } }, "g"],
    ]))
    .await;
    assert_eq!(query[0][1]["total"], 2, "{query}");
    assert_eq!(query[1][1]["list"].as_array().unwrap().len(), 2, "{query}");
    let state = query[1][1]["state"].as_str().unwrap().to_owned();
    let set = jmap(json!([["Notification/set", {
        "accountId": account,
        "update": { &id: { "isRead": false }, second: { "title": "mine" } },
        "destroy": [second],
        "create": { "x": { "title": "forged" } },
    }, "s"]]))
    .await;
    assert!(set[0][1]["updated"].get(&id).is_some(), "{set}");
    assert_eq!(set[0][1]["notUpdated"][second]["type"], "invalidProperties");
    assert_eq!(set[0][1]["destroyed"], json!([second]));
    assert_eq!(set[0][1]["notCreated"]["x"]["type"], "forbidden");
    let changes = jmap(json!([["Notification/changes", { "accountId": account, "sinceState": state }, "c"]])).await;
    assert_eq!(changes[0][1]["updated"], json!([id]), "{changes}");
    assert_eq!(changes[0][1]["destroyed"], json!([second]), "{changes}");
    let others = jmap(json!([["Notification/get", { "accountId": s.dave.to_string() }, "o"]])).await;
    assert_eq!(others[0][0], "error");
    let preferences = jmap(json!([
        ["NotificationPreference/set", { "accountId": account, "create": { "p": {
            "program": "kernoid", "kind": "link.arrivals", "setting": { "channels": [] } } } }, "p"],
        ["NotificationPreference/get", { "accountId": account }, "g"],
    ]))
    .await;
    assert_eq!(preferences[0][1]["created"]["p"]["id"], "kernoid/link.arrivals", "{preferences}");
    assert_eq!(preferences[1][1]["list"].as_array().unwrap().len(), 2, "{preferences}");
}

/// A JSON value written as a GraphQL input value.
fn graphql_value(value: &Value) -> String {
    match value {
        Value::Object(map) => format!(
            "{{ {} }}",
            map.iter().map(|(key, value)| format!("{key}: {}", graphql_value(value))).collect::<Vec<_>>().join(", ")
        ),
        Value::Array(list) => format!("[{}]", list.iter().map(graphql_value).collect::<Vec<_>>().join(", ")),
        other => other.to_string(),
    }
}

/// Which programs a tenant runs is nobody else's to know: an account sees the kinds of programs that may send to it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn accounts_see_the_kinds_of_their_programs_alone(pool: PgPool) {
    let s = setup(&pool).await;
    let program = format!("Bearer {}", s.program.trim_start_matches("Bearer "));
    let (status, answer) =
        call(&s.app, "POST", "/v1/notify/kinds", Some(&program), Some(json!({ "kinds": [kind()] }))).await;
    assert_eq!(status, 204, "{answer}");
    let kinds = async |address: &str| {
        let token = login(&s.app, address).await;
        let (_, rest) = call(&s.app, "GET", "/v1/account/notification-preferences", Some(&token), None).await;
        let query = Some(json!({ "query": "{ notificationKinds { program spec } }" }));
        let (_, graphql) = call(&s.app, "POST", "/graphql", Some(&token), query).await;
        let programs = |list: &Value| -> std::collections::BTreeSet<String> {
            list.as_array().unwrap().iter().map(|kind| kind["program"].as_str().unwrap().to_owned()).collect()
        };
        let found = programs(&rest["kinds"]);
        assert_eq!(found, programs(&graphql["data"]["notificationKinds"]));
        found
    };
    let (own, project) = ("kernoid".to_owned(), s.project.to_string());
    assert_eq!(kinds("bob@firma.de").await, [own.clone(), project.clone()].into());
    assert_eq!(kinds("dave@other.de").await, [own.clone()].into());
    // Granted to Other, the program may send to its accounts.
    let tenants = sqlx::query!("SELECT id, name FROM tenants ORDER BY name").fetch_all(&s.pool).await.unwrap();
    let (firma, other) = (tenants[0].id, tenants[1].id);
    s.identity.grant_project(firma, s.project, other, &["notify".to_owned()].into(), "test").await.unwrap();
    assert_eq!(kinds("dave@other.de").await, [own, project].into());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_the_service_there_are_no_routes(pool: PgPool) {
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let instance = identity.add_instance("Firma", &DomainName::parse(HOST).unwrap(), "test").await.unwrap();
    let _ = instance;
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let state = AppState::new(
        pool.clone(),
        BlobStore::from_config(&Blob::Memory, keys).unwrap(),
        identity,
        Oidc::new(events, main, "https"),
    )
    .with_services(kernoid_config::Services { notifications: false, ..Default::default() });
    let app = router(state, Router::new(), &Http::default());
    assert_eq!(call(&app, "GET", "/v1/account/notifications", None, None).await.0, 404);
    assert_eq!(call(&app, "POST", "/notify/unsubscribe/abc", None, None).await.0, 404);
}

/// Emails reach people where they read them: in their mailbox here, else at the address they confirmed.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_a_mailbox_notices_go_to_the_confirmed_address(pool: PgPool) {
    use kernoid_accounts::services::Service;
    use kernoid_platform::notify::Recipients;
    let setup = setup(&pool).await;
    let identity = &setup.identity;
    let tenant = identity.account(setup.alice).await.unwrap().tenant;
    let recipients = AccountRecipients::new(pool.clone(), "https", None);
    let address = async |account: uuid::Uuid| recipients.lookup(&account.to_string()).await.unwrap().unwrap().address;
    let erika = Some(("erika@elsewhere.example", true));
    let erika = identity.add_external_account(tenant, "Erika", erika, "test").await.unwrap();
    assert_eq!(address(erika).await.as_deref(), Some("erika@elsewhere.example"));
    let unknown = identity.add_external_account(tenant, "Max", Some(("max@elsewhere.example", false)), "test").await;
    assert_eq!(address(unknown.unwrap()).await, None, "never to an address nobody confirmed");
    identity.set_contact_email(setup.alice, Some("alice@elsewhere.example"), true, "test").await.unwrap();
    assert_eq!(address(setup.alice).await.as_deref(), Some("alice@firma.de"));
    // An installation without mail has nobody's mailbox.
    let elsewhere = AccountRecipients::new(pool.clone(), "https", None).without_mail();
    let found = elsewhere.lookup(&setup.alice.to_string()).await.unwrap().unwrap().address;
    assert_eq!(found.as_deref(), Some("alice@elsewhere.example"));
    identity.revoke_service(setup.alice, Service::Mail, "test").await.unwrap();
    assert_eq!(address(setup.alice).await.as_deref(), Some("alice@elsewhere.example"));
}
