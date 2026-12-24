// SPDX-License-Identifier: AGPL-3.0-or-later
//! Web Push (KPR 0019, 10): a device subscribes over JMAP, a push service of the test receives the verification and,
//! once verified, a StateChange when mail arrives – encrypted for the device and signed with the instance's VAPID key.
//! Set `DATABASE_URL` as for the other tests.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::signature::{self, ECDSA_P256_SHA256_FIXED};
use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode, header},
    routing::post,
};
use http_body_util::BodyExt;
use kernoid_accounts::{Address, DomainName, Identity, role::Principal, services::Service};
use kernoid_codec::base64::{STANDARD, URL_SAFE_NO_PAD};
use kernoid_config::{Blob, Http};
use kernoid_crypt::ece::EcdhKey;
use kernoid_files::{FileAccess, NewNode, SetOptions};
use kernoid_groupware::NewCalendar;
use kernoid_passport::outbound::Reach;
use kernoid_server::{AppState, Callers, router, web_push::WebPush};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const HOST: &str = "login.firma.de";

/// A push message as the push service of the test received it.
struct Received {
    headers: HeaderMap,
    body: Bytes,
}

/// The push service's answer to a message: 503 as often as `down` says, then it takes it.
fn taken(down: &AtomicUsize, deliver: &mpsc::UnboundedSender<Received>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let left = down.load(Ordering::SeqCst);
    if left > 0 {
        down.store(left - 1, Ordering::SeqCst);
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    deliver.send(Received { headers, body }).unwrap();
    StatusCode::CREATED
}

/// What the browser does with a message (RFC 8291, 3.4; RFC 8188, 2), with its own key and authentication secret.
fn decrypt(device: &EcdhKey, auth: &[u8], body: &[u8]) -> Value {
    let header = kernoid_crypt::ece::aes128gcm::Header::read(body).unwrap();
    assert_eq!(header.record_size, 4096);
    serde_json::from_slice(&kernoid_crypt::ece::decrypt(device, auth, body).unwrap()).unwrap()
}

/// Checks the VAPID header against the key of the session; the claims.
fn vapid_claims(headers: &HeaderMap, server_key: &str) -> Value {
    let authorization = headers[header::AUTHORIZATION].to_str().unwrap();
    let rest = authorization.strip_prefix("vapid t=").unwrap();
    let (token, key) = rest.split_once(", k=").unwrap();
    assert_eq!(key, server_key);
    let (input, signature) = token.rsplit_once('.').unwrap();
    signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, URL_SAFE_NO_PAD.decode(key).unwrap())
        .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(signature).unwrap())
        .unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(input.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// Longer than a push sent again takes – gathered, put off, gathered again: 9 seconds – on a busy machine, too.
async fn next(received: &mut mpsc::UnboundedReceiver<Received>) -> Received {
    tokio::time::timeout(Duration::from_secs(60), received.recv()).await.expect("a push").unwrap()
}

/// Longer than changes are gathered: nothing came.
async fn quiet(received: &mut mpsc::UnboundedReceiver<Received>) -> bool {
    tokio::time::timeout(Duration::from_secs(4), received.recv()).await.is_err()
}

/// The next message, sent without keys: the JSON as it is.
async fn next_change(received: &mut mpsc::UnboundedReceiver<Received>) -> Value {
    serde_json::from_slice(&next(received).await.body).unwrap()
}

/// A verified subscription without keys; its id.
async fn subscribe<F: Future<Output = Value>>(
    api: &impl Fn(Value) -> F,
    received: &mut mpsc::UnboundedReceiver<Received>,
    url: &str,
    types: Value,
) -> String {
    let create = json!({ "s": { "deviceClientId": "phone", "url": url, "types": types } });
    let created = api(json!([["PushSubscription/set", { "create": create }, "0"]])).await;
    let id = created[0][1]["created"]["s"]["id"].as_str().unwrap().to_owned();
    let code = next_change(received).await["verificationCode"].clone();
    let set = api(json!([["PushSubscription/set", { "update": { &id: { "verificationCode": code } } }, "0"]])).await;
    assert!(set[0][1]["updated"].get(&id).is_some(), "{set}");
    id
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_device_is_woken_by_new_mail(pool: PgPool) {
    // The push service: it takes everything, but forgets the URL `/gone`.
    let (deliver, mut received) = mpsc::unbounded_channel();
    let down = Arc::new(AtomicUsize::new(0));
    let service = Router::new()
        .route(
            "/push/{device}",
            post({
                let down = down.clone();
                move |headers: HeaderMap, body: Bytes| async move { taken(&down, &deliver, headers, body) }
            }),
        )
        .route("/gone", post(|| async { StatusCode::GONE }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let push_address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(EventStore::new(pool.clone()), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", "test").await.unwrap();
    let (_, app_password) = identity.add_app_password(alice, "Mail", "test").await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys.clone()).unwrap();
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main.clone(), "https");
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
    let groupware = kernoid_groupware::Groupware::new(mail.clone(), keys);
    let files = kernoid_files::Files::new(pool.clone(), blobs.clone(), kernoid_files::Limits::default());
    // Private networks allowed: the push service of the test is on the loopback.
    let pusher = WebPush::new(pool.clone(), main, Reach { allow_private: true, trust_proxy: false });
    let jmap = kernoid_jmap::Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24))
        .with_identity(identity.clone())
        .with_groupware(groupware.clone())
        .with_files(files.clone())
        .with_pusher(Arc::new(pusher.clone()), true);
    let events = kernoid_store::feed::Feed::default();
    let stop = CancellationToken::new();
    tokio::spawn(events.clone().listen(pool.clone(), stop.clone()));
    let mut heard = events.subscribe();
    loop {
        sqlx::query!("SELECT pg_notify('kernoid_feed', $1)", uuid::Uuid::nil().to_string())
            .execute(&pool)
            .await
            .unwrap();
        if tokio::time::timeout(Duration::from_millis(200), heard.recv()).await.is_ok() {
            break;
        }
    }
    let callers = Callers::new(identity.clone(), kernoid_config::Services::default());
    tokio::spawn(pusher.clone().run(events.clone(), jmap.clone(), callers, stop.clone()));
    let state = AppState::new(pool.clone(), blobs, identity.clone(), oidc).with_jmap(jmap, events);
    let app = router(state, Router::new(), &Http::default());
    let authorization = format!("Basic {}", STANDARD.encode(format!("alice@firma.de:{app_password}")));
    let api = |calls: Value| {
        let request = Request::post("/jmap/api")
            .header("host", HOST)
            .header(header::AUTHORIZATION, &authorization)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": calls })
                    .to_string(),
            ))
            .unwrap();
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Value>(&bytes).unwrap()["methodResponses"].clone()
        }
    };

    let session = {
        let request = Request::get("/jmap/session").header("host", HOST).header(header::AUTHORIZATION, &authorization);
        let response = app.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
        serde_json::from_slice::<Value>(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    };
    let server_key = session["capabilities"]["https://kernoid.dev/jmap/web-push"]["applicationServerKey"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(URL_SAFE_NO_PAD.decode(&server_key).unwrap().len(), 65);
    let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_owned();

    let device = EcdhKey::generate().unwrap();
    let auth = [7u8; 16];
    let keys = json!({
        "p256dh": URL_SAFE_NO_PAD.encode(device.public_key()),
        "auth": URL_SAFE_NO_PAD.encode(auth),
    });
    let url = format!("http://{push_address}/push/browser");
    let created = api(json!([["PushSubscription/set", { "create": {
        "browser": { "deviceClientId": "browser-1", "url": url, "keys": keys, "types": ["EmailDelivery"] },
        "plain": { "deviceClientId": "ftp", "url": "ftp://push.example/" },
    } }, "0"]]))
    .await;
    let id = created[0][1]["created"]["browser"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created[0][1]["notCreated"]["plain"]["type"], "invalidProperties");

    // The verification, encrypted for the device.
    let verification = next(&mut received).await;
    assert_eq!(verification.headers[header::CONTENT_ENCODING], "aes128gcm");
    let claims = vapid_claims(&verification.headers, &server_key);
    assert_eq!(claims["aud"], format!("http://{push_address}"));
    assert_eq!(claims["sub"], format!("https://{HOST}"));
    let verification = decrypt(&device, &auth, &verification.body);
    assert_eq!(verification["@type"], "PushVerification");
    assert_eq!(verification["pushSubscriptionId"], id.as_str());
    let code = verification["verificationCode"].as_str().unwrap().to_owned();

    // Neither URL nor keys come back; the code only once it was set.
    let got = api(json!([["PushSubscription/get", {}, "0"]])).await;
    let listed = &got[0][1]["list"][0];
    assert!(listed.get("url").is_none() && listed.get("keys").is_none());
    assert_eq!(listed["verificationCode"], Value::Null);
    let wrong =
        api(json!([["PushSubscription/set", { "update": { &id: { "verificationCode": "guess" } } }, "0"]])).await;
    assert_eq!(wrong[0][1]["notUpdated"][&id]["type"], "invalidProperties");
    let right = api(json!([["PushSubscription/set", { "update": { &id: { "verificationCode": code } } }, "0"]])).await;
    assert!(right[0][1]["updated"].get(&id).is_some(), "{right}");

    // A mailbox made: not a delivery, nothing is sent.
    api(json!([["Mailbox/set", { "accountId": account, "create": { "n": { "name": "Projects" } } }, "0"]])).await;
    assert!(tokio::time::timeout(Duration::from_secs(4), received.recv()).await.is_err());

    // New mail in the inbox: `EmailDelivery`, urgent.
    let inbox = api(json!([["Mailbox/query", { "accountId": account, "filter": { "role": "inbox" } }, "0"]])).await;
    let inbox = uuid::Uuid::parse_str(inbox[0][1]["ids"][0].as_str().unwrap()).unwrap();
    mail.import_email(
        alice,
        Bytes::from_static(b"From: bob@remote.example\r\nSubject: Hello\r\n\r\nHi\r\n"),
        kernoid_mail::NewEmail { mailbox_ids: vec![inbox], ..Default::default() },
    )
    .await
    .unwrap();
    let woken = next(&mut received).await;
    assert_eq!(woken.headers["urgency"], "high");
    let change = decrypt(&device, &auth, &woken.body);
    assert_eq!(change["@type"], "StateChange");
    let changed = change["changed"][&account].as_object().unwrap();
    assert_eq!(changed.keys().collect::<Vec<_>>(), ["EmailDelivery"]);

    // Another device of the account, for every type: it hears of the own calendars and files …
    let everything = subscribe(&api, &mut received, &format!("http://{push_address}/push/phone"), Value::Null).await;
    groupware.create_calendar(alice, NewCalendar { name: "Trips".into(), ..Default::default() }).await.unwrap();
    let change = next_change(&mut received).await;
    let changed = change["changed"].as_object().unwrap();
    assert_eq!(changed.keys().collect::<Vec<_>>(), [&account]);
    assert!(
        ["CalendarEvent", "Email", "FileNode"].iter().all(|kind| changed[&account].get(*kind).is_none())
            && changed[&account].get("Calendar").is_some(),
        "{change}"
    );
    // … and of what others share with it, as far as it is shared: Bob's calendar through a group, his files directly.
    let bob = identity.add_account(tenant, &Address::parse("bob@firma.de").unwrap(), "Bob", "test").await.unwrap();
    identity.grant_service(bob, Service::Files, "test").await.unwrap();
    let team = groupware.create_calendar(bob, NewCalendar { name: "Team".into(), ..Default::default() }).await.unwrap();
    assert!(quiet(&mut received).await, "nothing of Bob's is shared yet");
    let group = identity.add_group(tenant, "Sales", "test").await.unwrap();
    identity.add_group_member(tenant, group, alice, "test").await.unwrap();
    identity.set_collection_access(bob, team, Principal::Group(group), "read", "test").await.unwrap();
    groupware.create_calendar(bob, NewCalendar { name: "Private".into(), ..Default::default() }).await.unwrap();
    let change = next_change(&mut received).await;
    let kinds = |change: &Value| -> Vec<String> {
        change["changed"][bob.to_string()].as_object().unwrap().keys().cloned().collect()
    };
    // All of a calendar that comes into sight. It takes tasks, too (KPR 0004, 11): it is a task list as well.
    assert_eq!(
        kinds(&change),
        ["Calendar", "CalendarEvent", "CalendarEventNotification", "Task", "TaskList", "TaskNotification"]
    );
    // Known now: only what moves.
    groupware.create_calendar(bob, NewCalendar { name: "Other".into(), ..Default::default() }).await.unwrap();
    let change = next_change(&mut received).await;
    assert_eq!(kinds(&change), ["Calendar", "TaskList"]);
    identity.set_file_access(bob, None, Principal::Account(alice), "r", "test").await.unwrap();
    let folder = NewNode::directory(None, "Plans");
    files.create(&FileAccess::own(bob), folder, &SetOptions::default()).await.unwrap();
    let change = next_change(&mut received).await;
    assert_eq!(kinds(&change), ["FileNode"]);
    // Taken back: silence.
    identity.remove_file_access(bob, None, Principal::Account(alice), "test").await.unwrap();
    let folder = NewNode::directory(None, "Secret");
    files.create(&FileAccess::own(bob), folder, &SetOptions::default()).await.unwrap();
    assert!(quiet(&mut received).await);
    // A deactivated account's devices hear nothing.
    identity.set_account_active(alice, false, "test").await.unwrap();
    groupware.create_calendar(alice, NewCalendar { name: "Gone".into(), ..Default::default() }).await.unwrap();
    assert!(quiet(&mut received).await);
    identity.set_account_active(alice, true, "test").await.unwrap();
    // Of the pushes that the inbox changed only the newest counts (KPR 0019, 2). The first device wants mail alone.
    let mut topics = Vec::new();
    for state in ["s1", "s2"] {
        use kernoid_platform::notify::{Pusher, Urgency};
        Pusher::push(&pusher, &account, state, Urgency::Normal).await.unwrap();
        let pushed = loop {
            let pushed = next(&mut received).await;
            if pushed.headers.contains_key("topic") {
                break pushed;
            }
        };
        assert_eq!(serde_json::from_slice::<Value>(&pushed.body).unwrap()["changed"][&account]["Notification"], state);
        topics.push(pushed.headers["topic"].clone());
    }
    assert_eq!(topics[0], topics[1]);
    // One the push service could not take now is tried again by who asked for it (KPR 0019, 2).
    down.store(1, Ordering::SeqCst);
    let failed = {
        use kernoid_platform::notify::{Pusher, Urgency};
        Pusher::push(&pusher, &account, "s3", Urgency::Normal).await
    };
    assert!(failed.is_err());
    api(json!([["PushSubscription/set", { "destroy": [everything] }, "0"]])).await;

    // A subscription the push service forgot is removed at the next push.
    sqlx::query!(
        "UPDATE push_subscriptions SET url = $1 WHERE id = $2",
        format!("http://{push_address}/gone"),
        uuid::Uuid::parse_str(&id).unwrap()
    )
    .execute(&pool)
    .await
    .unwrap();
    mail.import_email(
        alice,
        Bytes::from_static(b"From: bob@remote.example\r\nSubject: Again\r\n\r\nHi\r\n"),
        kernoid_mail::NewEmail { mailbox_ids: vec![inbox], ..Default::default() },
    )
    .await
    .unwrap();
    let mut left = 1;
    for _ in 0..50 {
        left =
            sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM push_subscriptions"#).fetch_one(&pool).await.unwrap();
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(left, 0);
    stop.cancel();
}

/// A login for tasks alone (KPR 0004, 13.6): its device is woken for a task, and for nothing else that happens in the
/// account – although the worker looks at the account as a whole, and all of the mail store has one state.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_device_of_a_login_for_tasks_is_woken_for_tasks_alone(pool: PgPool) {
    let (deliver, mut received) = mpsc::unbounded_channel();
    let down = Arc::new(AtomicUsize::new(0));
    let service = Router::new().route(
        "/push/{device}",
        post({
            let down = down.clone();
            move |headers: HeaderMap, body: Bytes| async move { taken(&down, &deliver, headers, body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/push/phone", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(EventStore::new(pool.clone()), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let address = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice", "test").await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys.clone()).unwrap();
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs, kernoid_mail::Limits::default());
    let groupware = kernoid_groupware::Groupware::new(mail.clone(), keys);
    let pusher = WebPush::new(pool.clone(), main, Reach { allow_private: true, trust_proxy: false });
    let jmap = kernoid_jmap::Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24))
        .with_identity(identity.clone())
        .with_groupware(groupware.clone())
        .with_pusher(Arc::new(pusher.clone()), true);
    let events = kernoid_store::feed::Feed::default();
    let stop = CancellationToken::new();
    tokio::spawn(events.clone().listen(pool.clone(), stop.clone()));
    let callers = Callers::new(identity.clone(), kernoid_config::Services::default());
    tokio::spawn(pusher.clone().run(events.clone(), jmap.clone(), callers, stop.clone()));

    let caller = kernoid_jmap::Caller {
        account: alice,
        tenant,
        username: "alice@firma.de".into(),
        mail: false,
        calendars: true,
        files: false,
        shared_files: false,
        relay: false,
        tasks_only: true,
        program: None,
        login: None,
    };
    let api = |calls: Value| {
        let (jmap, caller) = (jmap.clone(), caller.clone());
        async move {
            let using = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:tasks"];
            let request = json!({ "using": using, "methodCalls": calls }).to_string();
            jmap.api(&caller, request.as_bytes()).await.unwrap()["methodResponses"].clone()
        }
    };
    let account = alice.to_string();
    let lists = api(json!([["TaskList/get", { "accountId": account }, "0"]])).await;
    let list = lists[0][1]["list"][0]["id"].as_str().unwrap().to_owned();
    let task = |title: &str| {
        let task = json!({ "@type": "Task", "title": title, "taskListIds": { &list: true } });
        json!([["Task/set", { "accountId": account, "create": { "t": task } }, "0"]])
    };
    let kinds =
        |change: &Value| -> Vec<String> { change["changed"][&account].as_object().unwrap().keys().cloned().collect() };

    // What it may ask for: tasks, by default all of theirs.
    let id = subscribe(&api, &mut received, &url, Value::Null).await;
    let create = json!({ "s": { "deviceClientId": "phone", "url": url, "types": ["Task", "Email"] } });
    let refused = api(json!([["PushSubscription/set", { "create": create }, "0"]])).await;
    assert_eq!(refused[0][1]["notCreated"]["s"]["type"], "forbidden", "{refused}");
    // Heard before the first change that is to be waited for.
    api(task("Paint")).await;
    let change = next_change(&mut received).await;
    assert_eq!(kinds(&change), ["Task"], "{change}");
    // Mail and calendars are not told, not even that something happened.
    let inbox =
        mail.mailboxes(alice).await.unwrap().into_iter().find(|m| m.role == Some(kernoid_mail::Role::Inbox)).unwrap();
    let email = Bytes::from_static(b"From: bob@remote.example\r\nSubject: Hello\r\n\r\nHi\r\n");
    let into = kernoid_mail::NewEmail { mailbox_ids: vec![inbox.id], ..Default::default() };
    mail.import_email(alice, email, into).await.unwrap();
    let events = NewCalendar { name: "Trips".into(), components: vec!["VEVENT".into()], ..Default::default() };
    groupware.create_calendar(alice, events).await.unwrap();
    assert!(quiet(&mut received).await);
    api(task("Sand")).await;
    assert_eq!(kinds(&next_change(&mut received).await), ["Task"]);
    // While the push service is down for a moment, a change is not forgotten: the device hears of it a little later.
    down.store(1, Ordering::SeqCst);
    api(task("Varnish")).await;
    assert_eq!(kinds(&next_change(&mut received).await), ["Task"]);
    assert_eq!(down.load(Ordering::SeqCst), 0);
    assert!(quiet(&mut received).await, "told once");
    // An alert is pushed to it as well (KPR 0004, 15), until it wants something else only.
    let alert = json!({ "@type": "TaskAlert", "taskId": "t", "alertId": "a" });
    pusher.tell(alice, "TaskAlert", &alert, "high").await.unwrap();
    let pushed = next(&mut received).await;
    assert_eq!(pushed.headers["urgency"], "high");
    assert_eq!(serde_json::from_slice::<Value>(&pushed.body).unwrap(), alert);
    assert!(pushed.headers.get("topic").is_none(), "each alert counts");
    let set =
        api(json!([["PushSubscription/set", { "update": { &id: { "types": ["TaskAlert", "Task"] } } }, "0"]])).await;
    assert!(set[0][1]["updated"].get(&id).is_some(), "{set}");
    api(json!([["PushSubscription/set", { "update": { &id: { "types": ["Task"] } } }, "0"]])).await;
    pusher.tell(alice, "TaskAlert", &alert, "high").await.unwrap();
    assert!(quiet(&mut received).await);
    // For no type at all, it is never woken.
    api(json!([["PushSubscription/set", { "update": { &id: { "types": [] } } }, "0"]])).await;
    api(task("Clean")).await;
    assert!(quiet(&mut received).await);
    stop.cancel();
}

/// A subscription belongs to the login it was made with: no other sees or changes it, and it ends with it (RFC 8620,
/// 7.2). A device that logs in anew has one, not one more.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods)] // an application's login, as the token endpoint leaves it
async fn a_subscription_ends_with_its_login(pool: PgPool) {
    use kernoid_accounts::logged_in::LoggedIn;

    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(EventStore::new(pool.clone()), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let address = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice", "test").await.unwrap();
    let password = "correct horse battery staple";
    identity.set_password(alice, password, "test").await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs, kernoid_mail::Limits::default());
    let pusher = WebPush::new(pool.clone(), main.clone(), Reach { allow_private: true, trust_proxy: false });
    let jmap = kernoid_jmap::Jmap::new(mail, 1_000_000, jiff::SignedDuration::from_hours(24))
        .with_identity(identity.clone())
        .with_pusher(Arc::new(pusher.clone()), true);
    let events = kernoid_store::feed::Feed::default();
    let stop = CancellationToken::new();
    tokio::spawn(events.clone().listen(pool.clone(), stop.clone()));
    let callers = Callers::new(identity.clone(), kernoid_config::Services::default());
    tokio::spawn(pusher.run(events, jmap.clone(), callers, stop.clone()));

    // An application with offline access, whose login outlives every session; its access token is of that login.
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main, "https");
    let project = identity.add_project(tenant, "Mail", "test").await.unwrap();
    let kind = kernoid_passport::application::Kind::Public;
    let redirect = ["https://app.firma.de/callback".to_owned()];
    let (application, _) = oidc.add_application(tenant, project, "App", kind, &redirect, &[], "test").await.unwrap();
    for statement in [
        "INSERT INTO auth_requests (id, instance_id, application_id, redirect_uri, scopes, code_challenge, expires_at)
         VALUES ('login', $1, $2, '', '{}', '', now() + interval '1 hour')",
        "INSERT INTO refresh_tokens
             (token_hash, family, instance_id, application_id, account_id, offline, scopes, checks, expires_at)
         SELECT sha256('refresh'), 'login', $1, $2, id, true, '{}', '{password}', now() + interval '1 day' FROM accounts",
    ] {
        sqlx::query(statement).bind(instance).bind(application).execute(&pool).await.unwrap();
    }

    identity.grant_consent(alice, application, &["offline_access".to_owned()], "test").await.unwrap();

    let client = kernoid_accounts::session::ClientMeta::default();
    let first = identity.create_session(instance, "alice@firma.de", password, None, &client).await.unwrap();
    let second = identity.create_session(instance, "alice@firma.de", password, None, &client).await.unwrap();
    let (app_password, _) = identity.add_app_password(alice, "Mail", "test").await.unwrap();
    let api = |login: &LoggedIn, calls: Value| {
        let caller = kernoid_jmap::Caller {
            account: alice,
            tenant,
            username: "alice@firma.de".into(),
            mail: true,
            calendars: false,
            files: false,
            shared_files: false,
            relay: false,
            tasks_only: false,
            program: None,
            login: Some(login.clone()),
        };
        let jmap = jmap.clone();
        async move {
            let request = json!({ "using": ["urn:ietf:params:jmap:core"], "methodCalls": calls }).to_string();
            jmap.api(&caller, request.as_bytes()).await.unwrap()["methodResponses"][0][1].clone()
        }
    };
    let make = async |login: &LoggedIn, device: &str| {
        let create = json!({ "s": { "deviceClientId": device, "url": format!("http://127.0.0.1:9/{device}") } });
        let made = api(login, json!([["PushSubscription/set", { "create": create }, "0"]])).await;
        made["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_owned()
    };
    let seen = async |login: &LoggedIn| -> Vec<String> {
        let got = api(login, json!([["PushSubscription/get", {}, "0"]])).await;
        got["list"].as_array().unwrap().iter().map(|one| one["id"].as_str().unwrap().to_owned()).collect()
    };
    let hash = |token: &str| kernoid_crypt::secret::lookup_hash(token).to_vec();
    let browser = LoggedIn::Session(first.id);
    let app = LoggedIn::Token { hash: hash("one"), family: Some("login".into()) };
    let program = LoggedIn::AppPassword(app_password);
    let (of_browser, of_app, of_program) =
        (make(&browser, "browser").await, make(&app, "app").await, make(&program, "program").await);
    // Verified, so that the worker looks after them.
    sqlx::query("UPDATE push_subscriptions SET verified = true").execute(&pool).await.unwrap();

    assert_eq!(seen(&browser).await, std::slice::from_ref(&of_browser));
    // The app's next access token is of the same login.
    assert_eq!(
        seen(&LoggedIn::Token { hash: hash("two"), family: Some("login".into()) }).await,
        std::slice::from_ref(&of_app)
    );
    let foreign = api(&program, json!([["PushSubscription/set", { "destroy": [of_app] }, "0"]])).await;
    assert_eq!(foreign["notDestroyed"][&of_app]["type"], "notFound", "{foreign}");
    // The browser logs in again: its subscription moves on to the new session.
    let again = make(&LoggedIn::Session(second.id), "browser").await;
    assert!(seen(&browser).await.is_empty());
    sqlx::query("UPDATE push_subscriptions SET verified = true").execute(&pool).await.unwrap();

    let left = async |expected: &[&String]| {
        let mut ids = Vec::new();
        for _ in 0..100 {
            ids = sqlx::query_scalar::<_, String>("SELECT id::text FROM push_subscriptions ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
            if ids.len() == expected.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(ids.iter().collect::<Vec<_>>(), expected);
    };
    left(&[&of_app, &of_program, &again]).await;
    // The worker is told, and removes what ended.
    identity.terminate_session(instance, &second.token).await.unwrap();
    left(&[&of_app, &of_program]).await;
    oidc.revoke_consent(alice, application, "test").await.unwrap();
    left(&[&of_program]).await;
    identity.remove_app_password(alice, app_password, "test").await.unwrap();
    left(&[]).await;
    stop.cancel();
}
