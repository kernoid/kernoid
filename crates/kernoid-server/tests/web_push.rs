// SPDX-License-Identifier: AGPL-3.0-or-later
//! Web Push (KPR 0019, 10): a device subscribes over JMAP, a push service of the test receives the verification and,
//! once verified, a StateChange when mail arrives – encrypted for the device and signed with the instance's VAPID key.
//! Set `DATABASE_URL` as for the other tests.

use std::{sync::Arc, time::Duration};

use aws_lc_rs::signature::{self, ECDSA_P256_SHA256_FIXED};
use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode, header},
    routing::post,
};
use http_body_util::BodyExt;
use kernoid_accounts::{Address, DomainName, Identity};
use kernoid_codec::base64::{STANDARD, URL_SAFE_NO_PAD};
use kernoid_config::{Blob, Http};
use kernoid_crypt::ece::EcdhKey;
use kernoid_passport::outbound::Reach;
use kernoid_server::{AppState, router, web_push::WebPush};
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

async fn next(received: &mut mpsc::UnboundedReceiver<Received>) -> Received {
    tokio::time::timeout(Duration::from_secs(10), received.recv()).await.expect("a push").unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_device_is_woken_by_new_mail(pool: PgPool) {
    // The push service: it takes everything, but forgets the URL `/gone`.
    let (deliver, mut received) = mpsc::unbounded_channel();
    let service = Router::new()
        .route(
            "/push/{device}",
            post(move |headers: HeaderMap, body: Bytes| async move {
                deliver.send(Received { headers, body }).unwrap();
                StatusCode::CREATED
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
    let blobs = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main.clone(), "https");
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
    // Private networks allowed: the push service of the test is on the loopback.
    let pusher = WebPush::new(pool.clone(), main, Reach { allow_private: true, trust_proxy: false });
    let jmap = kernoid_jmap::Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24))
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
    tokio::spawn(pusher.run(events.clone(), mail.clone(), stop.clone()));
    let state = AppState::new(pool.clone(), blobs, identity, oidc).with_jmap(jmap, events);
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
