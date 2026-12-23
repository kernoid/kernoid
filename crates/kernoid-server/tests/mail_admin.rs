// SPDX-License-Identifier: AGPL-3.0-or-later
//! The administration of mail over REST and GraphQL (KPR 0002, 12.3), against PostgreSQL; set `DATABASE_URL` as for
//! the other crates' tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Principal, Role},
};
use kernoid_config::{Blob, Http};
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

/// Alice administers the tenant Firma, Bob is an ordinary account of it.
async fn setup(pool: &PgPool) -> (Router, Uuid, Uuid) {
    let (app, alice, bob, _) = setup_with_store(pool).await;
    (app, alice, bob)
}

/// The same, with the mail store and its tenant – for tests that reach past the API.
async fn setup_with_store(pool: &PgPool) -> (Router, Uuid, Uuid, (kernoid_mail::Mail, BlobStore, Uuid)) {
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let mut accounts = Vec::new();
    for address in ["alice@firma.de", "bob@firma.de"] {
        let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, "test").await.unwrap();
        identity.set_password(account, PASSWORD, "test").await.unwrap();
        accounts.push(account);
    }
    identity
        .grant_role(tenant, Principal::Account(accounts[0]), &Role::parse("tenant_admin").unwrap(), "test")
        .await
        .unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys.clone()).unwrap();
    let oidc = kernoid_passport::Oidc::new(events, main, "https");
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
    let jmap = kernoid_jmap::Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24 * 5));
    let groupware = kernoid_groupware::Groupware::new(mail.clone(), keys);
    let state = AppState::new(pool.clone(), blobs.clone(), identity, oidc)
        .with_jmap(jmap, kernoid_store::feed::Feed::default())
        .with_dav(kernoid_dav::Dav::new(groupware));
    (router(state, Router::new(), &Http::default()), accounts[0], accounts[1], (mail, blobs, tenant))
}

struct Call<'a> {
    app: &'a Router,
    token: String,
}

impl Call<'_> {
    async fn send(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        let request = match body {
            Some(body) => request.header("content-type", "application/json").body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        self.answer(request.unwrap()).await
    }

    async fn answer(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn status(&self, method: &str, path: &str, body: Option<Value>) -> u16 {
        self.send(method, path, body).await.0.as_u16()
    }

    async fn graphql(&self, query: &str) -> Value {
        let (status, body) = self.send("POST", "/graphql", Some(json!({ "query": query }))).await;
        assert_eq!(status, StatusCode::OK);
        body
    }
}

async fn login<'a>(app: &'a Router, address: &str) -> Call<'a> {
    let request = Request::post("/v1/sessions")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from(json!({ "address": address, "password": PASSWORD }).to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let session: Value = serde_json::from_slice(&bytes).unwrap();
    Call { app, token: session["token"].as_str().unwrap().to_owned() }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_is_administered_and_shared(pool: PgPool) {
    let (app, _alice_id, bob_id) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    let bob = login(&app, "bob@firma.de").await;

    // Shared mailboxes are accounts nobody logs in as.
    let shared = json!({ "address": "info@firma.de", "display_name": "Info" });
    assert_eq!(bob.status("POST", "/v1/shared-mailboxes", Some(shared.clone())).await, 403);
    let (status, created) = alice.send("POST", "/v1/shared-mailboxes", Some(shared)).await;
    assert_eq!(status, StatusCode::CREATED);
    let info = created["id"].as_str().unwrap().to_owned();
    let (_, accounts) = alice.send("GET", "/v1/accounts", None).await;
    assert!(
        accounts["items"].as_array().unwrap().iter().any(|a| a["address"] == "info@firma.de" && a["shared"] == true)
    );
    let password = json!({ "password": "a password for nobody at all" });
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{info}/password"), Some(password)).await, 400);

    // Quotas: the tenant's default, then the account's own.
    assert_eq!(alice.status("PUT", "/v1/tenant/mail-quota", Some(json!({ "bytes": 1_000_000 }))).await, 204);
    assert_eq!(alice.send("GET", "/v1/tenant/mail-quota", None).await.1["bytes"], 1_000_000);
    let (_, overview) = alice.send("GET", &format!("/v1/accounts/{info}/mail"), None).await;
    assert_eq!(
        (overview["shared"].as_bool(), overview["quota"].as_u64(), overview["effective_quota"].as_u64()),
        (Some(true), None, Some(1_000_000))
    );
    assert_eq!(overview["mailboxes"].as_array().unwrap().len(), 6);
    assert_eq!(
        alice.status("PUT", &format!("/v1/accounts/{info}/mail/quota"), Some(json!({ "bytes": 5000 }))).await,
        204
    );
    assert_eq!(alice.send("GET", &format!("/v1/accounts/{info}/mail"), None).await.1["effective_quota"], 5000);

    // Importing a message; Sieve scripts.
    let import = Request::post(format!("/v1/accounts/{info}/mail/import"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", alice.token))
        .header("content-type", "message/rfc822")
        .body(Body::from("From: x@remote.example\r\nSubject: Hi\r\n\r\nHello\r\n"))
        .unwrap();
    assert_eq!(alice.answer(import).await.0, StatusCode::CREATED);
    let (_, overview) = alice.send("GET", &format!("/v1/accounts/{info}/mail"), None).await;
    let inbox = overview["mailboxes"].as_array().unwrap().iter().find(|m| m["role"] == "inbox").unwrap().clone();
    assert_eq!(inbox["total_emails"], 1);
    let script = json!({ "content": "require \"fileinto\";\r\nkeep;\r\n", "activate": true });
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{info}/mail/sieve/filter"), Some(script)).await, 204);
    assert_eq!(alice.send("GET", &format!("/v1/accounts/{info}/mail/sieve"), None).await.1["items"][0]["active"], true);
    let bad = json!({ "content": "this is not sieve" });
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{info}/mail/sieve/bad"), Some(bad)).await, 400);
    assert_eq!(
        alice.status("PUT", &format!("/v1/accounts/{info}/mail/sieve-active"), Some(json!({ "name": null }))).await,
        204
    );
    assert_eq!(alice.status("DELETE", &format!("/v1/accounts/{info}/mail/sieve/filter"), None).await, 204);

    // Access: Bob may read and send as info@.
    let grant = json!({ "grantee_kind": "account", "grantee_id": bob_id, "rights": "lrs", "send_as": true });
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{info}/mail/access"), Some(grant)).await, 204);
    let wrong = json!({ "grantee_kind": "account", "grantee_id": bob_id, "rights": "lz" });
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{info}/mail/access"), Some(wrong)).await, 400);
    let (_, grants) = alice.send("GET", &format!("/v1/accounts/{info}/mail/access"), None).await;
    assert_eq!(
        (grants["items"][0]["grantee_name"].as_str(), grants["items"][0]["rights"].as_str()),
        (Some("bob@firma.de"), Some("lrs"))
    );
    let (_, shared) = bob.send("GET", "/v1/account/mail/shared", None).await;
    assert_eq!((shared[0]["address"].as_str(), shared[0]["send_as"].as_bool()), (Some("info@firma.de"), Some(true)));

    // Bob shares his own inbox with Alice, then stops.
    let own = json!({ "grantee": "alice@firma.de", "rights": "lr" });
    assert_eq!(bob.status("PUT", "/v1/account/mail/access", Some(own)).await, 204);
    assert_eq!(bob.send("GET", "/v1/account/mail/access", None).await.1.as_array().unwrap().len(), 1);
    assert_eq!(bob.status("DELETE", "/v1/account/mail/access?grantee=alice%40firma.de", None).await, 204);

    // The queue is the instance's: a tenant administrator does not see it.
    assert_eq!(alice.status("GET", "/v1/instance/mail-queue", None).await, 403);

    // GraphQL: the same.
    let body = alice.graphql(&format!(r#"{{ accountMail(account: "{info}") {{ shared effectiveQuota }} mailAccess(account: "{info}") {{ items {{ granteeName sendAs }} }} }}"#)).await;
    assert_eq!(body["data"]["accountMail"], json!({ "shared": true, "effectiveQuota": 5000 }), "{body}");
    assert_eq!(body["data"]["mailAccess"]["items"][0]["sendAs"], true);
    let body = alice
        .graphql(&format!(
            r#"mutation {{ removeMailAccess(account: "{info}", granteeKind: "account", granteeId: "{bob_id}") }}"#
        ))
        .await;
    assert_eq!(body["data"]["removeMailAccess"], true, "{body}");
    assert_eq!(bob.graphql("{ sharedMail { address } }").await["data"]["sharedMail"], json!([]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn retention_and_mbox(pool: PgPool) {
    let (app, alice_id, _) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    let bob = login(&app, "bob@firma.de").await;

    let retention = json!({ "trash_days": 30, "junk_days": 7 });
    assert_eq!(bob.status("PUT", "/v1/tenant/mail-retention", Some(retention.clone())).await, 403);
    assert_eq!(alice.status("PUT", "/v1/tenant/mail-retention", Some(retention.clone())).await, 204);
    assert_eq!(alice.send("GET", "/v1/tenant/mail-retention", None).await.1, retention);
    assert_eq!(alice.status("PUT", "/v1/tenant/mail-retention", Some(json!({ "trash_days": 0 }))).await, 400);

    // An mbox in, the same out – with the keywords.
    let mbox = "From x@remote.example Sat Oct 24 10:00:00 2026\nStatus: RO\nX-Keywords: work\nFrom: x@remote.example\nSubject: One\n\n>From the start\n\n\
                From y@remote.example Sat Oct 24 11:00:00 2026\nFrom: y@remote.example\nSubject: Two\n\nSecond\n\n";
    let import = Request::post(format!("/v1/accounts/{alice_id}/mail/mailboxes/archive/mbox"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", alice.token))
        .header("content-type", "application/mbox")
        .body(Body::from(mbox))
        .unwrap();
    let (status, done) = alice.answer(import).await;
    assert_eq!((status, done), (StatusCode::OK, json!({ "imported": 2, "failed": 0 })));
    let export = Request::get(format!("/v1/accounts/{alice_id}/mail/mailboxes/archive/mbox"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", alice.token))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(export).await.unwrap();
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/mbox");
    let text = String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(
        text.starts_with("From x@remote.example Sat Oct 24 10:00:00 2026\nStatus: RO\nX-Keywords: work\n"),
        "{text}"
    );
    assert!(
        text.contains("\n>From the start\n")
            && text.contains("\nFrom y@remote.example Sat Oct 24 11:00:00 2026\nStatus: O\n"),
        "{text}"
    );
    assert_eq!(alice.status("GET", &format!("/v1/accounts/{alice_id}/mail/mailboxes/nowhere/mbox"), None).await, 404);

    // GraphQL: the same.
    let body = alice
        .graphql(&format!(
            r#"{{ mailRetention {{ trashDays junkDays }} exportMailbox(account: "{alice_id}", mailbox: "archive") }}"#
        ))
        .await;
    assert_eq!(body["data"]["mailRetention"], json!({ "trashDays": 30, "junkDays": 7 }), "{body}");
    assert!(body["data"]["exportMailbox"].as_str().unwrap().contains("Subject: Two"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_export_whose_first_email_is_lost_is_a_problem(pool: PgPool) {
    let (app, alice_id, _, (mail, blobs, tenant)) = setup_with_store(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    let import = Request::post(format!("/v1/accounts/{alice_id}/mail/mailboxes/archive/mbox"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", alice.token))
        .header("content-type", "application/mbox")
        .body(Body::from("From x@remote.example Sat Oct 24 10:00:00 2026\nSubject: One\n\nLost\n\n"))
        .unwrap();
    assert_eq!(alice.answer(import).await.0, StatusCode::OK);
    let archive =
        mail.mailboxes(alice_id).await.unwrap().into_iter().find(|mailbox| mailbox.name == "Archive").unwrap();
    let entries = mail.mailbox_entries(alice_id, archive.id).await.unwrap();
    blobs.delete(tenant, &format!("mail/{alice_id}/{}", entries[0].email)).await.unwrap();

    // Not a 200 that breaks off empty, but an answer that says so.
    let (status, problem) =
        alice.send("GET", &format!("/v1/accounts/{alice_id}/mail/mailboxes/archive/mbox"), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["detail"], "stored content could not be read");
}

/// What was exported is taken back, however large; and only what may be imported is read at all.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn imports_are_as_large_as_exports(pool: PgPool) {
    let (app, alice_id, _) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    let bob = login(&app, "bob@firma.de").await;
    let (_, collections) = alice.send("GET", &format!("/v1/accounts/{alice_id}/collections"), None).await;
    let of = |kind: &str| {
        let list = collections["items"].as_array().unwrap_or_else(|| panic!("{collections}"));
        list.iter().find(|one| one["kind"] == kind).unwrap()["id"].as_str().unwrap().to_owned()
    };
    let path = |collection: &str, what: &str| format!("/v1/accounts/{alice_id}/collections/{collection}/{what}");
    let post = |who: &Call<'_>, path: &str, body: Body| {
        let request = Request::post(path).header("host", HOST).header("content-type", "text/calendar");
        request.header(header::AUTHORIZATION, format!("Bearer {}", who.token)).body(body).unwrap()
    };
    let calendar = of("calendar");

    // One event with 9 MiB attached, more than an object may have when a program sends it.
    let content = kernoid_codec::base64::STANDARD.encode(vec![7u8; 9 * 1024 * 1024]);
    let file = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:big\r\nDTSTAMP:20270101T000000Z\r\n\
         DTSTART:20270108T100000Z\r\nSUMMARY:Large\r\n\
         ATTACH;FMTTYPE=application/pdf;ENCODING=BASE64;VALUE=BINARY:{content}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let done = json!({ "stored": 1, "refused": [] });
    let (status, answer) = alice.answer(post(&alice, &path(&calendar, "import"), Body::from(file))).await;
    assert_eq!((status, &answer), (StatusCode::OK, &done));
    let export = Request::get(path(&calendar, "export"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", alice.token));
    let response = app.clone().oneshot(export.body(Body::empty()).unwrap()).await.unwrap();
    let exported = response.into_body().collect().await.unwrap().to_bytes();
    assert!(exported.len() > 12 * 1024 * 1024);
    let (status, answer) = alice.answer(post(&alice, &path(&calendar, "import"), Body::from(exported.clone()))).await;
    assert_eq!((status, &answer), (StatusCode::OK, &done));

    // Nothing is read of a body that is not to be imported.
    let unread = || {
        Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<axum::body::Bytes, std::io::Error>>> { panic!("it was read") },
        ))
    };
    assert_eq!(bob.answer(post(&bob, &path(&calendar, "import"), unread())).await.0, StatusCode::FORBIDDEN);
    let nobody = Call { app: &app, token: "nothing".into() };
    assert_eq!(nobody.answer(post(&nobody, &path(&calendar, "import"), unread())).await.0, StatusCode::UNAUTHORIZED);
    let nowhere = path(&Uuid::now_v7().to_string(), "import");
    assert_eq!(alice.answer(post(&alice, &nowhere, unread())).await.0, StatusCode::NOT_FOUND);
    let mbox = |mailbox: &str| format!("/v1/accounts/{alice_id}/mail/mailboxes/{mailbox}/mbox");
    assert_eq!(bob.answer(post(&bob, &mbox("archive"), unread())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(alice.answer(post(&alice, &mbox("nowhere"), unread())).await.0, StatusCode::NOT_FOUND);

    // Too large is too large; and with an idempotency key, whose request is kept in mind, the limit is the other routes'.
    let mut large = post(&alice, &path(&calendar, "import"), Body::empty());
    large.headers_mut().insert(header::CONTENT_LENGTH, (128 * 1024 * 1024 + 1).into());
    assert_eq!(alice.answer(large).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let mut keyed = post(&alice, &path(&calendar, "import"), Body::from(exported));
    keyed.headers_mut().insert("idempotency-key", "one".parse().unwrap());
    let (status, problem) = alice.answer(keyed).await;
    assert_eq!((status, &problem["type"]), (StatusCode::PAYLOAD_TOO_LARGE, &json!("urn:kernoid:problem:too-large")));

    // A mailbox, too – and every other route takes what it did.
    let text = "x".repeat(70);
    let mail = format!(
        "From x@y.example Sat Oct 24 10:00:00 2026\nSubject: Large\n\n{}\n",
        format!("{text}\n").repeat(45_000)
    );
    assert!(mail.len() > 3 * 1024 * 1024);
    let (status, answer) = alice.answer(post(&alice, &mbox("archive"), Body::from(mail.clone()))).await;
    assert_eq!((status, answer), (StatusCode::OK, json!({ "imported": 1, "failed": 0 })));
    let mut group = post(&alice, "/v1/groups", Body::from(mail));
    group.headers_mut().insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    let (status, _) = alice.answer(group).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _) = alice.send("DELETE", &mbox("archive"), None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

/// Whoever manages accounts gets at the mail, calendars and files of those who hold no more than they do, by REST as
/// by GraphQL (KPR 0002, 12).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_stronger_accounts_contents_stay_closed(pool: PgPool) {
    let (app, boss, clerk) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    assert_eq!(alice.status("PUT", &format!("/v1/roles/user_manager/account/{clerk}"), None).await, 204);
    let bob = login(&app, "bob@firma.de").await;
    let collections = async |who: &Call<'_>, account: Uuid| {
        let (_, list) = who.send("GET", &format!("/v1/accounts/{account}/collections"), None).await;
        let of_kind = |one: &&Value| one["kind"] == "calendar";
        list["items"].as_array().unwrap().iter().find(of_kind).unwrap()["id"].as_str().unwrap().to_owned()
    };
    let info = json!({ "address": "info@firma.de", "display_name": "Info" });
    let (_, shared) = bob.send("POST", "/v1/shared-mailboxes", Some(info)).await;
    let shared: Uuid = shared["id"].as_str().unwrap().parse().unwrap();
    let script = json!({ "content": "keep;\r\n" });
    // Something to list, put there by its owner's administrator.
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{boss}/mail/sieve/mine"), Some(script.clone())).await, 204);

    for (owner, open) in [(boss, false), (shared, true), (clerk, true)] {
        let calendar = collections(&alice, owner).await;
        let at = |path: &str| format!("/v1/accounts/{owner}/{path}");
        let to = if owner == clerk { boss } else { clerk };
        let mail = json!({ "grantee_kind": "account", "grantee_id": to, "rights": "lr" });
        let level = json!({ "grantee_kind": "account", "grantee_id": to, "level": "read" });
        let mut answers = vec![
            bob.status("PUT", &at("mail/access"), Some(mail)).await,
            bob.status("PUT", &at(&format!("collections/{calendar}/access")), Some(level)).await,
            bob.status("PUT", &at("mail/sieve/filter"), Some(script.clone())).await,
            bob.status("PUT", &at("mail/sieve-active"), Some(json!({ "name": if open { "filter" } else { "mine" } })))
                .await,
            bob.status("GET", &at("mail/sieve"), None).await,
            bob.status("GET", &at("mail/mailboxes/inbox/mbox"), None).await,
            bob.status("GET", &at(&format!("collections/{calendar}/export")), None).await,
        ];
        for (path, content) in [
            ("mail/import".to_owned(), "message/rfc822"),
            ("mail/mailboxes/inbox/mbox".to_owned(), "application/mbox"),
            (format!("collections/{calendar}/import"), "text/calendar"),
        ] {
            let body = match content {
                "text/calendar" => concat!(
                    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:one@firma.de\r\n",
                    "DTSTAMP:20261024T100000Z\r\nDTSTART:20261024T100000Z\r\nDURATION:PT1H\r\nSUMMARY:One\r\n",
                    "END:VEVENT\r\nEND:VCALENDAR\r\n",
                ),
                "application/mbox" => "From x@remote.example Sat Oct 24 10:00:00 2026\nSubject: One\n\nText\n\n",
                _ => "Subject: Hi\r\n\r\nHello\r\n",
            };
            let request = Request::post(at(&path)).header("host", HOST).header("content-type", content);
            let request = request.header(header::AUTHORIZATION, format!("Bearer {}", bob.token));
            answers.push(bob.answer(request.body(Body::from(body)).unwrap()).await.0.as_u16());
        }
        let as_expected = |status: &u16| if open { (200..300).contains(status) } else { *status == 403 };
        assert!(answers.iter().all(as_expected), "{owner} (open: {open}): {answers:?}");

        let kind = format!(r#"granteeKind: "account", granteeId: "{to}""#);
        for query in [
            format!(r#"mutation {{ setMailAccess(account: "{owner}", {kind}, rights: "lr") }}"#),
            format!(
                r#"mutation {{ setCollectionAccess(account: "{owner}", collection: "{calendar}", {kind}, level: "read") }}"#
            ),
            format!(r#"mutation {{ putSieveScript(account: "{owner}", name: "filter", content: "keep;") }}"#),
            format!(r#"mutation {{ importMail(account: "{owner}", message: "Subject: Hi\r\n\r\nHello\r\n") }}"#),
            format!(r#"{{ sieveScripts(account: "{owner}") {{ items {{ name }} }} }}"#),
            format!(r#"{{ exportMailbox(account: "{owner}", mailbox: "inbox") }}"#),
            format!(r#"{{ exportCollection(account: "{owner}", collection: "{calendar}") }}"#),
        ] {
            let answer = bob.graphql(&query).await;
            assert_eq!(answer["errors"].is_null(), open, "{query}: {answer}");
        }
        // What tells nothing of the contents, and what only ends access, stays with who manages accounts.
        assert_eq!(bob.status("GET", &at("mail"), None).await, 200);
        assert_eq!(bob.status("GET", &at("mail/access"), None).await, 200);
        assert_eq!(bob.status("PUT", &at("mail/sieve-active"), Some(json!({ "name": null }))).await, 204);
    }
}
