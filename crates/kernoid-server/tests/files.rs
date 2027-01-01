// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files over HTTP (KPR 0005): their administration over REST and GraphQL, JMAP for an account with files, and direct
//! writes; against PostgreSQL – set `DATABASE_URL` as for the other crates' tests.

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
    services::Service,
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

/// Alice administers the tenant Firma, Bob is an ordinary account of it; both have files.
async fn setup(pool: &PgPool) -> (Router, Uuid, Uuid) {
    let (app, alice, bob, _, _) = setup_with_mail(pool).await;
    (app, alice, bob)
}

/// The same, with the mail store and identity – for what the worker does.
async fn setup_with_mail(pool: &PgPool) -> (Router, Uuid, Uuid, kernoid_mail::Mail, Identity) {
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
        identity.grant_service(account, Service::Files, "test").await.unwrap();
        accounts.push(account);
    }
    identity
        .grant_role(tenant, Principal::Account(accounts[0]), &Role::parse("tenant_admin").unwrap(), "test")
        .await
        .unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    let oidc = kernoid_passport::Oidc::new(events, main, "https");
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
    let files = kernoid_files::Files::new(pool.clone(), blobs.clone(), kernoid_files::Limits::default());
    let jmap = kernoid_jmap::Jmap::new(mail.clone(), 1_000_000, jiff::SignedDuration::from_hours(24 * 5))
        .with_files(files)
        .with_identity(identity.clone());
    let state = AppState::new(pool.clone(), blobs, identity.clone(), oidc)
        .with_jmap(jmap, kernoid_store::feed::Feed::default());
    (router(state, Router::new(), &Http::default()), accounts[0], accounts[1], mail, identity)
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
async fn files_are_counted_administered_and_written(pool: PgPool) {
    let (app, _alice_id, bob_id) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    let bob = login(&app, "bob@firma.de").await;

    // Bob makes a file through JMAP: an upload, then a node that takes it.
    let upload = Request::post(format!("/jmap/upload/{bob_id}/"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", bob.token))
        .header("content-type", "text/plain")
        .body(Body::from("hello"))
        .unwrap();
    let (status, uploaded) = bob.answer(upload).await;
    assert_eq!(status, StatusCode::CREATED);
    let request = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode"],
        "methodCalls": [["FileNode/set", { "accountId": bob_id.to_string(), "create": { "f": {
            "@type": "File", "parentId": null, "name": "hello.txt", "blobId": uploaded["blobId"],
        } } }, "c"]],
    });
    let (status, answer) = bob.send("POST", "/jmap/api", Some(request)).await;
    assert_eq!(status, StatusCode::OK);
    let node = answer["methodResponses"][0][1]["created"]["f"]["id"].as_str().unwrap().to_owned();

    // A direct write replaces its content.
    let write = |token: &str, body: &'static str| {
        Request::put(format!("/jmap/files/{bob_id}/{node}"))
            .header("host", HOST)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("content-type", "text/plain; charset=utf-8")
            .body(Body::from(body))
            .unwrap()
    };
    let (status, written) = bob.answer(write(&bob.token, "hello, world")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((written["size"].as_u64(), written["mediaType"].as_str()), (Some(12), Some("text/plain")));
    // Not Alice's to write, administrator or not.
    assert_eq!(alice.answer(write(&alice.token, "mine")).await.0, StatusCode::NOT_FOUND);

    // Quotas: the tenant's default, then the account's own; Bob may not.
    assert_eq!(bob.status("PUT", "/v1/tenant/files-quota", Some(json!({ "bytes": 100 }))).await, 403);
    assert_eq!(alice.status("PUT", "/v1/tenant/files-quota", Some(json!({ "bytes": 1_000_000 }))).await, 204);
    assert_eq!(alice.send("GET", "/v1/tenant/files-quota", None).await.1["bytes"], 1_000_000);
    let (_, overview) = alice.send("GET", &format!("/v1/accounts/{bob_id}/files"), None).await;
    // The first content is kept as a version and counts as well.
    assert_eq!(
        (overview["used_bytes"].as_u64(), overview["quota"].as_u64(), overview["effective_quota"].as_u64()),
        (Some(17), None, Some(1_000_000))
    );
    let quota = Some(json!({ "bytes": 20 }));
    assert_eq!(alice.status("PUT", &format!("/v1/accounts/{bob_id}/files/quota"), quota).await, 204);
    let (status, _) = bob.answer(write(&bob.token, "more than twenty bytes, surely")).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);

    // The same through GraphQL.
    let answer = alice.graphql(&format!("{{ accountFiles(account: \"{bob_id}\") {{ usedBytes quota }} }}")).await;
    assert_eq!(answer["data"]["accountFiles"], json!({ "usedBytes": 17, "quota": 20 }));
    let answer = alice.graphql("mutation { setTenantFilesQuota(bytes: null) }").await;
    assert_eq!(answer["data"]["setTenantFilesQuota"], true);
    assert_eq!(alice.graphql("{ tenantFilesQuota }").await["data"]["tenantFilesQuota"], Value::Null);
    let answer = bob.graphql(&format!("mutation {{ setFilesQuota(account: \"{bob_id}\", bytes: null) }}")).await;
    assert_eq!(answer["errors"][0]["extensions"]["code"], "FORBIDDEN");
}

/// A request with HTTP Basic, as file managers send them.
fn dav(method: &str, path: &str, user: &str, headers: &[(&str, &str)], body: impl Into<Body>) -> Request<Body> {
    let credentials = kernoid_codec::base64::STANDARD.encode(format!("{user}:{PASSWORD}"));
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Basic {credentials}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(body.into()).unwrap()
}

async fn text(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMapCopy, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

type HeaderMapCopy = axum::http::HeaderMap;

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn drives_are_administered_and_reached_over_webdav(pool: PgPool) {
    let (app, alice_id, bob_id) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;

    // Alice, an administrator, makes a drive and gives Bob and herself every right on it.
    let (status, created) = alice.send("POST", "/v1/drives", Some(json!({ "name": "Acme" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let drive = created["id"].as_str().unwrap().to_owned();
    assert_eq!(alice.send("GET", "/v1/drives", None).await.1["items"][0]["name"], "Acme");
    for member in [alice_id, bob_id] {
        let grant = json!({ "grantee_kind": "account", "grantee_id": member.to_string(), "rights": "randws" });
        assert_eq!(alice.status("PUT", &format!("/v1/accounts/{drive}/files/access"), Some(grant)).await, 204);
    }
    assert_eq!(
        alice.send("GET", &format!("/v1/accounts/{drive}/files/access"), None).await.1["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Bob's file manager: the top lists his own store and the drive.
    let (status, _, body) = text(&app, dav("PROPFIND", "/webdav/", "bob@firma.de", &[("depth", "1")], "")).await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert!(body.contains("/webdav/bob@firma.de/") && body.contains("/webdav/Acme/"), "{body}");
    // Well-formed: one XML declaration, at the start – file managers refuse anything else.
    assert!(body.starts_with("<?xml ") && body.matches("<?xml").count() == 1, "{body}");
    assert_eq!(text(&app, dav("OPTIONS", "/webdav/", "bob@firma.de", &[], "")).await.1["dav"], "1, 2");

    // A folder and a file, written and read back, also in part.
    assert_eq!(text(&app, dav("MKCOL", "/webdav/Acme/Board", "bob@firma.de", &[], "")).await.0, StatusCode::CREATED);
    let put =
        dav("PUT", "/webdav/Acme/Board/minutes.txt", "bob@firma.de", &[("content-type", "text/plain")], "hello, board");
    assert_eq!(text(&app, put).await.0, StatusCode::CREATED);
    let (status, headers, body) =
        text(&app, dav("GET", "/webdav/Acme/Board/minutes.txt", "alice@firma.de", &[], "")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "hello, board"));
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
    // Content is never run as a page of the instance's origin.
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap().starts_with("sandbox;"));
    let range = dav("GET", "/webdav/Acme/Board/minutes.txt", "alice@firma.de", &[("range", "bytes=7-")], "");
    let (status, headers, body) = text(&app, range).await;
    assert_eq!((status, body.as_str()), (StatusCode::PARTIAL_CONTENT, "board"));
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 7-11/12");
    let (_, _, listing) =
        text(&app, dav("PROPFIND", "/webdav/Acme/Board/", "alice@firma.de", &[("depth", "1")], "")).await;
    assert!(
        listing.contains("minutes.txt") && listing.contains("<D:getcontentlength>12</D:getcontentlength>"),
        "{listing}"
    );

    // Locks keep the other member out until they go.
    let lockinfo = r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let (status, headers, body) = text(
        &app,
        dav("LOCK", "/webdav/Acme/Board/minutes.txt", "bob@firma.de", &[("timeout", "Second-60")], lockinfo),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = headers["lock-token"].to_str().unwrap().to_owned();
    let blocked = dav("PUT", "/webdav/Acme/Board/minutes.txt", "alice@firma.de", &[], "mine");
    assert_eq!(text(&app, blocked).await.0, StatusCode::LOCKED);
    let condition = format!("({token})");
    let allowed = dav("PUT", "/webdav/Acme/Board/minutes.txt", "bob@firma.de", &[("if", &condition)], "v2");
    assert_eq!(text(&app, allowed).await.0, StatusCode::NO_CONTENT);
    let unlock = dav("UNLOCK", "/webdav/Acme/Board/minutes.txt", "bob@firma.de", &[("lock-token", &token)], "");
    assert_eq!(text(&app, unlock).await.0, StatusCode::NO_CONTENT);

    // Moving, copying, deleting.
    let destination = format!("http://{HOST}/webdav/Acme/minutes.txt");
    let moved = dav("MOVE", "/webdav/Acme/Board/minutes.txt", "alice@firma.de", &[("destination", &destination)], "");
    assert_eq!(text(&app, moved).await.0, StatusCode::CREATED);
    let copy = format!("http://{HOST}/webdav/Acme/Board/copy.txt");
    let copied = dav("COPY", "/webdav/Acme/minutes.txt", "alice@firma.de", &[("destination", &copy)], "");
    assert_eq!(text(&app, copied).await.0, StatusCode::CREATED);
    let (_, _, body) = text(&app, dav("GET", "/webdav/Acme/Board/copy.txt", "bob@firma.de", &[], "")).await;
    assert_eq!(body, "v2");
    assert_eq!(
        text(&app, dav("DELETE", "/webdav/Acme/Board/", "bob@firma.de", &[], "")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        text(&app, dav("GET", "/webdav/Acme/Board/copy.txt", "bob@firma.de", &[], "")).await.0,
        StatusCode::NOT_FOUND
    );

    // Between stores: Bob copies a file of his own into the drive, and moves it back under another name.
    let put = dav("PUT", "/webdav/bob@firma.de/mine.txt", "bob@firma.de", &[("content-type", "text/plain")], "mine");
    assert_eq!(text(&app, put).await.0, StatusCode::CREATED);
    let into_drive = format!("http://{HOST}/webdav/Acme/mine.txt");
    let copied = dav("COPY", "/webdav/bob@firma.de/mine.txt", "bob@firma.de", &[("destination", &into_drive)], "");
    assert_eq!(text(&app, copied).await.0, StatusCode::CREATED);
    assert_eq!(text(&app, dav("GET", "/webdav/Acme/mine.txt", "alice@firma.de", &[], "")).await.2, "mine");
    let back = format!("http://{HOST}/webdav/bob@firma.de/back.txt");
    let moved = dav("MOVE", "/webdav/Acme/mine.txt", "bob@firma.de", &[("destination", &back)], "");
    assert_eq!(text(&app, moved).await.0, StatusCode::CREATED);
    assert_eq!(text(&app, dav("GET", "/webdav/Acme/mine.txt", "bob@firma.de", &[], "")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(text(&app, dav("GET", "/webdav/bob@firma.de/back.txt", "bob@firma.de", &[], "")).await.2, "mine");
    // Alice does not reach Bob's store: she cannot put anything there.
    let to_bob = format!("http://{HOST}/webdav/bob@firma.de/hers.txt");
    let refused = dav("COPY", "/webdav/Acme/minutes.txt", "alice@firma.de", &[("destination", &to_bob)], "");
    assert_eq!(text(&app, refused).await.0, StatusCode::BAD_GATEWAY);
}

#[allow(clippy::disallowed_methods)] // a test's fixture
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn links_open_files_to_anyone_who_has_them(pool: PgPool) {
    let (app, _alice_id, bob_id) = setup(&pool).await;
    let bob = login(&app, "bob@firma.de").await;
    let anyone = Call { app: &app, token: String::new() };
    let using =
        json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode", "https://kernoid.dev/jmap/file-links"]);
    let jmap = |calls: Value| json!({ "using": using, "methodCalls": calls });

    // Bob has a directory with a file, and a file beside it.
    let mut blobs = Vec::new();
    for text in ["shared text", "secret text"] {
        let upload = Request::post(format!("/jmap/upload/{bob_id}/"))
            .header("host", HOST)
            .header(header::AUTHORIZATION, format!("Bearer {}", bob.token))
            .header("content-type", "text/plain")
            .body(Body::from(text))
            .unwrap();
        blobs.push(bob.answer(upload).await.1["blobId"].clone());
    }
    let account = bob_id.to_string();
    let (_, answer) = bob
        .send(
            "POST",
            "/jmap/api",
            Some(jmap(json!([["FileNode/set", { "accountId": account, "create": {
            "d": { "@type": "Directory", "parentId": null, "name": "Shared" },
            "a": { "@type": "File", "parentId": "#d", "name": "a täxt.txt", "blobId": blobs[0] },
            "s": { "@type": "File", "parentId": null, "name": "secret.txt", "blobId": blobs[1] },
        } }, "c"]]))),
        )
        .await;
    let created = &answer["methodResponses"][0][1]["created"];
    let (directory, file, secret) =
        (created["d"]["id"].clone(), created["a"]["id"].clone(), created["s"]["id"].clone());

    // Two links to the directory: one open, one with a password.
    let (_, answer) = bob
        .send(
            "POST",
            "/jmap/api",
            Some(jmap(json!([["FileLink/set", { "accountId": account, "create": {
            "open": { "nodeId": directory },
            "locked": { "nodeId": directory, "password": "a long link password", "expires": "2099-01-01T00:00:00Z" },
            "past": { "nodeId": directory, "expires": "2001-01-01T00:00:00Z" },
        } }, "c"]]))),
        )
        .await;
    let set = &answer["methodResponses"][0][1];
    assert_eq!(set["notCreated"]["past"]["type"], "invalidProperties", "{set}");
    let open = set["created"]["open"]["token"].as_str().unwrap().to_owned();
    let locked = set["created"]["locked"]["token"].as_str().unwrap().to_owned();
    let open_id = set["created"]["open"]["id"].clone();

    // Anyone with the open link sees the directory, lists it, downloads what is in it – nothing else.
    let (status, link) = anyone.send("GET", &format!("/v1/links/{open}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(link["node"]["name"], "Shared");
    let (_, listed) = anyone.send("GET", &format!("/v1/links/{open}/nodes"), None).await;
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["name"], "a täxt.txt");
    let download = |token: &str, node: &Value, access: &str| {
        Request::get(format!("/v1/links/{token}/download/{}?access={access}", node.as_str().unwrap()))
            .header("host", HOST)
            .body(Body::empty())
            .unwrap()
    };
    let (status, headers, body) = text(&app, download(&open, &file, "")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "shared text"));
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or_default().to_owned();
    assert!(header("content-disposition").contains("filename*=UTF-8''a%20t%C3%A4xt.txt"), "{headers:?}");
    assert_eq!(header("x-content-type-options"), "nosniff");
    // A type stored before types were checked is written anew here too.
    for (stored, sent, shown) in [
        ("text/plain;,image/svg+xml", "application/octet-stream", "attachment; "),
        ("image/png, text/html", "application/octet-stream", "attachment; "),
        ("Image/PNG; a=b", "image/png", "inline; "),
    ] {
        for stores in [
            "UPDATE file_contents SET media_type = $1",
            "UPDATE file_nodes SET media_type = $1 WHERE node_type = 'file'",
        ] {
            sqlx::query(stores).bind(stored).execute(&pool).await.unwrap();
        }
        let (status, headers, _) = text(&app, download(&open, &file, "&inline=1")).await;
        assert_eq!((status, headers["content-type"].to_str().unwrap()), (StatusCode::OK, sent));
        assert!(headers["content-disposition"].to_str().unwrap().starts_with(shown), "{stored}: {headers:?}");
    }
    assert_eq!(text(&app, download(&open, &secret, "")).await.0, StatusCode::NOT_FOUND);
    let outside = format!("/v1/links/{open}/nodes?parent={}", secret.as_str().unwrap());
    assert_eq!(anyone.status("GET", &outside, None).await, 404);
    assert_eq!(anyone.status("GET", "/v1/links/not-a-token", None).await, 404);

    // The other needs its password; a wrong one is refused.
    let (status, needs) = anyone.send("GET", &format!("/v1/links/{locked}"), None).await;
    assert_eq!((status, needs["passwordRequired"].clone()), (StatusCode::UNAUTHORIZED, json!(true)));
    let unlock = |password: &str| json!({ "password": password });
    assert_eq!(anyone.status("POST", &format!("/v1/links/{locked}/unlock"), Some(unlock("wrong"))).await, 401);
    let (status, unlocked) =
        anyone.send("POST", &format!("/v1/links/{locked}/unlock"), Some(unlock("a long link password"))).await;
    assert_eq!(status, StatusCode::OK);
    let access = unlocked["access"].as_str().unwrap();
    assert_eq!(anyone.status("GET", &format!("/v1/links/{locked}?access={access}"), None).await, 200);
    assert_eq!(text(&app, download(&locked, &file, access)).await.2, "shared text");
    // The open link has no password to unlock.
    assert_eq!(anyone.status("POST", &format!("/v1/links/{open}/unlock"), Some(unlock("x"))).await, 404);

    // Bob lists his links – without tokens – and removes one; it stops working.
    let (_, answer) =
        bob.send("POST", "/jmap/api", Some(jmap(json!([["FileLink/get", { "accountId": account }, "g"]])))).await;
    let list = answer["methodResponses"][0][1]["list"].as_array().unwrap().clone();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|link| link.get("token").is_none()));
    assert!(list.iter().any(|link| link["hasPassword"] == json!(true) && link["expires"] == "2099-01-01T00:00:00Z"));
    let (_, answer) = bob
        .send(
            "POST",
            "/jmap/api",
            Some(jmap(json!([["FileLink/set", { "accountId": account, "destroy": [open_id] }, "d"]]))),
        )
        .await;
    assert_eq!(answer["methodResponses"][0][1]["destroyed"].as_array().unwrap().len(), 1);
    assert_eq!(anyone.status("GET", &format!("/v1/links/{open}"), None).await, 404);

    // Alice may not make links to Bob's files: she reaches none of them.
    let alice = login(&app, "alice@firma.de").await;
    let (_, answer) = alice
        .send(
            "POST",
            "/jmap/api",
            Some(jmap(json!([["FileLink/set", { "accountId": account, "create": {
            "x": { "nodeId": directory },
        } }, "c"]]))),
        )
        .await;
    assert_eq!(answer["methodResponses"][0][0], "error", "{answer}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn links_let_people_add_files(pool: PgPool) {
    let (app, _alice_id, bob_id, mail, identity) = setup_with_mail(&pool).await;
    let bob = login(&app, "bob@firma.de").await;
    let anyone = Call { app: &app, token: String::new() };
    let using =
        json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode", "https://kernoid.dev/jmap/file-links"]);
    let jmap = |calls: Value| json!({ "using": using, "methodCalls": calls });
    let account = bob_id.to_string();
    let upload = Request::post(format!("/jmap/upload/{bob_id}/"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {}", bob.token))
        .body(Body::from("bob's"))
        .unwrap();
    let blob = bob.answer(upload).await.1["blobId"].clone();
    let (_, answer) = bob
        .send(
            "POST",
            "/jmap/api",
            Some(jmap(json!([["FileNode/set", { "accountId": account, "create": {
            "d": { "@type": "Directory", "parentId": null, "name": "Submissions" },
            "f": { "@type": "File", "parentId": "#d", "name": "rules.txt", "blobId": blob },
        } }, "c"]]))),
        )
        .await;
    let created = &answer["methodResponses"][0][1]["created"];
    let (directory, file) = (created["d"]["id"].clone(), created["f"]["id"].clone());

    // A drop box (adds, does not read), a link that does both, one that reads; adding is for directories, and a link
    // does something.
    let (_, answer) = bob
        .send(
            "POST",
            "/jmap/api",
            Some(jmap(json!([["FileLink/set", { "accountId": account, "create": {
            "drop": { "nodeId": directory, "mayRead": false, "mayAdd": true },
            "both": { "nodeId": directory, "mayAdd": true },
            "read": { "nodeId": directory },
            "file": { "nodeId": file, "mayAdd": true },
            "nothing": { "nodeId": directory, "mayRead": false },
        } }, "c"]]))),
        )
        .await;
    let set = &answer["methodResponses"][0][1];
    assert_eq!(set["notCreated"]["file"]["type"], "invalidProperties", "{set}");
    assert_eq!(set["notCreated"]["nothing"]["type"], "invalidProperties", "{set}");
    let token = |name: &str| set["created"][name]["token"].as_str().unwrap().to_owned();
    let (drop, both, read) = (token("drop"), token("both"), token("read"));

    // The drop box shows its directory's name, not what is in it.
    let (status, link) = anyone.send("GET", &format!("/v1/links/{drop}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (link["node"]["name"].clone(), link["mayRead"].clone(), link["mayAdd"].clone()),
        (json!("Submissions"), json!(false), json!(true))
    );
    assert_eq!(anyone.status("GET", &format!("/v1/links/{drop}/nodes"), None).await, 404);
    let download = format!("/v1/links/{drop}/download/{}", file.as_str().unwrap());
    assert_eq!(anyone.status("GET", &download, None).await, 404);

    // Files go in; a name taken gets a number, nothing is replaced.
    let add = |token: &str, query: &str, content: &'static str| {
        Request::post(format!("/v1/links/{token}/files?{query}"))
            .header("host", HOST)
            .header("content-type", "text/plain")
            .body(Body::from(content))
            .unwrap()
    };
    let (status, added) = anyone.answer(add(&drop, "name=report.txt", "first")).await;
    assert_eq!((status, added["name"].clone()), (StatusCode::CREATED, json!("report.txt")), "{added}");
    let (status, added) = anyone.answer(add(&drop, "name=report.txt", "second")).await;
    assert_eq!((status, added["name"].clone()), (StatusCode::CREATED, json!("report (2).txt")), "{added}");
    let (status, added) = anyone.answer(add(&drop, "name=rules.txt", "not bob's")).await;
    assert_eq!((status, added["name"].clone()), (StatusCode::CREATED, json!("rules (2).txt")), "{added}");
    assert_eq!(anyone.answer(add(&drop, "name=a%2Fb", "x")).await.0, StatusCode::BAD_REQUEST);
    // Not below what it names, not through a link that only reads, not into a file.
    assert_eq!(anyone.answer(add(&read, "name=x.txt", "x")).await.0, StatusCode::FORBIDDEN);
    let into_file = format!("name=x.txt&parent={}", file.as_str().unwrap());
    assert_eq!(anyone.answer(add(&both, &into_file, "x")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(anyone.answer(add(&drop, &into_file, "x")).await.0, StatusCode::NOT_FOUND);

    // The link that reads too shows what came in; Bob's file is as it was.
    let (_, listed) = anyone.send("GET", &format!("/v1/links/{both}/nodes"), None).await;
    let names: Vec<&str> = listed.as_array().unwrap().iter().filter_map(|node| node["name"].as_str()).collect();
    assert_eq!(names, ["report (2).txt", "report.txt", "rules (2).txt", "rules.txt"]);
    let rules = Request::get(format!("/v1/links/{both}/download/{}", file.as_str().unwrap()))
        .header("host", HOST)
        .body(Body::empty())
        .unwrap();
    assert_eq!(text(&app, rules).await.2, "bob's");

    // Bob's links say what they do.
    let (_, answer) =
        bob.send("POST", "/jmap/api", Some(jmap(json!([["FileLink/get", { "accountId": account }, "g"]])))).await;
    let list = answer["methodResponses"][0][1]["list"].as_array().unwrap().clone();
    let mut rights: Vec<(bool, bool)> =
        list.iter().map(|link| (link["mayRead"].as_bool().unwrap(), link["mayAdd"].as_bool().unwrap())).collect();
    rights.sort();
    assert_eq!(rights, [(false, true), (true, false), (true, true)]);

    // The worker tells Bob – who made the links – in one email what came in, once the links are quiet.
    let notify = |quiet| {
        let (identity, mail) = (identity.clone(), mail.clone());
        async move { kernoid_server::file_links::notify_arrivals(&identity, &mail, None, quiet).await.unwrap() }
    };
    assert_eq!(notify(std::time::Duration::from_secs(3600)).await, 0, "not quiet long enough");
    assert_eq!(notify(std::time::Duration::ZERO).await, 1);
    assert_eq!(notify(std::time::Duration::ZERO).await, 0, "told once");
    let inbox = mail.mailboxes(bob_id).await.unwrap().into_iter().find(|mailbox| mailbox.name == "Inbox").unwrap();
    let entries = mail.mailbox_entries(bob_id, inbox.id).await.unwrap();
    let ids: Vec<Uuid> = entries.iter().map(|entry| entry.email).collect();
    let emails = mail.emails(bob_id, &ids).await.unwrap();
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].subject.as_deref(), Some("Files added to \"Submissions\""));
}

/// To share a drive's directories, an administrator sees and makes them – nothing else of what is in it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn directories_of_a_drive_are_made_to_be_shared(pool: PgPool) {
    let (app, alice_id, bob_id) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    let bob = login(&app, "bob@firma.de").await;
    let drive = alice.send("POST", "/v1/drives", Some(json!({ "name": "Acme" }))).await.1;
    let path = format!("/v1/drives/{}/directories", drive["id"].as_str().unwrap());
    let grant = json!({ "grantee_kind": "account", "grantee_id": bob_id.to_string(), "rights": "randws" });
    let access = format!("/v1/accounts/{}/files/access", drive["id"].as_str().unwrap());
    assert_eq!(alice.status("PUT", &access, Some(grant)).await, 204);

    let (status, books) = alice.send("POST", &path, Some(json!({ "name": "Books" }))).await;
    assert_eq!((status.as_u16(), &books["name"], &books["parent"]), (201, &json!("Books"), &Value::Null));
    let books = books["id"].as_str().unwrap().to_owned();
    let (status, year) = alice.send("POST", &path, Some(json!({ "name": "2026", "parent": books }))).await;
    assert_eq!((status.as_u16(), year["parent"].as_str()), (201, Some(books.as_str())));
    let year = year["id"].as_str().unwrap().to_owned();
    // Bob puts a file in, makes a directory and throws one away; and there is a vault.
    for (method, name, to) in [
        ("PUT", "Books/salaries.txt", None),
        ("MKCOL", "Plans", None),
        ("MKCOL", "Old", None),
        ("MKCOL", "Safe", None),
        ("MOVE", "Old", Some("Trash/Old")),
    ] {
        let to = to.map(|to| format!("https://{HOST}/webdav/Acme/{to}"));
        let headers: Vec<(&str, &str)> = to.iter().map(|to| ("destination", to.as_str())).collect();
        let body = if method == "PUT" { "x" } else { "" };
        let request = dav(method, &format!("/webdav/Acme/{name}"), "bob@firma.de", &headers, body);
        assert_eq!(text(&app, request).await.0, StatusCode::CREATED, "{method} {name}");
    }
    sqlx::query!("UPDATE file_nodes SET space_id = '01a19b60-0000-7000-8000-000000000001' WHERE name = 'Safe'")
        .execute(&pool)
        .await
        .unwrap();
    let list = alice.send("GET", &path, None).await.1;
    let names: Vec<&str> = list["items"].as_array().unwrap().iter().map(|one| one["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Books", "2026", "Plans"]);
    assert_eq!(alice.send("GET", &format!("{path}?limit=1"), None).await.1["items"].as_array().unwrap().len(), 1);
    assert_eq!(alice.send("GET", &format!("{path}/{year}"), None).await.1["name"], "2026");

    // A directory made this way is shared as any other, and the share is read alone.
    let grant = json!({ "grantee_kind": "account", "grantee_id": alice_id.to_string(), "rights": "r", "node": year });
    assert_eq!(alice.status("PUT", &access, Some(grant)).await, 204);
    let one = alice.send("GET", &format!("{access}/account/{alice_id}?node={year}"), None).await;
    assert_eq!((one.0.as_u16(), one.1["rights"].as_str()), (200, Some("r")));
    assert_eq!(alice.status("GET", &format!("{access}/account/{alice_id}"), None).await, 404);

    // The audit log names who made it, and which – not how it is called.
    let made = sqlx::query!("SELECT payload, creator FROM events WHERE event_type = 'account.directory_added'");
    let made = made.fetch_all(&pool).await.unwrap();
    assert_eq!(made.len(), 2);
    assert_eq!(made[0].payload, json!({ "node": books }));
    assert!(made[0].creator.contains(&alice_id.to_string()), "{}", made[0].creator);

    // What is refused leaves neither a directory nor an event.
    let safe = sqlx::query_scalar!("SELECT id FROM file_nodes WHERE name = 'Safe'").fetch_one(&pool).await.unwrap();
    let file =
        sqlx::query_scalar!("SELECT id FROM file_nodes WHERE node_type = 'file'").fetch_one(&pool).await.unwrap();
    for (body, status, kind, member) in [
        (json!({ "name": "Books" }), 409, "exists", "#/name"),
        (json!({ "name": "a/b" }), 400, "invalid", "#/name"),
        (json!({ "name": "" }), 400, "invalid", "#/name"),
        (json!({ "name": "New", "parent": safe }), 404, "not-found", "#/parent"),
        (json!({ "name": "New", "parent": file }), 404, "not-found", "#/parent"),
        (json!({ "name": "New", "parent": uuid::Uuid::now_v7() }), 404, "not-found", "#/parent"),
        (json!({ "name": "New", "parent": "nonsense" }), 404, "not-found", "#/parent"),
    ] {
        let (answered, problem) = alice.send("POST", &path, Some(body.clone())).await;
        assert_eq!(answered.as_u16(), status, "{body}: {problem}");
        assert_eq!(problem["type"], format!("urn:kernoid:problem:{kind}"), "{body}");
        assert_eq!(problem["errors"][0]["pointer"], member, "{body}");
    }
    assert_eq!(alice.status("GET", &format!("{path}/{safe}"), None).await, 404);
    let events = sqlx::query_scalar!("SELECT count(*) FROM events WHERE event_type = 'account.directory_added'");
    assert_eq!(events.fetch_one(&pool).await.unwrap(), Some(2));

    // Nobody's own store, and nobody without the permission.
    let own = format!("/v1/drives/{bob_id}/directories");
    assert_eq!(alice.status("GET", &own, None).await, 404);
    assert_eq!(alice.status("POST", &own, Some(json!({ "name": "New" }))).await, 404);
    assert_eq!(bob.status("GET", &path, None).await, 403);
    assert_eq!(bob.status("POST", &path, Some(json!({ "name": "New" }))).await, 403);

    let query = format!(
        "mutation {{ addDriveDirectory(drive: \"{}\", name: \"Minutes\", parent: \"{books}\") {{ name parent }} }}",
        drive["id"].as_str().unwrap()
    );
    assert_eq!(alice.graphql(&query).await["data"]["addDriveDirectory"], json!({ "name": "Minutes", "parent": books }));
    let query = format!("{{ driveDirectories(drive: \"{}\") {{ items {{ name }} }} }}", drive["id"].as_str().unwrap());
    assert_eq!(alice.graphql(&query).await["data"]["driveDirectories"]["items"].as_array().unwrap().len(), 4);
}

/// A hold in the tenant of `account`, as an administrator sets it (KPR 0020, 5.3).
async fn hold(pool: &PgPool, account: Uuid, covers: &str, id: &str) {
    let set = sqlx::query!(
        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, set_by, set_at)
         SELECT gen_random_uuid(), t.instance_id, t.id, $2, $3, 'a dispute', 'test', now()
         FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
        account,
        covers,
        id,
    );
    assert_eq!(set.execute(pool).await.unwrap().rows_affected(), 1);
}

async fn lift(pool: &PgPool) {
    sqlx::query!("UPDATE privacy_holds SET lifted_at = now()").execute(pool).await.unwrap();
}

/// Over WebDAV nothing goes that a hold keeps, by none of the ways that delete (KPR 0020, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_files_over_webdav(pool: PgPool) {
    let (app, _, bob) = setup(&pool).await;
    let own = "/webdav/bob@firma.de";
    for name in ["held", "free"] {
        let put = dav("PUT", &format!("{own}/{name}.txt"), "bob@firma.de", &[("content-type", "text/plain")], name);
        assert_eq!(text(&app, put).await.0, StatusCode::CREATED);
    }
    let node = sqlx::query_scalar!("SELECT id FROM file_nodes WHERE name = 'held.txt'").fetch_one(&pool).await.unwrap();
    hold(&pool, bob, "object", &node.to_string()).await;
    // Another file moved over it leaves it there, with the earlier content, however many versions are kept; into the trash
    // it may go – and not from there.
    let over = format!("http://{HOST}{own}/held.txt");
    let moved = dav("MOVE", &format!("{own}/free.txt"), "bob@firma.de", &[("destination", &over)], "");
    assert_eq!(text(&app, moved).await.0, StatusCode::NO_CONTENT);
    for n in 0..12 {
        let put = dav("PUT", &format!("{own}/again"), "bob@firma.de", &[], format!("{n}"));
        assert_eq!(text(&app, put).await.0, StatusCode::CREATED);
        let moved = dav("MOVE", &format!("{own}/again"), "bob@firma.de", &[("destination", &over)], "");
        assert_eq!(text(&app, moved).await.0, StatusCode::NO_CONTENT);
    }
    let kept = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_contents WHERE node_id = $1"#, node);
    assert_eq!(kept.fetch_one(&pool).await.unwrap(), 14);
    // Moved onto another itself, it goes into the trash with all of them.
    let put = dav("PUT", &format!("{own}/other.txt"), "bob@firma.de", &[], "other");
    assert_eq!(text(&app, put).await.0, StatusCode::CREATED);
    let over = format!("http://{HOST}{own}/other.txt");
    let moved = dav("MOVE", &format!("{own}/held.txt"), "bob@firma.de", &[("destination", &over)], "");
    assert_eq!(text(&app, moved).await.0, StatusCode::NO_CONTENT);
    assert_eq!(text(&app, dav("GET", &format!("{own}/other.txt"), "bob@firma.de", &[], "")).await.2, "11");
    let kept = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_contents WHERE node_id = $1"#, node);
    assert_eq!(kept.fetch_one(&pool).await.unwrap(), 14);
    let gone = async |path: &str| text(&app, dav("DELETE", &format!("{own}/{path}"), "bob@firma.de", &[], "")).await;
    let (status, _, body) = gone("Trash/held.txt").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("a hold is in force") && !body.contains("dispute"), "{body}");
    lift(&pool).await;
    assert_eq!(gone("Trash/held.txt").await.0, StatusCode::NO_CONTENT);
}

const BOB: &str = "/webdav/bob@firma.de";

/// Bob's file manager: a request below his own store.
async fn bobs(app: &Router, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (StatusCode, String) {
    let (status, _, body) =
        text(app, dav(method, &format!("{BOB}/{path}"), "bob@firma.de", headers, body.to_owned())).await;
    (status, body)
}

/// `COPY` or `MOVE` within Bob's store.
async fn bobs_to(app: &Router, method: &str, from: &str, to: &str) -> StatusCode {
    bobs(app, method, from, &[("destination", &format!("http://{HOST}{BOB}/{to}"))], "").await.0
}

/// A drive called `name` on which Alice and Bob have every right.
async fn drive(app: &Router, name: &str, members: &[Uuid]) -> Uuid {
    let alice = login(app, "alice@firma.de").await;
    let drive =
        alice.send("POST", "/v1/drives", Some(json!({ "name": name }))).await.1["id"].as_str().unwrap().to_owned();
    for member in members {
        let grant = json!({ "grantee_kind": "account", "grantee_id": member.to_string(), "rights": "randws" });
        assert_eq!(alice.status("PUT", &format!("/v1/accounts/{drive}/files/access"), Some(grant)).await, 204);
    }
    drive.parse().unwrap()
}

/// RFC 4918, 9.8.5 and 9.9.4: onto itself, onto what holds it, into what it holds – refused, and nothing is lost.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_directory_copied_or_moved_onto_itself_stays(pool: PgPool) {
    let (app, _, _) = setup(&pool).await;
    for directory in ["a", "a/b", "a/b/c"] {
        assert_eq!(bobs(&app, "MKCOL", directory, &[], "").await.0, StatusCode::CREATED);
    }
    assert_eq!(bobs(&app, "PUT", "a/b/c/file.txt", &[], "kept").await.0, StatusCode::CREATED);
    for method in ["COPY", "MOVE"] {
        for (from, to) in [
            ("a/b", "a/b"),
            ("a/b", "a"),
            ("a/b/c", "a"),
            ("a", "a/b"),
            ("a", "a/new"),
            ("a", "a/b/c/new"),
            ("a/b/c/file.txt", "a/b/c/file.txt"),
            ("a/b/c/file.txt", "a/b"),
        ] {
            assert_eq!(bobs_to(&app, method, from, to).await, StatusCode::FORBIDDEN, "{method} {from} {to}");
            assert_eq!(bobs(&app, "GET", "a/b/c/file.txt", &[], "").await.1, "kept", "{method} {from} {to}");
        }
    }
    let nodes = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_nodes WHERE role IS NULL"#);
    assert_eq!(nodes.fetch_one(&pool).await.unwrap(), 4);
    let garbage = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage WHERE due_at <= now()"#);
    assert_eq!(garbage.fetch_one(&pool).await.unwrap(), 0);
    // Beside it, it is a copy – with all it holds, or alone.
    assert_eq!(bobs_to(&app, "COPY", "a/b", "copy").await, StatusCode::CREATED);
    assert_eq!(bobs(&app, "GET", "copy/c/file.txt", &[], "").await.1, "kept");
    let to = format!("http://{HOST}{BOB}/alone");
    let alone = bobs(&app, "COPY", "a/b", &[("destination", &to), ("depth", "0")], "").await.0;
    assert_eq!(alone, StatusCode::CREATED);
    assert_eq!(bobs(&app, "GET", "alone/c/file.txt", &[], "").await.0, StatusCode::NOT_FOUND);
}

/// What a copy or a move cannot do whole it does not begin: what it would replace stays, and nothing is half there.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_copy_that_fails_leaves_what_it_would_replace(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let team = drive(&app, "Team", &[alice, bob]).await;
    for directory in ["big", "old"] {
        assert_eq!(bobs(&app, "MKCOL", directory, &[], "").await.0, StatusCode::CREATED);
    }
    for (file, content) in [("big/1", "12345"), ("big/2", "12345"), ("old/precious", "abc")] {
        assert_eq!(bobs(&app, "PUT", file, &[], content).await.0, StatusCode::CREATED);
    }
    sqlx::query!("UPDATE accounts SET files_quota = 19 WHERE id = $1", bob).execute(&pool).await.unwrap();
    assert_eq!(bobs_to(&app, "COPY", "big", "old").await, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(bobs(&app, "GET", "old/precious", &[], "").await.1, "abc");
    assert_eq!(bobs(&app, "GET", "old/1", &[], "").await.0, StatusCode::NOT_FOUND);
    // What is replaced makes no room: it is in the trash.
    sqlx::query!("UPDATE accounts SET files_quota = 23 WHERE id = $1", bob).execute(&pool).await.unwrap();
    assert_eq!(bobs_to(&app, "COPY", "big", "old").await, StatusCode::NO_CONTENT);
    assert_eq!(bobs(&app, "GET", "old/2", &[], "").await.1, "12345");
    assert_eq!(bobs(&app, "GET", "Trash/old/precious", &[], "").await.1, "abc");
    // Into another store.
    sqlx::query!("UPDATE accounts SET files_quota = 9 WHERE id = $1", team).execute(&pool).await.unwrap();
    let to = format!("http://{HOST}/webdav/Team/big");
    for method in ["COPY", "MOVE"] {
        let refused = bobs(&app, method, "big", &[("destination", &to)], "").await.0;
        assert_eq!(refused, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(bobs(&app, "GET", "big/2", &[], "").await.1, "12345");
    }
    let there = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_nodes WHERE account_id = $1"#, team);
    assert_eq!(there.fetch_one(&pool).await.unwrap(), 1, "the trash alone");
}

/// A file put into a directory while it is moved to another store is in one of the two.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_arrives_during_a_move_is_not_lost(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    drive(&app, "Team", &[alice, bob]).await;
    for round in 0..8_u64 {
        assert_eq!(bobs(&app, "MKCOL", &format!("d{round}"), &[], "").await.0, StatusCode::CREATED);
        for n in 0..6 {
            assert_eq!(bobs(&app, "PUT", &format!("d{round}/{n}"), &[], "x").await.0, StatusCode::CREATED);
        }
        let to = format!("http://{HOST}/webdav/Team/d{round}");
        let (from, late) = (format!("d{round}"), format!("d{round}/late"));
        let headers = [("destination", to.as_str())];
        let moving = bobs(&app, "MOVE", &from, &headers, "");
        let putting = async {
            tokio::time::sleep(std::time::Duration::from_millis(round * 12)).await;
            bobs(&app, "PUT", &late, &[], "late").await
        };
        let (moved, put) = tokio::join!(moving, putting);
        assert_eq!(moved.0, StatusCode::CREATED);
        if put.0 == StatusCode::CREATED {
            let there = dav("GET", &format!("/webdav/Team/{late}"), "bob@firma.de", &[], "");
            let here = bobs(&app, "GET", &late, &[], "").await.0;
            assert!(text(&app, there).await.0 == StatusCode::OK || here == StatusCode::OK, "round {round}");
        }
    }
}

/// A copy is of the times it was: only the move between stores leaves the earlier versions behind.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_copy_keeps_the_times_and_the_flag(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    drive(&app, "Team", &[alice, bob]).await;
    assert_eq!(bobs(&app, "PUT", "old", &[], "x").await.0, StatusCode::CREATED);
    sqlx::query!(
        "UPDATE file_nodes SET created = '2001-01-01Z', modified = '2002-02-02Z', executable = true WHERE name = 'old'"
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(bobs_to(&app, "COPY", "old", "copy").await, StatusCode::CREATED);
    let to = format!("http://{HOST}/webdav/Team/moved");
    assert_eq!(bobs(&app, "MOVE", "old", &[("destination", &to)], "").await.0, StatusCode::CREATED);
    let kept = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM file_nodes WHERE name IN ('copy', 'moved') AND created = '2001-01-01Z'
           AND modified = '2002-02-02Z' AND executable"#
    );
    assert_eq!(kept.fetch_one(&pool).await.unwrap(), 2);
}

/// `If-Match` and `If-None-Match` (RFC 9110, 13.1) and the tags of `If` (RFC 4918, 10.4) are honoured by whatever writes.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn conditions_keep_changes_of_others(pool: PgPool) {
    let (app, _, _) = setup(&pool).await;
    let tag = async |name: &str| {
        let answer = text(&app, dav("GET", &format!("{BOB}/{name}"), "bob@firma.de", &[], "")).await;
        answer.1["etag"].to_str().unwrap().to_owned()
    };
    assert_eq!(bobs(&app, "PUT", "f", &[("if-none-match", "*")], "1").await.0, StatusCode::CREATED);
    let first = tag("f").await;
    assert_eq!(bobs(&app, "PUT", "f", &[("if-match", &first)], "2").await.0, StatusCode::NO_CONTENT);
    let second = tag("f").await;
    let to = format!("http://{HOST}{BOB}/g");
    let (stale, unmatched) = (format!("([{first}])"), format!("(Not [{second}])"));
    for (method, header, value) in [
        ("PUT", "if-none-match", "*"),
        ("PUT", "if-none-match", second.as_str()),
        ("PUT", "if-match", &first),
        ("PUT", "if", &stale),
        ("PUT", "if", &unmatched),
        ("DELETE", "if-match", &first),
        ("DELETE", "if", &stale),
        ("MOVE", "if-match", &first),
        ("COPY", "if-match", &first),
        ("PROPPATCH", "if-match", &first),
    ] {
        let (status, _) = bobs(&app, method, "f", &[(header, value), ("destination", &to)], "3").await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{method} {header}: {value}");
        assert_eq!(bobs(&app, "GET", "f", &[], "").await.1, "2");
    }
    assert_eq!(bobs(&app, "PUT", "new", &[("if-match", "*")], "x").await.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(bobs(&app, "GET", "new", &[], "").await.0, StatusCode::NOT_FOUND);
    let both = format!("\"other\", {second}");
    assert_eq!(bobs(&app, "PUT", "f", &[("if-match", &both)], "3").await.0, StatusCode::NO_CONTENT);
    let third = format!("([{}])", tag("f").await);
    assert_eq!(bobs(&app, "DELETE", "f", &[("if", &third)], "").await.0, StatusCode::NO_CONTENT);
}

/// WebDAV shows no vaults: what holds one is not removed by who cannot know of it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_directory_with_a_vault_is_not_removed_over_webdav(pool: PgPool) {
    let (app, _, _) = setup(&pool).await;
    for directory in ["a", "a/b", "a/b/Safe", "other"] {
        assert_eq!(bobs(&app, "MKCOL", directory, &[], "").await.0, StatusCode::CREATED);
    }
    sqlx::query!("UPDATE file_nodes SET space_id = '01a19b60-0000-7000-8000-000000000001' WHERE name = 'Safe'")
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = bobs(&app, "DELETE", "a", &[], "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("vault"), "{body}");
    for method in ["COPY", "MOVE"] {
        assert_eq!(bobs_to(&app, method, "other", "a/b").await, StatusCode::FORBIDDEN);
    }
    let there = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_nodes WHERE name = 'Safe'"#);
    assert_eq!(there.fetch_one(&pool).await.unwrap(), 1);
    // Moved within the store, it goes along.
    assert_eq!(bobs_to(&app, "MOVE", "a/b", "b").await, StatusCode::CREATED);
    assert_eq!(bobs(&app, "DELETE", "a", &[], "").await.0, StatusCode::NO_CONTENT);
}

/// A lock on a directory keeps its members (RFC 4918, 7.4), a lock names who took it, and only who may write refreshes.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_lock_keeps_the_members_of_a_directory(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let team = drive(&app, "Team", &[alice, bob]).await;
    let info = r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>Alice's laptop</D:owner></D:lockinfo>"#;
    let (at, as_bob) = ("/webdav/Team", "bob@firma.de");
    for directory in ["locked", "free"] {
        assert_eq!(
            text(&app, dav("MKCOL", &format!("{at}/{directory}"), as_bob, &[], "")).await.0,
            StatusCode::CREATED
        );
    }
    for file in ["locked/f", "free/f"] {
        assert_eq!(text(&app, dav("PUT", &format!("{at}/{file}"), as_bob, &[], "x")).await.0, StatusCode::CREATED);
    }
    let lock = dav("LOCK", &format!("{at}/locked"), "alice@firma.de", &[("depth", "0")], info);
    let (status, headers, _) = text(&app, lock).await;
    assert_eq!(status, StatusCode::OK);
    let token = format!("({})", headers["lock-token"].to_str().unwrap());
    let to = |name: &str| format!("http://{HOST}{at}/{name}");
    for (method, path, destination, body) in [
        ("DELETE", "locked/f", None, ""),
        ("PUT", "locked/new", None, "x"),
        ("MKCOL", "locked/new", None, ""),
        ("MOVE", "locked/f", Some("free/new"), ""),
        ("MOVE", "free/f", Some("locked/new"), ""),
        ("COPY", "free/f", Some("locked/new"), ""),
        ("LOCK", "locked/new", None, info),
    ] {
        let destination = destination.map(to);
        let headers: Vec<(&str, &str)> = destination.iter().map(|to| ("destination", to.as_str())).collect();
        let answer = text(&app, dav(method, &format!("{at}/{path}"), as_bob, &headers, body)).await;
        assert_eq!(answer.0, StatusCode::LOCKED, "{method} {path}");
    }
    // A file copied onto a member is saved into it, as PUT does: the members stay.
    let onto = to("locked/f");
    for (method, headers) in [("PUT", vec![]), ("COPY", vec![("destination", onto.as_str())])] {
        let path = if method == "PUT" { "locked/f" } else { "free/f" };
        let answer = text(&app, dav(method, &format!("{at}/{path}"), as_bob, &headers, "x")).await;
        assert_eq!(answer.0, StatusCode::NO_CONTENT, "{method}");
    }
    let shown = text(&app, dav("PROPFIND", &format!("{at}/locked"), as_bob, &[("depth", "0")], "")).await.2;
    assert!(shown.contains("Alice's laptop") || shown.contains("Alice&apos;s laptop"), "{shown}");
    // Its holder does all of it.
    let headers = [("if", token.as_str())];
    let gone = dav("DELETE", &format!("{at}/locked/f"), "alice@firma.de", &headers, "");
    assert_eq!(text(&app, gone).await.0, StatusCode::NO_CONTENT);
    // Another store's path refreshes nothing; and once she may only read, nor does this one.
    let refresh = async |path: &str| text(&app, dav("LOCK", path, "alice@firma.de", &headers, "")).await.0;
    assert_eq!(refresh(&format!("{at}/locked")).await, StatusCode::OK);
    assert_eq!(refresh("/webdav/alice@firma.de/").await, StatusCode::PRECONDITION_FAILED);
    sqlx::query!("UPDATE file_access SET rights = 'r' WHERE owner_id = $1 AND grantee_account = $2", team, alice)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(refresh(&format!("{at}/locked")).await, StatusCode::FORBIDDEN);
}

/// Nothing is stored for who may not write, nor what cannot fit.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn nothing_is_stored_before_it_may_be(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let team = drive(&app, "Team", &[alice, bob]).await;
    let put = async |path: &str, body: &'static str| {
        let headers = [("content-length", &*body.len().to_string())].map(|(name, value)| (name, value.to_owned()));
        let headers: Vec<(&str, &str)> = headers.iter().map(|(name, value)| (*name, value.as_str())).collect();
        text(&app, dav("PUT", path, "bob@firma.de", &headers, body)).await.0
    };
    assert_eq!(put("/webdav/Team/f", "x").await, StatusCode::CREATED);
    sqlx::query!("UPDATE file_access SET rights = 'r' WHERE owner_id = $1 AND grantee_account = $2", team, bob)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!("UPDATE accounts SET files_quota = 3 WHERE id = $1", bob).execute(&pool).await.unwrap();
    assert_eq!(put("/webdav/Team/f", "x").await, StatusCode::FORBIDDEN);
    assert_eq!(put("/webdav/Team/new", "x").await, StatusCode::FORBIDDEN);
    assert_eq!(put(&format!("{BOB}/new"), "four").await, StatusCode::INSUFFICIENT_STORAGE);
    let stored = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage"#);
    assert_eq!(stored.fetch_one(&pool).await.unwrap(), 0);
}

/// Stores of the same name are told apart by something of their own, not by their order.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_store_keeps_its_name_when_another_goes(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let first = drive(&app, "Team", &[alice, bob]).await;
    for _ in 0..2 {
        drive(&app, "Team", &[alice, bob]).await;
    }
    let names = async || {
        let body = text(&app, dav("PROPFIND", "/webdav/", "bob@firma.de", &[("depth", "1")], "")).await.2;
        let mut names: Vec<String> = body
            .split("<D:displayname>")
            .skip(1)
            .map(|rest| rest.split('<').next().unwrap().to_owned())
            .filter(|name| name.starts_with("Team"))
            .collect();
        names.sort();
        names
    };
    let all = names().await;
    assert_eq!(all.len(), 3);
    let path = |name: &str| format!("/webdav/{}", name.replace(' ', "%20"));
    for name in &all {
        let put = dav("PUT", &format!("{}/which", path(name)), "bob@firma.de", &[], name.clone());
        assert_eq!(text(&app, put).await.0, StatusCode::CREATED);
    }
    // One of the three goes: the others keep their names, and no name leads to another store.
    sqlx::query!("DELETE FROM file_access WHERE owner_id = $1 AND grantee_account = $2", first, bob)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(names().await.len(), 2);
    for name in &all {
        let answer = text(&app, dav("GET", &format!("{}/which", path(name)), "bob@firma.de", &[], "")).await;
        assert!(answer.0 == StatusCode::NOT_FOUND || &answer.2 == name, "{name} leads to {}", answer.2);
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn deleting_in_a_share_over_webdav_leaves_it_in_the_trash(pool: PgPool) {
    let (app, _, bob) = setup(&pool).await;
    drive(&app, "Team", &[bob]).await;
    let (status, _, _) = text(&app, dav("PUT", "/webdav/Team/plan.txt", "bob@firma.de", &[], "plan")).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        text(&app, dav("DELETE", "/webdav/Team/plan.txt", "bob@firma.de", &[], "")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(text(&app, dav("GET", "/webdav/Team/plan.txt", "bob@firma.de", &[], "")).await.0, StatusCode::NOT_FOUND);
    // It lies in the drive's trash, and goes for good from there.
    let kept = async || {
        sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM file_nodes n JOIN file_nodes t ON t.id = n.parent_id
               WHERE t.role = 'trash' AND n.name LIKE 'plan%'"#
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(kept().await, 1);
    let name =
        sqlx::query_scalar!("SELECT name FROM file_nodes WHERE name LIKE 'plan%'").fetch_one(&pool).await.unwrap();
    let path = format!("/webdav/Team/Trash/{}", name.replace(' ', "%20"));
    assert_eq!(text(&app, dav("DELETE", &path, "bob@firma.de", &[], "")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(kept().await, 0);
}

/// In one's own store as in a share: into the trash, and for good only from there (KPR 0005, 9).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn deleting_over_webdav_leaves_it_in_ones_own_trash(pool: PgPool) {
    let (app, ..) = setup(&pool).await;
    let used = async || {
        sqlx::query_scalar!(r#"SELECT coalesce(sum(size), 0)::bigint AS "n!" FROM file_contents"#)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    for directory in ["d", "d/e", "empty"] {
        assert_eq!(bobs(&app, "MKCOL", directory, &[], "").await.0, StatusCode::CREATED);
    }
    for (path, body) in [("f", "one"), ("d/e/g", "deep")] {
        assert_eq!(bobs(&app, "PUT", path, &[], body).await.0, StatusCode::CREATED);
    }
    for path in ["f", "d", "empty"] {
        assert_eq!(bobs(&app, "DELETE", path, &[], "").await.0, StatusCode::NO_CONTENT);
        assert_eq!(bobs(&app, "GET", path, &[], "").await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(bobs(&app, "GET", "Trash/f", &[], "").await.1, "one");
    assert_eq!(bobs(&app, "GET", "Trash/d/e/g", &[], "").await.1, "deep");
    // Another of the same name gets a number; what lies there stays, and counts.
    assert_eq!(bobs(&app, "PUT", "f", &[], "two").await.0, StatusCode::CREATED);
    assert_eq!(bobs(&app, "DELETE", "f", &[], "").await.0, StatusCode::NO_CONTENT);
    assert_eq!(bobs(&app, "GET", "Trash/f", &[], "").await.1, "one");
    assert_eq!(bobs(&app, "GET", "Trash/f%20(2)", &[], "").await.1, "two");
    assert_eq!(used().await, 10);
    // It can be taken back, and from the trash it goes for good, at any depth; the trash itself stays.
    assert_eq!(bobs_to(&app, "MOVE", "Trash/f", "f").await, StatusCode::CREATED);
    for path in ["Trash/f%20(2)", "Trash/d/e/g", "Trash/d"] {
        assert_eq!(bobs(&app, "DELETE", path, &[], "").await.0, StatusCode::NO_CONTENT);
    }
    assert_eq!(used().await, 3);
    assert_eq!(bobs(&app, "DELETE", "Trash", &[], "").await.0, StatusCode::FORBIDDEN);
    let mut names = sqlx::query_scalar!("SELECT name FROM file_nodes ORDER BY name").fetch_all(&pool).await.unwrap();
    // The database sorts by its locale.
    names.sort();
    assert_eq!(names, ["Trash", "empty", "f"]);
}

/// A directory that is replaced, or replaces a file, puts what was there into the trash whole; for good only where it lies
/// in the trash already (KPR 0005, 9).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn directories_replaced_over_webdav_are_in_the_trash(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let left =
        async || sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_contents"#).fetch_one(&pool).await.unwrap();
    let put = async |path: &str, body: &str| bobs(&app, "PUT", path, &[], body).await.0;
    let get = async |path: &str| bobs(&app, "GET", path, &[], "").await.1;
    for directory in ["a", "b", "c"] {
        assert_eq!(bobs(&app, "MKCOL", directory, &[], "").await.0, StatusCode::CREATED);
        assert_eq!(put(&format!("{directory}/{directory}"), directory).await, StatusCode::CREATED);
    }
    // The two are not merged.
    assert_eq!(bobs_to(&app, "MOVE", "a", "b").await, StatusCode::NO_CONTENT);
    assert_eq!(bobs(&app, "GET", "b/b", &[], "").await.0, StatusCode::NOT_FOUND);
    assert_eq!((get("b/a").await, get("Trash/b/b").await), ("a".into(), "b".into()));
    // It can be taken back.
    assert_eq!(bobs_to(&app, "MOVE", "Trash/b", "back").await, StatusCode::CREATED);
    assert_eq!(get("back/b").await, "b");
    // A directory over a file, which goes with its versions, and a file over a directory.
    assert_eq!(put("target", "first").await, StatusCode::CREATED);
    assert_eq!(put("target", "second").await, StatusCode::NO_CONTENT);
    let before = left().await;
    assert_eq!(bobs_to(&app, "MOVE", "b", "target").await, StatusCode::NO_CONTENT);
    assert_eq!((get("target/a").await, get("Trash/target").await), ("a".into(), "second".into()));
    assert_eq!(left().await, before, "the earlier version went along");
    assert_eq!(put("file", "file").await, StatusCode::CREATED);
    assert_eq!(bobs_to(&app, "COPY", "file", "c").await, StatusCode::NO_CONTENT);
    assert_eq!((get("c").await, get("Trash/c/c").await), ("file".into(), "c".into()));
    // In the trash it goes for good, a file too.
    let before = left().await;
    assert_eq!(bobs_to(&app, "MOVE", "file", "Trash/target").await, StatusCode::NO_CONTENT);
    assert_eq!((get("Trash/target").await, left().await), ("file".into(), before - 2));
    // From another store, into the trash of the one it lay in.
    let team = drive(&app, "Team", &[alice, bob]).await;
    for path in ["/webdav/Team/plan", "/webdav/bob@firma.de/plan"] {
        assert_eq!(text(&app, dav("MKCOL", path, "bob@firma.de", &[], "")).await.0, StatusCode::CREATED);
        let file = dav("PUT", &format!("{path}/file"), "bob@firma.de", &[], path);
        assert_eq!(text(&app, file).await.0, StatusCode::CREATED);
    }
    let to = format!("http://{HOST}/webdav/Team/plan");
    assert_eq!(bobs(&app, "MOVE", "plan", &[("destination", &to)], "").await.0, StatusCode::NO_CONTENT);
    let kept = text(&app, dav("GET", "/webdav/Team/Trash/plan/file", "bob@firma.de", &[], "")).await.2;
    assert_eq!(kept, "/webdav/Team/plan");
    let trashed = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM file_nodes n JOIN file_nodes t ON t.id = n.parent_id AND t.role = 'trash'
           WHERE n.account_id = $1"#,
        team
    );
    assert_eq!(trashed.fetch_one(&pool).await.unwrap(), 1);
}

/// The contents of the file called `name`, the current one first.
async fn contents_of(pool: &PgPool, account: Uuid, name: &str) -> (Uuid, Vec<i64>) {
    let rows = sqlx::query!(
        "SELECT n.id, c.size FROM file_nodes n JOIN file_contents c ON c.node_id = n.id
         WHERE n.account_id = $1 AND n.name = $2 ORDER BY c.id = n.content_id DESC, c.created_at DESC",
        account,
        name,
    )
    .fetch_all(pool)
    .await
    .unwrap();
    (rows[0].id, rows.iter().map(|row| row.size).collect())
}

async fn link_to(pool: &PgPool, owner: Uuid, node: Uuid) {
    let made = sqlx::query!(
        "INSERT INTO file_links (id, owner_id, node_id, token_hash, created_by, created_at)
         VALUES ($1, $2, $1, $3, 'test', now())",
        node,
        owner,
        node.as_bytes().as_slice(),
    );
    made.execute(pool).await.unwrap();
}

/// A lock holds the place, not what lies there: davfs2 locks a file, moves it, and writes to it at its new place without
/// the lock (RFC 4918, 7.6).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_lock_does_not_move_along(pool: PgPool) {
    let (app, ..) = setup(&pool).await;
    let info = r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let lock = async |path: &str| {
        let lock = dav("LOCK", &format!("/webdav/bob@firma.de/{path}"), "bob@firma.de", &[], info);
        let (status, headers, body) = text(&app, lock).await;
        assert!(status.is_success(), "{status} {body}");
        format!("({})", headers["lock-token"].to_str().unwrap())
    };
    let moved = async |from: &str, to: &str, token: &str| {
        let to = format!("http://{HOST}/webdav/bob@firma.de/{to}");
        bobs(&app, "MOVE", from, &[("destination", &to), ("if", token)], "").await.0
    };
    let token = lock("a").await;
    assert_eq!(bobs_to(&app, "MOVE", "a", "b").await, StatusCode::LOCKED);
    assert_eq!(moved("a", "b", &token).await, StatusCode::CREATED);
    assert!(!bobs(&app, "PROPFIND", "b", &[("depth", "0")], "").await.1.contains("activelock"));
    assert_eq!(bobs(&app, "PUT", "b", &[], "what was meant for it").await.0, StatusCode::NO_CONTENT);
    // Nor do those below a directory; and what is deleted is not locked in the trash.
    assert_eq!(bobs(&app, "MKCOL", "dir", &[], "").await.0, StatusCode::CREATED);
    let token = lock("dir/f").await;
    assert_eq!(moved("dir", "other", &token).await, StatusCode::CREATED);
    assert_eq!(bobs(&app, "PUT", "other/f", &[], "x").await.0, StatusCode::NO_CONTENT);
    let token = lock("b").await;
    assert_eq!(bobs(&app, "DELETE", "b", &[("if", &token)], "").await.0, StatusCode::NO_CONTENT);
    assert_eq!(sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_locks"#).fetch_one(&pool).await.unwrap(), 0);
}

/// A program that saves by moving a new file over the old one saves into the old one, as `PUT` does: that keeps its id,
/// its links and its versions, and nothing is in the trash (KPR 0005, 9).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_file_moved_onto_another_is_a_version_of_it(pool: PgPool) {
    let (app, _, bob) = setup(&pool).await;
    let put = async |path: &str, body: &str| bobs(&app, "PUT", path, &[], body).await.0;
    let used = async || {
        let used = sqlx::query_scalar!("SELECT used_bytes FROM file_accounts WHERE account_id = $1", bob);
        let sum = sqlx::query_scalar!(
            r#"SELECT coalesce(sum(size), 0)::bigint AS "n!" FROM file_contents WHERE account_id = $1"#,
            bob
        );
        let (used, sum) = (used.fetch_one(&pool).await.unwrap(), sum.fetch_one(&pool).await.unwrap());
        assert_eq!(used, sum);
        used
    };
    let trashed = async || {
        let trashed = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM file_nodes WHERE trashed_from IS NOT NULL
                                   OR parent_id IN (SELECT id FROM file_nodes WHERE role = 'trash')"#
        );
        trashed.fetch_one(&pool).await.unwrap()
    };
    assert_eq!(put("report.txt", "1").await, StatusCode::CREATED);
    let (report, _) = contents_of(&pool, bob, "report.txt").await;
    link_to(&pool, bob, report).await;
    // The way of such programs, with an empty file first, and no more versions than PUT leaves.
    for n in 2..=13 {
        for body in [String::new(), "x".repeat(n)] {
            put("save.tmp", &body).await;
        }
        let (temporary, _) = contents_of(&pool, bob, "save.tmp").await;
        let modseq = sqlx::query_scalar!("SELECT modseq FROM file_accounts WHERE account_id = $1", bob);
        let before = modseq.fetch_one(&pool).await.unwrap();
        assert_eq!(bobs_to(&app, "MOVE", "save.tmp", "report.txt").await, StatusCode::NO_CONTENT);
        assert_eq!(bobs(&app, "GET", "save.tmp", &[], "").await.0, StatusCode::NOT_FOUND);
        assert_eq!(bobs(&app, "GET", "report.txt", &[], "").await.1, "x".repeat(n));
        let changes =
            sqlx::query!("SELECT node_id, change FROM file_changes WHERE modseq > $1 ORDER BY change", before);
        let changes: Vec<_> =
            changes.fetch_all(&pool).await.unwrap().into_iter().map(|c| (c.node_id, c.change)).collect();
        assert_eq!(changes, [(temporary, "destroyed".to_owned()), (report, "updated".to_owned())]);
    }
    assert_eq!(contents_of(&pool, bob, "report.txt").await, (report, (3..=13).rev().collect()));
    assert_eq!((trashed().await, used().await), (0, (3..=13).sum()));
    let node = sqlx::query!("SELECT media_type, content_id FROM file_nodes WHERE id = $1", report);
    let node = node.fetch_one(&pool).await.unwrap();
    assert_eq!(node.media_type.as_deref(), Some("text/plain"), "the type of a .tmp says nothing");
    let links = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_links WHERE node_id = $1"#, report);
    assert_eq!(links.fetch_one(&pool).await.unwrap(), 1);

    // A copy does the same to it, and leaves the file copied.
    assert_eq!(put("page.html", "<p>").await, StatusCode::CREATED);
    assert_eq!(bobs_to(&app, "COPY", "page.html", "report.txt").await, StatusCode::NO_CONTENT);
    let (same, sizes) = contents_of(&pool, bob, "report.txt").await;
    assert_eq!((same, &sizes[..2], sizes.len()), (report, [3, 13].as_slice(), 11));
    assert_eq!(bobs(&app, "GET", "page.html", &[], "").await.1, "<p>");
    assert_eq!((trashed().await, used().await), (0, (4..=13).sum::<i64>() + 6));

    // Not enough room for the copy: all is as it was.
    sqlx::query!("UPDATE accounts SET files_quota = $2 WHERE id = $1", bob, used().await).execute(&pool).await.unwrap();
    assert_eq!(bobs_to(&app, "COPY", "page.html", "report.txt").await, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(contents_of(&pool, bob, "report.txt").await, (report, sizes));
    // Moving takes none.
    assert_eq!(bobs_to(&app, "MOVE", "page.html", "report.txt").await, StatusCode::NO_CONTENT);
    used().await;
    // What has malware does not go into another file.
    sqlx::query!("UPDATE accounts SET files_quota = NULL WHERE id = $1", bob).execute(&pool).await.unwrap();
    assert_eq!(put("bad", "bad").await, StatusCode::CREATED);
    sqlx::query!("UPDATE file_contents SET malware = 'Eicar' WHERE size = 3 AND node_id <> $1", report)
        .execute(&pool)
        .await
        .unwrap();
    assert!(bobs_to(&app, "MOVE", "bad", "report.txt").await.is_client_error());
    assert_eq!(bobs(&app, "GET", "report.txt", &[], "").await.1, "<p>");
}

/// What a file moved onto another was besides its content – earlier contents, links – is in the trash, not lost, within a
/// store as from another one.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_file_moved_onto_another_loses_nothing_of_its_own(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let team = drive(&app, "Team", &[alice, bob]).await;
    let as_bob = async |method: &str, path: &str, headers: &[(&str, &str)], body: &'static str| {
        text(&app, dav(method, path, "bob@firma.de", headers, body)).await
    };
    let own = format!("http://{HOST}{BOB}/target");
    let teams = format!("http://{HOST}/webdav/Team/target");
    for (to, target) in [(&own, bob), (&teams, team)] {
        let path = to.strip_prefix(&format!("http://{HOST}")).unwrap();
        assert_eq!(as_bob("PUT", path, &[], "old").await.0, StatusCode::CREATED);
        let (id, _) = contents_of(&pool, target, "target").await;
        for body in ["a", "bb"] {
            as_bob("PUT", &format!("{BOB}/versions"), &[], body).await;
        }
        as_bob("PUT", &format!("{BOB}/linked"), &[], "cccc").await;
        let (versions, _) = contents_of(&pool, bob, "versions").await;
        let (linked, _) = contents_of(&pool, bob, "linked").await;
        link_to(&pool, bob, linked).await;
        for name in ["versions", "linked"] {
            let moved = as_bob("MOVE", &format!("{BOB}/{name}"), &[("destination", to)], "").await;
            assert_eq!(moved.0, StatusCode::NO_CONTENT, "{name}");
            assert_eq!(as_bob("GET", &format!("{BOB}/{name}"), &[], "").await.0, StatusCode::NOT_FOUND);
        }
        assert_eq!(contents_of(&pool, target, "target").await, (id, vec![4, 2, 3]));
        assert_eq!(contents_of(&pool, bob, "versions").await, (versions, vec![2, 1]));
        let links = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_links WHERE node_id = $1"#, linked);
        assert_eq!(links.fetch_one(&pool).await.unwrap(), 1);
        // From the trash onto it, it stays there; then it goes for good.
        let back = as_bob("MOVE", &format!("{BOB}/Trash/versions"), &[("destination", to)], "").await;
        assert_eq!(back.0, StatusCode::NO_CONTENT);
        assert_eq!(contents_of(&pool, target, "target").await, (id, vec![2, 4, 2, 3]));
        for name in ["versions", "linked"] {
            let gone = as_bob("DELETE", &format!("{BOB}/Trash/{name}"), &[], "").await;
            assert_eq!(gone.0, StatusCode::NO_CONTENT, "{name}");
        }
        // One with nothing of its own is gone at once.
        as_bob("PUT", &format!("{BOB}/plain"), &[], "ddddd").await;
        assert_eq!(as_bob("MOVE", &format!("{BOB}/plain"), &[("destination", to)], "").await.0, StatusCode::NO_CONTENT);
        assert_eq!(as_bob("GET", &format!("{BOB}/Trash/plain"), &[], "").await.0, StatusCode::NOT_FOUND);
        assert_eq!(contents_of(&pool, target, "target").await.1, [5, 2, 4, 2, 3]);
    }
}

/// Saving into a file needs the right to write to it, as `PUT` does, and neither to delete it nor to add beside it; its lock
/// holds and stays.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn moving_onto_a_file_needs_the_right_to_write_it(pool: PgPool) {
    let (app, alice, bob) = setup(&pool).await;
    let team = drive(&app, "Team", &[alice, bob]).await;
    let to = format!("http://{HOST}/webdav/Team/target");
    let send = async |user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &'static str| {
        text(&app, dav(method, path, user, headers, body)).await
    };
    let (alices, bobs) = ("alice@firma.de", "bob@firma.de");
    assert_eq!(send(bobs, "PUT", "/webdav/Team/target", &[], "old").await.0, StatusCode::CREATED);
    let (id, _) = contents_of(&pool, team, "target").await;
    let allow = async |rights: &str| {
        let set = sqlx::query!(
            "UPDATE file_access SET rights = $3 WHERE owner_id = $1 AND grantee_account = $2",
            team,
            bob,
            rights
        );
        set.execute(&pool).await.unwrap();
    };
    let mut expected = vec![3];
    for (rights, within, across) in [("rw", false, true), ("rwn", true, true), ("rand", false, false)] {
        allow("randws").await;
        send(bobs, "PUT", "/webdav/Team/new", &[], "1234").await;
        send(bobs, "PUT", &format!("{BOB}/new"), &[], "12345").await;
        allow(rights).await;
        for (from, size, may) in [("/webdav/Team/new".to_owned(), 4, within), (format!("{BOB}/new"), 5, across)] {
            let status = send(bobs, "MOVE", &from, &[("destination", &to)], "").await.0;
            assert_eq!(status, if may { StatusCode::NO_CONTENT } else { StatusCode::FORBIDDEN }, "{rights} {from}");
            if may {
                expected.insert(0, size);
            }
            assert_eq!(contents_of(&pool, team, "target").await, (id, expected.clone()), "{rights} {from}");
        }
    }
    // Alice locks it: Bob does not save into it, and she does, with the lock as it was.
    allow("randws").await;
    let info = r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#;
    let locked = send(alices, "LOCK", "/webdav/Team/target", &[], info).await;
    assert_eq!(locked.0, StatusCode::OK);
    let token = format!("<{to}> ({})", locked.1["lock-token"].to_str().unwrap());
    for from in ["/webdav/Team/new".to_owned(), format!("{BOB}/new")] {
        for method in ["COPY", "MOVE"] {
            assert_eq!(send(bobs, method, &from, &[("destination", &to)], "").await.0, StatusCode::LOCKED, "{from}");
        }
    }
    let headers = [("destination", to.as_str()), ("if", token.as_str())];
    assert_eq!(send(alices, "MOVE", "/webdav/Team/new", &headers, "").await.0, StatusCode::NO_CONTENT);
    assert_eq!(send(bobs, "PUT", "/webdav/Team/target", &[], "x").await.0, StatusCode::LOCKED);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn ranges_that_are_none_get_the_whole(pool: PgPool) {
    let (app, ..) = setup(&pool).await;
    for (name, content) in [("full", "0123456789"), ("empty", "")] {
        assert_eq!(bobs(&app, "PUT", name, &[], content).await.0, StatusCode::CREATED);
    }
    for (name, range, status, body) in [
        ("full", "bytes=2-4", StatusCode::PARTIAL_CONTENT, "234"),
        ("full", "bytes=4-2", StatusCode::OK, "0123456789"),
        ("empty", "bytes=0-", StatusCode::OK, ""),
        ("empty", "bytes=0-5", StatusCode::OK, ""),
    ] {
        let answer = bobs(&app, "GET", name, &[("range", range)], "").await;
        assert_eq!(answer, (status, body.to_owned()), "{name} {range}");
    }
    let beyond = bobs(&app, "GET", "full", &[("range", "bytes=10-")], "").await.0;
    assert_eq!(beyond, StatusCode::RANGE_NOT_SATISFIABLE);
}

/// Whoever manages accounts shares the files of those who hold no more than they do, and the tenant's drives.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_stronger_accounts_files_stay_closed(pool: PgPool) {
    let (app, boss, clerk) = setup(&pool).await;
    let alice = login(&app, "alice@firma.de").await;
    assert_eq!(alice.status("PUT", &format!("/v1/roles/user_manager/account/{clerk}"), None).await, 204);
    let bob = login(&app, "bob@firma.de").await;
    let (_, drive) = bob.send("POST", "/v1/drives", Some(json!({ "name": "Team" }))).await;
    let drive = drive["id"].as_str().unwrap().to_owned();
    for (owner, open) in [(boss.to_string(), false), (drive, true)] {
        let grant = json!({ "grantee_kind": "account", "grantee_id": clerk, "rights": "r" });
        let status = bob.status("PUT", &format!("/v1/accounts/{owner}/files/access"), Some(grant)).await;
        assert_eq!(status, if open { 204 } else { 403 });
        let query = format!(
            r#"mutation {{ setFileAccess(account: "{owner}", granteeKind: "account", granteeId: "{clerk}", rights: "r") }}"#
        );
        let (_, answer) = bob.send("POST", "/graphql", Some(json!({ "query": query }))).await;
        assert_eq!(answer["errors"].is_null(), open, "{answer}");
    }
}

/// RFC 4918, 9.2: what is not kept is not said to be – but for what Windows sets on each file it writes.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn properties_that_are_not_kept_are_refused(pool: PgPool) {
    let (app, _, _) = setup(&pool).await;
    assert_eq!(bobs(&app, "PUT", "f", &[], "1").await.0, StatusCode::CREATED);
    let windows = "<Z:Win32LastModifiedTime>Thu, 05 Nov 2026 10:00:00 GMT</Z:Win32LastModifiedTime>\
                   <Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>";
    let update = |properties: &str| {
        format!(
            r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:" xmlns:X="http://example.com/"><D:set>
               <D:prop>{properties}</D:prop></D:set></D:propertyupdate>"#
        )
    };
    let (status, body) = bobs(&app, "PROPPATCH", "f", &[], &update(windows)).await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert!(body.contains("200 OK") && !body.contains("403"), "{body}");
    for other in ["<X:color>red</X:color>", "<D:displayname>g</D:displayname>"] {
        let (status, body) = bobs(&app, "PROPPATCH", "f", &[], &update(&format!("{other}{windows}"))).await;
        assert_eq!(status, StatusCode::MULTI_STATUS);
        assert!(body.contains("403 Forbidden") && body.contains("424 Failed Dependency"), "{body}");
        assert!(!body.contains("200 OK"), "{body}");
    }
}
