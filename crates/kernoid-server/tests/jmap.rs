// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP over HTTP: logging in, the session, the API, the push stream; set `DATABASE_URL` as for the other crates'
//! tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use kernoid_accounts::{Address, DomainName, Identity};
use kernoid_config::{Blob, Http};
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

/// The same database with connections of the server's own, closed with the test's: sqlx gives the tests of a program 20
/// together, and as each takes up to five here, they would hold some and wait for others, 30 seconds at a time.
async fn connections_of_its_own(of_test: &PgPool) -> PgPool {
    let connect = (*of_test.connect_options()).clone();
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(5).connect_with(connect).await.unwrap();
    let (ends, own) = (of_test.close_event(), pool.clone());
    tokio::spawn(async move {
        ends.await;
        own.close().await;
    });
    pool
}

/// An instance at HOST with the account alice@firma.de; its app password.
async fn app(pool: &PgPool) -> (Router, String) {
    let pool = &connections_of_its_own(pool).await;
    let identity = Identity::new(EventStore::new(pool.clone()));
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    identity.grant_service(alice, kernoid_accounts::services::Service::Files, "test").await.unwrap();
    let (_, app_password) = identity.add_app_password(alice, "Mail", "test").await.unwrap();
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let blobs = BlobStore::from_config(&Blob::Memory, keys.clone()).unwrap();
    let oidc = kernoid_passport::Oidc::new(
        EventStore::new(pool.clone()),
        kernoid_store::MainKeys::new(Key::random().unwrap(), Vec::new()),
        "https",
    );
    let mail = kernoid_mail::Mail::new(pool.clone(), blobs.clone(), kernoid_mail::Limits::default());
    let files = kernoid_files::Files::new(pool.clone(), blobs.clone(), kernoid_files::Limits::default());
    let groupware = kernoid_groupware::Groupware::new(mail.clone(), keys);
    let jmap = kernoid_jmap::Jmap::new(mail, 1_000_000, jiff::SignedDuration::from_hours(24 * 5))
        .with_files(files)
        .with_groupware(groupware.clone())
        .with_identity(Identity::new(EventStore::new(pool.clone())));
    // Changes reach the push streams as in the server: through PostgreSQL's notifications.
    let events = kernoid_store::feed::Feed::default();
    tokio::spawn(events.clone().listen(pool.clone(), tokio_util::sync::CancellationToken::new()));
    // Listening starts in the background: wait until a notification comes through, so that no change is missed.
    let mut heard = events.subscribe();
    let probe = uuid::Uuid::nil();
    loop {
        kernoid_store::feed::publish(&mut pool.acquire().await.unwrap(), probe).await.unwrap();
        if tokio::time::timeout(std::time::Duration::from_millis(200), heard.recv()).await.is_ok() {
            break;
        }
    }
    let state = AppState::new(pool.clone(), blobs, identity, oidc)
        .with_jmap(jmap, events)
        .with_dav(kernoid_dav::Dav::new(groupware));
    (router(state, Router::new(), &Http::default()), app_password)
}

fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", kernoid_codec::base64::STANDARD.encode(format!("{user}:{password}")))
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn get(uri: &str, authorization: Option<&str>) -> Request<Body> {
    let mut request = Request::get(uri).header("host", HOST);
    if let Some(authorization) = authorization {
        request = request.header(header::AUTHORIZATION, authorization);
    }
    request.body(Body::empty()).unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_programs_log_in_and_talk_jmap(pool: PgPool) {
    let (app, app_password) = app(&pool).await;

    let (status, headers, _) = send(&app, get("/.well-known/jmap", None)).await;
    assert_eq!(
        (status, headers.get(header::LOCATION).unwrap().to_str().unwrap()),
        (StatusCode::PERMANENT_REDIRECT, "/jmap/session")
    );

    let (status, headers, _) = send(&app, get("/jmap/session", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap().starts_with("Basic"));
    let (status, _, _) = send(&app, get("/jmap/session", Some(&basic("alice@firma.de", "wrong")))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An app password, or – without a second factor – the password.
    let (status, _, body) = send(&app, get("/jmap/session", Some(&basic("alice@firma.de", &app_password)))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(session["username"], "alice@firma.de");
    assert_eq!(session["apiUrl"], format!("https://{HOST}/jmap/api"));
    let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_owned();

    // A kernoid session works too.
    let login = Request::post("/v1/sessions")
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from(json!({ "address": "alice@firma.de", "password": PASSWORD }).to_string()))
        .unwrap();
    let (_, _, body) = send(&app, login).await;
    let token = serde_json::from_str::<Value>(&body).unwrap()["token"].as_str().unwrap().to_owned();
    let request = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/query", { "accountId": account, "filter": { "role": "inbox" } }, "0"]],
    });
    let api = Request::post("/jmap/api")
        .header("host", HOST)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(request.to_string()))
        .unwrap();
    let (status, _, body) = send(&app, api).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(response["methodResponses"][0][0], "Mailbox/query");
    assert_eq!(response["methodResponses"][0][1]["ids"].as_array().unwrap().len(), 1);

    // Problem details for a broken request.
    let broken = Request::post("/jmap/api")
        .header("host", HOST)
        .header(header::AUTHORIZATION, basic("alice@firma.de", &app_password))
        .body(Body::from("{"))
        .unwrap();
    let (status, _, body) = send(&app, broken).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("urn:ietf:params:jmap:error:notJSON"));

    // Requests of the API do not take what uploads do, and any page may call it.
    let large = Request::post("/jmap/api")
        .header("host", HOST)
        .header("origin", "https://elsewhere.example")
        .header(header::AUTHORIZATION, basic("alice@firma.de", &app_password))
        .header(header::CONTENT_LENGTH, 73 * 1024 * 1024)
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(&app, large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");

    // Upload, then download.
    let upload = Request::post(format!("/jmap/upload/{account}/"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, basic("alice@firma.de", &app_password))
        .header("content-type", "text/plain")
        .body(Body::from("hello"))
        .unwrap();
    let (status, _, body) = send(&app, upload).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let blob = serde_json::from_str::<Value>(&body).unwrap()["blobId"].as_str().unwrap().to_owned();
    let (status, headers, body) = send(
        &app,
        get(&format!("/jmap/download/{account}/{blob}/hello.txt"), Some(&basic("alice@firma.de", &app_password))),
    )
    .await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "hello"));
    assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/plain");
    upload_session(&app, &account, &basic("alice@firma.de", &app_password)).await;
    let args = json!({ "fromAccountId": account, "accountId": account, "blobIds": [blob] });
    let copy = Request::post("/jmap/api")
        .header("host", HOST)
        .header(header::AUTHORIZATION, basic("alice@firma.de", &app_password))
        .body(Body::from(
            json!({ "using": ["urn:ietf:params:jmap:core"], "methodCalls": [["Blob/copy", args, "0"]] }).to_string(),
        ))
        .unwrap();
    let copied: Value = serde_json::from_str(&send(&app, copy).await.2).unwrap();
    assert!(copied["methodResponses"][0][1]["copied"][&blob].is_string(), "{copied}");

    // The push stream: the current state, then it closes as asked.
    let (status, headers, body) = send(
        &app,
        get("/jmap/eventsource?types=*&closeafter=state&ping=0", Some(&basic("alice@firma.de", &app_password))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::CONTENT_TYPE).unwrap().to_str().unwrap().starts_with("text/event-stream"));
    assert!(body.contains("event: state") && body.contains("\"@type\":\"StateChange\""), "{body}");
    assert!(body.contains(&account));
    // Only the types asked for.
    let (_, _, body) = send(
        &app,
        get(
            "/jmap/eventsource?types=FileNode,Calendar&closeafter=state&ping=0",
            Some(&basic("alice@firma.de", &app_password)),
        ),
    )
    .await;
    let data = body.lines().find_map(|line| line.strip_prefix("data: ")).unwrap();
    let change: Value = serde_json::from_str(data).unwrap();
    let kinds: Vec<&String> = change["changed"][&account].as_object().unwrap().keys().collect();
    assert_eq!(kinds, ["Calendar", "FileNode"]);
}

/// JMAP over WebSocket (RFC 8887): a request and its response, then push after WebSocketPushEnable.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn requests_and_push_over_a_websocket(pool: PgPool) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

    let (app, app_password) = app(&pool).await;
    let (_, _, body) = send(&app, get("/jmap/session", Some(&basic("alice@firma.de", &app_password)))).await;
    let session: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(session["capabilities"]["urn:ietf:params:jmap:websocket"]["url"], "wss://login.firma.de/jmap/ws");
    let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_owned();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service = app.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    // With the cookie but from another site: refused.
    let mut foreign = format!("ws://{address}/jmap/ws").into_client_request().unwrap();
    foreign.headers_mut().insert("host", HOST.parse().unwrap());
    foreign.headers_mut().insert("cookie", "__Host-kernoid-session=ks1.nonsense".parse().unwrap());
    foreign.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    foreign.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(foreign).await.is_err());

    let mut request = format!("ws://{address}/jmap/ws").into_client_request().unwrap();
    request.headers_mut().insert("host", HOST.parse().unwrap());
    request.headers_mut().insert("authorization", basic("alice@firma.de", &app_password).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
    let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.headers()["sec-websocket-protocol"], "jmap");

    let call = json!({
        "@type": "Request", "id": "r1",
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", { "accountId": account, "properties": ["name", "role"] }, "a"]],
    });
    socket.send(Message::Text(call.to_string().into())).await.unwrap();
    let answer = read(&mut socket).await;
    assert_eq!((answer["@type"].as_str(), answer["requestId"].as_str()), (Some("Response"), Some("r1")));
    assert_eq!(answer["methodResponses"][0][0], "Mailbox/get");

    socket.send(Message::Text(json!({ "@type": "WebSocketPushEnable" }).to_string().into())).await.unwrap();
    let first = read(&mut socket).await;
    assert_eq!(first["@type"], "StateChange");
    let create = json!({
        "@type": "Request", "id": "r2",
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/set", { "accountId": account, "create": { "n": { "name": "Projects" } } }, "b"]],
    });
    socket.send(Message::Text(create.to_string().into())).await.unwrap();
    // The response and the push come in either order.
    let (a, b) = (read(&mut socket).await, read(&mut socket).await);
    let types: Vec<&str> = [&a, &b].iter().map(|message| message["@type"].as_str().unwrap()).collect();
    assert!(types.contains(&"Response") && types.contains(&"StateChange"), "{a} {b}");
    // Only what moved: the mailboxes did, no email, event or file. Submissions have no journal and go with any mail.
    let change = if a["@type"] == "StateChange" { &a } else { &b };
    assert_eq!(
        change["changed"][&account].as_object().unwrap().keys().collect::<Vec<_>>(),
        ["EmailSubmission", "Mailbox"]
    );

    // Of named types only: another mailbox says nothing, a folder does.
    let enable = json!({ "@type": "WebSocketPushEnable", "dataTypes": ["FileNode"] });
    socket.send(Message::Text(enable.to_string().into())).await.unwrap();
    let first = read(&mut socket).await;
    assert_eq!(first["changed"][&account].as_object().unwrap().keys().collect::<Vec<_>>(), ["FileNode"]);
    let request = |id: &str, using: &str, method: &str, object: Value| {
        let call = json!([[method, { "accountId": account, "create": { "n": object } }, "c"]]);
        let using = json!(["urn:ietf:params:jmap:core", using]);
        json!({ "@type": "Request", "id": id, "using": using, "methodCalls": call }).to_string()
    };
    let mailbox = request("r3", "urn:ietf:params:jmap:mail", "Mailbox/set", json!({ "name": "Later" }));
    socket.send(Message::Text(mailbox.into())).await.unwrap();
    assert_eq!(read(&mut socket).await["requestId"], "r3");
    let folder = json!({ "@type": "Directory", "parentId": null, "name": "Plans" });
    socket
        .send(Message::Text(request("r4", "urn:ietf:params:jmap:filenode", "FileNode/set", folder).into()))
        .await
        .unwrap();
    let one = read(&mut socket).await;
    assert!(one["methodResponses"].is_null() || one["methodResponses"][0][1]["created"]["n"].is_object(), "{one}");
    let both = [one, read(&mut socket).await];
    let change = both.iter().find(|message| message["@type"] == "StateChange").unwrap_or_else(|| panic!("{both:?}"));
    assert_ne!(change["changed"][&account]["FileNode"], first["changed"][&account]["FileNode"]);

    // Not a list of types: said so; switched off: no more.
    let wrong = json!({ "@type": "WebSocketPushEnable", "dataTypes": "FileNode" });
    socket.send(Message::Text(wrong.to_string().into())).await.unwrap();
    assert_eq!(read(&mut socket).await["@type"], "RequestError");
    socket.send(Message::Text(json!({ "@type": "WebSocketPushDisable" }).to_string().into())).await.unwrap();

    socket.send(Message::Text("not json".into())).await.unwrap();
    assert_eq!(read(&mut socket).await["@type"], "RequestError");
}

/// The next event of an event stream, by name and data.
async fn next_event(body: &mut Body) -> (String, Value) {
    let mut text = String::new();
    while !text.contains("\n\n") {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(10), body.frame()).await.expect("an event");
        text.push_str(std::str::from_utf8(&frame.unwrap().unwrap().into_data().unwrap()).unwrap());
    }
    let field = |name: &str| text.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default().to_owned();
    (field("event: "), serde_json::from_str(&field("data: ")).unwrap())
}

/// An alert of a task (KPR 0004, 15) goes to everything its person listens with, a login for tasks alone included, as far
/// as it is wanted – and to nobody else.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_alert_of_a_task_is_told_to_who_listens(pool: PgPool) {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

    let (app, app_password) = app(&pool).await;
    let (tasks, _) = access_token(&pool, "tasks", &["openid", "urn:kernoid:data:tasks"]).await;
    let (_, _, body) = send(&app, get("/jmap/session", Some(&tasks))).await;
    let session: Value = serde_json::from_str(&body).unwrap();
    let account: uuid::Uuid = session["primaryAccounts"][kernoid_jmap::TASKS].as_str().unwrap().parse().unwrap();
    let listen = async |types: &str| {
        let request = get(&format!("/jmap/eventsource?types={types}&closeafter=no&ping=0"), Some(&tasks));
        let mut body = app.clone().oneshot(request).await.unwrap().into_body();
        assert_eq!(next_event(&mut body).await.0, "state");
        body
    };
    let (mut all, mut alerts, mut others) = (listen("*").await, listen("TaskAlert").await, listen("Task").await);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = format!("ws://{}/jmap/ws", listener.local_addr().unwrap()).into_client_request().unwrap();
    let service = app.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    request.headers_mut().insert("host", HOST.parse().unwrap());
    request.headers_mut().insert("authorization", basic("alice@firma.de", &app_password).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let enable = json!({ "@type": "WebSocketPushEnable", "dataTypes": ["TaskAlert"] });
    socket.send(Message::Text(enable.to_string().into())).await.unwrap();
    assert_eq!(read(&mut socket).await["@type"], "StateChange");

    let alert = |id: &str| json!({ "@type": "TaskAlert", "accountId": account, "taskId": "t", "alertId": id });
    let mut connection = pool.acquire().await.unwrap();
    let nobody = uuid::Uuid::now_v7();
    assert!(kernoid_store::feed::tell(&mut connection, nobody, &alert("not hers")).await.unwrap());
    assert!(kernoid_store::feed::tell(&mut connection, account, &alert("a")).await.unwrap());
    assert!(!kernoid_store::feed::tell(&mut connection, account, &alert(&"x".repeat(8000))).await.unwrap());
    for body in [&mut all, &mut alerts] {
        assert_eq!(next_event(body).await, ("taskAlert".to_owned(), alert("a")));
    }
    assert_eq!(read(&mut socket).await, alert("a"));
    let quiet = tokio::time::timeout(std::time::Duration::from_millis(500), others.frame()).await;
    assert!(quiet.is_err(), "it asked for tasks alone");
}

async fn read<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>) -> Value
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::StreamExt;
    loop {
        let message = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next()).await.unwrap();
        if let tokio_tungstenite::tungstenite::Message::Text(text) = message.unwrap().unwrap() {
            return serde_json::from_str(text.as_str()).unwrap();
        }
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_email_is_viewed_as_laid_out_in_a_sandbox(pool: PgPool) {
    let (app, app_password) = app(&pool).await;
    let auth = basic("alice@firma.de", &app_password);
    let (_, _, body) = send(&app, get("/jmap/session", Some(&auth))).await;
    let account = serde_json::from_str::<Value>(&body).unwrap()["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        .as_str()
        .unwrap()
        .to_owned();
    let raw = "From: news@example.org\r\nTo: alice@firma.de\r\nSubject: News\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
        <style>p{color:red}</style><link rel=preconnect href=https://x.example><p>Hi <img src=\"cid:logo@x\"></p><script>alert(1)</script>\r\n\
        --b\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--b--\r\n";
    let upload = Request::post(format!("/jmap/upload/{account}/"))
        .header("host", HOST)
        .header(header::AUTHORIZATION, &auth)
        .header("content-type", "message/rfc822")
        .body(Body::from(raw))
        .unwrap();
    let (_, _, body) = send(&app, upload).await;
    let blob = serde_json::from_str::<Value>(&body).unwrap()["blobId"].as_str().unwrap().to_owned();
    let using = json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]);
    let query = json!({ "using": using,
        "methodCalls": [["Mailbox/query", { "accountId": account, "filter": { "role": "inbox" } }, "m"]] });
    let api = |body: Value| {
        Request::post("/jmap/api")
            .header("host", HOST)
            .header(header::AUTHORIZATION, &auth)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (_, _, body) = send(&app, api(query)).await;
    let inbox = serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1]["ids"][0].clone();
    let import = json!({ "using": using, "methodCalls": [["Email/import", { "accountId": account,
        "emails": { "e": { "blobId": blob, "mailboxIds": { inbox.as_str().unwrap(): true } } } }, "i"]] });
    let (_, _, body) = send(&app, api(import)).await;
    let imported: Value = serde_json::from_str(&body).unwrap();
    let email =
        imported["methodResponses"][0][1]["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{body}")).to_owned();
    let get_email = json!({ "using": using, "methodCalls": [["Email/get", { "accountId": account, "ids": [email],
        "properties": ["htmlBody"] }, "g"]] });
    let (_, _, body) = send(&app, api(get_email)).await;
    let part =
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1]["list"][0]["htmlBody"][0]["blobId"]
            .as_str()
            .unwrap()
            .to_owned();

    let (status, headers, page) = send(&app, get(&format!("/jmap/view/{account}/{part}"), Some(&auth))).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    for directive in
        ["sandbox allow-popups", "default-src 'none'", "img-src data:", "form-action 'none'", "frame-ancestors 'self'"]
    {
        assert!(policy.contains(directive), "{directive} in {policy}");
    }
    assert!(!policy.contains("allow-scripts") && !policy.contains("allow-same-origin"), "{policy}");
    assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        page.contains("<style>p{color:red}</style>") && page.contains("src=\"data:image/png;base64,iVBORw0KGgo=\""),
        "{page}"
    );
    // Of what leads elsewhere by itself, nothing is in the page.
    assert!(!page.contains("x.example") && !page.contains("<script"), "{page}");

    // Only a reader of the email; only an HTML part.
    let (status, _, _) = send(&app, get(&format!("/jmap/view/{account}/{part}"), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let image = part.rsplit_once('-').map(|(email, _)| format!("{email}-2")).unwrap();
    let (status, _, _) = send(&app, get(&format!("/jmap/view/{account}/{image}"), Some(&auth))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // By the address of its download a page is saved, not shown, whatever is asked; an image is shown.
    for (blob, query, shown) in [
        (&part, "", "attachment"),
        (&part, "?inline=1", "attachment; "),
        (&part, "?inline=1&accept=Text/HTML;%20charset=utf-8", "attachment; "),
        (&part, "?inline=1&accept=image/svg%2Bxml", "attachment; "),
        (&part, "?inline=1&accept=application/xhtml%2Bxml", "attachment; "),
        (&image, "?inline=1&accept=image/png", "inline; "),
        (&image, "?accept=image/png", "attachment; "),
    ] {
        let (status, headers, _) =
            send(&app, get(&format!("/jmap/download/{account}/{blob}/x{query}"), Some(&auth))).await;
        assert_eq!(status, StatusCode::OK);
        let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
        assert!(disposition.starts_with(shown), "{query}: {disposition}");
    }

    // The type is read strictly and written anew, also where it comes with the question.
    for (asked, sent, shown) in [
        ("image/png,%20text/html", "application/octet-stream", false),
        ("image/png;%20a=b,%20text/html", "application/octet-stream", false),
        ("text/plain;%20charset=utf-8,%20text/html", "application/octet-stream", false),
        ("text/plain;,image/svg%2Bxml", "application/octet-stream", false),
        ("application/pdf,text/html", "application/octet-stream", false),
        ("text/plain;%20charset=UTF-8;%20a=b", "text/plain; charset=utf-8", true),
        ("application/pdf;%20a=b", "application/pdf", true),
        ("audio/mpegurl", "audio/mpegurl", false),
    ] {
        let uri = format!("/jmap/download/{account}/{image}/x?inline=1&accept={asked}");
        let (status, headers, _) = send(&app, get(&uri, Some(&auth))).await;
        assert_eq!((status, headers[header::CONTENT_TYPE].to_str().unwrap()), (StatusCode::OK, sent), "{asked}");
        let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
        assert!(disposition.starts_with(if shown { "inline; " } else { "attachment; " }), "{asked}: {disposition}");
        // Only a PDF is without the sandbox.
        let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert_eq!(policy.contains("sandbox"), sent != "application/pdf", "{asked}: {policy}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_session_shows_only_the_services_of_the_tenant(pool: PgPool) {
    let (app, app_password) = app(&pool).await;
    let identity = Identity::new(EventStore::new(pool.clone()));
    let info = identity.account_by_address(&Address::parse("alice@firma.de").unwrap()).await.unwrap().unwrap();
    let (alice, tenant) = (info.id, info.tenant);
    identity.grant_service(alice, kernoid_accounts::services::Service::Files, "test").await.unwrap();
    let auth = basic("alice@firma.de", &app_password);
    let capabilities = |body: &str| -> Vec<String> {
        let session: Value = serde_json::from_str(body).unwrap();
        session["capabilities"].as_object().unwrap().keys().cloned().collect()
    };

    let (status, _, body) = send(&app, get("/jmap/session", Some(&auth))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let all = capabilities(&body);
    assert!(
        all.iter().any(|c| c == kernoid_jmap::CALENDARS) && all.iter().any(|c| c == kernoid_jmap::FILENODE),
        "{all:?}"
    );

    // Without files and calendars for the tenant: mail only, and no CalDAV.
    identity.switch_tenant_service(tenant, "files", false, "test").await.unwrap();
    identity.switch_tenant_service(tenant, "calendars", false, "test").await.unwrap();
    let (status, _, body) = send(&app, get("/jmap/session", Some(&auth))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let some = capabilities(&body);
    assert!(some.iter().any(|c| c == "urn:ietf:params:jmap:mail"));
    assert!(!some.iter().any(|c| c == kernoid_jmap::CALENDARS || c == kernoid_jmap::FILENODE), "{some:?}");
    let (status, _, _) = send(&app, get("/dav/cal/", Some(&auth))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Without mail too, the app password of a mail program finds nothing.
    identity.switch_tenant_service(tenant, "mail", false, "test").await.unwrap();
    let (status, _, _) = send(&app, get("/jmap/session", Some(&auth))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// An access token of Alice's for an application of a project, with these scopes; the project's id with it.
#[allow(clippy::disallowed_methods)] // a test's fixture
async fn access_token(pool: &PgPool, name: &str, scopes: &[&str]) -> (String, String) {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let main = kernoid_store::MainKeys::new(Key::random().unwrap(), Vec::new());
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main, "https");
    let (account, tenant, instance): (uuid::Uuid, uuid::Uuid, uuid::Uuid) =
        sqlx::query_as("SELECT a.id, t.id, t.instance_id FROM accounts a JOIN tenants t ON t.id = a.tenant_id")
            .fetch_one(pool)
            .await
            .unwrap();
    let project = identity.add_project(tenant, name, "test").await.unwrap();
    let kind = kernoid_passport::application::Kind::Public;
    let redirect = ["https://app.firma.de/callback".to_owned()];
    let (application, _) = oidc.add_application(tenant, project, name, kind, &redirect, &[], "test").await.unwrap();
    let token = format!("test-token-{name}");
    let family = format!("test-login-{name}");
    sqlx::query(
        "INSERT INTO auth_requests (id, instance_id, application_id, redirect_uri, scopes, code_challenge, expires_at)
         VALUES ($1, $2, $3, '', '{}', '', now() + interval '1 hour')",
    )
    .bind(&family)
    .bind(instance)
    .bind(application)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_tokens
             (token_hash, instance_id, application_id, account_id, auth_request_id, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now() + interval '1 hour')",
    )
    .bind(&kernoid_crypt::secret::lookup_hash(&token)[..])
    .bind(instance)
    .bind(application)
    .bind(account)
    .bind(&family)
    .bind(scopes.iter().map(|scope| (*scope).to_owned()).collect::<Vec<_>>())
    .execute(pool)
    .await
    .unwrap();
    (format!("Bearer {token}"), project.to_string())
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_token_for_tasks_reaches_tasks_and_nothing_else(pool: PgPool) {
    let (app, _) = app(&pool).await;
    let (tasks, project) = access_token(&pool, "tasks", &["openid", "urn:kernoid:data:tasks"]).await;
    let (wide, _) = access_token(&pool, "wide", &["urn:kernoid:data:tasks", "urn:kernoid:data"]).await;
    let (none, _) = access_token(&pool, "none", &["openid"]).await;

    let (status, _, body) = send(&app, get("/jmap/session", Some(&tasks))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session: Value = serde_json::from_str(&body).unwrap();
    let account = session["primaryAccounts"][kernoid_jmap::TASKS].as_str().unwrap().to_owned();
    let mut names: Vec<&String> = session["capabilities"].as_object().unwrap().keys().collect();
    names.retain(|name| {
        ![
            kernoid_jmap::TASKS,
            kernoid_jmap::TASKS_PARSE,
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:blob",
            kernoid_jmap::UPLOAD_SESSIONS,
            "urn:ietf:params:jmap:principals",
            "urn:ietf:params:jmap:websocket",
        ]
        .contains(&name.as_str())
    });
    assert!(names.is_empty(), "{names:?}");

    let api = |authorization: &str, call: Value| {
        let using = json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", kernoid_jmap::TASKS]);
        Request::post("/jmap/api")
            .header("host", HOST)
            .header(header::AUTHORIZATION, authorization)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "using": using, "methodCalls": [call] }).to_string()))
            .unwrap()
    };
    // The program's own entry carries the id of its project.
    let entry = json!({ &project: { "id": "42" } });
    let create = json!(["Task/set", { "accountId": account, "create": { "t": { "title": "Paint", "kernoid:external": entry } } }, "0"]);
    let (_, _, body) = send(&app, api(&tasks, create)).await;
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert!(answer["methodResponses"][0][1]["created"]["t"]["id"].is_string(), "{body}");
    let mailboxes = json!(["Mailbox/get", { "accountId": account }, "0"]);
    let (_, _, body) = send(&app, api(&tasks, mailboxes.clone())).await;
    assert!(body.contains("accountNotSupportedByMethod"), "{body}");
    // The wider scope counts.
    let (_, _, body) = send(&app, api(&wide, mailboxes)).await;
    assert!(body.contains("Mailbox/get") && body.contains("Inbox"), "{body}");

    let (_, headers, body) = send(&app, get("/jmap/eventsource?types=*&closeafter=state&ping=0", Some(&tasks))).await;
    assert!(headers[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/event-stream"));
    assert!(body.contains("\"Task\"") && !body.contains("Email") && !body.contains("CalendarEvent"), "{body}");

    // Everything that is not JMAP refuses it, and takes the wide one.
    let request = |method: &str, uri: &str, authorization: &str| {
        let mut request = Request::builder().method(method).uri(uri).header("host", HOST);
        request = request.header(header::AUTHORIZATION, authorization).header("content-type", "application/json");
        request.body(Body::from(if method == "PATCH" { "{\"display_name\":\"X\"}" } else { "" })).unwrap()
    };
    let node = uuid::Uuid::now_v7();
    for (method, uri) in [
        ("PROPFIND", "/dav/".to_owned()),
        ("PROPFIND", "/webdav/".to_owned()),
        ("PUT", "/webdav/x.txt".to_owned()),
        ("GET", format!("/jmap/view/{account}/m-{node}")),
        ("PATCH", "/v1/account".to_owned()),
        ("GET", "/v1/account/language".to_owned()),
    ] {
        let (status, _, body) = send(&app, request(method, &uri, &tasks)).await;
        assert!([StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED].contains(&status), "{method} {uri}: {status} {body}");
        let (status, _, body) = send(&app, request(method, &uri, &wide)).await;
        assert!(
            ![StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED].contains(&status),
            "{method} {uri}: {status} {body}"
        );
    }
    let (status, _, _) = send(&app, get("/jmap/session", Some(&none))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn collections_say_what_they_take(pool: PgPool) {
    let (app, _) = app(&pool).await;
    let post = |uri: &str, token: &str, body: Value| {
        let mut request = Request::post(uri).header("host", HOST).header("content-type", "application/json");
        if !token.is_empty() {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        request.body(Body::from(body.to_string())).unwrap()
    };
    let (_, _, body) =
        send(&app, post("/v1/sessions", "", json!({ "address": "alice@firma.de", "password": PASSWORD }))).await;
    let token = serde_json::from_str::<Value>(&body).unwrap()["token"].as_str().unwrap().to_owned();
    let (_, _, body) = send(&app, get("/v1/account/collections", Some(&format!("Bearer {token}")))).await;
    let list: Value = serde_json::from_str(&body).unwrap();
    let find = |name: &str| list.as_array().unwrap().iter().find(|one| one["name"] == name).unwrap().clone();
    assert_eq!(find("Calendar")["components"], json!(["VEVENT"]), "{body}");
    assert_eq!((&find("Tasks")["components"], &find("Tasks")["is_default_tasks"]), (&json!(["VTODO"]), &json!(true)));
    let query = json!({ "query": "{ myCollections { name components isDefaultTasks } }" });
    let (_, _, body) = send(&app, post("/graphql", &token, query)).await;
    assert!(body.contains(r#"{"name":"Tasks","components":["VTODO"],"isDefaultTasks":true}"#), "{body}");
}

/// The way of an app whose people come with any address (docs, `connect-your-app`): the tenant gives calendars to
/// everybody, somebody registers with a foreign address, logs in to the app with OpenID Connect for the tasks alone,
/// makes a list and a task – and sees both over CalDAV with an app password.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn whoever_registers_with_a_foreign_address_has_tasks(pool: PgPool) {
    use kernoid_accounts::{
        registration::NewRegistration,
        services::{Assign, Service, ServicePolicy},
    };
    use sha2::Digest;
    const EMAIL: &str = "erika@elsewhere.example";
    const CALLBACK: &str = "https://app.firma.de/callback";
    let (app, _) = app(&pool).await;
    let identity = Identity::new(EventStore::new(pool.clone()));
    let info = identity.account_by_address(&Address::parse("alice@firma.de").unwrap()).await.unwrap().unwrap();
    let (tenant, instance) = (info.tenant, identity.tenant_instance(info.tenant).await.unwrap());
    let rule = ServicePolicy { assign: Assign::All, approval: false };
    identity.set_service_policy(tenant, Service::Calendars, rule, "test").await.unwrap();
    identity.set_registration(tenant, true, &[], "test").await.unwrap();
    identity.set_registration_tenant(instance, Some(tenant), "test").await.unwrap();
    let project = identity.add_project(tenant, "Lists", "test").await.unwrap();
    let main = kernoid_store::MainKeys::new(Key::random().unwrap(), Vec::new());
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main, "https");
    let kind = kernoid_passport::application::Kind::Public;
    let (client, _) =
        oidc.add_application(tenant, project, "Lists", kind, &[CALLBACK.into()], &[], "test").await.unwrap();

    let request = |method: &str, uri: &str, authorization: &str, content: &str, body: String| {
        let request = Request::builder().method(method).uri(uri).header("host", HOST).header("content-type", content);
        request.header(header::AUTHORIZATION, authorization).body(Body::from(body)).unwrap()
    };
    let parsed = |body: &str| -> Value { serde_json::from_str(body).unwrap_or_else(|_| panic!("{body}")) };
    let form = "application/x-www-form-urlencoded";
    let query = |url: &str| -> std::collections::HashMap<String, String> {
        url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
    };

    // Registering; the code comes by mail.
    let new = NewRegistration {
        email: EMAIL,
        password: PASSWORD,
        display_name: "Erika",
        native_address: None,
        username: None,
    };
    let started = identity.start_registration(instance, new, None).await.unwrap();
    let confirm = format!("/v1/registrations/{}/confirm", started.id);
    let code = json!({ "code": started.code }).to_string();
    let (status, _, body) = send(&app, request("POST", &confirm, "", "application/json", code)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let erika = parsed(&body)["account"].as_str().unwrap().to_owned();

    // The app's login.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = kernoid_codec::base64::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()));
    let client = client.to_string();
    let params = kernoid_codec::percent::form::encode([
        ("response_type", "code"),
        ("client_id", client.as_str()),
        ("redirect_uri", CALLBACK),
        ("scope", "openid urn:kernoid:data:tasks"),
        ("state", "s"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    let (_, headers, body) = send(&app, get(&format!("/oauth/v2/authorize?{params}"), None)).await;
    assert!(headers.contains_key(header::LOCATION), "{body}");
    let asked = query(headers[header::LOCATION].to_str().unwrap())["authRequest"].clone();
    let login = json!({ "address": EMAIL, "password": PASSWORD }).to_string();
    let (status, _, body) = send(&app, request("POST", "/v1/sessions", "", "application/json", login)).await;
    assert!(status.is_success(), "{body}");
    let session = format!("Bearer {}", parsed(&body)["token"].as_str().unwrap());
    let finish = format!("/v1/auth-requests/{asked}");
    let (status, _, body) = send(&app, request("POST", &finish, &session, "application/json", "{}".into())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(parsed(&body)["type"], "urn:kernoid:problem:consent-required");
    let agreed = json!({ "consent": true }).to_string();
    let (status, _, body) = send(&app, request("POST", &finish, &session, "application/json", agreed)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = query(parsed(&body)["callback_url"].as_str().unwrap_or_else(|| panic!("{body}")))["code"].clone();
    let exchange = kernoid_codec::percent::form::encode([
        ("grant_type", "authorization_code"),
        ("client_id", client.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", CALLBACK),
        ("code_verifier", verifier),
    ]);
    let token = Request::post("/oauth/v2/token").header("host", HOST).header("content-type", form);
    let (status, _, body) = send(&app, token.body(Body::from(exchange)).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = format!("Bearer {}", parsed(&body)["access_token"].as_str().unwrap());

    // A list and a task.
    let (status, _, body) = send(&app, get("/jmap/session", Some(&token))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(parsed(&body)["primaryAccounts"][kernoid_jmap::TASKS], erika, "{body}");
    let calls = json!({ "using": ["urn:ietf:params:jmap:core", kernoid_jmap::TASKS], "methodCalls": [
        ["TaskList/set", { "accountId": erika, "create": { "l": { "name": "Groceries" } } }, "0"],
        ["Task/set", { "accountId": erika, "create": { "t": { "title": "Milk", "taskListIds": { "#l": true } } } }, "1"],
    ] });
    let (_, _, body) = send(&app, request("POST", "/jmap/api", &token, "application/json", calls.to_string())).await;
    let answers = parsed(&body);
    let list = answers["methodResponses"][0][1]["created"]["l"]["id"].as_str().unwrap_or_else(|| panic!("{body}"));
    assert!(answers["methodResponses"][1][1]["created"]["t"]["id"].is_string(), "{body}");

    // The same in a program for tasks, over CalDAV. There is no mail, and no mailbox was made.
    let account = uuid::Uuid::parse_str(&erika).unwrap();
    let (_, secret) = identity.add_app_password(account, "Tasks", "test").await.unwrap();
    let auth = basic(EMAIL, &secret);
    let report = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data/></D:prop>
        <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO"/></C:comp-filter></C:filter></C:calendar-query>"#;
    let home = format!("/dav/calendars/{erika}/");
    let names = r#"<propfind xmlns="DAV:"><prop><displayname/></prop></propfind>"#;
    let mut look = request("PROPFIND", &home, &auth, "application/xml", names.into());
    look.headers_mut().insert("depth", "1".parse().unwrap());
    let (_, _, body) = send(&app, look).await;
    assert!(body.contains("Groceries"), "{body}");
    let path =
        body.split("<D:href>").filter_map(|rest| rest.split("</D:href>").next()).find(|href| href.contains(list));
    let path = path.unwrap_or_else(|| panic!("{list}: {body}")).to_owned();
    let mut look = request("REPORT", &path, &auth, "application/xml", report.into());
    look.headers_mut().insert("depth", "1".parse().unwrap());
    let (status, _, body) = send(&app, look).await;
    assert!(status == StatusCode::MULTI_STATUS && body.contains("SUMMARY:Milk"), "{status} {body}");
    let (_, _, body) = send(&app, get("/jmap/session", Some(&auth))).await;
    assert!(body.contains(kernoid_jmap::CALENDARS) && !body.contains("urn:ietf:params:jmap:mail"), "{body}");

    // What is attached to a task is there, too: over JMAP by its blob, over CalDAV by its address.
    let upload = request("POST", &format!("/jmap/upload/{erika}/"), &auth, "text/plain", "two litres".into());
    let (_, _, body) = send(&app, upload).await;
    let blob = parsed(&body)["blobId"].as_str().unwrap_or_else(|| panic!("{body}")).to_owned();
    let link =
        json!({ "a": { "@type": "Link", "blobId": blob, "title": "How much.txt", "contentType": "text/plain" } });
    let calls = json!({ "using": ["urn:ietf:params:jmap:core", kernoid_jmap::TASKS], "methodCalls": [
        ["Task/set", { "accountId": erika, "create": { "t": {
            "title": "Oat milk", "taskListIds": { list: true }, "links": link,
        } } }, "0"],
    ] });
    let (_, _, body) = send(&app, request("POST", "/jmap/api", &auth, "application/json", calls.to_string())).await;
    assert!(parsed(&body)["methodResponses"][0][1]["created"]["t"]["id"].is_string(), "{body}");
    let mut look = request("REPORT", &path, &auth, "application/xml", report.into());
    look.headers_mut().insert("depth", "1".parse().unwrap());
    let (_, _, body) = send(&app, look).await;
    let body = body.replace("&#13;", "").replace("\r", "").replace("\n ", "");
    let base = format!("/dav/attachments/{erika}/");
    let address = body.split(&base).nth(1).unwrap_or_else(|| panic!("{body}")).lines().next().unwrap();
    let address = format!("{base}{address}");
    assert!(address.ends_with("/How%20much.txt"), "{address}");
    let (status, headers, body) = send(&app, get(&address, Some(&auth))).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "two litres"));
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
    assert_eq!(headers[header::CONTENT_DISPOSITION], "attachment");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let ranged = async |range: &str| {
        let mut part = get(&address, Some(&auth));
        part.headers_mut().insert(header::RANGE, range.parse().unwrap());
        let (status, _, body) = send(&app, part).await;
        (status, body)
    };
    assert_eq!(ranged("bytes=4-6").await, (StatusCode::PARTIAL_CONTENT, "lit".to_owned()));
    assert_eq!(ranged("bytes=10-").await.0, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(send(&app, get(&address, None)).await.0, StatusCode::UNAUTHORIZED);
    let other = address.replace(&erika, &uuid::Uuid::now_v7().to_string());
    assert_eq!(send(&app, get(&other, Some(&auth))).await.0, StatusCode::NOT_FOUND);
    let large = request("PROPFIND", &path, &auth, "application/xml", "x".repeat(3 << 20));
    assert_eq!(send(&app, large).await.0, StatusCode::PAYLOAD_TOO_LARGE);

    let mailboxes = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM mailboxes WHERE account_id = $1"#, account);
    assert_eq!(mailboxes.fetch_one(&pool).await.unwrap(), 0);
}

/// The parts of an upload session over HTTP (KPR 0005, 5.1).
async fn upload_session(app: &axum::Router, account: &str, auth: &str) {
    const SESSIONS: &str = "https://kernoid.dev/jmap/upload-sessions";
    let call = async |name: &str, mut args: Value| {
        args["accountId"] = json!(account);
        let request = json!({ "using": ["urn:ietf:params:jmap:core", SESSIONS], "methodCalls": [[name, args, "0"]] });
        let request = Request::post("/jmap/api")
            .header("host", HOST)
            .header(header::AUTHORIZATION, auth)
            .body(Body::from(request.to_string()))
            .unwrap();
        let mut answer: Value = serde_json::from_str(&send(app, request).await.2).unwrap();
        answer["methodResponses"][0][1].take()
    };
    let opened = call("UploadSession/set", json!({ "create": { "u": { "size": 5, "type": "text/plain" } } })).await;
    let id = opened["created"]["u"]["id"].as_str().unwrap_or_else(|| panic!("{opened}")).to_owned();
    let put = async |session: &str, part: &str, auth: Option<&str>, content: Body| {
        let mut request = Request::put(format!("/jmap/upload/{account}/{session}/{part}"))
            .header("host", HOST)
            .header("origin", "https://elsewhere.example");
        if let Some(auth) = auth {
            request = request.header(header::AUTHORIZATION, auth);
        }
        let (status, headers, _) = send(app, request.body(content).unwrap()).await;
        assert_eq!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");
        status
    };
    let unsized_body = |content: &'static str| {
        Body::from_stream(futures_util::stream::iter([Ok::<_, std::convert::Infallible>(content)]))
    };
    assert_eq!(put(&id, "0", None, Body::from("hello")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(put(&id, "1", Some(auth), Body::from("hello")).await, StatusCode::NOT_FOUND);
    assert_eq!(put(&id, "x", Some(auth), Body::from("hello")).await, StatusCode::NOT_FOUND);
    assert_eq!(
        put("0190a3d6-0000-7000-8000-000000000000", "0", Some(auth), Body::from("hello")).await,
        StatusCode::NOT_FOUND
    );
    for wrong in ["hell", "hello!"] {
        assert_eq!(put(&id, "0", Some(auth), Body::from(wrong)).await, StatusCode::BAD_REQUEST);
        assert_eq!(put(&id, "0", Some(auth), unsized_body(wrong)).await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(put(&id, "0", Some(auth), unsized_body("hello")).await, StatusCode::NO_CONTENT);
    assert_eq!(put(&id, "0", Some(auth), Body::from("hello")).await, StatusCode::NO_CONTENT);
    assert_eq!(put(&id, "0", Some(auth), Body::from("world")).await, StatusCode::CONFLICT);
    let done = call("UploadSession/finish", json!({ "ids": [&id] })).await;
    let blob = done["finished"][&id]["blobId"].as_str().unwrap_or_else(|| panic!("{done}"));
    let (status, _, body) = send(app, get(&format!("/jmap/download/{account}/{blob}/hello.txt"), Some(auth))).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "hello"));
}

/// A server that stops ends its open streams at once instead of waiting for them, so that clients come back to the next.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn open_streams_do_not_hold_up_a_shutdown(pool: PgPool) {
    use futures_util::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

    let (app, app_password) = app(&pool).await;
    let login = basic("alice@firma.de", &app_password);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = tokio_util::sync::CancellationToken::new();
    let grace = std::time::Duration::from_secs(30);
    let stopped = stop.clone().cancelled_owned();
    let server = tokio::spawn(kernoid_runtime::serve::listener::serve(listener, None, app, stopped, grace));

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "GET /jmap/eventsource?types=*&closeafter=no&ping=0 HTTP/1.1\r\nhost: {HOST}\r\nauthorization: {login}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut told = Vec::new();
    while !String::from_utf8_lossy(&told).contains("StateChange") {
        assert_ne!(stream.read_buf(&mut told).await.unwrap(), 0, "{}", String::from_utf8_lossy(&told));
    }
    let mut request = format!("ws://{address}/jmap/ws").into_client_request().unwrap();
    request.headers_mut().insert("host", HOST.parse().unwrap());
    request.headers_mut().insert("authorization", login.parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    let begun = std::time::Instant::now();
    stop.cancel();
    server.await.unwrap().unwrap();
    assert!(begun.elapsed() < std::time::Duration::from_secs(5), "{:?}", begun.elapsed());
    // The answer ends as an answer does, not in the middle.
    stream.read_to_end(&mut told).await.unwrap();
    assert!(told.ends_with(b"0\r\n\r\n"), "{}", String::from_utf8_lossy(&told));
    loop {
        match socket.next().await {
            Some(Ok(Message::Close(Some(frame)))) => break assert_eq!(u16::from(frame.code), 1001),
            Some(Ok(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// A stream outlasts a database that cannot be asked for a while: what moved meanwhile is told afterwards, without another
/// change, and a login that ended meanwhile ends it then.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods)] // tables that are gone for a while
async fn a_stream_outlasts_errors_of_the_database(pool: PgPool) {
    let (app, app_password) = app(&pool).await;
    let (token, _) = access_token(&pool, "listens", &["urn:kernoid:data"]).await;
    let account: uuid::Uuid = sqlx::query_scalar("SELECT id FROM accounts").fetch_one(&pool).await.unwrap();
    let request = get("/jmap/eventsource?types=Mailbox,TaskAlert&closeafter=no&ping=0", Some(&token));
    let mut stream = app.clone().oneshot(request).await.unwrap().into_body();
    assert_eq!(next_event(&mut stream).await.0, "state");
    // The stream's login cannot be looked up; that of the program that makes the change can.
    let run = async |sql: &'static str| {
        sqlx::query(sql).execute(&pool).await.unwrap();
    };
    let quiet = async |stream: &mut Body| {
        let told = tokio::time::timeout(std::time::Duration::from_millis(500), stream.frame()).await;
        assert!(told.is_err(), "neither told nor ended: {told:?}");
    };

    run("ALTER TABLE access_tokens RENAME TO access_tokens_gone").await;
    let create = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/set", { "accountId": account, "create": { "n": { "name": "Projects" } } }, "a"]],
    });
    let create = Request::post("/jmap/api")
        .header("host", HOST)
        .header(header::AUTHORIZATION, basic("alice@firma.de", &app_password))
        .header("content-type", "application/json")
        .body(Body::from(create.to_string()))
        .unwrap();
    let (status, _, body) = send(&app, create).await;
    assert!(status == StatusCode::OK && body.contains("\"created\""), "{body}");
    quiet(&mut stream).await;
    // Nor is anything else told while nobody knows whether the login stands.
    let alert = json!({ "@type": "TaskAlert", "accountId": account, "taskId": "t", "alertId": "a" });
    assert!(kernoid_store::feed::tell(&mut pool.acquire().await.unwrap(), account, &alert).await.unwrap());
    quiet(&mut stream).await;
    run("ALTER TABLE access_tokens_gone RENAME TO access_tokens").await;
    let (event, told) = next_event(&mut stream).await;
    assert_eq!(event, "state");
    assert!(told["changed"][account.to_string()]["Mailbox"].is_string(), "{told}");
    assert_eq!(next_event(&mut stream).await, ("taskAlert".to_owned(), alert));

    run("ALTER TABLE access_tokens RENAME TO access_tokens_gone").await;
    kernoid_store::feed::publish(&mut pool.acquire().await.unwrap(), account).await.unwrap();
    quiet(&mut stream).await;
    run("UPDATE access_tokens_gone SET expires_at = now()").await;
    run("ALTER TABLE access_tokens_gone RENAME TO access_tokens").await;
    let end = tokio::time::timeout(std::time::Duration::from_secs(10), stream.frame()).await;
    assert!(end.expect("it ends with the next look").is_none());
}

/// Takes `access_tokens` away while `watchers` of `account` are about to look whether their login stands: from then on none
/// can. A look that began before had its answer and may still tell what it reads afterwards – and there is one: the first
/// states make the account's mail store, which is a change. So the looks are not waited for by time, but seen waiting for
/// the table.
#[allow(clippy::disallowed_methods)] // a table that is gone for a while
async fn without_access_tokens(pool: &PgPool, account: uuid::Uuid, watchers: i64) {
    let mut gone = pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE access_tokens RENAME TO access_tokens_gone").execute(&mut *gone).await.unwrap();
    let all_wait = async {
        loop {
            kernoid_store::feed::publish(&mut pool.acquire().await.unwrap(), account).await.unwrap();
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
                 WHERE NOT l.granted AND d.datname = current_database() AND l.relation = $1::regclass",
            )
            .bind("access_tokens_gone")
            .fetch_one(&mut *gone)
            .await
            .unwrap();
            if waiting == watchers {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), all_wait).await.expect("every watcher looks");
    gone.commit().await.unwrap();
}

/// A WebSocket outlasts the same, and a server that stops does not wait for the next look of its streams.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods)] // tables that are gone for a while
async fn a_web_socket_outlasts_errors_of_the_database_and_ends_with_the_server(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

    let (app, app_password) = app(&pool).await;
    let (token, _) = access_token(&pool, "listens", &["urn:kernoid:data"]).await;
    let account: uuid::Uuid = sqlx::query_scalar("SELECT id FROM accounts").fetch_one(&pool).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = tokio_util::sync::CancellationToken::new();
    let (stopped, grace) = (stop.clone().cancelled_owned(), Duration::from_secs(30));
    let server = tokio::spawn(kernoid_runtime::serve::listener::serve(listener, None, app.clone(), stopped, grace));
    let mut request = format!("ws://{address}/jmap/ws").into_client_request().unwrap();
    request.headers_mut().insert("host", HOST.parse().unwrap());
    request.headers_mut().insert("authorization", token.parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let enable = json!({ "@type": "WebSocketPushEnable", "dataTypes": ["Mailbox"] });
    socket.send(Message::Text(enable.to_string().into())).await.unwrap();
    assert_eq!(read(&mut socket).await["@type"], "StateChange");
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "GET /jmap/eventsource?types=Mailbox&closeafter=no&ping=0 HTTP/1.1\r\nhost: {HOST}\r\nauthorization: {token}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut told = Vec::new();
    while !String::from_utf8_lossy(&told).contains("StateChange") {
        assert_ne!(stream.read_buf(&mut told).await.unwrap(), 0, "{}", String::from_utf8_lossy(&told));
    }
    let run = async |sql: &'static str| {
        sqlx::query(sql).execute(&pool).await.unwrap();
    };

    // The WebSocket's and the event stream's.
    without_access_tokens(&pool, account, 2).await;
    let create = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/set", { "accountId": account, "create": { "n": { "name": "Projects" } } }, "a"]],
    });
    let create = Request::post("/jmap/api")
        .header("host", HOST)
        .header(header::AUTHORIZATION, basic("alice@firma.de", &app_password))
        .header("content-type", "application/json")
        .body(Body::from(create.to_string()))
        .unwrap();
    let (status, _, body) = send(&app, create).await;
    assert!(status == StatusCode::OK && body.contains("\"created\""), "{body}");
    let quiet = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Ping(_))) => {}
                other => break other,
            }
        }
    });
    let quiet = quiet.await;
    assert!(quiet.is_err(), "neither told nor ended: {quiet:?}");
    run("ALTER TABLE access_tokens_gone RENAME TO access_tokens").await;
    let change = read(&mut socket).await;
    assert!(change["changed"][account.to_string()]["Mailbox"].is_string(), "{change}");

    // Looks fail at once, after one second and after two more: the next is made after another four.
    run("ALTER TABLE access_tokens RENAME TO access_tokens_gone").await;
    kernoid_store::feed::publish(&mut pool.acquire().await.unwrap(), account).await.unwrap();
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    let begun = Instant::now();
    stop.cancel();
    stream.read_to_end(&mut told).await.unwrap();
    assert!(told.ends_with(b"0\r\n\r\n"), "{}", String::from_utf8_lossy(&told));
    loop {
        match socket.next().await {
            Some(Ok(Message::Close(Some(frame)))) => break assert_eq!(u16::from(frame.code), 1001),
            Some(Ok(Message::Ping(_))) => {}
            other => panic!("{other:?}"),
        }
    }
    // Both hang up: the server need not wait for them (`LINGER`).
    drop((stream, socket));
    server.await.unwrap().unwrap();
    assert!(begun.elapsed() < Duration::from_secs(2), "{:?}", begun.elapsed());
}

/// A stream ends with the login it was opened with – a session that logged out, a token that was revoked or ran out, an
/// app password that was removed –, and with no other.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods)] // a token that runs out
async fn a_stream_ends_with_its_login(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

    let (app, app_password) = app(&pool).await;
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance = identity.instance_by_host(HOST).await.unwrap().unwrap();
    let main = kernoid_store::MainKeys::new(Key::random().unwrap(), Vec::new());
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main, "https");
    let account = identity.program_login("alice@firma.de", &app_password, None, &[], None).await.unwrap().id;
    let client = kernoid_accounts::session::ClientMeta::default();
    let session = identity.create_session(instance.id, "alice@firma.de", PASSWORD, None, &client).await.unwrap();
    let (revoked, _) = access_token(&pool, "revoked", &["urn:kernoid:data"]).await;
    let (expired, _) = access_token(&pool, "expired", &["urn:kernoid:data"]).await;
    let (stays, _) = access_token(&pool, "stays", &["urn:kernoid:data"]).await;

    let listen = async |login: &str| {
        let request = get("/jmap/eventsource?types=*&closeafter=no&ping=0", Some(login));
        let mut body = app.clone().oneshot(request).await.unwrap().into_body();
        assert_eq!(next_event(&mut body).await.0, "state");
        body
    };
    let ended = async |mut body: Body| {
        let end = tokio::time::timeout(std::time::Duration::from_secs(10), body.frame()).await;
        assert!(end.expect("it ends at once").is_none());
    };
    let of_session = listen(&format!("Bearer {}", session.token)).await;
    let of_revoked = listen(&revoked).await;
    let of_expired = listen(&expired).await;
    let of_password = listen(&basic("alice@firma.de", &app_password)).await;
    let mut of_another = listen(&stays).await;

    // A WebSocket that asked for no push: its next request finds the login gone.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = format!("ws://{}/jmap/ws", listener.local_addr().unwrap()).into_client_request().unwrap();
    let service = app.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    request.headers_mut().insert("host", HOST.parse().unwrap());
    request.headers_mut().insert("authorization", revoked.parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let echo =
        json!({ "@type": "Request", "using": ["urn:ietf:params:jmap:core"], "methodCalls": [["Core/echo", {}, "0"]] });
    socket.send(Message::Text(echo.to_string().into())).await.unwrap();
    assert_eq!(read(&mut socket).await["@type"], "Response");

    identity.terminate_session(instance.id, &session.token).await.unwrap();
    ended(of_session).await;
    let token = revoked.strip_prefix("Bearer ").unwrap();
    let application: uuid::Uuid = sqlx::query_scalar("SELECT application_id FROM access_tokens WHERE token_hash = $1")
        .bind(&kernoid_crypt::secret::lookup_hash(token)[..])
        .fetch_one(&pool)
        .await
        .unwrap();
    oidc.revoke(&instance, &application.to_string(), None, token).await.unwrap();
    ended(of_revoked).await;
    socket.send(Message::Text(echo.to_string().into())).await.unwrap();
    loop {
        match socket.next().await {
            Some(Ok(Message::Close(Some(frame)))) => break assert_eq!(u16::from(frame.code), 1008),
            Some(Ok(Message::Ping(_))) => {}
            other => panic!("{other:?}"),
        }
    }
    let app_password = identity.app_passwords(account).await.unwrap()[0].id;
    identity.remove_app_password(account, app_password, "test").await.unwrap();
    ended(of_password).await;
    // A token that ran out is found when the stream looks again.
    sqlx::query("UPDATE access_tokens SET expires_at = now() WHERE token_hash = $1")
        .bind(&kernoid_crypt::secret::lookup_hash(expired.strip_prefix("Bearer ").unwrap())[..])
        .execute(&pool)
        .await
        .unwrap();
    kernoid_store::feed::publish(&mut pool.acquire().await.unwrap(), account).await.unwrap();
    ended(of_expired).await;
    let still = tokio::time::timeout(std::time::Duration::from_millis(500), of_another.frame()).await;
    assert!(still.is_err(), "another login's stream stays");
}

/// The account's settings with a token that is not for them: which it is, not that a password was wrong.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_token_that_may_not_change_settings_is_told_why(pool: PgPool) {
    let (app, _) = app(&pool).await;
    let (openid, _) = access_token(&pool, "openid", &["openid"]).await;
    let (tasks, _) = access_token(&pool, "tasks", &["urn:kernoid:data:tasks"]).await;
    let (data, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let rename = |login: &str| {
        Request::patch("/v1/account")
            .header("host", HOST)
            .header("authorization", login)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "display_name": "Alice B." }).to_string()))
            .unwrap()
    };
    for login in [&openid, &tasks] {
        for request in [rename(login), get("/v1/account/language", Some(login))] {
            let (status, _, body) = send(&app, request).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body.contains("the access token lacks the scope urn:kernoid:data"), "{body}");
        }
    }
    for login in ["Bearer nobodys", "Bearer kat1.nobodys"] {
        let (status, headers, body) = send(&app, rename(login)).await;
        assert_eq!((status, &headers["www-authenticate"]), (StatusCode::UNAUTHORIZED, &"Bearer".parse().unwrap()));
        assert!(body.contains("the session is not valid"), "{body}");
    }
    assert_eq!(send(&app, rename(&data)).await.0, StatusCode::NO_CONTENT);
}

/// The keys of an account over JMAP (KPR 0006, 4.3), each call with a login of its own.
struct Keys {
    app: Router,
    account: String,
}

impl Keys {
    async fn new(pool: &PgPool) -> (Self, String) {
        let (app, app_password) = app(pool).await;
        let app_password = basic("alice@firma.de", &app_password);
        let (_, _, body) = send(&app, get("/jmap/session", Some(&app_password))).await;
        let session: Value = serde_json::from_str(&body).unwrap();
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_owned();
        (Self { app, account }, app_password)
    }

    /// A session that began just now.
    async fn session(&self) -> String {
        let request = Request::post("/v1/sessions")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "address": "alice@firma.de", "password": PASSWORD }).to_string()))
            .unwrap();
        let (_, _, body) = send(&self.app, request).await;
        format!("Bearer {}", serde_json::from_str::<Value>(&body).unwrap()["token"].as_str().unwrap())
    }

    async fn call(&self, login: &str, method: &str, mut args: Value) -> Value {
        args["accountId"] = json!(self.account);
        let using = ["urn:ietf:params:jmap:core", "https://kernoid.dev/jmap/openpgp"];
        let request = Request::post("/jmap/api")
            .header("host", HOST)
            .header(header::AUTHORIZATION, login)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "using": using, "methodCalls": [[method, args, "0"]] }).to_string()))
            .unwrap();
        let (status, _, body) = send(&self.app, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0][1].clone()
    }

    async fn set(&self, login: &str, change: Value) -> Value {
        self.call(login, "OpenPgpKey/set", change).await
    }

    /// Makes a key; the type of the refusal, if it is one.
    async fn make(&self, login: &str) -> Result<String, String> {
        use kernoid_crypt::openpgp::{Kind, SecretKey};
        let key = SecretKey::generate(Kind::Compatible, &["alice@firma.de"]).unwrap().public().to_bytes().unwrap();
        let encode = |bytes: &[u8]| kernoid_codec::base64::STANDARD.encode(bytes);
        let copies = json!({ "recovery": { "protected": encode(b"by a code") } });
        let set = self.set(login, json!({ "create": { "k": { "publicKey": encode(&key), "copies": copies } } })).await;
        match set["created"]["k"]["id"].as_str() {
            Some(id) => Ok(id.to_owned()),
            None => Err(set["notCreated"]["k"]["type"].as_str().unwrap().to_owned()),
        }
    }

    /// Changes a key; the type of the refusal, if it is one.
    async fn change(&self, login: &str, key: &str, patch: Value) -> Result<(), String> {
        let set = self.set(login, json!({ "update": { key: patch } })).await;
        match set["notUpdated"][key]["type"].as_str() {
            Some(refusal) => Err(refusal.to_owned()),
            None => Ok(()),
        }
    }

    async fn retire(&self, login: &str, key: &str) -> Result<(), String> {
        self.change(login, key, json!({ "retired": true })).await
    }

    /// Switches encryption of mail on arrival; the type of the refusal, if it is one.
    async fn encrypt_mail(&self, login: &str, on: bool) -> Result<(), String> {
        let set = self.call(login, "E2eSettings/set", json!({ "update": { "singleton": { "mail": on } } })).await;
        match set["notUpdated"]["singleton"]["type"].as_str() {
            Some(refusal) => Err(refusal.to_owned()),
            None => Ok(()),
        }
    }

    async fn encrypts_mail(&self, login: &str) -> bool {
        let get = self.call(login, "E2eSettings/get", json!({ "ids": null })).await;
        get["list"][0]["mail"].as_bool().unwrap()
    }

    /// The key others encrypt to.
    async fn in_use(&self, login: &str) -> Option<String> {
        let lookup = self.call(login, "OpenPgpKey/lookup", json!({ "emails": ["alice@firma.de"] })).await;
        let own = self.call(login, "OpenPgpKey/get", json!({ "ids": null })).await;
        let published = lookup["list"][0]["keys"][0]["publicKey"].as_str()?.to_owned();
        let own = own["list"].as_array().unwrap().iter().find(|key| key["publicKey"] == json!(published)).unwrap();
        assert!(own["retired"].is_null());
        Some(own["id"].as_str().unwrap().to_owned())
    }
}

/// Sessions of before the last quarter of an hour.
async fn sessions_age(pool: &PgPool) {
    sqlx::query!("UPDATE sessions SET created_at = now() - interval '20 minutes'").execute(pool).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_apps_login_makes_the_first_key_and_replaces_none(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let first = keys.make(&token).await.unwrap();
    for login in [&token, &app_password] {
        assert_eq!(keys.make(login).await, Err("forbidden".into()));
        assert_eq!(keys.in_use(login).await.as_ref(), Some(&first));
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_apps_login_retires_no_key(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let first = keys.make(&token).await.unwrap();
    for login in [&token, &app_password] {
        assert_eq!(keys.retire(login, &first).await, Err("forbidden".into()));
        assert_eq!(keys.in_use(login).await.as_ref(), Some(&first));
    }
}

/// What opens a key is not changed by an app either: with other copies its person could no longer open it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_apps_login_changes_no_copy_of_a_key(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let first = keys.make(&token).await.unwrap();
    let copies = [("recovery", json!({ "protected": "eA==" })), ("device:phone", json!({ "protected": "eA==" }))];
    for login in [&token, &app_password] {
        for (label, copy) in &copies {
            let patch = json!({ format!("copies/{label}"): copy });
            assert_eq!(keys.change(login, &first, patch).await, Err("forbidden".into()));
        }
    }
    let session = keys.session().await;
    let [_, (_, copy)] = copies;
    keys.change(&session, &first, json!({ "copies/device:phone": copy })).await.unwrap();
    for login in [&token, &app_password] {
        let patch = json!({ "copies/device:phone": null });
        assert_eq!(keys.change(login, &first, patch).await, Err("forbidden".into()));
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_app_password_makes_the_first_key_and_replaces_none(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let first = keys.make(&app_password).await.unwrap();
    assert_eq!(keys.make(&app_password).await, Err("forbidden".into()));
    // Nor does the password itself, given by a program.
    assert_eq!(keys.make(&basic("alice@firma.de", PASSWORD)).await, Err("forbidden".into()));
    assert_eq!(keys.in_use(&app_password).await, Some(first));
}

/// Once there was a key, one that comes after it is no first one, also while none is in use.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_retired_key_is_not_followed_by_an_apps(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let session = keys.session().await;
    let first = keys.make(&token).await.unwrap();
    keys.retire(&session, &first).await.unwrap();
    for login in [&token, &app_password] {
        assert_eq!(keys.make(login).await, Err("forbidden".into()));
    }
    assert_eq!(keys.in_use(&session).await, None);
    let second = keys.make(&session).await.unwrap();
    assert_eq!(keys.in_use(&token).await, Some(second));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn of_keys_made_at_once_one_is_the_first(pool: PgPool) {
    let (keys, _) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let made = tokio::join!(keys.make(&token), keys.make(&token), keys.make(&token), keys.make(&token));
    let made = [made.0, made.1, made.2, made.3];
    let first: Vec<_> = made.iter().filter_map(|made| made.as_ref().ok()).collect();
    assert_eq!(first.len(), 1, "{made:?}");
    assert_eq!(keys.in_use(&token).await.as_ref(), Some(first[0]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_key_is_replaced_in_a_recent_session(pool: PgPool) {
    let (keys, _) = Keys::new(&pool).await;
    let session = keys.session().await;
    let first = keys.make(&session).await.unwrap();
    sessions_age(&pool).await;
    assert_eq!(keys.make(&session).await, Err("loginRequired".into()));
    assert_eq!(keys.retire(&session, &first).await, Err("loginRequired".into()));
    assert_eq!(keys.in_use(&session).await.as_ref(), Some(&first));
    // Its copies need a session, but no recent one: the web app completes them when the key is unlocked.
    let copy = json!({ "protected": "eA==", "salt": null });
    keys.change(&session, &first, json!({ "copies/device:phone": copy })).await.unwrap();
    keys.change(&session, &first, json!({ "copies/device:phone": null })).await.unwrap();

    let recent = keys.session().await;
    let second = keys.make(&recent).await.unwrap();
    assert_eq!(keys.in_use(&recent).await.as_ref(), Some(&second));
    keys.retire(&recent, &second).await.unwrap();
    assert_eq!(keys.in_use(&recent).await, None);
}

/// With a first key of its own, an app that could would make the mail that comes in unreadable to its person.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_apps_login_does_not_switch_encryption_of_mail_on(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    keys.make(&token).await.unwrap();
    let mut answers = Vec::new();
    for login in [&token, &app_password, &basic("alice@firma.de", PASSWORD)] {
        answers.push((keys.encrypt_mail(login, true).await, keys.encrypts_mail(login).await));
    }
    assert_eq!(answers, vec![(Err("forbidden".into()), false); 3]);
}

/// Nor off: mail that comes in would be stored readable without its person noticing.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_apps_login_does_not_switch_encryption_of_mail_off(pool: PgPool) {
    let (keys, app_password) = Keys::new(&pool).await;
    let (token, _) = access_token(&pool, "data", &["urn:kernoid:data"]).await;
    let session = keys.session().await;
    keys.make(&session).await.unwrap();
    let mut answers = Vec::new();
    for login in [&token, &app_password, &basic("alice@firma.de", PASSWORD)] {
        keys.encrypt_mail(&session, true).await.unwrap();
        answers.push((keys.encrypt_mail(login, false).await, keys.encrypts_mail(login).await));
    }
    assert_eq!(answers, vec![(Err("forbidden".into()), true); 3]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_session_of_any_age_switches_encryption_of_mail(pool: PgPool) {
    let (keys, _) = Keys::new(&pool).await;
    let session = keys.session().await;
    keys.make(&session).await.unwrap();
    sessions_age(&pool).await;
    for on in [true, false] {
        keys.encrypt_mail(&session, on).await.unwrap();
        assert_eq!(keys.encrypts_mail(&session).await, on);
    }
}
