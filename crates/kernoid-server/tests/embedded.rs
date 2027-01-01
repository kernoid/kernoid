// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's identity built into a program (KPR 0008, 9): in a schema of its own beside the program's tables, its
//! routes merged with the program's, and `Session` in the program's handlers. Against PostgreSQL, set `DATABASE_URL` as
//! for the other tests; the database is the test's own, without kernoid's migrations – the program migrates.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::DefaultBodyLimit,
    http::{Request, StatusCode, header},
    routing::{get, put},
};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName,
    role::{Principal, Role},
    session::ClientMeta,
};
use kernoid_config::Config;
use kernoid_core::policy::{Declaration, Kind, Level};
use kernoid_platform::notify::{
    NewContent, NewNotice, Texts,
    policy::{Cadence, KindSpec, Urgency},
};
use kernoid_platform::privacy::kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject,
};
use kernoid_server::embedded::{Brand, Embedded, Program, Session};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool};
use tower::ServiceExt;

const HOST: &str = "music.example.org";
const MIB: usize = 1024 * 1024;

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// The configuration of a program with kernoid in the schema `kernoid` of its database, made here.
async fn config(pool: &PgPool, more: &str) -> (Config, String) {
    let admin = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let name = pool.connect_options().get_database().unwrap().to_owned();
    let url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    sqlx::query!("CREATE SCHEMA kernoid").execute(pool).await.unwrap();
    let config = format!(
        r#"
        [services]
        mail = false
        calendars = false
        files = false
        [database]
        url = "{url}"
        schema = "kernoid"
        [blob]
        kind = "database"
        [encryption]
        main_key = "{}"
        {more}
        "#,
        "11".repeat(32)
    );
    (Config::from_sources(&config, []).unwrap(), url)
}

#[sqlx::test(migrations = false)]
#[allow(clippy::disallowed_methods)] // a second factor, in kernoid's schema
async fn a_program_builds_in_identity_in_a_schema_of_its_own(pool: PgPool) {
    // The program's own table, and kernoid's schema beside it.
    sqlx::query!("CREATE TABLE scores (id int PRIMARY KEY)").execute(&pool).await.unwrap();
    let (config, url) = config(&pool, "").await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let kernoid = Embedded::start(config, shutdown.clone()).await.unwrap();

    // An instance, a tenant and an account, as the program's setup would make them.
    let identity = &kernoid.state().identity;
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Music", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "School", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    let ada =
        identity.add_account(tenant, &Address::parse("ada@school.example").unwrap(), "Ada", "test").await.unwrap();
    identity.set_password(ada, "correct horse battery staple", "test").await.unwrap();

    let program = Router::new()
        .route("/music/me", get(|session: Session| async move { session.account.display_name }))
        .route("/music/note", put(async |body: Bytes| body.len().to_string()))
        .with_state(kernoid.state().clone());
    // Recordings are larger than the rest of the program's requests: the program says how large.
    let recordings = Router::new()
        .route("/music/recording", put(async |_: Session, body: Bytes| body.len().to_string()))
        .route("/music/guest", put(async |body: Bytes| body.len().to_string()))
        .route("/music/broken", put(async || -> String { panic!("a bug of the program") }))
        .layer(DefaultBodyLimit::max(4 * MIB))
        .with_state(kernoid.state().clone());
    let app = kernoid.router_with(program, recordings);

    // kernoid's routes: only identity's.
    let request = |method: &str, path: &str| Request::builder().method(method).uri(path).header("host", HOST);
    let (status, body) = send(&app, request("GET", "/v1/services").body(Body::empty()).unwrap()).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"mail":false,"calendars":false,"files":false,"relay":false,"notifications":true}"#)
    );
    assert_eq!(send(&app, request("GET", "/jmap/session").body(Body::empty()).unwrap()).await.0, StatusCode::NOT_FOUND);

    // The program's route: nobody without a login, Ada with hers.
    assert_eq!(send(&app, request("GET", "/music/me").body(Body::empty()).unwrap()).await.0, StatusCode::UNAUTHORIZED);
    let login = request("POST", "/v1/sessions")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "address": "ada@school.example", "password": "correct horse battery staple" }).to_string(),
        ))
        .unwrap();
    let (status, body) = send(&app, login).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = serde_json::from_str::<Value>(&body).unwrap()["token"].as_str().unwrap().to_owned();
    // It did not say what it keeps about people: no requests are taken that would leave that out.
    let own = request("GET", "/v1/account/privacy").header(header::AUTHORIZATION, format!("Bearer {token}"));
    let (status, body) = send(&app, own.body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let me = request("GET", "/music/me").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty());
    assert_eq!(send(&app, me.unwrap()).await, (StatusCode::OK, "Ada".to_owned()));

    // Once Ada has a second factor, the password alone is no login for the program either.
    let factor = "INSERT INTO kernoid.account_totp (account_id, secret_sealed, confirmed_at) VALUES ($1, '', now())";
    sqlx::query(factor).bind(ada).execute(&pool).await.unwrap();
    let me = request("GET", "/music/me").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty());
    let (status, body) = send(&app, me.unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("mfa-required"), "{body}");
    sqlx::query("DELETE FROM kernoid.account_totp").execute(&pool).await.unwrap();

    // Its transfers: up to the program's bound with a login; without one, up to that of every request.
    let upload = |path: &str, login: Option<&str>, size: usize| {
        let request = request("PUT", path);
        let request = match login {
            Some(token) => request.header(header::AUTHORIZATION, format!("Bearer {token}")),
            None => request,
        };
        request.body(Body::from(vec![7; size])).unwrap()
    };
    let large = 3 * MIB;
    assert_eq!(send(&app, upload("/music/note", Some(&token), large)).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let taken = send(&app, upload("/music/recording", Some(&token), large)).await;
    assert_eq!(taken, (StatusCode::OK, large.to_string()));
    let larger = send(&app, upload("/music/recording", Some(&token), 5 * MIB)).await;
    assert_eq!(larger.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(send(&app, upload("/music/recording", Some("ks1.x"), large)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, upload("/music/guest", None, large)).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let unsized_body = Body::new(Body::from(vec![7; large]).map_frame(|frame| frame));
    let streamed = request("PUT", "/music/guest").body(unsized_body).unwrap();
    assert_eq!(send(&app, streamed).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(send(&app, upload("/music/guest", None, MIB)).await, (StatusCode::OK, MIB.to_string()));
    // kernoid's other layers are there: a panic is an answer, with the request's id.
    let broken = app.clone().oneshot(upload("/music/broken", Some(&token), 1)).await.unwrap();
    assert_eq!(broken.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(broken.headers().contains_key("x-request-id"));

    // The program tells Ada something, in the transaction of what it is about.
    let notify = kernoid.notify().expect("notifications are on");
    let kind = KindSpec {
        name: "lesson.moved".into(),
        title: std::collections::BTreeMap::new(),
        channels: [].into(),
        delivery: Cadence::Now,
        urgency: Urgency::Normal,
        may_be_mandatory: false,
        security: false,
        group: [("en".to_owned(), "{n} lessons moved".to_owned())].into(),
    };
    notify.declare("music", "Music", &[kind], true).await.unwrap();
    let mut transaction = kernoid.state().db.begin().await.unwrap();
    let texts = Texts { title: "Lesson moved".into(), text: "Tuesday, 5 pm".into(), actions: Vec::new() };
    let notice = NewNotice {
        recipient: ada.to_string(),
        program: "music".into(),
        kind: "lesson.moved".into(),
        subject: "lesson:7".into(),
        urgency: None,
        content: NewContent::Texts { texts: [("en".to_owned(), texts)].into(), link: None },
        expires: None,
    };
    notify.send(&mut transaction, notice).await.unwrap();
    transaction.commit().await.unwrap();
    let inbox = request("GET", "/v1/account/notifications").header(header::AUTHORIZATION, format!("Bearer {token}"));
    let (status, body) = send(&app, inbox.body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Tuesday, 5 pm"), "{body}");

    // kernoid's tables are in its schema, the program's in public.
    let mut program = PgConnection::connect(&url).await.unwrap();
    let kernoid_tables: i64 =
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM pg_tables WHERE schemaname = 'kernoid'"#)
            .fetch_one(&mut program)
            .await
            .unwrap();
    let public_tables: Vec<String> =
        sqlx::query_scalar!(r#"SELECT tablename AS "name!" FROM pg_tables WHERE schemaname = 'public'"#)
            .fetch_all(&mut program)
            .await
            .unwrap();
    assert!(kernoid_tables > 50, "{kernoid_tables}");
    assert_eq!(public_tables, ["scores"]);

    shutdown.cancel();
}

#[sqlx::test(migrations = false)]
async fn a_program_has_its_brand_and_its_own_root(pool: PgPool) {
    let (config, _) = config(&pool, "").await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let brand = Brand::new("Music").unwrap().accent("#8a1c4a", "#f29bbf").unwrap();
    let program = Program::new().without_personal_data().brand(brand);
    let kernoid = Embedded::start_with(config, program, shutdown.clone()).await.unwrap();
    let app = kernoid.router(Router::new().route("/", get(|| async { "concerts" })));
    let request = |path: &str| Request::get(path).header("host", HOST).body(Body::empty()).unwrap();
    assert_eq!(send(&app, request("/")).await, (StatusCode::OK, "concerts".to_owned()));
    let (status, style) = send(&app, request("/login/brand/style.css")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(style.contains("#8a1c4a"), "{style}");
    // kernoid's own notices say whose they are.
    let kinds = kernoid.notify().unwrap().kinds(None).await.unwrap();
    assert!(!kinds.is_empty() && kinds.iter().all(|kind| kind.program_name == "Music"), "{kinds:?}");
    shutdown.cancel();
}

/// A program's own policy: in the administration beside kernoid's, asked for in the process, and the other
/// administrators hear of a change (KPR 0027, 3 and 7).
#[sqlx::test(migrations = false)]
async fn a_program_has_policies_of_its_own(pool: PgPool) {
    let (config, _) = config(&pool, "").await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let text = |text: &str| BTreeMap::from([("en".to_owned(), text.to_owned())]);
    let public = Declaration {
        name: "scores.public".into(),
        kind: Kind::Allowed,
        default: json!(true),
        levels: BTreeSet::from([Level::Operator, Level::Tenant]),
        title: text("Public scores"),
        about: text("People may show a score to everybody."),
    };
    // Under another name than its own, or kernoid's, it does not start.
    let strange = Program::new().without_personal_data().policies("links", vec![public.clone()]);
    assert!(Embedded::start_with(config.clone(), strange, shutdown.clone()).await.is_err());
    let program = Program::new().without_personal_data().policies("scores", vec![public.clone()]);
    let kernoid = Embedded::start_with(config, program, shutdown.clone()).await.unwrap();
    let identity = &kernoid.state().identity;
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Music", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "School", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    let app = kernoid.router(Router::new());
    let mut tokens = Vec::new();
    for name in ["ada", "ben"] {
        let address = format!("{name}@school.example");
        let account = identity.add_account(tenant, &Address::parse(&address).unwrap(), name, "test").await.unwrap();
        identity.set_password(account, "correct horse battery staple", "test").await.unwrap();
        identity.grant_role(tenant, Principal::Account(account), &Role::tenant_admin(), "test").await.unwrap();
        let client = ClientMeta::default();
        let session = identity.create_session(instance, &address, "correct horse battery staple", None, &client).await;
        tokens.push(session.unwrap().token);
    }
    let call = async |token: &str, method: &str, path: &str, body: String| {
        let request = Request::builder().method(method).uri(path).header("host", HOST);
        let request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        send(&app, request.header(header::CONTENT_TYPE, "application/json").body(Body::from(body)).unwrap()).await
    };

    assert!(kernoid.policies().at(tenant, None).await.unwrap().of(&public).value.flag());
    let mut changes = kernoid.policies().changes();
    let value = json!({ "value": false }).to_string();
    let (status, body) = call(&tokens[0], "PUT", "/v1/tenant/policies/scores.public", value).await;
    assert!(status.is_success(), "{status} {body}");
    let heard = async { while changes.recv().await.unwrap() != tenant {} };
    tokio::time::timeout(Duration::from_secs(10), heard).await.expect("the program hears of it");
    let now = kernoid.policies().at(tenant, None).await.unwrap().of(&public);
    assert_eq!((now.value.flag(), now.origin), (false, Some(Level::Tenant)));

    let inbox = async |token: &str| call(token, "GET", "/v1/account/notifications", String::new()).await.1;
    let (own, other) = (inbox(&tokens[0]).await, inbox(&tokens[1]).await);
    assert!(other.contains("Public scores"), "{other}");
    assert!(!own.contains("Public scores"), "who changed it knows: {own}");
    shutdown.cancel();
}

/// Whose lessons the program keeps, and whether it can erase just now.
#[derive(Default)]
struct Lessons {
    of: Mutex<BTreeSet<String>>,
    restricted: Mutex<BTreeSet<String>>,
    broken: Mutex<bool>,
}

impl Holder for Lessons {
    fn name(&self) -> &str {
        "lessons"
    }

    fn inventory(&self) -> Vec<DataKind> {
        vec![DataKind {
            kind: "lessons.notes".into(),
            purpose: "learning".into(),
            basis: "the use of the program".into(),
            location: Location::Server,
            retention: "until removed".into(),
        }]
    }

    fn objects<'a>(
        &'a self,
        _: &'a Subject,
        _: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let kept = self.of.lock().unwrap().contains(&subject.id);
            if kept { out.entry("notes.txt", b"scales").map_err(HolderError::new) } else { Ok(()) }
        })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, _: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if *self.broken.lock().unwrap() {
                return Err(HolderError::new("the shelf is locked"));
            }
            self.of.lock().unwrap().remove(&subject.id);
            Ok(Erased { erased: vec!["lessons.notes".into()], held: Vec::new() })
        })
    }

    fn restrict<'a>(&'a self, subject: &'a Subject, on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let mut restricted = self.restricted.lock().unwrap();
            if on {
                restricted.insert(subject.id.clone())
            } else {
                restricted.remove(&subject.id)
            };
            Ok(())
        })
    }
}

/// Requests of one login.
struct Client {
    app: Router,
    token: String,
}

impl Client {
    async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
        let response = self.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn ask(&self, account: &str, kind: &str) -> String {
        let asked = json!({ "account": account, "kind": kind });
        let (status, body) = self.call("POST", "/v1/privacy/requests", asked).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()["id"].as_str().unwrap().to_owned()
    }

    /// The request once `is` holds, which the worker in the process brings about.
    async fn wait(&self, id: &str, is: impl Fn(&Value) -> bool) -> Value {
        let mut last = Value::Null;
        for _ in 0..300 {
            let (status, body) = self.call("GET", &format!("/v1/privacy/requests/{id}"), Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            last = serde_json::from_str(&body).unwrap();
            if is(&last) {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the request stays {last}");
    }
}

#[sqlx::test(migrations = false)]
async fn privacy_reaches_what_the_program_keeps(pool: PgPool) {
    let (config, _) = config(&pool, "").await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let lessons = Arc::new(Lessons::default());
    let program = Program::new().holder(lessons.clone());
    let kernoid = Embedded::start_with(config, program, shutdown.clone()).await.unwrap();

    let identity = &kernoid.state().identity;
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Music", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "School", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("school.example"), "test").await.unwrap();
    let mut accounts = Vec::new();
    for name in ["root", "ada", "ben"] {
        let address = Address::parse(&format!("{name}@school.example")).unwrap();
        accounts.push(identity.add_account(tenant, &address, name, "test").await.unwrap());
    }
    let [root, ada, ben] = accounts.try_into().unwrap();
    identity.set_password(root, "correct horse battery staple", "test").await.unwrap();
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(root), &admin, "test").await.unwrap();
    let meta = ClientMeta::default();
    let session = identity
        .create_session(instance, "root@school.example", "correct horse battery staple", None, &meta)
        .await
        .unwrap();
    let (ada, ben) = (ada.to_string(), ben.to_string());
    lessons.of.lock().unwrap().extend([ada.clone(), ben.clone()]);
    let client = Client { app: kernoid.router(Router::new()), token: session.token };

    // The program's kinds are among kernoid's, and its part is in the export.
    let (_, kinds) = client.call("GET", "/v1/privacy/kinds", Value::Null).await;
    assert!(kinds.contains("lessons.notes") && kinds.contains(r#""kind":"account""#), "{kinds}");
    let export = client.ask(&ada, "export").await;
    client.wait(&export, |request| request["state"] == "done").await;
    let (status, archive) = client.call("GET", &format!("/v1/privacy/requests/{export}/export"), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert!(archive.contains("lessons/notes.txt"), "the archive has no entry of the program");

    // An erasure stays open while the program cannot do its part, and says why.
    let periods = json!({ "grace_days": 0, "link_days": 7, "warn_days": 2 });
    assert_eq!(client.call("PUT", "/v1/privacy/periods", periods).await.0, StatusCode::OK);
    *lessons.broken.lock().unwrap() = true;
    let erasure = client.ask(&ada, "erase").await;
    let open = client.wait(&erasure, |request| request["attempts"].as_u64() > Some(0)).await;
    assert_eq!(open["state"], "erasing");
    assert!(open["last_error"].as_str().unwrap().contains("the shelf is locked"), "{open}");
    assert!(lessons.restricted.lock().unwrap().contains(&ada) && lessons.of.lock().unwrap().contains(&ada));
    *lessons.broken.lock().unwrap() = false;
    kernoid_server::removal::carry_on(&kernoid.state().db).await;
    client.wait(&erasure, |request| request["state"] == "done").await;
    assert!(!lessons.of.lock().unwrap().contains(&ada));

    // So does the deletion of an account.
    let (status, body) = client.call("PATCH", &format!("/v1/accounts/{ben}"), json!({ "active": false })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(client.call("DELETE", &format!("/v1/accounts/{ben}"), Value::Null).await.0, StatusCode::NO_CONTENT);
    for _ in 0..300 {
        if lessons.of.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(lessons.of.lock().unwrap().is_empty());
    shutdown.cancel();
}

#[sqlx::test(migrations = false)]
async fn a_holder_with_the_name_of_another_is_refused(pool: PgPool) {
    let (config, _) = config(&pool, "").await;
    let program = Program::new().holder(Arc::new(Lessons::default())).holder(Arc::new(Lessons::default()));
    let refused = Embedded::start_with(config, program, Default::default()).await.unwrap_err();
    assert!(refused.to_string().contains("\"lessons\""), "{refused}");
}

/// With `[http.acme]` the process answers the CA and has the certificates, for kernoid's listener and the program's.
#[sqlx::test(migrations = false)]
async fn certificates_come_from_acme(pool: PgPool) {
    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};

    let port = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (https, plain) = (port(), port());
    // A name no CA issues for, so that none is asked.
    let host = "music.test";
    let acme = format!(
        "[http]\nlisten = \"{https}\"\n[http.acme]\nterms_agreed = true\nhttp_listen = \"{plain}\"\n\
         directory = \"https://127.0.0.1:1/directory\""
    );
    let (settings, _) = config(&pool, &acme).await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let kernoid = Embedded::start(settings.clone(), shutdown.clone()).await.unwrap();
    let state = kernoid.state();
    state.identity.add_instance("Music", &DomainName::parse(host).unwrap(), "test").await.unwrap();

    let client = kernoid_http::Client::builder().resolve(host, plain.ip()).build().unwrap();
    sqlx::query!(
        "INSERT INTO acme_challenges (token, key_authorization, expires_at)
         VALUES ('tok-1', 'tok-1.thumbprint', now() + interval '1 hour')"
    )
    .execute(&state.db)
    .await
    .unwrap();
    let asked = format!("http://{host}:{}/.well-known/acme-challenge/tok-1", plain.port());
    let answer = client.get(asked).send().await.unwrap();
    assert_eq!(answer.text(1024).await.unwrap(), "tok-1.thumbprint");

    // A certificate as the worker keeps it is what the listener serves.
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let issued = Params::new([host]).self_signed(&key).unwrap();
    let main = kernoid_server::stores::main_keys(&settings).unwrap();
    let sealed =
        main.seal_secret(kernoid_store::Purpose::TlsKey, b"kernoid/tls-key/v1/music.test", key.pkcs8_der()).unwrap();
    sqlx::query!(
        "INSERT INTO tls_certificates (domain, chain_pem, key_sealed, not_after)
         VALUES ('music.test', $1, $2, now() + interval '60 days')",
        issued.pem(),
        sealed,
    )
    .execute(&state.db)
    .await
    .unwrap();
    assert_eq!(kernoid.certificates().expect("with [http.acme]").refresh().await.unwrap(), 1);
    let serving = tokio::spawn({
        let (kernoid, shutdown) = (kernoid.clone(), shutdown.clone());
        let app = kernoid.router(Router::new().route("/hello", get(async || "hello")));
        async move { kernoid.serve(app, shutdown).await }
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(issued.der().to_vec())).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = kernoid_http::Client::builder().tls(tls).resolve(host, https.ip()).build().unwrap();
    let mut answer = None;
    for _ in 0..100 {
        answer = client.get(format!("https://{host}:{}/hello", https.port())).send().await.ok();
        if answer.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(answer.expect("served over TLS").text(1024).await.unwrap(), "hello");
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), serving).await.unwrap().unwrap().unwrap();

    // Wrong settings stop the program at its start.
    let mut wrong = settings;
    wrong.http.acme.as_mut().unwrap().terms_agreed = false;
    let refused = Embedded::start(wrong, Default::default()).await.unwrap_err();
    assert!(refused.to_string().contains("terms_agreed"), "{refused}");
}
