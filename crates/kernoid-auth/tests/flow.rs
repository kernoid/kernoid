// SPDX-License-Identifier: AGPL-3.0-or-later
//! The whole login of a program against a provider in the test: discovery, PKCE, the ID token, the session cookie and
//! its protection against cross-site requests, access tokens, and back-channel logout.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use axum::{
    Form, Json, Router,
    body::Body,
    extract::State,
    http::{Request, StatusCode, header},
    routing::{get, post},
};
use kernoid_auth::{
    relying::{RelyingParty, Settings},
    sessions::{BoxFuture, MemorySessions, Session, Sessions, Unavailable},
    web::{Auth, Authenticated},
};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use tower::ServiceExt;

const CLIENT: &str = "music";

/// A provider: it signs with one RSA key and hands out tokens for the codes the test registers.
#[derive(Clone)]
struct Provider {
    issuer: String,
    /// Where it says userinfo is.
    userinfo_at: Arc<Mutex<String>>,
    key: Arc<KeyPair>,
    /// code → (PKCE challenge, nonce)
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    /// How often its keys were fetched.
    fetched: Arc<AtomicUsize>,
    /// How many of these fetches find no key yet.
    keyless: Arc<AtomicUsize>,
    /// What userinfo says; nothing: it fails.
    userinfo: Arc<Mutex<Option<Value>>>,
}

impl Provider {
    fn sign(&self, typ: &str, claims: &Value) -> String {
        self.sign_as("k1", typ, claims)
    }

    fn sign_as(&self, kid: &str, typ: &str, claims: &Value) -> String {
        let header = json!({ "alg": "RS256", "kid": kid, "typ": typ });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
        );
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut signature).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn claims(&self) -> Value {
        let now = jiff::Timestamp::now().as_second();
        json!({ "iss": self.issuer, "sub": "account-1", "aud": CLIENT, "iat": now, "exp": now + 300, "sid": "login-1",
            "urn:kernoid:tenant": "tenant-1",
            "urn:kernoid:project:roles": { "librarian": { "tenant-1": "School" } } })
    }

    /// A logout token for the login every token of this provider names.
    fn logout_token(&self, typ: &str, change: impl FnOnce(&mut Value)) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut claims = json!({ "iss": self.issuer, "aud": CLIENT, "iat": now, "exp": now + 120, "jti": "j1",
            "sub": "account-1", "events": { "http://schemas.openid.net/event/backchannel-logout": {} } });
        change(&mut claims);
        self.sign(typ, &claims)
    }

    fn access_token(&self) -> String {
        self.sign("at+jwt", &self.claims())
    }
}

async fn discovery(State(provider): State<Provider>) -> Json<Value> {
    let issuer = &provider.issuer;
    Json(json!({ "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/keys"),
        "end_session_endpoint": format!("{issuer}/logout"), "userinfo_endpoint": *provider.userinfo_at.lock().unwrap() }))
}

async fn keys(State(provider): State<Provider>) -> Json<Value> {
    if provider.fetched.fetch_add(1, Ordering::SeqCst) < provider.keyless.load(Ordering::SeqCst) {
        return Json(json!({ "keys": [] }));
    }
    let public = provider.key.public_key();
    Json(json!({ "keys": [{ "kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()) }] }))
}

async fn userinfo(State(provider): State<Provider>, headers: axum::http::HeaderMap) -> (StatusCode, Json<Value>) {
    let known =
        headers.get(header::AUTHORIZATION).is_some_and(|value| value.to_str().unwrap().starts_with("Bearer ey"));
    match provider.userinfo.lock().unwrap().clone().filter(|_| known) {
        Some(claims) => (StatusCode::OK, Json(claims)),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_token" }))),
    }
}

async fn token(
    State(provider): State<Provider>,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let Some((challenge, nonce)) = provider.codes.lock().unwrap().remove(&form["code"]) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" })));
    };
    if !kernoid_crypt::pkce::verify(&form["code_verifier"], &challenge) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" })));
    }
    let mut claims = provider.claims();
    claims["nonce"] = json!(nonce);
    let id_token = provider.sign("JWT", &claims);
    (
        StatusCode::OK,
        Json(json!({ "id_token": id_token, "access_token": provider.access_token(), "token_type": "Bearer" })),
    )
}

async fn provider() -> Provider {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider {
        userinfo_at: Arc::new(Mutex::new(format!("{issuer}/userinfo"))),
        issuer,
        key: Arc::new(KeyPair::generate(KeySize::Rsa2048).unwrap()),
        codes: Default::default(),
        fetched: Default::default(),
        keyless: Default::default(),
        userinfo: Arc::new(Mutex::new(Some(json!({ "sub": "account-1", "name": "Ada" })))),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/keys", get(keys))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(provider.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    provider
}

fn program(provider: &Provider) -> Router {
    program_with(Auth::new(relying(provider), Arc::new(MemorySessions::new())))
}

fn relying(provider: &Provider) -> RelyingParty {
    let settings = Settings {
        issuer: provider.issuer.clone(),
        client_id: CLIENT.into(),
        client_secret: Some("secret".into()),
        redirect_uri: "http://music.test/auth/callback".into(),
        scopes: vec!["profile".into(), "urn:kernoid:project:roles".into()],
        roles_claim: None,
        allow_private: true,
        trust_proxy: false,
    };
    RelyingParty::new(settings).unwrap()
}

fn program_with(auth: Auth) -> Router {
    Router::new()
        .route(
            "/me",
            get(|Authenticated(who): Authenticated| async move {
                let librarian = who.has_role("librarian");
                format!("{} {} {librarian}", who.subject, who.tenant.unwrap_or_default())
            })
            .post(|Authenticated(who): Authenticated| async move { who.subject }),
        )
        .route("/name", get(|Authenticated(who): Authenticated| async move { who.name.unwrap_or_default() }))
        .merge(Auth::routes())
        .with_state(auth)
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    (parts.status, parts.headers, String::from_utf8(body.to_vec()).unwrap())
}

fn cookie(headers: &axum::http::HeaderMap, name: &str) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .find(|value| value.starts_with(&format!("{name}=")))
        .and_then(|value| value.split(';').next())
        .unwrap()
        .to_owned()
}

fn query(url: &str, name: &str) -> String {
    url::Url::parse(url).unwrap().query_pairs().find(|(key, _)| key == name).unwrap().1.into_owned()
}

#[tokio::test]
async fn a_program_logs_in_keeps_a_session_and_ends_it() {
    let provider = provider().await;
    let app = program(&provider);

    // The login begins: to the provider, with PKCE, and a cookie for the way back.
    let (status, headers, _) = send(&app, Request::get("/auth/login?next=/library").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers[header::LOCATION].to_str().unwrap().to_owned();
    assert!(location.starts_with(&format!("{}/authorize?", provider.issuer)));
    assert_eq!(query(&location, "code_challenge_method"), "S256");
    assert_eq!(query(&location, "scope"), "openid profile urn:kernoid:project:roles");
    let pending = cookie(&headers, "kernoid-auth-login");
    let state = query(&location, "state");
    provider.codes.lock().unwrap().insert("c1".into(), (query(&location, "code_challenge"), query(&location, "nonce")));

    // A callback with another state is refused.
    let wrong = Request::get("/auth/callback?code=c1&state=other").header(header::COOKIE, &pending).body(Body::empty());
    assert_eq!(send(&app, wrong.unwrap()).await.0, StatusCode::BAD_REQUEST);
    // So is one without the cookie of the browser that began.
    let foreign = Request::get(format!("/auth/callback?code=c1&state={state}")).body(Body::empty()).unwrap();
    assert_eq!(send(&app, foreign).await.0, StatusCode::BAD_REQUEST);

    // The way back: the code exchanged, the ID token checked, a session.
    let back = Request::get(format!("/auth/callback?code=c1&state={state}")).header(header::COOKIE, &pending);
    let (status, headers, body) = send(&app, back.body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(headers[header::LOCATION], "/library");
    let session = cookie(&headers, "kernoid-auth");

    let me = || Request::get("/me").header(header::COOKIE, &session).body(Body::empty()).unwrap();
    assert_eq!(send(&app, me()).await.2, "account-1 tenant-1 true");
    // Changing something with the cookie needs the CSRF header, from the program's origin.
    let post = |csrf: bool, origin: &str| {
        let mut request = Request::post("/me").header(header::COOKIE, &session).header(header::ORIGIN, origin);
        if csrf {
            request = request.header("kernoid-csrf", "1");
        }
        request.body(Body::empty()).unwrap()
    };
    assert_eq!(send(&app, post(false, "http://music.test")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, post(true, "https://evil.test")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, post(true, "http://music.test")).await.0, StatusCode::OK);

    // The apps send access tokens.
    let bearer = |token: &str| {
        Request::get("/me").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap()
    };
    assert_eq!(send(&app, bearer(&provider.access_token())).await.0, StatusCode::OK);
    let mut foreign = provider.claims();
    foreign["aud"] = json!("another-app");
    assert_eq!(send(&app, bearer(&provider.sign("at+jwt", &foreign))).await.0, StatusCode::UNAUTHORIZED);
    // An ID token is no access token.
    assert_eq!(send(&app, bearer(&provider.sign("JWT", &provider.claims()))).await.0, StatusCode::UNAUTHORIZED);

    // The provider ends the login: the session goes with it.
    let now = jiff::Timestamp::now().as_second();
    let logout = provider.sign(
        "logout+jwt",
        &json!({ "iss": provider.issuer, "aud": CLIENT, "iat": now, "jti": "j1", "sid": "login-1",
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} } }),
    );
    let request = Request::post("/auth/backchannel-logout")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("logout_token={logout}")))
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::OK);
    assert_eq!(send(&app, me()).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logging_out_ends_the_session_and_names_the_provider() {
    let provider = provider().await;
    let app = program(&provider);
    let (_, headers, _) = send(&app, Request::get("/auth/login").body(Body::empty()).unwrap()).await;
    let location = headers[header::LOCATION].to_str().unwrap().to_owned();
    let pending = cookie(&headers, "kernoid-auth-login");
    provider.codes.lock().unwrap().insert("c2".into(), (query(&location, "code_challenge"), query(&location, "nonce")));
    let back = Request::get(format!("/auth/callback?code=c2&state={}", query(&location, "state")))
        .header(header::COOKIE, &pending)
        .body(Body::empty())
        .unwrap();
    let (_, headers, _) = send(&app, back).await;
    let session = cookie(&headers, "kernoid-auth");

    let out = |csrf: bool| {
        let mut request = Request::post("/auth/logout").header(header::COOKIE, &session);
        if csrf {
            request = request.header("kernoid-csrf", "1");
        }
        request.body(Body::empty()).unwrap()
    };
    assert_eq!(send(&app, out(false)).await.0, StatusCode::FORBIDDEN);
    let (status, _, body) = send(&app, out(true)).await;
    assert_eq!(status, StatusCode::OK);
    let next: Value = serde_json::from_str(&body).unwrap();
    assert!(
        next["next"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{}/logout?client_id=music&id_token_hint=", provider.issuer))
    );
    let me = Request::get("/me").header(header::COOKIE, &session).body(Body::empty()).unwrap();
    assert_eq!(send(&app, me).await.0, StatusCode::UNAUTHORIZED);
}

/// Logs in and gives the answer to the callback; the browser sends `cookies` along.
async fn log_in(app: &Router, provider: &Provider, next: &str, cookies: &str) -> (StatusCode, axum::http::HeaderMap) {
    let (_, headers, _) =
        send(app, Request::get(format!("/auth/login?next={next}")).body(Body::empty()).unwrap()).await;
    let location = headers[header::LOCATION].to_str().unwrap().to_owned();
    let pending = cookie(&headers, "kernoid-auth-login");
    provider.codes.lock().unwrap().insert("c".into(), (query(&location, "code_challenge"), query(&location, "nonce")));
    let back = Request::get(format!("/auth/callback?code=c&state={}", query(&location, "state")))
        .header(header::COOKIE, format!("{pending}; {cookies}"));
    let (status, headers, _) = send(app, back.body(Body::empty()).unwrap()).await;
    (status, headers)
}

async fn who(app: &Router, session: &str) -> StatusCode {
    send(app, Request::get("/me").header(header::COOKIE, session).body(Body::empty()).unwrap()).await.0
}

#[tokio::test]
async fn after_the_login_nobody_is_sent_elsewhere() {
    let provider = provider().await;
    let app = program(&provider);
    for next in ["/%5Cevil.example", "/%09/evil.example", "//evil.example", "/x%0Ay", "/.//evil.example"] {
        let (status, headers) = log_in(&app, &provider, next, "").await;
        assert_eq!((status, headers[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/"), "{next}");
    }
}

/// kernoid keeps the name out of the ID token: it comes from userinfo.
#[tokio::test]
async fn a_program_knows_the_name_of_who_logged_in() {
    let provider = provider().await;
    let app = program(&provider);
    let someone_else = json!({ "sub": "account-2", "name": "Eve" });
    for (said, name) in [
        (Some(json!({ "sub": "account-1", "name": "Ada" })), "Ada"),
        // Not about the person, or no answer at all: logged in, without a name.
        (Some(someone_else), ""),
        (Some(json!({ "name": "Eve" })), ""),
        (None, ""),
    ] {
        *provider.userinfo.lock().unwrap() = said.clone();
        let (status, headers) = log_in(&app, &provider, "/", "").await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{said:?}");
        let session = cookie(&headers, "kernoid-auth");
        let request = Request::get("/name").header(header::COOKIE, session).body(Body::empty()).unwrap();
        assert_eq!(send(&app, request).await.2, name, "{said:?}");
    }
}

#[tokio::test]
async fn a_useless_userinfo_address_ends_no_login() {
    let provider = provider().await;
    *provider.userinfo_at.lock().unwrap() = "ftp://elsewhere.test/userinfo".into();
    assert_eq!(log_in(&program(&provider), &provider, "/", "").await.0, StatusCode::SEE_OTHER);
}

/// A provider that makes its key with its first token: the login that fetched the keys before goes through.
#[tokio::test]
async fn a_key_made_during_the_first_login_is_fetched() {
    let provider = provider().await;
    provider.keyless.store(1, Ordering::SeqCst);
    let (status, _) = log_in(&program(&provider), &provider, "/", "").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(provider.fetched.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unknown_keys_do_not_have_the_provider_asked_each_time() {
    let provider = provider().await;
    let app = program(&provider);
    let bearer = |token: String| {
        Request::get("/me").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap()
    };
    let requests = (0..20).map(|n| {
        let request = bearer(provider.sign_as(&format!("made-up-{n}"), "at+jwt", &provider.claims()));
        let app = app.clone();
        tokio::spawn(async move { send(&app, request).await.0 })
    });
    for request in requests.collect::<Vec<_>>() {
        assert_eq!(request.await.unwrap(), StatusCode::UNAUTHORIZED);
    }
    // Once to know the provider, and once more for all the unknown keys.
    assert_eq!(provider.fetched.load(Ordering::SeqCst), 2);
    assert_eq!(send(&app, bearer(provider.access_token())).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_logout_token_counts_once_and_not_for_ever() {
    let provider = provider().await;
    let app = program(&provider);
    let logout = async |token: String| {
        let request = Request::post("/auth/backchannel-logout")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("logout_token={token}")));
        send(&app, request.unwrap()).await.0
    };
    let now = jiff::Timestamp::now().as_second();
    let (_, headers) = log_in(&app, &provider, "/", "").await;
    let session = cookie(&headers, "kernoid-auth");
    for (what, token) in [
        ("expired", provider.logout_token("logout+jwt", |claims| claims["exp"] = json!(now - 600))),
        (
            "old, without an end",
            provider.logout_token("logout+jwt", |claims| {
                claims["iat"] = json!(now - 3600);
                claims.as_object_mut().unwrap().remove("exp");
            }),
        ),
        ("without an id", provider.logout_token("logout+jwt", |claims| claims["jti"] = Value::Null)),
        ("without a time", provider.logout_token("logout+jwt", |claims| claims["iat"] = Value::Null)),
        ("an access token", provider.logout_token("at+jwt", |_| {})),
    ] {
        assert_eq!(logout(token).await, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(who(&app, &session).await, StatusCode::OK, "{what}");
    }
    let token = provider.logout_token("logout+jwt", |_| {});
    assert_eq!(logout(token.clone()).await, StatusCode::OK);
    assert_eq!(who(&app, &session).await, StatusCode::UNAUTHORIZED);
    // Sent again by someone who saw it: whoever has logged in meanwhile stays.
    let (_, headers) = log_in(&app, &provider, "/", "").await;
    let session = cookie(&headers, "kernoid-auth");
    assert_eq!(logout(token).await, StatusCode::BAD_REQUEST);
    assert_eq!(who(&app, &session).await, StatusCode::OK);
}

#[tokio::test]
async fn a_new_login_replaces_the_session_of_the_browser() {
    let provider = provider().await;
    let app = program(&provider);
    let (_, headers) = log_in(&app, &provider, "/", "").await;
    let first = cookie(&headers, "kernoid-auth");
    let (_, headers) = log_in(&app, &provider, "/", &first).await;
    assert_eq!(who(&app, &first).await, StatusCode::UNAUTHORIZED);
    assert_eq!(who(&app, &cookie(&headers, "kernoid-auth")).await, StatusCode::OK);
}

/// A store whose database is gone.
#[derive(Debug)]
struct Broken;

impl Sessions for Broken {
    fn put<'a>(&'a self, _: &'a str, _: Session) -> BoxFuture<'a, Result<(), Unavailable>> {
        Box::pin(async { Err(Unavailable) })
    }

    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<Session>> {
        Box::pin(async { None })
    }

    fn remove<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), Unavailable>> {
        Box::pin(async { Err(Unavailable) })
    }

    fn remove_logins<'a>(
        &'a self,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BoxFuture<'a, Result<usize, Unavailable>> {
        Box::pin(async { Err(Unavailable) })
    }
}

#[tokio::test]
async fn a_failing_store_is_said_and_leads_into_no_loop() {
    let provider = provider().await;
    let app = program_with(Auth::new(relying(&provider), Arc::new(Broken)));
    let (status, headers) = log_in(&app, &provider, "/", "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!headers.contains_key(header::SET_COOKIE) && !headers.contains_key(header::LOCATION));
    // The provider is told that nobody was logged out, and its next attempt with the same token is taken.
    for _ in 0..2 {
        let request = Request::post("/auth/backchannel-logout")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("logout_token={}", provider.logout_token("logout+jwt", |_| {}))));
        assert_eq!(send(&app, request.unwrap()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test]
async fn after_logging_out_the_browser_lands_where_the_program_says() {
    let provider = provider().await;
    let goodbye = "https://music.example.org/goodbye?from=music";
    let auth = Auth::new(relying(&provider), Arc::new(MemorySessions::new())).with_after_logout(goodbye);
    let app = program_with(auth);
    let (_, headers) = log_in(&app, &provider, "/", "").await;
    let out = Request::post("/auth/logout")
        .header(header::COOKIE, cookie(&headers, "kernoid-auth"))
        .header("kernoid-csrf", "1")
        .body(Body::empty());
    let (_, _, body) = send(&app, out.unwrap()).await;
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(query(answer["next"].as_str().unwrap(), "post_logout_redirect_uri"), goodbye);
}
