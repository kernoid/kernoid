// SPDX-License-Identifier: AGPL-3.0-or-later
//! For programs on axum: the routes of the login (`/auth/login`, `/auth/callback`, `/auth/logout`,
//! `/auth/backchannel-logout`) and the extractor [`Authenticated`], which gives a handler who is logged in – from the
//! session cookie of the program's web app, or from an access token its apps send as `Authorization: Bearer`.
//!
//! The session cookie is HttpOnly and `SameSite=Lax`; requests that change something and carry it must also carry the
//! header `kernoid-csrf` and come from the program's origin, as kernoid's own web app does (KPR 0003, 13).
//!
//! `401` says that a login or a token does not count, and an app sends people to log in for it. Where that cannot be told
//! – the store of the sessions fails, the provider's keys cannot be fetched – the answer is `503` or `502`.

use std::sync::Arc;

use axum::{
    Form, Json, Router,
    extract::{FromRef, FromRequestParts, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::{
    relying::{AuthError, Pending, Principal, RelyingParty},
    sessions::{SESSION_LIFETIME, Session, Sessions, Unavailable},
};

/// The header a request with the session cookie must carry when it changes something.
pub const CSRF_HEADER: &str = "kernoid-csrf";

/// The login of a program: its relying party and where its sessions are kept. Put it into the router's state.
#[derive(Debug, Clone)]
pub struct Auth {
    relying: RelyingParty,
    sessions: Arc<dyn Sessions>,
    /// The program's origin, from `redirect_uri`.
    origin: String,
    /// Cookies with `Secure` and the `__Host-` prefix – whenever the program is reached over HTTPS.
    secure: bool,
    lifetime: SignedDuration,
    after_logout: Option<String>,
    after_failure: Option<String>,
    service_accounts: bool,
}

/// A login that came to nothing: what is said of it, and to whom.
struct Failure {
    status: StatusCode,
    /// For programs.
    detail: String,
    /// For people.
    page: &'static str,
    /// The `error` where the program sends people ([`Auth::with_after_failure`]).
    code: String,
}

impl Failure {
    fn not_started_here(detail: &str) -> Failure {
        Failure {
            status: StatusCode::BAD_REQUEST,
            detail: detail.into(),
            page: "This login was not started in this browser, or it took too long.",
            code: "invalid_request".into(),
        }
    }

    fn unavailable(status: StatusCode, detail: &str) -> Failure {
        Failure {
            status,
            detail: detail.into(),
            page: "Logging in is not possible at the moment. Please try again later.",
            code: "temporarily_unavailable".into(),
        }
    }
}

impl From<&AuthError> for Failure {
    fn from(error: &AuthError) -> Failure {
        match error {
            AuthError::Provider(_) | AuthError::Settings(_) => {
                tracing::warn!(%error, "login failed");
                Failure::unavailable(StatusCode::BAD_GATEWAY, PROVIDER_FAILED)
            }
            _ => {
                tracing::info!(%error, "login refused");
                let failure = Failure::not_started_here(&error.to_string());
                let AuthError::Denied(code) = error else { return failure };
                let page = match code.as_str() {
                    "access_denied" => "The login was cancelled, or your account may not use this program.",
                    _ => "The login was refused.",
                };
                Failure { page, code: code.clone(), ..failure }
            }
        }
    }
}

const PROVIDER_FAILED: &str = "the identity provider cannot be used";

impl Auth {
    pub fn new(relying: RelyingParty, sessions: Arc<dyn Sessions>) -> Self {
        let redirect = Url::parse(&relying.settings().redirect_uri).expect("RelyingParty::new checked redirect_uri");
        Self {
            origin: redirect.origin().ascii_serialization(),
            secure: redirect.scheme() == "https",
            relying,
            sessions,
            lifetime: SESSION_LIFETIME,
            after_logout: None,
            after_failure: None,
            service_accounts: false,
        }
    }

    /// How long a session lasts (8 hours unless set). The [`Principal`] of a session is that of the login: roles given or
    /// taken away since count from the next login on, so this is also how long they may lag behind. Ending the account's
    /// sessions at the provider ends those of the program at once (back-channel logout).
    pub fn with_lifetime(mut self, lifetime: SignedDuration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Where people land after logging out, e.g. `https://music.example.org/goodbye`: the provider sends them there
    /// once it has ended its own login (`post_logout_redirect_uri`). The application must have this address among
    /// those the provider may send people to after a logout. Without it, they stay on the provider's page.
    pub fn with_after_logout(mut self, url: impl Into<String>) -> Self {
        self.after_logout = Some(url.into());
        self
    }

    /// Where people land after a login that was cancelled, refused or failed: a path of the program (`/welcome`) or a URL.
    /// It is given what happened as `error` – the provider's word, `access_denied` when the person cancelled or may not use
    /// the program; `invalid_request` for a login this browser did not start or that took too long;
    /// `temporarily_unavailable` when the provider or the store of the sessions fails. It must not start a login by itself,
    /// or people go round in circles. Without it, browsers get a plain page that says so, everyone else JSON.
    pub fn with_after_failure(mut self, url: impl Into<String>) -> Self {
        self.after_failure = Some(url.into());
        self
    }

    /// Lets the project's service accounts in, too: software with a token of its own. Without it [`Authenticated`] is a
    /// person, and a service account gets `403` – any of a tenant that may use the project gets such a token, with a role in
    /// it or without. A program that calls this looks at [`Principal::service`] and at the roles.
    pub fn with_service_accounts(mut self) -> Self {
        self.service_accounts = true;
        self
    }

    pub fn relying_party(&self) -> &RelyingParty {
        &self.relying
    }

    fn cookie_name(&self) -> &'static str {
        if self.secure { "__Host-kernoid-auth" } else { "kernoid-auth" }
    }

    fn pending_name(&self) -> &'static str {
        if self.secure { "__Host-kernoid-auth-login" } else { "kernoid-auth-login" }
    }

    fn cookie(&self, name: &str, value: &str, max_age: i64) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"))
            .expect("cookie values are base64url")
    }

    /// The routes below `/auth/`, for any router whose state gives an [`Auth`].
    pub fn routes<S>() -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
        Auth: FromRef<S>,
    {
        Router::new()
            .route("/auth/login", get(login))
            .route("/auth/callback", get(callback))
            .route("/auth/logout", post(logout))
            .route("/auth/backchannel-logout", post(backchannel_logout))
    }

    /// Who is behind a request: an access token, or the session cookie (with the check against cross-site requests) – a
    /// person, unless service accounts are let in ([`Auth::with_service_accounts`]).
    #[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
    pub async fn principal(&self, method: &Method, headers: &HeaderMap) -> Result<Principal, Response> {
        if let Some(token) = bearer(headers) {
            let principal = match self.relying.verify_access_token(&token).await {
                Ok(principal) => principal,
                Err(error @ AuthError::Token(_)) => {
                    tracing::debug!(%error, "access token refused");
                    return Err(unauthorized("the access token is not valid"));
                }
                Err(error) => {
                    tracing::warn!(%error, "an access token cannot be checked");
                    return Err(problem(StatusCode::BAD_GATEWAY, PROVIDER_FAILED));
                }
            };
            if principal.service && !self.service_accounts {
                return Err(problem(StatusCode::FORBIDDEN, "service accounts are not let in here"));
            }
            return Ok(principal);
        }
        let Some(id) = cookie(headers, self.cookie_name()) else { return Err(unauthorized("not logged in")) };
        let session = match self.sessions.get(&id).await {
            Ok(Some(session)) => session,
            Ok(None) => return Err(unauthorized("the session has ended")),
            Err(Unavailable) => {
                return Err(problem(StatusCode::SERVICE_UNAVAILABLE, "the session cannot be read; try again later"));
            }
        };
        if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) && !self.same_origin(headers) {
            return Err(problem(
                StatusCode::FORBIDDEN,
                "a request with the session cookie needs the header kernoid-csrf",
            ));
        }
        Ok(session.principal)
    }

    fn same_origin(&self, headers: &HeaderMap) -> bool {
        let origin = headers.get(header::ORIGIN).and_then(|value| value.to_str().ok());
        headers.contains_key(CSRF_HEADER) && origin.is_none_or(|origin| origin == self.origin)
    }

    /// Answers a login that came to nothing; it was to lead to `next`.
    fn failed(&self, headers: &HeaderMap, failure: Failure, next: &str) -> Response {
        if let Some(after) = &self.after_failure {
            match Url::parse(&self.origin).and_then(|origin| origin.join(after)) {
                Ok(mut url) => {
                    url.query_pairs_mut().append_pair("error", &failure.code);
                    return Redirect::to(url.as_str()).into_response();
                }
                Err(error) => tracing::warn!(%error, after, "with_after_failure names no URL"),
            }
        }
        let accept = headers.get_all(header::ACCEPT).iter().filter_map(|value| value.to_str().ok());
        if !accept.into_iter().any(|accept| accept.to_ascii_lowercase().contains("text/html")) {
            return problem(failure.status, &failure.detail);
        }
        // Nothing in it comes from the request but `next`, percent-encoded.
        let next: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
        let body = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Not logged in</title>\
             <meta name=\"viewport\" content=\"width=device-width\"><meta name=\"color-scheme\" content=\"light dark\"></head>\
             <body><h1>Not logged in</h1><p>{}</p><p><a href=\"login?next={next}\">Log in</a></p></body></html>",
            failure.page
        );
        let policy = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'";
        let headers = [(header::CACHE_CONTROL, "no-store"), (header::CONTENT_SECURITY_POLICY, policy)];
        (failure.status, headers, Html(body)).into_response()
    }
}

/// Who is logged in; a handler that takes it answers `401` to anyone else, and `403` to service accounts unless the program
/// lets them in ([`Auth::with_service_accounts`]).
#[derive(Debug, Clone)]
pub struct Authenticated(pub Principal);

impl<S> FromRequestParts<S> for Authenticated
where
    S: Send + Sync,
    Auth: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let auth = Auth::from_ref(state);
        auth.principal(&parts.method, &parts.headers).await.map(Self)
    }
}

#[derive(Debug, Deserialize)]
struct LoginQuery {
    #[serde(default)]
    next: Option<String>,
}

async fn login(State(auth): State<Auth>, headers: HeaderMap, Query(query): Query<LoginQuery>) -> Response {
    let next = query.next.as_deref().unwrap_or("/");
    match auth.relying.start(next).await {
        Ok(start) => {
            let mut response = Redirect::to(&start.url).into_response();
            let pending = auth.cookie(auth.pending_name(), &start.pending.encode(), 600);
            response.headers_mut().append(header::SET_COOKIE, pending);
            response
        }
        Err(error) => auth.failed(&headers, (&error).into(), next),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn callback(State(auth): State<Auth>, headers: HeaderMap, Query(query): Query<CallbackQuery>) -> Response {
    let Some(pending) = cookie(&headers, auth.pending_name()).and_then(|value| Pending::decode(&value)) else {
        return auth.failed(&headers, Failure::not_started_here("no login was started in this browser"), "/");
    };
    let result = match (query.code, query.state, query.error) {
        (_, _, Some(error)) => Err(AuthError::Denied(error)),
        (Some(code), Some(state), None) => auth.relying.finish(&pending, &code, &state).await,
        _ => Err(AuthError::State),
    };
    let login = match result {
        Ok(login) => login,
        Err(error) => return auth.failed(&headers, (&error).into(), &pending.next),
    };
    let id = match kernoid_crypt::secret::token().map_err(AuthError::from) {
        Ok(id) => id,
        Err(error) => return auth.failed(&headers, (&error).into(), &pending.next),
    };
    // The session this browser had until now ends: its cookie is replaced below.
    let ended = match cookie(&headers, auth.cookie_name()) {
        Some(before) => auth.sessions.remove(&before).await,
        None => Ok(()),
    };
    if ended.is_err() || auth.sessions.put(&id, Session::new(login, auth.lifetime)).await.is_err() {
        // No cookie for a session nobody knows: it would only lead back to the login, again and again.
        let detail = "the session could not be kept; try again later";
        let failure = Failure::unavailable(StatusCode::SERVICE_UNAVAILABLE, detail);
        return auth.failed(&headers, failure, &pending.next);
    }
    let mut response = Redirect::to(&auth.relying.own_path(&pending.next)).into_response();
    let lifetime = auth.lifetime.as_secs();
    response.headers_mut().append(header::SET_COOKIE, auth.cookie(auth.cookie_name(), &id, lifetime));
    response.headers_mut().append(header::SET_COOKIE, auth.cookie(auth.pending_name(), "", 0));
    response
}

/// Ends the program's session; answers where to go to end the provider's login too (`{"next": …}`), if it can.
async fn logout(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    if !auth.same_origin(&headers) {
        return problem(StatusCode::FORBIDDEN, "logging out needs the header kernoid-csrf");
    }
    let mut hint = None;
    if let Some(id) = cookie(&headers, auth.cookie_name()) {
        let session = auth.sessions.get(&id).await;
        if session.is_err() || auth.sessions.remove(&id).await.is_err() {
            return problem(StatusCode::SERVICE_UNAVAILABLE, "the session could not be ended; try again later");
        }
        hint = session.ok().flatten().map(|session| session.id_token);
    }
    let next = auth.relying.logout_url(hint.as_deref(), auth.after_logout.as_deref()).await.ok().flatten();
    let mut response = Json(json!({ "next": next })).into_response();
    response.headers_mut().append(header::SET_COOKIE, auth.cookie(auth.cookie_name(), "", 0));
    response
}

#[derive(Deserialize)]
struct LogoutForm {
    logout_token: String,
}

/// The provider ends logins (OpenID Connect Back-Channel Logout 1.0, 2.8).
async fn backchannel_logout(State(auth): State<Auth>, Form(form): Form<LogoutForm>) -> Response {
    let mut response = match auth.relying.check_logout_token(&form.logout_token).await {
        Ok(token) => {
            let logout = &token.logout;
            match auth.sessions.remove_logins(logout.subject.as_deref(), logout.session.as_deref()).await {
                Ok(ended) => {
                    auth.relying.logged_out(&token).await;
                    tracing::info!(ended, "back-channel logout");
                    StatusCode::OK.into_response()
                }
                // The provider tries again; the token still counts.
                Err(_) => problem(StatusCode::SERVICE_UNAVAILABLE, "the sessions could not be ended"),
            }
        }
        Err(error @ (AuthError::Provider(_) | AuthError::Settings(_))) => {
            tracing::warn!(%error, "a logout token cannot be checked");
            // The provider tries again.
            problem(StatusCode::SERVICE_UNAVAILABLE, PROVIDER_FAILED)
        }
        Err(error) => {
            tracing::info!(%error, "logout token refused");
            (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_request" }))).into_response()
        }
    };
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim().to_owned())
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
        .filter(|value| !value.is_empty())
}

fn problem(status: StatusCode, detail: &str) -> Response {
    let body = json!({ "type": "about:blank", "title": status.canonical_reason(), "status": status.as_u16(),
        "detail": detail });
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    response
}

fn unauthorized(detail: &str) -> Response {
    problem(StatusCode::UNAUTHORIZED, detail)
}
