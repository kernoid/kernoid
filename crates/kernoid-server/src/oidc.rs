// SPDX-License-Identifier: AGPL-3.0-or-later
//! OpenID Connect over HTTP, at the paths ZITADEL uses: discovery, JWKS, authorize, token, userinfo – and the two
//! routes the login UI needs to finish an auth request with its session (`/v1/auth-requests/{id}`). The protocol
//! endpoints answer in OAuth's error format (`{"error", "error_description"}`), the `/v1` routes with problem details.

use axum::{
    Form, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use kernoid_accounts::{IdentityError, InstanceInfo};
use kernoid_codec::base64::STANDARD;
use kernoid_passport::{
    Answer, AuthRequestInfo, AuthorizeRequest, Authorized, EndSession, EndSessionRequest, OidcError, TokenRequest,
    discovery,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{AppState, CurrentInstance, Problem, sessions};

/// `/v1` errors as problem details.
pub(crate) fn problem(error: OidcError) -> Response {
    crate::errors::Failure::from(error).into_response()
}

/// Protocol errors in OAuth's format (RFC 6749, 5.2).
fn oauth_error(error: OidcError) -> Response {
    let (status, code) = match &error {
        OidcError::InvalidClient => (StatusCode::UNAUTHORIZED, "invalid_client"),
        OidcError::InvalidGrant(_) => (StatusCode::BAD_REQUEST, "invalid_grant"),
        OidcError::UnsupportedGrantType => (StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        OidcError::InvalidScope => (StatusCode::BAD_REQUEST, "invalid_scope"),
        OidcError::InvalidToken => (StatusCode::UNAUTHORIZED, "invalid_token"),
        OidcError::AuthorizationPending => (StatusCode::BAD_REQUEST, "authorization_pending"),
        OidcError::SlowDown => (StatusCode::BAD_REQUEST, "slow_down"),
        OidcError::ExpiredToken => (StatusCode::BAD_REQUEST, "expired_token"),
        OidcError::DeviceDenied => (StatusCode::BAD_REQUEST, "access_denied"),
        OidcError::Internal(message) => {
            tracing::error!(%message, "oidc");
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        _ => (StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let description = match &error {
        OidcError::Internal(_) => "try again later".to_owned(),
        error => error.to_string(),
    };
    let mut response =
        (status, no_store(), Json(json!({ "error": code, "error_description": description }))).into_response();
    match code {
        "invalid_client" => {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"kernoid\""));
        }
        "invalid_token" => {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer error=\"invalid_token\""));
        }
        _ => {}
    }
    response
}

/// Tokens must not be cached anywhere (RFC 6749, 5.1).
fn no_store() -> [(header::HeaderName, HeaderValue); 2] {
    [
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        (header::PRAGMA, HeaderValue::from_static("no-cache")),
    ]
}

pub(crate) async fn configuration(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
) -> Response {
    let apps_client = state.oidc.apps_client(instance.id).await.ok().flatten();
    Json(discovery(&state.oidc.issuer(&instance.primary_domain), apps_client)).into_response()
}

pub(crate) async fn keys(State(state): State<AppState>, CurrentInstance(instance): CurrentInstance) -> Response {
    match state.oidc.jwks(instance.id).await {
        Ok(jwks) => Json(jwks).into_response(),
        Err(error) => oauth_error(error),
    }
}

/// Starts a login: checks the client and sends the browser to the login UI – or, if the request is faulty, back to
/// the client. A wrong client or redirect URI is shown here and never redirected to.
pub(crate) async fn authorize(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Query(request): Query<AuthorizeRequest>,
) -> Response {
    start_login(&state, &instance, &request).await
}

/// The same, posted (OpenID Connect Core 3.1.2.1).
pub(crate) async fn authorize_posted(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Form(request): Form<AuthorizeRequest>,
) -> Response {
    start_login(&state, &instance, &request).await
}

async fn start_login(state: &AppState, instance: &InstanceInfo, request: &AuthorizeRequest) -> Response {
    match state.oidc.authorize(instance, request).await {
        Ok(Authorized::Login { url, .. } | Authorized::Error { url }) => Redirect::to(&url).into_response(),
        Err(error) => problem(error),
    }
}

#[derive(Deserialize)]
pub(crate) struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    device_code: Option<String>,
}

/// The client of a token or revocation request: from an HTTP Basic header or from the form – not both.
fn client_credentials(
    headers: &HeaderMap,
    form_id: Option<String>,
    form_secret: Option<String>,
) -> Result<(Option<String>, Option<String>), Box<Response>> {
    match basic_credentials(headers) {
        Some(_) if form_secret.is_some() => {
            Err(Box::new(oauth_error(OidcError::InvalidRequest("use one way of client authentication".into()))))
        }
        Some((id, _)) if form_id.as_ref().is_some_and(|form_id| *form_id != id) => {
            Err(Box::new(oauth_error(OidcError::InvalidClient)))
        }
        Some((id, secret)) => Ok((Some(id), Some(secret))),
        None => Ok((form_id, form_secret)),
    }
}

/// `client_id:client_secret` of an HTTP Basic header, each form-urlencoded (RFC 6749, 2.3.1).
pub(crate) fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    // RFC 6749, 2.3.1: both form-encoded (only the first `&` ends one, as when it was read as a form).
    let unescape =
        |value: &str| kernoid_codec::percent::form::decode_component(value.split('&').next().unwrap_or_default());
    Some((unescape(id), unescape(secret)))
}

pub(crate) async fn token(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let (client_id, client_secret) = match client_credentials(&headers, form.client_id, form.client_secret) {
        Ok(credentials) => credentials,
        Err(response) => return *response,
    };
    let request = TokenRequest {
        grant_type: form.grant_type,
        code: form.code,
        redirect_uri: form.redirect_uri,
        code_verifier: form.code_verifier,
        refresh_token: form.refresh_token,
        scope: form.scope,
        client_id,
        client_secret,
        device_code: form.device_code,
    };
    match state.oidc.token(&instance, &request).await {
        Ok(tokens) => (no_store(), Json(tokens)).into_response(),
        Err(error) => oauth_error(error),
    }
}

#[derive(Deserialize)]
pub(crate) struct RevokeForm {
    token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// Token revocation (RFC 7009): `200` whether or not the token was known.
pub(crate) async fn revoke(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let (client_id, client_secret) = match client_credentials(&headers, form.client_id, form.client_secret) {
        Ok(credentials) => credentials,
        Err(response) => return *response,
    };
    let Some(client_id) = client_id else { return oauth_error(OidcError::InvalidClient) };
    match state.oidc.revoke(&instance, &client_id, client_secret.as_deref(), &form.token).await {
        Ok(()) => (StatusCode::OK, no_store()).into_response(),
        Err(error) => oauth_error(error),
    }
}

/// RP-initiated logout: ends the session named in `id_token_hint` and sends the browser back to a registered
/// `post_logout_redirect_uri` – or, without one, says it is done: a browser gets the login UI's page, a program JSON.
/// A browser that is still logged in then – no ID token was given, or one of another session – is asked first
/// (RP-Initiated Logout 1.0, 2 and 6). Accepts the query (GET) or a form (POST).
pub(crate) async fn end_session_get(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Query(request): Query<EndSessionRequest>,
) -> Response {
    end_session(&state, &instance, &headers, &request, false).await
}

pub(crate) async fn end_session_post(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Form(request): Form<EndSessionRequest>,
) -> Response {
    end_session(&state, &instance, &headers, &request, true).await
}

async fn end_session(
    state: &AppState,
    instance: &InstanceInfo,
    headers: &HeaderMap,
    request: &EndSessionRequest,
    posted: bool,
) -> Response {
    let accept = headers.get(header::ACCEPT).and_then(|value| value.to_str().ok()).unwrap_or_default();
    let browser = accept.contains("text/html");
    let ended = match state.oidc.end_session(instance, request).await {
        Ok(ended) => ended,
        Err(error) => return problem(error),
    };
    if browser && !ended.at_provider {
        // Another site's form comes without the session's cookie (`SameSite=Lax`): who is logged in shows a GET.
        let next = if posted {
            Some("/oidc/v1/end_session")
        } else {
            match logged_in(state, instance, headers).await {
                Ok(true) => Some(LOG_OUT),
                Ok(false) => None,
                Err(error) => return crate::sessions::problem(error),
            }
        };
        if let Some(path) = next {
            let next = again(path, request, ended.client);
            return if ended.frontchannel.is_empty() {
                Redirect::to(&next).into_response()
            } else {
                frontchannel_page(headers, &next, &ended.frontchannel)
            };
        }
    }
    match ended {
        EndSession { redirect, frontchannel, .. } if !frontchannel.is_empty() => {
            frontchannel_page(headers, redirect.as_deref().unwrap_or(LOGGED_OUT), &frontchannel)
        }
        EndSession { redirect: Some(url), .. } => Redirect::to(&url).into_response(),
        EndSession { redirect: None, .. } if browser => Redirect::to(LOGGED_OUT).into_response(),
        // Without an ID token no session was named, and none ended.
        EndSession { redirect: None, .. } => {
            Json(json!({ "logged_out": request.id_token_hint.is_some() })).into_response()
        }
    }
}

/// Whether the browser has a session that stands.
async fn logged_in(state: &AppState, instance: &InstanceInfo, headers: &HeaderMap) -> Result<bool, IdentityError> {
    let Some(token) = crate::cookie::from_cookie(headers, crate::cookie::secure(state)) else { return Ok(false) };
    match state.identity.session(instance.id, &token).await {
        Ok(_) => Ok(true),
        Err(IdentityError::InvalidSession) => Ok(false),
        Err(error) => Err(error),
    }
}

/// `path` with what is left of a logout request: the session its ID token named has ended, so the token itself – and
/// what it says of the person – stays out of the address.
fn again(path: &str, request: &EndSessionRequest, client: Option<uuid::Uuid>) -> String {
    let client = client.map(|client| client.to_string());
    let query = kernoid_codec::percent::form::encode(
        [
            ("client_id", client.as_deref()),
            ("post_logout_redirect_uri", request.post_logout_redirect_uri.as_deref()),
            ("state", request.state.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?))),
    );
    if query.is_empty() { path.to_owned() } else { format!("{path}?{query}") }
}

/// The page of kernoid's login UI that asks whether to log out, and comes back here with the same query.
const LOG_OUT: &str = "/login/logout";

/// The page of kernoid's login UI that says one is logged out.
const LOGGED_OUT: &str = "/login/logged-out";

/// Front-channel logout (Front-Channel Logout 1.0, 3): a page that loads each application's logout URI in an
/// invisible frame, then goes on to `next`. No script: the frames load on their own, a refresh moves on.
pub(crate) fn frontchannel_page(headers: &HeaderMap, next: &str, uris: &[String]) -> Response {
    let escape =
        |value: &str| value.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
    let origins: Vec<String> =
        uris.iter().filter_map(|uri| url::Url::parse(uri).ok()).map(|url| url.origin().ascii_serialization()).collect();
    let frames: String = uris
        .iter()
        .map(|uri| format!("<iframe src=\"{}\" width=\"0\" height=\"0\" hidden></iframe>", escape(uri)))
        .collect();
    let next = escape(next);
    // The language the browser asks for first, of the two the login pages have.
    let german = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|languages| languages.trim_start().to_ascii_lowercase().starts_with("de"));
    let (lang, title, text, go_on) = match german {
        true => ("de", "Abgemeldet", "Sie sind abgemeldet.", "Weiter"),
        false => ("en", "Logged out", "You are logged out.", "Continue"),
    };
    let body = format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         <meta http-equiv=\"refresh\" content=\"2;url={next}\"></head>\
         <body><p>{text}</p><p><a href=\"{next}\">{go_on}</a></p>{frames}</body></html>"
    );
    let mut sources = origins.join(" ");
    // A frame of kernoid's own goes on to the SAML service it tells, with an address or a form.
    #[cfg(feature = "saml")]
    if uris.iter().any(|uri| uri.contains("/saml/logout/")) {
        sources.push_str(" https: http://localhost:* http://127.0.0.1:*");
    }
    let policy = format!("default-src 'none'; frame-src {sources}; frame-ancestors 'none'");
    let mut response = (no_store(), axum::response::Html(body)).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&policy) {
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

#[derive(Deserialize)]
pub(crate) struct IntrospectForm {
    token: String,
    /// A hint only; kernoid looks at access tokens first, then refresh tokens.
    #[allow(dead_code, reason = "accepted as RFC 7662 allows, not needed to find the token")]
    token_type_hint: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// Token introspection (RFC 7662) for resource servers – confidential clients of the same project.
pub(crate) async fn introspect(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Form(form): Form<IntrospectForm>,
) -> Response {
    let (client_id, client_secret) = match client_credentials(&headers, form.client_id, form.client_secret) {
        Ok(credentials) => credentials,
        Err(response) => return *response,
    };
    let Some(client_id) = client_id else { return oauth_error(OidcError::InvalidClient) };
    match state.oidc.introspect(&instance, &client_id, client_secret.as_deref(), &form.token).await {
        Ok(answer) => (no_store(), Json(answer)).into_response(),
        Err(error) => oauth_error(error),
    }
}

pub(crate) async fn userinfo(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
) -> Response {
    let Some(token) = sessions::bearer(&headers) else { return oauth_error(OidcError::InvalidToken) };
    match state.oidc.userinfo(&instance, &token).await {
        Ok(claims) => (no_store(), Json(claims)).into_response(),
        Err(error) => oauth_error(error),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct AuthRequestView {
    id: String,
    /// The name of the application asking.
    application: String,
    scopes: Vec<String>,
    /// `none`, `login`, `consent`, `select_account` – what the login UI must respect.
    prompt: Vec<String>,
    /// The session may be at most this many seconds old.
    max_age: Option<i32>,
    expires_at: jiff::Timestamp,
    /// A device's login (RFC 8628): finishing it asks for consent every time.
    device: bool,
    /// The answer goes to a program on this device – a private scheme or a loopback address: finishing it needs
    /// `confirmed` every time.
    confirmation: bool,
}

impl From<AuthRequestInfo> for AuthRequestView {
    fn from(info: AuthRequestInfo) -> Self {
        Self {
            id: info.id,
            application: info.application,
            scopes: info.scopes,
            prompt: info.prompt,
            max_age: info.max_age,
            expires_at: info.expires_at,
            device: info.device,
            confirmation: info.confirmation,
        }
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Finish {
    /// The person agreed to what the application asks for (after `urn:kernoid:problem:consent-required`).
    #[serde(default)]
    consent: bool,
    /// The person wants this login (after `urn:kernoid:problem:confirmation-required`, or by logging in for it): the
    /// page named the application and said to go on only with a login one started oneself.
    #[serde(default)]
    confirmed: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct Finished {
    /// Where to send the browser: the application's redirect URI with the code.
    callback_url: String,
}

/// A pending auth request – for the login UI to show who is asking.
#[utoipa::path(get, path = "/v1/auth-requests/{id}", tag = "login", security(()), params(("id" = String, Path)), responses(
    (status = 200, body = AuthRequestView),
    (status = 404, description = "unknown, expired or already finished", body = Problem),
))]
pub(crate) async fn auth_request(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
) -> Response {
    match state.oidc.auth_request(&instance, &id).await {
        Ok(info) => Json(AuthRequestView::from(info)).into_response(),
        Err(error) => problem(error),
    }
}

/// Finishes an auth request with the session of the bearer token; answers with the URL to send the browser to. If
/// the application needs consent, the answer is `403` with type `urn:kernoid:problem:consent-required`: show what it
/// asks for, and finish again with `{"consent": true}`. If the answer goes to a program on this device
/// (`confirmation`), it is `403` with type `urn:kernoid:problem:confirmation-required` until the person confirmed the
/// login: name the application, say to go on only with a login one started oneself, and finish again with
/// `{"confirmed": true}`.
#[utoipa::path(post, path = "/v1/auth-requests/{id}", tag = "login", params(("id" = String, Path)),
    request_body(content = Option<Finish>), responses(
    (status = 200, body = Finished),
    (status = 401, description = "no valid session", body = Problem),
    (status = 403, description = "the account may not use this application, or consent or a confirmation is needed", body = Problem),
    (status = 404, description = "unknown, expired or already finished", body = Problem),
))]
pub(crate) async fn finish(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    sessions::SessionToken(token): sessions::SessionToken,
    Path(id): Path<String>,
    body: Option<Json<Finish>>,
) -> Response {
    let Finish { consent, confirmed } = body.map(|Json(body)| body).unwrap_or_default();
    match state.oidc.finish(&instance, &id, &token, Answer { consent, confirmed }).await {
        Ok(callback_url) => Json(Finished { callback_url }).into_response(),
        Err(error) => problem(error),
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decline {
    /// `login_required`, `consent_required`, `interaction_required`, `account_selection_required` or `access_denied`.
    error: String,
}

/// Ends an auth request without a login – no session for `prompt=none`, or the person declined; answers with the
/// URL that tells the application.
#[utoipa::path(post, path = "/v1/auth-requests/{id}/decline", tag = "login", security(()), params(("id" = String, Path)),
    request_body = Decline, responses(
    (status = 200, body = Finished),
    (status = 400, description = "unknown error code", body = Problem),
    (status = 404, description = "unknown, expired or already finished", body = Problem),
))]
pub(crate) async fn decline(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(id): Path<String>,
    Json(body): Json<Decline>,
) -> Response {
    match state.oidc.fail(&instance, &id, &body.error).await {
        Ok(callback_url) => Json(Finished { callback_url }).into_response(),
        Err(error) => problem(error),
    }
}

#[derive(Deserialize)]
pub(crate) struct DeviceAuthorizationForm {
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
}

/// The device authorization endpoint (RFC 8628, 3.1): a device code to poll with, and the user code the person
/// enters on the login UI.
pub(crate) async fn device_authorization(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Form(form): Form<DeviceAuthorizationForm>,
) -> Response {
    let (client_id, client_secret) = match client_credentials(&headers, form.client_id, form.client_secret) {
        Ok(credentials) => credentials,
        Err(response) => return *response,
    };
    let user_agent = headers.get(header::USER_AGENT).and_then(|value| value.to_str().ok());
    let (client_id, client_secret, scope) = (client_id.as_deref(), client_secret.as_deref(), form.scope.as_deref());
    match state.oidc.device_authorization(&instance, client_id, client_secret, scope, user_agent).await {
        Ok(answer) => (no_store(), Json(answer)).into_response(),
        Err(error) => oauth_error(error),
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserCode {
    /// As the device shows it (`BCDF-GHJK`); case, spaces and the hyphen do not matter.
    user_code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct DeviceRequest {
    /// The auth request to answer as any other (`/v1/auth-requests/{id}`).
    auth_request: String,
}

/// The auth request of a device's user code (RFC 8628), entered by the person logged in with the bearer token. The
/// login UI answers it as any other; finishing it asks for consent every time. Wrong codes are counted per account.
#[utoipa::path(post, path = "/v1/device-requests", tag = "login", request_body = UserCode, responses(
    (status = 200, body = DeviceRequest),
    (status = 401, description = "no valid session", body = Problem),
    (status = 404, description = "no pending login with this user code", body = Problem),
    (status = 429, description = "too many wrong user codes", body = Problem),
))]
pub(crate) async fn device_request(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    sessions::SessionToken(token): sessions::SessionToken,
    Json(body): Json<UserCode>,
) -> Response {
    match state.oidc.device_request(&instance, &token, &body.user_code).await {
        Ok(auth_request) => Json(DeviceRequest { auth_request }).into_response(),
        Err(error) => problem(error),
    }
}
