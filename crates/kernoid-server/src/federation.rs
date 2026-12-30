// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logging in with an external identity provider over HTTP (KPR 0023, 2): where an address logs in, starting the
//! login, the provider's callback, and exchanging the result for a session.

use std::time::Duration;

use axum::{
    Json,
    extract::{Extension, Path, Query, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use kernoid_passport::federation::Callback;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AppState, Client, CurrentInstance, Problem, oidc,
    sessions::{SessionCreated, client_meta},
};

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub(crate) struct AddressQuery {
    /// The address someone types in to log in.
    address: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ProviderSummary {
    id: String,
    name: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct LoginOptions {
    /// If set, this address logs in at that identity provider instead of with a password.
    identity_provider: Option<ProviderSummary>,
}

/// Where an address logs in: at an identity provider its domain is routed to, or with kernoid's own login. Says
/// nothing about whether the account exists.
#[utoipa::path(get, path = "/v1/login-options", tag = "login", security(()), params(AddressQuery),
    responses((status = 200, body = LoginOptions)))]
pub(crate) async fn login_options(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Query(query): Query<AddressQuery>,
) -> Response {
    match state.oidc.login_options(instance.id, &query.address).await {
        Ok(found) => Json(LoginOptions {
            identity_provider: found.map(|idp| ProviderSummary { id: idp.id.to_string(), name: idp.name }),
        })
        .into_response(),
        Err(error) => oidc::problem(error),
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartLogin {
    identity_provider: String,
    /// The OpenID Connect auth request to finish afterwards, if any.
    auth_request: Option<String>,
    /// The address typed in, passed on as `login_hint`.
    login_hint: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct StartedLogin {
    /// Send the browser here: an address of kernoid's, which marks the browser as the one that started the login and
    /// sends it on to the provider. Good for that one browser.
    url: String,
}

/// Starts a login at an identity provider; answers with where to send the browser.
#[utoipa::path(post, path = "/v1/idp-logins", tag = "login", security(()), request_body = StartLogin, responses(
    (status = 200, body = StartedLogin),
    (status = 400, description = "the provider cannot be reached", body = Problem),
    (status = 404, description = "no such identity provider", body = Problem),
))]
pub(crate) async fn start(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Json(body): Json<StartLogin>,
) -> Response {
    let Ok(idp) = Uuid::parse_str(&body.identity_provider) else {
        return Problem::new(StatusCode::NOT_FOUND).detail("the identity provider does not exist").into_response();
    };
    match state.oidc.start_idp_login(&instance, idp, body.auth_request.as_deref(), body.login_hint.as_deref()).await {
        Ok(url) => Json(StartedLogin { url }).into_response(),
        Err(error) => oidc::problem(error),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct Start {
    login: Option<String>,
}

/// The browser's first stop of a login at an identity provider: leaves the cookie the login is bound to, then on to the
/// provider.
pub(crate) async fn start_in_browser(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Query(query): Query<Start>,
) -> Response {
    let known = crate::cookie::login(&state, &headers);
    let started = state.oidc.idp_start(&instance, query.login.as_deref().unwrap_or(""), known.as_deref()).await;
    let mut response = match &started {
        #[cfg(feature = "saml")]
        Ok(start) => crate::saml::go_on(&start.url, &headers),
        #[cfg(not(feature = "saml"))]
        Ok(start) => Redirect::to(&start.url).into_response(),
        Err(login_ui) => Redirect::to(login_ui).into_response(),
    };
    let answer = response.headers_mut();
    answer.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    answer.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if let Ok(start) = &started {
        answer.insert(header::SET_COOKIE, crate::cookie::set_login(&state, &start.secret));
    }
    response
}

/// Where the identity provider sends the browser back to; kernoid answers with a redirect to the login UI.
pub(crate) async fn callback(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let callback = match Callback::parse(query.as_deref().unwrap_or_default()) {
        Ok(callback) => callback,
        Err(error) => return Problem::new(StatusCode::BAD_REQUEST).detail(error.to_string()).into_response(),
    };
    let browser = crate::cookie::login(&state, &headers);
    let target = state.oidc.idp_callback(&instance, &callback, browser.as_deref()).await;
    Redirect::to(&target).into_response()
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExchangeLogin {
    /// What the login UI got after the callback: `<login id>.<code>`, usable once.
    login: String,
    /// How long the session lasts; 8 hours if left out.
    lifetime_seconds: Option<u64>,
    /// For browsers: keep the session in an HttpOnly cookie instead of answering with the token.
    #[serde(default)]
    cookie: bool,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct ExchangedLogin {
    session: SessionCreated,
    /// The auth request the login was for – finish it next.
    auth_request: Option<String>,
}

/// Exchanges the result of a login at an identity provider for a session – once.
#[utoipa::path(post, path = "/v1/idp-logins/session", tag = "login", security(()), request_body = ExchangeLogin, responses(
    (status = 201, body = ExchangedLogin),
    (status = 401, description = "unknown, expired, used already or started in another browser", body = Problem),
))]
pub(crate) async fn exchange(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    headers: HeaderMap,
    Json(body): Json<ExchangeLogin>,
) -> Response {
    let meta = client_meta(client.as_ref().map(|c| &c.0), &headers);
    let lifetime = body.lifetime_seconds.map(Duration::from_secs);
    let browser = crate::cookie::login_browser(&state, &headers, &instance);
    match state.oidc.exchange_idp_login(instance.id, &body.login, &browser, lifetime, &meta).await {
        Ok(result) => {
            let set = body.cookie.then(|| crate::cookie::set(&state, &result.session.token, result.session.expires_at));
            let mut session = SessionCreated::from(result.session);
            if set.is_some() {
                session = session.without_token();
            }
            let mut response =
                (StatusCode::CREATED, Json(ExchangedLogin { session, auth_request: result.auth_request }))
                    .into_response();
            if let Some(set) = set {
                response.headers_mut().insert(header::SET_COOKIE, set);
            }
            response
        }
        Err(error) => oidc::problem(error),
    }
}

#[cfg(feature = "saml")]
#[derive(Deserialize)]
pub(crate) struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: Option<String>,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

#[cfg(feature = "saml")]
/// Where a SAML provider posts its Response (HTTP-POST binding); kernoid answers with a redirect to the login UI.
pub(crate) async fn saml_acs(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    axum::Form(form): axum::Form<AcsForm>,
) -> Response {
    let browser = crate::cookie::login(&state, &headers);
    let (relay_state, response) = (form.relay_state.as_deref(), form.saml_response.as_deref());
    let target = state.oidc.saml_acs(&instance, relay_state, response, browser.as_deref()).await;
    Redirect::to(&target).into_response()
}

#[cfg(feature = "saml")]
/// kernoid's SAML service provider metadata for this instance – to give a SAML provider's administrator.
pub(crate) async fn saml_metadata(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
) -> Response {
    let metadata = match state.oidc.saml_metadata(&instance).await {
        Ok(metadata) => metadata,
        Err(error) => return oidc::problem(error),
    };
    let mut response = metadata.into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/samlmetadata+xml"));
    response
}

#[cfg(feature = "saml")]
/// kernoid's SAML single logout service (HTTP-Redirect binding; `saml_slo_post` for HTTP-POST): a provider's
/// LogoutRequest – kernoid ends the sessions and answers – or its LogoutResponse to kernoid's request.
pub(crate) async fn saml_slo(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    match state.oidc.saml_slo(&instance, query.as_deref().unwrap_or("")).await {
        Ok(Some(step)) => crate::saml::take(step, &headers),
        Ok(None) => (StatusCode::OK, "Logged out.").into_response(),
        Err(error) => oidc::problem(error),
    }
}

#[cfg(feature = "saml")]
#[derive(Debug, Deserialize)]
pub(crate) struct SloForm {
    #[serde(rename = "SAMLRequest")]
    pub(crate) saml_request: Option<String>,
    #[serde(rename = "SAMLResponse")]
    pub(crate) saml_response: Option<String>,
    #[serde(rename = "RelayState")]
    pub(crate) relay_state: Option<String>,
}

#[cfg(feature = "saml")]
/// kernoid's SAML single logout service in the HTTP-POST binding: the same as `saml_slo`, the message signed in
/// its XML.
pub(crate) async fn saml_slo_post(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    axum::Form(form): axum::Form<SloForm>,
) -> Response {
    let message = match kernoid_passport::saml::read_post(
        form.saml_request.as_deref(),
        form.saml_response.as_deref(),
        form.relay_state.as_deref(),
    ) {
        Ok(message) => message,
        Err(error) => {
            return Problem::new(StatusCode::BAD_REQUEST).detail(error.to_string()).into_response();
        }
    };
    match state.oidc.saml_slo_message(&instance, message).await {
        Ok(Some(step)) => crate::saml::take(step, &headers),
        Ok(None) => (StatusCode::OK, "Logged out.").into_response(),
        Err(error) => oidc::problem(error),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct LoggedOut {
    /// Where to send the browser next: the SAML provider the session came from, to log out there too – or nothing.
    redirect: Option<String>,
}

/// Logs out: ends the session of the bearer token. If it came from a SAML provider with single logout, the answer
/// says where to send the browser next.
#[utoipa::path(post, path = "/v1/sessions/current/logout", tag = "sessions", responses(
    (status = 200, body = LoggedOut),
    (status = 401, description = "no valid session", body = Problem),
))]
pub(crate) async fn logout(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    crate::sessions::SessionToken(token): crate::sessions::SessionToken,
) -> Response {
    match state.oidc.logout(&instance, &token).await {
        Ok(redirect) => {
            ([(header::SET_COOKIE, crate::cookie::clear(&state))], Json(LoggedOut { redirect })).into_response()
        }
        Err(error) => oidc::problem(error),
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Handoff {
    /// The one-time code from `/idp#link=…`.
    login: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct LinkProposalView {
    /// The provider's verified address, which an account of the instance has – or, if `own`, what that account logs in
    /// with.
    email: String,
    provider: String,
    /// A separate account may be created instead (`POST /v1/idp-logins/register`).
    may_register: bool,
    /// Started on the account's own page (`POST /v1/account/idp-links`): confirm it with that account's session.
    own: bool,
}

/// What a provider login that found an account with its verified address proposes (KPR 0003, 3): log in to that
/// account to link it – or, where registration is open, create a separate one. Does not use the code up.
#[utoipa::path(post, path = "/v1/idp-logins/proposal", tag = "login", security(()), request_body = Handoff, responses(
    (status = 200, body = LinkProposalView),
    (status = 401, description = "unknown, expired, used already or started in another browser", body = Problem),
))]
pub(crate) async fn proposal(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Json(body): Json<Handoff>,
) -> Response {
    let browser = crate::cookie::login_browser(&state, &headers, &instance);
    match state.oidc.link_proposal(instance.id, &body.login, &browser).await {
        Ok(proposal) => Json(LinkProposalView {
            email: proposal.email,
            provider: proposal.provider,
            may_register: proposal.may_register,
            own: proposal.own,
        })
        .into_response(),
        Err(error) => oidc::problem(error),
    }
}

/// Links the provider login of a proposal to the account of the session – the person logged in to it to prove it is
/// theirs; from then on the provider logs in as that account.
#[utoipa::path(post, path = "/v1/idp-logins/link", tag = "login", request_body = Handoff, responses(
    (status = 204),
    (status = 400, description = "the session is not the proposed account's", body = Problem),
    (status = 401, description = "no valid session, or the code is unknown, expired, used or of another browser", body = Problem),
))]
pub(crate) async fn confirm_link(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    crate::sessions::SessionToken(token): crate::sessions::SessionToken,
    headers: HeaderMap,
    Json(body): Json<Handoff>,
) -> Response {
    let browser = crate::cookie::login_browser(&state, &headers, &instance);
    match state.oidc.confirm_link(instance.id, &body.login, &browser, &token).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => oidc::problem(error),
    }
}

/// Creates a separate account for the provider login of a proposal instead of linking it, where registration is
/// open, and logs it in.
#[utoipa::path(post, path = "/v1/idp-logins/register", tag = "login", security(()), request_body = ExchangeLogin, responses(
    (status = 201, body = ExchangedLogin),
    (status = 400, description = "registering is not possible here", body = Problem),
    (status = 401, description = "unknown, expired, used already or started in another browser", body = Problem),
))]
pub(crate) async fn register_instead(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    headers: HeaderMap,
    Json(body): Json<ExchangeLogin>,
) -> Response {
    let meta = client_meta(client.as_ref().map(|c| &c.0), &headers);
    let lifetime = body.lifetime_seconds.map(Duration::from_secs);
    let browser = crate::cookie::login_browser(&state, &headers, &instance);
    match state.oidc.register_instead(instance.id, &body.login, &browser, lifetime, &meta).await {
        Ok(result) => {
            let set = body.cookie.then(|| crate::cookie::set(&state, &result.session.token, result.session.expires_at));
            let mut session = SessionCreated::from(result.session);
            if set.is_some() {
                session = session.without_token();
            }
            let mut response =
                (StatusCode::CREATED, Json(ExchangedLogin { session, auth_request: result.auth_request }))
                    .into_response();
            if let Some(set) = set {
                response.headers_mut().insert(header::SET_COOKIE, set);
            }
            response
        }
        Err(error) => oidc::problem(error),
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartLink {
    identity_provider: String,
}

/// Starts linking another provider to one's own account (KPR 0003, 3); answers with where to send the browser.
#[utoipa::path(post, path = "/v1/account/idp-links", tag = "account", request_body = StartLink, responses(
    (status = 200, body = StartedLogin),
    (status = 401, description = "no valid session", body = Problem),
    (status = 404, description = "no such identity provider", body = Problem),
))]
pub(crate) async fn start_link(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    crate::sessions::SessionToken(token): crate::sessions::SessionToken,
    Json(body): Json<StartLink>,
) -> Response {
    let Ok(idp) = Uuid::parse_str(&body.identity_provider) else {
        return Problem::new(StatusCode::NOT_FOUND).detail("the identity provider does not exist").into_response();
    };
    match state.oidc.start_idp_link(&instance, &token, idp).await {
        Ok(url) => Json(StartedLogin { url }).into_response(),
        Err(error) => oidc::problem(error),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct OwnLinkView {
    identity_provider: String,
    /// The provider's name.
    name: String,
    /// Who the account is at the provider.
    subject: String,
    created_at: jiff::Timestamp,
}

/// The providers one's own account is linked to.
#[utoipa::path(get, path = "/v1/account/idp-links", tag = "account", responses(
    (status = 200, body = [OwnLinkView]),
    (status = 401, description = "no valid session", body = Problem),
))]
pub(crate) async fn own_links(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    crate::sessions::SessionToken(token): crate::sessions::SessionToken,
) -> Response {
    match state.oidc.own_links(instance.id, &token).await {
        Ok(list) => Json(
            list.into_iter()
                .map(|(link, name)| OwnLinkView {
                    identity_provider: link.idp.to_string(),
                    name,
                    subject: link.subject,
                    created_at: link.created_at,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => oidc::problem(error),
    }
}

/// Unlinks a provider from one's own account – after a recent login (with a second factor, if the account
/// has one), and never the last way to log in.
#[utoipa::path(delete, path = "/v1/account/idp-links/{idp}/{subject}", tag = "account", responses(
    (status = 204),
    (status = 400, description = "the last way to log in", body = Problem),
    (status = 401, description = "no valid session, or not recent enough or without the second factor the account has", body = Problem),
    (status = 404, description = "no such link", body = Problem),
))]
pub(crate) async fn unlink_own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    crate::sessions::SessionToken(token): crate::sessions::SessionToken,
    Path((idp, subject)): Path<(String, String)>,
) -> Response {
    let Ok(idp) = Uuid::parse_str(&idp) else {
        return Problem::new(StatusCode::NOT_FOUND).detail("the link does not exist").into_response();
    };
    match state.identity.unlink_own(instance.id, &token, idp, &subject).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => crate::sessions::problem(error),
    }
}

/// The providers one's own account may be linked to: its tenant's and the whole instance's.
#[utoipa::path(get, path = "/v1/account/idp-providers", tag = "account", responses(
    (status = 200, body = [ProviderSummary]),
    (status = 401, description = "no valid session", body = Problem),
))]
pub(crate) async fn linkable_providers(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    crate::sessions::SessionToken(token): crate::sessions::SessionToken,
) -> Response {
    match state.oidc.linkable_providers(instance.id, &token).await {
        Ok(list) => Json(
            list.into_iter()
                .map(|provider| ProviderSummary { id: provider.id.to_string(), name: provider.name })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => oidc::problem(error),
    }
}

/// The providers offered to everyone on the login page ("Sign in with …").
#[utoipa::path(get, path = "/v1/login-providers", tag = "login", security(()), responses((status = 200, body = [ProviderSummary])))]
pub(crate) async fn open_providers(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
) -> Response {
    match state.oidc.open_providers(instance.id).await {
        Ok(list) => Json(
            list.into_iter()
                .map(|provider| ProviderSummary { id: provider.id.to_string(), name: provider.name })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => oidc::problem(error),
    }
}
