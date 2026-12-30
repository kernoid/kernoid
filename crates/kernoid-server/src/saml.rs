// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as the SAML 2.0 identity provider of its tenants over HTTP (KPR 0023, 7), below `/saml/<tenant>`: metadata,
//! single sign-on, single logout; and the pages that carry a message through the browser, for both of kernoid's roles.

use axum::{
    Extension, Form,
    extract::{Path, Query, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use kernoid_accounts::InstanceInfo;
use kernoid_passport::{
    saml::{
        self, SloMessage,
        send::{PostForm, Step},
    },
    saml_idp::{LogoutPage, SamlSso, SamlStart},
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{AppState, Client, CurrentInstance, Problem, federation::SloForm, oidc};

/// The one script of the page: sends the form.
const SEND: &str = "document.forms[0].submit()";
/// Its SHA-256.
const SEND_HASH: &str = "ePniVEkSivX/c7XWBGafqh8tSpiRrKiqYeqbG7N1TOE=";

fn escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Whether the browser asks for German first, of the two languages these pages have.
fn german(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|languages| languages.trim_start().to_ascii_lowercase().starts_with("de"))
}

/// A page whose form sends itself (SAML Bindings, 3.5.4); without scripts it has a button. The policy names the script by
/// its hash. It says nothing of where forms go: browsers apply that to the redirects that follow as well, and where a
/// service sends a browser next is its own affair.
fn form_page(form: &PostForm, headers: &HeaderMap, in_frame: bool) -> Response {
    let relay = form
        .relay_state
        .as_ref()
        .map(|state| format!("<input type=\"hidden\" name=\"RelayState\" value=\"{}\">", escape(state)))
        .unwrap_or_default();
    let (lang, title, go_on) = match german(headers) {
        true => ("de", "Einen Moment …", "Weiter"),
        false => ("en", "One moment …", "Continue"),
    };
    let body = format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\
         <body><form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"{}\" value=\"{}\">{relay}\
         <noscript><button>{go_on}</button></noscript></form><script>{SEND}</script></body></html>",
        escape(&form.target),
        escape(&form.field),
        escape(&form.message),
    );
    let ancestors = if in_frame { "'self'" } else { "'none'" };
    let policy =
        format!("default-src 'none'; script-src 'sha256-{SEND_HASH}'; base-uri 'none'; frame-ancestors {ancestors}");
    let mut response = Html(body).into_response();
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    private(response)
}

/// What a page or a redirect with a message in it needs: kept nowhere, and its address told to nobody.
fn private(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

fn step(step: Step, headers: &HeaderMap, in_frame: bool) -> Response {
    match step {
        Step::Redirect(url) => private(Redirect::to(&url).into_response()),
        Step::Post(form) => form_page(&form, headers, in_frame),
    }
}

/// Sends the browser on.
pub(crate) fn take(next: Step, headers: &HeaderMap) -> Response {
    step(next, headers, false)
}

/// The same, for a step kept as text.
pub(crate) fn go_on(kept: &str, headers: &HeaderMap) -> Response {
    match Step::from_text(kept) {
        Some(next) => take(next, headers),
        None => Problem::new(StatusCode::SERVICE_UNAVAILABLE).into_response(),
    }
}

/// The identity provider a request is for. Its entity ID, and the cookie of a login, are of the primary domain, so it is
/// found there only.
struct Idp {
    instance: InstanceInfo,
    tenant: Uuid,
}

#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
fn idp(instance: InstanceInfo, client: Option<Extension<Client>>, tenant: &str) -> Result<Idp, Response> {
    let host = client.and_then(|Extension(client)| client.host);
    let here = host.is_some_and(|host| {
        let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()));
        name.map_or(host.as_str(), |(name, _)| name).eq_ignore_ascii_case(&instance.primary_domain)
    });
    match Uuid::parse_str(tenant) {
        Ok(tenant) if here => Ok(Idp { instance, tenant }),
        _ => Err(Problem::new(StatusCode::NOT_FOUND).detail("there is no identity provider here").into_response()),
    }
}

/// The tenant's metadata as an identity provider – to give a service's administrator.
pub(crate) async fn metadata(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path(tenant): Path<String>,
) -> Response {
    let idp = match idp(instance, client, &tenant) {
        Ok(idp) => idp,
        Err(response) => return response,
    };
    match state.oidc.saml_idp_metadata(&idp.instance, idp.tenant).await {
        Ok(metadata) => ([(header::CONTENT_TYPE, "application/samlmetadata+xml")], metadata).into_response(),
        Err(error) => oidc::problem(error),
    }
}

fn unreadable(error: &saml::SamlError) -> Response {
    Problem::new(StatusCode::BAD_REQUEST).detail(error.to_string()).into_response()
}

/// A service sends someone to log in (HTTP-Redirect binding).
pub(crate) async fn sso(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    match (idp(instance, client, &tenant), saml::read_redirect(query.as_deref().unwrap_or(""))) {
        (Ok(idp), Ok(message)) => begin(&state, &idp, message, &headers).await,
        (Err(response), _) => response,
        (_, Err(error)) => unreadable(&error),
    }
}

/// The same in the HTTP-POST binding.
pub(crate) async fn sso_posted(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SloForm>,
) -> Response {
    match (idp(instance, client, &tenant), posted(&form)) {
        (Ok(idp), Ok(message)) => begin(&state, &idp, message, &headers).await,
        (Err(response), _) => response,
        (_, Err(error)) => unreadable(&error),
    }
}

fn posted(form: &SloForm) -> Result<SloMessage, saml::SamlError> {
    saml::read_post(form.saml_request.as_deref(), form.saml_response.as_deref(), form.relay_state.as_deref())
}

async fn begin(state: &AppState, idp: &Idp, message: SloMessage, headers: &HeaderMap) -> Response {
    let known = crate::cookie::saml(state, headers);
    match state.oidc.saml_sso(&idp.instance, idp.tenant, message, known.as_deref()).await {
        Ok(SamlSso::Login(start)) => to_login(state, &start),
        Ok(SamlSso::Answer(answer)) => take(answer, headers),
        Err(error) => oidc::problem(error),
    }
}

/// To the login UI, with the cookie the answer is bound to.
fn to_login(state: &AppState, start: &SamlStart) -> Response {
    let mut response = private(Redirect::to(&start.url).into_response());
    response.headers_mut().insert(header::SET_COOKIE, crate::cookie::set_saml(state, &start.secret));
    response
}

/// A login that begins at kernoid, for applications that allow it.
pub(crate) async fn start(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path((tenant, application)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    let idp = match idp(instance, client, &tenant) {
        Ok(idp) => idp,
        Err(response) => return response,
    };
    let known = crate::cookie::saml(&state, &headers);
    match state.oidc.saml_start(&idp.instance, idp.tenant, application, known.as_deref()).await {
        Ok(start) => to_login(&state, &start),
        Err(error) => oidc::problem(error),
    }
}

#[derive(Deserialize)]
pub(crate) struct Finished {
    code: Option<String>,
    request: Option<String>,
    error: Option<String>,
}

/// The browser comes back from the login UI and takes the Response to the service.
pub(crate) async fn respond(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    Query(finished): Query<Finished>,
) -> Response {
    let idp = match idp(instance, client, &tenant) {
        Ok(idp) => idp,
        Err(response) => return response,
    };
    let browser = crate::cookie::saml(&state, &headers);
    let answer = match (&finished.code, &finished.request, &finished.error) {
        (Some(code), _, _) => state.oidc.saml_respond(&idp.instance, idp.tenant, code, browser.as_deref()).await,
        (None, Some(request), Some(error)) => {
            state.oidc.saml_respond_declined(&idp.instance, idp.tenant, request, error, browser.as_deref()).await
        }
        _ => return Problem::new(StatusCode::BAD_REQUEST).detail("there is nothing to answer").into_response(),
    };
    match answer {
        Ok(answer) => take(answer, &headers),
        Err(error) => oidc::problem(error),
    }
}

/// A service's LogoutRequest, or its answer to kernoid's (HTTP-Redirect binding).
pub(crate) async fn slo(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    match (idp(instance, client, &tenant), saml::read_redirect(query.as_deref().unwrap_or(""))) {
        (Ok(idp), Ok(message)) => end(&state, &idp, message).await,
        (Err(response), _) => response,
        (_, Err(error)) => unreadable(&error),
    }
}

/// The same in the HTTP-POST binding.
pub(crate) async fn slo_posted(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Path(tenant): Path<String>,
    Form(form): Form<SloForm>,
) -> Response {
    match (idp(instance, client, &tenant), posted(&form)) {
        (Ok(idp), Ok(message)) => end(&state, &idp, message).await,
        (Err(response), _) => response,
        (_, Err(error)) => unreadable(&error),
    }
}

async fn end(state: &AppState, idp: &Idp, message: SloMessage) -> Response {
    match state.oidc.saml_idp_slo(&idp.instance, idp.tenant, message).await {
        Ok(Some(url)) => private(Redirect::to(&url).into_response()),
        Ok(None) => (StatusCode::OK, "Logged out.").into_response(),
        Err(error) => oidc::problem(error),
    }
}

/// A logout under way: tells everybody the browser has to tell, in frames, and goes on.
pub(crate) async fn logout(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Path(logout): Path<String>,
) -> Response {
    match state.oidc.saml_logout_page(&instance, &logout).await {
        Ok(LogoutPage::Frames { frames, next }) => oidc::frontchannel_page(&headers, &next, &frames),
        Ok(LogoutPage::Step(next)) => take(next, &headers),
        Err(error) => oidc::problem(error),
    }
}

/// Its frames – each has the ID of a request –, and `next`, where the browser goes on.
pub(crate) async fn logout_step(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    headers: HeaderMap,
    Path((logout, which)): Path<(String, String)>,
) -> Response {
    let in_frame = which != "next";
    let next = match in_frame {
        true => state.oidc.saml_logout_frame(&instance, &logout, &which).await,
        false => state.oidc.saml_logout_next(&instance, &logout).await,
    };
    match next {
        Ok(next) => step(next, &headers, in_frame),
        Err(error) => oidc::problem(error),
    }
}

#[cfg(test)]
mod tests {
    use kernoid_codec::base64::STANDARD;
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn the_policy_names_the_script() {
        assert_eq!(STANDARD.encode(Sha256::digest(SEND)), SEND_HASH);
    }

    #[test]
    fn a_form_escapes_what_services_choose() {
        let form = PostForm {
            target: "https://sp.example/acs?a=1&b=\"><script>".into(),
            field: "SAMLResponse".into(),
            message: "AAAA".into(),
            relay_state: Some("\"><script>alert(1)</script>".into()),
        };
        let response = form_page(&form, &HeaderMap::new(), false);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let policy = response.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(policy.contains("frame-ancestors 'none'") && !policy.contains("unsafe"), "{policy}");
        let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(response.into_body(), 10_000));
        let body = String::from_utf8(body.unwrap().unwrap().to_vec()).unwrap();
        assert_eq!(body.matches("<script>").count(), 1, "{body}");
        assert!(body.contains("value=\"&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""), "{body}");
    }
}
