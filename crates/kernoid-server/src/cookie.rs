// SPDX-License-Identifier: AGPL-3.0-or-later
//! The session in an HttpOnly cookie, for browsers (KPR 0003, 13): no script of the page can read the token.
//!
//! - A login asked for with `"cookie": true` sets `__Host-kernoid-session` (`kernoid-session` without HTTPS):
//!   `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, as long as the session – and leaves the token out of the answer.
//!   Logins without it answer with the token, for clients that send it as `Authorization: Bearer` (the CLI, scripts,
//!   apps, login UIs on another site).
//! - A request authenticates with the bearer token if it has one, else with the cookie.
//! - **Cross-site request forgery:** a request that changes something (anything but `GET`, `HEAD`, `OPTIONS`) and
//!   authenticates with the cookie must carry the header `kernoid-csrf` – which a page of another origin cannot send
//!   without the CORS preflight kernoid refuses it – and an `Origin` of the instance: one of its domains, or its own
//!   login UI. `SameSite=Lax` keeps the cookie from other sites' requests on top of that.

use axum::{
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use kernoid_accounts::{IdentityError, InstanceInfo};
use kernoid_passport::federation::Browser;

use crate::{AppState, Problem, sessions};

const SECURE_NAME: &str = "__Host-kernoid-session";
const PLAIN_NAME: &str = "kernoid-session";
/// The header a cookie-authenticated change must carry.
pub const CSRF_HEADER: &str = "kernoid-csrf";

/// Whether the installation is reached over HTTPS – then the cookie is `Secure` and `__Host-` bound.
pub(crate) fn secure(state: &AppState) -> bool {
    state.oidc.issuer("").starts_with("https:")
}

fn name(secure: bool) -> &'static str {
    if secure { SECURE_NAME } else { PLAIN_NAME }
}

/// `Set-Cookie` for a new session.
pub(crate) fn set(state: &AppState, token: &str, expires_at: Timestamp) -> HeaderValue {
    let seconds = (expires_at - Timestamp::now()).as_secs().max(0);
    let name = name(secure(state));
    let secure = if secure(state) { "; Secure" } else { "" };
    let cookie = format!("{name}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={seconds}{secure}");
    HeaderValue::from_str(&cookie).expect("a session token is a header value")
}

/// `Set-Cookie` that removes the session cookie.
pub(crate) fn clear(state: &AppState) -> HeaderValue {
    let name = name(secure(state));
    let secure = if secure(state) { "; Secure" } else { "" };
    let cookie = format!("{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}");
    HeaderValue::from_str(&cookie).expect("a cookie header value")
}

/// Whether the request carries the session cookie.
pub(crate) fn present(state: &AppState, headers: &HeaderMap) -> bool {
    from_cookie(headers, secure(state)).is_some()
}

/// Whether there is a session cookie of either name: for the limits, which only ask whether credentials came at all.
pub(crate) fn any(headers: &HeaderMap) -> bool {
    from_cookie(headers, true).or_else(|| from_cookie(headers, false)).is_some()
}

/// The session token in the request's cookies, if any. Over HTTPS only the `__Host-` cookie counts: the plain one could
/// be set by a sister domain, or by an answer over plain HTTP, and put someone into another's session.
pub(crate) fn from_cookie(headers: &HeaderMap, secure: bool) -> Option<String> {
    value(headers, |given| given == name(secure))
        // Only a session is ever put there; a token to administer comes in the header alone (KPR 0024, 6).
        .filter(|token| !kernoid_passport::admin_scope::is_admin_token(token))
}

/// The value of the first cookie with such a name, unless it is empty.
fn value(headers: &HeaderMap, named: impl Fn(&str) -> bool) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| named(name))
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

const LOGIN_SECURE_NAME: &str = "__Host-kernoid-login";
const LOGIN_PLAIN_NAME: &str = "kernoid-login";

fn login_name(secure: bool) -> &'static str {
    if secure { LOGIN_SECURE_NAME } else { LOGIN_PLAIN_NAME }
}

/// `Set-Cookie` for a browser that goes to an identity provider: the login it starts is its own (KPR 0023, 2).
/// `SameSite=None`, as a SAML provider's answer is a form another site posts; it opens nothing by itself. Browsers take
/// that with `Secure` alone, so without HTTPS it is left to their default.
pub(crate) fn set_login(state: &AppState, secret: &str) -> HeaderValue {
    let secure = secure(state);
    let attributes = if secure { "; SameSite=None; Secure" } else { "" };
    let seconds = kernoid_passport::federation::LOGIN_LIFETIME.as_secs();
    let cookie = format!("{}={secret}; Path=/; HttpOnly; Max-Age={seconds}{attributes}", login_name(secure));
    HeaderValue::from_str(&cookie).expect("a cookie header value")
}

/// What that cookie holds. The name fits the installation: without `__Host-`, another subdomain could have set it.
pub(crate) fn login(state: &AppState, headers: &HeaderMap) -> Option<String> {
    value(headers, |name| name == login_name(secure(state)))
}

/// The browser a login at an identity provider is finished in.
pub(crate) fn login_browser(state: &AppState, headers: &HeaderMap, instance: &InstanceInfo) -> Browser {
    let origin = headers.get(header::ORIGIN).and_then(|origin| origin.to_str().ok());
    let host = origin.and_then(|origin| url::Url::parse(origin).ok()?.host_str().map(str::to_owned));
    let own_page = host.is_some_and(|host| instance.domains.iter().any(|domain| domain.eq_ignore_ascii_case(&host)));
    Browser { secret: login(state, headers), own_page }
}

#[cfg(feature = "saml")]
const SAML_SECURE_NAME: &str = "__Host-kernoid-saml";
#[cfg(feature = "saml")]
const SAML_PLAIN_NAME: &str = "kernoid-saml";

#[cfg(feature = "saml")]
fn saml_name(secure: bool) -> &'static str {
    if secure { SAML_SECURE_NAME } else { SAML_PLAIN_NAME }
}

/// The cookie a login at a SAML application is bound to (KPR 0023, 7.3): its answer opens only in the browser that began
/// it. The browser comes back from the login UI by an address, so `SameSite=Lax` lets it through.
#[cfg(feature = "saml")]
pub(crate) fn set_saml(state: &AppState, secret: &str) -> HeaderValue {
    let secure = secure(state);
    let attributes = if secure { "; Secure" } else { "" };
    let seconds = 15 * 60;
    let name = saml_name(secure);
    let cookie = format!("{name}={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age={seconds}{attributes}");
    HeaderValue::from_str(&cookie).expect("a cookie header value")
}

#[cfg(feature = "saml")]
pub(crate) fn saml(state: &AppState, headers: &HeaderMap) -> Option<String> {
    value(headers, |name| name == saml_name(secure(state)))
}

fn forged() -> Response {
    let problem = Problem::new(StatusCode::FORBIDDEN).detail(format!(
        "a change with the session cookie needs the {CSRF_HEADER} header and an Origin of this instance"
    ));
    problem.kind("csrf").into_response()
}

/// Whether `origin` (the `Origin` header) belongs to the instance: one of its domains, or its own login UI.
fn own_origin(origin: &str, instance: &InstanceInfo, secure: bool) -> bool {
    let Ok(origin) = url::Url::parse(origin) else { return false };
    let Some(host) = origin.host_str() else { return false };
    if instance
        .login_ui
        .as_deref()
        .and_then(|ui| url::Url::parse(ui).ok())
        .is_some_and(|ui| ui.origin() == origin.origin())
    {
        return true;
    }
    let scheme_fits = origin.scheme() == "https" || !secure;
    scheme_fits && instance.domains.iter().any(|domain| domain.eq_ignore_ascii_case(host))
}

/// The session of a change made with the cookie from a page of the instance: with the CSRF header and an `Origin` of
/// the instance, as [`session_token`] takes it – for those who only see the headers (the relay's founders).
#[cfg(feature = "relay")]
pub(crate) fn posted_session(headers: &HeaderMap, instance: &InstanceInfo, secure: bool) -> Option<String> {
    let token = from_cookie(headers, secure)?;
    let origin = headers.get(header::ORIGIN).and_then(|origin| origin.to_str().ok())?;
    (headers.get(CSRF_HEADER).is_some() && own_origin(origin, instance, secure)).then_some(token)
}

/// Whether a request that authenticates with the cookie comes from a page of the instance: WebSockets carry the
/// cookie without any header a page could be kept from sending, so their `Origin` decides (RFC 6455, 10.2).
#[cfg(feature = "data")]
pub(crate) fn from_own_page(state: &AppState, headers: &HeaderMap, instance: &InstanceInfo) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|origin| origin.to_str().ok())
        .is_some_and(|origin| own_origin(origin, instance, secure(state)))
}

/// The session token of a request: the bearer token, or the cookie – for a change only with the CSRF header and an
/// `Origin` of the instance.
#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
pub(crate) fn session_token(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
    instance: Option<&InstanceInfo>,
) -> Result<String, Response> {
    if let Some(token) = sessions::bearer(headers) {
        return Ok(token);
    }
    let token = from_cookie(headers, secure(state)).ok_or_else(|| sessions::problem(IdentityError::InvalidSession))?;
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(token);
    }
    let marked = headers.get(CSRF_HEADER).is_some();
    let origin = headers.get(header::ORIGIN).and_then(|origin| origin.to_str().ok());
    let from_here = match (origin, instance) {
        (Some(origin), Some(instance)) => own_origin(origin, instance, secure(state)),
        _ => false,
    };
    if marked && from_here { Ok(token) } else { Err(forged()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_session_cookie_is_found_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("theme=dark; __Host-kernoid-session=ks1.a.b; x=1"));
        assert_eq!(from_cookie(&headers, true).as_deref(), Some("ks1.a.b"));
        assert_eq!(from_cookie(&headers, false), None);
        headers.insert(header::COOKIE, HeaderValue::from_static("kernoid-session-other=nope"));
        assert_eq!(from_cookie(&headers, false), None);
    }

    #[test]
    fn over_https_only_the_cookie_bound_to_the_host_counts() {
        let mut headers = HeaderMap::new();
        let both = "kernoid-session=ks1.planted.x; __Host-kernoid-session=ks1.own.y";
        headers.insert(header::COOKIE, HeaderValue::from_static(both));
        assert_eq!(from_cookie(&headers, true).as_deref(), Some("ks1.own.y"));
        headers.insert(header::COOKIE, HeaderValue::from_static("kernoid-session=ks1.planted.x"));
        assert_eq!(from_cookie(&headers, true), None);
        assert_eq!(from_cookie(&headers, false).as_deref(), Some("ks1.planted.x"));
    }

    #[test]
    fn origins_of_the_instance() {
        let instance = InstanceInfo {
            id: uuid::Uuid::nil(),
            name: "Firma".into(),
            primary_domain: "login.firma.de".into(),
            login_ui: Some("https://anmeldung.firma.de/login".into()),
            passkey_rp_id: "login.firma.de".into(),
            domains: vec!["login.firma.de".into(), "sso.firma.de".into()],
        };
        assert!(own_origin("https://login.firma.de", &instance, true));
        assert!(own_origin("https://sso.firma.de", &instance, true));
        assert!(own_origin("https://anmeldung.firma.de", &instance, true));
        assert!(!own_origin("http://login.firma.de", &instance, true), "not over plain HTTP");
        assert!(!own_origin("https://evil.example", &instance, true));
        assert!(!own_origin("null", &instance, true));
    }
}
