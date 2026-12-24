// SPDX-License-Identifier: MIT
//! Logging in with OpenID Connect, as kernoid's own apps do (KPR 0023, 1; RFC 8252): the authorization code flow
//! with PKCE in the system's browser – where kernoid's login page asks for the passkey, the password or a second
//! factor –, kernoid's built-in client of the apps (`kernoid_apps_client_id` in the discovery document), and the
//! scope `urn:kernoid:data`, with which the access token reaches JMAP, CalDAV, CardDAV and WebDAV. `offline_access`
//! gives a refresh token, so that the app stays logged in.
//!
//! [`begin`] gives the URL to open and what to keep; the app opens it (`ASWebAuthenticationSession`, Custom Tabs, the
//! default browser with a loopback listener) and hands the URL it is sent back to [`finish`].
//!
//! A program without a browser of its own – the terminal app – logs in as a device (RFC 8628): [`begin_device`]
//! gives a short user code and where to enter it on any other device; [`wait_device`] waits for the login there.

use std::time::{SystemTime, UNIX_EPOCH};

use kernoid_crypt::{pkce, secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Error, Options, Result, is_local, split_origin};

/// What kernoid's apps ask for.
pub const SCOPES: &str = "openid profile email offline_access urn:kernoid:data";

/// The URI kernoid's apps are sent back to on Apple's systems and Android (their private scheme, RFC 8252, 7.1); on
/// desktops a loopback address with a port of the app's choosing (7.3): `http://127.0.0.1:<port>/oauth`.
pub const APP_REDIRECT_URI: &str = "dev.kernoid.kernoid:/oauth";

/// A login begun: the URL for the browser, and what [`finish`] needs. Keep it until the browser comes back.
#[derive(Clone)]
pub struct Login {
    pub url: String,
    issuer: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    client_id: String,
    redirect_uri: String,
    verifier: String,
    state: String,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// The tokens of a login. `refresh_token` renews them ([`refresh`]); `expires_at` is the access token's end, in
/// seconds since 1970.
#[derive(Clone)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: u64,
    /// For the token endpoint and client id that renew them.
    pub token_endpoint: String,
    pub client_id: String,
    /// Where [`revoke`] ends the login (RFC 7009), if the server has one.
    pub revocation_endpoint: Option<String>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("expires_at", &self.expires_at)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .finish_non_exhaustive()
    }
}

/// What an app keeps of a login to resume it after a restart – in the system's key store, as it is a credential:
/// the refresh token and where it is used, never the access token. kernoid rotates refresh tokens, so it is kept
/// again after every [`refresh`]; presenting one used before ends the login (OAuth 2.0 Security BCP, 4.14).
#[derive(Clone, Serialize, Deserialize)]
pub struct Saved {
    pub refresh_token: String,
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved")
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .finish_non_exhaustive()
    }
}

impl Tokens {
    /// What to keep of these tokens; none without a refresh token.
    pub fn saved(&self) -> Option<Saved> {
        Some(Saved {
            refresh_token: self.refresh_token.clone()?,
            token_endpoint: self.token_endpoint.clone(),
            client_id: self.client_id.clone(),
            revocation_endpoint: self.revocation_endpoint.clone(),
        })
    }
}

impl Saved {
    /// Tokens to renew: the access token is empty until [`refresh`] gives one.
    pub fn tokens(&self) -> Tokens {
        Tokens {
            access_token: String::new(),
            refresh_token: Some(self.refresh_token.clone()),
            expires_at: 0,
            token_endpoint: self.token_endpoint.clone(),
            client_id: self.client_id.clone(),
            revocation_endpoint: self.revocation_endpoint.clone(),
        }
    }
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    kernoid_apps_client_id: Option<String>,
    #[serde(default)]
    device_authorization_endpoint: Option<String>,
}

/// The endpoints of a server's discovery document, on the origin asked.
struct Endpoints {
    issuer: String,
    client_id: String,
    authorization_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    device_authorization_endpoint: Option<String>,
}

/// Reads the discovery document of `origin`: kernoid's client of the apps, and the endpoints – which must be on the
/// host asked, and are used on the origin asked, as the JMAP client keeps to it, so nothing goes elsewhere (and a
/// server behind a proxy that names no port still works).
async fn discover(origin: &str, options: &Options) -> Result<Endpoints> {
    let response = http(origin, options)?
        .get(format!("{origin}/.well-known/openid-configuration"))
        .header("accept", "application/json")
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(Error::Status(response.status().as_u16(), None));
    }
    let discovery: Discovery = response.json(MAX_ANSWER).await.map_err(|error| Error::Protocol(error.to_string()))?;
    let client_id = discovery
        .kernoid_apps_client_id
        .ok_or_else(|| Error::Protocol("this server has no client for kernoid's apps".into()))?;
    let host = |url: &str| split_origin(url).map(|(origin, _)| crate::host(origin).to_ascii_lowercase());
    if host(&discovery.issuer) != host(origin) {
        return Err(Error::Protocol("the server names another issuer".into()));
    }
    let here = |endpoint: &str| -> Result<String> {
        if host(endpoint) != host(origin) {
            return Err(Error::Protocol("the server's endpoints are on another host".into()));
        }
        Ok(format!("{origin}{}", split_origin(endpoint).map_or("/", |(_, path)| path)))
    };
    Ok(Endpoints {
        authorization_endpoint: here(&discovery.authorization_endpoint)?,
        token_endpoint: here(&discovery.token_endpoint)?,
        revocation_endpoint: discovery.revocation_endpoint.as_deref().map(here).transpose()?,
        device_authorization_endpoint: discovery.device_authorization_endpoint.as_deref().map(here).transpose()?,
        issuer: discovery.issuer,
        client_id,
    })
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: u64,
}

fn no_randomness(error: secret::NoRandomness) -> Error {
    Error::Transport(error.to_string())
}

/// The largest answer read.
const MAX_ANSWER: usize = 1 << 20;

fn http(origin: &str, options: &Options) -> Result<kernoid_http::Client> {
    if !origin.starts_with("https://") && !(options.allow_http && origin.starts_with("http://")) && !is_local(origin) {
        return Err(Error::Protocol(format!("{origin} is not HTTPS")));
    }
    crate::http(origin, &options.user_agent, Some(std::time::Duration::from_secs(60)))
}

/// The origin of a server as the user gives it: `https://host`, a URL of it, or the host alone.
fn origin_of(server: &str) -> Result<String> {
    let server = server.trim().trim_end_matches('/');
    let server = if server.contains("://") { server.to_owned() } else { format!("https://{server}") };
    split_origin(&server)
        .map(|(origin, _)| origin.to_owned())
        .ok_or_else(|| Error::Protocol(format!("not a URL: {server}")))
}

/// Begins a login at `server` for kernoid's own apps, to come back to `redirect_uri` ([`APP_REDIRECT_URI`] or a
/// loopback address); `login_hint` fills in the address on the login page.
pub async fn begin(server: &str, redirect_uri: &str, login_hint: Option<&str>, options: &Options) -> Result<Login> {
    let origin = origin_of(server)?;
    let Endpoints { issuer, client_id, authorization_endpoint, token_endpoint, revocation_endpoint, .. } =
        discover(&origin, options).await?;
    let verifier = pkce::verifier().map_err(no_randomness)?;
    let state = secret::token_of(16).map_err(no_randomness)?;
    let challenge = pkce::challenge(&verifier);
    let mut url = url::Url::parse(&authorization_endpoint).map_err(|error| Error::Protocol(error.to_string()))?;
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", SCOPES)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(hint) = login_hint.map(str::trim).filter(|hint| !hint.is_empty()) {
            query.append_pair("login_hint", hint);
        }
    }
    Ok(Login {
        url: url.into(),
        issuer,
        token_endpoint,
        revocation_endpoint,
        client_id,
        redirect_uri: redirect_uri.to_owned(),
        verifier,
        state,
    })
}

/// Finishes a login with the URL the browser was sent back to: checks `state` and `iss` (RFC 9207), and exchanges
/// the code for tokens.
pub async fn finish(login: &Login, callback: &str, options: &Options) -> Result<Tokens> {
    let url = url::Url::parse(callback).map_err(|_| Error::Protocol("not the URL of a login".into()))?;
    let params: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    if params.get("state") != Some(&login.state) {
        return Err(Error::Protocol("the login came back for another request".into()));
    }
    if let Some(iss) = params.get("iss")
        && iss != &login.issuer
    {
        return Err(Error::Protocol("the login came back from another server".into()));
    }
    if let Some(error) = params.get("error") {
        let description = params.get("error_description").cloned();
        return Err(Error::Method { kind: error.clone(), description });
    }
    let code = params.get("code").ok_or_else(|| Error::Protocol("the login came back without a code".into()))?;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", login.redirect_uri.as_str()),
        ("code_verifier", login.verifier.as_str()),
        ("client_id", login.client_id.as_str()),
    ];
    tokens(&login.token_endpoint, &login.client_id, login.revocation_endpoint.as_deref(), &form, options).await
}

/// New tokens for a refresh token; the one used is used up (kernoid rotates them).
pub async fn refresh(tokens: &Tokens, options: &Options) -> Result<Tokens> {
    let refresh_token =
        tokens.refresh_token.as_deref().ok_or_else(|| Error::Protocol("the login has no refresh token".into()))?;
    let form =
        [("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", tokens.client_id.as_str())];
    let mut new =
        self::tokens(&tokens.token_endpoint, &tokens.client_id, tokens.revocation_endpoint.as_deref(), &form, options)
            .await?;
    // A server may keep the refresh token as it is.
    if new.refresh_token.is_none() {
        new.refresh_token = tokens.refresh_token.clone();
    }
    Ok(new)
}

/// The body of an OAuth answer – or its error (RFC 6749, 5.2): one without a code is not about the login but about the
/// server or a proxy, and is its status.
async fn answer(response: kernoid_http::Response) -> Result<Value> {
    let status = response.status().as_u16();
    let body: std::result::Result<Value, _> = response.json(MAX_ANSWER).await;
    if status == 200 {
        return body.map_err(|error| Error::Protocol(error.to_string()));
    }
    let body = body.unwrap_or_default();
    let text = |name: &str| body.get(name).and_then(Value::as_str).map(str::to_owned);
    Err(match text("error") {
        Some(kind) => Error::Method { kind, description: text("error_description") },
        None => Error::Status(status, text("detail")),
    })
}

async fn tokens(
    endpoint: &str,
    client_id: &str,
    revocation_endpoint: Option<&str>,
    form: &[(&str, &str)],
    options: &Options,
) -> Result<Tokens> {
    let (origin, _) = split_origin(endpoint).ok_or_else(|| Error::Protocol(format!("not a URL: {endpoint}")))?;
    let body = kernoid_codec::percent::form::encode(form.iter().copied());
    let response = http(origin, options)?
        .post(endpoint)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await?;
    let body = answer(response).await.map_err(|error| match error {
        // Said in so many words: whatever else went wrong, the login may still be good.
        Error::Method { kind, .. } if kind == "invalid_grant" => Error::Unauthorized,
        error => error,
    })?;
    let answer: TokenAnswer = serde_json::from_value(body).map_err(|error| Error::Protocol(error.to_string()))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    Ok(Tokens {
        access_token: answer.access_token,
        refresh_token: answer.refresh_token,
        expires_at: now + answer.expires_in,
        token_endpoint: endpoint.to_owned(),
        client_id: client_id.to_owned(),
        revocation_endpoint: revocation_endpoint.map(str::to_owned),
    })
}

/// A device's login begun (RFC 8628): show `user_code` and `verification_uri` – or `verification_uri_complete`, as a
/// link or a QR code – and hand it to [`wait_device`].
#[derive(Clone)]
pub struct DeviceLogin {
    /// As the person types it on the other device: `BCDF-GHJK`.
    pub user_code: String,
    pub verification_uri: String,
    /// The same page with the code filled in.
    pub verification_uri_complete: Option<String>,
    /// Until when the code may be entered, in seconds since 1970.
    pub expires_at: u64,
    device_code: String,
    interval: u64,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    client_id: String,
}

impl std::fmt::Debug for DeviceLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLogin")
            .field("verification_uri", &self.verification_uri)
            .field("expires_at", &self.expires_at)
            .field("interval", &self.interval)
            .field("token_endpoint", &self.token_endpoint)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct DeviceAnswer {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

/// Begins a login of this program as a device at `server`, for kernoid's apps (RFC 8628, 3.1).
pub async fn begin_device(server: &str, options: &Options) -> Result<DeviceLogin> {
    let origin = origin_of(server)?;
    let endpoints = discover(&origin, options).await?;
    let endpoint = endpoints
        .device_authorization_endpoint
        .ok_or_else(|| Error::Protocol("this server does not log in devices".into()))?;
    let form = [("client_id", endpoints.client_id.as_str()), ("scope", SCOPES)];
    let body = kernoid_codec::percent::form::encode(form.iter().copied());
    let response = http(&origin, options)?
        .post(&endpoint)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await?;
    let answer: DeviceAnswer =
        serde_json::from_value(answer(response).await?).map_err(|error| Error::Protocol(error.to_string()))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    Ok(DeviceLogin {
        user_code: answer.user_code,
        verification_uri: answer.verification_uri,
        verification_uri_complete: answer.verification_uri_complete,
        expires_at: now + answer.expires_in,
        device_code: answer.device_code,
        interval: answer.interval.unwrap_or(5).max(1),
        token_endpoint: endpoints.token_endpoint,
        revocation_endpoint: endpoints.revocation_endpoint,
        client_id: endpoints.client_id,
    })
}

/// Waits for the person to finish a device's login on the other device, polling as often as the server allows
/// (RFC 8628, 3.5); the tokens, or `Error::Method` with `access_denied` (declined) or `expired_token`.
pub async fn wait_device(login: &DeviceLogin, options: &Options) -> Result<Tokens> {
    let mut interval = login.interval;
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", login.device_code.as_str()),
        ("client_id", login.client_id.as_str()),
    ];
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        match tokens(&login.token_endpoint, &login.client_id, login.revocation_endpoint.as_deref(), &form, options)
            .await
        {
            Err(Error::Method { kind, .. }) if kind == "authorization_pending" => {}
            Err(Error::Method { kind, .. }) if kind == "slow_down" => interval += 5,
            result => return result,
        }
    }
}

/// Ends a login: revokes the refresh token – and with it its access tokens – at the server (RFC 7009). A login the
/// server no longer knows counts as ended.
pub async fn revoke(tokens: &Tokens, options: &Options) -> Result<()> {
    let (Some(endpoint), Some(refresh_token)) = (&tokens.revocation_endpoint, &tokens.refresh_token) else {
        return Ok(());
    };
    let (origin, _) = split_origin(endpoint).ok_or_else(|| Error::Protocol(format!("not a URL: {endpoint}")))?;
    let form =
        [("token", refresh_token.as_str()), ("token_type_hint", "refresh_token"), ("client_id", &tokens.client_id)];
    let body = kernoid_codec::percent::form::encode(form.iter().copied());
    let response = http(origin, options)?
        .post(endpoint)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await?;
    match response.status().as_u16() {
        200 => Ok(()),
        status => Err(Error::Status(status, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let tokens = Tokens {
            access_token: "at-secret".into(),
            refresh_token: Some("rt-secret".into()),
            expires_at: 1,
            token_endpoint: "https://kernoid.example/token".into(),
            client_id: "app".into(),
            revocation_endpoint: None,
        };
        let shown = format!("{tokens:?} {:?}", tokens.saved());
        assert!(shown.contains("kernoid.example") && !shown.contains("secret"), "{shown}");
    }

    #[test]
    fn origins_as_people_type_them() {
        assert_eq!(origin_of("login.example").unwrap(), "https://login.example");
        assert_eq!(origin_of("http://apps.localhost:18382/").unwrap(), "http://apps.localhost:18382");
        assert_eq!(origin_of("https://a.example/jmap/session").unwrap(), "https://a.example");
    }
}
