// SPDX-License-Identifier: AGPL-3.0-or-later
//! A program's server as the relying party of an OpenID provider (KPR 0008, 8): the login with the authorization code
//! flow and PKCE, access tokens and logout tokens checked against the provider's keys, and who logged in as a
//! [`Principal`]. Written against the standard – any provider will do; kernoid's tenant and project roles are read
//! where they are.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_crypt::jose::jwt;
use kernoid_crypt::{pkce, secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::{
    outbound,
    provider::{self, ExternalError, ProviderMetadata},
};

/// kernoid's claim with the account's roles in the application's project: `{"<role>": {"<tenant id>": "<name>"}}`.
pub const KERNOID_ROLES_CLAIM: &str = "urn:kernoid:project:roles";
/// kernoid's claim with the account's tenant.
pub const KERNOID_TENANT_CLAIM: &str = "urn:kernoid:tenant";
/// The claim of a service account's token that names the project it is for (kernoid's KPR 0023, 5).
pub const KERNOID_PROJECT_CLAIM: &str = "urn:kernoid:project";
/// kernoid's scope that asks for the project roles.
pub const KERNOID_ROLES_SCOPE: &str = "urn:kernoid:project:roles";
/// The event of a logout token (OpenID Connect Back-Channel Logout 1.0, 2.4).
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
/// How long the provider's discovery document and keys are kept before they are fetched again.
const PROVIDER_LIFETIME: Duration = Duration::from_secs(60 * 60);
/// The least time between two fetches because of a key id that is not known: anyone can write one into a token.
const REFRESH_PAUSE: Duration = Duration::from_secs(30);
/// Seconds of clock difference accepted.
const LEEWAY: i64 = 120;
/// How long a logout token that does not say when it expires is taken, in seconds from when it was issued.
const LOGOUT_LIFETIME: i64 = 300;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(transparent)]
    Provider(#[from] ExternalError),
    /// The callback does not belong to the login this browser started.
    #[error("the login's state does not match")]
    State,
    #[error("the provider ended the login: {0}")]
    Denied(String),
    #[error("the token is not valid: {0}")]
    Token(String),
    #[error("the settings are not valid: {0}")]
    Settings(String),
}

impl From<secret::NoRandomness> for AuthError {
    fn from(error: secret::NoRandomness) -> Self {
        AuthError::Settings(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, AuthError>;

/// How the program logs in with its provider.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The provider: its issuer, e.g. `https://id.example.org` for a kernoid.
    pub issuer: String,
    /// The program's application at the provider.
    pub client_id: String,
    /// The application's secret; leave out for a public client.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Where the provider sends the browser back, e.g. `https://music.example.org/auth/callback`.
    pub redirect_uri: String,
    /// Scopes asked for besides `openid`; by default `profile`, `email` and kernoid's project roles.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// The claim with the roles, for a provider other than kernoid; kernoid's by default.
    #[serde(default)]
    pub roles_claim: Option<String>,
    /// Let the provider be reached over plain HTTP and at private addresses – only for a provider in the program's
    /// own network, or for development.
    #[serde(default)]
    pub allow_private: bool,
    /// Reach the provider through the proxy the environment names (`HTTPS_PROXY`), for a server that has no other way
    /// out: still only over HTTPS, and never a URL that names an address which is not public – what names lead to is
    /// then for the proxy to filter ([`outbound::Reach`]).
    #[serde(default)]
    pub trust_proxy: bool,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "***"))
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("roles_claim", &self.roles_claim)
            .field("allow_private", &self.allow_private)
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

fn default_scopes() -> Vec<String> {
    ["profile", "email", KERNOID_ROLES_SCOPE].map(str::to_owned).to_vec()
}

/// Who logged in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// The provider's identity of the person – with kernoid, the account's id.
    pub subject: String,
    /// The person's tenant (kernoid: its id), if the provider says.
    pub tenant: Option<String>,
    /// The person's roles in the program – kernoid's project roles.
    pub roles: BTreeSet<String>,
    /// The person's name, if the scope `profile` was asked for. After a login it comes from the ID token or userinfo;
    /// from an access token ([`RelyingParty::verify_access_token`]) only if the token has it, which kernoid's do not.
    pub name: Option<String>,
    /// The person's address (scope `email`), from where the name comes – only if the provider says that it has checked
    /// it (`email_verified`).
    pub email: Option<String>,
    /// The provider's login session, for logging out (`sid`).
    pub session: Option<String>,
    /// Not a person but a **service account**: software acting on its own, with a token of the client credentials grant.
    /// Known by the access token's `client_id`, which is its own `sub` (RFC 9068, 2.2, as kernoid issues them) – a
    /// person's names the application they use.
    #[serde(default)]
    pub service: bool,
}

impl Principal {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }

    /// From the claims of an ID token, an access token or userinfo.
    fn from_claims(claims: &Value, roles_claim: &str) -> Option<Self> {
        let subject = claims["sub"].as_str().filter(|sub| !sub.is_empty())?.to_owned();
        let roles = match &claims[roles_claim] {
            // kernoid's (and ZITADEL's) shape: roles as keys.
            Value::Object(map) => map.keys().cloned().collect(),
            Value::Array(list) => list.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
            Value::String(spaced) => spaced.split_whitespace().map(str::to_owned).collect(),
            _ => BTreeSet::new(),
        };
        let text = |name: &str| claims[name].as_str().map(str::to_owned);
        Some(Self {
            service: claims["client_id"].as_str() == Some(&subject),
            subject,
            tenant: text(KERNOID_TENANT_CLAIM),
            roles,
            name: text("name"),
            email: text("email").filter(|_| {
                // Some providers write it as text.
                claims["email_verified"].as_bool() == Some(true) || claims["email_verified"].as_str() == Some("true")
            }),
            session: text("sid"),
        })
    }
}

/// A login this browser started: kept by the program until the provider sends the browser back (in a cookie).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    /// Where to go after the login – a path of the program.
    pub next: String,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending").field("next", &self.next).finish_non_exhaustive()
    }
}

impl Pending {
    /// As a cookie's value.
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).expect("a pending login serialises"))
    }

    pub fn decode(value: &str) -> Option<Self> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(value).ok()?).ok()
    }
}

/// A login that began: send the browser to `url`, keep `pending`.
#[derive(Debug, Clone)]
pub struct Start {
    pub url: String,
    pub pending: Pending,
}

/// A finished login.
#[derive(Clone)]
pub struct Login {
    pub principal: Principal,
    /// For logging out at the provider (`id_token_hint`).
    pub id_token: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").field("principal", &self.principal).finish_non_exhaustive()
    }
}

/// Whom a logout token ends: every session of `subject`, or the one login `session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logout {
    pub subject: Option<String>,
    pub session: Option<String>,
}

/// A logout token that was checked: whom it ends, its id and until when it counts.
#[derive(Debug, Clone)]
pub(crate) struct LogoutToken {
    pub(crate) logout: Logout,
    id: String,
    until: i64,
}

/// `next` as a path of the program at `origin`, or `/`. Browsers read a backslash as a slash and leave tabs and line
/// breaks out, so what begins with one slash may still name another host; the URL standard decides, not the text.
pub(crate) fn own_path(origin: &Url, next: &str) -> String {
    let plain = next.starts_with('/') && !next.contains(|c: char| c == '\\' || c.is_control());
    let url = plain.then(|| origin.join(next).ok()).flatten().filter(|url| url.origin() == origin.origin());
    let path = url.map(|url| url[url::Position::BeforePath..].to_owned());
    path.filter(|path| !path.starts_with("//")).unwrap_or_else(|| "/".into())
}

/// What the provider says about itself, fetched once in a while.
#[derive(Debug, Clone)]
struct Known {
    metadata: ProviderMetadata,
    keys: Vec<Value>,
    fetched: Instant,
}

/// The program as the relying party of its provider. Cheap to clone.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    settings: Arc<Settings>,
    client: kernoid_http::Client,
    known: Arc<RwLock<Option<Known>>>,
    /// Held while the provider is asked, so that many requests at once ask once; when it was last asked because of an
    /// unknown key, and whether it answered.
    asked: Arc<Mutex<Option<(Instant, bool)>>>,
    /// The logout tokens taken, until they expire: each counts once.
    logouts: Arc<Mutex<HashMap<String, i64>>>,
}

impl RelyingParty {
    pub fn new(settings: Settings) -> Result<Self> {
        let redirect =
            Url::parse(&settings.redirect_uri).map_err(|e| AuthError::Settings(format!("redirect_uri: {e}")))?;
        if redirect.scheme() != "https" && !settings.allow_private {
            return Err(AuthError::Settings(
                "redirect_uri must be HTTPS (or set allow_private, for development)".into(),
            ));
        }
        let client = outbound::client(outbound::Reach {
            allow_private: settings.allow_private,
            trust_proxy: settings.trust_proxy,
        });
        Ok(Self {
            settings: Arc::new(settings),
            client,
            known: Arc::default(),
            asked: Arc::default(),
            logouts: Arc::default(),
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// `next`, if it is a path of the program, else `/`.
    pub(crate) fn own_path(&self, next: &str) -> String {
        Url::parse(&self.settings.redirect_uri).map_or_else(|_| "/".into(), |origin| own_path(&origin, next))
    }

    fn roles_claim(&self) -> &str {
        self.settings.roles_claim.as_deref().unwrap_or(KERNOID_ROLES_CLAIM)
    }

    /// What is known of the provider, unless it is old.
    async fn fresh(&self) -> Option<Known> {
        self.known.read().await.clone().filter(|known| known.fetched.elapsed() < PROVIDER_LIFETIME)
    }

    /// The provider's metadata and keys – fetched again when they are old, or when `refresh` (an unknown key), but for
    /// that at most once in [`REFRESH_PAUSE`]: until then what is known has to do – or, if the provider did not answer, it is
    /// an outage and not the token's fault.
    async fn known(&self, refresh: bool) -> Result<Known> {
        if !refresh && let Some(known) = self.fresh().await {
            return Ok(known);
        }
        let mut asked = self.asked.lock().await;
        // Whoever waited here finds what the one before fetched.
        if let Some(known) = self.fresh().await {
            match *asked {
                _ if !refresh => return Ok(known),
                Some((at, answered)) if at.elapsed() < REFRESH_PAUSE => {
                    let silent = || ExternalError::Unreachable("it did not answer a moment ago".into());
                    return if answered { Ok(known) } else { Err(silent().into()) };
                }
                _ => {}
            }
        }
        // Only this counts: a program that has just fetched the keys may meet a new one in the very next token.
        if refresh {
            *asked = Some((Instant::now(), false));
        }
        let allow = self.settings.allow_private;
        let metadata = provider::discover(&self.client, &self.settings.issuer, allow).await?;
        let keys = provider::keys(&self.client, &metadata, allow).await?;
        let known = Known { metadata, keys, fetched: Instant::now() };
        *self.known.write().await = Some(known.clone());
        if let Some((_, answered)) = asked.as_mut() {
            *answered = true;
        }
        Ok(known)
    }

    /// Begins a login; afterwards the browser comes back to `redirect_uri`, and then goes on to `next` (a path of the
    /// program – anything else becomes `/`).
    pub async fn start(&self, next: &str) -> Result<Start> {
        let known = self.known(false).await?;
        let pending = Pending {
            state: secret::token()?,
            nonce: secret::token()?,
            verifier: pkce::verifier()?,
            next: self.own_path(next),
        };
        let challenge = pkce::challenge(&pending.verifier);
        let mut scopes = vec!["openid".to_owned()];
        scopes.extend(self.settings.scopes.iter().filter(|scope| *scope != "openid").cloned());
        let mut url = Url::parse(&known.metadata.authorization_endpoint)
            .map_err(|e| AuthError::Provider(ExternalError::Invalid(e.to_string())))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("redirect_uri", &self.settings.redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &pending.state)
            .append_pair("nonce", &pending.nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(Start { url: url.into(), pending })
    }

    /// Finishes the login the browser came back with: `state` must be the pending one's; the code is exchanged and
    /// the ID token checked. The person's name and address come from userinfo if the ID token does not have them.
    pub async fn finish(&self, pending: &Pending, code: &str, state: &str) -> Result<Login> {
        if !secret::eq(state.as_bytes(), pending.state.as_bytes()) {
            return Err(AuthError::State);
        }
        let known = self.known(false).await?;
        let tokens = provider::exchange_code(
            &self.client,
            &known.metadata,
            code,
            &self.settings.redirect_uri,
            &pending.verifier,
            &self.settings.client_id,
            self.settings.client_secret.as_deref(),
            self.settings.allow_private,
        )
        .await?;
        let mut keys = known.keys;
        if provider::names_unknown_key(&tokens.id_token, &keys) {
            keys = self.known(true).await?.keys;
        }
        let expected = provider::Expected {
            issuer: &self.settings.issuer,
            client_id: &self.settings.client_id,
            nonce: &pending.nonce,
            now: jiff::Timestamp::now().as_second(),
        };
        let mut claims = provider::verify_id_token(&tokens.id_token, &keys, expected)?;
        provider::add_profile(
            &self.client,
            &known.metadata,
            &mut claims,
            tokens.access_token.as_deref(),
            &self.settings.scopes,
            self.settings.allow_private,
        )
        .await;
        let principal = Principal::from_claims(&claims, self.roles_claim())
            .ok_or_else(|| AuthError::Token("the ID token has no subject".into()))?;
        Ok(Login {
            principal,
            id_token: tokens.id_token,
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
        })
    }

    /// Checks a signed token of the provider – its signature, issuer and time – and gives its claims.
    async fn verify(&self, token: &str) -> Result<(Value, Value)> {
        let mut keys = self.known(false).await?.keys;
        if provider::names_unknown_key(token, &keys) {
            keys = self.known(true).await?.keys;
        }
        let (header, claims) = provider::verify_signature(token, &keys).map_err(AuthError::Token)?;
        if claims["iss"].as_str().map(|iss| iss.trim_end_matches('/'))
            != Some(self.settings.issuer.trim_end_matches('/'))
        {
            return Err(AuthError::Token("it comes from another issuer".into()));
        }
        let now = jiff::Timestamp::now().as_second();
        if claims["iat"].as_i64().is_some_and(|iat| iat - LEEWAY > now) {
            return Err(AuthError::Token("it was issued in the future".into()));
        }
        Ok((header, claims))
    }

    fn audience_is_mine(&self, claims: &Value) -> bool {
        claims.as_object().is_some_and(|claims| jwt::audiences(claims).contains(&self.settings.client_id.as_str()))
    }

    /// Checks an access token the program's apps send as `Authorization: Bearer` – a JWT (RFC 9068, as kernoid issues
    /// for applications that ask for it) for this application, not expired. Service accounts of the project have such
    /// tokens, too ([`Principal::service`]). An [`AuthError::Token`] is the token's fault; any other says that it could not
    /// be checked.
    pub async fn verify_access_token(&self, token: &str) -> Result<Principal> {
        let (header, claims) = self.verify(token).await?;
        let kind = header["typ"].as_str().unwrap_or_default().to_ascii_lowercase();
        if kind != "at+jwt" && kind != "application/at+jwt" {
            return Err(AuthError::Token("it is not an access token".into()));
        }
        if !self.audience_is_mine(&claims) {
            return Err(AuthError::Token("it is for another application".into()));
        }
        if claims["exp"].as_i64().is_none_or(|exp| exp + LEEWAY < jiff::Timestamp::now().as_second()) {
            return Err(AuthError::Token("it has expired".into()));
        }
        Principal::from_claims(&claims, self.roles_claim()).ok_or_else(|| AuthError::Token("it has no subject".into()))
    }

    /// Checks the token of a **service account** (kernoid's KPR 0023, 5): an access token as
    /// [`verify_access_token`](Self::verify_access_token) checks it, issued with the client credentials grant to the
    /// account itself (`client_id` is `sub`) for one project – a person's token for the application is refused. Its
    /// roles are those the account held when it got the token, at most an access token's lifetime ago.
    pub async fn verify_service_token(&self, token: &str) -> Result<Principal> {
        let (_, claims) = self.verify(token).await?;
        if claims["client_id"].as_str().is_none_or(|client| Some(client) != claims["sub"].as_str())
            || claims[KERNOID_PROJECT_CLAIM].as_str().is_none()
        {
            return Err(AuthError::Token("it is not a service account's".into()));
        }
        self.verify_access_token(token).await
    }

    /// A service account's token as [`verify_service_token`](Self::verify_service_token) checks it, and the account as
    /// it is **now**: the provider is asked at every call (RFC 7662), so that a role taken away or an account
    /// deactivated counts at once. Needs the application's secret.
    pub async fn current_service(&self, token: &str) -> Result<Principal> {
        let issued = self.verify_service_token(token).await?;
        let secret = self
            .settings
            .client_secret
            .as_deref()
            .ok_or_else(|| AuthError::Settings("asking about tokens needs client_secret".into()))?;
        let known = self.known(false).await?;
        let allow = self.settings.allow_private;
        let answer =
            provider::introspect(&self.client, &known.metadata, token, &self.settings.client_id, secret, allow)
                .await?
                .ok_or_else(|| AuthError::Token("it no longer counts".into()))?;
        Principal::from_claims(&answer, self.roles_claim())
            .filter(|principal| principal.subject == issued.subject)
            .ok_or_else(|| AuthError::Token("the provider names another account".into()))
    }

    /// Checks a logout token of back-channel logout (OpenID Connect Back-Channel Logout 1.0, 2.6): each counts once,
    /// and until it expires.
    pub async fn verify_logout_token(&self, token: &str) -> Result<Logout> {
        let checked = self.check_logout_token(token).await?;
        self.logged_out(&checked).await;
        Ok(checked.logout)
    }

    /// Marks a logout token as taken, once the sessions it names have ended.
    pub(crate) async fn logged_out(&self, token: &LogoutToken) {
        let now = jiff::Timestamp::now().as_second();
        let mut taken = self.logouts.lock().await;
        taken.retain(|_, until| *until >= now);
        taken.insert(token.id.clone(), token.until);
    }

    /// The checks of [`verify_logout_token`](Self::verify_logout_token), without marking the token as taken.
    pub(crate) async fn check_logout_token(&self, token: &str) -> Result<LogoutToken> {
        let (header, claims) = self.verify(token).await?;
        let kind = header["typ"].as_str().unwrap_or("jwt").to_ascii_lowercase();
        if !matches!(kind.trim_start_matches("application/"), "logout+jwt" | "jwt") {
            return Err(AuthError::Token("it is not a logout token".into()));
        }
        if !self.audience_is_mine(&claims) {
            return Err(AuthError::Token("it is for another application".into()));
        }
        if !claims["events"].as_object().is_some_and(|events| events.contains_key(LOGOUT_EVENT)) {
            return Err(AuthError::Token("it is not a logout token".into()));
        }
        if claims.get("nonce").is_some() {
            return Err(AuthError::Token("a logout token has no nonce".into()));
        }
        let text = |name: &str| claims[name].as_str().filter(|value| !value.is_empty()).map(str::to_owned);
        let logout = Logout { subject: text("sub"), session: text("sid") };
        if logout.subject.is_none() && logout.session.is_none() {
            return Err(AuthError::Token("it names no one".into()));
        }
        let issued =
            claims["iat"].as_i64().ok_or_else(|| AuthError::Token("it does not say when it was issued".into()))?;
        let until = claims["exp"].as_i64().unwrap_or(issued.saturating_add(LOGOUT_LIFETIME)).saturating_add(LEEWAY);
        if until < jiff::Timestamp::now().as_second() {
            return Err(AuthError::Token("it has expired".into()));
        }
        let id = text("jti").ok_or_else(|| AuthError::Token("it has no id".into()))?;
        if self.logouts.lock().await.contains_key(&id) {
            return Err(AuthError::Token("it was used before".into()));
        }
        Ok(LogoutToken { logout, id, until })
    }

    /// Where to send the browser to log out at the provider too, if it has an end session endpoint; `after` is where the
    /// provider sends it from there, if that address is registered with it (`post_logout_redirect_uri`).
    pub async fn logout_url(&self, id_token: Option<&str>, after: Option<&str>) -> Result<Option<String>> {
        let known = self.known(false).await?;
        let Some(endpoint) = known.metadata.end_session_endpoint else { return Ok(None) };
        let mut url = Url::parse(&endpoint).map_err(|e| AuthError::Provider(ExternalError::Invalid(e.to_string())))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("client_id", &self.settings.client_id);
            if let Some(hint) = id_token {
                query.append_pair("id_token_hint", hint);
            }
            if let Some(after) = after {
                query.append_pair("post_logout_redirect_uri", after);
            }
        }
        Ok(Some(url.into()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn principals_from_kernoid_and_other_providers() {
        let kernoid = json!({ "sub": "0193…", "urn:kernoid:tenant": "t1", "name": "Ada", "email": "ada@example.org",
            "email_verified": true, "sid": "s1", "urn:kernoid:project:roles": { "librarian": { "t1": "School" } } });
        let principal = Principal::from_claims(&kernoid, KERNOID_ROLES_CLAIM).unwrap();
        assert_eq!(principal.tenant.as_deref(), Some("t1"));
        assert!(principal.has_role("librarian") && !principal.has_role("admin"));
        assert_eq!(principal.session.as_deref(), Some("s1"));
        let other = json!({ "sub": "x", "groups": ["a", "b"], "email": "x@example.org", "email_verified": false });
        let principal = Principal::from_claims(&other, "groups").unwrap();
        assert_eq!(principal.roles.len(), 2);
        assert_eq!(principal.email, None);
        assert!(Principal::from_claims(&json!({ "sub": "" }), "roles").is_none());
    }

    #[test]
    fn service_accounts_are_known_by_their_token() {
        let service = |claims: Value| Principal::from_claims(&claims, "roles").unwrap().service;
        assert!(service(json!({ "sub": "robot", "client_id": "robot" })));
        assert!(!service(json!({ "sub": "ada", "client_id": "music" })) && !service(json!({ "sub": "ada" })));
    }

    #[test]
    fn plain_http_is_for_development() {
        let settings = |allow: bool| {
            let settings = json!({ "issuer": "http://localhost:8080", "client_id": "music",
                "redirect_uri": "http://localhost:8112/auth/callback", "allow_private": allow });
            RelyingParty::new(serde_json::from_value(settings).unwrap())
        };
        assert!(settings(false).unwrap_err().to_string().contains("allow_private") && settings(true).is_ok());
    }

    #[test]
    fn an_address_counts_only_when_the_provider_checked_it() {
        let email = |verified: Value| {
            let claims = json!({ "sub": "x", "email": "x@example.org", "email_verified": verified });
            Principal::from_claims(&claims, "roles").unwrap().email
        };
        assert!(email(json!(true)).is_some() && email(json!("true")).is_some());
        for unchecked in [json!(false), json!("false"), Value::Null, json!(1)] {
            assert_eq!(email(unchecked.clone()), None, "{unchecked}");
        }
        assert_eq!(Principal::from_claims(&json!({ "sub": "x", "email": "x@y.org" }), "roles").unwrap().email, None);
    }

    #[test]
    fn after_the_login_the_browser_stays_with_the_program() {
        let origin = Url::parse("https://music.example.org/auth/callback").unwrap();
        for (next, path) in [
            ("/library?of=a#b", "/library?of=a#b"),
            ("/", "/"),
            ("/a/../b", "/b"),
            ("/b\u{fc}cher", "/b%C3%BCcher"),
            ("/https://evil.example", "/https://evil.example"),
        ] {
            assert_eq!(own_path(&origin, next), path);
        }
        for next in [
            "",
            "library",
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "/\n/evil.example",
            "/.//evil.example",
            "/a/..//evil.example",
            "\\\\evil.example",
            "/x\r\nSet-Cookie: a=b",
            "javascript:alert(1)",
        ] {
            assert_eq!(own_path(&origin, next), "/", "{next:?}");
        }
    }

    #[test]
    fn pending_logins_survive_a_cookie() {
        let pending = Pending { state: "s".into(), nonce: "n".into(), verifier: "v".into(), next: "/x".into() };
        assert_eq!(Pending::decode(&pending.encode()), Some(pending));
        assert_eq!(Pending::decode("not base64 json"), None);
    }
}
