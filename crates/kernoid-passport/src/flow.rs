// SPDX-License-Identifier: AGPL-3.0-or-later
//! The authorization code flow with PKCE and refresh tokens (OpenID Connect Core 1.0, OAuth 2.1 draft, RFC 7636,
//! RFC 9207, RFC 9700), consent and offline access, JWT access tokens (RFC 9068), token introspection (RFC 7662) and
//! revocation (RFC 7009), RP-initiated and front-channel logout (OpenID Connect RP-Initiated Logout 1.0,
//! Front-Channel Logout 1.0).

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_accounts::{DomainName, InstanceInfo, app_login};
use kernoid_crypt::pkce;
use serde::Serialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    Oidc, OidcError, Result,
    application::{ApplicationInfo, Kind, TokenFormat},
    internal, jwt, lifetime, lookup_hash, random_secret,
};

/// Scopes kernoid knows; others are ignored, as OpenID Connect allows.
pub const SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    OFFLINE_SCOPE,
    ROLES_SCOPE,
    kernoid_accounts::app_password::MAIL_SCOPE,
    kernoid_accounts::app_password::DATA_SCOPE,
    kernoid_accounts::app_password::TASKS_SCOPE,
];
/// Refresh tokens that outlive the session (OpenID Connect Core, 11) – for applications that may ask for it, with the
/// person's consent.
pub const OFFLINE_SCOPE: &str = "offline_access";
/// Scopes whose access tokens reach what a person has – their mail and their data: no application but kernoid's own
/// gets one without the person's consent, whatever its options say (KPR 0023, 1).
pub const PERSONAL_SCOPES: &[&str] = &[
    kernoid_accounts::app_password::MAIL_SCOPE,
    kernoid_accounts::app_password::DATA_SCOPE,
    kernoid_accounts::app_password::TASKS_SCOPE,
];
/// Asks for the account's roles in the application's project, also when the project does not assert them anyway.
pub const ROLES_SCOPE: &str = "urn:kernoid:project:roles";
/// The claim with the project roles: `{"<role key>": {"<tenant id>": "<tenant name>"}}`, shaped like ZITADEL's
/// `urn:zitadel:iam:org:project:roles`.
pub const ROLES_CLAIM: &str = "urn:kernoid:project:roles";
/// The claim with the account's tenant (its id), in every ID token, JWT access token and userinfo answer – for the
/// programs that log in with kernoid (KPR 0008, 8).
pub const TENANT_CLAIM: &str = kernoid_auth::relying::KERNOID_TENANT_CLAIM;
/// Restricts a login to one tenant: `urn:kernoid:tenant:id:<tenant id>`.
pub const TENANT_SCOPE: &str = "urn:kernoid:tenant:id:";
/// The same, naming the tenant by a domain it has proven: `urn:kernoid:tenant:domain:<domain>`.
pub const TENANT_DOMAIN_SCOPE: &str = "urn:kernoid:tenant:domain:";
/// What every restriction to a tenant begins with; one kernoid does not understand restricts to none.
const TENANT_SCOPES: &str = "urn:kernoid:tenant:";
const MAX_PARAMETER: usize = 512;
/// `prompt` values kernoid knows (OpenID Connect Core, 3.1.2.1).
pub const PROMPTS: &[&str] = &["none", "login", "consent", "select_account"];
/// Errors the login UI may end an auth request with.
pub const UI_ERRORS: &[&str] =
    &["login_required", "consent_required", "interaction_required", "account_selection_required", "access_denied"];

/// The query of an authorization request, as sent.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct AuthorizeRequest {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
}

/// Where `authorize` sends the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorized {
    /// To the login UI, which finishes the auth request with a session.
    Login { auth_request: String, url: String },
    /// Back to the (checked) redirect URI with an error.
    Error { url: String },
}

/// An auth request, as the login UI may show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthRequestInfo {
    pub id: String,
    pub application: String,
    pub scopes: Vec<String>,
    /// What the login UI must respect: `none` (no interaction – end with `login_required` if there is no session),
    /// `login` (log in again), `consent`, `select_account`.
    pub prompt: Vec<String>,
    /// The session may be at most this many seconds old.
    pub max_age: Option<i32>,
    pub expires_at: Timestamp,
    /// A device's login (RFC 8628): the person entered its user code; finishing it asks for consent every time.
    pub device: bool,
    /// The answer goes to a program on the person's device (a private scheme, a loopback address): finishing it needs
    /// [`Answer::confirmed`] every time.
    pub confirmation: bool,
}

/// What the person said to an auth request on the login UI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Answer {
    /// They agreed to what the application asks for, after the login UI showed it (on
    /// [`OidcError::ConsentRequired`]).
    pub consent: bool,
    /// They want this login: the login UI named the application and said to go on only with a login one started
    /// oneself, and the person did – with a button, or by logging in on that page (on
    /// [`OidcError::ConfirmationRequired`]).
    pub confirmed: bool,
}

/// The form of a token request, with the client as authenticated by the caller (Basic header or form).
#[derive(Clone, Default)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    /// For a refresh: fewer scopes than granted, if wanted.
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// For the device grant (RFC 8628, 3.4): the device code.
    pub device_code: Option<String>,
}

impl std::fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenRequest")
            .field("grant_type", &self.grant_type)
            .field("redirect_uri", &self.redirect_uri)
            .field("scope", &self.scope)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// The query of a logout request (OpenID Connect RP-Initiated Logout 1.0, 2).
#[derive(Clone, Default, serde::Deserialize)]
pub struct EndSessionRequest {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

impl std::fmt::Debug for EndSessionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndSessionRequest")
            .field("client_id", &self.client_id)
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// What an RP-initiated logout leads to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndSession {
    /// The registered `post_logout_redirect_uri`, with `state`.
    pub redirect: Option<String>,
    /// Front-channel logout URIs of the applications the session logged in to, with `iss` and `sid`: the page that
    /// confirms the logout loads each in a frame.
    pub frontchannel: Vec<String>,
    /// The application that asked, if it is known.
    pub client: Option<Uuid>,
    /// `redirect` is the SAML provider the session came from, which sends the browser on.
    pub at_provider: bool,
}

#[derive(Clone, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    /// None for a service account's token (KPR 0023, 5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// The next refresh token; the one used for this response is used up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// What one login granted, for issuing tokens.
pub(crate) struct Grant {
    pub(crate) account: Uuid,
    /// The session the login was in; for offline grants it may be gone.
    pub(crate) session: Option<Uuid>,
    /// `offline_access`: the tokens outlive the session.
    pub(crate) offline: bool,
    /// The auth request: every token of one login belongs to it.
    pub(crate) family: String,
    /// The access token's scopes.
    pub(crate) scopes: Vec<String>,
    /// All that was granted: the refresh token's. More than `scopes` if the application asked for less this time.
    pub(crate) granted: Vec<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) auth_time: Timestamp,
    pub(crate) checks: Vec<String>,
    pub(crate) session_expires: Timestamp,
}

pub type Claims = Map<String, Value>;

/// What [`Oidc::clean_up`] removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cleaned {
    pub auth_requests: u64,
    pub codes: u64,
    pub access_tokens: u64,
    pub refresh_tokens: u64,
    pub idp_logins: u64,
    pub logout_notifications: u64,
}

/// What kernoid's own apps may ask for: what kernoid knows.
const KNOWN_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    OFFLINE_SCOPE,
    kernoid_accounts::app_password::MAIL_SCOPE,
    kernoid_accounts::app_password::DATA_SCOPE,
    kernoid_accounts::app_password::TASKS_SCOPE,
    ROLES_SCOPE,
];

/// The scopes a client asks for. For kernoid's own apps (`builtin`) those kernoid does not know are left out: whoever
/// starts such a login would otherwise write into what the person is shown.
pub(crate) fn asked_scopes(scope: &str, builtin: bool) -> Result<Vec<String>> {
    let mut list = scopes(scope).ok_or(OidcError::InvalidScope)?;
    list.retain(|scope| !builtin || KNOWN_SCOPES.contains(&scope.as_str()) || scope.starts_with(TENANT_SCOPES));
    Ok(list)
}

/// A list of scopes, of the characters they are made of (RFC 6749, 3.3); `None` for other text.
fn scopes(scope: &str) -> Option<Vec<String>> {
    if !scope.bytes().all(|b| matches!(b, 0x20..=0x7e) && b != b'"' && b != b'\\') {
        return None;
    }
    let mut list: Vec<String> = Vec::new();
    for (n, scope) in scope.split_ascii_whitespace().enumerate() {
        // A login never gives what only a service account's own credentials do (KPR 0024, 6).
        if scope.starts_with(crate::admin_scope::ADMIN_SCOPE) {
            continue;
        }
        // Too much is dropped – but never a restriction, which would open what it is to close.
        let kept = n < 50 && scope.len() <= 200 || scope.starts_with(TENANT_SCOPES);
        if kept && !list.iter().any(|known| known == scope) {
            list.push(scope.to_owned());
        }
    }
    Some(list)
}

/// `uri` with `pairs` added to its query.
pub(crate) fn with_query(uri: &str, pairs: &[(&str, &str)]) -> Result<String> {
    if pairs.is_empty() {
        return Ok(uri.to_owned());
    }
    let mut url = url::Url::parse(uri).map_err(internal)?;
    url.query_pairs_mut().extend_pairs(pairs);
    Ok(url.into())
}

pub(crate) fn store(error: sqlx::Error) -> OidcError {
    internal(error)
}

/// Stores an access token ([`Oidc::access_token`]) and a new refresh token for `grant`; returns the latter. It lives as
/// long as the session; an offline one [`lifetime::OFFLINE_REFRESH`] from now, and the tokens of an offline grant are
/// not bound to the session. The access token is stored by its hash whatever its form, so that revocation, introspection
/// and userinfo work alike.
pub(crate) async fn issue(
    connection: &mut sqlx::PgConnection,
    instance: &InstanceInfo,
    client: &ApplicationInfo,
    grant: &Grant,
    access_token: &str,
) -> Result<String> {
    let bound = grant.session.filter(|_| !grant.offline);
    sqlx::query!(
        "INSERT INTO access_tokens
                 (token_hash, instance_id, application_id, account_id, session_id, auth_request_id, scopes, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8))",
        &lookup_hash(access_token)[..],
        instance.id,
        client.id,
        grant.account,
        bound,
        grant.family,
        &grant.scopes,
        lifetime::ACCESS_TOKEN.as_secs() as f64,
    )
    .execute(&mut *connection)
    .await
    .map_err(store)?;
    let refresh_token = random_secret("krt1.")?;
    let expires = if grant.offline { Timestamp::now() + lifetime::OFFLINE_REFRESH } else { grant.session_expires };
    sqlx::query!(
        "INSERT INTO refresh_tokens
                 (token_hash, family, instance_id, application_id, account_id, session_id, scopes, expires_at, offline,
                  auth_time, checks)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        &lookup_hash(&refresh_token)[..],
        grant.family,
        instance.id,
        client.id,
        grant.account,
        grant.session,
        &grant.granted,
        expires.to_sqlx(),
        grant.offline,
        grant.auth_time.to_sqlx(),
        &grant.checks,
    )
    .execute(&mut *connection)
    .await
    .map_err(store)?;
    Ok(refresh_token)
}

/// Refuses tokens for a session that ended, or whose account or tenant was deactivated.
pub(crate) async fn session_lives(connection: &mut sqlx::PgConnection, session: Uuid) -> Result<()> {
    let lives = sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM live_sessions s JOIN accounts a ON a.id = s.account_id JOIN tenants t ON t.id = s.tenant_id
               WHERE s.id = $1 AND s.ends_at > now() AND a.active AND t.active
           ) AS "lives!""#,
        session,
    )
    .fetch_one(connection)
    .await
    .map_err(store)?;
    if lives { Ok(()) } else { Err(OidcError::InvalidGrant("the session has ended".into())) }
}

/// Which of `scopes` an application gets only with the person's consent: staying connected and reaching their data.
/// None for kernoid's own apps, which the person installed to use this account – the client made with the instance,
/// of no tenant, not one that calls itself so.
fn scopes_needing_consent<'s>(application: &ApplicationInfo, scopes: &'s [String]) -> Vec<&'s str> {
    if application.builtin {
        return Vec::new();
    }
    let needs = |scope: &&str| *scope == OFFLINE_SCOPE || PERSONAL_SCOPES.contains(scope);
    scopes.iter().map(String::as_str).filter(needs).collect()
}

/// Refuses tokens with scopes that need consent and are not in the one recorded: asked at the login, it is checked
/// again wherever tokens are issued, as it may have been withdrawn since, or never been asked for.
pub(crate) async fn require_consent(
    connection: &mut sqlx::PgConnection,
    application: &ApplicationInfo,
    account: Uuid,
    scopes: &[String],
) -> Result<()> {
    let needed = scopes_needing_consent(application, scopes);
    if needed.is_empty() {
        return Ok(());
    }
    let given = sqlx::query_scalar!(
        "SELECT scopes FROM consents WHERE account_id = $1 AND application_id = $2",
        account,
        application.id,
    )
    .fetch_optional(connection)
    .await
    .map_err(store)?
    .unwrap_or_default();
    if needed.iter().all(|scope| given.iter().any(|agreed| agreed == scope)) {
        return Ok(());
    }
    Err(OidcError::InvalidGrant("the person has not agreed to what the application asks for; log in again".into()))
}

/// Whether a redirect URI is one registered: the same – or, for the loopback addresses 127.0.0.1 and [::1] over HTTP,
/// the same but for the port, which a native app picks when it listens (RFC 8252, 7.3).
pub(crate) fn redirect_allowed(registered: &str, given: &str) -> bool {
    registered == given || matches!((loopback(registered), loopback(given)), (Some(a), Some(b)) if a == b)
}

/// Whether an answer to this redirect URI goes to a program on the person's device instead of a web site, whose name and
/// certificate say who gets it. Only `https` to another machine is one: a private scheme, `localhost` and the names below
/// it (RFC 6761, 6.3) and the addresses of the machine itself are whichever program's took them, with TLS or without.
fn answers_on_the_device(redirect_uri: &str) -> bool {
    // The unspecified address reaches the machine itself, too.
    let own_v4 = |ip: std::net::Ipv4Addr| ip.is_loopback() || ip.is_unspecified();
    let Ok(uri) = url::Url::parse(redirect_uri) else { return true };
    if uri.scheme() != "https" {
        return true;
    }
    match uri.host() {
        Some(url::Host::Domain(name)) => {
            let name = name.strip_suffix('.').unwrap_or(name);
            name.rsplit('.').next().is_some_and(|last| last.eq_ignore_ascii_case("localhost"))
        }
        Some(url::Host::Ipv4(ip)) => own_v4(ip),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback() || ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(own_v4),
        None => true,
    }
}

/// The host of a loopback redirect URI and what follows its authority (`/` for nothing), leaving out the port. Read as
/// a browser reads it – parsed, without userinfo or fragment – and compared as written: whatever a parser would
/// rewrite (another spelling of the address, backslashes, white space) is none.
fn loopback(uri: &str) -> Option<(&'static str, &str)> {
    let parsed = url::Url::parse(uri).ok()?;
    if parsed.scheme() != "http" || !crate::application::plain(uri, &parsed) || parsed.fragment().is_some() {
        return None;
    }
    let host = match parsed.host()? {
        url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST) => "127.0.0.1",
        url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST) => "[::1]",
        _ => return None,
    };
    let rest = uri.strip_prefix("http://")?.strip_prefix(host)?;
    let rest = match rest.strip_prefix(':') {
        Some(port) => {
            let rest = port.trim_start_matches(|c: char| c.is_ascii_digit());
            if rest.len() == port.len() {
                return None;
            }
            rest
        }
        None => rest,
    };
    match rest.chars().next() {
        None => Some((host, "/")),
        Some('/' | '?') => Some((host, rest)),
        Some(_) => None,
    }
}

/// The discovery document of an instance (OpenID Connect Discovery 1.0), with the client id of kernoid's own apps.
pub fn discovery(issuer: &str, apps_client: Option<Uuid>) -> Value {
    let scopes: Vec<&str> = SCOPES.iter().copied().chain([crate::admin_scope::ADMIN_SCOPE]).collect();
    json!({
        "kernoid_apps_client_id": apps_client.map(|id| id.to_string()),
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/v2/authorize"),
        "token_endpoint": format!("{issuer}/oauth/v2/token"),
        "userinfo_endpoint": format!("{issuer}/oidc/v1/userinfo"),
        "end_session_endpoint": format!("{issuer}/oidc/v1/end_session"),
        "revocation_endpoint": format!("{issuer}/oauth/v2/revoke"),
        "introspection_endpoint": format!("{issuer}/oauth/v2/introspect"),
        "jwks_uri": format!("{issuer}/oauth/v2/keys"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "device_authorization_endpoint": format!("{issuer}/oauth/v2/device_authorization"),
        "grant_types_supported": ["authorization_code", "refresh_token", crate::device::DEVICE_GRANT, crate::service::CLIENT_CREDENTIALS],
        "prompt_values_supported": PROMPTS,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [crate::keys::ALGORITHM],
        "scopes_supported": scopes,
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "amr", "azp",
                             "name", "preferred_username", "email", "email_verified", ROLES_CLAIM, TENANT_CLAIM],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "frontchannel_logout_supported": true,
        "frontchannel_logout_session_supported": true,
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
    })
}

impl Oidc {
    /// The client id of kernoid's own apps on an instance.
    pub async fn apps_client(&self, instance: Uuid) -> Result<Option<Uuid>> {
        sqlx::query_scalar!("SELECT id FROM applications WHERE instance_id = $1 AND builtin", instance)
            .fetch_optional(self.pool())
            .await
            .map_err(internal)
    }

    /// The applications of an instance whose answers go, or went, to programs on a person's device: kernoid's own apps,
    /// those with a redirect URI there now, and those with a login still kept that was answered there. Ids and names,
    /// kernoid's own first.
    pub async fn applications_on_devices(&self, instance: Uuid) -> Result<Vec<(Uuid, String)>> {
        let rows = sqlx::query!(
            r#"SELECT a.id, a.name, a.builtin, a.redirect_uris,
                      ARRAY(SELECT DISTINCT r.redirect_uri FROM auth_requests r
                            WHERE r.application_id = a.id AND r.device_code_hash IS NULL
                              AND (EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.family = r.id)
                                   OR EXISTS (SELECT 1 FROM access_tokens t WHERE t.auth_request_id = r.id))) AS "used!"
               FROM applications a WHERE a.instance_id = $1 ORDER BY a.builtin DESC, a.id"#,
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let device = |uris: &[String]| uris.iter().any(|uri| answers_on_the_device(uri));
        Ok(rows
            .into_iter()
            .filter(|row| row.builtin || device(&row.redirect_uris) || device(&row.used))
            .map(|row| (row.id, row.name))
            .collect())
    }

    /// Checks an authorization request and parks it for the login UI. Errors about the client or its redirect URI
    /// are returned (to be shown); everything else goes back to the redirect URI.
    pub async fn authorize(&self, instance: &InstanceInfo, request: &AuthorizeRequest) -> Result<Authorized> {
        let issuer = self.issuer(&instance.primary_domain);
        let client_id = request.client_id.as_deref().ok_or(OidcError::InvalidClient)?;
        let application = self.application(Uuid::parse_str(client_id).map_err(|_| OidcError::InvalidClient)?).await?;
        if application.instance != instance.id || !application.active || application.kind == Kind::Saml {
            return Err(OidcError::InvalidClient);
        }
        let redirect_uri = request.redirect_uri.as_deref().ok_or(OidcError::InvalidRedirectUri)?;
        if !application.redirect_uris.iter().any(|registered| redirect_allowed(registered, redirect_uri)) {
            return Err(OidcError::InvalidRedirectUri);
        }

        // From here on, errors are told to the client.
        let state = request.state.as_deref();
        let error = |code: &str, description: &str| -> Result<Authorized> {
            let mut pairs = vec![("error", code), ("error_description", description), ("iss", issuer.as_str())];
            if let Some(state) = state {
                pairs.push(("state", state));
            }
            Ok(Authorized::Error { url: with_query(redirect_uri, &pairs)? })
        };
        if request.response_type.as_deref() != Some("code") {
            return error("unsupported_response_type", "only the authorization code flow is supported");
        }
        let Ok(mut scopes) = asked_scopes(request.scope.as_deref().unwrap_or(""), application.builtin) else {
            return error("invalid_scope", "a scope has only the characters of RFC 6749, 3.3");
        };
        if !application.options.offline_access {
            // Ignored, as OpenID Connect Core (11) has it for an application that may not ask for it.
            scopes.retain(|scope| scope != OFFLINE_SCOPE);
        }
        if !scopes.iter().any(|scope| scope == "openid") {
            return error("invalid_scope", "the scope openid is required");
        }
        let challenge = request.code_challenge.as_deref().unwrap_or("");
        if request.code_challenge_method.as_deref() != Some("S256") || !pkce::valid(challenge) {
            return error("invalid_request", "PKCE with code_challenge_method S256 is required");
        }
        if state.is_some_and(|s| s.len() > MAX_PARAMETER)
            || request.nonce.as_ref().is_some_and(|n| n.len() > MAX_PARAMETER)
        {
            return error("invalid_request", "state and nonce have at most 512 characters");
        }
        let Some(prompt) = self::scopes(request.prompt.as_deref().unwrap_or("")) else {
            return error("invalid_request", "unknown prompt value");
        };
        if prompt.iter().any(|value| !PROMPTS.contains(&value.as_str())) {
            return error("invalid_request", "unknown prompt value");
        }
        if prompt.len() > 1 && prompt.iter().any(|value| value == "none") {
            return error("invalid_request", "prompt=none cannot be combined");
        }
        let max_age = match request.max_age.as_deref() {
            None => None,
            Some(value) => match value.parse::<i32>() {
                Ok(seconds) if seconds >= 0 => Some(seconds),
                _ => return error("invalid_request", "max_age is a number of seconds"),
            },
        };

        let id = random_secret("ar1.")?;
        sqlx::query!(
            "INSERT INTO auth_requests
                 (id, instance_id, application_id, redirect_uri, scopes, state, nonce, code_challenge, prompt, max_age,
                  expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $10, $11, now() + make_interval(secs => $9))",
            id,
            instance.id,
            application.id,
            redirect_uri,
            &scopes,
            state,
            request.nonce,
            challenge,
            lifetime::AUTH_REQUEST.as_secs() as f64,
            &prompt,
            max_age,
        )
        .execute(self.pool())
        .await
        .map_err(store)?;
        let url = with_query(&self.login_url(instance), &[("authRequest", id.as_str())])?;
        Ok(Authorized::Login { auth_request: id, url })
    }

    /// A pending auth request, for the login UI to show what is being asked for.
    pub async fn auth_request(&self, instance: &InstanceInfo, id: &str) -> Result<AuthRequestInfo> {
        let row = sqlx::query!(
            r#"SELECT r.id, a.name, r.scopes, r.prompt, r.max_age, r.expires_at,
                      r.device_code_hash IS NOT NULL AS "device!", r.redirect_uri
               FROM auth_requests r JOIN applications a ON a.id = r.application_id
               WHERE r.id = $1 AND r.instance_id = $2 AND r.session_id IS NULL AND r.denied_at IS NULL
                 AND r.expires_at > now()"#,
            id,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or(OidcError::AuthRequestNotFound)?;
        Ok(AuthRequestInfo {
            id: row.id,
            application: kernoid_accounts::text::shown(&row.name),
            scopes: row.scopes,
            prompt: row.prompt,
            max_age: row.max_age,
            expires_at: row.expires_at.to_jiff(),
            device: row.device,
            confirmation: !row.device && answers_on_the_device(&row.redirect_uri),
        })
    }

    /// Finishes an auth request with the session of `session_token`: issues a one-time code and returns the URL the
    /// browser goes back to. `answer` is what the person said to this very request: it is not kept – a consent aside –,
    /// and the request is used up with it.
    pub async fn finish(
        &self,
        instance: &InstanceInfo,
        id: &str,
        session_token: &str,
        answer: Answer,
    ) -> Result<String> {
        let session = self.identity.session(instance.id, session_token).await?;
        let request = sqlx::query!(
            r#"SELECT application_id, redirect_uri, scopes, state, prompt, max_age, created_at, saml_contexts,
                      device_code_hash IS NOT NULL AS "device!"
               FROM auth_requests
               WHERE id = $1 AND instance_id = $2 AND session_id IS NULL AND denied_at IS NULL AND expires_at > now()"#,
            id,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or(OidcError::AuthRequestNotFound)?;
        let application = self.application(request.application_id).await?;
        if !application.active || !self.may_use(&application, session.account.id, session.account.tenant).await? {
            return Err(OidcError::AccessDenied("this account may not use this application".into()));
        }
        for scope in request.scopes.iter().filter(|scope| scope.starts_with(TENANT_SCOPES)) {
            let wanted = if let Some(id) = scope.strip_prefix(TENANT_SCOPE) {
                Uuid::parse_str(id).ok()
            } else if let Some(domain) = scope.strip_prefix(TENANT_DOMAIN_SCOPE)
                && let Ok(domain) = DomainName::parse(domain)
            {
                self.identity.tenant_by_domain(&domain).await?.map(|tenant| tenant.id)
            } else {
                None
            };
            if wanted != Some(session.account.tenant) {
                return Err(OidcError::AccessDenied("the application asks for another tenant".into()));
            }
        }
        // prompt=login: a login after the request; max_age: a login at most that long ago.
        let session_age = Timestamp::now() - session.created_at;
        if request.prompt.iter().any(|value| value == "login") && session.created_at < request.created_at.to_jiff()
            || request.max_age.is_some_and(|max| session_age > jiff::SignedDuration::from_secs(max.into()))
        {
            return Err(OidcError::LoginRequired);
        }
        #[cfg(feature = "saml")]
        let mfa_asked = crate::saml::idp::needs_second_factor(&request.saml_contexts);
        #[cfg(not(feature = "saml"))]
        let mfa_asked = !request.saml_contexts.is_empty();
        let mfa_required = application.mfa_required || mfa_asked;
        if self.identity.asks_factor(session.account.id, &session.checks, mfa_required).await? {
            return Err(OidcError::MfaRequired);
        }
        // A device's login is confirmed every time: the person may have been given a user code by someone else
        // (RFC 8628, 5.4).
        let asks_consent = request.device || request.prompt.iter().any(|value| value == "consent");
        // With prompt=none nobody was asked, so nobody can have agreed or confirmed just now.
        let asked = !request.prompt.iter().any(|value| value == "none");
        let (consent, confirmed) = (answer.consent && asked, answer.confirmed && asked);
        // Which program on a device started the login, nobody can tell (RFC 8252, 8.6): neither a session nor a consent
        // given earlier answers for the person. A device's login (RFC 8628) asks for consent every time instead.
        let unconfirmed = !request.device && !confirmed && answers_on_the_device(&request.redirect_uri);
        if asks_consent
            || application.options.consent_required
            || !scopes_needing_consent(&application, &request.scopes).is_empty()
        {
            let given = self.identity.consent(session.account.id, application.id).await?.unwrap_or_default();
            let covered = request.scopes.iter().all(|scope| given.contains(scope));
            if !consent && (asks_consent || !covered) {
                return Err(OidcError::ConsentRequired);
            }
            if consent && !unconfirmed {
                let creator = format!("account:{}", session.account.id);
                self.identity.grant_consent(session.account.id, application.id, &request.scopes, &creator).await?;
            }
        }

        if unconfirmed {
            return Err(OidcError::ConfirmationRequired);
        }

        let saml = application.kind == Kind::Saml;
        let code = random_secret(if saml { "ksr1." } else { "kac1." })?;
        let mut tx = self.pool().begin().await.map_err(store)?;
        let taken = sqlx::query!(
            "UPDATE auth_requests SET session_id = $2,
                    user_agent = CASE WHEN device_code_hash IS NULL
                                      THEN (SELECT user_agent FROM sessions WHERE id = $2) ELSE user_agent END
             WHERE id = $1 AND session_id IS NULL AND denied_at IS NULL",
            id,
            session.id,
        )
        .execute(&mut *tx)
        .await
        .map_err(store)?
        .rows_affected();
        if taken != 1 {
            return Err(OidcError::AuthRequestNotFound);
        }
        sqlx::query!(
            "INSERT INTO session_applications (session_id, application_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            session.id,
            application.id,
        )
        .execute(&mut *tx)
        .await
        .map_err(store)?;
        if request.device {
            // The device takes its tokens with its device code; the browser is told it may go back to it.
            tx.commit().await.map_err(store)?;
            return Ok(format!("{}/device#done", self.login_url(instance)));
        }
        sqlx::query!(
            "INSERT INTO authorization_codes (code_hash, auth_request_id, session_id, account_id, expires_at)
             VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
            &lookup_hash(&code)[..],
            id,
            session.id,
            session.account.id,
            lifetime::CODE.as_secs() as f64,
        )
        .execute(&mut *tx)
        .await
        .map_err(store)?;
        tx.commit().await.map_err(store)?;

        #[cfg(feature = "saml")]
        if saml {
            return self.saml_respond_url(instance, &application, &[("code", &code)]);
        }
        let issuer = self.issuer(&instance.primary_domain);
        let mut pairs = vec![("code", code.as_str()), ("iss", issuer.as_str())];
        if let Some(state) = request.state.as_deref() {
            pairs.push(("state", state));
        }
        with_query(&request.redirect_uri, &pairs)
    }

    /// Whether an account of `tenant` may log in to an application: one of the application's own tenant, or of a
    /// tenant the application's project is granted to; and, if the project checks roles, only with a role in it.
    pub(crate) async fn may_use(&self, application: &ApplicationInfo, account: Uuid, tenant: Uuid) -> Result<bool> {
        // kernoid's own apps: every account of the instance (the instance is checked at authorize).
        if application.builtin {
            return Ok(true);
        }
        let Some(project) = application.project else { return Ok(application.tenant == Some(tenant)) };
        if application.tenant != Some(tenant) && self.identity.project_access(tenant, project).await.is_err() {
            return Ok(false);
        }
        let info = self.identity.project(project).await?;
        Ok(!info.role_check || !self.identity.account_project_roles(project, account).await?.is_empty())
    }

    /// The tenant an account belongs to.
    async fn account_tenant(&self, account: Uuid) -> Result<Uuid> {
        sqlx::query_scalar!("SELECT tenant_id FROM accounts WHERE id = $1", account)
            .fetch_one(self.pool())
            .await
            .map_err(store)
    }

    /// The project roles for tokens and userinfo – if the project asserts them or the scope asks for them.
    async fn role_claim(&self, application: Uuid, account: Uuid, scopes: &[String]) -> Result<Option<Value>> {
        let application = self.application(application).await?;
        let Some(project) = application.project else { return Ok(None) };
        let info = self.identity.project(project).await?;
        if !info.role_assertion && !scopes.iter().any(|scope| scope == ROLES_SCOPE) {
            return Ok(None);
        }
        // The tenant the account belongs to – the project's own, or one it is granted to.
        let tenant = sqlx::query!(
            "SELECT t.id, t.name FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
            account,
        )
        .fetch_one(self.pool())
        .await
        .map_err(store)?;
        let roles = self.identity.account_project_roles(project, account).await?;
        let mut claim = Map::new();
        for role in roles {
            claim.insert(role, json!({ tenant.id.to_string(): tenant.name }));
        }
        Ok(Some(Value::Object(claim)))
    }

    /// Ends an auth request without a login – the login UI found no session for `prompt=none`, or the person
    /// declined; returns the URL that tells the application, with one of [`UI_ERRORS`].
    pub async fn fail(&self, instance: &InstanceInfo, id: &str, error: &str) -> Result<String> {
        if !UI_ERRORS.contains(&error) {
            return Err(OidcError::InvalidRequest(format!("unknown error {error:?}")));
        }
        // A device's login: the device learns of it when it polls next (`access_denied`).
        let declined = sqlx::query!(
            "UPDATE auth_requests SET denied_at = now(), user_code = NULL
             WHERE id = $1 AND instance_id = $2 AND device_code_hash IS NOT NULL AND session_id IS NULL
               AND denied_at IS NULL AND expires_at > now()",
            id,
            instance.id,
        )
        .execute(self.pool())
        .await
        .map_err(store)?
        .rows_affected();
        if declined == 1 {
            return Ok(format!("{}/device#declined", self.login_url(instance)));
        }
        // A SAML application's: it is told by the Response the browser fetches next, which ends the request.
        #[cfg(feature = "saml")]
        if let Some(application) = sqlx::query_scalar!(
            "SELECT application_id FROM auth_requests
             WHERE id = $1 AND instance_id = $2 AND session_id IS NULL AND denied_at IS NULL AND expires_at > now()
               AND browser_hash IS NOT NULL",
            id,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        {
            let application = self.application(application).await?;
            return self.saml_respond_url(instance, &application, &[("request", id), ("error", error)]);
        }
        let request = sqlx::query!(
            "UPDATE auth_requests SET expires_at = now()
             WHERE id = $1 AND instance_id = $2 AND session_id IS NULL AND expires_at > now()
               AND device_code_hash IS NULL
             RETURNING redirect_uri, state",
            id,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or(OidcError::AuthRequestNotFound)?;
        let issuer = self.issuer(&instance.primary_domain);
        let mut pairs = vec![("error", error), ("iss", issuer.as_str())];
        if let Some(state) = request.state.as_deref() {
            pairs.push(("state", state));
        }
        with_query(&request.redirect_uri, &pairs)
    }

    /// The token endpoint: a code or a refresh token for new tokens.
    pub async fn token(&self, instance: &InstanceInfo, request: &TokenRequest) -> Result<TokenResponse> {
        match request.grant_type.as_deref() {
            Some("authorization_code") => self.exchange_code(instance, request).await,
            Some("refresh_token") => self.refresh(instance, request).await,
            Some(crate::device::DEVICE_GRANT) => self.device_token(instance, request).await,
            Some(crate::service::CLIENT_CREDENTIALS) => self.client_credentials(instance, request).await,
            _ => Err(OidcError::UnsupportedGrantType),
        }
    }

    /// Exchanges a code for an ID token, an access token and a refresh token.
    async fn exchange_code(&self, instance: &InstanceInfo, request: &TokenRequest) -> Result<TokenResponse> {
        let client_id = request.client_id.as_deref().ok_or(OidcError::InvalidClient)?;
        let client = self.authenticate_client(instance.id, client_id, request.client_secret.as_deref()).await?;
        let code = request.code.as_deref().ok_or_else(|| OidcError::InvalidRequest("code is missing".into()))?;
        let verifier = request.code_verifier.as_deref().unwrap_or("");
        if !pkce::valid(verifier) {
            return Err(OidcError::InvalidRequest("a code_verifier of 43 to 128 characters is required".into()));
        }

        // Everything that asks the database is done before the transaction: one that waited for a second connection
        // while holding its own would, with enough of them at once, wait for itself. What may change until the code is
        // locked is looked at again below.
        let found = sqlx::query!(
            r#"SELECT c.used_at, c.expires_at > now() AS "fresh!", c.session_id, c.account_id,
                      r.id AS auth_request, r.instance_id, r.application_id, r.redirect_uri, r.scopes, r.nonce,
                      r.code_challenge, s.created_at, s.checks, s.expires_at
               FROM authorization_codes c JOIN auth_requests r ON r.id = c.auth_request_id
               JOIN sessions s ON s.id = c.session_id
               WHERE c.code_hash = $1"#,
            &lookup_hash(code)[..],
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or_else(|| OidcError::InvalidGrant("the code is not valid".into()))?;
        let valid = found.fresh
            && found.instance_id == instance.id
            && found.application_id == client.id
            && request.redirect_uri.as_deref() == Some(found.redirect_uri.as_str())
            && found.code_challenge.as_deref().is_some_and(|challenge| pkce::verify(verifier, challenge));
        if !valid && found.used_at.is_none() {
            return Err(OidcError::InvalidGrant("the code is not valid".into()));
        }
        let grant = Grant {
            account: found.account_id,
            session: Some(found.session_id),
            offline: found.scopes.iter().any(|scope| scope == OFFLINE_SCOPE),
            family: found.auth_request,
            granted: found.scopes.clone(),
            scopes: found.scopes,
            nonce: found.nonce,
            auth_time: found.created_at.to_jiff(),
            checks: found.checks,
            session_expires: found.expires_at.to_jiff(),
        };
        let access_token = self.access_token(instance, &client, &grant).await?;

        let mut tx = self.pool().begin().await.map_err(store)?;
        app_login::lock(&mut tx, &grant.family).await.map_err(store)?;
        let used = sqlx::query_scalar!(
            r#"SELECT used_at IS NOT NULL AS "used!" FROM authorization_codes WHERE code_hash = $1 FOR UPDATE"#,
            &lookup_hash(code)[..],
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(store)?
        .ok_or_else(|| OidcError::InvalidGrant("the code is not valid".into()))?;
        if used {
            // A code used twice may have been stolen: what was issued for it is withdrawn (RFC 6749, 4.1.2).
            revoke_family(&mut tx, &grant.family).await?;
            tx.commit().await.map_err(store)?;
            tracing::warn!(application = %client.id, "authorization code presented a second time; tokens revoked");
            return Err(OidcError::InvalidGrant("the code is not valid".into()));
        }
        sqlx::query!("UPDATE authorization_codes SET used_at = now() WHERE code_hash = $1", &lookup_hash(code)[..])
            .execute(&mut *tx)
            .await
            .map_err(store)?;
        session_lives(&mut tx, found.session_id).await?;
        require_consent(&mut tx, &client, grant.account, &grant.scopes).await?;
        let refresh_token = issue(&mut tx, instance, &client, &grant, &access_token).await?;
        tx.commit().await.map_err(store)?;
        // A program that goes on with a session uses it (KPR 0027, 5.3).
        if let (false, Some(session)) = (grant.offline, grant.session) {
            self.identity.note_session_use(session).await?;
        }
        self.respond(instance, client.id, &grant, access_token, refresh_token).await
    }

    /// Exchanges a refresh token for new tokens and the next refresh token. A refresh token is used once: one that
    /// comes back after it was used has been copied, and every token of its login is revoked (RFC 9700, 4.14.2).
    /// An offline one (`offline_access`) does not need its session, but the consent it was given on; so do the scopes
    /// that reach a person's data ([`PERSONAL_SCOPES`]).
    async fn refresh(&self, instance: &InstanceInfo, request: &TokenRequest) -> Result<TokenResponse> {
        let client_id = request.client_id.as_deref().ok_or(OidcError::InvalidClient)?;
        let client = self.authenticate_client(instance.id, client_id, request.client_secret.as_deref()).await?;
        let token = request
            .refresh_token
            .as_deref()
            .ok_or_else(|| OidcError::InvalidRequest("refresh_token is missing".into()))?;
        // As for a code: what asks the database comes before the transaction, what may change is looked at again in it.
        let found = sqlx::query!(
            r#"SELECT r.used_at, r.expires_at > now() AS "fresh!", r.family, r.instance_id, r.application_id,
                      r.account_id, r.session_id, r.scopes, r.offline, r.auth_time, r.checks,
                      s.expires_at AS "session_expires?",
                      (a.active AND t.active AND (r.offline OR s.ends_at > now()))
                          IS TRUE AS "alive!",
                      a.tenant_id
               FROM refresh_tokens r
               LEFT JOIN live_sessions s ON s.id = r.session_id
               JOIN accounts a ON a.id = r.account_id
               JOIN tenants t ON t.id = a.tenant_id
               WHERE r.token_hash = $1"#,
            &lookup_hash(token)[..],
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or_else(|| OidcError::InvalidGrant("the refresh token is not valid".into()))?;
        if found.instance_id != instance.id || found.application_id != client.id {
            return Err(OidcError::InvalidGrant("the refresh token is not valid".into()));
        }
        if found.used_at.is_some() {
            return self.refresh_token_again(&client, &found.family).await;
        }
        if !found.fresh || !found.alive {
            return Err(OidcError::InvalidGrant("the refresh token has expired or its session ended".into()));
        }
        // Offline access ends when the application may no longer ask for it, or the consent is withdrawn.
        if found.offline && !client.builtin && !client.options.offline_access {
            return Err(OidcError::InvalidGrant("offline access is no longer granted".into()));
        }
        // A requirement switched on after the login applies to refreshing, too.
        if self.identity.asks_factor(found.account_id, &found.checks, client.mfa_required).await? {
            return Err(OidcError::InvalidGrant("a login with a second factor is required".into()));
        }
        // So does a project role taken away after the login.
        if !self.may_use(&client, found.account_id, found.tenant_id).await? {
            return Err(OidcError::InvalidGrant("the account has no role in the application's project".into()));
        }
        let scopes = match request.scope.as_deref() {
            None => found.scopes.clone(),
            Some(asked) => {
                let asked = scopes(asked).ok_or(OidcError::InvalidScope)?;
                if asked.iter().any(|scope| !found.scopes.contains(scope)) {
                    return Err(OidcError::InvalidScope);
                }
                asked
            }
        };
        let grant = Grant {
            account: found.account_id,
            session: found.session_id,
            offline: found.offline,
            family: found.family,
            scopes,
            granted: found.scopes,
            nonce: None,
            auth_time: found.auth_time.to_jiff(),
            checks: found.checks,
            session_expires: found.session_expires.map_or_else(Timestamp::now, |t| t.to_jiff()),
        };
        let access_token = self.access_token(instance, &client, &grant).await?;

        let mut tx = self.pool().begin().await.map_err(store)?;
        app_login::lock(&mut tx, &grant.family).await.map_err(store)?;
        let first = sqlx::query!(
            "UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL",
            &lookup_hash(token)[..],
        )
        .execute(&mut *tx)
        .await
        .map_err(store)?;
        if first.rows_affected() != 1 {
            // Used, or revoked, by another request in the meantime.
            tx.rollback().await.map_err(store)?;
            return self.refresh_token_again(&client, &grant.family).await;
        }
        if let Some(session) = grant.session.filter(|_| !grant.offline) {
            session_lives(&mut tx, session).await?;
        }
        if grant.offline {
            require_consent(&mut tx, &client, grant.account, &[OFFLINE_SCOPE.to_owned()]).await?;
        }
        require_consent(&mut tx, &client, grant.account, &grant.scopes).await?;
        let refresh_token = issue(&mut tx, instance, &client, &grant, &access_token).await?;
        tx.commit().await.map_err(store)?;
        if let (false, Some(session)) = (grant.offline, grant.session) {
            self.identity.note_session_use(session).await?;
        }
        self.respond(instance, client.id, &grant, access_token, refresh_token).await
    }

    /// A refresh token that was used before: it has been copied, and nothing of its login stays valid.
    async fn refresh_token_again(&self, client: &ApplicationInfo, family: &str) -> Result<TokenResponse> {
        let mut tx = self.pool().begin().await.map_err(store)?;
        revoke_family(&mut tx, family).await?;
        tx.commit().await.map_err(store)?;
        tracing::warn!(application = %client.id, "refresh token presented a second time; tokens revoked");
        Err(OidcError::InvalidGrant("the refresh token is not valid".into()))
    }

    /// A new access token for `grant`, to be stored by [`issue`]: opaque or, if the application wants it, a JWT
    /// (RFC 9068). Asks the database; not for use within a transaction.
    pub(crate) async fn access_token(
        &self,
        instance: &InstanceInfo,
        client: &ApplicationInfo,
        grant: &Grant,
    ) -> Result<String> {
        match client.options.access_token_format {
            TokenFormat::Opaque => random_secret("kat1."),
            TokenFormat::Jwt => self.jwt_access_token(instance, client, grant).await,
        }
    }

    /// An access token as a JWT (RFC 9068): for resource servers that check tokens without asking kernoid. Its
    /// audience is the application; it carries the scopes and, as ID tokens do, the project roles.
    async fn jwt_access_token(
        &self,
        instance: &InstanceInfo,
        client: &ApplicationInfo,
        grant: &Grant,
    ) -> Result<String> {
        let now = Timestamp::now().as_second();
        let mut claims = json!({
            "iss": self.issuer(&instance.primary_domain),
            "sub": grant.account.to_string(),
            "aud": client.id.to_string(),
            "client_id": client.id.to_string(),
            "iat": now,
            "exp": now + lifetime::ACCESS_TOKEN.as_secs() as i64,
            "jti": random_secret("")?,
            "scope": grant.scopes.join(" "),
            "auth_time": grant.auth_time.as_second(),
        });
        if let Some(session) = grant.session.filter(|_| !grant.offline) {
            claims["sid"] = Value::String(session.to_string());
        }
        claims[TENANT_CLAIM] = Value::String(self.account_tenant(grant.account).await?.to_string());
        if let Some(roles) = self.role_claim(client.id, grant.account, &grant.scopes).await? {
            claims[ROLES_CLAIM] = roles;
        }
        let (kid, key) = self.signer(instance.id).await?;
        jwt::sign_typed(&key, &kid, "at+jwt", &claims)
    }

    /// The token response, with an ID token signed by the instance's active key.
    pub(crate) async fn respond(
        &self,
        instance: &InstanceInfo,
        client: Uuid,
        grant: &Grant,
        access_token: String,
        refresh_token: String,
    ) -> Result<TokenResponse> {
        let now = Timestamp::now().as_second();
        let amr = amr(&grant.checks);
        let mut claims = json!({
            "iss": self.issuer(&instance.primary_domain),
            "sub": grant.account.to_string(),
            "aud": client.to_string(),
            "azp": client.to_string(),
            "iat": now,
            "exp": now + lifetime::ID_TOKEN.as_secs() as i64,
            "auth_time": grant.auth_time.as_second(),
            "amr": amr,
        });
        if let Some(session) = grant.session {
            claims["sid"] = Value::String(session.to_string());
        }
        if let Some(nonce) = &grant.nonce {
            claims["nonce"] = Value::String(nonce.clone());
        }
        claims[TENANT_CLAIM] = Value::String(self.account_tenant(grant.account).await?.to_string());
        if let Some(roles) = self.role_claim(client, grant.account, &grant.scopes).await? {
            claims[ROLES_CLAIM] = roles;
        }
        let (kid, key) = self.signer(instance.id).await?;
        let id_token = jwt::sign(&key, &kid, &claims)?;
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: lifetime::ACCESS_TOKEN.as_secs(),
            id_token: Some(id_token),
            refresh_token: Some(refresh_token),
            scope: grant.scopes.join(" "),
        })
    }

    /// Revokes a token of the client (RFC 7009): a refresh token together with every token of its login, an access
    /// token alone. Unknown tokens and tokens of other clients are not an error – the answer tells nothing.
    pub async fn revoke(
        &self,
        instance: &InstanceInfo,
        client_id: &str,
        client_secret: Option<&str>,
        token: &str,
    ) -> Result<()> {
        if let Some(service) = self.service_caller(instance, client_id, client_secret).await? {
            return Ok(self.identity.revoke_admin_token(service, token).await?);
        }
        let client = self.authenticate_client(instance.id, client_id, client_secret).await?;
        let mut tx = self.pool().begin().await.map_err(store)?;
        let family = sqlx::query_scalar!(
            "SELECT family FROM refresh_tokens WHERE token_hash = $1 AND instance_id = $2 AND application_id = $3",
            &lookup_hash(token)[..],
            instance.id,
            client.id,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(store)?;
        match family {
            Some(family) => revoke_family(&mut tx, &family).await?,
            None => {
                let account = sqlx::query_scalar!(
                    "DELETE FROM access_tokens WHERE token_hash = $1 AND instance_id = $2 AND application_id = $3
                     RETURNING account_id",
                    &lookup_hash(token)[..],
                    instance.id,
                    client.id,
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(store)?;
                announce(&mut tx, account).await?;
            }
        }
        tx.commit().await.map_err(store)
    }

    /// Introspection (RFC 7662) for resource servers: whether a token is active, and for whom. The caller is a
    /// confidential client; it learns about tokens of its own and of applications of the same project – any other
    /// token is reported inactive, like an unknown one.
    pub async fn introspect(
        &self,
        instance: &InstanceInfo,
        client_id: &str,
        client_secret: Option<&str>,
        token: &str,
    ) -> Result<Value> {
        if let Some(service) = self.service_caller(instance, client_id, client_secret).await? {
            // The account about its own tokens – for a project or for administering.
            return match self.introspect_service(instance, token, |found| found.account == service).await? {
                Some(answer) => Ok(answer),
                None => self.introspect_admin(instance, service, token).await,
            };
        }
        let caller = self.authenticate_client(instance.id, client_id, client_secret).await?;
        if caller.kind == Kind::Public {
            return Err(OidcError::InvalidClient);
        }
        if let Some(answer) =
            self.introspect_service(instance, token, |found| Some(found.project) == caller.project).await?
        {
            return Ok(answer);
        }
        let inactive = || Ok(json!({ "active": false }));
        let access = sqlx::query!(
            r#"SELECT k.application_id, k.account_id, k.scopes, k.expires_at, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!"
               FROM access_tokens k
               JOIN accounts a ON a.id = k.account_id
               JOIN tenants t ON t.id = a.tenant_id
               LEFT JOIN live_sessions s ON s.id = k.session_id
               WHERE k.token_hash = $1 AND k.instance_id = $2 AND k.expires_at > now() AND a.active AND t.active
                 AND (k.session_id IS NULL OR s.ends_at > now())"#,
            &lookup_hash(token)[..],
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?;
        let (application, account, scopes, expires, kind, address) = match access {
            Some(row) => {
                (row.application_id, row.account_id, row.scopes, row.expires_at, "Bearer", row.primary_address)
            }
            None => {
                let refresh = sqlx::query!(
                    r#"SELECT r.application_id, r.account_id, r.scopes, r.expires_at, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!"
                       FROM refresh_tokens r
                       JOIN accounts a ON a.id = r.account_id
                       JOIN tenants t ON t.id = a.tenant_id
                       LEFT JOIN live_sessions s ON s.id = r.session_id
                       WHERE r.token_hash = $1 AND r.instance_id = $2 AND r.used_at IS NULL AND r.expires_at > now()
                         AND a.active AND t.active
                         AND (r.offline OR s.ends_at > now())"#,
                    &lookup_hash(token)[..],
                    instance.id,
                )
                .fetch_optional(self.pool())
                .await
                .map_err(store)?;
                let Some(row) = refresh else { return inactive() };
                (row.application_id, row.account_id, row.scopes, row.expires_at, "refresh_token", row.primary_address)
            }
        };
        let owner = self.application(application).await?;
        let related = owner.id == caller.id || owner.project.is_some() && owner.project == caller.project;
        if !related || !owner.active {
            return inactive();
        }
        let mut answer = json!({
            "active": true,
            "scope": scopes.join(" "),
            "client_id": owner.id.to_string(),
            "sub": account.to_string(),
            "aud": owner.id.to_string(),
            "iss": self.issuer(&instance.primary_domain),
            "exp": expires.to_jiff().as_second(),
            "token_type": kind,
        });
        if scopes.iter().any(|scope| scope == "profile" || scope == "email") {
            answer["username"] = Value::String(address);
        }
        if let Some(roles) = self.role_claim(owner.id, account, &scopes).await? {
            answer[ROLES_CLAIM] = roles;
        }
        Ok(answer)
    }

    /// Logs out at the request of an application. The session is the one named in `id_token_hint` (an ID token this
    /// instance signed – expired is fine); it ends, and with it every token issued from it. The browser goes back
    /// only to a `post_logout_redirect_uri` registered for the client; without one, `None`. Applications the session
    /// logged in to learn of it by front-channel (the returned URIs, for frames) and back-channel logout (by the
    /// worker, [`Oidc::deliver_logout_notifications`]). Offline grants stay.
    pub async fn end_session(&self, instance: &InstanceInfo, request: &EndSessionRequest) -> Result<EndSession> {
        let mut client = match request.client_id.as_deref() {
            Some(id) => Some(Uuid::parse_str(id).map_err(|_| OidcError::InvalidClient)?),
            None => None,
        };
        let mut session = None;
        if let Some(hint) = request.id_token_hint.as_deref() {
            let claims = self.verify_own_id_token(instance, hint).await?;
            let audience = claims["aud"].as_str().and_then(|aud| Uuid::parse_str(aud).ok());
            if client.is_some() && client != audience {
                return Err(OidcError::InvalidRequest("client_id does not match the ID token".into()));
            }
            client = client.or(audience);
            session = claims["sid"].as_str().and_then(|sid| Uuid::parse_str(sid).ok());
        }
        let redirect = match request.post_logout_redirect_uri.as_deref() {
            None => None,
            Some(uri) => {
                let client = client.ok_or_else(|| {
                    OidcError::InvalidRequest("post_logout_redirect_uri needs id_token_hint or client_id".into())
                })?;
                let application = self.application(client).await?;
                if application.instance != instance.id
                    || !application.post_logout_redirect_uris.iter().any(|registered| registered == uri)
                {
                    return Err(OidcError::InvalidRequest("post_logout_redirect_uri is not registered".into()));
                }
                let mut pairs = Vec::new();
                if let Some(state) = request.state.as_deref() {
                    pairs.push(("state", state));
                }
                Some(with_query(uri, &pairs)?)
            }
        };
        #[cfg_attr(not(feature = "saml"), allow(unused_mut))]
        let mut redirect = redirect;
        let mut frontchannel = Vec::new();
        #[cfg_attr(not(feature = "saml"), allow(unused_mut))]
        let mut at_provider = false;
        if let Some(session) = session {
            #[cfg(feature = "saml")]
            let saml = self.saml_session(session).await?;
            frontchannel = self.frontchannel(instance, session).await?;
            // SAML applications the browser has to tell, in the same frames.
            #[cfg(feature = "saml")]
            {
                let own = sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND instance_id = $2 AND terminated_at IS NULL)
                       AS "own!""#,
                    session,
                    instance.id,
                )
                .fetch_one(self.pool())
                .await
                .map_err(store)?;
                let apps = if own { self.browser_apps(&[session]).await? } else { Vec::new() };
                if !apps.is_empty() {
                    let then = crate::saml_idp::Afterwards::default();
                    (_, frontchannel) = self.keep_logout(instance, &[session], &apps, frontchannel, &then).await?;
                }
            }
            let creator = client.map_or_else(|| "application".to_owned(), |client| format!("application:{client}"));
            self.identity.terminate_session_by_id(instance.id, session, &creator).await?;
            sqlx::query!("DELETE FROM refresh_tokens WHERE session_id = $1 AND NOT offline", session)
                .execute(self.pool())
                .await
                .map_err(store)?;
            // A session from a SAML login: the browser logs out at the provider first, then goes on.
            #[cfg(feature = "saml")]
            if let Some(saml) = saml {
                match self.saml_logout_step(instance, session, saml, redirect.as_deref()).await {
                    Ok(Some(step)) => {
                        (redirect, at_provider) = (Some(self.step_address(instance, step).await?), true);
                    }
                    Ok(None) => {}
                    Err(error) => tracing::warn!(%error, "SAML single logout at end_session failed"),
                }
            }
        }
        Ok(EndSession { redirect, frontchannel, client, at_provider })
    }

    /// The claims of an ID token this instance signed, if its signature and claims are right ([`jwt::check_own`]);
    /// expiry is not checked ([`jwt::Expiry::Ignored`]).
    async fn verify_own_id_token(&self, instance: &InstanceInfo, token: &str) -> Result<Value> {
        let invalid = || OidcError::InvalidRequest("id_token_hint is not valid".into());
        let kid = jwt::key_id(token).ok_or_else(invalid)?;
        let jwk = sqlx::query_scalar!(
            "SELECT public_jwk FROM signing_keys WHERE instance_id = $1 AND kid = $2",
            instance.id,
            kid,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or_else(invalid)?;
        let claims = jwt::verify(&jwk, token).ok_or_else(invalid)?;
        let issuer = self.issuer(&instance.primary_domain);
        if !jwt::check_own(&claims, &issuer, jwt::Expiry::Ignored, Timestamp::now().as_second()) {
            return Err(invalid());
        }
        Ok(claims)
    }

    /// The claims an access token may see: `sub` always; `name` and `preferred_username` (the login name) with
    /// `profile`; `email` and `email_verified` with `email` – the contact address, else the primary address.
    pub async fn userinfo(&self, instance: &InstanceInfo, access_token: &str) -> Result<Claims> {
        let row = sqlx::query!(
            r#"SELECT a.id, a.display_name, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!",
                      coalesce(a.email, a.primary_address) AS email,
                      CASE WHEN a.email IS NOT NULL THEN a.email_verified ELSE a.primary_address IS NOT NULL END AS "email_verified!",
                      k.scopes, k.application_id, a.tenant_id
               FROM access_tokens k
               JOIN applications p ON p.id = k.application_id
               JOIN accounts a ON a.id = k.account_id
               JOIN tenants t ON t.id = a.tenant_id
               LEFT JOIN live_sessions s ON s.id = k.session_id
               WHERE k.token_hash = $1 AND k.instance_id = $2 AND k.expires_at > now() AND a.active AND t.active
                 AND p.active
                 AND (k.session_id IS NULL OR s.ends_at > now())"#,
            &lookup_hash(access_token)[..],
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store)?
        .ok_or(OidcError::InvalidToken)?;
        kernoid_accounts::recognised::mark();
        let mut claims = Claims::new();
        claims.insert("sub".into(), Value::String(row.id.to_string()));
        claims.insert(TENANT_CLAIM.into(), Value::String(row.tenant_id.to_string()));
        if row.scopes.iter().any(|scope| scope == "profile") {
            claims.insert("name".into(), Value::String(row.display_name));
            claims.insert("preferred_username".into(), Value::String(row.primary_address.clone()));
        }
        // The contact address if there is one, else the primary address (KPR 0003, 1).
        if row.scopes.iter().any(|scope| scope == "email")
            && let Some(email) = row.email
        {
            claims.insert("email".into(), Value::String(email));
            claims.insert("email_verified".into(), Value::Bool(row.email_verified));
        }
        if let Some(roles) = self.role_claim(row.application_id, row.id, &row.scopes).await? {
            claims.insert(ROLES_CLAIM.into(), roles);
        }
        Ok(claims)
    }

    /// Withdraws an account's consent to an application, and every token the application holds for the account.
    pub async fn revoke_consent(&self, account: Uuid, application: Uuid, creator: &str) -> Result<()> {
        self.identity.revoke_consent(account, application, creator).await?;
        let mut tx = self.pool().begin().await.map_err(store)?;
        app_login::remove_tokens(&mut tx, account, Some(application), None).await.map_err(store)?;
        tx.commit().await.map_err(store)
    }

    /// Withdraws a consent of the session token's own account.
    pub async fn revoke_own_consent(&self, instance: Uuid, token: &str, application: Uuid) -> Result<()> {
        let session = self.identity.own_session(instance, token).await?;
        self.revoke_consent(session.account.id, application, &format!("account:{}", session.account.id)).await
    }

    /// Removes expired tokens, codes and auth requests. Auth requests are kept while tokens issued for them may live,
    /// codes an hour beyond their end, so that a code presented again is still recognised.
    pub async fn clean_up(&self) -> Result<Cleaned> {
        let access_tokens = sqlx::query!("DELETE FROM access_tokens WHERE expires_at < now()")
            .execute(self.pool())
            .await
            .map_err(store)?
            .rows_affected();
        let codes = sqlx::query!("DELETE FROM authorization_codes WHERE expires_at < now() - interval '1 hour'")
            .execute(self.pool())
            .await
            .map_err(store)?
            .rows_affected();
        let refresh_tokens = sqlx::query!("DELETE FROM refresh_tokens WHERE expires_at < now()")
            .execute(self.pool())
            .await
            .map_err(store)?
            .rows_affected();
        // A login's refresh tokens keep its auth request (their family) alive.
        let keep = (lifetime::ACCESS_TOKEN + lifetime::AUTH_REQUEST).as_secs() as f64 + 3600.0;
        let auth_requests = sqlx::query!(
            "DELETE FROM auth_requests r WHERE r.expires_at < now() - make_interval(secs => $1)
             AND NOT EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.family = r.id)",
            keep,
        )
        .execute(self.pool())
        .await
        .map_err(store)?
        .rows_affected();
        let idp_logins = sqlx::query!("DELETE FROM idp_logins WHERE expires_at < now() - interval '1 hour'")
            .execute(self.pool())
            .await
            .map_err(store)?
            .rows_affected();
        sqlx::query!("DELETE FROM saml_logouts WHERE expires_at < now()").execute(self.pool()).await.map_err(store)?;
        let logout_notifications =
            sqlx::query!("DELETE FROM logout_notifications WHERE created_at < now() - interval '7 days'")
                .execute(self.pool())
                .await
                .map_err(store)?
                .rows_affected();
        sqlx::query!("DELETE FROM saml_app_logouts WHERE expires_at < now()")
            .execute(self.pool())
            .await
            .map_err(store)?;
        sqlx::query!("DELETE FROM saml_logout_notices WHERE created_at < now() - interval '7 days'")
            .execute(self.pool())
            .await
            .map_err(store)?;
        // Digital credentials (KPR 0022): transactions, the wallets' tokens, nonces and proofs that ran out.
        #[cfg(feature = "eudi")]
        {
            self.clean_up_presentations().await?;
            self.clean_up_issuance().await?;
            self.clean_up_authorizations().await?;
        }
        Ok(Cleaned { auth_requests, codes, access_tokens, refresh_tokens, idp_logins, logout_notifications })
    }
}

/// The `amr` claim (RFC 8176) for the checks a session passed: `pwd` for a password, `otp` for TOTP or a recovery
/// code, `pop` for a
/// passkey (proof of possession of a key, with user verification), `vc` for a digital credential; `mfa` when more than
/// one factor was used – a passkey with user verification counts as two. What an identity provider checked is not
/// known: a login through one adds nothing of its own, and `mfa` if the provider says it asked for a second factor
/// (KPR 0003, 12) or kernoid did.
fn amr(checks: &[String]) -> Vec<&'static str> {
    let mut methods: Vec<&'static str> = checks
        .iter()
        .filter_map(|check| match check.as_str() {
            "password" => Some("pwd"),
            // A recovery code is a one-time password, too.
            "totp" | "recovery" => Some("otp"),
            "passkey" => Some("pop"),
            // A digital credential's presentation (KPR 0022, 5.6).
            "credential" => Some("vc"),
            _ => None,
        })
        .collect();
    if kernoid_accounts::session::is_multi_factor(checks) {
        methods.push("mfa");
    }
    methods
}

/// Revokes every token of one login.
pub(crate) async fn revoke_family(connection: &mut sqlx::PgConnection, family: &str) -> Result<()> {
    app_login::lock(connection, family).await.map_err(store)?;
    let mut accounts = sqlx::query_scalar!("DELETE FROM refresh_tokens WHERE family = $1 RETURNING account_id", family)
        .fetch_all(&mut *connection)
        .await
        .map_err(store)?;
    accounts.extend(
        sqlx::query_scalar!("DELETE FROM access_tokens WHERE auth_request_id = $1 RETURNING account_id", family)
            .fetch_all(&mut *connection)
            .await
            .map_err(store)?,
    );
    announce(connection, accounts.first().copied()).await
}

/// Tells what is open with an account's tokens – event streams, push subscriptions – that some are gone.
async fn announce(connection: &mut sqlx::PgConnection, account: Option<Uuid>) -> Result<()> {
    match account {
        Some(account) => kernoid_store::feed::publish(connection, account).await.map_err(store),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let request = TokenRequest {
            client_id: Some("app".into()),
            client_secret: Some("cs-secret".into()),
            refresh_token: Some("rt-secret".into()),
            ..TokenRequest::default()
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("app") && !shown.contains("-secret"), "{shown}");
    }

    #[test]
    fn authentication_methods() {
        let checks = |list: &[&str]| list.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>();
        assert_eq!(amr(&checks(&["password"])), ["pwd"]);
        assert_eq!(amr(&checks(&["password", "totp"])), ["pwd", "otp", "mfa"]);
        assert_eq!(amr(&checks(&["passkey"])), ["pop", "mfa"]);
        assert_eq!(amr(&checks(&["password", "passkey"])), ["pwd", "pop", "mfa"]);
        // Through a provider: whether it asked for a second factor is all that is known.
        assert!(amr(&checks(&["idp"])).is_empty());
        assert_eq!(amr(&checks(&["idp", "idp_mfa"])), ["mfa"]);
        assert_eq!(amr(&checks(&["idp", "totp"])), ["otp", "mfa"]);
    }

    #[test]
    fn scope_lists() {
        assert_eq!(scopes(" openid  email openid profile ").unwrap(), ["openid", "email", "profile"]);
        assert_eq!(scopes(&"x ".repeat(100)).unwrap().len(), 1);
        assert_eq!(scopes("openid caf\u{e9}"), None);
    }

    #[test]
    fn https_to_the_device_itself_is_no_web_site() {
        for uri in [
            "org.example.app:/callback",
            "http://127.0.0.1:53817/cb",
            "https://localhost/cb",
            "https://LOCALHOST:8443/cb",
            "https://localhost./cb",
            "https://notes.localhost/cb",
            "https://notes.localhost.:8443/cb",
            "https://127.0.0.1/cb",
            "https://127.0.0.1./cb",
            "https://127.8.9.10:8443/cb",
            "https://127.1/cb",
            "https://2130706433/cb",
            "https://[::1]:8443/cb",
            "https://[::ffff:127.0.0.1]/cb",
            "https://[::ffff:7f08:90a]/cb",
            "https://0.0.0.0:8443/cb",
            "https://[::]/cb",
            "https://[::ffff:0.0.0.0]/cb",
            "not a URI",
        ] {
            assert!(answers_on_the_device(uri), "{uri}");
        }
        for uri in [
            "https://app.example.org/cb",
            "https://localhost.example.org/cb",
            "https://notlocalhost/cb",
            "https://10.0.0.5/cb",
            "https://128.0.0.1/cb",
            "https://[2001:db8::1]/cb",
            "https://[::ffff:10.0.0.5]/cb",
        ] {
            assert!(!answers_on_the_device(uri), "{uri}");
        }
    }

    #[test]
    fn a_loopback_redirect_may_differ_only_in_its_port() {
        let v4 = "http://127.0.0.1/oauth";
        let v6 = "http://[::1]/oauth";
        for (registered, given) in [
            (v4, "http://127.0.0.1/oauth"),
            (v4, "http://127.0.0.1:53817/oauth"),
            (v4, "http://127.0.0.1:80/oauth"),
            (v6, "http://[::1]:53817/oauth"),
            ("http://127.0.0.1:4711/cb?x=1", "http://127.0.0.1:53817/cb?x=1"),
            ("http://127.0.0.1", "http://127.0.0.1:53817/"),
            ("http://127.0.0.1/", "http://127.0.0.1:53817"),
            ("https://app.example/cb", "https://app.example/cb"),
        ] {
            assert!(redirect_allowed(registered, given), "{registered} {given}");
        }
        for (registered, given) in [
            // Userinfo that looks like the host.
            (v4, "http://127.0.0.1:80@evil.example/oauth"),
            (v4, "http://127.0.0.1@evil.example/oauth"),
            (v4, "http://127.0.0.1:@evil.example/oauth"),
            (v4, "http://127.0.0.1:80@127.0.0.1/oauth"),
            (v4, "http://user@127.0.0.1/oauth"),
            (v4, "http://user:secret@127.0.0.1:80/oauth"),
            (v6, "http://[::1]@evil.example/oauth"),
            (v6, "http://[::1]:80@evil.example/oauth"),
            // What a browser reads as a slash, or not at all.
            (v4, "http://127.0.0.1\\@evil.example/oauth"),
            (v4, "http://evil.example\\@127.0.0.1/oauth"),
            (v4, "http://127.0.0.1:80\\oauth"),
            (v4, "http:\\\\127.0.0.1/oauth"),
            (v4, "http://127.0.0.1:80\t@evil.example/oauth"),
            (v4, "http://127.0.0.1:53817/oa\nuth"),
            (v4, " http://127.0.0.1:53817/oauth"),
            // Fragments.
            (v4, "http://127.0.0.1:53817/oauth#"),
            (v4, "http://127.0.0.1:53817/oauth#x"),
            (v4, "http://127.0.0.1#@evil.example/oauth"),
            (v4, "http://127.0.0.1?@evil.example/oauth"),
            // Other spellings and names of loopback.
            (v4, "http://127.1:53817/oauth"),
            (v4, "http://2130706433/oauth"),
            (v4, "http://0x7f.0.0.1/oauth"),
            (v4, "http://127.0.0.1.:53817/oauth"),
            (v4, "http://127.0.0.2/oauth"),
            (v4, "http://localhost:53817/oauth"),
            (v4, "http://[::ffff:127.0.0.1]/oauth"),
            (v4, v6),
            (v6, v4),
            (v6, "http://[0:0:0:0:0:0:0:1]/oauth"),
            // Another host, scheme, path or query.
            (v4, "http://127.0.0.1.evil.example/oauth"),
            (v4, "http://127.0.0.1:80.evil.example/oauth"),
            (v6, "http://[::1].evil.example/oauth"),
            (v4, "https://127.0.0.1:53817/oauth"),
            (v4, "HTTP://127.0.0.1:53817/oauth"),
            (v4, "http://127.0.0.1:53817/oauth/"),
            (v4, "http://127.0.0.1:53817/x/../oauth"),
            (v4, "http://127.0.0.1:53817/oauth?x=1"),
            (v4, "http://127.0.0.1:99999/oauth"),
            (v4, "http://127.0.0.1:/oauth"),
            // Only loopback addresses have the exception.
            ("https://app.example/cb", "https://app.example:8443/cb"),
            ("http://localhost/cb", "http://localhost:8080/cb"),
            ("http://127.0.0.2/cb", "http://127.0.0.2:8080/cb"),
        ] {
            assert!(!redirect_allowed(registered, given), "{registered} {given}");
        }
    }

    #[test]
    fn queries_are_added_and_encoded() {
        assert_eq!(
            with_query("https://app.example/cb?x=1", &[("code", "a b"), ("state", "s&t")]).unwrap(),
            "https://app.example/cb?x=1&code=a+b&state=s%26t"
        );
    }
}
