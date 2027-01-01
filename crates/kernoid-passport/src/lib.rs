// SPDX-License-Identifier: AGPL-3.0-or-later
//! How kernoid and other software trust each other about people.
//!
//! - kernoid as an **OpenID Connect provider** (KPR 0023, 1; always): applications, signing keys, the authorization
//!   code flow with PKCE, ID and access tokens, userinfo, device logins, service accounts.
//! - **Logging in through external providers** (`federation`, KPR 0023, 2): OpenID Connect always, SAML 2.0 with the
//!   feature `saml` (`saml`: kernoid's own XML signatures and encryption, its SAML key, single logout).
//! - **The directory over LDAP** (`ldap`, feature `ldap`, KPR 0023, 4): each tenant's people and groups, read only.
//! - **Provisioning connected services** (`provisioning`, KPR 0023, 9): kernoid as a SCIM 2.0 client.
//! - **Digital credentials** (`credentials`, feature `eudi`, KPR 0022): kernoid as verifier and issuer for wallets.
//!
//! The flow: an application sends the browser to `authorize`; kernoid checks the client and its redirect URI, parks
//! an **auth request** and sends the browser to the login UI. The UI logs the person in (a session) and **finishes**
//! the auth request with that session; kernoid answers with the callback URL, which carries a one-time **code**. The
//! application exchanges the code, with the PKCE verifier, at the **token** endpoint for an ID token (a JWT signed with
//! the instance's active key) and an access token for **userinfo**.
//!
//! Secrets – client secrets, codes, access tokens – are stored only as SHA-256 hashes, private keys only sealed with
//! the main key; none of them ever goes into an event. PKCE (S256) is required for every client, as in OAuth 2.1.

mod admin;
pub mod admin_scope;
pub mod application;
#[cfg(feature = "eudi")]
pub mod credentials;
pub mod device;
#[cfg(any(test, fuzzing))]
pub mod fuzz;
/// kernoid as the client of another OpenID provider – the same code `kernoid-auth` gives other servers.
pub use kernoid_auth::provider as external;
pub mod federation;
mod flow;
mod jwt;
pub mod keys;
pub mod logout;
pub mod notify;
pub mod program;
pub mod provisioning;
/// Requests to identity providers: HTTPS to public addresses only (from `kernoid-auth`).
pub use kernoid_auth::outbound;
#[cfg(feature = "ldap")]
pub mod ldap;
#[cfg(feature = "saml")]
pub mod saml;
pub mod saml_app;
#[cfg(feature = "saml")]
pub mod saml_idp;
pub mod service;
#[cfg(any(feature = "saml", feature = "eudi"))]
pub mod xml;

pub use flow::{
    Answer, AuthRequestInfo, AuthorizeRequest, Authorized, Claims, Cleaned, EndSession, EndSessionRequest,
    OFFLINE_SCOPE, PROMPTS, ROLES_CLAIM, ROLES_SCOPE, TENANT_CLAIM, TokenRequest, TokenResponse, UI_ERRORS, discovery,
};

use kernoid_accounts::{
    Identity, IdentityError,
    role::{Admin, Permission},
};
use kernoid_store::MainKeys;
use kernoid_store::events::{EventStore, aggregate::CommandError};

/// Lifetimes of what the flow hands out.
pub mod lifetime {
    use std::time::Duration;

    pub const AUTH_REQUEST: Duration = Duration::from_secs(10 * 60);
    /// A device's login (RFC 8628): as long as the person has to enter its user code and log in.
    pub const DEVICE_REQUEST: Duration = Duration::from_secs(15 * 60);
    /// Seconds a device waits between two polls at first (RFC 8628, 3.2).
    pub const DEVICE_INTERVAL: i32 = 5;
    pub const CODE: Duration = Duration::from_secs(60);
    pub const ID_TOKEN: Duration = Duration::from_secs(60 * 60);
    pub const ACCESS_TOKEN: Duration = Duration::from_secs(60 * 60);
    /// An offline refresh token not used for this long expires; each use starts it again.
    pub const OFFLINE_REFRESH: Duration = Duration::from_secs(30 * 24 * 60 * 60);
    /// A logout token is valid this long.
    pub const LOGOUT_TOKEN: Duration = Duration::from_secs(2 * 60);
}

/// What can go wrong. Errors of the `authorize` step that concern the client itself (`InvalidClient`,
/// `InvalidRedirectUri`) are shown to the user and never sent to an unchecked redirect URI.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("unknown client or wrong client credentials")]
    InvalidClient,
    #[error("the redirect URI is not registered for this client")]
    InvalidRedirectUri,
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{0}")]
    InvalidGrant(String),
    #[error("only the authorization_code, refresh_token, device_code and client_credentials grants are supported")]
    UnsupportedGrantType,
    #[error("more scopes asked for than were granted")]
    InvalidScope,
    /// The session is older than `prompt=login` or `max_age` allow: the login UI must log the person in again.
    #[error("a fresh login is required")]
    LoginRequired,
    /// The tenant or the application requires a second factor the session has not passed: the login UI asks for
    /// one (or has it set up) and finishes again.
    #[error("a second factor is required")]
    MfaRequired,
    /// The application needs the person's consent (it requires it, or asks for `offline_access`): the login UI
    /// shows what it asks for and finishes again with the consent.
    #[error("the application needs consent")]
    ConsentRequired,
    /// The answer goes to a program on the person's device, which kernoid cannot tell from another there (RFC 8252,
    /// 8.6): the login UI asks the person whether they started this login and finishes again with the confirmation.
    #[error("the person has to confirm this login")]
    ConfirmationRequired,
    #[error("{0}")]
    AccessDenied(String),
    /// Unknown, expired or already used.
    #[error("the auth request is not valid")]
    AuthRequestNotFound,
    #[error("the access token is not valid")]
    InvalidToken,
    /// A device polled before the person finished its login on the login UI (RFC 8628, 3.5).
    #[error("the login on the other device is not finished yet")]
    AuthorizationPending,
    /// A device polled sooner than its interval allows; it must wait five seconds longer from now on.
    #[error("poll more slowly")]
    SlowDown,
    /// The device code expired before the person finished the login.
    #[error("the device code has expired")]
    ExpiredToken,
    /// The person declined the device's login on the login UI.
    #[error("the login was declined")]
    DeviceDenied,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("{0}")]
    Internal(String),
}

pub(crate) type Result<T> = std::result::Result<T, OidcError>;

impl OidcError {
    /// Says which member of the request is at fault, as [`IdentityError::at`] does.
    #[must_use]
    pub fn at(self, member: impl Into<String>) -> Self {
        match self {
            Self::InvalidRequest(refusal) => Self::Identity(IdentityError::Refused(refusal).at(member)),
            Self::Identity(error) => Self::Identity(error.at(member)),
            other => other,
        }
    }
}

impl kernoid_accounts::MemberError for OidcError {
    fn about(self, member: String) -> Self {
        self.at(member)
    }
}

pub(crate) fn internal(error: impl std::fmt::Display) -> OidcError {
    OidcError::Internal(error.to_string())
}

/// What a command failed with: its own refusal, a guard's (`kernoid_accounts::guard`), or the store.
pub(crate) fn command_error(error: CommandError<OidcError>) -> OidcError {
    match error {
        CommandError::Refused(error) => error,
        CommandError::Store(error) => match IdentityError::from(error) {
            IdentityError::Store(error) => internal(error),
            refusal => refusal.into(),
        },
    }
}

/// Does work that takes a while and needs no `await` – checking the signature of a large document – where it does not
/// keep other requests waiting.
#[cfg(any(feature = "saml", feature = "eudi"))]
pub(crate) async fn aside<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work).await.map_err(internal)
}

/// The hash a code or token is stored and found by: SHA-256 (`kernoid_crypt::secret`).
pub(crate) use kernoid_crypt::secret::lookup_hash;

impl From<kernoid_crypt::secret::NoRandomness> for OidcError {
    fn from(error: kernoid_crypt::secret::NoRandomness) -> Self {
        internal(error)
    }
}

/// `prefix` and a token of 256 random bits in base64url.
pub(crate) fn random_secret(prefix: &str) -> Result<String> {
    Ok(format!("{prefix}{}", kernoid_crypt::secret::token()?))
}

#[derive(Debug, Clone)]
pub struct Oidc {
    events: EventStore,
    identity: Identity,
    main: MainKeys,
    /// `https` in production; `http` only for trying kernoid out without TLS.
    scheme: String,
    /// `:port` where instances are reached on a port other than the scheme's own (`http.public_port`), else empty.
    port: String,
    keys: keys::KeyCache,
    /// For requests to external identity providers (`outbound`).
    outbound: kernoid_http::Client,
    allow_private: bool,
    trust_proxy: bool,
}

impl Oidc {
    /// A store without an [`Erasure`](kernoid_store::events::erasure::Erasure) is given kernoid-privacy's, so that account
    /// events read with their erasable members opened (KPR 0020, 2.3).
    pub fn new(events: EventStore, main: MainKeys, scheme: &str) -> Self {
        let events = match events.erasure() {
            Some(_) => events,
            None => {
                let pool = events.pool().clone();
                events.with_erasure(kernoid_platform::privacy::erasure(pool, main.clone()))
            }
        };
        Self {
            identity: Identity::new(events.clone()),
            events,
            main,
            scheme: scheme.to_owned(),
            port: String::new(),
            keys: keys::KeyCache::default(),
            outbound: outbound::client(outbound::Reach::default()),
            allow_private: false,
            trust_proxy: false,
        }
    }

    /// Instances are reached on this port, not the scheme's own (`http.public_port`): issuer and links name it.
    pub fn public_port(mut self, port: Option<u16>) -> Self {
        self.port = port.map(|port| format!(":{port}")).unwrap_or_default();
        self
    }

    /// Allows requests to identity providers at private addresses and over plain HTTP
    /// (`outbound.allow_private_networks`).
    pub fn allow_private_networks(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self.reaching()
    }

    /// Sends requests to identity providers through the proxy of the environment, which then has to keep them out of
    /// the installation's network (`outbound.trust_proxy`).
    pub fn trust_proxy(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        self.reaching()
    }

    /// Refuses a URL an administrator gives that kernoid may not send requests to (KPR 0024, 9).
    pub fn check_outbound(&self, url: &str) -> Result<()> {
        let parsed = url::Url::parse(url).map_err(|_| OidcError::InvalidRequest(format!("{url:?} is not a URL")))?;
        outbound::check_url(&parsed, self.allow_private).map_err(OidcError::InvalidRequest)
    }

    fn reaching(mut self) -> Self {
        let reach = outbound::Reach { allow_private: self.allow_private, trust_proxy: self.trust_proxy };
        self.outbound = outbound::client(reach);
        self
    }

    /// The same, for commands of an administrator who must hold `permission` when they take effect.
    pub(crate) fn acting(&self, admin: &Admin, permission: Permission) -> Self {
        self.with_identity(self.identity.acting(admin, permission))
    }

    /// The same with another identity – one whose commands stand under a condition.
    pub fn with_identity(&self, identity: Identity) -> Self {
        Self { events: identity.events().clone(), identity, ..self.clone() }
    }

    pub(crate) fn pool(&self) -> &sqlx::PgPool {
        self.events.pool()
    }

    /// The issuer of an instance: its primary domain – never taken from a request.
    pub fn issuer(&self, primary_domain: &str) -> String {
        format!("{}://{primary_domain}{}", self.scheme, self.port)
    }

    /// Where logins happen: the instance's own login UI, or kernoid's at `/login`; without a trailing slash.
    pub fn login_url(&self, instance: &kernoid_accounts::InstanceInfo) -> String {
        match &instance.login_ui {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => format!("{}/login", self.issuer(&instance.primary_domain)),
        }
    }
}

#[cfg(test)]
mod tests {
    /// Codes and tokens issued before are found by the same hash: SHA-256 of the whole value.
    #[test]
    fn hashes_and_secrets_stay_as_they_were() {
        let hash = super::lookup_hash("kac1.code");
        assert_eq!(
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "b18aaec730e8053dd2ad3a64e65f9c8015b37a1f571f537eec23d83347ed4e67"
        );
        let secret = super::random_secret("krt1.").unwrap();
        assert!(secret.starts_with("krt1.") && secret.len() == 5 + 43, "{secret}");
        assert!(
            super::random_secret("").unwrap()[..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
}
