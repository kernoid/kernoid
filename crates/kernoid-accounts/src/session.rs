// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sessions: what a login produces (KPR 0003, 11).
//!
//! - A session is created **only after a successful check** – for now the password – so that requests without
//!   credentials never write events. Its events (`session.created`, `session.terminated`) are owned by the account's
//!   tenant: a tenant's audit log shows its logins.
//! - The **token** (`ks1.<session id>.<secret>`) is shown once. Only its SHA-256 is kept, in `sessions`, never in an
//!   event; the secret has 256 bits, so a plain hash is enough.
//! - Every session **expires** (default 8 hours, at most 30 days). A session also stops working when its account or
//!   tenant is deactivated.
//! - **Failed attempts** are counted per login name (as typed – whether it exists or not, so the count tells nothing)
//!   and per client address, in windows of 15 minutes; above the limit, attempts are refused before the password is
//!   checked. The counts are kept in a table, not as events ([`crate::throttle`]).

use std::{net::IpAddr, time::Duration};

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_crypt::secret::{self, lookup_hash};
use kernoid_store::events::{
    AggregateId, Error, EventStore, Expected, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    inline,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

pub use crate::throttle::{FAILURE_WINDOW, FAILURES_PER_ADDRESS, FAILURES_PER_NAME};
use kernoid_core::policy::kernoid::{self, names};
use kernoid_store::policies::Policies;

use crate::{
    Identity, IdentityError, Result,
    account::{AccountInfo, Keep},
    logged_in::LoggedIn,
    policies::refused_by,
    throttle::name_key,
};

pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
pub const MAX_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const TOKEN_PREFIX: &str = "ks1";
/// Device tokens: `kdt1.` and 256 random bits.
const DEVICE_PREFIX: &str = "kdt1.";
/// A known device stays known this long after its last login.
pub const DEVICE_LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// Longest user agent kept with a session, and with an app's login.
pub const USER_AGENT_CHARS: usize = 256;

pub const CHECK_PASSWORD: &str = "password";
pub const CHECK_TOTP: &str = "totp";
pub const CHECK_PASSKEY: &str = "passkey";
pub const CHECK_RECOVERY: &str = "recovery";
/// A login at an external identity provider.
pub const CHECK_IDP: &str = "idp";
/// The external identity provider said its login had more than one factor (`amr` contains `mfa`).
pub const CHECK_IDP_MFA: &str = "idp_mfa";
/// A presentation of a digital credential linked to the account (KPR 0022, 5.6) – one factor: kernoid can not see
/// how the wallet checked its user.
pub const CHECK_CREDENTIAL: &str = "credential";

/// Whether checks prove more than one factor: two different checks, or a passkey (possession, and user verification
/// by PIN or biometrics).
pub fn is_multi_factor(checks: &[String]) -> bool {
    checks.len() > 1 || checks.iter().any(|check| check == CHECK_PASSKEY)
}

/// Whether checks include a second factor of the account's own: TOTP, a passkey, or a recovery code in their place.
pub(crate) fn has_own_factor(checks: &[String]) -> bool {
    checks.iter().any(|check| [CHECK_TOTP, CHECK_PASSKEY, CHECK_RECOVERY].contains(&check.as_str()))
}

/// Why a login is not enough, for where the answer is needed later, and maybe more than once.
pub(crate) type Refusal = fn() -> IdentityError;

/// How fresh a session must be to change how its account logs in.
pub const RECENT: Duration = Duration::from_secs(15 * 60);

fn is_recent(created_at: Timestamp) -> bool {
    Timestamp::now() - created_at <= jiff::SignedDuration::try_from(RECENT).expect("small")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum SessionEvent {
    #[serde(rename = "session.created")]
    Created { account: Uuid, checks: Vec<String>, expires_at: Timestamp },
    /// Logged out, or ended by an administrator.
    #[serde(rename = "session.terminated")]
    Terminated,
    /// A further check passed, e.g. `totp` or `passkey`.
    #[serde(rename = "session.checked")]
    Checked { check: String },
}

impl DomainEvent for SessionEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Session {
    pub exists: bool,
    pub account: Uuid,
    pub terminated: bool,
}

impl Aggregate for Session {
    const TYPE: &'static str = "session";
    type Event = SessionEvent;

    fn apply(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::Created { account, .. } => *self = Self { exists: true, account, terminated: false },
            SessionEvent::Terminated => self.terminated = true,
            SessionEvent::Checked { .. } => {}
        }
    }
}

/// Where a login comes from; kept with the session.
#[derive(Debug, Clone, Default)]
pub struct ClientMeta {
    pub address: Option<IpAddr>,
    pub user_agent: Option<String>,
}

/// A session just created, with the token – shown this once.
#[derive(Clone)]
pub struct NewSession {
    pub id: Uuid,
    pub token: String,
    pub expires_at: Timestamp,
    pub account: AccountInfo,
    /// After a password login: the token that makes this device known for the login name (see
    /// [`Identity::create_session_on_device`]).
    pub device_token: Option<String>,
}

impl std::fmt::Debug for NewSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSession")
            .field("id", &self.id)
            .field("expires_at", &self.expires_at)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// A valid session, found by its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: Uuid,
    pub account: AccountInfo,
    pub checks: Vec<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

/// A session as its account and administrators see it – never with its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub id: Uuid,
    pub account: Uuid,
    pub checks: Vec<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub client_address: Option<String>,
    pub user_agent: Option<String>,
}

/// What [`Identity::clean_up`] removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cleaned {
    pub sessions: u64,
    pub failure_counts: u64,
    pub devices: u64,
}

/// The session id in a token of the right form.
fn token_session(token: &str) -> Option<Uuid> {
    let mut parts = token.split('.');
    let (Some(TOKEN_PREFIX), Some(id), Some(secret), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    (secret.len() == 43).then_some(())?;
    Uuid::parse_str(id).ok()
}

fn new_token(id: Uuid) -> Result<String> {
    Ok(format!("{TOKEN_PREFIX}.{id}.{}", secret::token()?))
}

/// The counting key of a known device: failures with its token count against the device, not the login name.
fn device_key(hash: &[u8; 32]) -> String {
    let hex: String = hash[..16].iter().map(|byte| format!("{byte:02x}")).collect();
    format!("device:{hex}")
}

fn new_device_token() -> Result<String> {
    Ok(format!("{DEVICE_PREFIX}{}", secret::token()?))
}

/// Ends the sessions of an account in the transaction of the change they must not outlive – a new password,
/// deactivation, the removal of its second factors –, but for `except`.
pub(crate) async fn end_sessions(
    store: &EventStore,
    connection: &mut PgConnection,
    (instance, tenant): (Uuid, Uuid),
    account: Uuid,
    except: Option<Uuid>,
    creator: &str,
) -> std::result::Result<(), Error> {
    let sessions = sqlx::query_scalar!(
        "SELECT id FROM sessions
         WHERE account_id = $1 AND terminated_at IS NULL AND expires_at > now() AND id IS DISTINCT FROM $2
         ORDER BY id",
        account,
        except,
    )
    .fetch_all(&mut *connection)
    .await?;
    // What is open in them hears that they ended.
    if !sessions.is_empty() {
        kernoid_store::feed::publish(&mut *connection, account).await?;
    }
    for id in sessions {
        // The event's lock before the row's, as when a session ends by itself.
        kernoid_store::events::lock(&mut *connection, &AggregateId::new(instance, Session::TYPE, id.to_string()))
            .await?;
        let ended =
            sqlx::query!("UPDATE sessions SET terminated_at = now() WHERE id = $1 AND terminated_at IS NULL", id)
                .execute(&mut *connection)
                .await?
                .rows_affected();
        if ended == 1 {
            store
                .append_on::<Session>(
                    &mut *connection,
                    (instance, tenant),
                    &id.to_string(),
                    creator,
                    Expected::Any,
                    &[SessionEvent::Terminated],
                )
                .await?;
        }
    }
    Ok(())
}

impl Identity {
    /// Checks `login` and `password` at `instance` and creates a session; `lifetime` defaults to 8 hours and is
    /// capped at 30 days.
    pub async fn create_session(
        &self,
        instance: Uuid,
        login: &str,
        password: &str,
        lifetime: Option<Duration>,
        client: &ClientMeta,
    ) -> Result<NewSession> {
        self.create_session_on_device(instance, login, password, lifetime, client, None).await
    }

    /// Like [`Identity::create_session`], from a device that may be known. Failed logins are limited per login name –
    /// which would let anyone hold off an account's logins by failing on purpose. A device that logged in with this
    /// login name before shows its device token instead: its failures count against the device, not the name, so its
    /// person still gets in while the name is throttled (OWASP, Blocking Brute Force Attacks: device cookies). A
    /// successful login answers with the device's token – a new one for a device not known yet.
    pub async fn create_session_on_device(
        &self,
        instance: Uuid,
        login: &str,
        password: &str,
        lifetime: Option<Duration>,
        client: &ClientMeta,
        device_token: Option<&str>,
    ) -> Result<NewSession> {
        let lifetime = lifetime.unwrap_or(DEFAULT_LIFETIME);
        if lifetime.is_zero() || lifetime > MAX_LIFETIME {
            return Err(IdentityError::Refused(format!(
                "a session lives at most {} days",
                MAX_LIFETIME.as_secs() / 86_400
            )));
        }
        let name = name_key(login);
        let known = match device_token {
            Some(token) => self.known_device(instance, token, &name).await?,
            None => None,
        };
        let first = match &known {
            Some(hash) => device_key(hash),
            None => name.clone(),
        };
        let mut keys = vec![(first, FAILURES_PER_NAME)];
        if let Some(address) = client.address {
            keys.push((crate::throttle::address_key(address), FAILURES_PER_ADDRESS));
        }
        let wrong = |error: &IdentityError| matches!(error, IdentityError::InvalidCredentials);
        let (account, password_set) = self
            .attempt(instance, &keys, wrong, async {
                let account = self.find_login(instance, login).await?;
                self.check_password(account, password).await
            })
            .await?;

        let device_token = match (known, device_token) {
            (Some(hash), Some(token)) => {
                sqlx::query!(
                    "UPDATE known_devices SET last_used_at = now(), expires_at = now() + make_interval(secs => $2)
                     WHERE token_hash = $1",
                    &hash[..],
                    DEVICE_LIFETIME.as_secs() as f64,
                )
                .execute(self.pool())
                .await?;
                token.to_owned()
            }
            _ => {
                let token = new_device_token()?;
                sqlx::query!(
                    "INSERT INTO known_devices (token_hash, instance_id, account_id, name_key, expires_at)
                     VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
                    &lookup_hash(&token)[..],
                    instance,
                    account.id,
                    name,
                    DEVICE_LIFETIME.as_secs() as f64,
                )
                .execute(self.pool())
                .await?;
                token
            }
        };
        let mut session = self
            .open_session_after(
                instance,
                account,
                vec![CHECK_PASSWORD.to_owned()],
                lifetime,
                client,
                Some(password_set),
            )
            .await?;
        session.device_token = Some(device_token);
        Ok(session)
    }

    /// The hash of a device token, if it is a known device of this login name at `instance`.
    async fn known_device(&self, instance: Uuid, token: &str, name: &str) -> Result<Option<[u8; 32]>> {
        if !token.starts_with(DEVICE_PREFIX) || token.len() > 64 {
            return Ok(None);
        }
        let hash = lookup_hash(token);
        let known = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM known_devices
                   WHERE token_hash = $1 AND instance_id = $2 AND name_key = $3 AND expires_at > now()) AS "known!""#,
            &hash[..],
            instance,
            name,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(known.then_some(hash))
    }

    /// Creates a session for an account whose first check (`checks`) has just passed.
    pub(crate) async fn open_session(
        &self,
        instance: Uuid,
        account: AccountInfo,
        checks: Vec<String>,
        lifetime: Duration,
        client: &ClientMeta,
    ) -> Result<NewSession> {
        self.open_session_after(instance, account, checks, lifetime, client, None).await
    }

    /// The same, after the password set at `password_set` was right: refused if another one was set meanwhile, whose
    /// change ends the sessions there are then.
    async fn open_session_after(
        &self,
        instance: Uuid,
        account: AccountInfo,
        checks: Vec<String>,
        lifetime: Duration,
        client: &ClientMeta,
        password_set: Option<Timestamp>,
    ) -> Result<NewSession> {
        let policies = Policies::of_tenant(self.pool(), account.tenant, None).await?;
        let way = match checks.first().map(String::as_str) {
            Some(CHECK_PASSKEY) => kernoid::PASSKEY,
            Some(CHECK_IDP) => kernoid::PROVIDER,
            Some(CHECK_CREDENTIAL) => kernoid::CREDENTIAL,
            _ => kernoid::PASSWORD,
        };
        if !policies.get(names::LOGIN_METHODS).value.words().contains(way) {
            let message = "this way to log in is not allowed here; take another one";
            return Err(refused_by(&policies, names::LOGIN_METHODS, message));
        }
        let hours = policies.get(names::SESSIONS_MAX_HOURS).value.number();
        let lifetime = hours.map_or(lifetime, |hours| lifetime.min(Duration::from_secs(hours * 3600)));
        let id = Uuid::now_v7();
        let token = new_token(id)?;
        let token_hash = lookup_hash(&token);
        let expires_at = Timestamp::now() + jiff::SignedDuration::try_from(lifetime).expect("at most 30 days");
        let user_agent =
            client.user_agent.as_deref().map(|agent| agent.chars().take(USER_AGENT_CHARS).collect::<String>());
        let client_address = client.address.map(|address| address.to_string());
        let (tenant, account_id) = (account.tenant, account.id);
        let stored_checks = checks.clone();
        let store_session = inline(move |connection, _| {
            let (checks, client_address, user_agent) =
                (stored_checks.clone(), client_address.clone(), user_agent.clone());
            Box::pin(async move {
                if let Some(set) = password_set {
                    // Held until this session is there, for the change to find.
                    let now = sqlx::query_scalar!(
                        "SELECT changed_at FROM account_passwords WHERE account_id = $1 FOR SHARE",
                        account_id,
                    )
                    .fetch_optional(&mut *connection)
                    .await?;
                    if now.map(|now| now.to_jiff()) != Some(set) {
                        return Err(Error::Refused(Box::new(IdentityError::InvalidCredentials)));
                    }
                }
                sqlx::query!(
                "INSERT INTO sessions
                     (id, instance_id, tenant_id, account_id, token_hash, checks, expires_at, client_address, user_agent)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::inet, $9)",
                id,
                instance,
                tenant,
                account_id,
                &token_hash[..],
                &checks,
                expires_at.to_sqlx(),
                client_address,
                user_agent,
            )
            .execute(&mut *connection)
            .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &id.to_string(),
                &format!("account:{account_id}"),
                |session: &Session| {
                    if session.exists {
                        return Err(IdentityError::Exists("the session"));
                    }
                    Ok(vec![SessionEvent::Created { account: account_id, checks: checks.clone(), expires_at }])
                },
                store_session,
            )
            .await?;
        Ok(NewSession { id, token, expires_at, account, device_token: None })
    }

    /// The session a token belongs to, if it is valid at `instance`: not expired, not ended, its account and tenant
    /// active. Every other case is the same `InvalidSession`.
    pub async fn session(&self, instance: Uuid, token: &str) -> Result<SessionInfo> {
        let id = token_session(token).ok_or(IdentityError::InvalidSession)?;
        let row = sqlx::query!(
            r#"SELECT s.id AS "id!", s.token_hash AS "token_hash!", s.checks AS "checks!", s.created_at AS "created_at!",
                      s.ends_at AS "ends_at!", s.instance_id AS "instance_id!", s.tenant_id AS "tenant_id!",
                      s.last_used_at < now() - interval '1 minute' AS "unnoted!",
                      a.id AS account_id, a.display_name, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!", a.primary_address IS NOT NULL AS "native!", a.active AS account_active,
                      t.active AS tenant_active
               FROM live_sessions s
               JOIN accounts a ON a.id = s.account_id
               JOIN tenants t ON t.id = s.tenant_id
               WHERE s.id = $1 AND s.instance_id = $2 AND s.ends_at > now()"#,
            id,
            instance,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidSession)?;
        if !secret::eq(&row.token_hash, &lookup_hash(token)) || !row.account_active || !row.tenant_active {
            return Err(IdentityError::InvalidSession);
        }
        crate::recognised::mark();
        if row.unnoted {
            self.note_session_use(row.id).await?;
        }
        Ok(SessionInfo {
            id: row.id,
            account: AccountInfo {
                instance: row.instance_id,
                tenant: row.tenant_id,
                id: row.account_id,
                display_name: row.display_name,
                address: row.primary_address,
                native: row.native,
                active: row.account_active,
                shared: false,
                drive: false,
                service: false,
                removed: false,
            },
            checks: row.checks,
            created_at: row.created_at.to_jiff(),
            expires_at: row.ends_at.to_jiff(),
        })
    }

    /// Notes that a session is in use, for `sessions.idle_minutes` (KPR 0027, 5.3) – at most once a minute.
    pub async fn note_session_use(&self, session: Uuid) -> Result<()> {
        sqlx::query!(
            "UPDATE sessions SET last_used_at = now() WHERE id = $1 AND last_used_at < now() - interval '1 minute'",
            session,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Like [`Identity::session`], for a session that reaches the account's data – mail, files, calendars and
    /// contacts, whatever is shared with it: it must have passed a second factor if one is asked for
    /// ([`MfaStatus::asks`](crate::MfaStatus::asks)).
    pub async fn data_session(&self, instance: Uuid, token: &str) -> Result<SessionInfo> {
        let session = self.session(instance, token).await?;
        if self.asks_factor(session.account.id, &session.checks, false).await? {
            return Err(IdentityError::MfaRequired);
        }
        Ok(session)
    }

    /// Like [`Identity::session`], for what an account does with itself – see and change its names, logins, consents and
    /// sessions: one that has a second factor does it with a session that passed it where it is asked for. One that has
    /// none does it with the password, also where the tenant requires a factor: it is set up there.
    pub async fn own_session(&self, instance: Uuid, token: &str) -> Result<SessionInfo> {
        let session = self.session(instance, token).await?;
        let status = self.mfa_status(session.account.id).await?;
        if status.has_factor && status.asks(&session.checks, false) {
            return Err(IdentityError::MfaRequired);
        }
        Ok(session)
    }

    /// The account of a token that may change the account's own everyday settings – its name, picture, language and
    /// mail settings, never its password, factors, passkeys, app passwords or sessions: a session (as
    /// [`Identity::own_session`] checks it, or with `data` [`Identity::data_session`]), or an access token of kernoid's apps with the scope
    /// [`DATA_SCOPE`](crate::app_password::DATA_SCOPE) for an account of this instance (KPR 0023, 1). Any other token
    /// is no valid login here, or lacks the scope.
    pub async fn settings_account(&self, instance: Uuid, token: &str, data: bool) -> Result<AccountInfo> {
        if token.starts_with("ks1.") {
            let session = if data {
                self.data_session(instance, token).await?
            } else {
                self.own_session(instance, token).await?
            };
            return Ok(session.account);
        }
        match self.data_token_login(token).await {
            Ok(account) if account.instance == instance => Ok(account),
            Ok(_) => Err(IdentityError::InvalidSession),
            Err(IdentityError::InvalidCredentials) => {
                let known = sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM access_tokens
                                      WHERE token_hash = $1 AND instance_id = $2 AND expires_at > now()
                                        AND $3 <> ALL(scopes)) AS "known!""#,
                    &secret::lookup_hash(token)[..],
                    instance,
                    crate::app_password::DATA_SCOPE,
                )
                .fetch_one(self.pool())
                .await?;
                Err(if known {
                    IdentityError::MissingScope(crate::app_password::DATA_SCOPE)
                } else {
                    IdentityError::InvalidSession
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Ends the session of a valid token (logout).
    pub async fn terminate_session(&self, instance: Uuid, token: &str) -> Result<()> {
        let session = self.session(instance, token).await?;
        self.end_session(instance, session.id, session.account.tenant, &format!("account:{}", session.account.id)).await
    }

    /// Ends a session by its id – for a logout the application asks for (OpenID Connect RP-Initiated Logout), where
    /// the session is known from an ID token, not from its token. Ending a session that has ended or expired changes
    /// nothing. `creator` names who asked, e.g. `application:<id>`.
    pub async fn terminate_session_by_id(&self, instance: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let tenant = sqlx::query_scalar!(
            "SELECT tenant_id FROM sessions WHERE id = $1 AND instance_id = $2 AND terminated_at IS NULL",
            id,
            instance,
        )
        .fetch_optional(self.pool())
        .await?;
        match tenant {
            Some(tenant) => self.end_session(instance, id, tenant, creator).await,
            None => Ok(()),
        }
    }

    async fn end_session(&self, instance: Uuid, id: Uuid, tenant: Uuid, creator: &str) -> Result<()> {
        let end = inline(move |connection, _| {
            Box::pin(async move {
                let account = sqlx::query_scalar!(
                    "UPDATE sessions SET terminated_at = now() WHERE id = $1 RETURNING account_id",
                    id,
                )
                .fetch_optional(&mut *connection)
                .await?;
                // What is open in it hears that it ended.
                if let Some(account) = account {
                    kernoid_store::feed::publish(connection, account).await?;
                }
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &Session| {
                    Ok::<_, IdentityError>(if state.terminated { Vec::new() } else { vec![SessionEvent::Terminated] })
                },
                end,
            )
            .await
            .map(drop)
            .map_err(IdentityError::from)
    }

    /// The sessions of an account that are still valid, newest first.
    pub async fn account_sessions(&self, account: Uuid) -> Result<Vec<SessionSummary>> {
        let rows = sqlx::query!(
            r#"SELECT id AS "id!", account_id AS "account_id!", checks AS "checks!", created_at AS "created_at!",
                      ends_at AS "ends_at!", host(client_address) AS "client_address?", user_agent
               FROM live_sessions
               WHERE account_id = $1 AND ends_at > now()
               ORDER BY created_at DESC"#,
            account,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| SessionSummary {
                id: row.id,
                account: row.account_id,
                checks: row.checks,
                created_at: row.created_at.to_jiff(),
                expires_at: row.ends_at.to_jiff(),
                client_address: row.client_address,
                user_agent: row.user_agent,
            })
            .collect())
    }

    /// Ends one session of an account; a session of another account is unknown.
    pub async fn terminate_account_session(&self, account: Uuid, session: Uuid, creator: &str) -> Result<()> {
        let row = sqlx::query!(
            "SELECT instance_id, tenant_id FROM sessions WHERE id = $1 AND account_id = $2 AND terminated_at IS NULL",
            session,
            account,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::NotFound("the session"))?;
        self.end_session(row.instance_id, session, row.tenant_id, creator).await
    }

    /// The sessions of the token's own account.
    pub async fn own_sessions(&self, instance: Uuid, token: &str) -> Result<Vec<SessionSummary>> {
        let session = self.own_session(instance, token).await?;
        self.account_sessions(session.account.id).await
    }

    /// Ends another session of the token's own account (or this one).
    pub async fn terminate_own_session(&self, instance: Uuid, token: &str, id: Uuid) -> Result<()> {
        let session = self.own_session(instance, token).await?;
        let creator = format!("account:{}", session.account.id);
        self.terminate_account_session(session.account.id, id, &creator).await
    }

    /// Changes the display name of the token's own account.
    pub async fn rename_own_account(&self, instance: Uuid, token: &str, display_name: &str) -> Result<()> {
        let account = self.settings_account(instance, token, false).await?;
        self.rename_account(account.id, display_name, &format!("account:{}", account.id)).await
    }

    /// Changes the password of the token's own account: needs a [`factor_session`](Self::factor_session) and the
    /// current password, which is checked – and limited – like a login. Every other session of the account ends, and so do
    /// the logins of its apps and its app passwords, but for what it wants to `keep`.
    pub async fn change_own_password(
        &self,
        instance: Uuid,
        token: &str,
        current: &str,
        new: &str,
        keep: Keep,
    ) -> Result<()> {
        let session = self.factor_session(instance, token).await?;
        let account = session.account.id;
        // By the account, whatever names its tenant lets it log in with; and counted for it, not for a name others
        // could use up.
        let keys = [(format!("own-password:{account}"), FAILURES_PER_NAME)];
        let wrong = |error: &IdentityError| matches!(error, IdentityError::InvalidCredentials);
        self.attempt(instance, &keys, wrong, self.check_password(Some(account), current)).await?;
        self.set_password_keeping(account, new, Some(session.id), keep, &format!("account:{account}")).await
    }

    /// Records that `session` passed a further check; checking the same twice changes nothing.
    pub(crate) async fn add_session_check(&self, instance: Uuid, session: &SessionInfo, check: &str) -> Result<()> {
        if session.checks.iter().any(|known| known == check) {
            return Ok(());
        }
        let (id, owned_check) = (session.id, check.to_owned());
        let store = inline(move |connection, _| {
            let check = owned_check.clone();
            Box::pin(async move {
                sqlx::query!(
                    "UPDATE sessions SET checks = array_append(checks, $2) WHERE id = $1 AND NOT ($2 = ANY(checks))",
                    id,
                    check,
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                session.account.tenant,
                &id.to_string(),
                &format!("account:{}", session.account.id),
                |_: &Session| Ok::<_, IdentityError>(vec![SessionEvent::Checked { check: check.to_owned() }]),
                store,
            )
            .await
            .map(drop)
            .map_err(IdentityError::from)
    }

    /// The token's session, if it began a short while ago. Not enough for changes to how the account logs in:
    /// [`Identity::factor_session`].
    pub async fn recent_session(&self, instance: Uuid, token: &str) -> Result<SessionInfo> {
        let session = self.session(instance, token).await?;
        if !is_recent(session.created_at) {
            return Err(IdentityError::RecentLoginRequired);
        }
        Ok(session)
    }

    /// The token's session, if it may change how its account logs in – its password, second factors, recovery codes,
    /// linked logins and app passwords – or have the account erased: a recent one, and if the account has a second factor, one that passed it
    /// ([`MfaStatus::asks_own`](crate::MfaStatus::asks_own)). Otherwise whoever knows the password alone could make a factor of their own and pass as the person.
    /// The first factor is set up with the password; who lost every factor has them reset (KPR 0003, 12).
    pub async fn factor_session(&self, instance: Uuid, token: &str) -> Result<SessionInfo> {
        let session = self.recent_session(instance, token).await?;
        if self.mfa_status(session.account.id).await?.asks_own(&session.checks) {
            return Err(IdentityError::MfaRequired);
        }
        Ok(session)
    }

    /// The same for a login that was checked already: what refuses it, if it is no [`factor_session`](Self::factor_session)
    /// of the account.
    pub(crate) async fn factor_login(&self, account: Uuid, login: Option<&LoggedIn>) -> Result<Option<Refusal>> {
        let Some(LoggedIn::Session(id)) = login else { return Ok(Some(|| IdentityError::SessionRequired)) };
        let session = sqlx::query!(
            r#"SELECT checks AS "checks!", created_at AS "created_at!" FROM live_sessions
               WHERE id = $1 AND account_id = $2 AND ends_at > now()"#,
            id,
            account,
        )
        .fetch_optional(self.pool())
        .await?;
        let Some(session) = session else { return Ok(Some(|| IdentityError::InvalidSession)) };
        if !is_recent(session.created_at.to_jiff()) {
            return Ok(Some(|| IdentityError::RecentLoginRequired));
        }
        if self.mfa_status(account).await?.asks_own(&session.checks) {
            return Ok(Some(|| IdentityError::MfaRequired));
        }
        Ok(None)
    }

    /// Removes sessions that ended or expired more than a day ago and failure counts of past windows. Run
    /// regularly by the worker role.
    pub async fn clean_up(&self) -> Result<Cleaned> {
        let sessions = sqlx::query!(
            "DELETE FROM sessions
             WHERE expires_at < now() - interval '1 day' OR terminated_at < now() - interval '1 day'"
        )
        .execute(self.pool())
        .await?
        .rows_affected();
        let window = FAILURE_WINDOW.as_secs() as f64;
        let failure_counts =
            sqlx::query!("DELETE FROM login_failures WHERE window_start <= now() - make_interval(secs => $1)", window,)
                .execute(self.pool())
                .await?
                .rows_affected();
        sqlx::query!("DELETE FROM service_admin_tokens WHERE expires_at < now()").execute(self.pool()).await?;
        self.clean_up_requests().await?;
        // What was set for spaces goes with them (KPR 0027, 3).
        sqlx::query!(
            "DELETE FROM policies p WHERE p.place_kind = 'space'
               AND NOT EXISTS (SELECT 1 FROM relay_spaces s WHERE s.space = p.place_id::text)"
        )
        .execute(self.pool())
        .await?;
        sqlx::query!("DELETE FROM webauthn_challenges WHERE expires_at < now()").execute(self.pool()).await?;
        let devices = sqlx::query!("DELETE FROM known_devices WHERE expires_at < now()")
            .execute(self.pool())
            .await?
            .rows_affected();
        Ok(Cleaned { sessions, failure_counts, devices })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let id = Uuid::now_v7();
        let token = new_token(id).unwrap();
        assert!(token.starts_with(&format!("ks1.{id}.")));
        assert_eq!(token_session(&token), Some(id));
        assert_ne!(new_token(id).unwrap(), token);
        for bad in [
            "",
            "ks1",
            &format!("ks1.{id}"),
            &format!("ks2.{id}.{}", "a".repeat(43)),
            &format!("{token}.x"),
            &format!("ks1.not-a-uuid.{}", "a".repeat(43)),
            &format!("ks1.{id}.short"),
        ] {
            assert_eq!(token_session(bad), None, "{bad:?}");
        }
    }

    /// The hash a session is found by, pinned: SHA-256 of the whole token.
    #[test]
    fn token_hashes_stay_the_same() {
        assert_eq!(
            kernoid_codec::base64::hex::encode(lookup_hash("ks1.0193a2b4-0000-7000-8000-000000000001.abc")),
            "9f2283995cb3b23c26f39831ca105923b637674cfd0d7613e3a82cb479108164"
        );
    }
}
