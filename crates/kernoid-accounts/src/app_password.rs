// SPDX-License-Identifier: AGPL-3.0-or-later
//! App passwords (KPR 0002, 10.1): for mail programs, which cannot ask for a second factor. Made per device, shown
//! once, random – so a SHA-256 hash is enough, as for tokens. A mail login takes an app password, or the account's own
//! password only if the account needs no second factor: a password alone must not get around the second factor a
//! login in the browser asks for.

use std::net::IpAddr;

use jiff::Timestamp;
use kernoid_crypt::secret;
use kernoid_store::events::{Error, InlineFuture, inline};
use sqlx::PgPool;
use uuid::Uuid;

use kernoid_core::policy::kernoid::{self, names};
use kernoid_store::policies::Policies;

use crate::{
    Address, Identity, IdentityError, Result,
    account::{Account, AccountEvent, AccountInfo, project},
    logged_in::LoggedIn,
    policies::refused_by,
    role::Admin,
    services::Service,
    throttle::{FAILURES_PER_ADDRESS, FAILURES_PER_NAME, address_key, name_key},
};

/// App passwords one account may have.
const MAX_APP_PASSWORDS: usize = 25;
/// Letters of an app password: 24 from the base32 alphabet, 120 random bits.
const LENGTH: usize = 24;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPasswordInfo {
    pub id: Uuid,
    pub name: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

/// The hash of an app password, as typed: dashes and spaces do not count, nor does case.
fn hash(secret: &str) -> Vec<u8> {
    let normalized: String =
        secret.chars().filter(|c| !matches!(c, '-' | ' ')).map(|c| c.to_ascii_lowercase()).collect();
    secret::lookup_hash(normalized).to_vec()
}

/// The scope an OpenID Connect access token needs to log a mail program in over IMAP or SMTP (`OAUTHBEARER`,
/// `XOAUTH2`).
pub const MAIL_SCOPE: &str = "mail";
/// The scope an OpenID Connect access token needs to reach the account's data over JMAP, CalDAV, CardDAV and WebDAV –
/// what kernoid's own apps ask for, and other apps may.
pub const DATA_SCOPE: &str = "urn:kernoid:data";
/// The scope that lets an access token reach the account's tasks over JMAP and nothing else (KPR 0004, 13.6).
pub const TASKS_SCOPE: &str = "urn:kernoid:data:tasks";

/// Who an access token logs in, and how far it reaches.
#[derive(Debug, Clone)]
pub struct AppLogin {
    pub account: AccountInfo,
    /// Only the tasks: the token has [`TASKS_SCOPE`] and not [`DATA_SCOPE`].
    pub tasks_only: bool,
    /// The project of the application the token was given to; `None` for kernoid's own apps.
    pub project: Option<Uuid>,
    pub with: LoggedIn,
}

/// The bearer token of an `OAUTHBEARER` (RFC 7628, 3.1: `n,a=<user>,` then `auth=Bearer <token>` between ^A) or an
/// `XOAUTH2` response (`user=<user>` ^A `auth=Bearer <token>` ^A ^A), decoded from base64 already: the user it names,
/// if any, and the token.
pub fn sasl_bearer(response: &[u8]) -> Option<(Option<String>, String)> {
    let text = std::str::from_utf8(response).ok()?;
    let mut user = None;
    let mut token = None;
    let mut fields = text.split('\x01');
    if let Some(header) = text.strip_prefix("n,").or_else(|| text.strip_prefix("y,")) {
        // GS2 header: `n,a=user,` – the authorization identity, then ^A and the key-value pairs.
        let (gs2, rest) = header.split_once(',')?;
        user = gs2.strip_prefix("a=").map(|name| name.replace("=2C", ",").replace("=3D", "="));
        fields = rest.split('\x01');
    }
    for field in fields {
        if let Some(name) = field.strip_prefix("user=") {
            user = Some(name.to_owned());
        } else if let Some(value) = field.strip_prefix("auth=") {
            let (scheme, credential) = value.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") && !credential.trim().is_empty() {
                token = Some(credential.trim().to_owned());
            }
        }
    }
    Some((user.filter(|user| !user.is_empty()), token?))
}

/// A new app password, in groups of four: `abcd-efgh-…`.
fn generate() -> Result<String> {
    let letters = secret::code(ALPHABET, LENGTH)?;
    Ok(letters
        .as_bytes()
        .chunks(4)
        .map(|group| std::str::from_utf8(group).expect("ASCII"))
        .collect::<Vec<_>>()
        .join("-"))
}

/// Whether the account's own password may log a mail program in: it has no second factor and needs none.
pub(crate) async fn password_suffices(pool: &PgPool, account: Uuid) -> sqlx::Result<bool> {
    if !policies_of(pool, account).await?.get(names::LOGIN_METHODS).value.words().contains(kernoid::PASSWORD) {
        return Ok(false);
    }
    Ok(crate::mfa_status(pool, account).await?.is_some_and(|status| !status.required && !status.has_factor))
}

/// Whether programs may log in with app passwords of the account (KPR 0027, 5.3).
pub(crate) async fn app_passwords_allowed(pool: &PgPool, account: Uuid) -> sqlx::Result<bool> {
    Ok(policies_of(pool, account).await?.is(names::APP_PASSWORDS_ALLOWED))
}

/// What holds for an account, as one of its tenant.
async fn policies_of(pool: &PgPool, account: Uuid) -> sqlx::Result<Policies> {
    match sqlx::query_scalar!("SELECT tenant_id FROM accounts WHERE id = $1", account).fetch_optional(pool).await? {
        Some(tenant) => Policies::of_tenant(pool, tenant, None).await,
        None => Ok(Policies::default()),
    }
}

impl Identity {
    /// Makes an app password named `name` for `account`; returns its id and the password – shown this once.
    pub async fn add_app_password(&self, account: Uuid, name: &str, creator: &str) -> Result<(Uuid, String)> {
        self.make_app_password(account, name, None, creator).await
    }

    /// The same; made in the session `within`, only if that has not ended when it is stored: one that a new password ends
    /// leaves no app password behind that was on its way.
    async fn make_app_password(
        &self,
        account: Uuid,
        name: &str,
        within: Option<Uuid>,
        creator: &str,
    ) -> Result<(Uuid, String)> {
        let name = crate::valid_name(name)?;
        let (instance, tenant) = self.account_owner(account).await?;
        let policies = Policies::of_tenant(self.pool(), tenant, None).await?;
        if !policies.is(names::APP_PASSWORDS_ALLOWED) {
            return Err(refused_by(&policies, names::APP_PASSWORDS_ALLOWED, "app passwords are not allowed here"));
        }
        let secret = generate()?;
        let (id, hashed, stored_name) = (Uuid::now_v7(), hash(&secret), name.clone());
        let store = inline(move |connection, events| {
            let (hashed, name) = (hashed.clone(), stored_name.clone());
            Box::pin(async move {
                project(connection, events).await?;
                if let Some(session) = within {
                    let open = sqlx::query_scalar!(
                        "SELECT id FROM sessions WHERE id = $1 AND terminated_at IS NULL FOR SHARE",
                        session,
                    );
                    if open.fetch_optional(&mut *connection).await?.is_none() {
                        return Err(Error::Refused(Box::new(IdentityError::InvalidSession)));
                    }
                }
                sqlx::query!(
                    "INSERT INTO account_app_passwords (id, account_id, name, hash) VALUES ($1, $2, $3, $4)",
                    id,
                    account,
                    name,
                    hashed,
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
                &account.to_string(),
                creator,
                |state: &Account| {
                    crate::account::existing(state)?;
                    crate::account::with_login(state)?;
                    if state.app_passwords.len() >= MAX_APP_PASSWORDS {
                        return Err(IdentityError::Refused(format!(
                            "an account has at most {MAX_APP_PASSWORDS} app passwords"
                        )));
                    }
                    Ok(vec![AccountEvent::AppPasswordAdded { id, name: name.clone() }])
                },
                store,
            )
            .await?;
        Ok((id, secret))
    }

    pub async fn remove_app_password(&self, account: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            if !state.app_passwords.contains(&id) {
                return Err(IdentityError::NotFound("the app password"));
            }
            Ok(vec![AccountEvent::AppPasswordRemoved { id }])
        })
        .await
    }

    /// Removes all of them.
    pub async fn remove_app_passwords(&self, account: Uuid, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| Ok(state.no_app_passwords().collect()))
            .await
    }

    pub async fn admin_app_passwords(&self, admin: &Admin, account: Uuid) -> Result<Vec<AppPasswordInfo>> {
        self.managed_account(admin, account).await?;
        self.app_passwords(account).await
    }

    /// Removes one, as [`admin_end_app_login`](Self::admin_end_app_login) ends an app's login.
    pub async fn admin_remove_app_password(&self, admin: &Admin, account: Uuid, id: Uuid) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.remove_app_password(account, id, &admin.creator()).await
    }

    pub async fn admin_remove_app_passwords(&self, admin: &Admin, account: Uuid) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.remove_app_passwords(account, &admin.creator()).await
    }

    pub async fn app_passwords(&self, account: Uuid) -> Result<Vec<AppPasswordInfo>> {
        sqlx::query!(
            "SELECT id, name, created_at, last_used_at FROM account_app_passwords WHERE account_id = $1 ORDER BY created_at",
            account,
        )
        .fetch_all(self.pool())
        .await.map_err(IdentityError::from)
        .map(|rows| {
            rows.into_iter()
                .map(|row| AppPasswordInfo {
                    id: row.id,
                    name: row.name,
                    created_at: row.created_at.to_jiff(),
                    last_used_at: row.last_used_at.map(|t| t.to_jiff()),
                })
                .collect()
        })
    }

    /// An app password for the session's own account (needs a recent login, and a second factor if the
    /// account has one or its tenant requires one – an app password outlives the session).
    pub async fn add_own_app_password(&self, instance: Uuid, token: &str, name: &str) -> Result<(Uuid, String)> {
        self.data_session(instance, token).await?;
        let session = self.factor_session(instance, token).await?;
        let account = session.account.id;
        self.make_app_password(account, name, Some(session.id), &format!("account:{account}")).await
    }

    pub async fn own_app_passwords(&self, instance: Uuid, token: &str) -> Result<Vec<AppPasswordInfo>> {
        let session = self.own_session(instance, token).await?;
        self.app_passwords(session.account.id).await
    }

    pub async fn remove_own_app_password(&self, instance: Uuid, token: &str, id: Uuid) -> Result<()> {
        let session = self.own_session(instance, token).await?;
        let account = session.account.id;
        self.remove_app_password(account, id, &format!("account:{account}")).await
    }

    /// A login of a mail program (submission, IMAP, POP3): a native address of an account with the
    /// service `mail` (KPR 0003, 4) and an app password – or the account's own password, if it needs no second
    /// factor. Failed attempts count like failed logins; every failure is the same `InvalidCredentials`.
    pub async fn mail_login(&self, login: &str, secret: &str, client: Option<IpAddr>) -> Result<AccountInfo> {
        Ok(self.log_mail_in(login, secret, client).await?.0)
    }

    /// The same, with what the program is logged in with from then on.
    pub async fn log_mail_in(
        &self,
        login: &str,
        secret: &str,
        client: Option<IpAddr>,
    ) -> Result<(AccountInfo, LoggedIn)> {
        self.log_program_in(login, secret, client, &[Service::Mail], None).await
    }

    /// A login of a program like [`Identity::mail_login`], for an account with any of `services` – JMAP takes
    /// accounts with mail or files (KPR 0005, 8); no services: any account (an LDAP bind). With the `instance` a request reached (HTTP: JMAP, WebDAV, DAV),
    /// the login name is found as at the login page – an address, or a username or contact address where the tenant
    /// allows them (KPR 0003, 2); without one (IMAP, POP3, SMTP), only an address finds the account: usernames and
    /// contact addresses are unique per instance only.
    pub async fn program_login(
        &self,
        login: &str,
        secret: &str,
        client: Option<IpAddr>,
        services: &[Service],
        instance: Option<Uuid>,
    ) -> Result<AccountInfo> {
        Ok(self.log_program_in(login, secret, client, services, instance).await?.0)
    }

    /// The same, with what the program is logged in with from then on.
    pub async fn log_program_in(
        &self,
        login: &str,
        secret: &str,
        client: Option<IpAddr>,
        services: &[Service],
        instance: Option<Uuid>,
    ) -> Result<(AccountInfo, LoggedIn)> {
        // Counted before anything is looked up, under the name as given: whether there is such an account must show in
        // neither the answer nor the count. Without an instance, it is the one the address's domain belongs to; an
        // address of no domain here counts for the whole installation.
        let address = Address::parse(login).ok();
        let counted = match (instance, &address) {
            (Some(instance), _) => instance,
            (None, Some(address)) => {
                self.tenant_by_domain(&address.domain()).await?.map_or(Uuid::nil(), |holder| holder.instance)
            }
            (None, None) => Uuid::nil(),
        };
        let mut keys = vec![(name_key(login), FAILURES_PER_NAME)];
        if let Some(client) = client {
            keys.push((address_key(client), FAILURES_PER_ADDRESS));
        }
        let wrong = |error: &IdentityError| matches!(error, IdentityError::InvalidCredentials);
        let (account, with) = self
            .attempt(counted, &keys, wrong, async {
                let account = match (instance, &address) {
                    (Some(instance), _) => self.find_login(instance, login).await?,
                    (None, Some(address)) => self.account_of_address(address).await?,
                    (None, None) => None,
                };
                self.check_program(account, secret, services).await
            })
            .await?;
        if !account.active || !self.tenant_active(account.tenant).await? {
            return Err(IdentityError::AccountDeactivated);
        }
        Ok((account, with))
    }

    async fn account_of_address(&self, address: &Address) -> Result<Option<Uuid>> {
        Ok(sqlx::query_scalar!(
            r#"SELECT account_id AS "account_id!" FROM addresses WHERE address = $1 AND account_id IS NOT NULL"#,
            address.as_str()
        )
        .fetch_optional(self.pool())
        .await?)
    }

    /// Checks a program's secret for the account found, if one was: an app password, or the account's own password
    /// where that suffices. Every refusal takes as long as one wrong password.
    async fn check_program(
        &self,
        account: Option<Uuid>,
        secret: &str,
        services: &[Service],
    ) -> Result<(AccountInfo, LoggedIn)> {
        let services: Vec<String> = services.iter().map(|service| service.as_str().to_owned()).collect();
        let account = match account {
            Some(account) => {
                sqlx::query_scalar!(
                    r#"SELECT a.id
                   FROM accounts a JOIN tenants t ON t.id = a.tenant_id
                   WHERE a.id = $1
                     AND (cardinality($2::text[]) = 0
                          OR EXISTS (SELECT 1 FROM account_services s
                                     WHERE s.account_id = a.id AND s.service = ANY($2) AND s.state = 'on'
                                       AND s.service <> ALL(t.services_off)))"#,
                    account,
                    &services,
                )
                .fetch_optional(self.pool())
                .await?
            }
            None => None,
        };
        if let Some(account) = account
            && app_passwords_allowed(self.pool(), account).await?
        {
            let app_password = sqlx::query_scalar!(
                "UPDATE account_app_passwords SET last_used_at = now() WHERE account_id = $1 AND hash = $2 RETURNING id",
                account,
                hash(secret),
            )
            .fetch_optional(self.pool())
            .await?;
            if let Some(id) = app_password {
                return Ok((self.account_info(account).await?, LoggedIn::AppPassword(id)));
            }
        }
        // The password of an account that has to use an app password is not even looked at.
        let own = match account {
            Some(account) if password_suffices(self.pool(), account).await? => Some(account),
            _ => None,
        };
        let (account, set) = self.check_password(own, secret).await?;
        Ok((account, LoggedIn::Password(set)))
    }

    /// An app's login to the account's data (JMAP, CalDAV, CardDAV, WebDAV) with an OpenID Connect access token of
    /// kernoid: valid, of an active application and an active account of an active tenant, with the scope
    /// [`DATA_SCOPE`], its session – if it has one – not ended. Which services the account has is the caller's to
    /// check. The second factor was asked for when the token was issued.
    pub async fn data_token_login(&self, token: &str) -> Result<AccountInfo> {
        let login = self.app_token_login(token).await?;
        if login.tasks_only { Err(IdentityError::InvalidCredentials) } else { Ok(login.account) }
    }

    /// The same for an access token that reaches all of the account's data or only its tasks. Whoever takes it has to
    /// look at [`AppLogin::tasks_only`]; everything but JMAP uses [`Identity::data_token_login`].
    pub async fn app_token_login(&self, token: &str) -> Result<AppLogin> {
        let hash = secret::lookup_hash(token).to_vec();
        let row = sqlx::query!(
            r#"SELECT k.account_id, k.auth_request_id, k.session_id, p.project_id AS "project?", $2 = ANY(k.scopes) AS "data!"
               FROM access_tokens k
               JOIN applications p ON p.id = k.application_id
               JOIN accounts a ON a.id = k.account_id
               JOIN tenants t ON t.id = a.tenant_id
               LEFT JOIN live_sessions s ON s.id = k.session_id
               WHERE k.token_hash = $1 AND k.expires_at > now() AND k.scopes && ARRAY[$2, $3]
                 AND p.active AND a.active AND t.active
                 AND (k.session_id IS NULL OR s.ends_at > now())"#,
            &hash,
            DATA_SCOPE,
            TASKS_SCOPE,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidCredentials)?;
        crate::recognised::mark();
        if let Some(session) = row.session_id {
            self.note_session_use(session).await?;
        }
        Ok(AppLogin {
            account: self.account_info(row.account_id).await?,
            tasks_only: !row.data,
            project: row.project,
            with: LoggedIn::Token { hash, family: row.auth_request_id },
        })
    }

    /// A mail program's login with an OpenID Connect access token of kernoid (`OAUTHBEARER`, `XOAUTH2`): valid, of
    /// an active application and an active account with mail, with the scope [`MAIL_SCOPE`] – and, if the program
    /// names a user, that user's address. The token is too long to guess: there is no counting of failures.
    pub async fn token_login(&self, token: &str, user: Option<&str>) -> Result<AccountInfo> {
        Ok(self.log_token_in(token, user).await?.0)
    }

    /// The same, with what the program is logged in with from then on.
    pub async fn log_token_in(&self, token: &str, user: Option<&str>) -> Result<(AccountInfo, LoggedIn)> {
        let hash = secret::lookup_hash(token).to_vec();
        let row = sqlx::query!(
            r#"SELECT k.account_id, k.auth_request_id
               FROM access_tokens k
               JOIN applications p ON p.id = k.application_id
               JOIN accounts a ON a.id = k.account_id
               JOIN tenants t ON t.id = a.tenant_id
               LEFT JOIN live_sessions s ON s.id = k.session_id
               WHERE k.token_hash = $1 AND k.expires_at > now() AND $2 = ANY(k.scopes)
                 AND p.active AND a.active AND t.active
                 AND (k.session_id IS NULL OR s.ends_at > now())
                 AND EXISTS (SELECT 1 FROM account_services v
                             WHERE v.account_id = a.id AND v.service = 'mail' AND v.state = 'on')
                 AND NOT 'mail' = ANY(t.services_off)"#,
            &hash,
            MAIL_SCOPE,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidCredentials)?;
        if let Some(user) = user {
            let named = match Address::parse(user) {
                Ok(address) => {
                    sqlx::query_scalar!(
                        r#"SELECT account_id AS "account_id!" FROM addresses WHERE address = $1"#,
                        address.as_str()
                    )
                    .fetch_optional(self.pool())
                    .await?
                }
                Err(_) => None,
            };
            if named != Some(row.account_id) {
                return Err(IdentityError::InvalidCredentials);
            }
        }
        let with = LoggedIn::Token { hash, family: row.auth_request_id };
        Ok((self.account_info(row.account_id).await?, with))
    }

    async fn account_info(&self, account: Uuid) -> Result<AccountInfo> {
        let row = sqlx::query!(
            r#"SELECT t.instance_id, a.tenant_id, a.id, a.display_name, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!", a.primary_address IS NOT NULL AS "native!", a.active, a.kind
             FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1"#,
            account,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(AccountInfo {
            instance: row.instance_id,
            tenant: row.tenant_id,
            id: row.id,
            display_name: row.display_name,
            address: row.primary_address,
            native: row.native,
            active: row.active,
            shared: row.kind == "shared",
            drive: row.kind == "drive",
            service: row.kind == "service",
            removed: false,
        })
    }

    async fn tenant_active(&self, tenant: Uuid) -> Result<bool> {
        sqlx::query_scalar!("SELECT active FROM tenants WHERE id = $1", tenant)
            .fetch_one(self.pool())
            .await
            .map_err(IdentityError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_passwords_are_random_and_typed_loosely() {
        let secret = generate().unwrap();
        assert_eq!(secret.len(), LENGTH + LENGTH / 4 - 1);
        assert_ne!(secret, generate().unwrap());
        assert_eq!(hash(&secret), hash(&secret.to_uppercase().replace('-', " ")));
    }

    /// The hash that is stored, pinned: SHA-256 of the letters in lower case, without dashes and spaces.
    #[test]
    fn app_password_hashes_stay_the_same() {
        assert_eq!(
            kernoid_codec::base64::hex::encode(hash("ABCD-efgh ijkl-MNOP")),
            "f39dac6cbaba535e2c207cd0cd8f154974223c848f727f98b3564cea569b41cf"
        );
    }

    #[test]
    fn bearer_tokens_from_oauthbearer_and_xoauth2() {
        let oauthbearer =
            b"n,a=alice@firma.example,\x01host=mail.firma.example\x01port=993\x01auth=Bearer kt1.abc\x01\x01";
        assert_eq!(sasl_bearer(oauthbearer), Some((Some("alice@firma.example".into()), "kt1.abc".into())));
        assert_eq!(sasl_bearer(b"n,,\x01auth=Bearer kt1.abc\x01\x01"), Some((None, "kt1.abc".into())));
        let xoauth2 = b"user=alice@firma.example\x01auth=Bearer kt1.abc\x01\x01";
        assert_eq!(sasl_bearer(xoauth2), Some((Some("alice@firma.example".into()), "kt1.abc".into())));
        assert_eq!(sasl_bearer(b"n,,\x01auth=Basic abc\x01\x01"), None);
        assert_eq!(sasl_bearer(b"\x00alice\x00password"), None);
    }
}
