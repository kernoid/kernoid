// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logins of applications – kernoid's own apps and registered ones – that keep a refresh token (KPR 0023, 1): what the
//! person and their administrators see of them, and how they end. All tokens of one login are a family, named by its
//! auth request; ending the login removes them, and a code or a device's request that would still become tokens.
//!
//! kernoid-passport issues the tokens. It takes the auth request's lock first ([`lock`]), as is done here, so that a
//! token being issued while its login ends does not outlive it.

use std::collections::BTreeMap;

use jiff::Timestamp;
use kernoid_store::events::{AggregateId, Error, EventStore, Expected, aggregate::Aggregate};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent},
    role::Admin,
};

/// A login of an application whose refresh token is still good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLogin {
    pub id: Uuid,
    pub account: Uuid,
    pub application: Uuid,
    pub application_name: String,
    pub scopes: Vec<String>,
    /// What it was made with: the browser, or the device that asked with a code – as either calls itself.
    pub user_agent: Option<String>,
    pub created_at: Timestamp,
    /// When its tokens were last renewed; an access token is good for an hour without.
    pub last_used_at: Timestamp,
    /// When it ends unless it is used before.
    pub expires_at: Timestamp,
}

/// Which logins: all that match what is given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppLogins {
    pub instance: Option<Uuid>,
    pub tenant: Option<Uuid>,
    pub account: Option<Uuid>,
    pub application: Option<Uuid>,
    pub login: Option<Uuid>,
}

impl AppLogins {
    pub fn of(account: Uuid) -> Self {
        Self { account: Some(account), ..Self::default() }
    }
}

/// How many logins of how many accounts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ended {
    pub logins: u64,
    pub accounts: u64,
}

/// Takes the lock of a login, before anything of it is read to be changed; `false` if it is gone.
pub async fn lock(connection: &mut PgConnection, family: &str) -> std::result::Result<bool, sqlx::Error> {
    let found = sqlx::query_scalar!("SELECT id FROM auth_requests WHERE id = $1 FOR UPDATE", family)
        .fetch_optional(connection)
        .await?;
    Ok(found.is_some())
}

/// The logins that are still good, newest first.
async fn alive(connection: &mut PgConnection, which: AppLogins) -> std::result::Result<Vec<AppLogin>, sqlx::Error> {
    let rows = sqlx::query!(
        r#"SELECT r.login_id, k.account_id, r.application_id, p.name, k.scopes, r.user_agent, r.created_at,
                  k.created_at AS last_used_at, k.expires_at
           FROM refresh_tokens k
           JOIN auth_requests r ON r.id = k.family
           JOIN applications p ON p.id = r.application_id
           JOIN accounts a ON a.id = k.account_id
           LEFT JOIN live_sessions s ON s.id = k.session_id
           WHERE k.used_at IS NULL AND k.expires_at > now()
             AND (k.offline OR s.ends_at > now())
             AND ($1::uuid IS NULL OR k.instance_id = $1)
             AND ($2::uuid IS NULL OR a.tenant_id = $2)
             AND ($3::uuid IS NULL OR k.account_id = $3)
             AND ($4::uuid IS NULL OR r.application_id = $4)
             AND ($5::uuid IS NULL OR r.login_id = $5)
           ORDER BY r.created_at DESC, r.login_id DESC"#,
        which.instance,
        which.tenant,
        which.account,
        which.application,
        which.login,
    )
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| AppLogin {
            id: row.login_id,
            account: row.account_id,
            application: row.application_id,
            application_name: crate::text::shown(&row.name),
            scopes: row.scopes,
            user_agent: row.user_agent,
            created_at: row.created_at.to_jiff(),
            last_used_at: row.last_used_at.to_jiff(),
            expires_at: row.expires_at.to_jiff(),
        })
        .collect())
}

/// Removes the tokens of an account's logins – of one application, of one login, or all – and what would become tokens;
/// returns how many logins were still good, by application.
pub async fn remove_tokens(
    connection: &mut PgConnection,
    account: Uuid,
    application: Option<Uuid>,
    login: Option<Uuid>,
) -> std::result::Result<BTreeMap<Uuid, u32>, sqlx::Error> {
    if login.is_none() {
        // A device the person said yes to that has not fetched its tokens yet. First of all: one that is fetching them
        // holds its request, and has them once this has waited for it – to be found below.
        sqlx::query!(
            "UPDATE auth_requests SET denied_at = now(), user_code = NULL
             WHERE device_code_hash IS NOT NULL AND device_used_at IS NULL AND denied_at IS NULL
               AND ($2::uuid IS NULL OR application_id = $2)
               AND session_id IN (SELECT id FROM sessions WHERE account_id = $1)",
            account,
            application,
        )
        .execute(&mut *connection)
        .await?;
    }
    // Then the logins' locks, in one order: a token on its way is there once they are held.
    let families = sqlx::query_scalar!(
        "SELECT id FROM auth_requests
         WHERE ($2::uuid IS NULL OR application_id = $2) AND ($3::uuid IS NULL OR login_id = $3)
           AND id IN (SELECT family FROM refresh_tokens WHERE account_id = $1
                      UNION SELECT auth_request_id FROM access_tokens WHERE account_id = $1
                      UNION SELECT auth_request_id FROM authorization_codes WHERE account_id = $1)
         ORDER BY id FOR UPDATE",
        account,
        application,
        login,
    )
    .fetch_all(&mut *connection)
    .await?;
    let mut ended = BTreeMap::new();
    for login in alive(connection, AppLogins { application, login, ..AppLogins::of(account) }).await? {
        *ended.entry(login.application).or_default() += 1;
    }
    sqlx::query!("DELETE FROM refresh_tokens WHERE family = ANY($1)", &families).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM access_tokens WHERE auth_request_id = ANY($1)", &families)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM authorization_codes WHERE auth_request_id = ANY($1)", &families)
        .execute(&mut *connection)
        .await?;
    // What is open with one of the tokens hears that it is gone.
    if !families.is_empty() {
        kernoid_store::feed::publish(connection, account).await?;
    }
    Ok(ended)
}

/// Ends an account's logins in the transaction of the change they must not outlive, and records it with the account.
pub(crate) async fn end(
    store: &EventStore,
    connection: &mut PgConnection,
    (instance, tenant): (Uuid, Uuid),
    which: AppLogins,
    account: Uuid,
    creator: &str,
) -> std::result::Result<u64, Error> {
    // The events' lock before the rows', as with sessions.
    let id = account.to_string();
    kernoid_store::events::lock(&mut *connection, &AggregateId::new(instance, Account::TYPE, id.clone())).await?;
    let ended = remove_tokens(&mut *connection, account, which.application, which.login).await?;
    let events: Vec<_> = ended
        .iter()
        .map(|(application, count)| AccountEvent::AppLoginsEnded { application: *application, count: *count })
        .collect();
    if !events.is_empty() {
        store.append_on::<Account>(connection, (instance, tenant), &id, creator, Expected::Any, &events).await?;
    }
    Ok(ended.values().map(|count| u64::from(*count)).sum())
}

impl Identity {
    /// The account's logins of applications that are still good, newest first.
    pub async fn app_logins(&self, account: Uuid) -> Result<Vec<AppLogin>> {
        self.find_app_logins(AppLogins::of(account)).await
    }

    /// Those of many accounts – of a tenant, of an application.
    pub async fn find_app_logins(&self, which: AppLogins) -> Result<Vec<AppLogin>> {
        let mut connection = self.pool().acquire().await?;
        Ok(alive(&mut connection, which).await?)
    }

    /// Ends one login of the account: its tokens are gone at once. One that has ended is unknown.
    pub async fn end_app_login(&self, account: Uuid, login: Uuid, creator: &str) -> Result<()> {
        let which = AppLogins { login: Some(login), ..AppLogins::of(account) };
        match self.end_account_app_logins(account, which, creator).await? {
            0 => Err(IdentityError::NotFound("the app's login")),
            _ => Ok(()),
        }
    }

    /// Ends all of the account's logins of applications; its sessions stay.
    pub async fn end_app_logins(&self, account: Uuid, creator: &str) -> Result<()> {
        self.end_account_app_logins(account, AppLogins::of(account), creator).await.map(drop)
    }

    async fn end_account_app_logins(&self, account: Uuid, which: AppLogins, creator: &str) -> Result<u64> {
        let owner = self.account_owner(account).await?;
        let mut tx = self.pool().begin().await?;
        // Appending in a transaction of one's own runs no guard: what must hold for an administrator is checked here.
        let guard = self.events.guard();
        if let Some(guard) = &guard {
            guard.before(&mut tx).await?;
        }
        let ended = end(&self.events, &mut tx, owner, which, account, creator).await?;
        if let Some(guard) = &guard {
            guard.after(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(ended)
    }

    /// Ends the logins of an application in an instance, or in one of its tenants – one account after the other, each in
    /// its own transaction: what an operator does after an application gave tokens to somebody else. Done again, it goes
    /// on where it stopped.
    pub async fn end_logins_of_application(
        &self,
        instance: Uuid,
        tenant: Option<Uuid>,
        application: Uuid,
        creator: &str,
    ) -> Result<Ended> {
        // Every account with a token or a code of it, also where no login is good any more.
        let accounts = sqlx::query_scalar!(
            r#"SELECT a.id FROM accounts a JOIN tenants t ON t.id = a.tenant_id
               WHERE t.instance_id = $1 AND ($2::uuid IS NULL OR t.id = $2) AND a.id IN (
                   SELECT account_id FROM refresh_tokens WHERE application_id = $3
                   UNION SELECT account_id FROM access_tokens WHERE application_id = $3
                   UNION SELECT c.account_id FROM authorization_codes c JOIN auth_requests r ON r.id = c.auth_request_id
                         WHERE r.application_id = $3
                   UNION SELECT s.account_id FROM sessions s JOIN auth_requests r ON r.session_id = s.id
                         WHERE r.application_id = $3 AND r.device_code_hash IS NOT NULL AND r.device_used_at IS NULL)
               ORDER BY a.id"#,
            instance,
            tenant,
            application,
        )
        .fetch_all(self.pool())
        .await?;
        let mut ended = Ended::default();
        for account in accounts {
            let which = AppLogins { application: Some(application), ..AppLogins::of(account) };
            let logins = self.end_account_app_logins(account, which, creator).await?;
            ended.logins += logins;
            ended.accounts += u64::from(logins > 0);
        }
        Ok(ended)
    }

    /// The logins of applications of the token's own account.
    pub async fn own_app_logins(&self, instance: Uuid, token: &str) -> Result<Vec<AppLogin>> {
        let session = self.own_session(instance, token).await?;
        self.app_logins(session.account.id).await
    }

    pub async fn end_own_app_login(&self, instance: Uuid, token: &str, login: Uuid) -> Result<()> {
        let account = self.own_session(instance, token).await?.account.id;
        self.end_app_login(account, login, &format!("account:{account}")).await
    }

    pub async fn end_own_app_logins(&self, instance: Uuid, token: &str) -> Result<()> {
        let account = self.own_session(instance, token).await?.account.id;
        self.end_app_logins(account, &format!("account:{account}")).await
    }

    pub async fn admin_app_logins(&self, admin: &Admin, account: Uuid) -> Result<Vec<AppLogin>> {
        self.managed_account(admin, account).await?;
        self.app_logins(account).await
    }

    /// Ends one login, as [`admin_terminate_session`](Self::admin_terminate_session) ends a session.
    pub async fn admin_end_app_login(&self, admin: &Admin, account: Uuid, login: Uuid) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.end_app_login(account, login, &admin.creator()).await
    }

    pub async fn admin_end_app_logins(&self, admin: &Admin, account: Uuid) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        identity.end_app_logins(account, &admin.creator()).await
    }
}
