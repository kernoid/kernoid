// SPDX-License-Identifier: AGPL-3.0-or-later
//! A new password without the old one (KPR 0003, 14): the account's confirmed contact address receives a link that is
//! good once and for half an hour. Off until the tenant switches it on (`tenant.login_policy_set`), because from then on
//! whoever reads that mailbox can set the password.
//!
//! - Asking tells nothing: whatever the name, the answer is the same and comes before anything is looked up; the
//!   caller runs [`Identity::start_reset`] after answering.
//! - The link sets a password and logs nobody in: a second factor is still asked for at the next login, and none can be
//!   removed this way. Every session of the account ends.
//! - Only accounts of people that have a password already get one: a reset adds no new way in.
//! - Links end with any change of the password or the contact address and when the account is deactivated.

use std::net::IpAddr;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_crypt::secret;
use kernoid_store::events::{Error, InlineFuture, inline};
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent, project, with_login},
    session::{address_key, name_key},
};

/// How long a link is good for.
pub const LIFETIME: SignedDuration = SignedDuration::from_mins(30);
/// Requests from one client address within the failure window (KPR 0003, 11).
const PER_ADDRESS: i32 = 10;
/// Links sent for one name within the failure window; more are asked for in vain.
const PER_NAME: i32 = 3;
/// Who the events name.
pub const CREATOR: &str = "password_reset";

const PREFIX: &str = "kpr1.";

/// A link to send; the token is stored only as its hash.
#[derive(Clone, PartialEq, Eq)]
pub struct Reset {
    pub account: Uuid,
    pub tenant: Uuid,
    pub email: String,
    pub token: String,
    /// The language to write in.
    pub language: String,
}

impl std::fmt::Debug for Reset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reset").field("account", &self.account).finish_non_exhaustive()
    }
}

impl Identity {
    /// Whether some tenant of the instance offers this – all the login UI may know before it knows who asks.
    pub async fn reset_offered(&self, instance: Uuid) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM tenants WHERE instance_id = $1 AND active AND password_reset) AS "offered!""#,
            instance,
        )
        .fetch_one(self.pool())
        .await?)
    }

    /// Counts a request from `client`; refuses when there were too many. Independent of the name asked for.
    pub async fn count_reset(&self, instance: Uuid, client: Option<IpAddr>) -> Result<()> {
        let Some(address) = client else { return Ok(()) };
        let key = format!("reset:{}", address_key(address));
        self.refuse_if_throttled(instance, &key, PER_ADDRESS).await?;
        self.count_failure(instance, &key).await
    }

    /// The link for the account `login` names, if it may have one. The caller has answered the request already and
    /// tells nobody the result.
    pub async fn start_reset(&self, instance: Uuid, login: &str) -> Result<Option<Reset>> {
        let Some(account) = self.find_login(instance, login).await? else { return Ok(None) };
        let row = sqlx::query!(
            r#"SELECT a.tenant_id, a.email AS "email!"
               FROM accounts a JOIN tenants t ON t.id = a.tenant_id
               JOIN account_passwords p ON p.account_id = a.id
               WHERE a.id = $1 AND a.kind = 'person' AND a.active AND a.email_verified AND a.email IS NOT NULL
                 AND t.active AND t.password_reset"#,
            account,
        )
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else { return Ok(None) };
        // For the account, whichever of its names was used.
        let key = format!("reset:{}", name_key(&account.to_string()));
        match self.refuse_if_throttled(instance, &key, PER_NAME).await {
            Err(IdentityError::TooManyAttempts { .. }) => return Ok(None),
            other => other?,
        }
        self.count_failure(instance, &key).await?;
        let token = format!("{PREFIX}{}", secret::token()?);
        sqlx::query!(
            "INSERT INTO password_resets (token_hash, account_id, expires_at) VALUES ($1, $2, $3)",
            &secret::lookup_hash(&token)[..],
            account,
            (Timestamp::now() + LIFETIME).to_sqlx(),
        )
        .execute(self.pool())
        .await?;
        let (_, language) = self.account_language(account).await?;
        Ok(Some(Reset { account, tenant: row.tenant_id, email: row.email, token, language }))
    }

    /// Sets the password with a link's token, which is used up, and ends the account's sessions. Returns the account.
    /// A password that is refused leaves the link good.
    pub async fn finish_reset(
        &self,
        instance: Uuid,
        token: &str,
        password: &str,
        client: Option<IpAddr>,
    ) -> Result<Uuid> {
        let key = client.map(|address| format!("reset-token:{}", address_key(address)));
        if let Some(key) = &key {
            self.refuse_if_throttled(instance, key, PER_ADDRESS).await?;
        }
        let token = secret::lookup_hash(token).to_vec();
        let found = sqlx::query!(
            "SELECT r.account_id, a.tenant_id FROM password_resets r
             JOIN accounts a ON a.id = r.account_id JOIN tenants t ON t.id = a.tenant_id
             WHERE r.token_hash = $1 AND r.expires_at > now() AND t.instance_id = $2
               AND t.active AND t.password_reset AND a.active",
            token,
            instance,
        )
        .fetch_optional(self.pool())
        .await?;
        let Some(found) = found else {
            if let Some(key) = &key {
                self.count_failure(instance, key).await?;
            }
            return Err(IdentityError::InvalidCode);
        };
        let account = found.account_id;
        let password = password.to_owned();
        let hash = crate::account::blocking(move || crate::password::hash(&password)).await?;
        let store = inline(move |connection, events| {
            let (hash, token) = (hash.clone(), token.clone());
            Box::pin(async move {
                // Used up here: of two requests with the same link, one finds it.
                let used =
                    sqlx::query!("DELETE FROM password_resets WHERE token_hash = $1 AND expires_at > now()", token)
                        .execute(&mut *connection)
                        .await?
                        .rows_affected();
                if used == 0 {
                    return Err(Error::Refused(Box::new(IdentityError::InvalidCode)));
                }
                project(connection, events).await?;
                sqlx::query!(
                    "UPDATE account_passwords SET hash = $2, changed_at = now() WHERE account_id = $1",
                    account,
                    hash,
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                found.tenant_id,
                &account.to_string(),
                CREATOR,
                |state: &Account| {
                    with_login(state)?;
                    if !state.exists || !state.active || !state.has_password {
                        return Err(IdentityError::InvalidCode);
                    }
                    Ok(vec![AccountEvent::PasswordChanged])
                },
                store,
            )
            .await
            .map_err(|error| crate::account::address_error(error, None))?;
        self.terminate_account_sessions(account, CREATOR).await?;
        Ok(account)
    }
}
