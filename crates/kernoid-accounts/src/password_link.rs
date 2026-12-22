// SPDX-License-Identifier: AGPL-3.0-or-later
//! One-time links to set a password (KPR 0001, 3.1): the operator makes one for an account – the first administrator's
//! comes from [`bootstrap`](crate::bootstrap) –, and whoever opens it within 24 hours chooses the account's password.
//! An account has at most one; a new one, and any new password, ends it. A second factor stays as it is.

use std::net::IpAddr;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_store::events::{Error, Event, InlineFuture, inline};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent, AccountInfo, address_error, project, with_login},
    password,
    session::address_key,
    token::{self, Token},
};

/// The prefix of a link's token, so that a leaked one is recognised.
pub const LINK_PREFIX: &str = "kpl1.";
/// How long a link is good for.
pub const LIFETIME: SignedDuration = SignedDuration::from_hours(24);
/// Wrong tokens from one client address within the failure window (KPR 0001, 7.1).
const PER_ADDRESS: i32 = 10;
/// Who the event of a password set through a link names.
pub const CREATOR: &str = "password-link";

/// A link just made; the token is shown once.
#[derive(Debug, Clone)]
pub struct PasswordLink {
    pub token: Token,
    pub expires_at: Timestamp,
}

impl PasswordLink {
    /// A new one – with `token`, if it was made beforehand.
    pub(crate) fn new(token: Option<Token>) -> Result<Self> {
        let token = token.map_or_else(|| Token::generate(LINK_PREFIX), Ok)?;
        Ok(Self { token, expires_at: Timestamp::now() + LIFETIME })
    }

    pub(crate) fn event(&self) -> AccountEvent {
        AccountEvent::PasswordLinkMade { expires_at: self.expires_at }
    }

    /// Where the link leads, given where logins happen (`Oidc::login_url`). The token is in the fragment, which
    /// browsers send to no server and no log.
    pub fn url(&self, login_url: &str) -> String {
        format!("{login_url}/password#{}", self.token.expose())
    }
}

/// Keeps a link's hash in the transaction of its event, in place of an earlier link.
pub(crate) async fn store(
    connection: &mut PgConnection,
    account: Uuid,
    hash: &[u8],
    expires_at: Timestamp,
) -> std::result::Result<(), Error> {
    remove(connection, account).await?;
    sqlx::query!(
        "INSERT INTO password_links (account_id, token_hash, expires_at) VALUES ($1, $2, $3)",
        account,
        hash,
        expires_at.to_sqlx(),
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

pub(crate) async fn remove(connection: &mut PgConnection, account: Uuid) -> std::result::Result<(), Error> {
    sqlx::query!("DELETE FROM password_links WHERE account_id = $1", account).execute(&mut *connection).await?;
    Ok(())
}

fn store_error(error: sqlx::Error) -> IdentityError {
    IdentityError::Store(error.into())
}

impl Identity {
    /// Makes a link for `account`, in place of an earlier one.
    pub async fn make_password_link(&self, account: Uuid, creator: &str) -> Result<PasswordLink> {
        let link = PasswordLink::new(None)?;
        let (instance, tenant) = self.account_owner(account).await?;
        let (hash, expires_at) = (link.token.hash(), link.expires_at);
        let keep = inline(move |connection: &mut PgConnection, events: &[Event]| {
            let hash = hash.clone();
            Box::pin(async move {
                project(connection, events).await?;
                store(connection, account, &hash, expires_at).await
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| {
                    if !state.exists {
                        return Err(IdentityError::NotFound("the account"));
                    }
                    with_login(state)?;
                    if !state.active {
                        return Err(IdentityError::Refused("the account is deactivated".into()));
                    }
                    Ok(vec![link.event()])
                },
                keep,
            )
            .await
            .map_err(|error| address_error(error, None))?;
        Ok(link)
    }

    /// Sets the password of the account whose link `token` belongs to, ends the link and every session of the
    /// account, and returns the account. A token that is wrong, used, too old or of a deactivated account is the one
    /// [`IdentityError::InvalidCode`].
    pub async fn set_password_by_link(
        &self,
        instance: Uuid,
        token: &str,
        new: &str,
        client: Option<IpAddr>,
    ) -> Result<AccountInfo> {
        let key = client.map(|address| format!("password-link:{}", address_key(address)));
        if let Some(key) = &key {
            self.refuse_if_throttled(instance, key, PER_ADDRESS).await?;
        }
        // The hash of 256 random bits: looking it up tells nothing by timing. Before the costly password hash.
        let hash = token::hash(token.trim());
        let account = sqlx::query_scalar!(
            "SELECT l.account_id FROM password_links l
             JOIN accounts a ON a.id = l.account_id JOIN tenants t ON t.id = a.tenant_id
             WHERE l.token_hash = $1 AND l.expires_at > now() AND a.active AND t.active AND t.instance_id = $2",
            hash,
            instance,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(store_error)?;
        let Some(account) = account else {
            if let Some(key) = &key {
                self.count_failure(instance, key).await?;
            }
            return Err(IdentityError::InvalidCode);
        };
        let new = zeroize::Zeroizing::new(new.to_owned());
        let password = tokio::task::spawn_blocking(move || password::hash(&new))
            .await
            .map_err(|_| IdentityError::Refused("cannot hash the password".into()))??;
        self.store_password(account, password, Some(hash), CREATOR).await?;
        self.terminate_account_sessions(account, CREATOR).await?;
        self.account(account).await
    }

    /// Removes links whose time ran out.
    pub async fn prune_password_links(&self) -> Result<u64> {
        Ok(sqlx::query!("DELETE FROM password_links WHERE expires_at <= now()")
            .execute(self.pool())
            .await
            .map_err(store_error)?
            .rows_affected())
    }
}
