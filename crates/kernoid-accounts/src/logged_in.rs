// SPDX-License-Identifier: AGPL-3.0-or-later
//! What something that outlives a request – an event stream, a WebSocket, a mail program's connection (IMAP, POP3,
//! submission), a push subscription – is logged in with (KPR 0003, 11), and whether that still stands. Whoever ends a
//! login announces its account in the same transaction (`kernoid_store::feed`), so that these hear of it at once, or they
//! look before they do anything; one that runs out they find by looking again now and then.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoggedIn {
    /// A session.
    Session(Uuid),
    /// An access token, by its hash, and the family of tokens it is of: the login they all come from.
    Token {
        hash: Vec<u8>,
        family: Option<String>,
    },
    /// The login of an application, as long as it can be refreshed.
    Family(String),
    AppPassword(Uuid),
    /// The account's own password, set at this time.
    Password(Timestamp),
}

impl LoggedIn {
    /// The same for what is to last longer than one access token (RFC 8620, 7.2): the login the token is of.
    pub fn lasting(&self) -> Self {
        match self {
            Self::Token { family: Some(family), .. } => Self::Family(family.clone()),
            other => other.clone(),
        }
    }

    /// Whether `account` is still logged in with it: it was not ended, revoked or changed, did not run out, and is
    /// enough where a second factor is asked for. Whether the account is active is the caller's to check: one that is
    /// restricted for a while, or whose tenant is deactivated, keeps its logins that last.
    pub async fn stands(&self, pool: &PgPool, account: Uuid) -> sqlx::Result<bool> {
        let checks = match self {
            Self::Session(id) => sqlx::query!(
                r#"SELECT checks AS "checks!" FROM live_sessions
                     WHERE id = $1 AND account_id = $2 AND ends_at > now()"#,
                id,
                account,
            )
            .fetch_optional(pool)
            .await?
            .map(|row| (row.checks, false)),
            Self::Family(family) => sqlx::query!(
                "SELECT r.checks, p.mfa_required FROM refresh_tokens r
                     JOIN applications p ON p.id = r.application_id
                     LEFT JOIN live_sessions s ON s.id = r.session_id
                     WHERE r.family = $1 AND r.account_id = $2 AND r.used_at IS NULL AND r.expires_at > now()
                       AND p.active
                       AND (r.offline OR s.ends_at > now())
                     LIMIT 1",
                family,
                account,
            )
            .fetch_optional(pool)
            .await?
            .map(|row| (row.checks, row.mfa_required)),
            // The second factor was asked for when the token was given out.
            Self::Token { hash, .. } => {
                return sqlx::query_scalar!(
                    r#"SELECT EXISTS (
                           SELECT 1 FROM access_tokens k
                           JOIN applications p ON p.id = k.application_id
                           LEFT JOIN live_sessions s ON s.id = k.session_id
                           WHERE k.token_hash = $1 AND k.account_id = $2 AND k.expires_at > now()
                             AND p.active
                             AND (k.session_id IS NULL OR s.ends_at > now())
                       ) AS "stands!""#,
                    hash,
                    account,
                )
                .fetch_one(pool)
                .await;
            }
            Self::AppPassword(id) => {
                if !crate::app_password::app_passwords_allowed(pool, account).await? {
                    return Ok(false);
                }
                return sqlx::query_scalar!(
                    r#"SELECT EXISTS (
                           SELECT 1 FROM account_app_passwords WHERE id = $1 AND account_id = $2
                       ) AS "stands!""#,
                    id,
                    account,
                )
                .fetch_one(pool)
                .await;
            }
            Self::Password(set) => {
                let same = sqlx::query_scalar!(
                    r#"SELECT EXISTS (
                           SELECT 1 FROM account_passwords WHERE account_id = $1 AND changed_at = $2
                       ) AS "same!""#,
                    account,
                    set.to_sqlx(),
                )
                .fetch_one(pool)
                .await?;
                return Ok(same && crate::app_password::password_suffices(pool, account).await?);
            }
        };
        let Some((checks, besides)) = checks else { return Ok(false) };
        Ok(crate::mfa_status(pool, account).await?.is_some_and(|status| !status.asks(&checks, besides)))
    }
}
