// SPDX-License-Identifier: AGPL-3.0-or-later
//! Confirming one's own contact address (KPR 0003, 1): kernoid sends a code to an address that is not confirmed yet – a
//! tenant's provider or an administrator named it –, and whoever is logged in to the account and enters it has shown
//! that the address is theirs. Only the hash of the code is kept, for an hour, in `contact_codes`; no more than the one
//! asked for last is good.

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_crypt::secret;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent},
    throttle::name_key,
    token,
};

/// How long a code is good for.
pub const LIFETIME: SignedDuration = SignedDuration::from_hours(1);
/// Wrong codes before a new one is needed.
const MAX_ATTEMPTS: i32 = 5;
/// Codes sent for one account, and to one address, within the failure window (KPR 0003, 11).
const CODES: i32 = 5;

/// The contact address of one's own account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub email: Option<String>,
    pub verified: bool,
}

/// A code to send to the address it confirms; it is never stored.
#[derive(Clone)]
pub struct CodeToSend {
    pub tenant: Uuid,
    pub email: String,
    /// What to write in.
    pub language: String,
    pub code: String,
}

impl std::fmt::Debug for CodeToSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeToSend")
            .field("tenant", &self.tenant)
            .field("email", &self.email)
            .field("language", &self.language)
            .finish_non_exhaustive()
    }
}

fn code_hash(code: &str) -> Vec<u8> {
    token::hash(code.trim())
}

/// Forgets the code of an account: its contact address changed, or it is no more.
pub(crate) async fn remove(connection: &mut PgConnection, account: Uuid) -> sqlx::Result<()> {
    sqlx::query!("DELETE FROM contact_codes WHERE account_id = $1", account).execute(connection).await?;
    Ok(())
}

impl Identity {
    /// The contact address of the session's account.
    pub async fn own_contact(&self, instance: Uuid, token: &str) -> Result<Contact> {
        let account = self.own_session(instance, token).await?.account.id;
        let row = sqlx::query!("SELECT email, email_verified FROM accounts WHERE id = $1", account)
            .fetch_one(self.pool())
            .await?;
        Ok(Contact { verified: row.email.is_some() && row.email_verified, email: row.email })
    }

    /// Makes a code for the unconfirmed contact address of the session's account, which the caller sends there. That
    /// another account has the address is said once the code came back: until then nobody has shown that it is theirs.
    pub async fn start_own_contact(&self, instance: Uuid, token: &str) -> Result<CodeToSend> {
        let account = self.own_session(instance, token).await?.account;
        let contact = self.own_contact(instance, token).await?;
        let Some(email) = contact.email.filter(|_| !contact.verified) else {
            return Err(IdentityError::Refused("the account has no address to confirm".into()));
        };
        self.count_request(instance, &format!("confirm-contact:{}", account.id), CODES).await?;
        self.count_request(instance, &format!("confirm-contact-to:{}", name_key(&email)), CODES).await?;
        // Eight digits, each without bias.
        let code = secret::code(b"0123456789", 8)?;
        sqlx::query!(
            "INSERT INTO contact_codes AS c (account_id, email, code_hash, expires_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (account_id) DO UPDATE
             SET email = excluded.email, code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0",
            account.id,
            email,
            code_hash(&code),
            (Timestamp::now() + LIFETIME).to_sqlx(),
        )
        .execute(self.pool())
        .await?;
        let (_, language) = self.account_language(account.id).await?;
        Ok(CodeToSend { tenant: account.tenant, email, language, code })
    }

    /// Confirms the contact address of the session's account with the code sent to it: from now on it is verified – a
    /// login where the tenant has them, and where kernoid writes to. Refused if another account has it.
    pub async fn confirm_own_contact(&self, instance: Uuid, token: &str, code: &str) -> Result<()> {
        let account = self.own_session(instance, token).await?.account;
        // The attempt counts before the code is compared: many at once get no more tries than one after another.
        let row = sqlx::query!(
            "UPDATE contact_codes SET attempts = attempts + 1
             WHERE account_id = $1 AND expires_at > now() AND attempts < $2 RETURNING email, code_hash",
            account.id,
            MAX_ATTEMPTS,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidCode)?;
        if !secret::eq(&row.code_hash, &code_hash(code)) {
            return Err(IdentityError::InvalidCode);
        }
        if self.contact_holder(instance, &row.email).await?.is_some_and(|holder| holder != account.id) {
            return Err(IdentityError::Exists("an account with this address").at("email"));
        }
        let creator = format!("account:{}", account.id);
        self.account_command(instance, account.tenant, account.id, &creator, None, |state: &Account| {
            crate::account::existing(state)?;
            match &state.email {
                Some((email, false)) if *email == row.email => {
                    Ok(vec![AccountEvent::EmailSet { email: Some(email.clone()), verified: true }])
                }
                // By another request with the same code.
                Some((email, true)) if *email == row.email => Ok(Vec::new()),
                // The address was changed in this moment: the code is not of the new one.
                _ => Err(IdentityError::InvalidCode),
            }
        })
        .await
    }

    /// Removes codes that ran out.
    pub async fn prune_contact_codes(&self) -> Result<u64> {
        Ok(sqlx::query!("DELETE FROM contact_codes WHERE expires_at <= now()")
            .execute(self.pool())
            .await?
            .rows_affected())
    }
}
