// SPDX-License-Identifier: AGPL-3.0-or-later
//! Settings of an account's mail store, chosen by its owner: how long its Trash keeps emails (none: the tenant's
//! days; KPR 0002, 13.2), the address it sends from unless it picks another – one of its own, or of a group it may
//! send as (10.1) –, and for how many seconds the web app holds what it sends, so that it can be taken back.

use uuid::Uuid;

use crate::{Mail, MailError, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailSettings {
    /// Days the account's Trash keeps an email; none follows the tenant.
    pub trash_retention_days: Option<i32>,
    /// The tenant's days, for showing what "none" means; none keeps for good.
    pub tenant_trash_retention_days: Option<i32>,
    /// The address new emails come from; none means the account's primary address.
    pub default_from: Option<String>,
    /// Seconds an email waits before it goes out, to be taken back; 0 sends at once.
    pub undo_send_seconds: i32,
    /// The names the account gives the mail stores it reaches, by their account id.
    pub mailbox_names: std::collections::BTreeMap<Uuid, String>,
}

/// The names as stored: a JSON object by account id.
type Names = sqlx::types::Json<std::collections::BTreeMap<Uuid, String>>;

/// The longest name of a mail store.
const MAX_MAILBOX_NAME: usize = 64;

/// The longest wait before sending that may be chosen.
pub const MAX_UNDO_SEND_SECONDS: i32 = 30;

impl Mail {
    pub async fn settings(&self, account: Uuid) -> Result<MailSettings> {
        let row = sqlx::query!(
            r#"SELECT ma.trash_retention_days, ma.default_from, ma.undo_send_seconds, ma.mailbox_names AS "mailbox_names: Names",
                    t.trash_retention_days AS tenant_days
             FROM mail_accounts ma JOIN tenants t ON t.id = ma.tenant_id
             WHERE ma.account_id = $1"#,
            account,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or(MailError::NotFound("the mail store"))?;
        Ok(MailSettings {
            trash_retention_days: row.trash_retention_days,
            tenant_trash_retention_days: row.tenant_days,
            default_from: row.default_from,
            undo_send_seconds: row.undo_send_seconds,
            mailbox_names: row.mailbox_names.0,
        })
    }

    /// Sets the settings; `default_from` must be an address the account may send from.
    pub async fn set_settings(
        &self,
        account: Uuid,
        trash_retention_days: Option<i32>,
        default_from: Option<&str>,
        undo_send_seconds: i32,
    ) -> Result<()> {
        if !(0..=MAX_UNDO_SEND_SECONDS).contains(&undo_send_seconds) {
            return Err(MailError::Invalid(format!(
                "an email waits 0 to {MAX_UNDO_SEND_SECONDS} seconds before it goes out"
            )));
        }
        if let Some(days) = trash_retention_days
            && !(1..=3650).contains(&days)
        {
            return Err(MailError::Invalid("the Trash keeps emails for 1 to 3650 days".into()));
        }
        let default_from = match default_from.map(str::trim).filter(|address| !address.is_empty()) {
            None => None,
            Some(address) => {
                let address = address.to_lowercase();
                let (_, own) = self.account_addresses(account).await?;
                let groups = self.group_sender_addresses(account).await?;
                let allowed = own
                    .iter()
                    .chain(groups.iter().map(|(_, address)| address))
                    .any(|known| known.eq_ignore_ascii_case(&address));
                if !allowed {
                    return Err(MailError::Invalid(format!("{address} is not an address this account may send from")));
                }
                Some(address)
            }
        };
        let updated = sqlx::query!(
            "UPDATE mail_accounts SET trash_retention_days = $2, default_from = $3, undo_send_seconds = $4
             WHERE account_id = $1",
            account,
            trash_retention_days,
            default_from,
            undo_send_seconds,
        )
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(MailError::NotFound("the mail store"));
        }
        Ok(())
    }

    /// Names a mail store the account reaches – its own, or a shared mailbox – for the account itself; an empty name
    /// shows its address again.
    pub async fn set_mailbox_name(&self, account: Uuid, store: Uuid, name: &str) -> Result<()> {
        let name = name.trim();
        if name.chars().count() > MAX_MAILBOX_NAME {
            return Err(MailError::Invalid(format!("a mailbox's name has up to {MAX_MAILBOX_NAME} characters")));
        }
        let reached = store == account || self.shared_with(account).await?.iter().any(|shared| shared.owner == store);
        if !reached {
            return Err(MailError::NotFound("the mailbox"));
        }
        let key = store.to_string();
        let updated = if name.is_empty() {
            sqlx::query!(
                "UPDATE mail_accounts SET mailbox_names = mailbox_names - $2 WHERE account_id = $1",
                account,
                key
            )
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query!(
                "UPDATE mail_accounts SET mailbox_names = jsonb_set(mailbox_names, ARRAY[$2], to_jsonb($3::text))
                 WHERE account_id = $1",
                account,
                key,
                name,
            )
            .execute(&self.pool)
            .await?
        };
        if updated.rows_affected() == 0 {
            return Err(MailError::NotFound("the mail store"));
        }
        Ok(())
    }
}
