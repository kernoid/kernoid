// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-text search (KPR 0002, 13.1) – the words of each email's text in `emails.body_search`, indexed at import and
//! by the worker for older emails – and retention (13.2): Trash and Junk emptied after a tenant's days (the Trash after
//! the account's own days where it chose some).

use std::collections::{BTreeSet, HashSet};

use kernoid_store::BlobError;
use uuid::Uuid;

use crate::{Mail, MailError, Result, email::refuses_content, parse};

impl Mail {
    /// The emails of the account whose text has every word of `text` (as a word or a word's beginning).
    pub async fn search_text(&self, account: Uuid, text: &str) -> Result<HashSet<Uuid>> {
        let Some(query) = parse::search_query(text) else { return Ok(HashSet::new()) };
        Ok(sqlx::query_scalar!(
            "SELECT id FROM emails WHERE account_id = $1 AND body_search @@ to_tsquery('simple', $2)",
            account,
            query,
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .collect())
    }

    /// Indexes up to `limit` emails stored before the index; returns how many. For one worker at a time.
    pub async fn index_pending(&self, limit: i64) -> Result<u64> {
        let pending = sqlx::query!(
            "SELECT e.id, e.account_id FROM emails e WHERE e.body_search IS NULL ORDER BY e.id LIMIT $1",
            limit,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut done = 0;
        for email in pending {
            let text = match self.raw_email(email.account_id, email.id).await {
                Ok(raw) => tokio::task::spawn_blocking(move || parse::search_text_of(&raw)).await.unwrap_or_default(),
                // The storage does not answer: later.
                Err(error @ (MailError::Store(_) | MailError::Blob(BlobError::Store(_) | BlobError::Database(_)))) => {
                    return Err(error);
                }
                // Gone meanwhile, or its object unreadable: an empty index, so that it is not tried again and again.
                Err(error) => {
                    tracing::warn!(%error, email = %email.id, "indexing an email");
                    String::new()
                }
            };
            // A text with more words than an index takes is indexed in part, or not at all: it holds up no other.
            let mut indexed = self.index(email.id, &text).await;
            if refuses_content(&indexed) {
                indexed = self.index(email.id, &parse::shorter(&text).unwrap_or_default()).await;
            }
            if refuses_content(&indexed) {
                indexed = self.index(email.id, "").await;
            }
            indexed?;
            done += 1;
        }
        Ok(done)
    }

    async fn index(&self, email: Uuid, text: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE emails SET body_search = to_tsvector('simple', $2) WHERE id = $1 AND body_search IS NULL",
            email,
            text,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Removes the emails that have been in a Trash or Junk longer than their tenant keeps them, up to `limit`
    /// mailbox entries; returns how many left. What a hold covers stays (KPR 0020,
    /// 5.3). For one worker at a time.
    pub async fn apply_retention(&self, limit: i64) -> Result<u64> {
        let due = sqlx::query!(
            r#"SELECT m.account_id, em.mailbox_id, em.uid
               FROM email_mailboxes em
               JOIN mailboxes m ON m.id = em.mailbox_id
               JOIN accounts a ON a.id = m.account_id
               JOIN tenants t ON t.id = a.tenant_id
               JOIN mail_accounts ma ON ma.account_id = m.account_id
               JOIN emails e ON e.id = em.email_id
               WHERE ((m.role = 'trash'
                      AND em.added_at < now() - make_interval(days => COALESCE(ma.trash_retention_days, t.trash_retention_days)))
                  OR (m.role = 'junk' AND em.added_at < now() - make_interval(days => t.junk_retention_days)))
                 AND NOT EXISTS (SELECT 1 FROM privacy_holds_in_force h
                                  WHERE h.owner = a.tenant_id
                                    AND ((h.covers_type = 'kind' AND h.covers_id = 'mail')
                                      OR (h.covers_type = 'subject' AND h.covers_id = m.account_id::text)
                                      OR (h.covers_type = 'object'
                                          AND h.covers_id IN (e.id::text, e.thread_id::text, m.id::text))))
               ORDER BY m.account_id, em.mailbox_id
               LIMIT $1"#,
            limit,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut batches: Vec<(Uuid, Uuid, BTreeSet<u32>)> = Vec::new();
        for row in due {
            match batches.last_mut() {
                Some((account, mailbox, uids)) if *account == row.account_id && *mailbox == row.mailbox_id => {
                    uids.insert(row.uid as u32);
                }
                _ => batches.push((row.account_id, row.mailbox_id, BTreeSet::from([row.uid as u32]))),
            }
        }
        let mut removed = 0;
        for (account, mailbox, uids) in batches {
            removed += self.remove_from_mailbox(account, mailbox, &uids).await?.uids.len() as u64;
        }
        Ok(removed)
    }
}
