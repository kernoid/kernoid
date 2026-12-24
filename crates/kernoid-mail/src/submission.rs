// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sending a submitted email (KPR 0002, 10.1): to accounts of this installation at once – delivered like mail from
//! outside –, to everyone else through the queue. A submission held for later (RFC 8621, 7, `HOLDFOR`) waits in object
//! storage until its time, when a job sends it ([`HELD_SUBMISSION`], [`Mail::release`]) – unless it is taken back first
//! ([`Mail::cancel_held`]).

use bytes::Bytes;
use jiff::SignedDuration;
use kernoid_store::{BlobError, garbage};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Failure, Mail, MailError, Outgoing, Recipient, Result, outbox::Once};

/// The kind of the job (KPR 0018) that sends a held submission: added by whoever records the submission, in the same
/// transaction, for its time; the payload is `{"submission": <id>}` and the handler [`Mail::release`].
pub const HELD_SUBMISSION: &str = "kernoid.mail.held_submission";

/// How long whoever sends a held submission has it.
const RELEASE_LEASE: SignedDuration = SignedDuration::from_mins(10);

/// Why an email cannot go out.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("{0} takes no mail")]
    InvalidRecipient(String),
    #[error(transparent)]
    Mail(#[from] MailError),
}

pub(crate) fn held_key(submission: Uuid) -> String {
    format!("submissions/{submission}")
}

/// Records in `tx` that a held submission is sent, and gives its message up; `false` if it was recorded before.
pub(crate) async fn finish(tx: &mut PgConnection, tenant: Uuid, submission: Uuid) -> Result<bool> {
    let first = sqlx::query!(
        "UPDATE email_submissions SET undo_status = 'final', leased_until = NULL
         WHERE id = $1 AND undo_status = 'pending'",
        submission,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if first {
        garbage::mark_now(tx, tenant, &held_key(submission)).await?;
    }
    Ok(first)
}

impl Mail {
    /// Checks that every recipient can be sent to, before anything is sent or held.
    pub async fn check_recipients(&self, recipients: &[String]) -> std::result::Result<(), SendError> {
        for recipient in recipients {
            match self.resolve_recipient(recipient).await? {
                Recipient::Account { .. } | Recipient::Group { .. } | Recipient::NotLocal => {}
                // An SRS address takes bounces from other servers only.
                Recipient::Disabled | Recipient::Unknown | Recipient::Forwarded { .. } => {
                    return Err(SendError::InvalidRecipient(recipient.clone()));
                }
            }
        }
        Ok(())
    }

    /// Sends an email from `account` now: delivers it to local recipients, queues it for the others. Nothing is sent if
    /// a recipient takes no mail, or if nobody can get it; if only some cannot – a full mailbox –, the sender is told by
    /// a bounce.
    pub async fn send_now(
        &self,
        account: Uuid,
        from: &str,
        recipients: &[String],
        raw: Bytes,
        lifetime: SignedDuration,
    ) -> std::result::Result<(), SendError> {
        self.send(account, from, recipients, raw, lifetime, None).await
    }

    /// The same; what was `held` was accepted before, so that whatever cannot be delivered for good is told by a bounce.
    /// It is recorded as sent with what is queued of it: sent again after a crash, nobody gets it twice.
    async fn send(
        &self,
        account: Uuid,
        from: &str,
        recipients: &[String],
        raw: Bytes,
        lifetime: SignedDuration,
        held: Option<Uuid>,
    ) -> std::result::Result<(), SendError> {
        let mut local = Vec::new();
        let mut remote = Vec::new();
        let mut failed = Vec::new();
        for recipient in recipients {
            match self.resolve_recipient(recipient).await? {
                Recipient::Account { account: target, .. } => local.push((recipient.as_str(), vec![target])),
                Recipient::Group { members, .. } => local.push((recipient.as_str(), members)),
                Recipient::NotLocal => remote.push(recipient.clone()),
                Recipient::Disabled | Recipient::Unknown | Recipient::Forwarded { .. } if held.is_some() => {
                    failed.push(Failure {
                        recipient: recipient.clone(),
                        remote: None,
                        reason: "550 5.1.1 The address takes no mail any more".into(),
                        code: Some(550),
                    });
                }
                Recipient::Disabled | Recipient::Unknown | Recipient::Forwarded { .. } => {
                    return Err(SendError::InvalidRecipient(recipient.clone()));
                }
            }
        }
        let to: Vec<(&str, &[Uuid])> = local.iter().map(|(address, to)| (*address, to.as_slice())).collect();
        let arrival = self.deliver_to_all(from, &to, &raw, false).await;
        // Nothing is queued yet, and who has it skips it when it is sent again.
        if let Some(error) = arrival.error {
            return Err(error.into());
        }
        failed.extend(arrival.failed);
        if let Some(refusal) = arrival.refusal
            && !arrival.taken
            && remote.is_empty()
            && held.is_none()
        {
            return Err(refusal.into());
        }
        let tenant = self.account_tenant(account).await?;
        if !remote.is_empty() || !failed.is_empty() {
            let outgoing =
                Outgoing { tenant, account: Some(account), from, recipients: &remote, failed: &failed, raw, lifetime };
            self.enqueue_once(outgoing, held.map(Once::Held)).await?;
        } else if let Some(submission) = held {
            let mut tx = self.pool.begin().await.map_err(MailError::from)?;
            finish(&mut tx, tenant, submission).await?;
            tx.commit().await.map_err(MailError::from)?;
        }
        Ok(())
    }

    /// Keeps a submission's message until it is sent or taken back. [`Mail::keep_held`] takes it into the transaction
    /// that records the submission; without that it is garbage within the hour (KPR 0002, 7).
    pub async fn hold(&self, account: Uuid, submission: Uuid, raw: Bytes) -> Result<()> {
        let tenant = self.account_tenant(account).await?;
        let key = held_key(submission);
        // By its Message-ID an account that has it already skips it when it is sent again.
        let named = kernoid_mime::Message::parse_headers(&raw[..])
            .is_some_and(|message| message.message_id().is_some_and(|id| !id.is_empty()));
        let raw = if named {
            raw
        } else {
            Bytes::from([format!("Message-ID: <{submission}@kernoid>\r\n").as_bytes(), &raw[..]].concat())
        };
        garbage::pending(&self.pool, tenant, &key).await?;
        Ok(self.blobs.put(tenant, &key, raw).await?)
    }

    /// Takes a held message into the transaction that records its submission; `false` if that came too late.
    pub async fn keep_held(&self, tx: &mut PgConnection, account: Uuid, submission: Uuid) -> Result<bool> {
        let tenant = self.account_tenant(account).await?;
        Ok(garbage::keep(tx, tenant, &held_key(submission)).await?)
    }

    /// Takes back a held submission that is not due yet; whether it was.
    pub async fn cancel_held(&self, account: Uuid, submission: Uuid) -> Result<bool> {
        let tenant = self.account_tenant(account).await?;
        let mut tx = self.pool.begin().await?;
        let canceled = sqlx::query_scalar!(
            "UPDATE email_submissions SET undo_status = 'canceled'
             WHERE id = $1 AND account_id = $2 AND undo_status = 'pending' AND send_at > now()
             RETURNING id",
            submission,
            account,
        )
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
        if canceled {
            garbage::mark_now(&mut tx, tenant, &held_key(submission)).await?;
        }
        tx.commit().await?;
        Ok(canceled)
    }

    /// Sends the held submission `submission` if its time has come and nobody else sends it; whether it went out. One
    /// that fails stays held and is tried again.
    pub async fn release(&self, submission: Uuid) -> Result<bool> {
        Ok(match self.release_next(Some(submission), &[]).await? {
            Some((_, sent)) => sent.map(|()| true)?,
            None => false,
        })
    }

    /// Sends the held submissions whose time has come, up to `limit`; returns how many went out – those without a job
    /// of their own, or whose job gave up. One that fails keeps no other from going out; its error comes back when
    /// nothing else did.
    pub async fn release_held(&self, limit: i64) -> Result<usize> {
        let mut released = 0;
        let mut failed = Vec::new();
        let mut last = None;
        for _ in 0..limit {
            match self.release_next(None, &failed).await? {
                Some((_, Ok(()))) => released += 1,
                Some((id, Err(error))) => {
                    tracing::warn!(%error, submission = %id, "sending a held email; trying again later");
                    failed.push(id);
                    last = Some(error);
                }
                None => break,
            }
        }
        match last {
            Some(error) if released == 0 => Err(error),
            _ => Ok(released),
        }
    }

    /// Sends one held submission that is due: `submission`, or the one due longest but for `except`; `None` without
    /// one. Whoever takes it has it for a while, so that several workers never send one at the same time; it is final
    /// only once it was sent.
    async fn release_next(&self, submission: Option<Uuid>, except: &[Uuid]) -> Result<Option<(Uuid, Result<()>)>> {
        let Some(row) = sqlx::query!(
            "UPDATE email_submissions SET leased_until = now() + make_interval(secs => $3)
             WHERE id = (SELECT id FROM email_submissions
                         WHERE undo_status = 'pending' AND send_at <= now() AND ($1::uuid IS NULL OR id = $1)
                           AND id <> ALL($2) AND (leased_until IS NULL OR leased_until <= now())
                         ORDER BY send_at LIMIT 1 FOR UPDATE SKIP LOCKED)
             RETURNING id, account_id, envelope_from, recipients",
            submission,
            except,
            RELEASE_LEASE.as_secs() as f64,
        )
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        let sent = self.release_one(row.id, row.account_id, &row.envelope_from, &row.recipients).await;
        if sent.is_err() {
            sqlx::query!(
                "UPDATE email_submissions SET leased_until = NULL WHERE id = $1 AND undo_status = 'pending'",
                row.id
            )
            .execute(&self.pool)
            .await?;
        }
        Ok(Some((row.id, sent)))
    }

    async fn release_one(&self, id: Uuid, account: Uuid, from: &str, recipients: &[String]) -> Result<()> {
        let tenant = self.account_tenant(account).await?;
        let key = held_key(id);
        let lifetime = self.limits.queue_lifetime;
        match self.blobs.get(tenant, &key).await {
            Ok(raw) => match self.send(account, from, recipients, raw, lifetime, Some(id)).await {
                Ok(()) => Ok(()),
                Err(SendError::Mail(error)) => Err(error),
                Err(error @ SendError::InvalidRecipient(_)) => Err(MailError::Invalid(error.to_string())),
            },
            // Its content is gone for good: whoever sent it has to know. Any other failure of the storage passes.
            Err(BlobError::NotFound) => {
                tracing::error!(submission = %id, "a held email's message is gone; it is not sent");
                let failed: Vec<Failure> = recipients
                    .iter()
                    .map(|recipient| Failure {
                        recipient: recipient.clone(),
                        remote: None,
                        reason: "554 5.3.0 The message was lost before it was sent; please send it again".into(),
                        code: Some(554),
                    })
                    .collect();
                let raw = Bytes::new();
                let account = Some(account);
                let bounce = Outgoing { tenant, account, from, recipients: &[], failed: &failed, raw, lifetime };
                self.enqueue_once(bounce, Some(Once::Held(id))).await?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}
