// SPDX-License-Identifier: AGPL-3.0-or-later
//! The queue of outgoing mail (KPR 0002, 10.2): messages sealed in object storage, each recipient's state in
//! PostgreSQL. Workers lease the due recipients of one domain at a time, so that several can deliver side by side
//! without sending anything twice.

use bytes::Bytes;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_store::garbage;
use uuid::Uuid;

use crate::{Mail, MailError, Result, deliver::without_return_path};

/// How many days after a message expired kernoid stops trying to tell its sender.
const REPORT_DAYS: i32 = 5;

/// A message for the queue.
#[derive(Debug, Clone)]
pub struct Outgoing<'a> {
    pub tenant: Uuid,
    /// The account that sends it, if any.
    pub account: Option<Uuid>,
    /// `MAIL FROM`; empty for bounces.
    pub from: &'a str,
    /// Lower case, the domain in ASCII.
    pub recipients: &'a [String],
    /// Recipients it could not be delivered to already – here, before it came to the queue: the sender is told with
    /// those that fail in the queue.
    pub failed: &'a [Failure],
    pub raw: Bytes,
    /// How long kernoid tries before it gives up and bounces.
    pub lifetime: SignedDuration,
}

/// A recipient kernoid gave up on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub recipient: String,
    /// The host that refused it, if one did.
    pub remote: Option<String>,
    /// What went wrong: the remote reply, or why kernoid could not deliver.
    pub reason: String,
    /// An SMTP reply code, for `Diagnostic-Code`.
    pub code: Option<u16>,
}

/// A message whose sender has to be told what failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreported {
    pub message: Uuid,
    pub tenant: Uuid,
    /// The account that sent it, if any.
    pub account: Option<Uuid>,
    pub envelope_from: String,
    pub failures: Vec<Failure>,
    /// How many recipients the sender was told of before: with the message's id, what makes the notification the same
    /// when it is made again.
    pub reported: i64,
    /// Telling the sender has failed for so long that it is not tried again.
    pub hopeless: bool,
}

/// One recipient taken from the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leased {
    pub message: Uuid,
    /// The lease it was taken with: results count only as long as nobody else took it since.
    pub lease: Uuid,
    pub address: String,
    pub attempts: i32,
    pub tenant: Uuid,
    pub envelope_from: String,
    pub expires_at: Timestamp,
}

/// The due recipients of one domain, leased to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub domain: String,
    pub recipients: Vec<Leased>,
}

/// A recipient's state, for the queue's overview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedRecipient {
    pub message: Uuid,
    pub address: String,
    pub status: String,
    pub attempts: i32,
    pub next_attempt_at: Timestamp,
    pub last_error: Option<String>,
}

pub(crate) fn blob_key(message: Uuid) -> String {
    format!("outbound/{message}")
}

/// What is sent once, however often it is tried: recorded in the transaction that queues it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Once<'a> {
    /// What an account's script sends of a message: the account and the key of the delivery ([`crate::deliver`]).
    Delivery(Uuid, &'a [u8]),
    /// A held submission ([`crate::submission`]).
    Held(Uuid),
}

impl Mail {
    /// Puts a message into the queue for its recipients; returns its id.
    pub async fn enqueue(&self, outgoing: Outgoing<'_>) -> Result<Uuid> {
        Ok(self.enqueue_once(outgoing, None).await?.expect("only a delivery done before is left out"))
    }

    /// The same, at most once for what `once` names; `None` if it was sent before.
    pub(crate) async fn enqueue_once(&self, outgoing: Outgoing<'_>, once: Option<Once<'_>>) -> Result<Option<Uuid>> {
        if outgoing.recipients.is_empty() && outgoing.failed.is_empty() {
            return Err(MailError::Invalid("a message to send needs a recipient".into()));
        }
        let sent = without_return_path(outgoing.raw.clone());
        // Mail an account sends announces its key (Autocrypt), before DKIM signs it in the worker.
        let raw = match outgoing.account {
            Some(account) => match self.autocrypt_header(account, &sent).await? {
                Some(header) => {
                    let mut raw = header.into_bytes();
                    raw.extend_from_slice(&sent);
                    Bytes::from(raw)
                }
                None => sent,
            },
            None => sent,
        };
        let id = Uuid::now_v7();
        let key = blob_key(id);
        garbage::pending(&self.pool, outgoing.tenant, &key).await?;
        self.blobs.put(outgoing.tenant, &key, raw.clone()).await?;
        let mut tx = self.pool.begin().await?;
        if !garbage::keep(&mut tx, outgoing.tenant, &key).await? {
            return Err(MailError::Invalid("queueing the message took too long".into()));
        }
        sqlx::query!(
            "INSERT INTO outbound_messages (id, tenant_id, account_id, envelope_from, size, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
            id,
            outgoing.tenant,
            outgoing.account,
            outgoing.from,
            raw.len() as i64,
            (Timestamp::now() + outgoing.lifetime).to_sqlx(),
        )
        .execute(&mut *tx)
        .await?;
        let mut recipients: Vec<&String> = outgoing.recipients.iter().collect();
        recipients.sort();
        recipients.dedup();
        for address in recipients {
            let domain = address.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
            sqlx::query!(
                "INSERT INTO outbound_recipients (message_id, address, domain) VALUES ($1, $2, $3)",
                id,
                address,
                domain,
            )
            .execute(&mut *tx)
            .await?;
        }
        for failure in outgoing.failed {
            let domain = failure.recipient.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
            sqlx::query!(
                "INSERT INTO outbound_recipients (message_id, address, domain, status, last_error, remote, code)
                 VALUES ($1, $2, $3, 'failed', $4, $5, $6) ON CONFLICT DO NOTHING",
                id,
                failure.recipient,
                domain,
                failure.reason,
                failure.remote,
                failure.code.map(|code| code as i16),
            )
            .execute(&mut *tx)
            .await?;
        }
        let first = match once {
            None => true,
            Some(Once::Delivery(account, key)) => crate::deliver::first(&mut tx, account, key).await?,
            Some(Once::Held(submission)) => crate::submission::finish(&mut tx, outgoing.tenant, submission).await?,
        };
        if !first {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(id))
    }

    /// Leases up to `limit` due recipients of one domain for `lease`, but of none of the domains `busy`; `None` if
    /// nothing is due.
    pub async fn lease_due(&self, lease: SignedDuration, limit: i64, busy: &[String]) -> Result<Option<Batch>> {
        let mut tx = self.pool.begin().await?;
        let domain = sqlx::query_scalar!(
            "SELECT domain FROM outbound_recipients
             WHERE status = 'queued' AND next_attempt_at <= now() AND (leased_until IS NULL OR leased_until < now())
               AND domain <> ALL($1)
             ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED",
            busy,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(domain) = domain else { return Ok(None) };
        let id = Uuid::now_v7();
        let recipients = sqlx::query!(
            r#"WITH taken AS (
                   SELECT message_id, address FROM outbound_recipients
                   WHERE domain = $1 AND status = 'queued' AND next_attempt_at <= now()
                     AND (leased_until IS NULL OR leased_until < now())
                   ORDER BY next_attempt_at LIMIT $2 FOR UPDATE SKIP LOCKED)
               UPDATE outbound_recipients r SET leased_until = now() + make_interval(secs => $3), lease = $4
               FROM taken, outbound_messages m
               WHERE r.message_id = taken.message_id AND r.address = taken.address AND m.id = r.message_id
               RETURNING r.message_id, r.address, r.attempts, m.tenant_id, m.envelope_from, m.expires_at"#,
            domain,
            limit,
            lease.as_secs() as f64,
            id,
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(Batch {
            domain,
            recipients: recipients
                .into_iter()
                .map(|row| Leased {
                    message: row.message_id,
                    lease: id,
                    address: row.address,
                    attempts: row.attempts,
                    tenant: row.tenant_id,
                    envelope_from: row.envelope_from,
                    expires_at: row.expires_at.to_jiff(),
                })
                .collect(),
        }))
    }

    /// The message of the queue, as it is sent.
    pub async fn outbound_message(&self, tenant: Uuid, message: Uuid) -> Result<Bytes> {
        Ok(self.blobs.get(tenant, &blob_key(message)).await?)
    }

    /// Holds on to what was taken with `lease` and is not done yet, for `duration` from now.
    pub async fn renew_lease(&self, lease: Uuid, duration: SignedDuration) -> Result<()> {
        sqlx::query!(
            "UPDATE outbound_recipients SET leased_until = now() + make_interval(secs => $2)
             WHERE lease = $1 AND status = 'queued' AND leased_until IS NOT NULL",
            lease,
            duration.as_secs() as f64,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The recipient has the message. `false`, as for the other results: somebody else took it since.
    pub async fn outbound_delivered(&self, recipient: &Leased) -> Result<bool> {
        let done = sqlx::query!(
            "UPDATE outbound_recipients SET status = 'delivered', attempts = attempts + 1, leased_until = NULL,
                 last_error = NULL
             WHERE message_id = $1 AND address = $2 AND lease = $3 AND status = 'queued'",
            recipient.message,
            recipient.address,
            recipient.lease,
        )
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Delivery failed for now: try again at `next`.
    pub async fn outbound_retry(&self, recipient: &Leased, error: &str, next: Timestamp) -> Result<bool> {
        let done = sqlx::query!(
            "UPDATE outbound_recipients SET attempts = attempts + 1, next_attempt_at = $4, leased_until = NULL,
                 last_error = $5
             WHERE message_id = $1 AND address = $2 AND lease = $3 AND status = 'queued'",
            recipient.message,
            recipient.address,
            recipient.lease,
            next.to_sqlx(),
            error,
        )
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Delivery failed for good; the message stays until its sender was told ([`Mail::next_unreported`]).
    pub async fn outbound_failed(&self, recipient: &Leased, failure: &Failure) -> Result<bool> {
        let done = sqlx::query!(
            "UPDATE outbound_recipients SET status = 'failed', attempts = attempts + 1, leased_until = NULL,
                 last_error = $4, remote = $5, code = $6
             WHERE message_id = $1 AND address = $2 AND lease = $3 AND status = 'queued'",
            recipient.message,
            recipient.address,
            recipient.lease,
            failure.reason,
            failure.remote,
            failure.code.map(|code| code as i16),
        )
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// A message with recipients that failed and of whom its sender was not told yet, for `lease`: whoever takes it
    /// tells the sender and then calls [`Mail::outbound_reported`]. Without that, somebody takes it again. Without
    /// failures it is one that is done, but was left behind: [`Mail::outbound_finish`] removes it.
    pub async fn next_unreported(&self, lease: SignedDuration) -> Result<Option<Unreported>> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query!(
            r#"UPDATE outbound_messages SET report_at = now() + make_interval(secs => $1)
               WHERE id = (SELECT m.id FROM outbound_messages m
                           WHERE m.report_at <= now()
                             AND (EXISTS (SELECT 1 FROM outbound_recipients r
                                          WHERE r.message_id = m.id AND r.status = 'failed' AND NOT r.reported)
                                  OR NOT EXISTS (SELECT 1 FROM outbound_recipients r
                                                 WHERE r.message_id = m.id AND r.status = 'queued'))
                           ORDER BY m.report_at LIMIT 1 FOR UPDATE SKIP LOCKED)
               RETURNING id, tenant_id, account_id, envelope_from,
                         expires_at < now() - make_interval(days => $2) AS "hopeless!",
                         (SELECT count(*) FROM outbound_recipients r WHERE r.message_id = id AND r.reported) AS "reported!""#,
            lease.as_secs() as f64,
            REPORT_DAYS,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let failures = sqlx::query!(
            "SELECT address, remote, code, last_error FROM outbound_recipients
             WHERE message_id = $1 AND status = 'failed' AND NOT reported ORDER BY address",
            row.id,
        )
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|failed| Failure {
            recipient: failed.address,
            remote: failed.remote,
            reason: failed.last_error.unwrap_or_default(),
            code: failed.code.and_then(|code| u16::try_from(code).ok()),
        })
        .collect();
        tx.commit().await?;
        Ok(Some(Unreported {
            message: row.id,
            tenant: row.tenant_id,
            account: row.account_id,
            envelope_from: row.envelope_from,
            failures,
            reported: row.reported,
            hopeless: row.hopeless,
        }))
    }

    /// The sender was told of these recipients: others that fail later are told of by themselves.
    pub async fn outbound_reported(&self, unreported: &Unreported) -> Result<()> {
        let addresses: Vec<String> = unreported.failures.iter().map(|failure| failure.recipient.clone()).collect();
        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "UPDATE outbound_recipients SET reported = true WHERE message_id = $1 AND address = ANY($2)",
            unreported.message,
            &addresses,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!("UPDATE outbound_messages SET report_at = now() WHERE id = $1", unreported.message)
            .execute(&mut *tx)
            .await?;
        Ok(tx.commit().await?)
    }

    /// Removes a message whose recipients are all done, and of whose failures the sender was told; its object is
    /// collected by the worker. `false` if something is left to do.
    pub async fn outbound_finish(&self, message: Uuid) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        // The row first, in a statement of its own: whoever waited for it sees what the others recorded.
        let tenant = sqlx::query_scalar!("SELECT tenant_id FROM outbound_messages WHERE id = $1 FOR UPDATE", message)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(tenant) = tenant else { return Ok(true) };
        let waiting = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM outbound_recipients
                              WHERE message_id = $1 AND (status = 'queued' OR status = 'failed' AND NOT reported)) AS "waiting!""#,
            message,
        )
        .fetch_one(&mut *tx)
        .await?;
        if waiting {
            return Ok(false);
        }
        sqlx::query!("DELETE FROM outbound_messages WHERE id = $1", message).execute(&mut *tx).await?;
        garbage::mark_now(&mut tx, tenant, &blob_key(message)).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Drops what a tenant that was deleted still had to send.
    pub async fn remove_queue(&self, tenant: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let messages = sqlx::query_scalar!("DELETE FROM outbound_messages WHERE tenant_id = $1 RETURNING id", tenant)
            .fetch_all(&mut *tx)
            .await?;
        for message in messages {
            garbage::mark_now(&mut tx, tenant, &blob_key(message)).await?;
        }
        Ok(tx.commit().await?)
    }

    /// The queue of the tenants of one instance, newest message first, after the recipient `after` of a message (the
    /// administration API, KPR 0002, 12.3).
    pub async fn instance_queue(
        &self,
        instance: Uuid,
        after: Option<(Uuid, &str)>,
        limit: i64,
    ) -> Result<Vec<QueuedRecipient>> {
        let (message, address) = after.unzip();
        Ok(sqlx::query_as!(
            QueuedRecipient,
            "SELECT r.message_id AS message, r.address, r.status, r.attempts, r.next_attempt_at, r.last_error
             FROM outbound_recipients r JOIN outbound_messages m ON m.id = r.message_id
             JOIN tenants t ON t.id = m.tenant_id
             WHERE t.instance_id = $1
               AND ($2::uuid IS NULL OR r.message_id < $2 OR (r.message_id = $2 AND r.address > $3))
             ORDER BY r.message_id DESC, r.address LIMIT $4",
            instance,
            message,
            address,
            limit,
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// The recipients in the queue, newest message first – for operators.
    pub async fn queue(&self, limit: i64) -> Result<Vec<QueuedRecipient>> {
        Ok(sqlx::query_as!(
            QueuedRecipient,
            "SELECT message_id AS message, address, status, attempts, next_attempt_at, last_error
             FROM outbound_recipients ORDER BY message_id DESC, address LIMIT $1",
            limit,
        )
        .fetch_all(&self.pool)
        .await?)
    }
}
