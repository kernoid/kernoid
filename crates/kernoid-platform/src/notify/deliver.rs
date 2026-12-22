// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivery (KPR 0019, 2): the deliveries that are due go out one at a time, each in a transaction of its own that
//! locks its row (`FOR UPDATE SKIP LOCKED`), so that several workers share the work and none sends twice; a collection
//! takes every collected mail of a recipient that is due, locked together, into one mail – it runs once however many
//! workers look. A failed delivery is tried again later and given up after [`ATTEMPTS`] (`undelivered`).
//!
//! With a queue (`Notify::with_jobs`, KPR 0018) every transaction that makes a delivery due adds a job for that moment
//! ([`DELIVER`], handled by [`Notify::deliver_job`]): the deliveries of one recipient go out one after the other, those
//! of a collection once (the key `notify:digest:<recipient>:<slot>`). Without one, or for what a job left behind,
//! [`Notify::deliver_due`] looks for what is due.

use std::{collections::BTreeMap, time::Duration};

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_jobs::Backoff;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::notify::{
    Channel, Content, KindSpec, Notify, NotifyError, RecipientInfo, Result, Urgency, bump,
    mail::{Entry, Letter},
    plain_content, policy, state_string, token_hash,
};

/// Tries of one delivery before it is given up.
pub const ATTEMPTS: i32 = 5;
/// Deliveries and collections one round takes on at most.
const BATCH: usize = 200;

/// What one round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Round {
    pub pushed: usize,
    pub mailed: usize,
    /// Collected mails sent.
    pub collections: usize,
    /// Deliveries that failed this time (tried again later, or given up).
    pub failed: usize,
    /// Deliveries dropped: expired, or no way to send them any more.
    pub dropped: usize,
}

/// How long to wait before trying again: 2, 4, 8 … minutes.
const BACKOFF: Backoff =
    Backoff { base: Duration::from_secs(120), factor: 2.0, max: Duration::from_secs(1024 * 60), jitter: 0.0 };

/// The kind of the jobs that deliver a recipient's notices.
#[cfg(feature = "jobs")]
pub const DELIVER: &str = "kernoid.notify.deliver";

#[cfg(feature = "jobs")]
#[derive(serde::Serialize, serde::Deserialize)]
struct Due {
    recipient: String,
    due: Timestamp,
}

enum Outcome {
    Sent,
    Dropped,
    Failed { permanent: bool },
}

impl Notify {
    /// Sends what is due at `now`, whoever it is for – for a program without a queue every few seconds, with one now
    /// and then for what no job was added for.
    pub async fn deliver_due(&self, now: Timestamp) -> Result<Round> {
        let mut round = Round::default();
        for _ in 0..BATCH {
            if !self.deliver_one(None, now, &mut round).await? {
                break;
            }
        }
        let recipients = sqlx::query_scalar!(
            "SELECT DISTINCT n.recipient FROM notify_deliveries d JOIN notify_notices n ON n.id = d.notice_id
             WHERE d.channel = 'mail' AND d.state = 'collected' AND d.due <= $1 LIMIT 200",
            now.to_sqlx(),
        )
        .fetch_all(&self.inner.pool)
        .await?;
        for recipient in recipients {
            self.collect(&recipient, now, &mut round).await?;
        }
        Ok(round)
    }

    /// Adds the job that delivers what is due to `recipient` at `due`, in the transaction that made it due.
    pub(crate) async fn wake(
        &self,
        connection: &mut PgConnection,
        recipient: &str,
        due: Timestamp,
        collection: bool,
    ) -> Result<()> {
        #[cfg(feature = "jobs")]
        if let Some(queue) = &self.inner.queue {
            let payload = serde_json::to_value(Due { recipient: recipient.to_owned(), due })
                .map_err(|error| NotifyError::Invalid(error.to_string()))?;
            let job = kernoid_jobs::NewJob::new(DELIVER, payload).at(due);
            let job = if collection {
                job.dedupe(format!("notify:digest:{recipient}:{due}"))
            } else {
                job.exclusive(format!("notify:{recipient}"))
            };
            queue.add(connection, job).await?;
        }
        #[cfg(not(feature = "jobs"))]
        let _ = (connection, recipient, due, collection);
        Ok(())
    }

    /// Does a job of the kind [`DELIVER`]: everything due to its recipient, the oldest first.
    #[cfg(feature = "jobs")]
    pub async fn deliver_job(&self, payload: serde_json::Value) -> Result<Round> {
        let Due { recipient, due } =
            serde_json::from_value(payload).map_err(|error| NotifyError::Invalid(error.to_string()))?;
        // The queue goes by the database's clock: this process's may be behind.
        let now = Timestamp::now().max(due);
        let mut round = Round::default();
        while self.deliver_one(Some(&recipient), now, &mut round).await? {}
        self.collect(&recipient, now, &mut round).await?;
        Ok(round)
    }

    /// One waiting delivery that is due – of `recipient`, if given; false when there is none.
    async fn deliver_one(&self, recipient: Option<&str>, now: Timestamp, round: &mut Round) -> Result<bool> {
        let mut tx = self.inner.pool.begin().await?;
        let Some(row) = sqlx::query!(
            "SELECT d.notice_id, d.channel, d.attempts, d.security, n.recipient, n.tenant_id, n.program, n.kind,
                    n.urgency, n.expires, n.content, n.sealed
             FROM notify_deliveries d JOIN notify_notices n ON n.id = d.notice_id
             WHERE d.state = 'waiting' AND d.due <= $1 AND ($2::text IS NULL OR n.recipient = $2)
             ORDER BY d.due LIMIT 1 FOR UPDATE OF d SKIP LOCKED",
            now.to_sqlx(),
            recipient,
        )
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(false);
        };
        let urgency = Urgency::parse(&row.urgency).unwrap_or(Urgency::Normal);
        let outcome = if row.expires.is_some_and(|expires| expires.to_jiff() <= now) {
            Outcome::Dropped
        } else if row.channel == "push" {
            match &self.inner.pusher {
                None => Outcome::Dropped,
                Some(pusher) => {
                    let state =
                        sqlx::query_scalar!("SELECT modseq FROM notify_recipients WHERE recipient = $1", row.recipient)
                            .fetch_one(&mut *tx)
                            .await?;
                    match pusher.push(&row.recipient, &state_string(state), urgency).await {
                        Ok(()) => Outcome::Sent,
                        Err(error) => {
                            tracing::info!(%error, notice = %row.notice_id, "a push was not sent");
                            Outcome::Failed { permanent: false }
                        }
                    }
                }
            }
        } else {
            let content = match row.sealed {
                Some(_) => None,
                None => Some(
                    self.inner
                        .sealer
                        .open(row.tenant_id, row.notice_id, &row.content)
                        .await
                        .map_err(NotifyError::Seal)
                        .and_then(|plain| plain_content(&plain))?,
                ),
            };
            let notice =
                Single { id: row.notice_id, program: &row.program, kind: &row.kind, content, security: row.security };
            self.mail_one(&mut tx, &row.recipient, notice).await?
        };
        let (state, due, attempts) = match outcome {
            Outcome::Sent => {
                if row.channel == "push" {
                    round.pushed += 1;
                } else {
                    round.mailed += 1;
                }
                ("sent", now, row.attempts)
            }
            Outcome::Dropped => {
                round.dropped += 1;
                ("dropped", now, row.attempts)
            }
            Outcome::Failed { permanent } => {
                round.failed += 1;
                let attempts = row.attempts + 1;
                if permanent || attempts >= ATTEMPTS {
                    ("undelivered", now, attempts)
                } else {
                    ("waiting", now + BACKOFF.delay(attempts as u32, 0.0), attempts)
                }
            }
        };
        sqlx::query!(
            "UPDATE notify_deliveries SET state = $3, due = $4, attempts = $5, updated = now()
             WHERE notice_id = $1 AND channel = $2",
            row.notice_id,
            row.channel,
            state,
            due.to_sqlx(),
            attempts,
        )
        .execute(&mut *tx)
        .await?;
        if state == "waiting" {
            self.wake(&mut tx, &row.recipient, due, false).await?;
        }
        // What became of mail is a property of the notice: the inbox changed.
        if row.channel == "mail" && state != "waiting" {
            touch(&mut tx, &row.recipient, &[row.notice_id]).await?;
            self.announce(&mut tx, &row.recipient).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn recipient(&self, recipient: &str) -> Option<RecipientInfo> {
        match self.inner.recipients.lookup(recipient).await {
            Ok(info) => info,
            Err(error) => {
                tracing::warn!(%error, "looking up a recipient of a notice");
                None
            }
        }
    }

    /// A one-click unsubscribe link for mail of `kind`, its token stored as a hash.
    async fn unsubscribe_link(
        &self,
        connection: &mut PgConnection,
        info: &RecipientInfo,
        recipient: &str,
        program: &str,
        kind: &str,
    ) -> Result<Option<String>> {
        let Some(origin) = &info.origin else { return Ok(None) };
        let token = kernoid_crypt::secret::token().map_err(|error| NotifyError::Seal(error.to_string()))?;
        sqlx::query!(
            "INSERT INTO notify_unsubscribe (token_hash, recipient, program, kind) VALUES ($1, $2, $3, $4)",
            &token_hash(&token)[..],
            recipient,
            program,
            kind,
        )
        .execute(connection)
        .await?;
        Ok(Some(format!("{}/notify/unsubscribe/{token}", origin.trim_end_matches('/'))))
    }

    async fn mail_one(&self, tx: &mut PgConnection, recipient: &str, notice: Single<'_>) -> Result<Outcome> {
        let (Some(mailer), Some(from)) = (&self.inner.mailer, &self.inner.from) else { return Ok(Outcome::Dropped) };
        let Some(info) = self.recipient(recipient).await else { return Ok(Outcome::Dropped) };
        let Some(address) = info.address.clone() else { return Ok(Outcome::Dropped) };
        let declared = self.kind(tx, notice.program, notice.kind).await?;
        let prefs = self.effective_with(tx, &info, recipient, notice.program, &declared.spec).await?;
        if !notice.security && !prefs.channels.contains(&Channel::Mail) {
            // Switched off since it was planned.
            return Ok(Outcome::Dropped);
        }
        let german = german(&info);
        let entry = match (&notice.content, prefs.mail_text) {
            (Some(Content::Plain { title, text, link, actions }), true) => {
                Entry { heading: title.clone(), text: text.clone(), link: link.clone(), actions: actions.clone() }
            }
            _ => Entry {
                heading: declared.spec.group_text(&info.languages, 1),
                link: info.inbox.clone(),
                ..Entry::default()
            },
        };
        let subject = match (&notice.content, prefs.mail_text) {
            (Some(Content::Plain { title, .. }), true) => title.clone(),
            _ => new_in(&declared.program_name, &entry.heading, german),
        };
        let unsubscribe = if notice.security {
            None
        } else {
            self.unsubscribe_link(tx, &info, recipient, notice.program, notice.kind).await?
        };
        let letter =
            Letter { from: from.clone(), to: address.clone(), subject, entries: vec![entry], unsubscribe, german };
        tracing::debug!(notice = %notice.id, "mailing a notice");
        Ok(match mailer.send(info.tenant, from, &address, letter.write()).await {
            Ok(()) => Outcome::Sent,
            Err(failure) => {
                tracing::info!(error = %failure.text, notice = %notice.id, "a notice was not mailed");
                Outcome::Failed { permanent: failure.permanent }
            }
        })
    }

    /// Sends the collected mail of `recipient` that is due as one mail, grouped by program and kind.
    async fn collect(&self, recipient: &str, now: Timestamp, round: &mut Round) -> Result<()> {
        let mut tx = self.inner.pool.begin().await?;
        let rows = sqlx::query!(
            "SELECT d.notice_id, d.attempts, n.tenant_id, n.program, n.kind, n.expires, n.content, n.sealed
             FROM notify_deliveries d JOIN notify_notices n ON n.id = d.notice_id
             WHERE n.recipient = $1 AND d.channel = 'mail' AND d.state = 'collected' AND d.due <= $2
             ORDER BY n.program, n.kind, n.created FOR UPDATE OF d SKIP LOCKED",
            recipient,
            now.to_sqlx(),
        )
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        let ids: Vec<Uuid> = rows.iter().map(|row| row.notice_id).collect();
        let mark = async |tx: &mut PgConnection, state: &str, due: Timestamp, attempts: i32| -> Result<()> {
            sqlx::query!(
                "UPDATE notify_deliveries SET state = $3, due = $4, attempts = $5, updated = now()
                 WHERE notice_id = ANY($1) AND channel = $2",
                &ids,
                "mail",
                state,
                due.to_sqlx(),
                attempts,
            )
            .execute(&mut *tx)
            .await?;
            Ok(())
        };
        let (Some(mailer), Some(from)) = (&self.inner.mailer, &self.inner.from) else {
            mark(&mut tx, "dropped", now, 0).await?;
            round.dropped += ids.len();
            tx.commit().await?;
            return Ok(());
        };
        let info = self.recipient(recipient).await;
        let Some((info, address)) = info.and_then(|info| info.address.clone().map(|address| (info, address))) else {
            mark(&mut tx, "dropped", now, 0).await?;
            round.dropped += ids.len();
            tx.commit().await?;
            return Ok(());
        };
        let german = german(&info);
        // Group by program and kind; expired notices and kinds switched off since are left out.
        let mut groups: BTreeMap<(String, String), Vec<Option<Content>>> = BTreeMap::new();
        let mut kinds: BTreeMap<(String, String), (String, KindSpec, policy::Effective)> = BTreeMap::new();
        for row in &rows {
            if row.expires.is_some_and(|expires| expires.to_jiff() <= now) {
                continue;
            }
            let key = (row.program.clone(), row.kind.clone());
            if !kinds.contains_key(&key) {
                let declared = self.kind(&mut tx, &row.program, &row.kind).await?;
                let prefs = self.effective_with(&mut tx, &info, recipient, &row.program, &declared.spec).await?;
                kinds.insert(key.clone(), (declared.program_name, declared.spec, prefs));
            }
            if !kinds[&key].2.channels.contains(&Channel::Mail) {
                continue;
            }
            let content = match row.sealed {
                Some(_) => None,
                None => Some(
                    self.inner
                        .sealer
                        .open(row.tenant_id, row.notice_id, &row.content)
                        .await
                        .map_err(NotifyError::Seal)
                        .and_then(|plain| plain_content(&plain))?,
                ),
            };
            groups.entry(key).or_default().push(content);
        }
        if groups.is_empty() {
            mark(&mut tx, "dropped", now, 0).await?;
            round.dropped += ids.len();
            tx.commit().await?;
            return Ok(());
        }
        let mut entries = Vec::new();
        let mut names = Vec::new();
        for (key, contents) in &groups {
            let (program_name, spec, prefs) = &kinds[key];
            let mut text = String::new();
            for content in contents {
                if let (Some(Content::Plain { title, .. }), true) = (content, prefs.mail_text) {
                    text.push_str("- ");
                    text.push_str(title);
                    text.push('\n');
                }
            }
            if !names.contains(program_name) {
                names.push(program_name.clone());
            }
            entries.push(Entry {
                heading: format!("{program_name}: {}", spec.group_text(&info.languages, contents.len())),
                text: text.trim_end().to_owned(),
                link: info.inbox.clone(),
                actions: Vec::new(),
            });
        }
        let total: usize = groups.values().map(Vec::len).sum();
        let subject = if german {
            format!("{total} Benachrichtigungen aus {}", names.join(", "))
        } else {
            format!("{total} notifications from {}", names.join(", "))
        };
        // One-click unsubscribe names one kind: a collection of one kind has it.
        let unsubscribe = match groups.keys().collect::<Vec<_>>().as_slice() {
            [(program, kind)] => self.unsubscribe_link(&mut tx, &info, recipient, program, kind).await?,
            _ => None,
        };
        let letter = Letter { from: from.clone(), to: address.clone(), subject, entries, unsubscribe, german };
        let attempts = rows.iter().map(|row| row.attempts).max().unwrap_or(0);
        match mailer.send(info.tenant, from, &address, letter.write()).await {
            Ok(()) => {
                mark(&mut tx, "sent", now, attempts).await?;
                round.collections += 1;
            }
            Err(failure) => {
                tracing::info!(error = %failure.text, "a collection of notices was not mailed");
                round.failed += 1;
                let attempts = attempts + 1;
                if failure.permanent || attempts >= ATTEMPTS {
                    mark(&mut tx, "undelivered", now, attempts).await?;
                } else {
                    let due = now + BACKOFF.delay(attempts as u32, 0.0);
                    mark(&mut tx, "collected", due, attempts).await?;
                    self.wake(&mut tx, recipient, due, true).await?;
                }
            }
        }
        touch(&mut tx, recipient, &ids).await?;
        self.announce(&mut tx, recipient).await?;
        tx.commit().await?;
        Ok(())
    }
}

/// A notice to mail alone.
struct Single<'a> {
    id: Uuid,
    program: &'a str,
    kind: &'a str,
    /// None: sealed by its sender.
    content: Option<Content>,
    security: bool,
}

fn german(info: &RecipientInfo) -> bool {
    info.languages.first().is_some_and(|language| language == "de")
}

fn new_in(program: &str, what: &str, german: bool) -> String {
    if german { format!("Neu in {program}: {what}") } else { format!("New in {program}: {what}") }
}

/// Moves notices to the inbox's next state: a property of theirs changed.
async fn touch(connection: &mut PgConnection, recipient: &str, ids: &[Uuid]) -> Result<()> {
    let modseq = bump(connection, recipient).await?;
    sqlx::query!("UPDATE notify_notices SET modseq = $3 WHERE recipient = $1 AND id = ANY($2)", recipient, ids, modseq)
        .execute(connection)
        .await?;
    Ok(())
}
