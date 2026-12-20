// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivery (KPR 0019, 2): the deliveries that are due go out one at a time, each in a transaction of its own that
//! locks its row (`FOR UPDATE SKIP LOCKED`), so that several workers share the work and none sends twice; a collection
//! takes every collected mail of a recipient that is due, locked together, into one mail – it runs once however many
//! workers look. A failed delivery is tried again later and given up after [`ATTEMPTS`] (`undelivered`).
//!
//! **OPEN:** on `kernoid-queue` (KPR 0018) once it exists – the deliveries become its jobs, collections its scheduled
//! jobs with the key `notify:digest:<recipient>:<slot>`, retries its backoff.

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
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

/// How long to wait before trying again: 1, 2, 4, 8 … minutes.
fn backoff(attempts: i32) -> SignedDuration {
    SignedDuration::from_mins(1 << attempts.clamp(0, 10))
}

enum Outcome {
    Sent,
    Dropped,
    Failed { permanent: bool },
}

impl Notify {
    /// Sends what is due at `now` – the worker calls it every few seconds.
    pub async fn deliver_due(&self, now: Timestamp) -> Result<Round> {
        let mut round = Round::default();
        for _ in 0..BATCH {
            if !self.deliver_one(now, &mut round).await? {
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

    /// One waiting delivery that is due; false when there is none.
    async fn deliver_one(&self, now: Timestamp, round: &mut Round) -> Result<bool> {
        let mut tx = self.inner.pool.begin().await?;
        let Some(row) = sqlx::query!(
            "SELECT d.notice_id, d.channel, d.attempts, d.security, n.recipient, n.tenant_id, n.program, n.kind,
                    n.urgency, n.expires, n.content, n.sealed
             FROM notify_deliveries d JOIN notify_notices n ON n.id = d.notice_id
             WHERE d.state = 'waiting' AND d.due <= $1
             ORDER BY d.due LIMIT 1 FOR UPDATE OF d SKIP LOCKED",
            now.to_sqlx(),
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
                    ("waiting", now + backoff(attempts), attempts)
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
        let mut token = [0u8; 32];
        aws_lc_rs::rand::fill(&mut token).map_err(|_| NotifyError::Seal("no randomness".into()))?;
        let token = URL_SAFE_NO_PAD.encode(token);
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
                    mark(&mut tx, "collected", now + backoff(attempts), attempts).await?;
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
