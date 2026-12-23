// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivery (KPR 0019, 2). What is due to a recipient goes out in three steps, so that nothing is held while the way
//! out takes its time – in PostgreSQL no row, in SQLite not the whole file:
//!
//! 1. a short transaction takes the delivery for [`LEASE`]: its `due` moves to the end of that time;
//! 2. it is sent, for at most [`SEND_FOR`], outside any transaction;
//! 3. a second transaction records what became of it, if `due` is still what the first one set.
//!
//! So a delivery goes out **at least once**: a process that dies between 2 and 3 has sent what the next one sends again
//! once the lease is over. Both mails have the same `Message-ID`. What a newer notice replaced meanwhile, or what was
//! erased, is no longer held, and nothing is recorded for it.
//!
//! A collection takes every collected mail of a recipient that is due in one transaction, which holds the inbox: it
//! runs once however many workers look. A failed delivery is tried again later and given up after [`ATTEMPTS`]
//! (`undelivered`); one that was taken and never recorded counts as tried.
//!
//! With a queue (`Notify::with_jobs`, KPR 0018) every transaction that makes a delivery due adds a job for that moment
//! ([`DELIVER`], handled by [`Notify::deliver_job`]): the deliveries of one recipient go out one after the other, those
//! of a collection once (the key `notify:digest:<recipient>:<slot>`). [`Notify::deliver_due`] looks for recipients who
//! have something due and does the same for each: that is all a program without a queue needs, and with one it finds
//! what no job is left for – after a crash, when the lease is over.

use std::{collections::BTreeMap, time::Duration};

use jiff::{SignedDuration, Timestamp};
use kernoid_db::op::{at_most, empty, is, now as clock, one_of, present};
use kernoid_db::{Changes, Isolation, Object, One, Row, Tx};
use kernoid_jobs::Backoff;
use uuid::Uuid;

use super::{
    Channel, Content, KindSpec, Notify, NotifyError, RecipientInfo, Result, Urgency, announce, bump,
    mail::{Entry, Letter},
    policy, state_string,
    tables::{deliveries, notices, recipients, unsubscribes},
    token_hash,
};

/// Tries of one delivery before it is given up.
pub const ATTEMPTS: i32 = 5;
/// How long a delivery belongs to who took it. After that it is taken for lost, and goes out again.
pub const LEASE: SignedDuration = SignedDuration::from_mins(5);
/// How long sending one may take: well within the lease, so that who sends still holds it.
pub const SEND_FOR: Duration = Duration::from_secs(120);
/// Due deliveries one look finds at most, and how often one round looks.
const BATCH: u32 = 200;
const LOOKS: usize = 10;
/// The most notices in one collection; more make a second mail.
const COLLECTION: usize = 500;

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

impl Outcome {
    /// The state after it, and when it is due again if it is not over.
    fn then(&self, again: &'static str, attempts: i64, now: Timestamp) -> (&'static str, Option<Timestamp>) {
        match self {
            Self::Sent => ("sent", None),
            Self::Dropped => ("dropped", None),
            Self::Failed { permanent } if *permanent || attempts >= i64::from(ATTEMPTS) => ("undelivered", None),
            Self::Failed { .. } => (again, Some(now + BACKOFF.delay(u32::try_from(attempts).unwrap_or(1), 0.0))),
        }
    }
}

/// The time of a round, going on while it lasts: a lease counts from when a delivery is taken, not from when the round
/// began.
struct Now {
    at: Timestamp,
    since: tokio::time::Instant,
}

impl Now {
    fn from(at: Timestamp) -> Self {
        Self { at, since: tokio::time::Instant::now() }
    }

    fn get(&self) -> Timestamp {
        SignedDuration::try_from(self.since.elapsed()).map_or(self.at, |passed| self.at + passed)
    }
}

/// A delivery this process holds until `until`.
struct Held {
    notice: Uuid,
    channel: String,
    until: Timestamp,
    /// This one included.
    attempts: i64,
    security: bool,
}

impl Held {
    fn of(row: &Row) -> Result<Self> {
        Ok(Self {
            notice: row.get("notice_id")?,
            channel: row.get("channel")?,
            until: row.get("due")?,
            attempts: row.get("attempts")?,
            security: row.get("security")?,
        })
    }

    /// The delivery, if it is still held.
    fn one(&self, state: &'static str) -> One {
        one(self.notice, &self.channel).when(is("state", state)).when(is("due", self.until))
    }

    /// Taken more often than it is tried: whoever took it before never came to record what became of it.
    fn is_hopeless(&self) -> bool {
        self.attempts > i64::from(ATTEMPTS)
    }
}

fn one(notice: Uuid, channel: &str) -> One {
    deliveries().at([kernoid_db::Value::from(notice), channel.into()])
}

/// Takes a delivery for the time of a lease.
fn taking(now: Timestamp) -> Changes {
    Changes::new().set("due", now + LEASE).add("attempts", 1).set("updated", clock())
}

fn recorded(state: &str, due: Timestamp) -> Changes {
    Changes::new().set("state", state).set("due", due).set("updated", clock())
}

impl Notify {
    /// Sends what is due at `now`, whoever it is for – for a program without a queue every few seconds, with one now
    /// and then for what no job is left for.
    pub async fn deliver_due(&self, now: Timestamp) -> Result<Round> {
        let mut round = Round::default();
        let now = Now::from(now);
        for _ in 0..LOOKS {
            self.take_over().await?;
            let due = deliveries().by("due").when(at_most("due", now.get())).when(present("recipient"));
            let rows = self.inner.db.find(due.read(&["recipient"]).limit(BATCH)).await?;
            let mut whose: Vec<String> = Vec::new();
            for row in &rows {
                let recipient = row.get("recipient")?;
                if !whose.contains(&recipient) {
                    whose.push(recipient);
                }
            }
            for recipient in &whose {
                self.deliver_to(recipient, &now, &mut round).await?;
            }
            if rows.len() < BATCH as usize {
                break;
            }
        }
        Ok(round)
    }

    /// Adds the job that delivers what is due to `recipient` at `due`, in the transaction that made it due.
    pub(crate) async fn wake(&self, tx: &mut Tx<'_>, recipient: &str, due: Timestamp, collection: bool) -> Result<()> {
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
            queue.add(tx, job).await?;
        }
        #[cfg(not(feature = "jobs"))]
        let _ = (tx, recipient, due, collection);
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
        self.take_over().await?;
        self.deliver_to(&recipient, &Now::from(now), &mut round).await?;
        Ok(round)
    }

    /// Notes whose the deliveries are that a process of 0.9 wrote while it is being replaced: it knows nothing of the
    /// field. Finds nothing otherwise, by an index.
    async fn take_over(&self) -> Result<()> {
        loop {
            let nobodys = deliveries().by("recipient").when(empty("recipient")).read(&["notice_id", "channel"]);
            let rows = self.inner.db.find(nobodys.limit(BATCH)).await?;
            for row in &rows {
                let id: Uuid = row.get("notice_id")?;
                let Some(notice) = self.inner.db.get(notices().at([id]).read(&["recipient"])).await? else { continue };
                let recipient = Changes::new().set("recipient", notice.get::<String>("recipient")?);
                self.inner.db.change(one(id, &row.get::<String>("channel")?), recipient).await?;
            }
            if rows.len() < BATCH as usize {
                return Ok(());
            }
        }
    }

    /// Everything due to `recipient`: first what goes out by itself, the oldest first, then the collection.
    async fn deliver_to(&self, recipient: &str, now: &Now, round: &mut Round) -> Result<()> {
        while self.deliver_one(recipient, now.get(), round).await? {}
        while self.collect(recipient, now.get(), round).await? {}
        Ok(())
    }

    /// One waiting delivery that is due to `recipient`; false when there is none.
    async fn deliver_one(&self, recipient: &str, now: Timestamp, round: &mut Round) -> Result<bool> {
        let due = deliveries()
            .by("recipient")
            .when(is("recipient", recipient))
            .when(is("state", "waiting"))
            .when(at_most("due", now));
        let Some(row) = self.inner.db.take(due, taking(now)).await? else { return Ok(false) };
        let held = Held::of(&row)?;
        let outcome = if held.is_hopeless() {
            Outcome::Failed { permanent: true }
        } else {
            let notice = self.inner.db.get(notices().at([held.notice])).await?;
            // After the notice was read: what is held still is the delivery of what was read.
            let is_held = self.inner.db.get(held.one("waiting").read(&["channel"])).await?.is_some();
            // Replaced or erased since it was taken.
            let (Some(notice), true) = (notice, is_held) else { return Ok(true) };
            self.send_one(recipient, &held, &notice, now).await?
        };
        let (state, again) = outcome.then("waiting", held.attempts, now);
        let recorded = self.record(recipient, &held, state, again, now).await?;
        if !recorded {
            tracing::info!(notice = %held.notice, "a notice was replaced, or taken by another, while it was sent");
        }
        match outcome {
            Outcome::Sent if held.channel == "push" => round.pushed += 1,
            Outcome::Sent => round.mailed += 1,
            Outcome::Dropped => round.dropped += 1,
            Outcome::Failed { .. } => round.failed += 1,
        }
        Ok(true)
    }

    /// Notes what became of a delivery, if it is still held.
    async fn record(
        &self,
        recipient: &str,
        held: &Held,
        state: &'static str,
        again: Option<Timestamp>,
        now: Timestamp,
    ) -> Result<bool> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            // The inbox before the delivery, as `send` does.
            if tx.lock(recipients().at([recipient])).await?.is_none()
                || tx.change(held.one("waiting"), recorded(state, again.unwrap_or(now))).await?.is_none()
            {
                return Ok(false);
            }
            if let Some(due) = again {
                self.wake(tx, recipient, due, false).await?;
            } else if held.channel == "mail" {
                // What became of mail is a property of the notice: the inbox changed.
                touch(tx, recipient, &[held.notice]).await?;
                announce(tx, recipient).await?;
            }
            Ok(true)
        })
    }

    async fn send_one(&self, recipient: &str, held: &Held, notice: &Row, now: Timestamp) -> Result<Outcome> {
        if notice.get::<Option<Timestamp>>("expires")?.is_some_and(|expires| expires <= now) {
            return Ok(Outcome::Dropped);
        }
        if held.channel != "push" {
            return self.mail_one(recipient, held, notice).await;
        }
        let Some(pusher) = &self.inner.pusher else { return Ok(Outcome::Dropped) };
        let urgency = Urgency::parse(&notice.get::<String>("urgency")?).unwrap_or(Urgency::Normal);
        let state = state_string(self.state(recipient).await?);
        let pushed = tokio::time::timeout(SEND_FOR, pusher.push(recipient, &state, urgency)).await;
        Ok(match pushed.unwrap_or_else(|_| Err("it took too long".into())) {
            Ok(()) => Outcome::Sent,
            Err(error) => {
                tracing::info!(%error, notice = %held.notice, "a push was not sent");
                Outcome::Failed { permanent: false }
            }
        })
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
        info: &RecipientInfo,
        recipient: &str,
        program: &str,
        kind: &str,
    ) -> Result<Option<String>> {
        let Some(origin) = &info.origin else { return Ok(None) };
        let token = kernoid_crypt::secret::token().map_err(|error| NotifyError::Seal(error.to_string()))?;
        let object = Object::new()
            .set("token_hash", &token_hash(&token)[..])
            .set("recipient", recipient)
            .set("program", program)
            .set("kind", kind)
            .set("created", clock());
        self.inner.db.insert(unsubscribes(), object).await?;
        Ok(Some(format!("{}/notify/unsubscribe/{token}", origin.trim_end_matches('/'))))
    }

    /// What a mail of a kind needs to know: the kind, and what the recipient and their tenant want.
    async fn wanted(
        &self,
        info: &RecipientInfo,
        recipient: &str,
        program: &str,
        kind: &str,
    ) -> Result<(String, KindSpec, policy::Effective)> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            let declared = self.kind(tx, program, kind).await?;
            let prefs = self.effective_with(tx, info, recipient, program, &declared.spec).await?;
            Ok((declared.program_name, declared.spec, prefs))
        })
    }

    /// The texts of a notice for a mail; none for one its sender sealed. A notice that cannot be opened is no reason to
    /// stop the others.
    async fn texts(&self, notice: &Row) -> Result<Result<Option<Content>, Outcome>> {
        match self.content(notice).await {
            Ok(Content::Sealed { .. }) => Ok(Ok(None)),
            Ok(content) => Ok(Ok(Some(content))),
            Err(NotifyError::Seal(error)) => {
                tracing::warn!(%error, notice = ?notice.get::<Uuid>("id"), "a notice could not be opened for its mail");
                Ok(Err(Outcome::Failed { permanent: false }))
            }
            Err(error) => Err(error),
        }
    }

    async fn mail(&self, info: &RecipientInfo, letter: Letter) -> Outcome {
        let Some(mailer) = &self.inner.mailer else { return Outcome::Dropped };
        let (from, to, id) = (letter.from.clone(), letter.to.clone(), letter.id.clone());
        match tokio::time::timeout(SEND_FOR, mailer.send(info.tenant, &from, &to, letter.write())).await {
            Ok(Ok(())) => Outcome::Sent,
            Ok(Err(failure)) => {
                tracing::info!(error = %failure.text, message = %id, "a notice was not mailed");
                Outcome::Failed { permanent: failure.permanent }
            }
            Err(_) => {
                tracing::info!(message = %id, "mailing a notice took too long");
                Outcome::Failed { permanent: false }
            }
        }
    }

    async fn mail_one(&self, recipient: &str, held: &Held, notice: &Row) -> Result<Outcome> {
        let (Some(_), Some(from)) = (&self.inner.mailer, &self.inner.from) else { return Ok(Outcome::Dropped) };
        let Some(info) = self.recipient(recipient).await else { return Ok(Outcome::Dropped) };
        let Some(address) = info.address.clone() else { return Ok(Outcome::Dropped) };
        let (program, kind): (String, String) = (notice.get("program")?, notice.get("kind")?);
        let (program_name, spec, prefs) = self.wanted(&info, recipient, &program, &kind).await?;
        if !held.security && !prefs.channels.contains(&Channel::Mail) {
            // Switched off since it was planned.
            return Ok(Outcome::Dropped);
        }
        let content = match self.texts(notice).await? {
            Ok(content) => content,
            Err(outcome) => return Ok(outcome),
        };
        let german = german(&info);
        let (subject, entry) = match (content, prefs.mail_text) {
            (Some(Content::Plain { title, text, link, actions }), true) => {
                (title.clone(), Entry { heading: title, text, link, actions })
            }
            _ => {
                let heading = spec.group_text(&info.languages, 1);
                let subject = new_in(&program_name, &heading, german);
                (subject, Entry { heading, link: info.inbox.clone(), ..Entry::default() })
            }
        };
        let unsubscribe = if held.security || prefs.required.contains(&Channel::Mail) {
            None
        } else {
            self.unsubscribe_link(&info, recipient, &program, &kind).await?
        };
        let id = message_id(from, [(held.notice, notice.get("created")?)]);
        let letter = Letter { id, from: from.clone(), to: address, subject, entries: vec![entry], unsubscribe, german };
        tracing::debug!(notice = %held.notice, "mailing a notice");
        Ok(self.mail(&info, letter).await)
    }

    /// Takes the collected mail of `recipient` that is due, with its notices by program, kind and age.
    async fn take_collection(&self, recipient: &str, now: Timestamp) -> Result<Vec<(Held, Row)>> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            // One at a time: two that look together would each get a part.
            if tx.lock(recipients().at([recipient])).await?.is_none() {
                return Ok(Vec::new());
            }
            let due = deliveries()
                .by("recipient")
                .when(is("recipient", recipient))
                .when(is("state", "collected"))
                .when(is("channel", "mail"))
                .when(at_most("due", now));
            let mut taken = BTreeMap::new();
            while taken.len() < COLLECTION {
                // One that a process of 0.9 is sending is passed over: it wants the inbox before it lets go.
                let Some(row) = tx.take(due.clone(), taking(now)).await? else { break };
                let held = Held::of(&row)?;
                taken.insert(held.notice, held);
            }
            let mut found = Vec::with_capacity(taken.len());
            for row in tx.find(notices().all().when(one_of("id", taken.keys().copied()))).await? {
                if let Some(held) = taken.remove(&row.get("id")?) {
                    let by: (String, String, Timestamp) = (row.get("program")?, row.get("kind")?, row.get("created")?);
                    found.push((by, held, row));
                }
            }
            found.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(found.into_iter().map(|(_, held, row)| (held, row)).collect())
        })
    }

    /// Sends the collected mail of `recipient` that is due as one mail, grouped by program and kind. Whether there may
    /// be more.
    async fn collect(&self, recipient: &str, now: Timestamp, round: &mut Round) -> Result<bool> {
        let taken = self.take_collection(recipient, now).await?;
        let all = taken.len();
        let (hopeless, taken): (Vec<_>, Vec<_>) = taken.into_iter().partition(|(held, _)| held.is_hopeless());
        if !hopeless.is_empty() {
            round.failed += 1;
            self.record_collection(recipient, &hopeless, &Outcome::Failed { permanent: true }, now).await?;
        }
        if !taken.is_empty() {
            let outcome = self.send_collection(recipient, &taken, now).await?;
            match outcome {
                Outcome::Sent => round.collections += 1,
                Outcome::Dropped => round.dropped += taken.len(),
                Outcome::Failed { .. } => round.failed += 1,
            }
            self.record_collection(recipient, &taken, &outcome, now).await?;
        }
        Ok(all == COLLECTION)
    }

    /// Notes what became of the deliveries of one collection that are still held.
    async fn record_collection(
        &self,
        recipient: &str,
        taken: &[(Held, Row)],
        outcome: &Outcome,
        now: Timestamp,
    ) -> Result<()> {
        // Tried together, they are tried again and given up together.
        let attempts = taken.iter().map(|(held, _)| held.attempts).max().unwrap_or(1);
        let (state, again) = outcome.then("collected", attempts, now);
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            if tx.lock(recipients().at([recipient])).await?.is_none() {
                return Ok(());
            }
            let mut ids = Vec::new();
            for (held, _) in taken {
                let changes = recorded(state, again.unwrap_or(now)).set("attempts", attempts);
                if tx.change(held.one("collected"), changes).await?.is_some() {
                    ids.push(held.notice);
                }
            }
            if ids.is_empty() {
                return Ok(());
            }
            if let Some(due) = again {
                self.wake(tx, recipient, due, true).await?;
            }
            if state != "dropped" {
                touch(tx, recipient, &ids).await?;
                announce(tx, recipient).await?;
            }
            Ok(())
        })
    }

    async fn send_collection(&self, recipient: &str, taken: &[(Held, Row)], now: Timestamp) -> Result<Outcome> {
        let (Some(_), Some(from)) = (&self.inner.mailer, &self.inner.from) else { return Ok(Outcome::Dropped) };
        let Some(info) = self.recipient(recipient).await else { return Ok(Outcome::Dropped) };
        let Some(address) = info.address.clone() else { return Ok(Outcome::Dropped) };
        let german = german(&info);
        // Group by program and kind; expired notices and kinds switched off since are left out.
        let mut groups: BTreeMap<(String, String), Vec<Option<Content>>> = BTreeMap::new();
        let mut kinds: BTreeMap<(String, String), (String, KindSpec, policy::Effective)> = BTreeMap::new();
        let mut told = Vec::new();
        for (held, notice) in taken {
            if notice.get::<Option<Timestamp>>("expires")?.is_some_and(|expires| expires <= now) {
                continue;
            }
            let key: (String, String) = (notice.get("program")?, notice.get("kind")?);
            if !kinds.contains_key(&key) {
                kinds.insert(key.clone(), self.wanted(&info, recipient, &key.0, &key.1).await?);
            }
            if !kinds[&key].2.channels.contains(&Channel::Mail) {
                continue;
            }
            // One that cannot be opened is counted, without its title.
            groups.entry(key).or_default().push(self.texts(notice).await?.unwrap_or(None));
            told.push((held.notice, notice.get("created")?));
        }
        if groups.is_empty() {
            return Ok(Outcome::Dropped);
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
        let subject = if german {
            format!("{} Benachrichtigungen aus {}", told.len(), names.join(", "))
        } else {
            format!("{} notifications from {}", told.len(), names.join(", "))
        };
        // One-click unsubscribe names one kind: a collection of one kind has it.
        let unsubscribe = match groups.keys().collect::<Vec<_>>().as_slice() {
            [key @ (program, kind)] if !kinds[*key].2.required.contains(&Channel::Mail) => {
                self.unsubscribe_link(&info, recipient, program, kind).await?
            }
            _ => None,
        };
        let id = message_id(from, told);
        let letter = Letter { id, from: from.clone(), to: address, subject, entries, unsubscribe, german };
        Ok(self.mail(&info, letter).await)
    }
}

/// The `Message-ID` of a mail of these notices, each as it was at the time it says: the same whenever they are sent
/// again, another once one was replaced. It tells nobody which notices they are.
fn message_id(from: &str, told: impl IntoIterator<Item = (Uuid, Timestamp)>) -> String {
    let mut told: Vec<_> = told.into_iter().collect();
    told.sort();
    let mut all = b"kernoid notice mail v1\0".to_vec();
    for (notice, at) in told {
        all.extend(notice.as_bytes());
        all.extend(at.as_microsecond().to_be_bytes());
    }
    let id = kernoid_codec::base64::URL_SAFE_NO_PAD.encode(&kernoid_crypt::secret::lookup_hash(&all)[..18]);
    let domain = from.rsplit_once('@').map_or("kernoid.invalid", |(_, domain)| domain.trim_end_matches('>'));
    format!("{id}@{domain}")
}

fn german(info: &RecipientInfo) -> bool {
    info.languages.first().is_some_and(|language| language == "de")
}

fn new_in(program: &str, what: &str, german: bool) -> String {
    if german { format!("Neu in {program}: {what}") } else { format!("New in {program}: {what}") }
}

/// Moves notices to the inbox's next state: a property of theirs changed.
async fn touch(tx: &mut Tx<'_>, recipient: &str, ids: &[Uuid]) -> Result<()> {
    let modseq = bump(tx, recipient).await?;
    let some = notices().all().when(one_of("id", ids.iter().copied())).when(is("recipient", recipient));
    tx.change_all(some, Changes::new().set("modseq", modseq)).await?;
    Ok(())
}
