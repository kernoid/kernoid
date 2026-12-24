// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications (KPR 0019): telling a person something – "an approval is waiting" – on the channel they chose: the
//! inbox in the app, push, mail. For kernoid and for any program that sends through it, or takes this crate into its
//! own process and database (KPR 0008, 13): recipients are opaque text, and what the crate needs of the world – who a
//! recipient is, how content is sealed, how mail and push go out – it asks through traits ([`Recipients`],
//! [`Sealer`], [`Mailer`], [`Pusher`]).
//!
//! - A program **declares** its kinds ([`Notify::declare`]) and **sends** notices ([`Notify::send`]) in its own
//!   transaction. Notices are data, not events (KPR 0019, 1).
//! - What happens to a notice is decided by the pure functions of [`policy`] from the kind's defaults, the tenant's
//!   and the recipient's preferences; the deliveries it plans are stored and sent by jobs ([`Notify::with_jobs`]) or by
//!   [`Notify::deliver_due`], each at least once.
//! - It works in PostgreSQL and in SQLite alike (KPR 0025); [`migrate`] makes its tables.
//! - The inbox has a journal of changes (`modseq`) for JMAP's `Notification/changes`.

mod deliver;
#[cfg(feature = "privacy")]
pub mod holder;
mod mail;
pub mod policy;
mod tables;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use futures_util::future::BoxFuture;
use jiff::{SignedDuration, Timestamp};
pub use kernoid_db;
use kernoid_db::op::{above, any, at_most, below, empty, is, now, one_of};
use kernoid_db::{Db, Error, Find, Isolation, Object, Row, Tx, Value as Kept};
pub use kernoid_store::journal::Changes;
use kernoid_store::journal::{Change, Page as JournalPage, Row as Entry};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

#[cfg(feature = "jobs")]
pub use deliver::DELIVER;
pub use deliver::{ATTEMPTS, LEASE, Round, SEND_FOR};
pub use policy::{Cadence, Channel, Day, Effective, KindSpec, Quiet, Setting, Urgency};
use tables::{deliveries, destroyed, kinds, notices, preferences, recipients, unsubscribes};
pub use tables::{migrate, part};

/// The program name of kernoid's own notices.
pub const KERNOID: &str = "kernoid";
/// How long an archived notice stays (KPR 0019, 7; **OPEN:** a setting per tenant).
pub const KEEP_ARCHIVED: SignedDuration = SignedDuration::from_hours(90 * 24);
/// The longest a title, a text, a link may be.
pub const MAX_TITLE: usize = 200;
pub const MAX_TEXT: usize = 4000;
pub const MAX_LINK: usize = 2048;
pub const MAX_ACTIONS: usize = 5;
/// The largest sealed notice.
pub const MAX_SEALED: usize = 32 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("the kind {0} was not declared")]
    UnknownKind(String),
    #[error("no such recipient")]
    UnknownRecipient,
    #[error("{0}")]
    Invalid(String),
    #[error("too many notices for this recipient today")]
    TooMany,
    #[error("not found")]
    NotFound,
    /// The tenant made the kind mandatory: the channels it chose stay on.
    #[error("your organisation requires notices of this kind; the ways it chose for them cannot be switched off")]
    Mandatory,
    /// A hold keeps the notice (KPR 0020, 5.3).
    #[error("{}", kernoid_store::holds::REFUSAL)]
    Held,
    #[error("sealing: {0}")]
    Seal(String),
    /// Nobody could say what holds keep.
    #[error("holds: {0}")]
    Holds(String),
    #[error("the database: {0}")]
    Database(#[from] Error),
    #[cfg(feature = "jobs")]
    #[error("the queue: {0}")]
    Queue(#[from] crate::jobs::QueueError),
}

pub type Result<T, E = NotifyError> = std::result::Result<T, E>;

impl NotifyError {
    /// The database failed, so the transaction the notice was sent in can only be rolled back. After any other error
    /// there is no notice, and it can go on.
    pub fn is_database(&self) -> bool {
        match self {
            Self::Database(_) => true,
            #[cfg(feature = "jobs")]
            Self::Queue(_) => true,
            _ => false,
        }
    }
}

impl kernoid_db::Retry for NotifyError {
    fn is_again(&self) -> bool {
        match self {
            Self::Database(error) => error.is_again(),
            #[cfg(feature = "jobs")]
            Self::Queue(error) => error.is_again(),
            _ => false,
        }
    }
}

/// What a recipient is, as the program knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecipientInfo {
    /// The tenant whose defaults apply and whose key seals content; none for a program without tenants.
    pub tenant: Option<Uuid>,
    /// Where mail goes; without one, there is no mail channel.
    pub address: Option<String>,
    /// The languages to pick texts in, best first (in kernoid: the account's, then the tenant's).
    pub languages: Vec<String>,
    /// The origin of one-click unsubscribe links (`https://host`: `/notify/unsubscribe/<token>` below it); without
    /// one, mail has no such link.
    pub origin: Option<String>,
    /// Where the recipient's inbox is, for mail that cannot show a notice (sealed ones).
    pub inbox: Option<String>,
}

/// Who recipients are: the program's (KPR 0019, 3 – the building block never resolves them itself).
pub trait Recipients: Send + Sync {
    fn lookup<'a>(&'a self, recipient: &'a str) -> BoxFuture<'a, Result<Option<RecipientInfo>, String>>;

    /// Which of these notices of `recipient` a hold keeps from being removed (KPR 0020, 5.3): none, unless the program
    /// says otherwise.
    fn held<'a>(&'a self, recipient: &'a str, notices: &'a [Uuid]) -> BoxFuture<'a, Result<Vec<Uuid>, String>> {
        let _ = (recipient, notices);
        Box::pin(std::future::ready(Ok(Vec::new())))
    }
}

/// How content is sealed at rest: kernoid seals it with the tenant's key (`kernoid_store::crypto`).
pub trait Sealer: Send + Sync {
    fn seal<'a>(
        &'a self,
        tenant: Option<Uuid>,
        notice: Uuid,
        plain: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;
    fn open<'a>(
        &'a self,
        tenant: Option<Uuid>,
        notice: Uuid,
        sealed: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

/// Content kept as it is: only for a program whose database is protected otherwise, and for tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unsealed;

impl Sealer for Unsealed {
    fn seal<'a>(&'a self, _: Option<Uuid>, _: Uuid, plain: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { Ok(plain.to_vec()) })
    }
    fn open<'a>(&'a self, _: Option<Uuid>, _: Uuid, sealed: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { Ok(sealed.to_vec()) })
    }
}

/// Why mail did not go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailFailure {
    pub text: String,
    /// Trying again will not help.
    pub permanent: bool,
}

/// Sends a mail: in kernoid through the queue of the mail store or the operator's relay (`mail.notification_relay`).
/// It is asked outside any transaction, and given up after [`SEND_FOR`]. The same mail may come twice, after a crash:
/// with the same `Message-ID`.
pub trait Mailer: Send + Sync {
    fn send<'a>(
        &'a self,
        tenant: Option<Uuid>,
        from: &'a str,
        to: &'a str,
        raw: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), MailFailure>>;
}

/// Wakes a recipient's devices: a `StateChange` of the type `Notification` (KPR 0019, 2) with the inbox's state. Like
/// [`Mailer`], it may be asked twice for one notice; where the way out can replace what was not taken yet, it should.
pub trait Pusher: Send + Sync {
    fn push<'a>(&'a self, recipient: &'a str, state: &'a str, urgency: Urgency) -> BoxFuture<'a, Result<(), String>>;
}

/// Limits per recipient (KPR 0019, 2), starting values. **OPEN:** counted by the meters of KPR 0021
/// (`notify.mail`, `notify.sent`) once kernoid-limits exists; until then counted from the notices and deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Mails an hour outside security kinds; the rest go into the next hourly collection.
    pub mails_per_hour: i64,
    /// Notices of one program to one recipient a day.
    pub notices_per_day: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { mails_per_hour: 20, notices_per_day: 500 }
    }
}

/// An action of a notice: a label and the link it opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub label: String,
    pub link: String,
}

/// The texts of a notice in one language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Texts {
    pub title: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub actions: Vec<Action>,
}

/// How a device sealed a notice (KPR 0019, 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "lowercase")]
pub enum SealedForm {
    /// To the recipient person's key in a space (KPR 0012), under `kernoid notice v1\0` with space, person and id.
    Stream { space: String, person: String },
    /// To the account's OpenPGP key (KPR 0006, 4), an OpenPGP message.
    #[serde(rename = "openpgp")]
    OpenPgp,
}

impl SealedForm {
    fn name(&self) -> &'static str {
        match self {
            Self::Stream { .. } => "stream",
            Self::OpenPgp => "openpgp",
        }
    }
}

/// What a program sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewContent {
    /// Texts by language (at least `en`), and the link the notice opens.
    Texts { texts: BTreeMap<String, Texts>, link: Option<String> },
    /// Sealed by the sending device: kernoid stores and routes the bytes.
    Sealed { form: SealedForm, bytes: Vec<u8> },
}

/// A notice to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNotice {
    pub recipient: String,
    pub program: String,
    pub kind: String,
    /// The object it is about, `type:id`: for grouping, dedupe and the link.
    pub subject: String,
    /// The kind's when none.
    pub urgency: Option<Urgency>,
    pub content: NewContent,
    pub expires: Option<Timestamp>,
}

/// The content of a stored notice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Plain { title: String, text: String, link: Option<String>, actions: Vec<Action> },
    Sealed { form: SealedForm, bytes: Vec<u8> },
}

/// What became of a channel of a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryState {
    Sent,
    Waiting,
    Collected,
    Undelivered,
    Dropped,
}

impl DeliveryState {
    fn parse(text: &str) -> Self {
        match text {
            "sent" => Self::Sent,
            "waiting" => Self::Waiting,
            "collected" => Self::Collected,
            "undelivered" => Self::Undelivered,
            _ => Self::Dropped,
        }
    }
}

/// A notice in an inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub id: Uuid,
    pub recipient: String,
    pub program: String,
    pub kind: String,
    pub subject: String,
    pub urgency: Urgency,
    pub content: Content,
    pub language: String,
    pub created: Timestamp,
    pub expires: Option<Timestamp>,
    pub is_read: bool,
    pub is_archived: bool,
    /// The channels besides the inbox, and what became of them.
    pub delivery: BTreeMap<Channel, DeliveryState>,
}

/// What an inbox query wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InboxQuery {
    pub unread_only: bool,
    pub with_archived: bool,
    pub position: i64,
    /// At most this many (0: 100).
    pub limit: i64,
}

/// A page of an inbox, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub ids: Vec<Uuid>,
    pub total: i64,
    pub position: i64,
}

/// A change of a notice's marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Mark {
    pub read: Option<bool>,
    pub archived: Option<bool>,
}

/// A preference as stored: an empty program or kind is every one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preference {
    pub program: String,
    pub kind: String,
    pub setting: Setting,
}

/// A declared kind with its program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredKind {
    pub program: String,
    pub program_name: String,
    pub spec: KindSpec,
}

/// A kind's specification from its row.
fn spec_of(row: &kernoid_db::Row) -> Result<Result<KindSpec, serde_json::Error>> {
    Ok(serde_json::from_value(row.get("spec")?))
}

/// Notifications of one installation – or of one program that takes them in.
#[derive(Clone)]
pub struct Notify {
    inner: Arc<Inner>,
}

struct Inner {
    db: Db,
    recipients: Arc<dyn Recipients>,
    sealer: Arc<dyn Sealer>,
    mailer: Option<Arc<dyn Mailer>>,
    pusher: Option<Arc<dyn Pusher>>,
    /// The sender of mail.
    from: Option<String>,
    limits: Limits,
    /// Where deliveries become jobs.
    #[cfg(feature = "jobs")]
    queue: Option<crate::jobs::Queue>,
}

impl std::fmt::Debug for Notify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notify").finish_non_exhaustive()
    }
}

/// The inbox's state as JMAP gives it.
pub fn state_string(modseq: i64) -> String {
    modseq.to_string()
}

impl Notify {
    /// `db` has the tables [`migrate`] makes.
    pub fn new(db: impl Into<Db>, recipients: Arc<dyn Recipients>, sealer: Arc<dyn Sealer>) -> Self {
        Self {
            inner: Arc::new(Inner {
                db: db.into(),
                recipients,
                sealer,
                mailer: None,
                pusher: None,
                from: None,
                limits: Limits::default(),
                #[cfg(feature = "jobs")]
                queue: None,
            }),
        }
    }

    fn change(self, f: impl FnOnce(&mut Inner)) -> Self {
        let mut inner = Arc::try_unwrap(self.inner).unwrap_or_else(|_| panic!("configured before it is shared"));
        f(&mut inner);
        Self { inner: Arc::new(inner) }
    }

    /// Mail from `from` through `mailer`.
    pub fn with_mail(self, mailer: Arc<dyn Mailer>, from: String) -> Self {
        self.change(|inner| {
            inner.mailer = Some(mailer);
            inner.from = Some(from);
        })
    }

    pub fn with_push(self, pusher: Arc<dyn Pusher>) -> Self {
        self.change(|inner| inner.pusher = Some(pusher))
    }

    pub fn with_limits(self, limits: Limits) -> Self {
        self.change(|inner| inner.limits = limits)
    }

    /// Deliveries become jobs of `queue`, which must be in the database of the transactions `send` is given: a worker
    /// handles [`DELIVER`] with [`Notify::deliver_job`].
    #[cfg(feature = "jobs")]
    pub fn with_jobs(self, queue: crate::jobs::Queue) -> Self {
        self.change(|inner| inner.queue = Some(queue))
    }

    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    /// Someone who waits for changes of the inboxes, whosever they are. In kernoid its feed hears them
    /// (`kernoid_store::feed`), with the recipient.
    pub async fn listen(&self) -> Result<kernoid_db::Listener> {
        Ok(self.inner.db.listen(recipients()).await?)
    }

    /// Whether mail can go out at all.
    pub fn sends_mail(&self) -> bool {
        self.inner.mailer.is_some() && self.inner.from.is_some()
    }

    // Kinds

    /// Declares the kinds of `program` (again when they change). Only kernoid's own and kernoid-auth's kinds may be
    /// security kinds: a program asks with `security_allowed` false.
    pub async fn declare(
        &self,
        program: &str,
        program_name: &str,
        kinds: &[KindSpec],
        security_allowed: bool,
    ) -> Result<()> {
        if !policy::valid_name(program) && Uuid::parse_str(program).is_err() {
            return Err(NotifyError::Invalid(format!("{program:?} is not a name of a program")));
        }
        let program_name = program_name.trim();
        if program_name.is_empty() || program_name.len() > 200 {
            return Err(NotifyError::Invalid("the program needs a name of at most 200 bytes".into()));
        }
        if kinds.is_empty() || kinds.len() > 200 {
            return Err(NotifyError::Invalid("declare between 1 and 200 kinds".into()));
        }
        for kind in kinds {
            kind.check().map_err(NotifyError::Invalid)?;
            if kind.security && !security_allowed {
                return Err(NotifyError::Invalid(format!("{} cannot be a security kind", kind.name)));
            }
        }
        let kinds = kinds
            .iter()
            .map(|kind| Ok((&kind.name, serde_json::to_value(kind)?)))
            .collect::<Result<Vec<_>, serde_json::Error>>()
            .map_err(|error| NotifyError::Invalid(error.to_string()))?;
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            for (kind, spec) in &kinds {
                let object = Object::new()
                    .set("program", program)
                    .set("kind", *kind)
                    .set("program_name", program_name)
                    .set("spec", spec.clone())
                    .set("declared_at", now());
                tx.put(tables::kinds(), object).await?;
            }
            Ok(())
        })
    }

    /// The kinds of `program`, or of every program.
    pub async fn kinds(&self, program: Option<&str>) -> Result<Vec<DeclaredKind>> {
        let mut find = kinds().all();
        if let Some(program) = program {
            find = find.when(is("program", program));
        }
        let rows = self.inner.db.find(find).await?;
        let mut found = Vec::with_capacity(rows.len());
        for row in rows {
            // One that a later version wrote and this one cannot read is left out.
            if let Ok(spec) = spec_of(&row)? {
                found.push(DeclaredKind { program: row.get("program")?, program_name: row.get("program_name")?, spec });
            }
        }
        Ok(found)
    }

    async fn kind(&self, tx: &mut Tx<'_>, program: &str, kind: &str) -> Result<DeclaredKind> {
        let row = tx.get(kinds().at([program, kind])).await?;
        let row = row.ok_or_else(|| NotifyError::UnknownKind(format!("{program}/{kind}")))?;
        let spec = spec_of(&row)?.map_err(|error| NotifyError::Invalid(error.to_string()))?;
        Ok(DeclaredKind { program: program.to_owned(), program_name: row.get("program_name")?, spec })
    }

    // Sending

    /// Sends a notice in the caller's transaction: it exists with its cause or not at all, and so do its deliveries.
    /// One with the same recipient, program, kind and subject as an undelivered one replaces that one (newer content,
    /// the higher urgency) and keeps its id.
    ///
    /// `transaction` is one of the program's own – of sqlx, or a [`Tx`] – on the same database. Without a cause to go with,
    /// see [`Notify::send_now`].
    pub async fn send<'a>(&self, transaction: impl Into<Tx<'a>>, notice: NewNotice) -> Result<Uuid> {
        let tx = &mut self.inner.db.lend(transaction)?;
        self.put(tx, notice).await
    }

    /// Sends a notice in a transaction of its own.
    pub async fn send_now(&self, notice: NewNotice) -> Result<Uuid> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| self.put(tx, notice.clone()).await)
    }

    async fn put(&self, tx: &mut Tx<'_>, notice: NewNotice) -> Result<Uuid> {
        let at = Timestamp::now();
        let declared = self.kind(tx, &notice.program, &notice.kind).await?;
        let kind = declared.spec;
        if notice.subject.is_empty() || notice.subject.len() > 500 || !notice.subject.contains(':') {
            return Err(NotifyError::Invalid("the subject is type:id".into()));
        }
        if notice.expires.is_some_and(|expires| expires <= at) {
            return Err(NotifyError::Invalid("the notice has expired".into()));
        }
        let info = self
            .inner
            .recipients
            .lookup(&notice.recipient)
            .await
            .map_err(NotifyError::Invalid)?
            .ok_or(NotifyError::UnknownRecipient)?;
        if !kind.security {
            let most = u32::try_from(self.inner.limits.notices_per_day).unwrap_or(0);
            let today = notices()
                .by("by_program")
                .when(is("program", &notice.program))
                .when(is("recipient", &notice.recipient))
                .when(above("created", at - SignedDuration::from_hours(24)));
            if tx.count(today, most).await? >= u64::from(most) {
                return Err(NotifyError::TooMany);
            }
        }
        let urgency = notice.urgency.unwrap_or(kind.urgency);
        let id = Uuid::now_v7();
        let (language, plain, sealed, sealed_to) = match notice.content {
            NewContent::Texts { texts, link } => {
                let (language, chosen) = pick(&texts, &info.languages)?;
                check_texts(chosen, link.as_deref())?;
                let content =
                    json!({ "title": chosen.title, "text": chosen.text, "link": link, "actions": chosen.actions });
                (language, Some(content.to_string()), None, None)
            }
            NewContent::Sealed { form, bytes } => {
                if bytes.is_empty() || bytes.len() > MAX_SEALED {
                    return Err(NotifyError::Invalid(format!("sealed content is 1 to {MAX_SEALED} bytes")));
                }
                let to = match &form {
                    SealedForm::Stream { space, person } => {
                        if space.is_empty() || person.is_empty() || space.len() > 200 || person.len() > 200 {
                            return Err(NotifyError::Invalid("a sealed notice names its space and person".into()));
                        }
                        Some(json!({ "space": space, "person": person }))
                    }
                    SealedForm::OpenPgp => None,
                };
                (String::new(), None, Some((form, bytes)), to)
            }
        };
        let language =
            if language.is_empty() { info.languages.first().cloned().unwrap_or_else(|| "en".into()) } else { language };
        let prefs = self.effective_with(tx, &info, &notice.recipient, &notice.program, &kind).await?;
        let mut plan = policy::decide(&policy::NoticeHead { urgency, expires: notice.expires }, &prefs, at);
        if info.address.is_none() || !self.sends_mail() {
            plan.mail = None;
        }
        if self.inner.pusher.is_none() {
            plan.push = None;
        }
        if plan.mail == Some(policy::When::Now) && !kind.security && urgency != Urgency::Urgent {
            let most = u32::try_from(self.inner.limits.mails_per_hour).unwrap_or(0);
            let sent = deliveries()
                .by("mailed")
                .when(is("recipient", &notice.recipient))
                .when(is("security", false))
                .when(above("updated", at - SignedDuration::from_hours(1)));
            if tx.count(sent, most).await? >= u64::from(most) {
                plan.mail = policy::next_collection(Cadence::Hourly, &prefs.zone, at).map(policy::When::Collect);
            }
        }
        let modseq = bump(tx, &notice.recipient).await?;
        // While one of its subject is on its way, no other is made: it is the newest – or among the newest, where the
        // clocks of several processes differ.
        let newest = notices()
            .by("subject")
            .when(is("recipient", &notice.recipient))
            .when(is("program", &notice.program))
            .when(is("kind", &notice.kind))
            .when(is("subject", &notice.subject))
            .backwards()
            .limit(8);
        let newest = tx.find(newest.read(&["id", "urgency"])).await?;
        let ids = newest.iter().map(|row| row.get("id")).collect::<Result<Vec<Uuid>, _>>()?;
        let mut previous = None;
        if !ids.is_empty() {
            let waiting = deliveries().all().when(one_of("notice_id", ids)).when(one_of("state", OPEN));
            if let Some(waiting) = tx.first(waiting.read(&["notice_id"])).await? {
                let id: Uuid = waiting.get("notice_id")?;
                previous = newest.into_iter().find(|row| row.get::<Uuid>("id").is_ok_and(|found| found == id));
            }
        }
        let (id, urgency) = match &previous {
            Some(row) => {
                let old = Urgency::parse(&row.get::<String>("urgency")?);
                (row.get("id")?, old.map_or(urgency, |old| old.max(urgency)))
            }
            None => (id, urgency),
        };
        let (content, sealed_form) = match (plain, sealed) {
            (Some(plain), _) => {
                (self.inner.sealer.seal(info.tenant, id, plain.as_bytes()).await.map_err(NotifyError::Seal)?, None)
            }
            (None, Some((form, bytes))) => (bytes, Some(form.name())),
            (None, None) => unreachable!("content is either"),
        };
        if previous.is_some() {
            let changes = kernoid_db::Changes::new()
                .set("urgency", urgency.as_str())
                .set("content", content)
                .set("sealed", sealed_form)
                .set("sealed_to", sealed_to)
                .set("language", language)
                .set("created", at)
                .set("expires", notice.expires)
                .set("is_read", false)
                .set("is_archived", false)
                .clear("archived_at")
                .set("modseq", modseq);
            tx.change(notices().at([id]), changes).await?;
            // One that is being sent right now loses its lease with this: what it sent was the older content.
            tx.remove_all(open(id)).await?;
        } else {
            let object = Object::new()
                .set("id", id)
                .set("recipient", &notice.recipient)
                .set("tenant_id", info.tenant)
                .set("program", &notice.program)
                .set("kind", &notice.kind)
                .set("subject", &notice.subject)
                .set("urgency", urgency.as_str())
                .set("content", content)
                .set("sealed", sealed_form)
                .set("sealed_to", sealed_to)
                .set("language", language)
                .set("created", at)
                .set("expires", notice.expires)
                .set("created_modseq", modseq)
                .set("modseq", modseq);
            if !tx.insert(notices(), object).await? {
                return Err(Error::Taken.into());
            }
        }
        let mut woken = Vec::new();
        for (channel, when) in [("push", plan.push), ("mail", plan.mail)] {
            let Some(when) = when else { continue };
            let state = if matches!(when, policy::When::Collect(_)) { "collected" } else { "waiting" };
            let due = when.due(at);
            let object = Object::new()
                .set("notice_id", id)
                .set("channel", channel)
                .set("recipient", &notice.recipient)
                .set("state", state)
                .set("due", due)
                .set("security", kind.security && channel == "mail")
                .set("updated", now());
            tx.put(deliveries(), object).await?;
            if !woken.contains(&(due, state)) {
                self.wake(tx, &notice.recipient, due, state == "collected").await?;
                woken.push((due, state));
            }
        }
        announce(tx, &notice.recipient).await?;
        Ok(id)
    }

    // The inbox

    /// The inbox's state.
    pub async fn state(&self, recipient: &str) -> Result<i64> {
        let row = self.inner.db.get(recipients().at([recipient]).read(&["modseq"])).await?;
        Ok(row.map(|row| row.get("modseq")).transpose()?.unwrap_or(0))
    }

    /// A page of the inbox, newest first.
    pub async fn inbox(&self, recipient: &str, query: InboxQuery) -> Result<Page> {
        let limit = if query.limit <= 0 { 100 } else { query.limit.min(500) };
        let position = query.position.max(0);
        let here = Timestamp::now();
        let mut inbox = newest(recipient).when(any([empty("expires"), above("expires", here)]));
        if !query.with_archived {
            inbox = inbox.when(is("is_archived", false));
        }
        if query.unread_only {
            inbox = inbox.when(is("is_read", false));
        }
        let total = i64::try_from(self.inner.db.count(inbox.clone(), u32::MAX).await?).unwrap_or(i64::MAX);
        // A position is what JMAP and the REST API ask by (RFC 8620, 5.5); it is reached from key to key.
        let mut ids = Vec::new();
        let (mut skip, mut last) = (position, None::<(Timestamp, Uuid)>);
        while position < total && (ids.len() as i64) < limit {
            let wanted = (skip + limit - ids.len() as i64).min(PAGE);
            let mut page = inbox.clone().read(&["created", "id"]).limit(wanted as u32);
            if let Some((created, id)) = last {
                page = page.after([Kept::from(created), Kept::from(id)]);
            }
            let rows = self.inner.db.find(page).await?;
            for row in &rows {
                let id = row.get("id")?;
                last = Some((row.get("created")?, id));
                if skip > 0 { skip -= 1 } else { ids.push(id) }
            }
            if (rows.len() as i64) < wanted {
                break;
            }
        }
        Ok(Page { ids, total, position })
    }

    /// Notices of the inbox by id; ids of others are left out.
    pub async fn get(&self, recipient: &str, ids: Option<&[Uuid]>) -> Result<Vec<Notice>> {
        let mut rows = match ids {
            None => self.inner.db.find(newest(recipient).limit(MOST)).await?,
            Some(ids) => {
                let mut rows = Vec::new();
                for ids in ids.chunks(MOST as usize) {
                    let some = notices().all().when(one_of("id", ids.iter().copied()));
                    rows.extend(self.inner.db.find(some.when(is("recipient", recipient))).await?);
                }
                rows
            }
        };
        let mut found = Vec::with_capacity(rows.len());
        for row in &rows {
            found.push((row.get::<Timestamp>("created")?, row.get::<Uuid>("id")?));
        }
        let mut states: BTreeMap<Uuid, BTreeMap<Channel, DeliveryState>> = BTreeMap::new();
        for ids in found.chunks(MOST as usize) {
            let find = deliveries().all().when(one_of("notice_id", ids.iter().map(|(_, id)| *id)));
            for row in self.inner.db.find(find.read(&["notice_id", "channel", "state"])).await? {
                let channel = if row.get::<String>("channel")? == "push" { Channel::Push } else { Channel::Mail };
                let state = DeliveryState::parse(&row.get::<String>("state")?);
                states.entry(row.get("notice_id")?).or_default().insert(channel, state);
            }
        }
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|a, b| found[*b].cmp(&found[*a]));
        order.dedup_by_key(|place| found[*place].1);
        let mut notices = Vec::with_capacity(rows.len().min(MOST as usize));
        for place in order.into_iter().take(MOST as usize) {
            let (row, (created, id)) = (&mut rows[place], found[place]);
            notices.push(Notice {
                id,
                recipient: recipient.to_owned(),
                content: self.content(row).await?,
                program: row.take("program")?,
                kind: row.take("kind")?,
                subject: row.take("subject")?,
                urgency: Urgency::parse(&row.get::<String>("urgency")?).unwrap_or(Urgency::Normal),
                language: row.take("language")?,
                created,
                expires: row.get("expires")?,
                is_read: row.get("is_read")?,
                is_archived: row.get("is_archived")?,
                delivery: states.remove(&id).unwrap_or_default(),
            });
        }
        Ok(notices)
    }

    /// The content of a stored notice, opened unless its sender sealed it.
    async fn content(&self, row: &Row) -> Result<Content> {
        let kept: Vec<u8> = row.get("content")?;
        let Some(form) = row.get::<Option<String>>("sealed")? else {
            let plain = self.inner.sealer.open(row.get("tenant_id")?, row.get("id")?, &kept).await;
            return plain_content(&plain.map_err(NotifyError::Seal)?);
        };
        let form = match (form.as_str(), row.get::<Option<Value>>("sealed_to")?) {
            ("stream", Some(to)) => SealedForm::Stream {
                space: to["space"].as_str().unwrap_or_default().to_owned(),
                person: to["person"].as_str().unwrap_or_default().to_owned(),
            },
            _ => SealedForm::OpenPgp,
        };
        Ok(Content::Sealed { form, bytes: kept })
    }

    /// What changed since `since`, at most `max` notices (RFC 8620, 5.2): a change of more at once is
    /// `cannotCalculateChanges`.
    pub async fn changes(&self, recipient: &str, since: i64, max: Option<usize>) -> Result<Changes> {
        let cannot = || NotifyError::Invalid("cannotCalculateChanges".into());
        // Read first: what happens from here on is later than the state told, and told the next time.
        let row = self.inner.db.get(recipients().at([recipient])).await?;
        let (state, floor) = match row {
            Some(row) => (row.get("modseq")?, row.get("floor")?),
            None => (0, 0),
        };
        let page = JournalPage::new(since, floor, state, max).ok_or_else(cannot)?;
        // The inbox is its own journal: a notice knows when it was made and when it changed last. The first of each
        // kind of change, together, hold the first of all.
        let most = page.rows();
        let within = |find: Find, field: &'static str| {
            let find = find.when(is("recipient", recipient)).when(above(field, since)).when(at_most(field, state));
            find.limit(u32::try_from(most).unwrap_or(u32::MAX))
        };
        let mut rows = Vec::new();
        let made = within(notices().by("made"), "created_modseq").read(&["id", "created_modseq"]);
        for row in self.inner.db.find(made).await? {
            rows.push(Entry { modseq: row.get("created_modseq")?, id: row.get("id")?, change: Change::Created });
        }
        let changed = within(notices().by("changed"), "modseq").read(&["id", "created_modseq", "modseq"]);
        for row in self.inner.db.find(changed).await? {
            let modseq = row.get("modseq")?;
            // Not changed since it was made: told as created already.
            if modseq > row.get::<i64>("created_modseq")? {
                rows.push(Entry { modseq, id: row.get("id")?, change: Change::Updated });
            }
        }
        for row in self.inner.db.find(within(destroyed().by("changed"), "modseq")).await? {
            rows.push(Entry { modseq: row.get("modseq")?, id: row.get("id")?, change: Change::Destroyed });
        }
        rows.sort_by_key(|row| (row.modseq, row.id));
        rows.truncate(usize::try_from(most).unwrap_or(usize::MAX));
        page.fold(rows).ok_or_else(cannot)
    }

    /// Marks notices read or archived; which were found.
    pub async fn mark(&self, recipient: &str, ids: &[Uuid], mark: Mark) -> Result<Vec<Uuid>> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            let modseq = bump(tx, recipient).await?;
            let found = theirs(tx, recipient, ids).await?;
            let mut changes = kernoid_db::Changes::new().set("modseq", modseq);
            if let Some(read) = mark.read {
                changes = changes.set("is_read", read);
            }
            if let Some(archived) = mark.archived {
                changes = changes.set("is_archived", archived);
                if !archived {
                    changes = changes.clear("archived_at");
                }
            }
            for ids in found.chunks(MOST as usize) {
                let some = notices().all().when(one_of("id", ids.iter().copied()));
                tx.change_all(some.clone(), changes.clone()).await?;
                if mark.archived == Some(true) {
                    // Archived before, it keeps its time.
                    let at = kernoid_db::Changes::new().set("archived_at", now());
                    tx.change_all(some.when(empty("archived_at")), at).await?;
                }
            }
            announce(tx, recipient).await?;
            Ok(found)
        })
    }

    /// Removes notices from the inbox; which were found. Refused if a hold keeps one of them.
    pub async fn destroy(&self, recipient: &str, ids: &[Uuid]) -> Result<Vec<Uuid>> {
        if !self.held(recipient, ids).await?.is_empty() {
            return Err(NotifyError::Held);
        }
        self.remove(recipient, ids).await
    }

    async fn held(&self, recipient: &str, ids: &[Uuid]) -> Result<Vec<Uuid>> {
        self.inner.recipients.held(recipient, ids).await.map_err(NotifyError::Holds)
    }

    async fn remove(&self, recipient: &str, ids: &[Uuid]) -> Result<Vec<Uuid>> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            let modseq = bump(tx, recipient).await?;
            let found = theirs(tx, recipient, ids).await?;
            for id in &found {
                tx.remove(notices().at([*id])).await?;
                let gone = Object::new().set("recipient", recipient).set("id", *id).set("modseq", modseq);
                tx.insert(destroyed(), gone.set("at", now())).await?;
            }
            announce(tx, recipient).await?;
            Ok(found)
        })
    }

    /// Removes notices that expired or were archived long enough ago, unless a hold keeps them, and prunes the journal; how
    /// many.
    pub async fn clean_up(&self, now: Timestamp) -> Result<u64> {
        let cut = now - KEEP_ARCHIVED;
        let expired = notices().by("expiring").when(below("expires", now));
        let archived = notices().by("archived").when(below("archived_at", cut)).when(is("is_archived", true));
        let mut removed = 0;
        for (find, by) in [(expired, "expires"), (archived, "archived_at")] {
            // Page by page: what is held stays where it is, and must not hide the rest.
            let mut after: Option<[Kept; 2]> = None;
            loop {
                let mut page = find.clone().read(&["recipient", "id", by]).limit(MOST);
                if let Some(after) = after.take() {
                    page = page.after(after);
                }
                let rows = self.inner.db.find(page).await?;
                let mut old: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
                for row in &rows {
                    old.entry(row.get("recipient")?).or_default().push(row.get("id")?);
                }
                for (recipient, mut ids) in old {
                    let held = self.held(&recipient, &ids).await?;
                    ids.retain(|id| !held.contains(id));
                    if !ids.is_empty() {
                        removed += self.remove(&recipient, &ids).await?.len() as u64;
                    }
                }
                match rows.last() {
                    Some(last) if rows.len() == MOST as usize => {
                        after = Some([last.value(by)?.clone(), last.value("id")?.clone()]);
                    }
                    _ => break,
                }
            }
        }
        // The journal of destroyed notices: changes before it can no longer be told.
        loop {
            let rows = self.inner.db.find(destroyed().by("old").when(below("at", cut)).limit(MOST)).await?;
            let mut gone: BTreeMap<String, (i64, Vec<Uuid>)> = BTreeMap::new();
            for row in &rows {
                let (top, ids) = gone.entry(row.get("recipient")?).or_default();
                *top = (*top).max(row.get("modseq")?);
                ids.push(row.get("id")?);
            }
            for (recipient, (top, ids)) in &gone {
                kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
                    let whose = recipients().at([recipient]).when(below("floor", *top));
                    tx.change(whose, kernoid_db::Changes::new().set("floor", *top)).await?;
                    let some = destroyed().all().when(is("recipient", recipient));
                    tx.remove_all(some.when(one_of("id", ids.iter().copied()))).await?;
                    Ok::<_, NotifyError>(())
                })?;
            }
            if rows.len() < MOST as usize {
                break;
            }
        }
        self.inner.db.remove_all(unsubscribes().by("created").when(below("created", cut))).await?;
        Ok(removed)
    }

    // Preferences

    /// The recipient's own preferences.
    pub async fn preferences(&self, recipient: &str) -> Result<Vec<Preference>> {
        self.layer("recipient", recipient).await
    }

    /// A tenant's defaults.
    pub async fn tenant_defaults(&self, tenant: Uuid) -> Result<Vec<Preference>> {
        self.layer("tenant", &tenant.to_string()).await
    }

    async fn layer(&self, scope: &str, id: &str) -> Result<Vec<Preference>> {
        let mut found = Vec::new();
        for row in self.inner.db.find(preferences_of(scope, id)).await? {
            if let Ok(setting) = serde_json::from_value(row.get("setting")?) {
                found.push(Preference { program: row.get("program")?, kind: row.get("kind")?, setting });
            }
        }
        Ok(found)
    }

    /// Sets the recipient's own preference for a program and kind (empty: every one); `None` removes it. A
    /// recipient's own layer says nothing of `mandatory` or `mailText`, which are the tenant's, and one for a kind the
    /// tenant made mandatory leaves none of its channels out ([`NotifyError::Mandatory`]). One for every kind may: it
    /// holds for the others.
    pub async fn set_preference(
        &self,
        recipient: &str,
        program: &str,
        kind: &str,
        setting: Option<Setting>,
    ) -> Result<()> {
        if let Some(setting) = &setting
            && (setting.mandatory.is_some() || setting.mail_text.is_some())
        {
            return Err(NotifyError::Invalid("mandatory and mailText are the tenant's".into()));
        }
        check_scope(program, kind, setting.as_ref())?;
        if !kind.is_empty()
            && let Some(Setting { channels: Some(channels), .. }) = &setting
        {
            match self.effective(recipient, program, kind).await {
                Ok(effective) if !effective.required.is_subset(channels) => return Err(NotifyError::Mandatory),
                Ok(_) | Err(NotifyError::UnknownKind(_) | NotifyError::UnknownRecipient) => {}
                Err(error) => return Err(error),
            }
        }
        self.set_layer("recipient", recipient, program, kind, setting.as_ref()).await
    }

    /// Whether a tenant's default can hold: `mandatory` only where a kind it is for may be ([`KindSpec::may_be_mandatory`]).
    pub async fn check_tenant_default(&self, program: &str, kind: &str, setting: Option<&Setting>) -> Result<()> {
        check_scope(program, kind, setting)?;
        if setting.and_then(|setting| setting.mandatory) != Some(true) {
            return Ok(());
        }
        let mut kinds = self.kinds((!program.is_empty()).then_some(program)).await?;
        kinds.retain(|declared| kind.is_empty() || declared.spec.name == kind);
        if kinds.iter().any(|declared| declared.spec.may_be_mandatory) {
            Ok(())
        } else if kind.is_empty() {
            Err(NotifyError::Invalid("no kind this is for may be made mandatory (mayBeMandatory)".into()))
        } else if kinds.is_empty() {
            Err(NotifyError::UnknownKind(format!("{program}/{kind}")))
        } else {
            Err(NotifyError::Invalid(format!("{program}/{kind} may not be made mandatory (mayBeMandatory)")))
        }
    }

    /// Sets a tenant's default (the tenant's administrators; in kernoid through the tenant's events, which write the
    /// same row with [`write_preference`]).
    pub async fn set_tenant_default(
        &self,
        tenant: Uuid,
        program: &str,
        kind: &str,
        setting: Option<Setting>,
    ) -> Result<()> {
        self.check_tenant_default(program, kind, setting.as_ref()).await?;
        self.set_layer("tenant", &tenant.to_string(), program, kind, setting.as_ref()).await
    }

    async fn set_layer(
        &self,
        scope: &str,
        id: &str,
        program: &str,
        kind: &str,
        setting: Option<&Setting>,
    ) -> Result<()> {
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            write_preference(tx, scope, id, program, kind, setting).await
        })
    }

    async fn effective_with(
        &self,
        tx: &mut Tx<'_>,
        info: &RecipientInfo,
        recipient: &str,
        program: &str,
        kind: &KindSpec,
    ) -> Result<Effective> {
        let tenant = info.tenant.map(|tenant| tenant.to_string()).unwrap_or_default();
        let mut layers = [Vec::new(), Vec::new()];
        for (scope, id, layer) in [("tenant", tenant.as_str(), 0), ("recipient", recipient, 1)] {
            let find = preferences_of(scope, id)
                .when(one_of("program", ["", program]))
                .when(one_of("kind", ["", kind.name.as_str()]));
            for row in tx.find(find).await? {
                let Ok(setting) = serde_json::from_value::<Setting>(row.get("setting")?) else { continue };
                let given = |name: &str| Ok::<_, Error>(u8::from(!row.get::<String>(name)?.is_empty()));
                layers[layer].push((given("program")? + given("kind")?, setting));
            }
        }
        let [mut tenant_layers, mut own_layers] = layers;
        tenant_layers.sort_by_key(|(rank, _)| *rank);
        own_layers.sort_by_key(|(rank, _)| *rank);
        let tenant: Vec<&Setting> = tenant_layers.iter().map(|(_, s)| s).collect();
        let own: Vec<&Setting> = own_layers.iter().map(|(_, s)| s).collect();
        Ok(policy::effective(kind, &tenant, &own))
    }

    /// The preferences that hold for a recipient and kind, as the account's settings show them.
    pub async fn effective(&self, recipient: &str, program: &str, kind: &str) -> Result<Effective> {
        let info = self
            .inner
            .recipients
            .lookup(recipient)
            .await
            .map_err(NotifyError::Invalid)?
            .ok_or(NotifyError::UnknownRecipient)?;
        kernoid_db::transaction!(self.inner.db, Isolation::Locked, |tx| {
            let declared = self.kind(tx, program, kind).await?;
            self.effective_with(tx, &info, recipient, program, &declared.spec).await
        })
    }

    /// One-click unsubscribe (RFC 8058): switches off mail of the token's kind for its recipient; false for a token
    /// that is unknown, [`NotifyError::Mandatory`] where the tenant requires mail of the kind. Mail of security kinds, and
    /// mail that is required, carries no token.
    pub async fn unsubscribe(&self, token: &str) -> Result<bool> {
        let Some(row) = self.inner.db.get(unsubscribes().at([&token_hash(token)[..]])).await? else {
            return Ok(false);
        };
        let (recipient, program, kind): (String, String, String) =
            (row.get("recipient")?, row.get("program")?, row.get("kind")?);
        let effective = match self.effective(&recipient, &program, &kind).await {
            Ok(effective) => effective,
            Err(NotifyError::UnknownKind(_) | NotifyError::UnknownRecipient) => return Ok(false),
            Err(error) => return Err(error),
        };
        if effective.required.contains(&Channel::Mail) {
            return Err(NotifyError::Mandatory);
        }
        let mut setting = self
            .preferences(&recipient)
            .await?
            .into_iter()
            .find(|p| p.program == program && p.kind == kind)
            .map(|p| p.setting)
            .unwrap_or_default();
        let mut channels = effective.channels;
        channels.remove(&Channel::Mail);
        setting.channels = Some(channels);
        self.set_preference(&recipient, &program, &kind, Some(setting)).await?;
        Ok(true)
    }
}

/// Writes a preference (or removes it) in a transaction of the program's own: for a tenant's defaults that follow from
/// its events.
pub async fn write_preference<'a>(
    transaction: impl Into<Tx<'a>>,
    scope: &str,
    id: &str,
    program: &str,
    kind: &str,
    setting: Option<&Setting>,
) -> Result<()> {
    let tx = &mut transaction.into();
    match setting {
        Some(setting) => {
            tx.put(preferences(), preference(scope, id, program, kind, setting)).await?;
        }
        None => {
            tx.remove(preferences().at([scope, id, program, kind])).await?;
        }
    }
    Ok(())
}

fn preference(scope: &str, id: &str, program: &str, kind: &str, setting: &Setting) -> Object {
    let value = serde_json::to_value(setting).unwrap_or(Value::Null);
    Object::new()
        .set("scope", scope)
        .set("scope_id", id)
        .set("program", program)
        .set("kind", kind)
        .set("setting", value)
}

/// Checks a preference's program, kind and time zone – what [`Notify::set_tenant_default`] checks, for a program
/// that writes tenant defaults through its own events ([`write_preference`]).
pub fn check_scope(program: &str, kind: &str, setting: Option<&Setting>) -> Result<()> {
    let name = |text: &str| text.is_empty() || policy::valid_name(text) || Uuid::parse_str(text).is_ok();
    if !name(program) || !policy::valid_name(kind) && !kind.is_empty() {
        return Err(NotifyError::Invalid("not a program or kind".into()));
    }
    if program.is_empty() && !kind.is_empty() {
        return Err(NotifyError::Invalid("a kind belongs to a program".into()));
    }
    if let Some(Setting { time_zone: Some(zone), .. }) = setting
        && kernoid_jobs::time_zone(zone).is_none()
    {
        return Err(NotifyError::Invalid(format!("{zone} is not a time zone")));
    }
    Ok(())
}

/// The most notices read or changed at once.
const MOST: u32 = 1000;
/// The most keys of an inbox read at once on the way to a position.
const PAGE: i64 = 1000;

/// An inbox, newest first.
fn newest(recipient: &str) -> Find {
    notices().by("newest").when(is("recipient", recipient))
}

/// The states of a delivery that is not over.
const OPEN: [&str; 2] = ["waiting", "collected"];

/// The deliveries of a notice that are not over.
fn open(notice: Uuid) -> Find {
    deliveries().all().when(is("notice_id", notice)).when(one_of("state", OPEN))
}

fn preferences_of(scope: &str, id: &str) -> Find {
    preferences().all().when(is("scope", scope)).when(is("scope_id", id))
}

/// Tells those who wait that an inbox changed, once the transaction is committed.
async fn announce(tx: &mut Tx<'_>, recipient: &str) -> Result<()> {
    Ok(tx.wake(recipients(), recipient).await?)
}

/// The next modseq of an inbox. Holds the inbox until the transaction ends: whoever changes one comes through here, or
/// locks it.
async fn bump(tx: &mut Tx<'_>, recipient: &str) -> Result<i64> {
    for _ in 0..2 {
        let next = kernoid_db::Changes::new().add("modseq", 1);
        if let Some(row) = tx.change(recipients().at([recipient]), next).await? {
            return Ok(row.get("modseq")?);
        }
        if tx.insert(recipients(), Object::new().set("recipient", recipient).set("modseq", 1)).await? {
            return Ok(1);
        }
        // Somebody else's first notice came in between.
    }
    Err(Error::Again.into())
}

/// Which of `ids` are notices of `recipient`.
async fn theirs(tx: &mut Tx<'_>, recipient: &str, ids: &[Uuid]) -> Result<Vec<Uuid>> {
    let mut found = Vec::new();
    for ids in ids.chunks(MOST as usize) {
        let find = notices().all().when(one_of("id", ids.iter().copied())).when(is("recipient", recipient));
        for row in tx.find(find.read(&["id"])).await? {
            found.push(row.get("id")?);
        }
    }
    Ok(found)
}

/// The texts in the first of `languages` the program gave, else English.
fn pick<'a>(texts: &'a BTreeMap<String, Texts>, languages: &[String]) -> Result<(String, &'a Texts)> {
    if !texts.contains_key("en") {
        return Err(NotifyError::Invalid("the texts need English".into()));
    }
    let language = languages.iter().find(|language| texts.contains_key(*language)).map_or("en", String::as_str);
    Ok((language.to_owned(), &texts[language]))
}

fn check_link(link: &str) -> Result<()> {
    if link.len() > MAX_LINK || !link.starts_with("https://") || link.chars().any(char::is_control) {
        return Err(NotifyError::Invalid("links are https".into()));
    }
    Ok(())
}

fn check_texts(texts: &Texts, link: Option<&str>) -> Result<()> {
    if texts.title.trim().is_empty() || texts.title.len() > MAX_TITLE || texts.text.len() > MAX_TEXT {
        return Err(NotifyError::Invalid(format!("a title of 1 to {MAX_TITLE} bytes, a text of at most {MAX_TEXT}")));
    }
    if texts.actions.len() > MAX_ACTIONS {
        return Err(NotifyError::Invalid(format!("at most {MAX_ACTIONS} actions")));
    }
    for action in &texts.actions {
        if action.label.trim().is_empty() || action.label.len() > 100 {
            return Err(NotifyError::Invalid("an action has a label".into()));
        }
        check_link(&action.link)?;
    }
    if let Some(link) = link {
        check_link(link)?;
    }
    Ok(())
}

/// The links of a notice: its program may link only to its own hosts (KPR 0019, Security considerations).
pub fn links(content: &NewContent) -> BTreeSet<&str> {
    match content {
        NewContent::Texts { texts, link } => link
            .iter()
            .map(String::as_str)
            .chain(texts.values().flat_map(|t| t.actions.iter().map(|a| a.link.as_str())))
            .collect(),
        NewContent::Sealed { .. } => BTreeSet::new(),
    }
}

fn plain_content(plain: &[u8]) -> Result<Content> {
    let value: Value = serde_json::from_slice(plain).map_err(|error| NotifyError::Seal(error.to_string()))?;
    let text = |name: &str| value[name].as_str().unwrap_or_default().to_owned();
    Ok(Content::Plain {
        title: text("title"),
        text: text("text"),
        link: value["link"].as_str().map(str::to_owned),
        actions: serde_json::from_value(value["actions"].clone()).unwrap_or_default(),
    })
}

/// The hash a one-click unsubscribe token is stored as.
fn token_hash(token: &str) -> [u8; 32] {
    kernoid_crypt::secret::lookup_hash(token)
}

impl Notice {
    /// The notice as JMAP's `Notification` (KPR 0019, 5) – the REST API shows the same object.
    pub fn to_json(&self) -> Value {
        let (title, text, link, actions, sealed, form) = match &self.content {
            Content::Plain { title, text, link, actions } => {
                (json!(title), json!(text), json!(link), json!(actions), Value::Null, Value::Null)
            }
            Content::Sealed { form, bytes } => (
                Value::Null,
                Value::Null,
                Value::Null,
                json!([]),
                json!(kernoid_codec::base64::URL_SAFE_NO_PAD.encode(bytes)),
                serde_json::to_value(form).unwrap_or(Value::Null),
            ),
        };
        let delivery: serde_json::Map<String, Value> = self
            .delivery
            .iter()
            .map(|(channel, state)| (channel.as_str().to_owned(), serde_json::to_value(state).unwrap_or(Value::Null)))
            .collect();
        json!({
            "id": self.id.to_string(),
            "program": self.program,
            "kind": self.kind,
            "subject": self.subject,
            "urgency": self.urgency.as_str(),
            "title": title,
            "text": text,
            "link": link,
            "actions": actions,
            "sealed": sealed,
            "sealedForm": form,
            "language": self.language,
            "created": self.created.to_string(),
            "expires": self.expires.map(|t| t.to_string()),
            "isRead": self.is_read,
            "isArchived": self.is_archived,
            "delivery": delivery,
        })
    }
}

/// What a program sends over HTTP (`POST /v1/notify/notices`, KPR 0019, 4): texts by language, or sealed content.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sent {
    pub recipient: String,
    pub kind: String,
    pub subject: String,
    #[serde(default)]
    pub urgency: Option<Urgency>,
    #[serde(default)]
    pub texts: Option<BTreeMap<String, Texts>>,
    #[serde(default)]
    pub link: Option<String>,
    /// Sealed content: `form` as [`SealedForm`], `bytes` base64url.
    #[serde(default)]
    pub sealed: Option<SentSealed>,
    #[serde(default)]
    pub expires: Option<Timestamp>,
}

/// Sealed content as a program sends it: the members of its [`SealedForm`] and the bytes, in base64url.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "form", rename_all = "lowercase", deny_unknown_fields)]
pub enum SentSealed {
    Stream {
        space: String,
        person: String,
        bytes: String,
    },
    #[serde(rename = "openpgp")]
    OpenPgp {
        bytes: String,
    },
}

impl SentSealed {
    fn parts(self) -> (SealedForm, String) {
        match self {
            Self::Stream { space, person, bytes } => (SealedForm::Stream { space, person }, bytes),
            Self::OpenPgp { bytes } => (SealedForm::OpenPgp, bytes),
        }
    }
}

impl Sent {
    /// The notice of `program`: texts or sealed content, exactly one.
    pub fn into_notice(self, program: &str) -> Result<NewNotice> {
        let content = match (self.texts, self.sealed.map(SentSealed::parts)) {
            (Some(texts), None) => NewContent::Texts { texts, link: self.link },
            (None, Some((form, bytes))) if self.link.is_none() => NewContent::Sealed {
                form,
                bytes: kernoid_codec::base64::URL_SAFE_NO_PAD
                    .decode(bytes.trim_end_matches('='))
                    .map_err(|_| NotifyError::Invalid("sealed bytes are base64url".into()))?,
            },
            _ => {
                return Err(NotifyError::Invalid(
                    "a notice has texts or sealed content, and a link only with texts".into(),
                ));
            }
        };
        Ok(NewNotice {
            recipient: self.recipient,
            program: program.to_owned(),
            kind: self.kind,
            subject: self.subject,
            urgency: self.urgency,
            content,
            expires: self.expires,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_a_program_sends_holds_nothing_else() {
        let sent = |sealed: serde_json::Value| {
            let notice = serde_json::json!({ "recipient": "r", "kind": "k", "subject": "a:1", "sealed": sealed });
            serde_json::from_value::<super::Sent>(notice).map_err(|error| error.to_string())
        };
        let stream = serde_json::json!({ "form": "stream", "space": "s", "person": "p", "bytes": "AA" });
        assert!(matches!(
            sent(stream).unwrap().into_notice("shop").unwrap().content,
            super::NewContent::Sealed { form: super::SealedForm::Stream { .. }, bytes } if bytes == [0]
        ));
        assert!(sent(serde_json::json!({ "form": "openpgp", "bytes": "AA" })).is_ok());
        let more = sent(serde_json::json!({ "form": "openpgp", "bytes": "AA", "key": "x" })).unwrap_err();
        assert!(more.contains("unknown field `key`"), "{more}");
    }

    /// Unsubscribe links sent before keep working: their tokens are found by SHA-256.
    #[test]
    fn token_hashes_stay_as_they_were() {
        let hash = super::token_hash("unsubscribe-token");
        assert_eq!(
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "2806cdfa86dc2789840607284093785a68f9405f47a0840150482066488df1e1"
        );
    }
}
