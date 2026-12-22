// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications (KPR 0019): telling a person something – "an approval is waiting" – on the channel they chose: the
//! inbox in the app, push, mail. For kernoid and for any program that sends through it, or takes this crate into its
//! own process and database (KPR 0014, 1): recipients are opaque text, and what the crate needs of the world – who a
//! recipient is, how content is sealed, how mail and push go out – it asks through traits ([`Recipients`],
//! [`Sealer`], [`Mailer`], [`Pusher`]).
//!
//! - A program **declares** its kinds ([`Notify::declare`]) and **sends** notices ([`Notify::send`]) in its own
//!   transaction. Notices are data, not events (KPR 0019, 1).
//! - What happens to a notice is decided by the pure functions of [`policy`] from the kind's defaults, the tenant's
//!   and the recipient's preferences; the deliveries it plans are stored and sent by jobs ([`Notify::with_jobs`]) or by
//!   [`Notify::deliver_due`].
//! - The inbox has a journal of changes (`modseq`) for JMAP's `Notification/changes`.

mod deliver;
mod mail;
pub mod policy;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use futures_util::future::BoxFuture;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

#[cfg(feature = "jobs")]
pub use deliver::DELIVER;
pub use deliver::Round;
pub use policy::{Cadence, Channel, Day, Effective, KindSpec, Quiet, Setting, Urgency};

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
    #[error("sealing: {0}")]
    Seal(String),
    #[error("the database: {0}")]
    Database(#[from] sqlx::Error),
    #[cfg(feature = "jobs")]
    #[error("the queue: {0}")]
    Queue(#[from] crate::jobs::QueueError),
}

pub type Result<T, E = NotifyError> = std::result::Result<T, E>;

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
pub trait Mailer: Send + Sync {
    fn send<'a>(
        &'a self,
        tenant: Option<Uuid>,
        from: &'a str,
        to: &'a str,
        raw: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), MailFailure>>;
}

/// Wakes a recipient's devices: a `StateChange` of the type `Notification` (KPR 0019, 2) with the inbox's state.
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

/// What changed in an inbox since a state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    pub old_state: i64,
    pub new_state: i64,
    pub has_more: bool,
    pub created: Vec<Uuid>,
    pub updated: Vec<Uuid>,
    pub destroyed: Vec<Uuid>,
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

/// Notifications of one installation – or of one program that takes them in.
#[derive(Clone)]
pub struct Notify {
    inner: Arc<Inner>,
}

struct Inner {
    pool: PgPool,
    recipients: Arc<dyn Recipients>,
    sealer: Arc<dyn Sealer>,
    mailer: Option<Arc<dyn Mailer>>,
    pusher: Option<Arc<dyn Pusher>>,
    /// The sender of mail.
    from: Option<String>,
    limits: Limits,
    /// Whether changes are announced on `kernoid_mail` (kernoid: recipients are account ids, and JMAP's push follows).
    mail_events: bool,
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
    pub fn new(pool: PgPool, recipients: Arc<dyn Recipients>, sealer: Arc<dyn Sealer>) -> Self {
        Self {
            inner: Arc::new(Inner {
                pool,
                recipients,
                sealer,
                mailer: None,
                pusher: None,
                from: None,
                limits: Limits::default(),
                mail_events: false,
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

    /// Announces every change of an inbox on PostgreSQL's `kernoid_mail`, as kernoid's other data does.
    pub fn with_mail_events(self) -> Self {
        self.change(|inner| inner.mail_events = true)
    }

    /// Deliveries become jobs of `queue`, which must be in the database of the transactions `send` is given: a worker
    /// handles [`DELIVER`] with [`Notify::deliver_job`].
    #[cfg(feature = "jobs")]
    pub fn with_jobs(self, queue: crate::jobs::Queue) -> Self {
        self.change(|inner| inner.queue = Some(queue))
    }

    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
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
        let mut tx = self.inner.pool.begin().await?;
        for kind in kinds {
            let spec = serde_json::to_value(kind).map_err(|error| NotifyError::Invalid(error.to_string()))?;
            sqlx::query!(
                "INSERT INTO notify_kinds (program, kind, program_name, spec) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (program, kind) DO UPDATE SET program_name = $3, spec = $4, declared_at = now()",
                program,
                kind.name,
                program_name,
                spec,
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The kinds of `program`, or of every program.
    pub async fn kinds(&self, program: Option<&str>) -> Result<Vec<DeclaredKind>> {
        let rows = sqlx::query!(
            "SELECT program, program_name, spec FROM notify_kinds WHERE $1::text IS NULL OR program = $1
             ORDER BY program, kind",
            program,
        )
        .fetch_all(&self.inner.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let spec = serde_json::from_value(row.spec).ok()?;
                Some(DeclaredKind { program: row.program, program_name: row.program_name, spec })
            })
            .collect())
    }

    async fn kind(&self, connection: &mut PgConnection, program: &str, kind: &str) -> Result<DeclaredKind> {
        let row =
            sqlx::query!("SELECT program_name, spec FROM notify_kinds WHERE program = $1 AND kind = $2", program, kind)
                .fetch_optional(connection)
                .await?
                .ok_or_else(|| NotifyError::UnknownKind(format!("{program}/{kind}")))?;
        let spec = serde_json::from_value(row.spec).map_err(|error| NotifyError::Invalid(error.to_string()))?;
        Ok(DeclaredKind { program: program.to_owned(), program_name: row.program_name, spec })
    }

    // Sending

    /// Sends a notice in the caller's transaction: it exists with its cause or not at all, and so do its deliveries.
    /// One with the same recipient, program, kind and subject as an undelivered one replaces that one (newer content,
    /// the higher urgency) and keeps its id.
    pub async fn send(&self, tx: &mut PgConnection, notice: NewNotice) -> Result<Uuid> {
        let now = Timestamp::now();
        let declared = self.kind(tx, &notice.program, &notice.kind).await?;
        let kind = declared.spec;
        if notice.subject.is_empty() || notice.subject.len() > 500 || !notice.subject.contains(':') {
            return Err(NotifyError::Invalid("the subject is type:id".into()));
        }
        if notice.expires.is_some_and(|expires| expires <= now) {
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
            let today = sqlx::query_scalar!(
                r#"SELECT count(*) AS "count!" FROM notify_notices
                   WHERE program = $1 AND recipient = $2 AND created > $3"#,
                notice.program,
                notice.recipient,
                (now - SignedDuration::from_hours(24)).to_sqlx(),
            )
            .fetch_one(&mut *tx)
            .await?;
            if today >= self.inner.limits.notices_per_day {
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
        let mut plan = policy::decide(&policy::NoticeHead { urgency, expires: notice.expires }, &prefs, now);
        if info.address.is_none() || !self.sends_mail() {
            plan.mail = None;
        }
        if self.inner.pusher.is_none() {
            plan.push = None;
        }
        if plan.mail == Some(policy::When::Now) && !kind.security && urgency != Urgency::Urgent {
            let sent = sqlx::query_scalar!(
                r#"SELECT count(*) AS "count!" FROM notify_deliveries d JOIN notify_notices n ON n.id = d.notice_id
                   WHERE n.recipient = $1 AND d.channel = 'mail' AND d.state = 'sent' AND NOT d.security
                     AND d.updated > $2"#,
                notice.recipient,
                (now - SignedDuration::from_hours(1)).to_sqlx(),
            )
            .fetch_one(&mut *tx)
            .await?;
            if sent >= self.inner.limits.mails_per_hour {
                plan.mail = policy::next_collection(Cadence::Hourly, &prefs.zone, now).map(policy::When::Collect);
            }
        }
        let modseq = bump(tx, &notice.recipient).await?;
        let previous = sqlx::query!(
            "SELECT n.id, n.urgency FROM notify_notices n
             WHERE n.recipient = $1 AND n.program = $2 AND n.kind = $3 AND n.subject = $4
               AND EXISTS (SELECT 1 FROM notify_deliveries d WHERE d.notice_id = n.id AND d.state IN ('waiting', 'collected'))
             ORDER BY n.created DESC LIMIT 1 FOR UPDATE",
            notice.recipient,
            notice.program,
            notice.kind,
            notice.subject,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (id, urgency) = match previous {
            Some(row) => (row.id, Urgency::parse(&row.urgency).map_or(urgency, |old| old.max(urgency))),
            None => (id, urgency),
        };
        let (content, sealed_form) = match (plain, sealed) {
            (Some(plain), _) => {
                (self.inner.sealer.seal(info.tenant, id, plain.as_bytes()).await.map_err(NotifyError::Seal)?, None)
            }
            (None, Some((form, bytes))) => (bytes, Some(form.name())),
            (None, None) => unreachable!("content is either"),
        };
        let replaced = sqlx::query!(
            "UPDATE notify_notices SET urgency = $2, content = $3, sealed = $4, sealed_to = $5, language = $6,
                    created = $7, expires = $8, is_read = false, is_archived = false, archived_at = NULL, modseq = $9
             WHERE id = $1",
            id,
            urgency.as_str(),
            content,
            sealed_form,
            sealed_to,
            language,
            now.to_sqlx(),
            notice.expires.map(|t| t.to_sqlx()),
            modseq,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if replaced {
            sqlx::query!(
                "DELETE FROM notify_deliveries WHERE notice_id = $1 AND state IN ('waiting', 'collected')",
                id
            )
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query!(
                "INSERT INTO notify_notices (id, recipient, tenant_id, program, kind, subject, urgency, content, sealed,
                                             sealed_to, language, created, expires, created_modseq, modseq)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)",
                id,
                notice.recipient,
                info.tenant,
                notice.program,
                notice.kind,
                notice.subject,
                urgency.as_str(),
                content,
                sealed_form,
                sealed_to,
                language,
                now.to_sqlx(),
                notice.expires.map(|t| t.to_sqlx()),
                modseq,
            )
            .execute(&mut *tx)
            .await?;
        }
        let mut woken = Vec::new();
        for (channel, when) in [("push", plan.push), ("mail", plan.mail)] {
            let Some(when) = when else { continue };
            let state = if matches!(when, policy::When::Collect(_)) { "collected" } else { "waiting" };
            sqlx::query!(
                "INSERT INTO notify_deliveries (notice_id, channel, state, due, security) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (notice_id, channel) DO UPDATE SET state = $3, due = $4, security = $5, attempts = 0,
                                                                updated = now()",
                id,
                channel,
                state,
                when.due(now).to_sqlx(),
                kind.security && channel == "mail",
            )
            .execute(&mut *tx)
            .await?;
            let due = when.due(now);
            if !woken.contains(&(due, state)) {
                self.wake(tx, &notice.recipient, due, state == "collected").await?;
                woken.push((due, state));
            }
        }
        self.announce(tx, &notice.recipient).await?;
        Ok(id)
    }

    async fn announce(&self, connection: &mut PgConnection, recipient: &str) -> Result<()> {
        if self.inner.mail_events {
            sqlx::query!("SELECT pg_notify('kernoid_mail', $1)", recipient).execute(connection).await?;
        }
        Ok(())
    }

    // The inbox

    /// The inbox's state.
    pub async fn state(&self, recipient: &str) -> Result<i64> {
        Ok(sqlx::query_scalar!("SELECT modseq FROM notify_recipients WHERE recipient = $1", recipient)
            .fetch_optional(&self.inner.pool)
            .await?
            .unwrap_or(0))
    }

    /// A page of the inbox, newest first.
    pub async fn inbox(&self, recipient: &str, query: InboxQuery) -> Result<Page> {
        let limit = if query.limit <= 0 { 100 } else { query.limit.min(500) };
        let position = query.position.max(0);
        let now = Timestamp::now().to_sqlx();
        let ids = sqlx::query_scalar!(
            "SELECT id FROM notify_notices
             WHERE recipient = $1 AND ($2 OR NOT is_archived) AND (NOT $3 OR NOT is_read)
               AND (expires IS NULL OR expires > $4)
             ORDER BY created DESC, id DESC OFFSET $5 LIMIT $6",
            recipient,
            query.with_archived,
            query.unread_only,
            now,
            position,
            limit,
        )
        .fetch_all(&self.inner.pool)
        .await?;
        let total = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM notify_notices
               WHERE recipient = $1 AND ($2 OR NOT is_archived) AND (NOT $3 OR NOT is_read)
                 AND (expires IS NULL OR expires > $4)"#,
            recipient,
            query.with_archived,
            query.unread_only,
            now,
        )
        .fetch_one(&self.inner.pool)
        .await?;
        Ok(Page { ids, total, position })
    }

    /// Notices of the inbox by id; ids of others are left out.
    pub async fn get(&self, recipient: &str, ids: Option<&[Uuid]>) -> Result<Vec<Notice>> {
        let rows = sqlx::query!(
            "SELECT id, tenant_id, program, kind, subject, urgency, content, sealed, sealed_to, language, created, expires,
                    is_read, is_archived
             FROM notify_notices WHERE recipient = $1 AND ($2::uuid[] IS NULL OR id = ANY($2))
             ORDER BY created DESC, id DESC LIMIT 1000",
            recipient,
            ids as Option<&[Uuid]>,
        )
        .fetch_all(&self.inner.pool)
        .await?;
        let found: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
        let deliveries =
            sqlx::query!("SELECT notice_id, channel, state FROM notify_deliveries WHERE notice_id = ANY($1)", &found)
                .fetch_all(&self.inner.pool)
                .await?;
        let mut notices = Vec::with_capacity(rows.len());
        for row in rows {
            let content = match row.sealed.as_deref() {
                Some(form) => Content::Sealed {
                    form: match (form, row.sealed_to) {
                        ("stream", Some(to)) => SealedForm::Stream {
                            space: to["space"].as_str().unwrap_or_default().to_owned(),
                            person: to["person"].as_str().unwrap_or_default().to_owned(),
                        },
                        _ => SealedForm::OpenPgp,
                    },
                    bytes: row.content,
                },
                None => {
                    let plain =
                        self.inner.sealer.open(row.tenant_id, row.id, &row.content).await.map_err(NotifyError::Seal)?;
                    plain_content(&plain)?
                }
            };
            let delivery = deliveries
                .iter()
                .filter(|d| d.notice_id == row.id)
                .map(|d| {
                    let channel = if d.channel == "push" { Channel::Push } else { Channel::Mail };
                    (channel, DeliveryState::parse(&d.state))
                })
                .collect();
            notices.push(Notice {
                id: row.id,
                recipient: recipient.to_owned(),
                program: row.program,
                kind: row.kind,
                subject: row.subject,
                urgency: Urgency::parse(&row.urgency).unwrap_or(Urgency::Normal),
                content,
                language: row.language,
                created: row.created.to_jiff(),
                expires: row.expires.map(|t| t.to_jiff()),
                is_read: row.is_read,
                is_archived: row.is_archived,
                delivery,
            });
        }
        Ok(notices)
    }

    /// What changed since `since`, at most `max` ids.
    pub async fn changes(&self, recipient: &str, since: i64, max: usize) -> Result<Changes> {
        let row = sqlx::query!("SELECT modseq, floor FROM notify_recipients WHERE recipient = $1", recipient)
            .fetch_optional(&self.inner.pool)
            .await?;
        let (state, floor) = row.map_or((0, 0), |row| (row.modseq, row.floor));
        if since > state || since < floor {
            return Err(NotifyError::Invalid("cannotCalculateChanges".into()));
        }
        let max = max.clamp(1, 1000) as i64;
        let changed = sqlx::query!(
            "SELECT id, created_modseq, modseq FROM notify_notices WHERE recipient = $1 AND modseq > $2
             ORDER BY modseq LIMIT $3",
            recipient,
            since,
            max + 1,
        )
        .fetch_all(&self.inner.pool)
        .await?;
        let destroyed = sqlx::query!(
            "SELECT id, modseq FROM notify_destroyed WHERE recipient = $1 AND modseq > $2 ORDER BY modseq LIMIT $3",
            recipient,
            since,
            max + 1,
        )
        .fetch_all(&self.inner.pool)
        .await?;
        // Merge by modseq, up to `max`.
        let mut all: Vec<(i64, Uuid, u8)> = changed
            .iter()
            .map(|row| (row.modseq, row.id, u8::from(row.created_modseq <= since)))
            .chain(destroyed.iter().map(|row| (row.modseq, row.id, 2)))
            .collect();
        all.sort();
        let has_more = all.len() as i64 > max;
        all.truncate(max as usize);
        let new_state = if has_more { all.last().map_or(state, |(modseq, _, _)| *modseq) } else { state };
        let mut changes =
            Changes { old_state: since, new_state, has_more, created: vec![], updated: vec![], destroyed: vec![] };
        for (_, id, kind) in all {
            match kind {
                0 => changes.created.push(id),
                1 => changes.updated.push(id),
                _ => changes.destroyed.push(id),
            }
        }
        Ok(changes)
    }

    /// Marks notices read or archived; which were found.
    pub async fn mark(&self, recipient: &str, ids: &[Uuid], mark: Mark) -> Result<Vec<Uuid>> {
        let mut tx = self.inner.pool.begin().await?;
        let modseq = bump(&mut tx, recipient).await?;
        let found = sqlx::query_scalar!(
            "UPDATE notify_notices SET is_read = coalesce($3, is_read), is_archived = coalesce($4, is_archived),
                    archived_at = CASE WHEN $4 IS NULL THEN archived_at WHEN $4 THEN coalesce(archived_at, now()) ELSE NULL END,
                    modseq = $5
             WHERE recipient = $1 AND id = ANY($2) RETURNING id",
            recipient,
            ids,
            mark.read,
            mark.archived,
            modseq,
        )
        .fetch_all(&mut *tx)
        .await?;
        self.announce(&mut tx, recipient).await?;
        tx.commit().await?;
        Ok(found)
    }

    /// Removes notices from the inbox; which were found.
    pub async fn destroy(&self, recipient: &str, ids: &[Uuid]) -> Result<Vec<Uuid>> {
        let mut tx = self.inner.pool.begin().await?;
        let found = remove(&mut tx, recipient, ids).await?;
        self.announce(&mut tx, recipient).await?;
        tx.commit().await?;
        Ok(found)
    }

    /// Removes notices that expired or were archived long enough ago, and prunes the journal; how many.
    pub async fn clean_up(&self, now: Timestamp) -> Result<u64> {
        let old = sqlx::query!(
            "SELECT recipient, id FROM notify_notices
             WHERE expires < $1 OR (is_archived AND archived_at < $2) LIMIT 1000",
            now.to_sqlx(),
            (now - KEEP_ARCHIVED).to_sqlx(),
        )
        .fetch_all(&self.inner.pool)
        .await?;
        let mut by_recipient: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
        for row in old {
            by_recipient.entry(row.recipient).or_default().push(row.id);
        }
        let mut removed = 0;
        for (recipient, ids) in by_recipient {
            let mut tx = self.inner.pool.begin().await?;
            removed += remove(&mut tx, &recipient, &ids).await?.len() as u64;
            self.announce(&mut tx, &recipient).await?;
            tx.commit().await?;
        }
        // The journal of destroyed notices: changes before it can no longer be told.
        let cut = (now - KEEP_ARCHIVED).to_sqlx();
        let mut tx = self.inner.pool.begin().await?;
        sqlx::query!(
            "UPDATE notify_recipients r SET floor = d.top FROM
               (SELECT recipient, max(modseq) AS top FROM notify_destroyed WHERE at < $1 GROUP BY recipient) d
             WHERE r.recipient = d.recipient AND r.floor < d.top",
            cut,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!("DELETE FROM notify_destroyed WHERE at < $1", cut).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM notify_unsubscribe WHERE created < $1", cut).execute(&mut *tx).await?;
        tx.commit().await?;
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
        let rows = sqlx::query!(
            "SELECT program, kind, setting FROM notify_preferences WHERE scope = $1 AND scope_id = $2
             ORDER BY program, kind",
            scope,
            id,
        )
        .fetch_all(&self.inner.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(Preference {
                    program: row.program,
                    kind: row.kind,
                    setting: serde_json::from_value(row.setting).ok()?,
                })
            })
            .collect())
    }

    /// Sets the recipient's own preference for a program and kind (empty: every one); `None` removes it. A
    /// recipient's own layer says nothing of `mandatory` or `mailText`, which are the tenant's.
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
        let mut tx = self.inner.pool.begin().await?;
        write_preference(&mut tx, "recipient", recipient, program, kind, setting.as_ref()).await?;
        tx.commit().await?;
        Ok(())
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
        check_scope(program, kind, setting.as_ref())?;
        let mut tx = self.inner.pool.begin().await?;
        write_preference(&mut tx, "tenant", &tenant.to_string(), program, kind, setting.as_ref()).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn effective_with(
        &self,
        connection: &mut PgConnection,
        info: &RecipientInfo,
        recipient: &str,
        program: &str,
        kind: &KindSpec,
    ) -> Result<Effective> {
        let tenant = info.tenant.map(|tenant| tenant.to_string()).unwrap_or_default();
        let rows = sqlx::query!(
            "SELECT scope, program, kind, setting FROM notify_preferences
             WHERE ((scope = 'tenant' AND scope_id = $1) OR (scope = 'recipient' AND scope_id = $2))
               AND program IN ('', $3) AND kind IN ('', $4)",
            tenant,
            recipient,
            program,
            kind.name,
        )
        .fetch_all(connection)
        .await?;
        let mut tenant_layers: Vec<(u8, Setting)> = Vec::new();
        let mut own_layers: Vec<(u8, Setting)> = Vec::new();
        for row in rows {
            let Ok(setting) = serde_json::from_value::<Setting>(row.setting) else { continue };
            let rank = u8::from(!row.program.is_empty()) + u8::from(!row.kind.is_empty());
            if row.scope == "tenant" { tenant_layers.push((rank, setting)) } else { own_layers.push((rank, setting)) }
        }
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
        let mut connection = self.inner.pool.acquire().await?;
        let declared = self.kind(&mut connection, program, kind).await?;
        self.effective_with(&mut connection, &info, recipient, program, &declared.spec).await
    }

    /// One-click unsubscribe (RFC 8058): switches off mail of the token's kind for its recipient; false for a token
    /// that is unknown. Security kinds carry no token.
    pub async fn unsubscribe(&self, token: &str) -> Result<bool> {
        let hash = token_hash(token);
        let Some(row) =
            sqlx::query!("SELECT recipient, program, kind FROM notify_unsubscribe WHERE token_hash = $1", &hash[..])
                .fetch_optional(&self.inner.pool)
                .await?
        else {
            return Ok(false);
        };
        let effective = match self.effective(&row.recipient, &row.program, &row.kind).await {
            Ok(effective) => effective,
            Err(NotifyError::UnknownKind(_) | NotifyError::UnknownRecipient) => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut setting = self
            .preferences(&row.recipient)
            .await?
            .into_iter()
            .find(|p| p.program == row.program && p.kind == row.kind)
            .map(|p| p.setting)
            .unwrap_or_default();
        let mut channels = effective.channels;
        channels.remove(&Channel::Mail);
        setting.channels = Some(channels);
        self.set_preference(&row.recipient, &row.program, &row.kind, Some(setting)).await?;
        Ok(true)
    }
}

/// Writes a preference row (or removes it): [`Notify`]'s functions and kernoid's projection of tenant events.
pub async fn write_preference(
    connection: &mut PgConnection,
    scope: &str,
    id: &str,
    program: &str,
    kind: &str,
    setting: Option<&Setting>,
) -> sqlx::Result<()> {
    match setting {
        Some(setting) => {
            let value = serde_json::to_value(setting).unwrap_or(Value::Null);
            sqlx::query!(
                "INSERT INTO notify_preferences (scope, scope_id, program, kind, setting) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (scope, scope_id, program, kind) DO UPDATE SET setting = $5",
                scope,
                id,
                program,
                kind,
                value,
            )
            .execute(connection)
            .await?;
        }
        None => {
            sqlx::query!(
                "DELETE FROM notify_preferences WHERE scope = $1 AND scope_id = $2 AND program = $3 AND kind = $4",
                scope,
                id,
                program,
                kind,
            )
            .execute(connection)
            .await?;
        }
    }
    Ok(())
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
        && jiff::tz::TimeZone::get(zone).is_err()
    {
        return Err(NotifyError::Invalid(format!("{zone} is not a time zone")));
    }
    Ok(())
}

/// The next modseq of an inbox.
async fn bump(connection: &mut PgConnection, recipient: &str) -> Result<i64> {
    Ok(sqlx::query_scalar!(
        "INSERT INTO notify_recipients (recipient, modseq) VALUES ($1, 1)
         ON CONFLICT (recipient) DO UPDATE SET modseq = notify_recipients.modseq + 1 RETURNING modseq",
        recipient,
    )
    .fetch_one(connection)
    .await?)
}

async fn remove(connection: &mut PgConnection, recipient: &str, ids: &[Uuid]) -> Result<Vec<Uuid>> {
    let modseq = bump(connection, recipient).await?;
    let found = sqlx::query_scalar!(
        "DELETE FROM notify_notices WHERE recipient = $1 AND id = ANY($2) RETURNING id",
        recipient,
        ids
    )
    .fetch_all(&mut *connection)
    .await?;
    for id in &found {
        sqlx::query!(
            "INSERT INTO notify_destroyed (recipient, id, modseq) VALUES ($1, $2, $3)
             ON CONFLICT (recipient, id) DO UPDATE SET modseq = $3, at = now()",
            recipient,
            id,
            modseq,
        )
        .execute(&mut *connection)
        .await?;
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

/// Sealed content as a program sends it.
#[derive(Debug, Clone, Deserialize)]
pub struct SentSealed {
    #[serde(flatten)]
    pub form: SealedForm,
    pub bytes: String,
}

impl Sent {
    /// The notice of `program`: texts or sealed content, exactly one.
    pub fn into_notice(self, program: &str) -> Result<NewNotice> {
        let content = match (self.texts, self.sealed) {
            (Some(texts), None) => NewContent::Texts { texts, link: self.link },
            (None, Some(sealed)) if self.link.is_none() => NewContent::Sealed {
                form: sealed.form,
                bytes: kernoid_codec::base64::URL_SAFE_NO_PAD
                    .decode(sealed.bytes.trim_end_matches('='))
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
