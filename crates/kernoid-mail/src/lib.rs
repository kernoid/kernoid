// SPDX-License-Identifier: AGPL-3.0-or-later
//! The mail store of each account (KPR 0002): mailboxes, emails and threads in PostgreSQL, the raw messages in
//! object storage, sealed per tenant, and a journal of changes for JMAP and IMAP.
//!
//! Mail is data, not events: changes are ordinary transactions. Each takes the account's `mail_accounts` row first,
//! so that changes to one account happen one after another and each gets the next modification sequence. Who may
//! reach which account is decided by the protocols above; the functions here act on the account they are given.

mod access;
mod changes;
mod deliver;
mod e2e;
mod email;
pub mod holder;
mod imap;
mod mailbox;
mod mbox;
mod outbox;
mod parse;
pub mod proxy;
mod scripts;
mod search;
pub mod sending;
mod settings;
pub mod srs;
mod store;
mod submission;
mod thread;
mod upload_sessions;
mod uploads;
mod vacation;

pub use access::{Access, Rights, SharedStore};
pub use changes::{Changes, ObjectType};
pub use deliver::{Arrival, Delivered, Delivery, Recipient, without_subaddress};
pub use email::{EmailInfo, EmailQuery, Imported, Keyword, NewEmail};
pub use imap::{MailboxEntry, Removed};
pub use mailbox::{MailboxInfo, MailboxUpdate, NewMailbox, Role};
pub use mbox::{MboxImport, MboxMessage, mbox_entry, read_mbox};
pub use outbox::{Batch, Failure, Leased, Outgoing, QueuedRecipient, Unreported};
pub use parse::{Mailbox as AddressInfo, search_query};
pub use scripts::{SieveScript, check_script};
pub use settings::{MAX_UNDO_SEND_SECONDS, MailSettings};
pub use store::{StoreChange, StoreRead};
pub use submission::{HELD_SUBMISSION, SendError};
pub use upload_sessions::{MAX_UPLOAD_SESSIONS, SESSION_LIFETIME, SessionError, UploadSession};
pub use uploads::{UPLOAD_LIFETIME, UPLOAD_ROOM, Upload};
pub use vacation::VacationResponse;

use kernoid_store::{BlobError, BlobStore, PgPool, expected::Expected, holds::Held};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("{0} does not exist")]
    NotFound(&'static str),
    #[error("{0} exists already")]
    Exists(&'static str),
    #[error("{0}")]
    Invalid(String),
    /// The message is larger than the installation accepts.
    #[error("the message is larger than {limit} bytes")]
    TooLarge { limit: u64 },
    /// Storing it would take the account over its quota (JMAP `overQuota`).
    #[error("the account's quota does not leave room for it")]
    OverQuota,
    #[error("the mailbox has child mailboxes")]
    MailboxHasChild,
    #[error("the mailbox has emails")]
    MailboxHasEmail,
    /// A hold keeps what was to be deleted for good (KPR 0020, 5.3).
    #[error("{}", kernoid_store::holds::REFUSAL)]
    Held,
    /// The state is older than the journal kept (JMAP `cannotCalculateChanges`).
    #[error("the changes since this state are no longer known")]
    CannotCalculateChanges,
    #[error("the message could not be parsed")]
    Unparsable,
    /// Encrypting a message to its account's key failed (KPR 0006, 5.2); nothing was stored.
    #[error("the message could not be encrypted: {0}")]
    Encryption(String),
    /// The account may send no more for now (KPR 0021), or nobody could say whether it may.
    #[error("sending: {0}")]
    Sending(#[from] kernoid_platform::limits::LimitError),
    /// Somebody else changed the store before the call that expects a state of it did (JMAP `stateMismatch`).
    #[error(transparent)]
    Missed(#[from] kernoid_store::expected::Missed),
    #[error(transparent)]
    Store(#[from] sqlx::Error),
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// The malware scanner refused the content (`kernoid_store::scan`).
    #[error(transparent)]
    Refused(#[from] kernoid_store::scan::Refused),
}

pub type Result<T> = std::result::Result<T, MailError>;

impl MailError {
    /// Whether the same may work later: the database, object storage or a scanner failed – not what was asked for.
    pub fn is_temporary(&self) -> bool {
        matches!(
            self,
            Self::Store(_)
                | Self::Blob(_)
                | Self::Encryption(_)
                | Self::Sending(_)
                | Self::Missed(_)
                | Self::Refused(kernoid_store::scan::Refused::Unavailable)
        )
    }
}

/// Limits of the mail store, from `[mail]` and `[smtp]` in the configuration.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest raw message accepted, in bytes.
    pub max_message_size: u64,
    /// How long the queue tries what the store sends itself (Sieve).
    pub queue_lifetime: jiff::SignedDuration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_message_size: 50 * 1024 * 1024, queue_lifetime: jiff::SignedDuration::from_hours(24 * 5) }
    }
}

#[derive(Debug, Clone)]
pub struct Mail {
    pool: PgPool,
    blobs: BlobStore,
    limits: Limits,
    sending: Option<sending::Sending>,
    served: bool,
    expected: Option<Expected>,
}

/// An account's mail store as a transaction sees it after taking its row.
#[derive(Debug, Clone)]
struct Locked {
    account: Uuid,
    tenant: Uuid,
    modseq: i64,
    used_bytes: i64,
    quota: Option<i64>,
    /// The state the call expects, until its first change.
    expected: Option<Expected>,
    /// Whether any hold is in force in the tenant ([`Locked::held`]).
    holds: bool,
}

impl Mail {
    pub fn blobs(&self) -> &BlobStore {
        &self.blobs
    }

    pub fn new(pool: PgPool, blobs: BlobStore, limits: Limits) -> Self {
        Self { pool, blobs, limits, sending: None, served: true, expected: None }
    }

    /// The stores of an installation that does not run mail but calendars (KPR 0008, 4): no account counts as having
    /// mail, whatever services it was given – no mailboxes are made and no invitations sent. Run with mail again, the
    /// mailboxes come with the first use.
    pub fn without_mail(mut self) -> Self {
        self.served = false;
        self
    }

    /// Whether the installation runs mail.
    pub fn served(&self) -> bool {
        self.served
    }

    /// The same store for one call that expects a state of an account: until the call's first change of it, every change
    /// is refused with [`MailError::Missed`] once somebody else changed it.
    pub fn expecting(&self, expected: Expected) -> Self {
        Self { expected: Some(expected), ..self.clone() }
    }

    /// Whether this is for a call that expects a state.
    pub fn expects(&self) -> bool {
        self.expected.is_some()
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The largest message the store takes.
    pub fn max_message_size(&self) -> u64 {
        self.limits.max_message_size
    }

    /// How long the queue tries what the store sends itself.
    pub fn queue_lifetime(&self) -> jiff::SignedDuration {
        self.limits.queue_lifetime
    }

    /// Creates the account's mail store unless it exists – with its default mailboxes, if the account has mail.
    pub async fn ensure_account(&self, account: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        self.lock(&mut tx, account).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Whether the account may use its mail now: it is active and has the service, and its tenant did not switch it off.
    /// A login checks this; a session that lasts asks again.
    pub async fn may_use_mail(&self, account: Uuid) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM accounts a
                              JOIN tenants t ON t.id = a.tenant_id
                              JOIN account_services s ON s.account_id = a.id AND s.service = 'mail' AND s.state = 'on'
                              WHERE a.id = $1 AND a.active AND a.removed_at IS NULL
                                AND 'mail' <> ALL(t.services_off)) AS "may!""#,
            account,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Starts a change: creates the mail store if needed and takes its row until the transaction ends.
    async fn lock(&self, tx: &mut Transaction<'static, Postgres>, account: Uuid) -> Result<Locked> {
        let locked = self.lock_any(tx, account).await?;
        // Looked at with the row in hand: an account erased while this waited takes nothing more.
        let removed =
            sqlx::query_scalar!(r#"SELECT removed_at IS NOT NULL AS "removed!" FROM accounts WHERE id = $1"#, account)
                .fetch_one(&mut **tx)
                .await?;
        if removed { Err(MailError::NotFound("the account")) } else { Ok(locked) }
    }

    /// The same, also for an account that was erased.
    async fn lock_any(&self, tx: &mut Transaction<'static, Postgres>, account: Uuid) -> Result<Locked> {
        sqlx::query!(
            "INSERT INTO mail_accounts (account_id, tenant_id)
             SELECT id, tenant_id FROM accounts WHERE id = $1
             ON CONFLICT (account_id) DO NOTHING",
            account,
        )
        .execute(&mut **tx)
        .await?;
        let row = sqlx::query!(
            r#"SELECT m.tenant_id, m.modseq, m.used_bytes, coalesce(a.mail_quota, t.default_mail_quota) AS mail_quota,
                    EXISTS (SELECT 1 FROM privacy_holds h WHERE h.owner = m.tenant_id AND h.lifted_at IS NULL) AS "holds!"
             FROM mail_accounts m JOIN accounts a ON a.id = m.account_id JOIN tenants t ON t.id = a.tenant_id
             WHERE m.account_id = $1 FOR UPDATE OF m"#,
            account,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(MailError::NotFound("the account"))?;
        let mut locked = Locked {
            account,
            tenant: row.tenant_id,
            modseq: row.modseq,
            used_bytes: row.used_bytes,
            quota: row.mail_quota,
            expected: self.expected.clone(),
            holds: row.holds,
        };
        if let Some(expected) = &self.expected {
            expected.check::<MailError>(tx, account, locked.modseq).await?;
        }
        // Looked at with the row in hand, so that they are made once. An account that keeps calendars or files alone has
        // no mailboxes until it gets mail (KPR 0003, 4).
        if self.served && mailbox::missing(tx, account).await? {
            mailbox::create_defaults(tx, &mut locked).await?;
        }
        Ok(locked)
    }

    /// Starts a read: the mail store as it is, created first if needed, without taking its row.
    async fn open(&self, tx: &mut Transaction<'static, Postgres>, account: Uuid) -> Result<Locked> {
        let row = sqlx::query!(
            r#"SELECT m.tenant_id, m.modseq, m.used_bytes, coalesce(a.mail_quota, t.default_mail_quota) AS mail_quota,
                    EXISTS (SELECT 1 FROM privacy_holds h WHERE h.owner = m.tenant_id AND h.lifted_at IS NULL) AS "holds!"
             FROM mail_accounts m JOIN accounts a ON a.id = m.account_id JOIN tenants t ON t.id = a.tenant_id
             WHERE m.account_id = $1"#,
            account,
        )
        .fetch_optional(&mut **tx)
        .await?;
        let ready = row.is_some() && !(self.served && mailbox::missing(tx, account).await?);
        match row.filter(|_| ready) {
            Some(row) => Ok(Locked {
                account,
                tenant: row.tenant_id,
                modseq: row.modseq,
                used_bytes: row.used_bytes,
                quota: row.mail_quota,
                expected: self.expected.clone(),
                holds: row.holds,
            }),
            None => self.lock(tx, account).await,
        }
    }

    /// The account's current state: the modification sequence of its last change (JMAP state, IMAP
    /// `HIGHESTMODSEQ`).
    pub async fn state(&self, account: Uuid) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        let locked = self.open(&mut tx, account).await?;
        tx.commit().await?;
        Ok(locked.modseq as u64)
    }

    /// Bytes used by the account's emails and its quota – its own, or else the tenant's default – if any.
    pub async fn quota(&self, account: Uuid) -> Result<(u64, Option<u64>)> {
        let mut tx = self.pool.begin().await?;
        let locked = self.open(&mut tx, account).await?;
        tx.commit().await?;
        Ok((locked.used_bytes as u64, locked.quota.map(|quota| quota as u64)))
    }

    /// Like [`Mail::quota`], without creating the store: nothing used for an account that has none.
    pub async fn usage(&self, account: Uuid) -> Result<(u64, Option<u64>)> {
        let row = sqlx::query!(
            r#"SELECT coalesce(m.used_bytes, 0) AS "used_bytes!", coalesce(a.mail_quota, t.default_mail_quota) AS quota
               FROM accounts a JOIN tenants t ON t.id = a.tenant_id
               LEFT JOIN mail_accounts m ON m.account_id = a.id
               WHERE a.id = $1"#,
            account,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or(MailError::NotFound("the account"))?;
        Ok((row.used_bytes as u64, row.quota.map(|quota| quota as u64)))
    }
}

impl Locked {
    /// What holds keep of the account – asked only if the tenant has any.
    async fn held(&self, connection: &mut PgConnection) -> Result<Held> {
        if self.holds { Ok(Held::read(connection, self.tenant, self.account).await?) } else { Ok(Held::default()) }
    }

    /// Takes the next modification sequence for the change in progress, and tells whoever listens to the
    /// [`kernoid_store::feed`] – at the commit, with the transaction (JMAP push, IMAP `IDLE`).
    async fn next_modseq(&mut self, connection: &mut PgConnection) -> Result<i64> {
        self.modseq = sqlx::query_scalar!(
            "UPDATE mail_accounts SET modseq = modseq + 1 WHERE account_id = $1 RETURNING modseq",
            self.account
        )
        .fetch_one(&mut *connection)
        .await?;
        if let Some(expected) = &self.expected {
            expected.changing(connection, self.account).await?;
        }
        kernoid_store::feed::publish(connection, self.account).await?;
        Ok(self.modseq)
    }
}

/// The object key of an email's raw message, below the tenant's prefix.
fn blob_key(account: Uuid, email: Uuid) -> String {
    format!("mail/{account}/{email}")
}
