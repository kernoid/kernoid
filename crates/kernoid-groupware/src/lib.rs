// SPDX-License-Identifier: AGPL-3.0-or-later
//! Calendars, tasks and contacts of each account (KPR 0004): calendars with their events, task lists with their tasks,
//! address books with their contacts, in PostgreSQL with the iCalendar and vCard data sealed per tenant, and a journal of changes for CalDAV,
//! CardDAV and JMAP.
//!
//! They live in the account's mail store (`kernoid-mail`): every change takes the store's row, its next modification
//! sequence and counts against its quota. Who may reach which account is decided by the protocols above with
//! [`Groupware::access`]; the functions here act on the account they are given. What of its events others see is
//! decided here ([`Viewer`]).

mod access;
mod addressbook;
mod alerts;
pub mod attachments;
mod calendar;
mod changes;
mod contact;
mod event;
pub mod holder;
pub mod ical;
mod itip;
mod notification;
mod personal;
mod principal;
mod privacy;
pub mod scheduling;
pub mod sealed;
mod send;
mod tasks;
mod transfer;

use std::sync::Arc;

pub use access::{CollectionAccess, CollectionType, Level, SharedCollection};
pub use addressbook::{AddressBookInfo, AddressBookUpdate, NewAddressBook};
pub use alerts::{AlertText, DueAlerts, TaskAlert};
pub use attachments::Contents;
pub use calendar::{CalendarInfo, CalendarUpdate, NewCalendar, Side};
pub use changes::{ObjectType, Sync, prune_changes, tasks_changed};
pub use contact::ContactInfo;
pub use event::{EventChange, EventInfo, Written};
pub use itip::{ScheduleRefusal, Scheduled};
pub use kernoid_mail::Changes;
pub use notification::{NotificationInfo, prune_notifications};
pub use personal::prune_personal;
pub use principal::PrincipalInfo;
pub use privacy::Viewer;
pub use tasks::{ListPersonal, TaskNotification, TaskQuery, prune_task_notifications};
pub use transfer::Imported;

use kernoid_mail::{Mail, MailError, StoreChange, StoreRead};
use kernoid_store::{PgPool, TenantKeys, crypto, holds::Held};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum GroupwareError {
    #[error("{0} does not exist")]
    NotFound(&'static str),
    #[error("{0}")]
    Invalid(String),
    /// A collection keeps only the components it is made for (RFC 4791, 5.2.3).
    #[error("this calendar does not take {0}")]
    Component(String),
    #[error("the object is larger than {limit} bytes")]
    TooLarge { limit: u64 },
    #[error("the account's quota does not leave room for it")]
    OverQuota,
    /// Another resource of the collection has the same UID (CalDAV `no-uid-conflict`); its resource name.
    #[error("another resource has the same UID")]
    UidConflict(String),
    /// The resource name is taken, or the resource is not there as the caller wants it (`If-None-Match`).
    #[error("the resource is not as expected")]
    PreconditionFailed,
    /// The resource is another version than the one the caller read (`If-Match`). Read again, the change can be made to
    /// what is there now ([`Attempts`]).
    #[error("the resource changed in the meantime")]
    Changed,
    #[error("the default calendar or address book cannot be destroyed")]
    IsDefault,
    #[error("the collection is not empty")]
    NotEmpty,
    /// A hold keeps what was to be deleted for good (KPR 0020, 5.3).
    #[error("{}", kernoid_store::holds::REFUSAL)]
    Held,
    /// Someone else's event that is not public (KPR 0004, 9.1): only its owner changes it.
    #[error("only the owner of the calendar may change an event that is not public")]
    Private,
    /// A guest's event with a `CLASS` other than `PUBLIC` in a calendar shared with it.
    #[error("only the owner of the calendar may have events in it that are not public")]
    GuestPrivacy,
    /// An object names an attachment that is not there, or not for who writes it (KPR 0004, 20).
    #[error("an attachment does not exist")]
    NoAttachment,
    /// An invitation goes to somebody who cannot fetch what is attached here (KPR 0004, 20).
    #[error("attachments go with an invitation to people elsewhere, up to 5 MiB in all: attach less, or a link")]
    InvitationTooLarge,
    #[error("attachments of more than {} MiB: export without them, or with `kernoid collections export`", limit / 1024 / 1024)]
    ExportTooLarge { limit: u64 },
    /// Messages were asked for that can only go by mail (KPR 0004, 7).
    #[error("this account has no mail: it neither sends nor receives invitations")]
    NoMail,
    /// The state is older than the journal kept (JMAP `cannotCalculateChanges`, DAV `valid-sync-token`).
    #[error("the changes since this state are no longer known")]
    CannotCalculateChanges,
    #[error("the content cannot be read")]
    Unreadable,
    #[error(transparent)]
    Mail(MailError),
    #[error(transparent)]
    Store(#[from] sqlx::Error),
}

/// Refuses to destroy what a hold keeps (KPR 0020, 5.3): everything of `kind`, or one of these objects.
fn keep(held: &Held, kind: &str, ids: &[Uuid]) -> Result<()> {
    if held.all_of(kind) || held.one_of(ids) { Err(GroupwareError::Held) } else { Ok(()) }
}

impl From<MailError> for GroupwareError {
    fn from(error: MailError) -> Self {
        match error {
            MailError::OverQuota => Self::OverQuota,
            MailError::NotFound(what) => Self::NotFound(what),
            MailError::Store(error) => Self::Store(error),
            other => Self::Mail(other),
        }
    }
}

pub type Result<T> = std::result::Result<T, GroupwareError>;

/// Precondition of a write by resource (`If-Match` / `If-None-Match: *`; JMAP's `ifInState`, of the whole store, is
/// [`Groupware::expecting`]). It is checked under the store's lock, so whoever read a version, worked on it and names it here overwrites nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Expect {
    #[default]
    Any,
    /// The resource must not exist yet.
    New,
    /// The resource must exist with this ETag (the modification sequence of its last change).
    Version(i64),
    /// The resource must exist with this schedule tag (`If-Schedule-Tag-Match`, RFC 6638, 3.2.10); for contacts,
    /// which have none, like [`Self::Version`].
    ScheduleTag(i64),
}

impl Expect {
    /// Whether what is there, by its modification sequence and schedule tag, is what the caller wants to replace.
    pub(crate) fn check(self, found: Option<(i64, i64)>) -> Result<()> {
        match (self, found) {
            (Self::Any, _) | (Self::New, None) => Ok(()),
            (Self::New, Some(_)) => Err(GroupwareError::PreconditionFailed),
            (Self::Version(version), Some((modseq, _))) if version == modseq => Ok(()),
            (Self::ScheduleTag(tag), Some((_, schedule_tag))) if tag == schedule_tag => Ok(()),
            (Self::Version(_) | Self::ScheduleTag(_), _) => Err(GroupwareError::Changed),
        }
    }
}

/// The tries to make a change that is worked out outside the store's lock: read, work, write with
/// [`Expect::Version`], and again from the start when somebody else was faster ([`GroupwareError::Changed`]). Each
/// failure is another change's success, so it ends; so many in a row are given up all the same.
#[derive(Debug, Default)]
pub struct Attempts(u64);

impl Attempts {
    const MOST: u64 = 20;

    /// Whether to try again, after a pause that grows.
    pub async fn again(&mut self) -> bool {
        self.0 += 1;
        if self.0 >= Self::MOST {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2 * self.0)).await;
        true
    }
}

#[derive(Debug, Clone)]
pub struct Groupware {
    mail: Mail,
    keys: Arc<TenantKeys>,
}

/// What kernoid writes as `PRODID` into what it makes.
pub const PROD_ID: &str = "-//kernoid//kernoid//EN";

/// Default names of what the first use creates (KPR 0004, 2).
const DEFAULT_CALENDAR: &str = "Calendar";
const DEFAULT_TASK_LIST: &str = "Tasks";
const DEFAULT_ADDRESSBOOK: &str = "Contacts";

impl Groupware {
    pub fn new(mail: Mail, keys: Arc<TenantKeys>) -> Self {
        Self { mail, keys }
    }

    /// The same for one call that expects a state of an account's store ([`Mail::expecting`]).
    pub fn expecting(&self, expected: kernoid_store::expected::Expected) -> Self {
        Self { mail: self.mail.expecting(expected), ..self.clone() }
    }

    pub fn pool(&self) -> &PgPool {
        self.mail.pool()
    }

    pub fn mail(&self) -> &Mail {
        &self.mail
    }

    /// Starts a change: takes the store's row and creates the default calendar, task list and address book if they
    /// are missing.
    async fn change(&self, account: Uuid) -> Result<StoreChange> {
        let mut change = self.mail.begin_change(account).await?;
        let created = sqlx::query_scalar!(
            "INSERT INTO groupware_accounts (account_id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING account_id",
            account,
        )
        .fetch_optional(change.connection())
        .await?;
        if created.is_some() {
            calendar::create_default(&mut change, DEFAULT_CALENDAR, Side::Events).await?;
            calendar::create_default(&mut change, DEFAULT_TASK_LIST, Side::Tasks).await?;
            addressbook::create_default(&mut change, DEFAULT_ADDRESSBOOK).await?;
        }
        Ok(change)
    }

    /// Refuses if a hold keeps an event, task or contact of `account` – or the collection it lies in – from being
    /// destroyed – before a move between stores copies it.
    pub async fn refuse_held(&self, account: Uuid, kind: &str, collection: Uuid, id: Uuid) -> Result<()> {
        let held = self.change(account).await?.held().await?;
        keep(&held, kind, &[collection, id])
    }

    /// Notes a change of a calendar or an address book that is kept elsewhere – with whom it is shared –, so that
    /// clients read it anew.
    pub async fn touch_collection(&self, account: Uuid, id: Uuid) -> Result<()> {
        match self.update_calendar(account, id, CalendarUpdate::default()).await {
            Err(GroupwareError::NotFound(_)) => {
                self.update_addressbook(account, id, AddressBookUpdate::default()).await
            }
            result => result,
        }
    }

    /// Starts a read; the first one creates the defaults.
    async fn read(&self, account: Uuid) -> Result<StoreRead> {
        let ready = sqlx::query_scalar!("SELECT 1 AS \"one!\" FROM groupware_accounts WHERE account_id = $1", account)
            .fetch_optional(self.pool())
            .await?;
        if ready.is_none() {
            self.change(account).await?.commit().await?;
        }
        Ok(self.mail.begin_read(account).await?)
    }

    /// The account's state: the modification sequence of its last change, shared with mail (KPR 0004, 2).
    pub async fn state(&self, account: Uuid) -> Result<i64> {
        let read = self.read(account).await?;
        let state = read.modseq();
        read.finish().await?;
        Ok(state)
    }

    /// How many bytes events, tasks and contacts of an account take together; what is not there takes none.
    pub async fn stored_size(&self, account: Uuid, ids: &[Uuid]) -> Result<u64> {
        let size = sqlx::query_scalar!(
            r#"SELECT (coalesce((SELECT sum(size) FROM calendar_events WHERE account_id = $1 AND id = ANY($2)), 0)
                     + coalesce((SELECT sum(size) FROM contacts WHERE account_id = $1 AND id = ANY($2)), 0))::bigint
                      AS "size!""#,
            account,
            ids,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(size.try_into().unwrap_or(0))
    }

    /// Seals an iCalendar object or vCard with the tenant's current key, bound to its path (KPR 0004, 3).
    async fn seal(&self, tenant: Uuid, path: &str, text: &str) -> Result<Vec<u8>> {
        let (number, key) = self.keys.current(tenant).await.map_err(|_| GroupwareError::Unreadable)?;
        crypto::seal(&key, number, path, text.as_bytes()).map_err(|_| GroupwareError::Unreadable)
    }

    /// Opens what [`Groupware::seal`] sealed, with the key it names.
    async fn open(&self, tenant: Uuid, path: &str, sealed: &[u8]) -> Result<String> {
        let number = crypto::key_number(sealed).map_err(|_| GroupwareError::Unreadable)?;
        let key = self.keys.get(tenant, number).await.map_err(|_| GroupwareError::Unreadable)?;
        let plain = crypto::open(&key, path, sealed).map_err(|_| GroupwareError::Unreadable)?;
        String::from_utf8(plain).map_err(|_| GroupwareError::Unreadable)
    }
}

/// Where an event's sealed iCalendar object belongs.
fn event_path(tenant: Uuid, account: Uuid, event: Uuid) -> String {
    format!("tenants/{tenant}/calendar/{account}/{event}")
}

/// Where a contact's sealed vCard belongs.
fn contact_path(tenant: Uuid, account: Uuid, contact: Uuid) -> String {
    format!("tenants/{tenant}/contacts/{account}/{contact}")
}

/// Checks a resource name a client chose: a path segment without `/`, not `.` or `..`.
fn check_resource_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 255 || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(GroupwareError::Invalid("not a valid resource name".into()));
    }
    Ok(())
}

/// Checks the name of a calendar or address book in a home: a resource name that the scheduling collections and
/// shared collections do not use (KPR 0004, 8.1).
fn check_collection_name(name: &str) -> Result<()> {
    check_resource_name(name)?;
    if matches!(name, "inbox" | "outbox") || name.starts_with("shared-") {
        return Err(GroupwareError::Invalid(format!("{name} is reserved")));
    }
    Ok(())
}

/// The resource name of an object made through JMAP: its UID if that is a safe path segment, else its id.
pub fn resource_name(uid: &str, id: Uuid, extension: &str) -> String {
    let safe = uid.len() <= 200 && uid.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c));
    if safe && !uid.starts_with('.') { format!("{uid}.{extension}") } else { format!("{id}.{extension}") }
}
