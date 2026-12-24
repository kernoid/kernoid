// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's privacy and retention (KPR 0020): what a person or an operator needs to know, hand over, erase, keep and
//! stop using personal data across kernoid's services and the programs built on it. The rules are the kit's
//! (`kernoid-privacy`); this crate stores and carries them out:
//!
//! - subject keys and the sealed payloads of erasable members ([`keys`]), and the event store's [`EventErasure`] –
//!   destroying a subject's keys erases what events said about it, while the events stay as they were written;
//! - requests (export, erase, restrict, release) and their flows ([`Privacy::run_due`], the body of a job of the role
//!   `worker`): an erasure waits out its grace period, restricts what is held and erases the rest through every
//!   registered [`Holder`], then destroys the subject's keys and keeps a record without personal data;
//! - holds, retention rules, request periods, consent texts and consents – events of the tenant;
//! - the list of erased subjects, by keyed hash, kept in object storage apart from the database's backups and applied
//!   again after a restore ([`Privacy::apply_erased_list`]).
//!
//! In kernoid ([`Privacy::new`]) the events are the tenant's in the event store, and the archives and the list lie in its
//! object storage. A program without kernoid ([`Privacy::alone`]) has all of it in PostgreSQL or SQLite: the same tables,
//! a log of its own for the events, any object storage of the kit.
//!
//! Neutral to any law (KPR 0008, 13): the functions are technical; which periods and holds an operator sets is theirs.

pub mod erasure;
pub mod events;
mod export;
pub mod keys;

mod log;
mod objects;
mod tables;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use jiff::Timestamp;
pub use kernoid_db;
use kernoid_db::{
    Changes, Db, Isolation, Object, Retry, Row, Tx, Value,
    op::{any, empty, is, one_of},
    transaction,
};
pub use kernoid_privacy;
use kernoid_privacy::request::may_move;
pub use kernoid_privacy::{
    self as retention,
    holder::{DataKind, Erased, HeldBack, Holder, Scope, Subject},
    request::{Kind, Periods, Standing, State},
    retention::{Covers, Hold, Rule},
};
use kernoid_store::{
    BlobStore, MainKeys, Purpose,
    events::{
        AggregateId, EventStore, Guard,
        aggregate::{Aggregate, CommandError, DomainEvent},
    },
    objects::Objects,
    rewrap::{Place, RewrapError, Tally},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

pub use erasure::EventErasure;
use events::{
    ConsentEvent, ConsentText, ConsentTextEvent, Consents, HoldEvent, HoldState, Policy, PolicyEvent, Request,
    RequestEvent,
};
pub use export::ExportFile;
pub use keys::SubjectKeys;
use log::{Log, Only};
pub use objects::ERASED_LIST;
use objects::{Outside, Sealed};
use tables::{
    OPEN, Reader, consent_texts, consents, erased, holds, lock_policy, of_owner, read, records, requests, retention,
    settings, subject_keys,
};
pub use tables::{log_part, migrate, migrate_alone, part};

/// How long finished erasures wait at most for the list of erased subjects: it is written as a whole, for many at once.
const LIST_EVERY: Duration = Duration::from_secs(60);
/// How often a run that takes long looks for new requests whose subject is to be out of use.
const BEGIN_EVERY: Duration = Duration::from_secs(5);
/// Rows read at once.
const PAGE: u32 = 1000;
/// Who the worker's own steps are written by.
const WORKER: &str = "system";

#[derive(Debug, thiserror::Error)]
pub enum PrivacyError {
    #[error("not found")]
    NotFound,
    #[error("refused: {0}")]
    Refused(String),
    #[error(transparent)]
    OwnErasureOff(#[from] OwnErasureOff),
    #[error("{0}")]
    Corrupt(&'static str),
    #[error("object storage is needed for this, and none is configured")]
    NoObjectStorage,
    #[error(transparent)]
    Erasable(#[from] kernoid_privacy::erasable::ErasableError),
    #[error(transparent)]
    Crypto(#[from] kernoid_store::crypto::SealError),
    #[error(transparent)]
    Key(#[from] kernoid_store::KeyError),
    #[error(transparent)]
    Blob(#[from] kernoid_store::BlobError),
    #[error(transparent)]
    Parts(#[from] kernoid_store::parts::PartsError),
    #[error(transparent)]
    Garbage(#[from] kernoid_store::garbage::GarbageError),
    #[error(transparent)]
    Events(#[from] kernoid_store::events::Error),
    #[error(transparent)]
    Database(#[from] kernoid_db::Error),
    /// The program's object storage.
    #[error("object storage: {0}")]
    Objects(#[from] kernoid_store::ObjectError),
}

impl From<sqlx::Error> for PrivacyError {
    fn from(error: sqlx::Error) -> Self {
        PrivacyError::Database(kernoid_db::Error::database(error))
    }
}

impl Retry for PrivacyError {
    fn is_again(&self) -> bool {
        matches!(self, PrivacyError::Database(error) if error.is_again())
    }
}

/// The tenant does not let its people ask for their own erasure (KPR 0020, 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "people of this tenant cannot ask for their own erasure: its administrators switched that off; ask an administrator"
)]
pub struct OwnErasureOff;

/// A request of this kind is open for the subject: there is one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a request to {0} is already open for this subject")]
struct AlreadyOpen(Kind);

pub type Result<T, E = PrivacyError> = std::result::Result<T, E>;

impl From<CommandError<String>> for PrivacyError {
    fn from(error: CommandError<String>) -> Self {
        match error {
            CommandError::Refused(reason) => PrivacyError::Refused(reason),
            CommandError::Store(error) => PrivacyError::Events(error),
        }
    }
}

/// A request as the read model holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestView {
    pub id: Uuid,
    pub owner: Uuid,
    pub subject: String,
    pub kind: Kind,
    pub state: State,
    pub requested_by: String,
    pub requested_at: Timestamp,
    pub due: Option<Timestamp>,
    pub state_since: Timestamp,
    pub grace_ends: Option<Timestamp>,
    pub held_until: Option<Timestamp>,
    pub export_manifest: Option<String>,
    pub export_expires: Option<Timestamp>,
    pub attempts: i32,
    pub last_error: Option<String>,
}

/// A hold as the read model holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HoldView {
    pub id: Uuid,
    pub hold: Hold,
    /// Of a hold on an object: the kind of data it is of. None if no holder knew the object when the hold was set.
    pub object_kind: Option<String>,
    pub set_by: String,
    pub set_at: Timestamp,
}

/// The record of a finished erasure: no personal data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErasureRecord {
    pub request: Uuid,
    /// The keyed hash of the subject, hex.
    pub subject_hash: String,
    pub erased: Vec<String>,
    pub held: Vec<HeldBack>,
    pub done: Timestamp,
}

/// The list of erased subjects as it lies in object storage: the instance's secret (sealed with the main key, so that
/// a restore older than the secret can still compute the hashes) and the hashes.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct ErasedList {
    secret: String,
    erased: Vec<ErasedEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ErasedEntry {
    hash: String,
    at: Timestamp,
}

/// What a run of [`Privacy::run_due`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    /// Requests that moved on.
    pub moved: usize,
    /// Requests whose step failed; they are tried again.
    pub failed: usize,
}

/// What one step of a request did.
enum Step {
    Moved,
    /// Nothing is due.
    Stayed,
    /// Everything is erased; the request is done once the list of erased subjects says so.
    Erased,
}

/// The requests whose quick steps a run has made, and those of which one failed.
#[derive(Default)]
struct Begun {
    seen: BTreeSet<Uuid>,
    failed: BTreeSet<Uuid>,
    /// When a run last looked for new ones.
    at: Option<Instant>,
}

/// Erasures that wait for the list of erased subjects.
#[derive(Default)]
struct Ending {
    since: Option<Instant>,
    of: BTreeMap<Uuid, Vec<(Uuid, Uuid)>>,
}

impl Ending {
    fn add(&mut self, instance: Uuid, tenant: Uuid, request: Uuid) {
        self.since.get_or_insert_with(Instant::now);
        self.of.entry(instance).or_default().push((tenant, request));
    }
}

/// The privacy of one installation: its requests, holds, rules and consents, and the holders that carry them out.
#[derive(Clone)]
pub struct Privacy {
    db: Db,
    log: Log,
    keys: SubjectKeys,
    outside: Outside,
    holders: Vec<Arc<dyn Holder>>,
}

impl std::fmt::Debug for Privacy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let holders: Vec<&str> = self.holders.iter().map(|holder| holder.name()).collect();
        f.debug_struct("Privacy").field("holders", &holders).finish_non_exhaustive()
    }
}

/// Erasable members sealed and opened for every event store of a process (`EventStore::with_erasure`).
pub fn erasure(pool: PgPool, main: MainKeys) -> Arc<EventErasure> {
    Arc::new(EventErasure::new(SubjectKeys::new(pool, main)))
}

fn refused(reason: impl Into<String>) -> PrivacyError {
    PrivacyError::Refused(reason.into())
}

impl Privacy {
    /// In kernoid: over `events` (given an [`EventErasure`] here if it has none) and the main keys.
    pub fn new(events: EventStore, main: MainKeys) -> Self {
        let keys = SubjectKeys::new(events.pool().clone(), main);
        let events = match events.erasure() {
            Some(_) => events,
            None => events.with_erasure(Arc::new(EventErasure::new(keys.clone()))),
        };
        let db = events.pool().clone().into();
        Self { db, log: Log::Kernoid(events), keys, outside: Outside::Nothing, holders: Vec::new() }
    }

    /// In a program without kernoid: in a database – a sqlx pool or a [`Db`], PostgreSQL or SQLite – with the tables
    /// [`migrate_alone`] makes. `instance` and `tenant` are ids of the program's choice. What needs kernoid's event store
    /// is not there: [`guarded`](Self::guarded), other readers of the events.
    pub fn alone(db: impl Into<Db>, main: MainKeys) -> Self {
        let db = db.into();
        let keys = SubjectKeys::alone(db.clone(), main);
        let log = Log::Alone { erasure: EventErasure::new(keys.clone()), only: Only::Always };
        Self { db, log, keys, outside: Outside::Nothing, holders: Vec::new() }
    }

    /// With kernoid's object storage, for exports and the list of erased subjects.
    pub fn with_blobs(mut self, blobs: BlobStore) -> Self {
        if matches!(self.log, Log::Kernoid(_)) {
            self.outside = Outside::Kernoid(blobs);
        }
        self
    }

    /// With object storage of a program without kernoid: what lies there is sealed under the main key. It should not be
    /// part of the database's backups, or a restore brings back whom it erased.
    pub fn with_objects(mut self, objects: Arc<dyn Objects>) -> Self {
        if matches!(self.log, Log::Alone { .. }) {
            self.outside = Outside::Alone(Sealed { objects, main: self.keys.main().clone() });
        }
        self
    }

    /// Registers a holder of data (identity, mail, files … or a program's own).
    pub fn with_holder(mut self, holder: Arc<dyn Holder>) -> Self {
        self.holders.push(holder);
        self
    }

    /// The same privacy, whose commands run under `guard`: what must hold for whoever asks, checked in the transaction
    /// that writes. The worker's steps run without one. A guard checks in kernoid's event store: without kernoid, every
    /// command is refused.
    pub fn guarded(&self, guard: Arc<dyn Guard>) -> Self {
        let log = match &self.log {
            Log::Kernoid(events) => Log::Kernoid(events.guarded(guard)),
            Log::Alone { erasure, .. } => Log::Alone { erasure: erasure.clone(), only: Only::Never },
        };
        Self { log, ..self.clone() }
    }

    /// kernoid's event store; none in a program without it.
    pub fn events(&self) -> Option<&EventStore> {
        match &self.log {
            Log::Kernoid(events) => Some(events),
            Log::Alone { .. } => None,
        }
    }

    pub fn keys(&self) -> &SubjectKeys {
        &self.keys
    }

    /// After the main key changed: seals the secrets of instances and the lists of erased subjects again with the current
    /// one and, in a program without kernoid, the subject keys; returns how many keys and secrets. Then nothing here but
    /// archives of exports without kernoid, which expire, needs the main keys before. In kernoid, `kernoid keys rewrap`
    /// does this as the owner of the schema.
    pub async fn rewrap(&self) -> Result<u64> {
        let mut again = 0;
        for place in self.under_main_key() {
            let tally =
                place.seal_again(self.keys.main()).await.map_err(|error| PrivacyError::Refused(error.to_string()))?;
            if tally.unknown > 0 {
                return Err(PrivacyError::Refused(format!(
                    "no main key opens {} {}",
                    tally.unknown,
                    place.purpose().name()
                )));
            }
            if place.purpose() != Purpose::ErasedList {
                again += tally.again;
            }
        }
        Ok(again)
    }

    /// What the main key seals here ([`kernoid_store::rewrap`]). The lists of erased subjects come last: each holds a copy
    /// of its instance's secret as it is sealed in the database.
    pub fn under_main_key(&self) -> Vec<Place> {
        let mut places = self.keys.under_main_key();
        let privacy = self.clone();
        places.push(Place::new(Purpose::ErasedList, move |_, again| {
            let privacy = privacy.clone();
            async move { privacy.lists_under_main_key(again).await.map_err(RewrapError::other) }
        }));
        places
    }

    async fn lists_under_main_key(&self, again: bool) -> Result<Tally> {
        let mut tally = Tally::default();
        for row in self.db.find(tables::secrets().all().read(&["instance_id"])).await? {
            let instance = row.get("instance_id")?;
            let previous = match self.outside.read_list(instance).await {
                Ok(None | Some(None)) => continue,
                Ok(Some(Some((list, previous)))) => {
                    let copy = serde_json::from_slice::<ErasedList>(&list).ok().and_then(|list| unhex(&list.secret));
                    copy.and_then(|copy| self.keys.is_previous(instance, &copy).ok()).map(|copy| previous || copy)
                }
                Err(PrivacyError::Crypto(_) | PrivacyError::Blob(kernoid_store::BlobError::Crypto(_))) => None,
                Err(error) => return Err(error),
            };
            match previous {
                Some(false) => tally.current += 1,
                Some(true) if again => {
                    self.write_erased_list(instance, true).await?;
                    tally.current += 1;
                    tally.again += 1;
                }
                Some(true) => tally.previous += 1,
                None => tally.unknown += 1,
            }
        }
        Ok(tally)
    }

    /// What every registered holder keeps.
    pub fn inventory(&self) -> Vec<(String, Vec<DataKind>)> {
        self.holders.iter().map(|holder| (holder.name().to_owned(), holder.inventory())).collect()
    }

    // --- policy -----------------------------------------------------------------------------------------------------

    /// Sets the retention of a kind of data in `tenant`.
    pub async fn set_retention(&self, instance: Uuid, tenant: Uuid, rule: &Rule, by: &str) -> Result<()> {
        kernoid_privacy::retention::check(rule).map_err(refused)?;
        let event = PolicyEvent::RetentionSet {
            kind: rule.kind.clone(),
            minimum_days: rule.minimum_days,
            maximum_days: rule.maximum_days,
        };
        self.command(
            (instance, tenant),
            &tenant.to_string(),
            by,
            |_: &Policy| Ok(vec![event.clone()]),
            events::project_policy,
        )
        .await?;
        Ok(())
    }

    pub async fn remove_retention(&self, instance: Uuid, tenant: Uuid, kind: &str, by: &str) -> Result<()> {
        let event = PolicyEvent::RetentionRemoved { kind: kind.to_owned() };
        self.command(
            (instance, tenant),
            &tenant.to_string(),
            by,
            |_: &Policy| Ok(vec![event.clone()]),
            events::project_policy,
        )
        .await?;
        Ok(())
    }

    /// The retention rules of `tenant`.
    pub async fn retention(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<Rule>> {
        let rules = self.db.find(of_owner(retention().all(), instance, tenant)).await?;
        rules
            .into_iter()
            .map(|row| {
                Ok(Rule {
                    kind: row.get("kind")?,
                    minimum_days: row.get("minimum_days")?,
                    maximum_days: row.get("maximum_days")?,
                })
            })
            .collect()
    }

    /// Sets the periods of requests in `tenant`.
    pub async fn set_periods(&self, instance: Uuid, tenant: Uuid, periods: &Periods, by: &str) -> Result<()> {
        let event = PolicyEvent::PeriodsSet { periods: periods.clone() };
        self.command(
            (instance, tenant),
            &tenant.to_string(),
            by,
            |_: &Policy| Ok(vec![event.clone()]),
            events::project_policy,
        )
        .await?;
        Ok(())
    }

    /// The periods of requests in `tenant`; the defaults if it set none.
    pub async fn periods(&self, instance: Uuid, tenant: Uuid) -> Result<Periods> {
        periods_of(&mut Reader::Db(&self.db), instance, tenant).await
    }

    /// Sets whether the people of `tenant` may ask for their own erasure. What they asked for before goes on.
    pub async fn set_own_erasure(&self, instance: Uuid, tenant: Uuid, allowed: bool, by: &str) -> Result<()> {
        self.command(
            (instance, tenant),
            &tenant.to_string(),
            by,
            |_: &Policy| Ok(vec![PolicyEvent::OwnErasureSet { allowed }]),
            events::project_policy,
        )
        .await?;
        Ok(())
    }

    /// Whether the people of `tenant` may ask for their own erasure; they may unless it was switched off.
    pub async fn own_erasure(&self, instance: Uuid, tenant: Uuid) -> Result<bool> {
        own_erasure_of(&mut Reader::Db(&self.db), instance, tenant).await
    }

    // --- holds ------------------------------------------------------------------------------------------------------

    /// Sets a hold in `tenant`; returns its id. It waits for a deletion that is being accepted, and the other way round:
    /// what is accepted was not held.
    pub async fn set_hold(&self, instance: Uuid, tenant: Uuid, hold: &Hold, by: &str) -> Result<Uuid> {
        if hold.reason.trim().is_empty() {
            return Err(refused("a hold needs a reason"));
        }
        let object_kind = match &hold.covers {
            Covers::Object(object) => self.kind_of(tenant, object).await?,
            Covers::Kind(_) | Covers::Subject(_) => None,
        };
        let id = Uuid::now_v7();
        let event =
            HoldEvent::Set { covers: hold.covers.clone(), object_kind, reason: hold.reason.clone(), end: hold.end };
        self.command(
            (instance, tenant),
            &id.to_string(),
            by,
            |_: &HoldState| Ok(vec![event.clone()]),
            events::project_holds,
        )
        .await?;
        Ok(id)
    }

    /// Lifts a hold of `tenant`.
    pub async fn lift_hold(&self, instance: Uuid, tenant: Uuid, id: Uuid, by: &str) -> Result<()> {
        self.command(
            (instance, tenant),
            &id.to_string(),
            by,
            |state: &HoldState| match (state.exists, state.lifted) {
                (false, _) => Err("no such hold".into()),
                (true, true) => Ok(vec![]),
                (true, false) => Ok(vec![HoldEvent::Lifted]),
            },
            events::project_holds,
        )
        .await?;
        Ok(())
    }

    /// The holds of `tenant` in force at `now`.
    pub async fn holds(&self, instance: Uuid, tenant: Uuid, now: Timestamp) -> Result<Vec<HoldView>> {
        holds_of(&mut Reader::Db(&self.db), instance, tenant, now).await
    }

    // --- consents ---------------------------------------------------------------------------------------------------

    /// Publishes the next version of a consent text of `tenant`; returns its version.
    pub async fn publish_consent_text(
        &self,
        instance: Uuid,
        tenant: Uuid,
        text: &str,
        texts: std::collections::BTreeMap<String, String>,
        covers: Vec<String>,
        by: &str,
    ) -> Result<u32> {
        if text.is_empty() || texts.is_empty() {
            return Err(refused("a consent text needs an id and a text"));
        }
        let next = |state: &ConsentText| {
            Ok(vec![ConsentTextEvent::Published {
                text: text.to_owned(),
                version: state.version + 1,
                texts: texts.clone(),
                covers: covers.clone(),
            }])
        };
        let id = format!("{tenant}/{text}");
        let stored = self.command((instance, tenant), &id, by, next, events::project_consent_texts).await?;
        let ConsentTextEvent::Published { version, .. } =
            DomainEvent::decode(&stored[0].event_type, stored[0].revision, stored[0].payload.clone())?;
        Ok(version)
    }

    /// Records that `subject` of `tenant` gave (or withdrew) consent to `version` of `text` – `by` someone else for
    /// them, if so (kept under the subject's key).
    #[allow(clippy::too_many_arguments)]
    pub async fn decide_consent(
        &self,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        text: &str,
        version: u32,
        given: bool,
        by: Option<&str>,
        creator: &str,
    ) -> Result<()> {
        let key = [Value::from(instance), Value::from(tenant), Value::from(text), Value::from(version)];
        if self.db.get(consent_texts().at(key).read(&["version"])).await?.is_none() {
            return Err(refused("no such consent text"));
        }
        let (text, by) = (text.to_owned(), by.map(str::to_owned));
        let event = if given {
            ConsentEvent::Given { text, version, by }
        } else {
            ConsentEvent::Withdrawn { text, version, by }
        };
        let decided = |_: &Consents| Ok(vec![event.clone()]);
        self.command((instance, tenant), subject, creator, decided, events::project_consents).await?;
        Ok(())
    }

    /// Every version of the consent texts of `tenant`, by their ids and versions.
    pub async fn consent_texts(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<kernoid_privacy::consent::Text>> {
        let rows = self.db.find(of_owner(consent_texts().all(), instance, tenant)).await?;
        rows.into_iter()
            .map(|row| {
                Ok(kernoid_privacy::consent::Text {
                    id: row.get("text_id")?,
                    version: row.get("version")?,
                    texts: read(&row, "texts", "a consent text")?,
                    covers: read(&row, "covers", "a consent text")?,
                })
            })
            .collect()
    }

    /// Every consent decision of `subject`, oldest first.
    pub async fn consents(&self, instance: Uuid, subject: &str) -> Result<Vec<kernoid_privacy::consent::Decision>> {
        let events = self.events_of::<Consents>(instance, subject).await?;
        let mut decisions = Vec::with_capacity(events.len());
        for event in events {
            let decision: ConsentEvent = DomainEvent::decode(&event.event_type, event.revision, event.payload)?;
            let (text, version, given, by) = match decision {
                ConsentEvent::Given { text, version, by } => (text, version, true, by),
                ConsentEvent::Withdrawn { text, version, by } => (text, version, false, by),
            };
            decisions.push(kernoid_privacy::consent::Decision {
                subject: subject.to_owned(),
                by: by.filter(|by| !by.is_empty()),
                text,
                version,
                given,
                at: event.created_at,
            });
        }
        Ok(decisions)
    }

    // --- requests ---------------------------------------------------------------------------------------------------

    /// A request of `kind` for `subject` of `tenant`, by `by` (the subject themself after a fresh login, or someone
    /// with the permission to manage privacy – the caller checks). Returns its id.
    pub async fn request(
        &self,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        kind: Kind,
        by: &str,
        now: Timestamp,
    ) -> Result<Uuid> {
        let open = of_subject(instance, tenant, subject).when(is("kind", kind.as_str())).when(one_of("state", OPEN));
        if self.db.count(open, 1).await? > 0 {
            return Err(refused(AlreadyOpen(kind).to_string()));
        }
        let hash = self.subject_hash(instance, subject).await?;
        let erased = self.db.get(erased().at([Value::from(instance), Value::from(hash)])).await?.is_some();
        if erased {
            return Err(refused("this subject was erased"));
        }
        let of = Subject::new(tenant.to_string(), subject);
        if matches!(kind, Kind::Erase | Kind::Restrict)
            && let Some(objection) = self.objection(&of).await?
        {
            return Err(refused(objection.reason));
        }
        let made = self.add_request(instance, tenant, subject, kind, by, now).await;
        match made {
            // Somebody else asked for it at the same moment.
            Err(PrivacyError::Events(kernoid_store::events::Error::Refused(refusal)))
                if refusal.is::<AlreadyOpen>() =>
            {
                Err(refused(refusal.to_string()))
            }
            made => made,
        }
    }

    /// A request of `account` for itself – the caller checked its fresh login. An erasure is refused with
    /// [`PrivacyError::OwnErasureOff`] while the tenant does not allow it.
    pub async fn request_own(
        &self,
        instance: Uuid,
        tenant: Uuid,
        account: Uuid,
        kind: Kind,
        now: Timestamp,
    ) -> Result<Uuid> {
        let (subject, by) = (account.to_string(), format!("account:{account}"));
        if kind != Kind::Erase {
            return self.request(instance, tenant, &subject, kind, &by, now).await;
        }
        let guarded = self.while_own_erasure(instance, tenant);
        match guarded.request(instance, tenant, &subject, kind, &by, now).await {
            Err(PrivacyError::Events(kernoid_store::events::Error::Refused(refusal)))
                if refusal.is::<OwnErasureOff>() =>
            {
                Err(OwnErasureOff.into())
            }
            made => made,
        }
    }

    async fn add_request(
        &self,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        kind: Kind,
        by: &str,
        now: Timestamp,
    ) -> Result<Uuid> {
        let due = self.periods(instance, tenant).await?.due(kind, now);
        let id = Uuid::now_v7();
        let event = RequestEvent::Requested { subject: subject.to_owned(), kind, requested_by: by.to_owned(), due };
        self.command(
            (instance, tenant),
            &id.to_string(),
            by,
            |_: &Request| Ok(vec![event.clone()]),
            events::project_only_request,
        )
        .await?;
        Ok(id)
    }

    /// Withdraws a request that has not started to erase (during the grace period of an erasure). What else restricts
    /// the subject stays: a restriction asked for on its own ends only with its release.
    pub async fn withdraw(&self, instance: Uuid, tenant: Uuid, id: Uuid, by: &str) -> Result<()> {
        let request = self.request_view(id).await?;
        if request.owner != tenant {
            return Err(PrivacyError::NotFound);
        }
        let periods = self.periods(instance, tenant).await?;
        if request.kind == Kind::Erase && !request.state.is_final() && !request.can_withdraw(&periods, Timestamp::now())
        {
            return Err(refused("the erasure has begun: it cannot be withdrawn any more"));
        }
        self.move_request(instance, tenant, id, by, request.kind, State::Withdrawn, None, None).await?;
        if request.kind == Kind::Erase && request.state != State::Requested {
            self.release(instance, tenant, &request.subject).await?;
        }
        Ok(())
    }

    /// Lifts the restriction of `subject` unless something still asks for it.
    async fn release(&self, instance: Uuid, tenant: Uuid, subject: &str) -> Result<()> {
        if self.restricted(instance, tenant, subject).await? {
            return Ok(());
        }
        self.restrict_all(&Subject::new(tenant.to_string(), subject), false).await
    }

    /// Whether anything asks for `subject` to be restricted (KPR 0020, 5.3): the later of its last restriction and
    /// its last release is the restriction, or an erasure of it is under way. Computed from the requests rather than
    /// counted, so no step done twice or left out can make it wrong.
    pub async fn restricted(&self, instance: Uuid, tenant: Uuid, subject: &str) -> Result<bool> {
        let theirs = of_subject(instance, tenant, subject);
        let erasing = one_of("state", ["checked", "waiting", "restricted", "erasing"]);
        if self.db.count(theirs.clone().when(is("kind", "erase")).when(erasing), 1).await? > 0 {
            return Ok(true);
        }
        let either = theirs.when(one_of("kind", ["restrict", "release"])).when(one_of("state", ["working", "done"]));
        let mut last: Option<(Timestamp, Uuid, bool)> = None;
        for row in self.db.find(either.read(&["requested_at", "id", "kind"])).await? {
            let this = (row.get("requested_at")?, row.get("id")?, row.get::<String>("kind")? == "restrict");
            last = last.max(Some(this));
        }
        Ok(last.is_some_and(|(_, _, restricts)| restricts))
    }

    /// The kind of the object `id` in `tenant`, if one of the holders keeps it and a hold can name it by itself.
    pub async fn kind_of(&self, tenant: Uuid, id: &str) -> Result<Option<String>> {
        let tenant = tenant.to_string();
        for holder in self.holders.iter() {
            let kind = holder.kind_of(&tenant, id).await;
            if let Some(kind) = kind.map_err(|error| refused(format!("{}: {error}", holder.name())))? {
                return Ok(Some(kind));
            }
        }
        Ok(None)
    }

    /// The first holder's word that nothing of `subject` may be erased or taken out of use.
    async fn objection(&self, subject: &Subject) -> Result<Option<HeldBack>> {
        for holder in &self.holders {
            let objection =
                holder.objection(subject).await.map_err(|error| refused(format!("{}: {error}", holder.name())))?;
            if objection.is_some() {
                return Ok(objection);
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn move_request(
        &self,
        instance: Uuid,
        tenant: Uuid,
        id: Uuid,
        by: &str,
        kind: Kind,
        to: State,
        grace_ends: Option<Timestamp>,
        held_until: Option<Timestamp>,
    ) -> Result<()> {
        self.command(
            (instance, tenant),
            &id.to_string(),
            by,
            |state: &Request| match state.state {
                None => Err("no such request".into()),
                Some(from) if from == to => Ok(vec![]),
                Some(from) if may_move(kind, from, to) => {
                    Ok(vec![RequestEvent::Moved { state: to, grace_ends, held_until }])
                }
                Some(from) => Err(format!("a request cannot go from {from} to {to}")),
            },
            events::project_requests,
        )
        .await?;
        Ok(())
    }

    /// Notes that `by` fetched the archive of an export: in the audit log, and under the guard, if there is one.
    pub async fn collected(&self, instance: Uuid, tenant: Uuid, id: Uuid, by: &str) -> Result<()> {
        self.command(
            (instance, tenant),
            &id.to_string(),
            by,
            |request: &Request| match request.exists {
                true => Ok(vec![RequestEvent::Collected]),
                false => Err("no such request".into()),
            },
            events::project_requests,
        )
        .await?;
        Ok(())
    }

    /// One request.
    pub async fn request_view(&self, id: Uuid) -> Result<RequestView> {
        request_of(self.db.get(requests().at([id])).await?.ok_or(PrivacyError::NotFound)?)
    }

    /// The requests of `tenant`, newest first.
    pub async fn requests(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<RequestView>> {
        let mut all = self.requests_where(of_owner(requests().by("by_owner"), instance, tenant)).await?;
        all.reverse();
        Ok(all)
    }

    /// Open requests of `tenant` with where they stand against their due date at `now` – what the administrators are
    /// shown and warned of (KPR 0020, 4.1).
    pub async fn standing(&self, instance: Uuid, tenant: Uuid, now: Timestamp) -> Result<Vec<(RequestView, Standing)>> {
        let periods = self.periods(instance, tenant).await?;
        Ok(self
            .requests_where(of_owner(requests().by("by_owner"), instance, tenant).when(one_of("state", OPEN)))
            .await?
            .into_iter()
            .map(|request| {
                let standing = periods.standing(request.due, now);
                (request, standing)
            })
            .collect())
    }

    /// Those found, oldest first.
    async fn requests_where(&self, of: kernoid_db::Find) -> Result<Vec<RequestView>> {
        let mut found = self.db.find(of).await?.into_iter().map(request_of).collect::<Result<Vec<_>>>()?;
        found.sort_by_key(|request| (request.requested_at, request.id));
        Ok(found)
    }

    // --- flows ------------------------------------------------------------------------------------------------------

    /// Carries every open request as far as it goes at `now`: the body of a job of the role `worker` (KPR 0018), of which
    /// one runs at a time. What puts a person out of use or back goes first, and again every few seconds between requests
    /// that may take long. A step that fails is counted on the request and tried again at the next run; what a crash interrupts goes on
    /// there, too.
    pub async fn run_due(&self, now: Timestamp) -> Result<Progress> {
        if let Err(error) = self.remove_expired(now).await {
            tracing::warn!(%error, "removing expired exports failed; it is tried again");
        }
        let (mut progress, mut ending, mut begun) = (Progress::default(), Ending::default(), Begun::default());
        self.begin(now, &mut begun, &mut progress).await?;
        for (id, instance) in self.open(requests().by("pending").when(one_of("state", OPEN))).await? {
            if begun.at.is_none_or(|at| at.elapsed() >= BEGIN_EVERY) {
                self.begin(now, &mut begun, &mut progress).await?;
            }
            if begun.failed.contains(&id) {
                continue;
            }
            self.carry(instance, id, now, |_| true, &mut progress, &mut ending).await?;
            if ending.since.is_some_and(|since| since.elapsed() >= LIST_EVERY) {
                self.finish(&mut ending, &mut progress).await?;
            }
        }
        self.finish(&mut ending, &mut progress).await?;
        Ok(progress)
    }

    /// The ids of the requests found, with their instances, those longest in their state first.
    async fn open(&self, of: kernoid_db::Find) -> Result<Vec<(Uuid, Uuid)>> {
        let mut open = Vec::new();
        let mut after: Option<[Value; 2]> = None;
        loop {
            let mut page = of.clone().limit(PAGE);
            if let Some(after) = after.take() {
                page = page.after(after);
            }
            let rows = self.db.find(page.read(&["id", "instance_id", "state_since"])).await?;
            for row in &rows {
                open.push((row.get("id")?, row.get("instance_id")?));
            }
            match rows.last() {
                Some(last) if rows.len() == PAGE as usize => {
                    after = Some([last.value("state_since")?.clone(), last.value("id")?.clone()]);
                }
                _ => return Ok(open),
            }
        }
    }

    /// The quick steps of requests that are new: whoever is to be erased or restricted is out of use, whoever is released
    /// is back.
    async fn begin(&self, now: Timestamp, begun: &mut Begun, progress: &mut Progress) -> Result<()> {
        let new = requests().by("pending").when(one_of("state", ["requested", "checked", "working"]));
        for (id, instance) in self.open(new.when(one_of("kind", ["erase", "restrict", "release"]))).await? {
            if !begun.seen.insert(id) {
                continue;
            }
            let quick = |request: &RequestView| {
                request.kind != Kind::Erase || matches!(request.state, State::Requested | State::Checked)
            };
            if !self.carry(instance, id, now, quick, progress, &mut Ending::default()).await? {
                begun.failed.insert(id);
            }
        }
        begun.at = Some(Instant::now());
        Ok(())
    }

    /// Carries one request step by step while it moves and `on` says so; whether no step failed.
    async fn carry(
        &self,
        instance: Uuid,
        id: Uuid,
        now: Timestamp,
        on: impl Fn(&RequestView) -> bool,
        progress: &mut Progress,
        ending: &mut Ending,
    ) -> Result<bool> {
        let mut moved = false;
        loop {
            let request = self.request_view(id).await?;
            // Held back just now: looked at again with the next run.
            if !on(&request) || (moved && request.state == State::Restricted) {
                return Ok(true);
            }
            match self.step(instance, &request, now).await {
                Ok(Step::Moved) => (moved, progress.moved) = (true, progress.moved + 1),
                Ok(Step::Stayed) => return Ok(true),
                Ok(Step::Erased) => {
                    ending.add(instance, request.owner, id);
                    return Ok(true);
                }
                Err(error) => {
                    self.failed(id, &error, progress).await?;
                    return Ok(false);
                }
            }
        }
    }

    /// Counts a failed step on its request.
    async fn failed(&self, id: Uuid, error: &PrivacyError, progress: &mut Progress) -> Result<()> {
        progress.failed += 1;
        tracing::warn!(request = %id, %error, "a step of a privacy request failed; it is tried again");
        let noted = Changes::new().add("attempts", 1).set("last_error", error.to_string().replace('\0', ""));
        self.db.change(requests().at([id]), noted).await?;
        Ok(())
    }

    /// Ends erasures: first the list of erased subjects has them, then they are done. Until then they stay as they are,
    /// and are carried out again if this is interrupted.
    async fn finish(&self, ending: &mut Ending, progress: &mut Progress) -> Result<()> {
        for (instance, ended) in std::mem::take(ending).of {
            let listed = self.store_erased_list(instance).await;
            for (tenant, id) in ended {
                let done = match &listed {
                    Ok(()) => {
                        self.move_request(instance, tenant, id, WORKER, Kind::Erase, State::Done, None, None).await
                    }
                    Err(error) => Err(refused(format!("the list of erased subjects: {error}"))),
                };
                match done {
                    Ok(()) => progress.moved += 1,
                    Err(error) => self.failed(id, &error, progress).await?,
                }
            }
        }
        Ok(())
    }

    /// One step of a request.
    async fn step(&self, instance: Uuid, request: &RequestView, now: Timestamp) -> Result<Step> {
        let tenant = request.owner;
        let subject = Subject::new(tenant.to_string(), &request.subject);
        let to = |state, grace_ends| {
            self.move_request(instance, tenant, request.id, WORKER, request.kind, state, grace_ends, None)
        };
        match (request.kind, request.state) {
            (Kind::Erase, State::Requested) => to(State::Checked, None).await?,
            (Kind::Erase, State::Checked) => {
                // Asked again: who else could administer may have gone since the request. It stays here, with the
                // reason shown, and never skips its grace period.
                if let Some(objection) = self.objection(&subject).await? {
                    return Err(refused(objection.reason));
                }
                // The account is restricted while the request can still be withdrawn.
                self.restrict_all(&subject, true).await?;
                let grace_ends = self.periods(instance, tenant).await?.grace_ends(now);
                to(State::Waiting, Some(grace_ends)).await?;
            }
            (Kind::Erase, State::Waiting) if request.grace_ends.is_some_and(|end| end <= now) => {
                to(State::Erasing, None).await?;
            }
            (Kind::Erase, State::Restricted) => {
                // Looked at again until every hold has ended or was lifted.
                if !self.held_kinds(instance, &subject, tenant, now).await?.is_empty()
                    || self.objection(&subject).await?.is_some()
                {
                    return Ok(Step::Stayed);
                }
                to(State::Erasing, None).await?;
            }
            (Kind::Erase, State::Erasing) => return self.erase(instance, request, &subject, now).await,
            (Kind::Export | Kind::Restrict | Kind::Release, State::Requested) => to(State::Working, None).await?,
            (Kind::Export, State::Working) => {
                self.export(instance, request, &subject, now).await?;
                to(State::Done, None).await?;
            }
            (Kind::Restrict, State::Working) => {
                self.restrict_all(&subject, true).await?;
                to(State::Done, None).await?;
            }
            (Kind::Release, State::Working) => {
                self.release(instance, tenant, &request.subject).await?;
                to(State::Done, None).await?;
            }
            _ => return Ok(Step::Stayed),
        }
        Ok(Step::Moved)
    }

    async fn restrict_all(&self, subject: &Subject, on: bool) -> Result<()> {
        for holder in &self.holders {
            holder.restrict(subject, on).await.map_err(|error| refused(format!("{}: {error}", holder.name())))?;
        }
        Ok(())
    }

    /// The kinds of the holders that a hold in force covers for `subject`. A hold on one object keeps the whole kind of the
    /// subject it is of: holders erase by kind.
    async fn held_kinds(
        &self,
        instance: Uuid,
        subject: &Subject,
        tenant: Uuid,
        now: Timestamp,
    ) -> Result<Vec<HeldBack>> {
        let holds = self.holds(instance, tenant, now).await?;
        let mut held = self.held_by(&holds, &subject.id, now);
        let objects: BTreeMap<&str, &Hold> = holds
            .iter()
            .filter_map(|view| match &view.hold.covers {
                Covers::Object(id) => Some((id.as_str(), &view.hold)),
                _ => None,
            })
            .collect();
        if objects.is_empty() {
            return Ok(held);
        }
        let ids: Vec<String> = objects.keys().map(|id| (*id).to_owned()).collect();
        for holder in &self.holders {
            let theirs = holder.objects(subject, &ids).await;
            for (id, kind) in theirs.map_err(|error| refused(format!("{}: {error}", holder.name())))? {
                if let Some(hold) = objects.get(id.as_str()) {
                    held.push(HeldBack { kind, reason: hold.reason.clone(), until: hold.end });
                }
            }
        }
        Ok(held)
    }

    /// Which of `objects` – of `kind`, kept of `subject` – a hold in force keeps (KPR 0020, 5.3). What deletes anything for
    /// good asks before it does, whoever wants it: a person, a program, a retention rule. One look, however many there are.
    pub async fn held_objects(
        &self,
        instance: Uuid,
        tenant: Uuid,
        subject: Option<&str>,
        kind: &str,
        objects: &[String],
    ) -> Result<Vec<String>> {
        let holds = self.holds(instance, tenant, Timestamp::now()).await?;
        if holds.is_empty() {
            return Ok(Vec::new());
        }
        let all = holds.iter().any(|view| match &view.hold.covers {
            Covers::Kind(held) => held == kind,
            Covers::Subject(held) => Some(held.as_str()) == subject,
            Covers::Object(_) => false,
        });
        if all {
            return Ok(objects.to_vec());
        }
        let held: std::collections::HashSet<&str> = holds
            .iter()
            .filter_map(|view| match &view.hold.covers {
                Covers::Object(id) => Some(id.as_str()),
                _ => None,
            })
            .collect();
        Ok(objects.iter().filter(|id| held.contains(id.as_str())).cloned().collect())
    }

    /// The kinds of the holders that `holds` on kinds and subjects cover for `subject`.
    fn held_by(&self, holds: &[HoldView], subject: &str, now: Timestamp) -> Vec<HeldBack> {
        let holds: Vec<Hold> = holds.iter().map(|view| view.hold.clone()).collect();
        let mut held = Vec::new();
        for holder in &self.holders {
            for kind in holder.inventory() {
                let item = kernoid_privacy::Item {
                    kind: kind.kind.clone(),
                    object: None,
                    subject: Some(subject.to_owned()),
                    created: now,
                };
                if let kernoid_privacy::retention::Erasure::Restrict { until, reason } =
                    kernoid_privacy::retention::erasure(&item, &[], &holds, now)
                {
                    held.push(HeldBack { kind: kind.kind, reason, until });
                }
            }
        }
        held
    }

    /// Erases what is not held through every holder; restricts what is. Once nothing is held, destroys the subject's
    /// keys and payloads, enters it in the list of erased subjects and keeps the record.
    async fn erase(&self, instance: Uuid, request: &RequestView, subject: &Subject, now: Timestamp) -> Result<Step> {
        let tenant = request.owner;
        let held = match self.objection(subject).await? {
            // Nothing at all is erased then, by any holder: half an erasure would leave an account nobody can use.
            Some(objection) => return self.hold_back(instance, request, &[objection]).await.map(|()| Step::Moved),
            None => self.held_kinds(instance, subject, tenant, now).await?,
        };
        let mut erased = Vec::new();
        let mut held_back = held.clone();
        for holder in &self.holders {
            let kinds: Vec<String> = holder
                .inventory()
                .into_iter()
                .map(|kind| kind.kind)
                .filter(|kind| !held.iter().any(|h| &h.kind == kind))
                .collect();
            if kinds.is_empty() {
                continue;
            }
            let report = holder
                .erase(subject, &Scope { kinds })
                .await
                .map_err(|error| refused(format!("{}: {error}", holder.name())))?;
            erased.extend(report.erased);
            held_back.extend(report.held);
        }
        self.forget_exports(instance, tenant, &request.subject, now).await?;
        // The objects go now, not at the worker's next round: done means gone.
        self.collect_garbage().await?;
        if !held_back.is_empty() {
            return self.hold_back(instance, request, &held_back).await.map(|()| Step::Moved);
        }
        let hash = self.subject_hash(instance, &request.subject).await?;
        let record = Object::new()
            .set("request_id", request.id)
            .set("instance_id", instance)
            .set("owner", tenant)
            .set("subject_hash", hash.clone())
            .set("erased", json(&erased))
            .set("held", json(&held_back))
            .set("done_at", now);
        transaction!(self.db, Isolation::Locked, |tx| {
            self.forget(tx, instance, &request.subject, &hash, now).await?;
            tx.insert(records(), record.clone()).await?;
            Ok::<_, PrivacyError>(())
        })?;
        Ok(Step::Erased)
    }

    /// Destroys the keys of `subject` with all they seal, and enters it as erased.
    async fn forget(&self, tx: &mut Tx<'_>, instance: Uuid, subject: &str, hash: &[u8], at: Timestamp) -> Result<()> {
        self.keys.destroy(tx, instance, subject).await?;
        tx.remove_all(consents().all().when(is("instance_id", instance)).when(is("subject", subject))).await?;
        tx.insert(tables::erased(), erased_row(instance, hash, at)).await?;
        Ok(())
    }

    /// What is held stays restricted, as it is since the grace period, until the holds end.
    async fn hold_back(&self, instance: Uuid, request: &RequestView, held: &[HeldBack]) -> Result<()> {
        let mut reasons: Vec<&str> = held.iter().map(|held| held.reason.as_str()).collect();
        tracing::info!(request = %request.id, held = held.len(), "an erasure is held back");
        let until = latest_end(held);
        self.move_request(instance, request.owner, request.id, WORKER, Kind::Erase, State::Restricted, None, until)
            .await?;
        reasons.sort_unstable();
        reasons.dedup();
        let told = Changes::new().set("last_error", reasons.join("; "));
        self.db.change(requests().at([request.id]), told).await?;
        Ok(())
    }

    async fn collect_garbage(&self) -> Result<()> {
        const BATCH: i64 = 500;
        let (Outside::Kernoid(blobs), Log::Kernoid(events)) = (&self.outside, &self.log) else { return Ok(()) };
        while kernoid_store::garbage::collect(events.pool(), blobs, BATCH).await? == BATCH as usize {}
        Ok(())
    }

    /// The records of finished erasures of `tenant`.
    pub async fn records(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<ErasureRecord>> {
        let rows = self.db.find(of_owner(records().by("by_done"), instance, tenant)).await?;
        rows.into_iter()
            .map(|row| {
                Ok(ErasureRecord {
                    request: row.get("request_id")?,
                    subject_hash: hex(&row.get::<Vec<u8>>("subject_hash")?),
                    erased: read(&row, "erased", "a record")?,
                    held: read(&row, "held", "a record")?,
                    done: row.get("done_at")?,
                })
            })
            .collect()
    }

    // --- the list of erased subjects --------------------------------------------------------------------------------

    /// Brings the list of erased subjects of `instance` in object storage up to date, with the sealed secret of its hashes.
    pub async fn store_erased_list(&self, instance: Uuid) -> Result<()> {
        self.write_erased_list(instance, false).await
    }

    /// Writes the list if it lacks anyone – or, with `again`, in any case. What only the list knows is entered in the
    /// database first: nobody ever leaves it.
    async fn write_erased_list(&self, instance: Uuid, mut again: bool) -> Result<()> {
        loop {
            let Some(listed) = self.adopt_list(instance).await? else {
                tracing::warn!(%instance, "no object storage: the list of erased subjects is kept only in the database");
                return Ok(());
            };
            let known = self.known_erased(instance).await?;
            // Looked at once more after writing: another process may have written an older one meanwhile.
            if !again && known.keys().all(|hash| listed.contains_key(hash)) {
                return Ok(());
            }
            again = false;
            self.replace_list(instance, known).await?;
        }
    }

    async fn replace_list(&self, instance: Uuid, of: BTreeMap<String, Timestamp>) -> Result<()> {
        let secret = hex(&self.keys.sealed_secret(instance).await?);
        let mut erased: Vec<ErasedEntry> = of.into_iter().map(|(hash, at)| ErasedEntry { hash, at }).collect();
        erased.sort_by_key(|entry| entry.at);
        let list = serde_json::to_vec(&ErasedList { secret, erased });
        let list = list.map_err(|_| PrivacyError::Corrupt("the list of erased subjects"))?;
        self.outside.write_list(instance, Bytes::from(list)).await
    }

    /// Takes `subject` of `tenant` off the list of erased subjects, in the database and in object storage – or, without a
    /// subject, `tenant` itself with those of its people who were erased since it was deleted. It is how a restored backup
    /// brings somebody back on purpose (KPR 0020, 4.4): called after the restore, before anything applies the list, while
    /// nothing else runs. The tenant's log keeps that it was done. Returns how many entries were taken off. In kernoid it
    /// takes the role that owns the tables: the one it runs as adds to the list only.
    pub async fn bring_back(&self, instance: Uuid, tenant: Uuid, subject: Option<&str>, by: &str) -> Result<usize> {
        self.adopt_list(instance).await?;
        let secret = self.secret(instance).await?;
        let hash_of = |subject: &str| hex(&kernoid_crypt::secret::keyed(&secret, subject.as_bytes()));
        let known = self.known_erased(instance).await?;
        let deleted = hex(&tenant_hash(&secret, tenant));
        let mut back = BTreeMap::new();
        match (subject, known.get(&deleted)) {
            (Some(_), Some(_)) => {
                return Err(refused("the tenant itself is on the list: it has to come back, with its people"));
            }
            (Some(subject), None) => {
                back.insert(hash_of(subject), Some(subject.to_owned()));
            }
            (None, since) => {
                back.insert(deleted.clone(), None);
                for (subject, owner) in self.subjects(instance).await? {
                    let hash = hash_of(&subject);
                    if owner == tenant && since.is_some_and(|since| known.get(&hash).is_some_and(|at| at >= since)) {
                        back.insert(hash, Some(subject));
                    }
                }
            }
        }
        if !back.keys().all(|hash| known.contains_key(hash)) {
            return Err(refused("not on the list of erased subjects"));
        }
        for subject in back.values().flatten() {
            let open = of_subject(instance, tenant, subject).when(is("kind", "erase")).when(one_of("state", OPEN));
            if self.db.count(open, 1).await? > 0 {
                return Err(refused(format!(
                    "an erasure of {subject} is open here: withdraw it first – or, if it has begun, restore the backup again"
                )));
            }
        }
        let hashes: Vec<String> = back.into_keys().collect();
        // The list first: what only it knows is entered in the database again.
        if let Some(mut listed) = self.adopt_list(instance).await? {
            listed.retain(|hash, _| !hashes.contains(hash));
            self.replace_list(instance, listed).await?;
        }
        self.command(
            (instance, tenant),
            &tenant.to_string(),
            by,
            |_: &Policy| Ok(vec![PolicyEvent::BroughtBack { subject_hashes: hashes.clone() }]),
            events::project_policy,
        )
        .await?;
        let listed = self.adopt_list(instance).await?.unwrap_or_default();
        if hashes.iter().any(|hash| listed.contains_key(hash)) {
            return Err(refused("something else wrote the list meanwhile: stop kernoid, then try again"));
        }
        tracing::warn!(%instance, %tenant, entries = hashes.len(), by, "taken off the list of erased subjects");
        Ok(hashes.len())
    }

    /// Everyone the database knows as erased, by the hash.
    async fn known_erased(&self, instance: Uuid) -> Result<BTreeMap<String, Timestamp>> {
        let mut known = BTreeMap::new();
        let mut after: Option<Value> = None;
        loop {
            let mut page = erased().all().when(is("instance_id", instance)).limit(PAGE);
            if let Some(after) = after.take() {
                page = page.after([after]);
            }
            let rows = self.db.find(page).await?;
            for row in &rows {
                known.insert(hex(&row.get::<Vec<u8>>("subject_hash")?), row.get("erased_at")?);
            }
            match rows.last() {
                Some(last) if rows.len() == PAGE as usize => after = Some(last.value("subject_hash")?.clone()),
                _ => return Ok(known),
            }
        }
    }

    /// Reads the list in object storage and enters in the database whom only it knows; none without object storage.
    async fn adopt_list(&self, instance: Uuid) -> Result<Option<BTreeMap<String, Timestamp>>> {
        let Some(stored) = self.outside.read_list(instance).await? else { return Ok(None) };
        let Some((bytes, _)) = stored else { return Ok(Some(BTreeMap::new())) };
        self.enter_list(instance, &bytes).await.map(Some)
    }

    /// Enters in the database whom a list knows and it does not.
    async fn enter_list(&self, instance: Uuid, list: &[u8]) -> Result<BTreeMap<String, Timestamp>> {
        let corrupt = || PrivacyError::Corrupt("the list of erased subjects");
        let list: ErasedList = serde_json::from_slice(list).map_err(|_| corrupt())?;
        let sealed = unhex(&list.secret).ok_or(PrivacyError::Corrupt("the secret of the list"))?;
        if self.keys.adopt_secret(instance, &sealed).await? != self.keys.secret(instance).await? {
            return Err(PrivacyError::Corrupt("the list of erased subjects was made with another secret"));
        }
        let listed: BTreeMap<String, Timestamp> = list.erased.into_iter().map(|entry| (entry.hash, entry.at)).collect();
        let known = self.known_erased(instance).await?;
        for (hash, at) in listed.iter().filter(|(hash, _)| !known.contains_key(*hash)) {
            self.db.insert(erased(), erased_row(instance, &unhex(hash).ok_or_else(corrupt)?, *at)).await?;
        }
        Ok(listed)
    }

    /// The list of erased subjects of `instance` as it lies in object storage, to keep it while an older copy of that is
    /// restored; none if nobody was erased. It has keyed hashes and times, and the secret of the hashes sealed with the main
    /// key: no personal data.
    pub async fn erased_list(&self, instance: Uuid) -> Result<Option<serde_json::Value>> {
        let Some((bytes, _)) = self.outside.read_list(instance).await?.ok_or(PrivacyError::NoObjectStorage)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes).map(Some).map_err(|_| PrivacyError::Corrupt("the list of erased subjects"))
    }

    /// Puts a list kept by [`erased_list`](Self::erased_list) back, after the restore and before anything applies the
    /// list: whom the one in object storage names stays on it. Returns how many the list kept has.
    pub async fn put_back_erased_list(&self, instance: Uuid, kept: &serde_json::Value) -> Result<usize> {
        let kept = self.enter_list(instance, kept.to_string().as_bytes()).await?;
        self.write_erased_list(instance, false).await?;
        Ok(kept.len())
    }

    /// Sees to it that `instance` has its secret of keyed hashes – that of the list in object storage, if there is one: an
    /// older backup may lack it, and with a new one nobody on the list would be found again.
    pub async fn prepare(&self, instance: Uuid) -> Result<()> {
        self.secret(instance).await.map(drop)
    }

    async fn secret(&self, instance: Uuid) -> Result<Vec<u8>> {
        if !self.keys.has_secret(instance).await? {
            self.adopt_list(instance).await?;
        }
        self.keys.secret(instance).await
    }

    async fn subject_hash(&self, instance: Uuid, subject: &str) -> Result<Vec<u8>> {
        Ok(kernoid_crypt::secret::keyed(&self.secret(instance).await?, subject.as_bytes()).to_vec())
    }

    /// After a restore: enters in the database whom only the list in object storage knows as erased in `instance`.
    pub async fn adopt_erased_list(&self, instance: Uuid) -> Result<()> {
        self.adopt_list(instance).await.map(drop)
    }

    /// After a restore (`kernoid migrate`, the worker on start): applies every erasure on the list in object storage
    /// that the restored database does not show as done – destroys the subject's keys and payloads, enters it as erased
    /// and opens a request in the state `erasing`, so that every holder erases again. Returns how many subjects it
    /// applied.
    pub async fn apply_erased_list(&self, now: Timestamp) -> Result<usize> {
        let (mut applied, mut progress, mut ending) = (0, Progress::default(), Ending::default());
        let mut last: Option<Uuid> = None;
        loop {
            let mut next = subject_keys().all().read(&["instance_id"]);
            if let Some(last) = last {
                next = next.after([last]);
            }
            let Some(instance) = self.db.first(next).await?.map(|row| row.get::<Uuid>("instance_id")).transpose()?
            else {
                break;
            };
            last = Some(instance);
            let Some(listed) = self.adopt_list(instance).await? else { break };
            if listed.is_empty() {
                continue;
            }
            let secret = self.keys.secret(instance).await?;
            for (subject, owner) in self.subjects(instance).await? {
                let hash = kernoid_crypt::secret::keyed(&secret, subject.as_bytes()).to_vec();
                let Some(at) = listed.get(&hex(&hash)) else { continue };
                let id = self.erase_again(instance, owner, &subject, &hash, *at).await?;
                applied += 1;
                let request = self.request_view(id).await?;
                match self.step(instance, &request, now).await {
                    Ok(Step::Erased) => ending.add(instance, owner, id),
                    Ok(_) => {}
                    Err(error) => self.failed(id, &error, &mut progress).await?,
                }
            }
        }
        self.finish(&mut ending, &mut progress).await?;
        Ok(applied)
    }

    /// Who has keys in `instance`, with their owners.
    async fn subjects(&self, instance: Uuid) -> Result<BTreeSet<(String, Uuid)>> {
        let mut subjects = BTreeSet::new();
        let mut after: Option<[Value; 2]> = None;
        loop {
            let mut page = subject_keys().all().when(is("instance_id", instance)).limit(PAGE);
            if let Some(after) = after.take() {
                page = page.after(after);
            }
            let rows = self.db.find(page.read(&["subject", "number", "owner"])).await?;
            for row in &rows {
                subjects.insert((row.get("subject")?, row.get("owner")?));
            }
            match rows.last() {
                Some(last) if rows.len() == PAGE as usize => {
                    after = Some([last.value("subject")?.clone(), last.value("number")?.clone()]);
                }
                _ => return Ok(subjects),
            }
        }
    }

    /// Has the holders erase what a restore brought back, without a grace period – that ended before the backup was
    /// restored: in one transaction the keys are gone and the request is there. A hold the restore brought back is
    /// respected until it is lifted.
    async fn erase_again(
        &self,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        hash: &[u8],
        at: Timestamp,
    ) -> Result<Uuid> {
        if let Log::Kernoid(events) = &self.log {
            let mut both = events.pool().begin().await?;
            let id = self.begin_erasure(&mut both, instance, tenant, subject, WORKER).await?;
            self.forget(&mut self.db.lend(&mut both)?, instance, subject, hash, at).await?;
            both.commit().await?;
            return Ok(id);
        }
        transaction!(self.db, Isolation::Locked, |tx| {
            let id = self.begin_erasure_in(&mut *tx, instance, tenant, subject, WORKER).await?;
            self.forget(tx, instance, subject, hash, at).await?;
            Ok(id)
        })
    }

    // --- tenants that are deleted -----------------------------------------------------------------------------------

    /// Enters a deleted tenant beside the erased subjects, in the transaction that deletes it: restored from an older
    /// backup, it is known as deleted ([`deleted_tenants`](Self::deleted_tenants)). Call [`prepare`](Self::prepare)
    /// before the transaction begins.
    pub async fn note_deleted_tenant<'t>(
        &self,
        transaction: impl Into<Tx<'t>>,
        instance: Uuid,
        tenant: Uuid,
    ) -> Result<()> {
        let mut tx = self.db.lend(transaction)?;
        let hash = tenant_hash(&self.keys.secret_on(&mut tx, instance).await?, tenant);
        let now = tx.now().await?;
        tx.insert(erased(), erased_row(instance, &hash, now)).await?;
        Ok(())
    }

    /// Those of `tenants` that were deleted, as far as the database knows ([`adopt_erased_list`](Self::adopt_erased_list)).
    pub async fn deleted_tenants(&self, instance: Uuid, tenants: &[Uuid]) -> Result<Vec<Uuid>> {
        let secret = self.secret(instance).await?;
        let by_hash: BTreeMap<Vec<u8>, Uuid> =
            tenants.iter().map(|tenant| (tenant_hash(&secret, *tenant), *tenant)).collect();
        let hashes: Vec<&Vec<u8>> = by_hash.keys().collect();
        let mut deleted = Vec::new();
        for some in hashes.chunks(PAGE as usize) {
            let theirs = erased().all().when(is("instance_id", instance));
            for row in self.db.find(theirs.when(one_of("subject_hash", some.iter().map(|hash| hash.to_vec())))).await? {
                deleted.extend(by_hash.get(&row.get::<Vec<u8>>("subject_hash")?));
            }
        }
        Ok(deleted)
    }

    /// Removes what a deleted tenant configured here: its consent texts, rules and settings. Its records and requests stay.
    pub async fn forget_owner<'t>(&self, transaction: impl Into<Tx<'t>>, instance: Uuid, tenant: Uuid) -> Result<()> {
        let mut tx = self.db.lend(transaction)?;
        for of in [consent_texts(), retention(), settings()] {
            tx.remove_all(of_owner(of.all(), instance, tenant)).await?;
        }
        Ok(())
    }
}

impl Privacy {
    /// Refuses while a hold is in force: one that covers something of `subject`, or, without one, any in the tenant. No
    /// hold is set until the transaction – a sqlx one, its connection, or a [`Tx`] – ends. A hold on
    /// single objects does not refuse: whose they are only their holders know, and when it comes to erasing, their kinds are
    /// held back.
    pub async fn refuse_held<'t>(
        &self,
        transaction: impl Into<Tx<'t>>,
        instance: Uuid,
        tenant: Uuid,
        subject: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.db.lend(transaction)?;
        lock_policy(&mut tx, instance, tenant).await?;
        let now = Timestamp::now();
        let holds = holds_of(&mut Reader::Tx(&mut tx), instance, tenant, now).await?;
        let held = match subject {
            Some(subject) => !self.held_by(&holds, subject, now).is_empty(),
            None => !holds.is_empty(),
        };
        if held { Err(held_refusal()) } else { Ok(()) }
    }

    /// Has everything kept of `subject` erased at once, in the transaction that removes the account (KPR 0020, 4.3): the
    /// request – the open one, if there is one – is past its checks and its grace period, and the next
    /// [`run_due`](Self::run_due) carries it out. The caller refused what is held ([`refuse_held`](Self::refuse_held)) and
    /// what must not go. Without kernoid: [`begin_erasure_in`](Self::begin_erasure_in).
    pub async fn begin_erasure(
        &self,
        connection: &mut sqlx::PgConnection,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        by: &str,
    ) -> Result<Uuid> {
        let open = open_erasure(&mut self.db.lend(&mut *connection)?, instance, tenant, subject).await?;
        if let Some(id) = open {
            let aggregate = AggregateId::new(instance, Request::TYPE, id.to_string());
            kernoid_store::events::lock(&mut *connection, &aggregate).await?;
        }
        let owned = (instance, tenant);
        let (id, events) = erasure_from(&mut self.db.lend(&mut *connection)?, open, owned, subject, by).await?;
        self.append_on::<Request>(connection, owned, &id.to_string(), by, &events, events::project_requests).await?;
        Ok(id)
    }

    /// As [`begin_erasure`](Self::begin_erasure), in a program without kernoid.
    pub async fn begin_erasure_in<'t>(
        &self,
        transaction: impl Into<Tx<'t>>,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        by: &str,
    ) -> Result<Uuid> {
        let mut tx = self.db.lend(transaction)?;
        let open = open_erasure(&mut tx, instance, tenant, subject).await?;
        if let Some(id) = open {
            tx.lock(requests().at([id])).await?;
        }
        let owned = (instance, tenant);
        let (id, events) = erasure_from(&mut tx, open, owned, subject, by).await?;
        self.append_in::<Request>(&mut tx, owned, &id.to_string(), by, &events, events::project_requests).await?;
        Ok(id)
    }
}

impl RequestView {
    /// Whether it can still be withdrawn. An erasure without a grace period begins at once: it never can.
    pub fn can_withdraw(&self, periods: &Periods, now: Timestamp) -> bool {
        let in_time = match (self.kind, self.grace_ends) {
            (Kind::Erase, Some(ends)) => now < ends,
            (Kind::Erase, None) => periods.grace_days > 0,
            _ => true,
        };
        in_time && may_move(self.kind, self.state, State::Withdrawn)
    }
}

/// The request to erase `subject` that is open, the oldest if there are several.
async fn open_erasure(tx: &mut Tx<'_>, instance: Uuid, tenant: Uuid, subject: &str) -> Result<Option<Uuid>> {
    let open = of_subject(instance, tenant, subject).when(is("kind", "erase")).when(one_of("state", OPEN));
    Ok(tx.first(open).await?.map(|row| row.get("id")).transpose()?)
}

/// What takes an erasure past its checks and its grace period: of the request `open`, whose writers wait, or of a new one.
async fn erasure_from(
    tx: &mut Tx<'_>,
    open: Option<Uuid>,
    (instance, tenant): (Uuid, Uuid),
    subject: &str,
    by: &str,
) -> Result<(Uuid, Vec<RequestEvent>)> {
    let now = Timestamp::now();
    let mut taken = None;
    if let Some(id) = open
        && let Some(row) = tx.get(requests().at([id])).await?
    {
        // Withdrawn or done at this very moment: then it is not that one's to carry on.
        let state = request_of(row)?.state;
        taken = (!state.is_final()).then_some((id, state));
    }
    let mut events = Vec::new();
    let (id, mut state) = match taken {
        Some(taken) => taken,
        None => {
            let due = periods_of(&mut Reader::Tx(tx), instance, tenant).await?.due(Kind::Erase, now);
            let (subject, requested_by) = (subject.to_owned(), by.to_owned());
            events.push(RequestEvent::Requested { subject, kind: Kind::Erase, requested_by, due });
            (Uuid::now_v7(), State::Requested)
        }
    };
    for to in [State::Checked, State::Waiting, State::Erasing] {
        if may_move(Kind::Erase, state, to) {
            let grace_ends = (to == State::Waiting).then_some(now);
            events.push(RequestEvent::Moved { state: to, grace_ends, held_until: None });
            state = to;
        }
    }
    Ok((id, events))
}

/// What a caller is told of a hold: not why, since whoever deletes need not be allowed to read the holds.
pub fn held_refusal() -> PrivacyError {
    refused("a hold is in force: it is deleted once that has ended")
}

fn of_subject(instance: Uuid, tenant: Uuid, subject: &str) -> kernoid_db::Find {
    requests().by("by_subject").when(is("instance_id", instance)).when(is("subject", subject)).when(is("owner", tenant))
}

fn erased_row(instance: Uuid, hash: &[u8], at: Timestamp) -> Object {
    Object::new().set("instance_id", instance).set("subject_hash", hash).set("erased_at", at)
}

/// A tenant's name in the list of erased subjects. No subject has it: their ids hold no NUL.
fn tenant_hash(secret: &[u8], tenant: Uuid) -> Vec<u8> {
    kernoid_crypt::secret::keyed(secret, format!("\0tenant\0{tenant}").as_bytes()).to_vec()
}

fn request_of(row: Row) -> Result<RequestView> {
    let parsed = |field| row.get::<String>(field);
    Ok(RequestView {
        id: row.get("id")?,
        owner: row.get("owner")?,
        subject: row.get("subject")?,
        kind: parsed("kind")?.parse().map_err(|_| PrivacyError::Corrupt("an unknown request kind"))?,
        state: parsed("state")?.parse().map_err(|_| PrivacyError::Corrupt("an unknown request state"))?,
        requested_by: row.get("requested_by")?,
        requested_at: row.get("requested_at")?,
        due: row.get("due_at")?,
        state_since: row.get("state_since")?,
        grace_ends: row.get("grace_ends_at")?,
        held_until: row.get("held_until")?,
        export_manifest: row.get("export_manifest")?,
        export_expires: row.get("export_expires_at")?,
        attempts: row.get("attempts")?,
        last_error: row.get("last_error")?,
    })
}

async fn periods_of(reader: &mut Reader<'_, '_>, instance: Uuid, tenant: Uuid) -> Result<Periods> {
    let set = reader.get(settings().at([instance, tenant])).await?;
    let periods = set.map(|row| row.get::<Option<serde_json::Value>>("periods")).transpose()?.flatten();
    Ok(periods.and_then(|value| serde_json::from_value(value).ok()).unwrap_or_default())
}

async fn own_erasure_of(reader: &mut Reader<'_, '_>, instance: Uuid, tenant: Uuid) -> Result<bool> {
    let set = reader.get(settings().at([instance, tenant])).await?;
    Ok(set.map(|row| row.get("own_erasure")).transpose()?.unwrap_or(true))
}

async fn holds_of(reader: &mut Reader<'_, '_>, instance: Uuid, tenant: Uuid, now: Timestamp) -> Result<Vec<HoldView>> {
    let in_force = of_owner(holds().by("set"), instance, tenant)
        .when(empty("lifted_at"))
        .when(any([empty("ends_at"), kernoid_db::op::above("ends_at", now)]));
    let rows = reader.find(in_force).await?;
    rows.into_iter()
        .map(|row| {
            let id = row.get("covers_id")?;
            Ok(HoldView {
                id: row.get("id")?,
                hold: Hold {
                    covers: match row.get::<String>("covers_type")?.as_str() {
                        "object" => Covers::Object(id),
                        "kind" => Covers::Kind(id),
                        _ => Covers::Subject(id),
                    },
                    reason: row.get("reason")?,
                    end: row.get("ends_at")?,
                },
                object_kind: row.get("object_kind")?,
                set_by: row.get("set_by")?,
                set_at: row.get("set_at")?,
            })
        })
        .collect()
}

/// The latest end among what is held; none if any is held without an end.
fn latest_end(held: &[HeldBack]) -> Option<Timestamp> {
    if held.iter().any(|h| h.until.is_none()) {
        return None;
    }
    held.iter().filter_map(|h| h.until).max()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

fn json<T: Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or(serde_json::Value::Null)
}
