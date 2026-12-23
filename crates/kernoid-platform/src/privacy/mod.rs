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
//! Neutral to any law (KPR 0008, 13): the functions are technical; which periods and holds an operator sets is theirs.

pub mod erasure;
pub mod events;
mod export;
pub mod keys;

use std::sync::Arc;

use bytes::Bytes;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
pub use kernoid_privacy;
use kernoid_privacy::request::may_move;
pub use kernoid_privacy::{
    self as retention,
    holder::{DataKind, Erased, HeldBack, Holder, Scope, Subject},
    request::{Kind, Periods, Standing, State},
    retention::{Covers, Hold, Rule},
};
use kernoid_store::events::{
    AggregateId, EventStore, Expected, Guard, InlineFuture,
    aggregate::{Aggregate, CommandError},
};
use kernoid_store::{BlobStore, MainKeys};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub use erasure::EventErasure;
use events::{
    ConsentEvent, ConsentText, ConsentTextEvent, Consents, HoldEvent, HoldState, Policy, PolicyEvent, Request,
    RequestEvent,
};
pub use export::ExportFile;
pub use keys::SubjectKeys;

/// Where the list of erased subjects of an instance lies in object storage (below the instance's own prefix).
pub const ERASED_LIST: &str = "privacy/erased-subjects.json";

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
    Database(#[from] sqlx::Error),
}

/// The tenant does not let its people ask for their own erasure (KPR 0020, 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "people of this tenant cannot ask for their own erasure: its administrators switched that off; ask an administrator"
)]
pub struct OwnErasureOff;

/// Lets a person's request for their own erasure be written only while the tenant allows it.
#[derive(Debug)]
struct OwnErasure {
    instance: Uuid,
    tenant: Uuid,
}

impl Guard for OwnErasure {
    fn before<'c>(&'c self, connection: &'c mut PgConnection) -> InlineFuture<'c> {
        Box::pin(async move {
            let policy = AggregateId::new(self.instance, events::Policy::TYPE, self.tenant.to_string());
            kernoid_store::events::lock(connection, &policy).await?;
            if own_erasure_of(connection, self.instance, self.tenant).await? {
                Ok(())
            } else {
                Err(kernoid_store::events::Error::Refused(Box::new(OwnErasureOff)))
            }
        })
    }

    fn after<'c>(&'c self, _: &'c mut PgConnection) -> InlineFuture<'c> {
        Box::pin(async { Ok(()) })
    }
}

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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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

/// The privacy of one installation: its requests, holds, rules and consents, and the holders that carry them out.
#[derive(Clone)]
pub struct Privacy {
    events: EventStore,
    keys: SubjectKeys,
    blobs: Option<BlobStore>,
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
    /// Over `events` (given an [`EventErasure`] here if it has none) and the main keys.
    pub fn new(events: EventStore, main: MainKeys) -> Self {
        let keys = SubjectKeys::new(events.pool().clone(), main);
        let events = match events.erasure() {
            Some(_) => events,
            None => events.with_erasure(Arc::new(EventErasure::new(keys.clone()))),
        };
        Self { events, keys, blobs: None, holders: Vec::new() }
    }

    /// With object storage, for exports and the list of erased subjects.
    pub fn with_blobs(mut self, blobs: BlobStore) -> Self {
        self.blobs = Some(blobs);
        self
    }

    /// Registers a holder of data (identity, mail, files … or a program's own).
    pub fn with_holder(mut self, holder: Arc<dyn Holder>) -> Self {
        self.holders.push(holder);
        self
    }

    /// The same privacy, whose commands run under `guard`: what must hold for whoever asks, checked in the transaction
    /// that writes. The worker's steps run without one.
    pub fn guarded(&self, guard: Arc<dyn kernoid_store::events::Guard>) -> Self {
        Self { events: self.events.guarded(guard), ..self.clone() }
    }

    pub fn events(&self) -> &EventStore {
        &self.events
    }

    pub fn keys(&self) -> &SubjectKeys {
        &self.keys
    }

    fn pool(&self) -> &PgPool {
        self.events.pool()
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
        self.events
            .execute_with::<Policy, String>(
                instance,
                tenant,
                &tenant.to_string(),
                by,
                |_| Ok(vec![event.clone()]),
                events::project_policy,
            )
            .await?;
        Ok(())
    }

    pub async fn remove_retention(&self, instance: Uuid, tenant: Uuid, kind: &str, by: &str) -> Result<()> {
        let event = PolicyEvent::RetentionRemoved { kind: kind.to_owned() };
        self.events
            .execute_with::<Policy, String>(
                instance,
                tenant,
                &tenant.to_string(),
                by,
                |_| Ok(vec![event.clone()]),
                events::project_policy,
            )
            .await?;
        Ok(())
    }

    /// The retention rules of `tenant`.
    pub async fn retention(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<Rule>> {
        Ok(sqlx::query!(
            "SELECT kind, minimum_days, maximum_days FROM privacy_retention
             WHERE instance_id = $1 AND owner = $2 ORDER BY kind",
            instance,
            tenant,
        )
        .fetch_all(self.pool())
        .await?
        .into_iter()
        .map(|row| Rule {
            kind: row.kind,
            minimum_days: row.minimum_days.map(|d| d as u32),
            maximum_days: row.maximum_days.map(|d| d as u32),
        })
        .collect())
    }

    /// Sets the periods of requests in `tenant`.
    pub async fn set_periods(&self, instance: Uuid, tenant: Uuid, periods: &Periods, by: &str) -> Result<()> {
        let event = PolicyEvent::PeriodsSet { periods: periods.clone() };
        self.events
            .execute_with::<Policy, String>(
                instance,
                tenant,
                &tenant.to_string(),
                by,
                |_| Ok(vec![event.clone()]),
                events::project_policy,
            )
            .await?;
        Ok(())
    }

    /// The periods of requests in `tenant`; the defaults if it set none.
    pub async fn periods(&self, instance: Uuid, tenant: Uuid) -> Result<Periods> {
        periods_of(self.pool(), instance, tenant).await
    }

    /// Sets whether the people of `tenant` may ask for their own erasure. What they asked for before goes on.
    pub async fn set_own_erasure(&self, instance: Uuid, tenant: Uuid, allowed: bool, by: &str) -> Result<()> {
        self.events
            .execute_with::<Policy, String>(
                instance,
                tenant,
                &tenant.to_string(),
                by,
                |_| Ok(vec![PolicyEvent::OwnErasureSet { allowed }]),
                events::project_policy,
            )
            .await?;
        Ok(())
    }

    /// Whether the people of `tenant` may ask for their own erasure; they may unless it was switched off.
    pub async fn own_erasure(&self, instance: Uuid, tenant: Uuid) -> Result<bool> {
        Ok(own_erasure_of(self.pool(), instance, tenant).await?)
    }

    // --- holds ------------------------------------------------------------------------------------------------------

    /// Sets a hold in `tenant`; returns its id. It waits for a deletion that is being accepted, and the other way round:
    /// what is accepted was not held.
    pub async fn set_hold(&self, instance: Uuid, tenant: Uuid, hold: &Hold, by: &str) -> Result<Uuid> {
        if hold.reason.trim().is_empty() {
            return Err(refused("a hold needs a reason"));
        }
        let id = Uuid::now_v7();
        let event = HoldEvent::Set { covers: hold.covers.clone(), reason: hold.reason.clone(), end: hold.end };
        self.events
            .execute_with::<HoldState, String>(
                instance,
                tenant,
                &id.to_string(),
                by,
                |_| Ok(vec![event.clone()]),
                |connection, events| {
                    Box::pin(async move {
                        lock_holds(connection, tenant).await?;
                        events::project_holds(connection, events).await
                    })
                },
            )
            .await?;
        Ok(id)
    }

    /// Lifts a hold of `tenant`.
    pub async fn lift_hold(&self, instance: Uuid, tenant: Uuid, id: Uuid, by: &str) -> Result<()> {
        self.events
            .execute_with::<HoldState, String>(
                instance,
                tenant,
                &id.to_string(),
                by,
                |state| match (state.exists, state.lifted) {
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
        holds_of(self.pool(), instance, tenant, now).await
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
        let stored = self
            .events
            .execute_with::<ConsentText, String>(
                instance,
                tenant,
                &format!("{tenant}/{text}"),
                by,
                |state| {
                    Ok(vec![ConsentTextEvent::Published {
                        text: text.to_owned(),
                        version: state.version + 1,
                        texts: texts.clone(),
                        covers: covers.clone(),
                    }])
                },
                events::project_consent_texts,
            )
            .await?;
        let ConsentTextEvent::Published { version, .. } = kernoid_store::events::aggregate::DomainEvent::decode(
            &stored[0].event_type,
            stored[0].revision,
            stored[0].payload.clone(),
        )?;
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
        let exists = sqlx::query_scalar!(
            r#"SELECT 1 AS "one!" FROM privacy_consent_texts
               WHERE instance_id = $1 AND owner = $2 AND text_id = $3 AND version = $4"#,
            instance,
            tenant,
            text,
            version as i32,
        )
        .fetch_optional(self.pool())
        .await?;
        if exists.is_none() {
            return Err(refused("no such consent text"));
        }
        let (text, by) = (text.to_owned(), by.map(str::to_owned));
        let event = if given {
            ConsentEvent::Given { text, version, by }
        } else {
            ConsentEvent::Withdrawn { text, version, by }
        };
        self.events
            .execute_with::<Consents, String>(
                instance,
                tenant,
                subject,
                creator,
                |_| Ok(vec![event.clone()]),
                events::project_consents,
            )
            .await?;
        Ok(())
    }

    /// Every version of the consent texts of `tenant`, by their ids and versions.
    pub async fn consent_texts(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<kernoid_privacy::consent::Text>> {
        let rows = sqlx::query!(
            "SELECT text_id, version, texts, covers FROM privacy_consent_texts
             WHERE instance_id = $1 AND owner = $2 ORDER BY text_id, version",
            instance,
            tenant,
        )
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(kernoid_privacy::consent::Text {
                    id: row.text_id,
                    version: row.version as u32,
                    texts: serde_json::from_value(row.texts).map_err(|_| PrivacyError::Corrupt("a consent text"))?,
                    covers: serde_json::from_value(row.covers).map_err(|_| PrivacyError::Corrupt("a consent text"))?,
                })
            })
            .collect()
    }

    /// Every consent decision of `subject`, oldest first.
    pub async fn consents(&self, instance: Uuid, subject: &str) -> Result<Vec<kernoid_privacy::consent::Decision>> {
        let events = self
            .events
            .events(&kernoid_store::events::AggregateId::new(
                instance,
                <Consents as kernoid_store::events::aggregate::Aggregate>::TYPE,
                subject,
            ))
            .await?;
        let mut decisions = Vec::with_capacity(events.len());
        for event in events {
            let decision: ConsentEvent = kernoid_store::events::aggregate::DomainEvent::decode(
                &event.event_type,
                event.revision,
                event.payload,
            )?;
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
        let open = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM privacy_requests
               WHERE instance_id = $1 AND owner = $2 AND subject = $3 AND kind = $4
                 AND state NOT IN ('done', 'withdrawn')"#,
            instance,
            tenant,
            subject,
            kind.as_str(),
        )
        .fetch_one(self.pool())
        .await?;
        if open > 0 {
            return Err(refused(format!("a request to {kind} is already open for this subject")));
        }
        let hash = self.keys.subject_hash(instance, subject).await?;
        let erased = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM privacy_erased WHERE instance_id = $1 AND subject_hash = $2) AS "erased!""#,
            instance,
            hash,
        )
        .fetch_one(self.pool())
        .await?;
        if erased {
            return Err(refused("this subject was erased"));
        }
        let of = Subject::new(tenant.to_string(), subject);
        if matches!(kind, Kind::Erase | Kind::Restrict)
            && let Some(objection) = self.objection(&of).await?
        {
            return Err(refused(objection.reason));
        }
        self.add_request(instance, tenant, subject, kind, by, now).await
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
        let guarded = self.guarded(Arc::new(OwnErasure { instance, tenant }));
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
        self.events
            .execute_with::<Request, String>(
                instance,
                tenant,
                &id.to_string(),
                by,
                |_| Ok(vec![event.clone()]),
                events::project_requests,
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
        Ok(sqlx::query_scalar!(
            r#"SELECT COALESCE((SELECT kind = 'restrict' FROM privacy_requests
                                WHERE instance_id = $1 AND owner = $2 AND subject = $3
                                  AND kind IN ('restrict', 'release') AND state IN ('working', 'done')
                                ORDER BY requested_at DESC, id DESC LIMIT 1), false)
                   OR EXISTS (SELECT 1 FROM privacy_requests
                              WHERE instance_id = $1 AND owner = $2 AND subject = $3 AND kind = 'erase'
                                AND state IN ('checked', 'waiting', 'restricted', 'erasing')) AS "restricted!""#,
            instance,
            tenant,
            subject,
        )
        .fetch_one(self.pool())
        .await?)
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
        self.events
            .execute_with::<Request, String>(
                instance,
                tenant,
                &id.to_string(),
                by,
                |state| match state.state {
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
        self.events
            .execute_with::<Request, String>(
                instance,
                tenant,
                &id.to_string(),
                by,
                |request| match request.exists {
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
        self.requests_where(Some(id), None, false).await?.into_iter().next().ok_or(PrivacyError::NotFound)
    }

    /// The requests of `tenant`, newest first.
    pub async fn requests(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<RequestView>> {
        let mut all = self.requests_where(None, Some((instance, tenant)), false).await?;
        all.reverse();
        Ok(all)
    }

    /// Open requests of `tenant` with where they stand against their due date at `now` – what the administrators are
    /// shown and warned of (KPR 0020, 4.1).
    pub async fn standing(&self, instance: Uuid, tenant: Uuid, now: Timestamp) -> Result<Vec<(RequestView, Standing)>> {
        let periods = self.periods(instance, tenant).await?;
        Ok(self
            .requests_where(None, Some((instance, tenant)), true)
            .await?
            .into_iter()
            .map(|request| {
                let standing = periods.standing(request.due, now);
                (request, standing)
            })
            .collect())
    }

    async fn requests_where(
        &self,
        id: Option<Uuid>,
        tenant: Option<(Uuid, Uuid)>,
        open_only: bool,
    ) -> Result<Vec<RequestView>> {
        let rows = sqlx::query!(
            "SELECT id, owner, subject, kind, state, requested_by, requested_at, due_at, state_since, grace_ends_at,
                    held_until, export_manifest, export_expires_at, attempts, last_error
             FROM privacy_requests
             WHERE ($1::uuid IS NULL OR id = $1)
               AND ($2::uuid IS NULL OR (instance_id = $2 AND owner = $3))
               AND (NOT $4 OR state NOT IN ('done', 'withdrawn'))
             ORDER BY requested_at, id",
            id,
            tenant.map(|(instance, _)| instance),
            tenant.map(|(_, owner)| owner),
            open_only,
        )
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(RequestView {
                    id: row.id,
                    owner: row.owner,
                    subject: row.subject,
                    kind: row.kind.parse().map_err(|_| PrivacyError::Corrupt("an unknown request kind"))?,
                    state: row.state.parse().map_err(|_| PrivacyError::Corrupt("an unknown request state"))?,
                    requested_by: row.requested_by,
                    requested_at: row.requested_at.to_jiff(),
                    due: row.due_at.map(|t| t.to_jiff()),
                    state_since: row.state_since.to_jiff(),
                    grace_ends: row.grace_ends_at.map(|t| t.to_jiff()),
                    held_until: row.held_until.map(|t| t.to_jiff()),
                    export_manifest: row.export_manifest,
                    export_expires: row.export_expires_at.map(|t| t.to_jiff()),
                    attempts: row.attempts,
                    last_error: row.last_error,
                })
            })
            .collect()
    }

    // --- flows ------------------------------------------------------------------------------------------------------

    /// Carries every open request one step further where it is due at `now`: the body of a job of the role `worker`
    /// (KPR 0018). A step that fails is
    /// counted on the request and tried again at the next run.
    pub async fn run_due(&self, now: Timestamp) -> Result<Progress> {
        let open: Vec<(Uuid, Uuid)> = sqlx::query!(
            "SELECT id, instance_id FROM privacy_requests WHERE state NOT IN ('done', 'withdrawn')
             ORDER BY state_since, id"
        )
        .fetch_all(self.pool())
        .await?
        .into_iter()
        .map(|row| (row.id, row.instance_id))
        .collect();
        let mut progress = Progress::default();
        for (id, instance) in open {
            let request = self.request_view(id).await?;
            match self.step(instance, &request, now).await {
                Ok(true) => progress.moved += 1,
                Ok(false) => {}
                Err(error) => {
                    progress.failed += 1;
                    tracing::warn!(request = %id, %error, "a step of a privacy request failed; it is tried again");
                    sqlx::query!(
                        "UPDATE privacy_requests SET attempts = attempts + 1, last_error = $2 WHERE id = $1",
                        id,
                        error.to_string(),
                    )
                    .execute(self.pool())
                    .await?;
                }
            }
        }
        Ok(progress)
    }

    /// One step of a request; whether it moved.
    async fn step(&self, instance: Uuid, request: &RequestView, now: Timestamp) -> Result<bool> {
        const WORKER: &str = "system";
        let tenant = request.owner;
        let subject = Subject::new(tenant.to_string(), &request.subject);
        let to = |state| self.move_request(instance, tenant, request.id, WORKER, request.kind, state, None, None);
        match (request.kind, request.state) {
            (Kind::Erase, State::Requested) => {
                to(State::Checked).await?;
                Ok(true)
            }
            (Kind::Erase, State::Checked) => {
                // Asked again: who else could administer may have gone since the request. It stays here, with the
                // reason shown, and never skips its grace period.
                if let Some(objection) = self.objection(&subject).await? {
                    return Err(refused(objection.reason));
                }
                // The account is restricted while the request can still be withdrawn.
                self.restrict_all(&subject, true).await?;
                let grace_ends = self.periods(instance, tenant).await?.grace_ends(now);
                self.move_request(
                    instance,
                    tenant,
                    request.id,
                    WORKER,
                    Kind::Erase,
                    State::Waiting,
                    Some(grace_ends),
                    None,
                )
                .await?;
                Ok(true)
            }
            (Kind::Erase, State::Waiting) if request.grace_ends.is_some_and(|end| end <= now) => {
                to(State::Erasing).await?;
                Ok(true)
            }
            (Kind::Erase, State::Restricted) => {
                // Looked at again until every hold has ended or was lifted.
                if self.held_kinds(instance, tenant, &request.subject, now).await?.is_empty()
                    && self.objection(&subject).await?.is_none()
                {
                    to(State::Erasing).await?;
                    return Ok(true);
                }
                Ok(false)
            }
            (Kind::Erase, State::Erasing) => self.erase(instance, request, &subject, now).await.map(|()| true),
            (Kind::Export, State::Requested)
            | (Kind::Restrict, State::Requested)
            | (Kind::Release, State::Requested) => {
                to(State::Working).await?;
                Ok(true)
            }
            (Kind::Export, State::Working) => {
                self.export(instance, request, &subject, now).await?;
                to(State::Done).await?;
                Ok(true)
            }
            (Kind::Restrict, State::Working) => {
                self.restrict_all(&subject, true).await?;
                to(State::Done).await?;
                Ok(true)
            }
            (Kind::Release, State::Working) => {
                self.release(instance, tenant, &request.subject).await?;
                to(State::Done).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn restrict_all(&self, subject: &Subject, on: bool) -> Result<()> {
        for holder in &self.holders {
            holder.restrict(subject, on).await.map_err(|error| refused(format!("{}: {error}", holder.name())))?;
        }
        Ok(())
    }

    /// The kinds of the holders that a hold in force covers for `subject`.
    async fn held_kinds(&self, instance: Uuid, tenant: Uuid, subject: &str, now: Timestamp) -> Result<Vec<HeldBack>> {
        Ok(self.held_by(self.holds(instance, tenant, now).await?, subject, now))
    }

    /// The kinds of the holders that `holds` cover for `subject`.
    fn held_by(&self, holds: Vec<HoldView>, subject: &str, now: Timestamp) -> Vec<HeldBack> {
        let holds: Vec<Hold> = holds.into_iter().map(|view| view.hold).collect();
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
    async fn erase(&self, instance: Uuid, request: &RequestView, subject: &Subject, now: Timestamp) -> Result<()> {
        let tenant = request.owner;
        let held = match self.objection(subject).await? {
            // Nothing at all is erased then, by any holder: half an erasure would leave an account nobody can use.
            Some(objection) => return self.hold_back(instance, request, &[objection]).await,
            None => self.held_kinds(instance, tenant, &request.subject, now).await?,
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
        self.forget_exports(instance, tenant, &request.subject).await?;
        // The objects go now, not at the worker's next round: done means gone.
        self.collect_garbage().await?;
        if !held_back.is_empty() {
            return self.hold_back(instance, request, &held_back).await;
        }
        let hash = self.keys.subject_hash(instance, &request.subject).await?;
        let mut tx = self.pool().begin().await?;
        self.keys.destroy(&mut tx, instance, &request.subject).await?;
        sqlx::query!("DELETE FROM privacy_consents WHERE instance_id = $1 AND subject = $2", instance, request.subject)
            .execute(&mut *tx)
            .await?;
        sqlx::query!(
            "INSERT INTO privacy_erased (instance_id, subject_hash, erased_at) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
            instance,
            hash,
            now.to_sqlx(),
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO privacy_records (request_id, instance_id, owner, subject_hash, erased, held, done_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            request.id,
            instance,
            tenant,
            hash,
            json(&erased),
            json(&held_back),
            now.to_sqlx(),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.store_erased_list(instance).await?;
        self.move_request(instance, tenant, request.id, "system", Kind::Erase, State::Done, None, None).await
    }

    /// What is held stays restricted, as it is since the grace period, until the holds end.
    async fn hold_back(&self, instance: Uuid, request: &RequestView, held: &[HeldBack]) -> Result<()> {
        let mut reasons: Vec<&str> = held.iter().map(|held| held.reason.as_str()).collect();
        tracing::info!(request = %request.id, held = held.len(), "an erasure is held back");
        let until = latest_end(held);
        self.move_request(instance, request.owner, request.id, "system", Kind::Erase, State::Restricted, None, until)
            .await?;
        reasons.sort_unstable();
        reasons.dedup();
        sqlx::query!("UPDATE privacy_requests SET last_error = $2 WHERE id = $1", request.id, reasons.join("; "))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn collect_garbage(&self) -> Result<()> {
        const BATCH: i64 = 500;
        let Some(blobs) = &self.blobs else { return Ok(()) };
        while kernoid_store::garbage::collect(self.pool(), blobs, BATCH).await? == BATCH as usize {}
        Ok(())
    }

    /// The records of finished erasures of `tenant`.
    pub async fn records(&self, instance: Uuid, tenant: Uuid) -> Result<Vec<ErasureRecord>> {
        let rows = sqlx::query!(
            "SELECT request_id, subject_hash, erased, held, done_at FROM privacy_records
             WHERE instance_id = $1 AND owner = $2 ORDER BY done_at",
            instance,
            tenant
        )
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ErasureRecord {
                    request: row.request_id,
                    subject_hash: hex(&row.subject_hash),
                    erased: serde_json::from_value(row.erased).map_err(|_| PrivacyError::Corrupt("a record"))?,
                    held: serde_json::from_value(row.held).map_err(|_| PrivacyError::Corrupt("a record"))?,
                    done: row.done_at.to_jiff(),
                })
            })
            .collect()
    }

    // --- the list of erased subjects --------------------------------------------------------------------------------

    /// Writes the list of erased subjects of `instance` into object storage (with the sealed secret of its hashes).
    pub async fn store_erased_list(&self, instance: Uuid) -> Result<()> {
        let Some(blobs) = &self.blobs else {
            tracing::warn!(%instance, "no object storage: the list of erased subjects is kept only in the database");
            return Ok(());
        };
        let secret = self.keys.sealed_secret(instance).await?;
        let erased = sqlx::query!(
            "SELECT subject_hash, erased_at FROM privacy_erased WHERE instance_id = $1 ORDER BY erased_at, subject_hash",
            instance
        )
        .fetch_all(self.pool())
        .await?
        .into_iter()
        .map(|row| ErasedEntry { hash: hex(&row.subject_hash), at: row.erased_at.to_jiff() })
        .collect();
        let list = ErasedList { secret: hex(&secret), erased };
        let bytes = serde_json::to_vec(&list).map_err(|_| PrivacyError::Corrupt("the list of erased subjects"))?;
        blobs.put_under_main_key(instance, ERASED_LIST, Bytes::from(bytes)).await?;
        Ok(())
    }

    /// After a restore (`kernoid migrate`, the worker on start): applies every erasure on the list in object storage
    /// that the restored database does not show as done – destroys the subject's keys and payloads, enters it as erased
    /// and opens a request in the state `erasing`, so that every holder erases again. Returns how many subjects it
    /// applied.
    pub async fn apply_erased_list(&self, now: Timestamp) -> Result<usize> {
        let Some(blobs) = &self.blobs else { return Ok(0) };
        let instances: Vec<Uuid> =
            sqlx::query_scalar!(r#"SELECT DISTINCT instance_id AS "instance!" FROM privacy_subject_keys"#)
                .fetch_all(self.pool())
                .await?;
        let mut applied = 0;
        for instance in instances {
            let Some(bytes) = blobs.get_under_main_key(instance, ERASED_LIST).await? else { continue };
            let list: ErasedList =
                serde_json::from_slice(&bytes).map_err(|_| PrivacyError::Corrupt("the list of erased subjects"))?;
            let sealed = unhex(&list.secret).ok_or(PrivacyError::Corrupt("the secret of the list"))?;
            self.keys.adopt_secret(instance, &sealed).await?;
            let secret = self.keys.secret(instance).await?;
            let listed: std::collections::BTreeMap<String, Timestamp> =
                list.erased.into_iter().map(|entry| (entry.hash, entry.at)).collect();
            let subjects = sqlx::query!(
                "SELECT DISTINCT subject, owner FROM privacy_subject_keys WHERE instance_id = $1",
                instance
            )
            .fetch_all(self.pool())
            .await?;
            for row in subjects {
                let hash = kernoid_crypt::secret::keyed(&secret, row.subject.as_bytes()).to_vec();
                let Some(at) = listed.get(&hex(&hash)) else { continue };
                let mut tx = self.pool().begin().await?;
                self.keys.destroy(&mut tx, instance, &row.subject).await?;
                sqlx::query!(
                    "INSERT INTO privacy_erased (instance_id, subject_hash, erased_at) VALUES ($1, $2, $3)
                     ON CONFLICT DO NOTHING",
                    instance,
                    hash,
                    at.to_sqlx(),
                )
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                self.erase_again(instance, row.owner, &row.subject, now).await?;
                applied += 1;
            }
        }
        Ok(applied)
    }
}

impl Privacy {
    /// Refuses while a hold is in force: one that covers something of `subject`, or, without one, any in the tenant. No
    /// hold is set until the transaction ends.
    pub async fn refuse_held(
        &self,
        connection: &mut PgConnection,
        instance: Uuid,
        tenant: Uuid,
        subject: Option<&str>,
    ) -> Result<()> {
        lock_holds(connection, tenant).await?;
        let now = Timestamp::now();
        let holds = holds_of(&mut *connection, instance, tenant, now).await?;
        let held = match subject {
            Some(subject) => !self.held_by(holds, subject, now).is_empty(),
            None => !holds.is_empty(),
        };
        // Not why: whoever deletes need not be allowed to read the holds.
        if held { Err(refused("a hold is in force: it is deleted once that has ended")) } else { Ok(()) }
    }

    /// Has everything kept of `subject` erased at once, in the transaction that removes the account (KPR 0020, 4.3): the
    /// request – the open one, if there is one – is past its checks and its grace period, and the next
    /// [`run_due`](Self::run_due) carries it out. The caller refused what is held ([`refuse_held`](Self::refuse_held)) and
    /// what must not go.
    pub async fn begin_erasure(
        &self,
        connection: &mut PgConnection,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        by: &str,
    ) -> Result<Uuid> {
        let now = Timestamp::now();
        let open = sqlx::query_scalar!(
            "SELECT id FROM privacy_requests
             WHERE instance_id = $1 AND owner = $2 AND subject = $3 AND kind = 'erase'
               AND state NOT IN ('done', 'withdrawn')
             ORDER BY requested_at LIMIT 1",
            instance,
            tenant,
            subject,
        )
        .fetch_optional(&mut *connection)
        .await?;
        // Withdrawn or done at this very moment: then it is not that one's to carry on.
        let mut taken = None;
        if let Some(id) = open {
            let aggregate = AggregateId::new(instance, Request::TYPE, id.to_string());
            kernoid_store::events::lock(&mut *connection, &aggregate).await?;
            let state = sqlx::query_scalar!("SELECT state FROM privacy_requests WHERE id = $1", id)
                .fetch_one(&mut *connection)
                .await?;
            let state: State = state.parse().map_err(|_| PrivacyError::Corrupt("an unknown request state"))?;
            taken = (!state.is_final()).then_some((id, state));
        }
        let mut events = Vec::new();
        let (id, mut state) = match taken {
            Some(taken) => taken,
            None => {
                let due = periods_of(&mut *connection, instance, tenant).await?.due(Kind::Erase, now);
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
        let owned = (instance, tenant);
        let stored = self
            .events
            .append_on::<Request>(&mut *connection, owned, &id.to_string(), by, Expected::Any, &events)
            .await?;
        events::project_requests(connection, &stored).await?;
        Ok(id)
    }

    /// The holders erase what a restore brought back, at once and without a grace period – that ended before the
    /// backup was restored. A step that fails is tried again by the worker; a hold the restore brought back is
    /// respected until it is lifted.
    async fn erase_again(&self, instance: Uuid, tenant: Uuid, subject: &str, now: Timestamp) -> Result<()> {
        const WORKER: &str = "system";
        let open = sqlx::query_scalar!(
            "SELECT id FROM privacy_requests
             WHERE instance_id = $1 AND owner = $2 AND subject = $3 AND kind = 'erase'
               AND state NOT IN ('done', 'withdrawn')
             ORDER BY requested_at LIMIT 1",
            instance,
            tenant,
            subject,
        )
        .fetch_optional(self.pool())
        .await?;
        let id = match open {
            Some(id) => id,
            None => self.add_request(instance, tenant, subject, Kind::Erase, WORKER, now).await?,
        };
        for state in [State::Checked, State::Waiting, State::Erasing] {
            // A request the restore brought back may be further already.
            if may_move(Kind::Erase, self.request_view(id).await?.state, state) {
                self.move_request(instance, tenant, id, WORKER, Kind::Erase, state, Some(now), None).await?;
            }
        }
        let request = self.request_view(id).await?;
        if let Err(error) = self.step(instance, &request, now).await {
            tracing::error!(request = %id, %error, "erasing again after a restore failed; the worker tries it again");
        }
        Ok(())
    }
}

/// The lock setting a hold and accepting a deletion take: neither decides on what the other is about to change.
async fn lock_holds(connection: &mut PgConnection, tenant: Uuid) -> Result<(), kernoid_store::events::Error> {
    let lock = format!("privacy/holds/{tenant}");
    sqlx::query!(r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#, lock)
        .fetch_one(connection)
        .await?;
    Ok(())
}

async fn periods_of(from: impl sqlx::PgExecutor<'_>, instance: Uuid, tenant: Uuid) -> Result<Periods> {
    let stored = sqlx::query_scalar!(
        "SELECT periods FROM privacy_settings WHERE instance_id = $1 AND owner = $2",
        instance,
        tenant
    )
    .fetch_optional(from)
    .await?;
    Ok(stored.flatten().and_then(|value| serde_json::from_value(value).ok()).unwrap_or_default())
}

async fn own_erasure_of(from: impl sqlx::PgExecutor<'_>, instance: Uuid, tenant: Uuid) -> sqlx::Result<bool> {
    let set = sqlx::query_scalar!(
        "SELECT own_erasure FROM privacy_settings WHERE instance_id = $1 AND owner = $2",
        instance,
        tenant
    );
    Ok(set.fetch_optional(from).await?.unwrap_or(true))
}

async fn holds_of(
    from: impl sqlx::PgExecutor<'_>,
    instance: Uuid,
    tenant: Uuid,
    now: Timestamp,
) -> Result<Vec<HoldView>> {
    let rows = sqlx::query!(
        "SELECT id, covers_type, covers_id, reason, ends_at, set_by, set_at FROM privacy_holds
             WHERE instance_id = $1 AND owner = $2 AND lifted_at IS NULL AND (ends_at IS NULL OR ends_at > $3)
             ORDER BY set_at",
        instance,
        tenant,
        now.to_sqlx(),
    )
    .fetch_all(from)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| HoldView {
            id: row.id,
            hold: Hold {
                covers: match row.covers_type.as_str() {
                    "object" => Covers::Object(row.covers_id),
                    "kind" => Covers::Kind(row.covers_id),
                    _ => Covers::Subject(row.covers_id),
                },
                reason: row.reason,
                end: row.ends_at.map(|t| t.to_jiff()),
            },
            set_by: row.set_by,
            set_at: row.set_at.to_jiff(),
        })
        .collect())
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
