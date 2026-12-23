// SPDX-License-Identifier: AGPL-3.0-or-later
//! The event store. Identity and administration are kept as events: every change to a tenant, an account, a role or
//! a policy is one event, and the current state is derived from them – the audit log is the data. The idea follows
//! Zitadel's event store; this code is written from its documentation, not from its source.
//!
//! - Events belong to an **aggregate** (one account, one group …) within an **instance** and are numbered within it by
//!   `sequence`, starting at 1 without gaps. Writers state which sequence they expect, so two writers cannot both
//!   change the same aggregate based on the same state.
//! - **Readers of all events** (projections) follow a [`Cursor`]. Events become visible to them only once every
//!   transaction that started before is finished, so a projection never skips an event that commits late.

pub mod aggregate;
pub mod erasure;
pub mod projection;
pub mod restore;

use std::{future::Future, pin::Pin, sync::Arc};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

/// One aggregate: the thing a stream of events is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AggregateId {
    pub instance_id: Uuid,
    /// Kind of aggregate, e.g. `account`.
    pub aggregate_type: String,
    pub aggregate_id: String,
}

impl AggregateId {
    pub fn new(instance_id: Uuid, aggregate_type: impl Into<String>, aggregate_id: impl Into<String>) -> Self {
        Self { instance_id, aggregate_type: aggregate_type.into(), aggregate_id: aggregate_id.into() }
    }
}

/// An event to be written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewEvent {
    /// What happened, e.g. `account.added`.
    pub event_type: String,
    /// Version of the payload schema of this event type, starting at 1.
    pub revision: i16,
    pub payload: serde_json::Value,
    /// Who caused it: an account, a service account or the system.
    pub creator: String,
    /// Members of `payload` that hold personal data (KPR 0020, 2.3): sealed under a key of the aggregate – the
    /// subject – when the store has an [`Erasure`](erasure::Erasure), written as they are otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erasable: Vec<String>,
}

impl NewEvent {
    /// An event without erasable members.
    pub fn new(
        event_type: impl Into<String>,
        revision: i16,
        payload: serde_json::Value,
        creator: impl Into<String>,
    ) -> Self {
        Self { event_type: event_type.into(), revision, payload, creator: creator.into(), erasable: Vec::new() }
    }
}

/// A stored event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub aggregate: AggregateId,
    /// The tenant that owns the aggregate, or the instance for instance-wide aggregates.
    pub owner: Uuid,
    pub sequence: i64,
    pub event_type: String,
    pub revision: i16,
    pub payload: serde_json::Value,
    pub creator: String,
    pub created_at: Timestamp,
    /// Where a reader of all events stands after this event.
    pub cursor: Cursor,
}

/// The state of the aggregate a writer bases its events on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    /// Write regardless of the current state.
    Any,
    /// The aggregate must not have any events yet.
    New,
    /// The last event of the aggregate must have this sequence.
    Sequence(i64),
}

/// Position of a reader in the stream of all events. Start with `Cursor::default()`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Cursor {
    pub transaction_id: i64,
    pub position: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("aggregate changed: expected {expected:?}, last sequence is {actual}")]
    Conflict { expected: Expected, actual: i64 },
    #[error("aggregate belongs to {actual}, not to {given}")]
    OwnerMismatch { given: Uuid, actual: Uuid },
    #[error("revision must be at least 1")]
    InvalidRevision,
    #[error("cannot read event {event_type} revision {revision}: {message}")]
    Decode { event_type: String, revision: i16, message: String },
    #[error("cannot write event: {0}")]
    Encode(String),
    /// An erasable member met by a store without an [`Erasure`](erasure::Erasure) to open it.
    #[error("event {entry} has a sealed member {name}, and this store cannot open it")]
    Sealed { entry: String, name: String },
    /// The cursor is ahead of everything this PostgreSQL cluster has written ([`restore`]).
    #[error(
        "the database was restored into another PostgreSQL cluster: run `kernoid migrate`, new events are not read before"
    )]
    Restored,
    /// Sealing or opening an erasable member failed.
    #[error("erasable member: {0}")]
    Erasure(String),
    /// A [`Guard`] refused the append; the error is the one of the crate that wrote the guard.
    #[error("{0}")]
    Refused(Box<dyn std::error::Error + Send + Sync>),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// What must hold for an append beyond the state of its aggregate – who may do it, what must remain – checked in the
/// transaction that writes, so that no other write can come in between. A guard takes the locks it needs in
/// [`before`](Self::before); they are held until the transaction ends, and are always taken before the aggregate's
/// lock. It uses only the connection it is given: waiting for another one while holding locks could stand still.
pub trait Guard: std::fmt::Debug + Send + Sync {
    /// Runs before the aggregate is locked and its events are written. Refuse with [`Error::Refused`].
    fn before<'c>(&'c self, connection: &'c mut PgConnection) -> InlineFuture<'c>;

    /// Runs after the inline projection, on the state the events lead to; an error rolls all of it back. It is not
    /// called when there was nothing to write.
    fn after<'c>(&'c self, connection: &'c mut PgConnection) -> InlineFuture<'c>;
}

/// Holds the writers of `aggregate` back until the transaction ends: what is read of it now stays true.
pub async fn lock(connection: &mut PgConnection, aggregate: &AggregateId) -> Result<(), Error> {
    let lock = format!("{}/{}/{}", aggregate.instance_id, aggregate.aggregate_type, aggregate.aggregate_id);
    sqlx::query!(r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#, lock)
        .fetch_one(connection)
        .await?;
    Ok(())
}

/// What an inline projection returns: boxed, so that commands stay `Send` – an `async` closure holding references
/// would not be. Write inline projections as `|connection, events| Box::pin(async move { … })`, moving owned copies
/// of what they need into the block, or as `|c, e| Box::pin(some_async_fn(c, e))`.
pub type InlineFuture<'c> = Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'c>>;

/// Gives a closure the signature of an inline projection – needed when it is stored in a variable before use.
pub fn inline<F>(projection: F) -> F
where
    F: for<'c> Fn(&'c mut PgConnection, &'c [Event]) -> InlineFuture<'c> + Send + Sync,
{
    projection
}

/// The inline projection that does nothing.
pub fn no_inline<'c>(_: &'c mut PgConnection, _: &'c [Event]) -> InlineFuture<'c> {
    Box::pin(async { Ok(()) })
}

#[derive(Debug, Clone)]
pub struct EventStore {
    pool: PgPool,
    /// Seals and opens erasable members; without it they are written as they are (tests, tools that write no
    /// personal data) and sealed ones cannot be read.
    erasure: Option<Arc<dyn erasure::Erasure>>,
    guard: Option<Arc<dyn Guard>>,
}

/// Channel on which every append is announced (after commit), so readers of all events need not poll.
pub const NOTIFY_CHANNEL: &str = "kernoid_events";

impl EventStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool, erasure: None, guard: None }
    }

    /// With erasable members sealed and opened by `erasure` (KPR 0020, 2.3). kernoid's processes always set one.
    pub fn with_erasure(mut self, erasure: Arc<dyn erasure::Erasure>) -> Self {
        self.erasure = Some(erasure);
        self
    }

    /// The same store, whose appends run under `guard`.
    pub fn guarded(&self, guard: Arc<dyn Guard>) -> Self {
        Self { guard: Some(guard), ..self.clone() }
    }

    /// The guard appends run under.
    pub fn guard(&self) -> Option<Arc<dyn Guard>> {
        self.guard.clone()
    }

    pub fn erasure(&self) -> Option<&Arc<dyn erasure::Erasure>> {
        self.erasure.as_ref()
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Appends `events` to `aggregate` in one transaction and returns the sequence of the last one.
    pub async fn append(
        &self,
        aggregate: &AggregateId,
        owner: Uuid,
        expected: Expected,
        events: &[NewEvent],
    ) -> Result<i64, Error> {
        let stored = self.append_with(aggregate, owner, expected, events, no_inline).await?;
        match stored.last() {
            Some(event) => Ok(event.sequence),
            None => self.last_sequence(aggregate).await,
        }
    }

    /// Like [`append`](Self::append), and runs `inline` with the stored events in the same transaction: state that
    /// must be current the moment the write returns – what decides a login or a permission – is updated there, so
    /// that a read right after the write already sees it. Everything else belongs in asynchronous projections. An
    /// error in `inline` rolls the append back.
    pub async fn append_with(
        &self,
        aggregate: &AggregateId,
        owner: Uuid,
        expected: Expected,
        events: &[NewEvent],
        inline: impl for<'c> FnOnce(&'c mut PgConnection, &'c [Event]) -> InlineFuture<'c> + Send,
    ) -> Result<Vec<Event>, Error> {
        let mut tx = self.pool.begin().await?;
        if let Some(guard) = &self.guard {
            guard.before(&mut tx).await?;
        }
        let stored = self.append_in(&mut tx, aggregate, owner, expected, events).await?;
        if stored.is_empty() {
            return Ok(stored);
        }
        inline(&mut tx, &stored).await?;
        if let Some(guard) = &self.guard {
            guard.after(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(stored)
    }

    /// Appends `events` to `aggregate` in the transaction of `tx`, which the caller commits (see
    /// [`Unit`](aggregate::Unit)). A [`Guard`] does not run here: the caller checks what must hold.
    async fn append_in(
        &self,
        tx: &mut PgConnection,
        aggregate: &AggregateId,
        owner: Uuid,
        expected: Expected,
        events: &[NewEvent],
    ) -> Result<Vec<Event>, Error> {
        if events.iter().any(|event| event.revision < 1) {
            return Err(Error::InvalidRevision);
        }
        // Serialises writers of the same aggregate; also covers the first event, where there is no row to lock yet.
        lock(&mut *tx, aggregate).await?;
        let last = last_sequence(&mut *tx, aggregate).await?;
        let matches = match expected {
            Expected::Any => true,
            Expected::New => last == 0,
            Expected::Sequence(sequence) => last == sequence,
        };
        if !matches {
            return Err(Error::Conflict { expected, actual: last });
        }
        if last > 0 {
            let actual = sqlx::query_scalar!(
                "SELECT owner FROM events
                 WHERE instance_id = $1 AND aggregate_type = $2 AND aggregate_id = $3 AND sequence = 1",
                aggregate.instance_id,
                aggregate.aggregate_type,
                aggregate.aggregate_id,
            )
            .fetch_one(&mut *tx)
            .await?;
            if actual != owner {
                return Err(Error::OwnerMismatch { given: owner, actual });
            }
        }
        if events.is_empty() {
            return Ok(Vec::new());
        }

        // Erasable members are sealed in this transaction, under the aggregate's subject key; the stored events handed
        // back (and to `inline`) carry the plain values.
        let mut payloads: Vec<serde_json::Value> = Vec::with_capacity(events.len());
        for (n, event) in events.iter().enumerate() {
            let mut payload = event.payload.clone();
            if let (Some(erasure), false) = (&self.erasure, event.erasable.is_empty()) {
                let entry = erasure::entry_id(aggregate, last + 1 + n as i64);
                let place = erasure::Place {
                    instance: aggregate.instance_id,
                    owner,
                    entry: &entry,
                    subject: &aggregate.aggregate_id,
                };
                payload = erasure::seal_payload(erasure.as_ref(), tx, place, &event.erasable, payload).await?;
            }
            payloads.push(payload);
        }

        let event_types: Vec<&str> = events.iter().map(|event| event.event_type.as_str()).collect();
        let revisions: Vec<i16> = events.iter().map(|event| event.revision).collect();
        let creators: Vec<&str> = events.iter().map(|event| event.creator.as_str()).collect();
        let mut stored: Vec<Event> = sqlx::query_as!(
            EventRow,
            r#"INSERT INTO events
                   (instance_id, owner, aggregate_type, aggregate_id, sequence, event_type, revision, payload, creator)
               SELECT $1, $9, $2, $3, $4 + e.n, e.event_type, e.revision, e.payload, e.creator
               FROM unnest($5::text[], $6::int2[], $7::jsonb[], $8::text[])
                    WITH ORDINALITY AS e(event_type, revision, payload, creator, n)
               ORDER BY e.n
               RETURNING transaction_id::text::int8 AS "transaction_id!", position, instance_id, owner, aggregate_type,
                         aggregate_id, sequence, event_type, revision, payload, creator, created_at"#,
            aggregate.instance_id,
            aggregate.aggregate_type,
            aggregate.aggregate_id,
            last,
            &event_types as &[&str],
            &revisions,
            &payloads,
            &creators as &[&str],
            owner,
        )
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(Event::from)
        .collect();
        stored.sort_by_key(|event| event.sequence);
        for event in &mut stored {
            if let Some(written) = usize::try_from(event.sequence - last - 1).ok().and_then(|n| events.get(n)) {
                event.payload = written.payload.clone();
            }
        }
        sqlx::query!(r#"SELECT 1 AS "notified!" FROM pg_notify($1, '')"#, NOTIFY_CHANNEL).fetch_one(&mut *tx).await?;
        Ok(stored)
    }

    /// The sequence of the last event of `aggregate`, 0 if it has none.
    pub async fn last_sequence(&self, aggregate: &AggregateId) -> Result<i64, Error> {
        last_sequence(&self.pool, aggregate).await
    }

    /// All events of `aggregate`, oldest first.
    pub async fn events(&self, aggregate: &AggregateId) -> Result<Vec<Event>, Error> {
        let rows = sqlx::query_as!(
            EventRow,
            r#"SELECT transaction_id::text::int8 AS "transaction_id!", position, instance_id, owner, aggregate_type,
                      aggregate_id, sequence, event_type, revision, payload, creator, created_at
               FROM events
               WHERE instance_id = $1 AND aggregate_type = $2 AND aggregate_id = $3
               ORDER BY sequence"#,
            aggregate.instance_id,
            aggregate.aggregate_type,
            aggregate.aggregate_id,
        )
        .fetch_all(&self.pool)
        .await?;
        self.open(rows.into_iter().map(Event::from).collect()).await
    }

    /// Up to `limit` events of all instances after `after`, in the order readers see them. Events of transactions that
    /// may still be running are held back, so an empty result means "nothing new yet", not "nothing ever again".
    /// Any open transaction in the PostgreSQL cluster holds events back while it runs – keep transactions short.
    pub async fn read_all(&self, after: Cursor, limit: i64) -> Result<Vec<Event>, Error> {
        let events = read_all(&self.pool, after, limit).await?;
        self.open(events).await
    }

    /// Opens the erasable members of `events` (read with [`read_all`] on a connection of one's own).
    pub async fn open(&self, mut events: Vec<Event>) -> Result<Vec<Event>, Error> {
        let mut sealed = Vec::new();
        for (index, event) in events.iter().enumerate() {
            let entry = erasure::entry_id(&event.aggregate, event.sequence);
            sealed.extend(references(&event.payload).into_iter().map(|(name, reference)| {
                (
                    index,
                    erasure::Sealed { instance: event.aggregate.instance_id, entry: entry.clone(), name, reference },
                )
            }));
        }
        self.open_members(sealed, |index, name, value| events[index].payload[name] = value).await?;
        Ok(events)
    }

    /// Opens the erasable members of a payload read straight from `events` (the audit log does).
    pub async fn open_payload(
        &self,
        aggregate: &AggregateId,
        sequence: i64,
        mut payload: serde_json::Value,
    ) -> Result<serde_json::Value, Error> {
        let entry = erasure::entry_id(aggregate, sequence);
        let sealed = references(&payload)
            .into_iter()
            .map(|(name, reference)| {
                ((), erasure::Sealed { instance: aggregate.instance_id, entry: entry.clone(), name, reference })
            })
            .collect();
        self.open_members(sealed, |(), name, value| payload[name] = value).await?;
        Ok(payload)
    }

    async fn open_members<K>(
        &self,
        sealed: Vec<(K, erasure::Sealed)>,
        mut put: impl FnMut(K, &str, serde_json::Value),
    ) -> Result<(), Error> {
        if sealed.is_empty() {
            return Ok(());
        }
        let Some(erasure) = &self.erasure else {
            let (_, first) = &sealed[0];
            return Err(Error::Sealed { entry: first.entry.clone(), name: first.name.clone() });
        };
        let (keys, members): (Vec<K>, Vec<erasure::Sealed>) = sealed.into_iter().unzip();
        let names: Vec<String> = members.iter().map(|member| member.name.clone()).collect();
        let values = erasure.open(members).await?;
        for ((key, name), value) in keys.into_iter().zip(names).zip(values) {
            put(key, &name, value);
        }
        Ok(())
    }
}

/// The top-level members of `payload` that are erasable references.
pub(crate) fn references(payload: &serde_json::Value) -> Vec<(String, erasure::Reference)> {
    payload
        .as_object()
        .map(|object| {
            object
                .iter()
                .filter_map(|(name, value)| {
                    erasure::Reference::from_value(value).map(|reference| (name.clone(), reference))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The sequence of the last event of `aggregate`, 0 if it has none – on a connection of the caller's, for guards.
pub async fn last_sequence<'c>(executor: impl PgExecutor<'c>, aggregate: &AggregateId) -> Result<i64, Error> {
    Ok(sqlx::query_scalar!(
        r#"SELECT coalesce(max(sequence), 0) AS "last!" FROM events
           WHERE instance_id = $1 AND aggregate_type = $2 AND aggregate_id = $3"#,
        aggregate.instance_id,
        aggregate.aggregate_type,
        aggregate.aggregate_id,
    )
    .fetch_one(executor)
    .await?)
}

/// [`EventStore::read_all`] on any connection or transaction.
pub async fn read_all<'c>(executor: impl PgExecutor<'c>, after: Cursor, limit: i64) -> Result<Vec<Event>, Error> {
    let rows = sqlx::query_as!(
        EventRow,
        r#"SELECT transaction_id::text::int8 AS "transaction_id!", position, instance_id, owner, aggregate_type,
                  aggregate_id, sequence, event_type, revision, payload, creator, created_at
           FROM events
           WHERE (transaction_id, position) > ($1::int8::text::xid8, $2)
             AND transaction_id < pg_snapshot_xmin(pg_current_snapshot())
           ORDER BY transaction_id, position
           LIMIT $3"#,
        after.transaction_id,
        after.position,
        limit,
    )
    .fetch_all(executor)
    .await?;
    Ok(rows.into_iter().map(Event::from).collect())
}

/// One row of `events`, as the queries above select it.
struct EventRow {
    transaction_id: i64,
    position: i64,
    instance_id: Uuid,
    owner: Uuid,
    aggregate_type: String,
    aggregate_id: String,
    sequence: i64,
    event_type: String,
    revision: i16,
    payload: serde_json::Value,
    creator: String,
    created_at: Timestamp,
}

impl From<EventRow> for Event {
    fn from(row: EventRow) -> Self {
        Self {
            aggregate: AggregateId {
                instance_id: row.instance_id,
                aggregate_type: row.aggregate_type,
                aggregate_id: row.aggregate_id,
            },
            owner: row.owner,
            sequence: row.sequence,
            event_type: row.event_type,
            revision: row.revision,
            payload: row.payload,
            creator: row.creator,
            created_at: row.created_at,
            cursor: Cursor { transaction_id: row.transaction_id, position: row.position },
        }
    }
}
