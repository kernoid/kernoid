// SPDX-License-Identifier: AGPL-3.0-or-later
//! Where the events of privacy stand and how a command writes them (KPR 0020, 4.5). In kernoid they are the tenant's, in
//! the event store with all others. A program without kernoid has no event store: the same events, decided by the same
//! commands and read into the same tables, stand in a small log of its own (`privacy_log`) – append-only, their personal
//! data sealed as in kernoid. It holds nothing but privacy's events, and nobody follows it.

use std::sync::Arc;

use kernoid_db::{Error as DbError, Isolation, Object, Tx, op::is, transaction};
use kernoid_store::events::{
    AggregateId, Cursor, Error, Event, EventStore, Expected, Guard, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    erasure::{Place, Reference, Sealed, entry_id, is_erased},
};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    EventErasure, OwnErasureOff, Privacy, PrivacyError, Result,
    events::Project,
    own_erasure_of,
    tables::{Reader, database, lock_policy, log},
};

/// Where the events stand.
#[derive(Clone)]
pub(super) enum Log {
    Kernoid(EventStore),
    Alone {
        erasure: EventErasure,
        /// What must hold in the transaction that writes.
        only: Only,
    },
}

/// A condition of a command in a log of its own.
#[derive(Clone, Copy)]
pub(super) enum Only {
    Always,
    /// While the tenant lets its people ask for their own erasure.
    OwnErasure,
    /// Never: a guard was asked for, and a guard checks in kernoid's event store.
    Never,
}

/// Lets a person's request for their own erasure be written only while the tenant allows it.
#[derive(Debug)]
struct OwnErasure {
    db: kernoid_db::Db,
    instance: Uuid,
    tenant: Uuid,
}

impl Guard for OwnErasure {
    fn before<'c>(&'c self, connection: &'c mut PgConnection) -> InlineFuture<'c> {
        Box::pin(async move {
            let mut tx = self.db.lend(connection).map_err(|error| Error::Database(database(error)))?;
            match own_erasure(&mut tx, self.instance, self.tenant).await {
                Err(PrivacyError::OwnErasureOff(off)) => Err(Error::Refused(Box::new(off))),
                other => Ok(other?),
            }
        })
    }

    fn after<'c>(&'c self, _: &'c mut PgConnection) -> InlineFuture<'c> {
        Box::pin(async { Ok(()) })
    }
}

/// Refuses while the tenant's people may not ask for their own erasure – and nobody switches it off until `tx` ends.
async fn own_erasure(tx: &mut Tx<'_>, instance: Uuid, tenant: Uuid) -> Result<()> {
    lock_policy(tx, instance, tenant).await?;
    if own_erasure_of(&mut Reader::Tx(tx), instance, tenant).await? { Ok(()) } else { Err(OwnErasureOff.into()) }
}

impl Privacy {
    /// The same privacy, whose commands are refused while `tenant` does not allow its people to ask for their own erasure.
    pub(super) fn while_own_erasure(&self, instance: Uuid, tenant: Uuid) -> Self {
        let log = match &self.log {
            Log::Kernoid(events) => {
                Log::Kernoid(events.guarded(Arc::new(OwnErasure { db: self.db.clone(), instance, tenant })))
            }
            Log::Alone { erasure, only: Only::Never } => Log::Alone { erasure: erasure.clone(), only: Only::Never },
            Log::Alone { erasure, .. } => Log::Alone { erasure: erasure.clone(), only: Only::OwnErasure },
        };
        Self { log, ..self.clone() }
    }

    /// Lets `decide` turn the state of an aggregate into events, and writes them with their read models – decided again
    /// if another writer was faster.
    pub(super) async fn command<A: Aggregate>(
        &self,
        (instance, owner): (Uuid, Uuid),
        id: &str,
        by: &str,
        decide: impl Fn(&A) -> Result<Vec<A::Event>, String> + Send + Sync,
        project: Project,
    ) -> Result<Vec<Event>> {
        match &self.log {
            Log::Kernoid(events) => {
                let db = &self.db;
                let written =
                    events.execute_with::<A, String>(instance, owner, id, by, decide, |connection, events| {
                        let db = db.clone();
                        Box::pin(async move {
                            let mut tx = db.lend(connection).map_err(|error| Error::Database(database(error)))?;
                            Ok(project(&mut tx, events).await?)
                        })
                    });
                Ok(written.await?)
            }
            Log::Alone { erasure, only } => {
                transaction!(self.db, Isolation::Locked, |tx| {
                    match only {
                        Only::Always => {}
                        Only::OwnErasure => own_erasure(tx, instance, owner).await?,
                        Only::Never => {
                            return Err(PrivacyError::Refused("a guard needs kernoid's event store".into()));
                        }
                    }
                    let (state, last) = load::<A>(tx, erasure, instance, id).await?;
                    let decided = decide(&state).map_err(PrivacyError::Refused)?;
                    let written = append::<A>(tx, erasure, (instance, owner), id, by, last, &decided).await?;
                    project(tx, &written).await?;
                    Ok(written)
                })
            }
        }
    }

    /// Writes events of an aggregate in a transaction the caller has open, whatever its state.
    pub(super) async fn append_in<A: Aggregate>(
        &self,
        tx: &mut Tx<'_>,
        owned: (Uuid, Uuid),
        id: &str,
        by: &str,
        events: &[A::Event],
        project: Project,
    ) -> Result<()> {
        let Log::Alone { erasure, .. } = &self.log else {
            return Err(PrivacyError::Refused("in kernoid, events are written over the connection".into()));
        };
        let (_, last) = load::<A>(tx, erasure, owned.0, id).await?;
        let written = append::<A>(tx, erasure, owned, id, by, last, events).await?;
        project(tx, &written).await
    }

    /// As [`append_in`](Self::append_in), in kernoid: into the event store.
    pub(super) async fn append_on<A: Aggregate>(
        &self,
        connection: &mut PgConnection,
        owned: (Uuid, Uuid),
        id: &str,
        by: &str,
        events: &[A::Event],
        project: Project,
    ) -> Result<()> {
        let Log::Kernoid(store) = &self.log else {
            return Err(PrivacyError::Refused("a program without kernoid lends its transaction".into()));
        };
        let written = store.append_on::<A>(&mut *connection, owned, id, by, Expected::Any, events).await?;
        project(&mut self.db.lend(connection)?, &written).await
    }

    /// The events of one aggregate, in their order, with what is sealed in them opened.
    pub(super) async fn events_of<A: Aggregate>(&self, instance: Uuid, id: &str) -> Result<Vec<Event>> {
        match &self.log {
            Log::Kernoid(events) => Ok(events.events(&AggregateId::new(instance, A::TYPE, id)).await?),
            Log::Alone { erasure, .. } => read::<A>(&mut Reader::Db(&self.db), erasure, instance, id).await,
        }
    }
}

async fn read<A: Aggregate>(
    reader: &mut Reader<'_, '_>,
    erasure: &EventErasure,
    instance: Uuid,
    id: &str,
) -> Result<Vec<Event>> {
    let of = log().all().when(is("instance_id", instance));
    let of = of.when(is("aggregate_type", A::TYPE)).when(is("aggregate_id", id));
    let aggregate = AggregateId::new(instance, A::TYPE, id);
    let mut events = Vec::new();
    let (mut places, mut sealed) = (Vec::new(), Vec::new());
    for (at, mut row) in reader.find(of).await?.into_iter().enumerate() {
        let event = Event {
            aggregate: aggregate.clone(),
            owner: row.get("owner")?,
            sequence: row.get("sequence")?,
            event_type: row.take("event_type")?,
            revision: row.get("revision")?,
            payload: row.take("payload")?,
            creator: row.take("creator")?,
            created_at: row.get("created_at")?,
            cursor: Cursor::default(),
        };
        for (name, value) in event.payload.as_object().into_iter().flatten() {
            if let Some(reference) = Reference::from_value(value) {
                let entry = entry_id(&aggregate, event.sequence);
                places.push((at, name.clone()));
                sealed.push(Sealed { instance, entry, name: name.clone(), reference });
            }
        }
        events.push(event);
    }
    if !sealed.is_empty() {
        for ((at, name), value) in places.into_iter().zip(erasure.open_members(reader, sealed).await?) {
            events[at].payload[name] = value;
        }
    }
    Ok(events)
}

async fn load<A: Aggregate>(tx: &mut Tx<'_>, erasure: &EventErasure, instance: Uuid, id: &str) -> Result<(A, i64)> {
    let (mut state, mut last) = (A::default(), 0);
    for event in read::<A>(&mut Reader::Tx(tx), erasure, instance, id).await? {
        last = event.sequence;
        state.apply(A::Event::decode(&event.event_type, event.revision, event.payload)?);
    }
    Ok((state, last))
}

async fn append<A: Aggregate>(
    tx: &mut Tx<'_>,
    erasure: &EventErasure,
    (instance, owner): (Uuid, Uuid),
    id: &str,
    by: &str,
    last: i64,
    events: &[A::Event],
) -> Result<Vec<Event>> {
    let aggregate = AggregateId::new(instance, A::TYPE, id);
    let created_at = tx.now().await?;
    let mut written = Vec::with_capacity(events.len());
    for (sequence, event) in (last + 1..).zip(events) {
        let (event_type, payload) = event.encode()?;
        let revision = A::Event::revision(&event_type);
        let members: Vec<(String, Value)> = A::Event::erasable(&event_type)
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), payload.get(*name)?.clone())))
            .filter(|(_, value)| !value.is_null() && !is_erased(value))
            .collect();
        let mut stored = payload.clone();
        if !members.is_empty() {
            let names: Vec<String> = members.iter().map(|(name, _)| name.clone()).collect();
            let entry = entry_id(&aggregate, sequence);
            let place = Place { instance, owner, entry: &entry, subject: id };
            for (name, reference) in names.into_iter().zip(erasure.seal_members(tx, place, members).await?) {
                stored[name] = reference;
            }
        }
        let row = Object::new()
            .set("instance_id", instance)
            .set("aggregate_type", A::TYPE)
            .set("aggregate_id", id)
            .set("sequence", sequence)
            .set("owner", owner)
            .set("event_type", &event_type)
            .set("revision", revision)
            .set("payload", stored)
            .set("creator", by)
            .set("created_at", created_at);
        if !tx.insert(log(), row).await? {
            // Another writer was faster: decided again on what it wrote.
            return Err(DbError::Again.into());
        }
        let aggregate = aggregate.clone();
        let (creator, cursor) = (by.to_owned(), Cursor::default());
        written.push(Event { aggregate, owner, sequence, event_type, revision, payload, creator, created_at, cursor });
    }
    Ok(written)
}
