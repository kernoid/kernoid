// SPDX-License-Identifier: AGPL-3.0-or-later
//! Erasable members of events (KPR 0020, 2.3): personal data never stands in an event in the clear. An event type names
//! the members that hold it ([`DomainEvent::erasable`](crate::aggregate::DomainEvent::erasable)); with an [`Erasure`]
//! set on the store, they are sealed under a key of their subject when the event is written – the event keeps only a
//! reference, `{"erasable": {"subject", "key", "hash"}}` – and opened again when it is read. Once the subject is
//! erased, its key is gone and readers see `{"erased": true}` in the member's place: they do not fail.
//!
//! Where the keys and the sealed bytes are kept is the [`Erasure`]'s (kernoid-privacy's `EventErasure`); the store only
//! says where a member stands: the instance is the log, `<aggregate type>/<aggregate id>/<sequence>` the entry.

use std::{fmt, future::Future, pin::Pin};

use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub use kernoid_retention::erasable::{Reference, erased, is_erased};

use crate::{AggregateId, Error, aggregate::DomainEvent};

/// A future of an [`Erasure`].
pub type ErasureFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

/// The entry id of the event with `sequence` in `aggregate`: what the sealed bytes of its members are bound to.
pub fn entry_id(aggregate: &AggregateId, sequence: i64) -> String {
    format!("{}/{}/{}", aggregate.aggregate_type, aggregate.aggregate_id, sequence)
}

/// Where the members of one event being written stand.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    pub instance: Uuid,
    /// The tenant (or instance) the aggregate belongs to: its key wraps the subject keys.
    pub owner: Uuid,
    /// [`entry_id`] of the event.
    pub entry: &'a str,
    /// Whose data the members are.
    pub subject: &'a str,
}

/// One member of a stored event to open.
#[derive(Debug, Clone)]
pub struct Sealed {
    pub instance: Uuid,
    pub entry: String,
    pub name: String,
    pub reference: Reference,
}

/// Seals and opens erasable members.
pub trait Erasure: Send + Sync + fmt::Debug {
    /// Seals `members` (name, value) of one event, in the transaction that writes it, and returns the reference to
    /// put in place of each.
    fn seal<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        place: Place<'a>,
        members: Vec<(String, Value)>,
    ) -> ErasureFuture<'a, Vec<Value>>;

    /// The values of `members`, in their order; [`erased`] for each whose subject was erased.
    fn open<'a>(&'a self, members: Vec<Sealed>) -> ErasureFuture<'a, Vec<Value>>;

    /// As [`open`](Self::open), reading on `connection` – which sees what its transaction sealed but did not commit
    /// yet ([`rewrite`] checks with it what it wrote).
    fn open_on<'a>(&'a self, connection: &'a mut PgConnection, members: Vec<Sealed>) -> ErasureFuture<'a, Vec<Value>> {
        let _ = connection;
        self.open(members)
    }
}

/// Seals the members `names` of `payload` that it has – neither missing, `null` nor sealed already – with `erasure`
/// on `connection`, and returns the payload with references in their place.
pub async fn seal_payload(
    erasure: &dyn Erasure,
    connection: &mut PgConnection,
    place: Place<'_>,
    names: &[impl AsRef<str>],
    mut payload: Value,
) -> Result<Value, Error> {
    let members: Vec<(String, Value)> = names
        .iter()
        .filter_map(|name| match payload.get(name.as_ref()) {
            None | Some(Value::Null) => None,
            Some(value) if Reference::from_value(value).is_some() || is_erased(value) => None,
            Some(value) => Some((name.as_ref().to_owned(), value.clone())),
        })
        .collect();
    if members.is_empty() {
        return Ok(payload);
    }
    let names: Vec<String> = members.iter().map(|(name, _)| name.clone()).collect();
    let references = erasure.seal(connection, place, members).await?;
    for (name, reference) in names.into_iter().zip(references) {
        payload[name] = reference;
    }
    Ok(payload)
}

/// What [`rewrite`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Rewritten {
    /// Events of the type read.
    pub read: u64,
    /// Events written again: of an older revision, or with erasable members in the clear.
    pub rewritten: u64,
}

/// How many events [`rewrite`] reads and writes in one transaction.
const REWRITE_BATCH: i64 = 200;

/// Brings the stored events of `aggregate_type` to the current form of `E` with their erasable members sealed
/// (KPR 0020, 2.3): events written before their type named erasable members, in an older revision, or by a store
/// without an [`Erasure`]. Each such event is decoded (upcast), encoded again, sealed and written back in place – the only
/// change `events` ever sees: `owner` must be the role that owns the table, which lifts the append-only trigger for
/// the length of each transaction. Every event written is opened again in its transaction and compared with what was
/// meant before the transaction commits. Safe to run again: events already in their current sealed form are left
/// alone. `erasure` must keep its keys on another connection than `owner`'s (one of its own pool).
pub async fn rewrite<E: DomainEvent>(
    owner: &PgPool,
    erasure: &dyn Erasure,
    aggregate_type: &str,
) -> Result<Rewritten, Error> {
    let mut done = Rewritten::default();
    let mut after = 0_i64;
    loop {
        let mut tx = owner.begin().await?;
        let rows = sqlx::query!(
            "SELECT position, instance_id, owner, aggregate_id, sequence, event_type, revision, payload FROM events
             WHERE aggregate_type = $1 AND position > $2 ORDER BY position LIMIT $3",
            aggregate_type,
            after,
            REWRITE_BATCH,
        )
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.position;
        let mut lifted = false;
        for row in rows {
            done.read += 1;
            let names = E::erasable(&row.event_type);
            let current = E::revision(&row.event_type);
            let plain = names.iter().any(|name| match row.payload.get(*name) {
                None | Some(Value::Null) => false,
                Some(value) => Reference::from_value(value).is_none() && !is_erased(value),
            });
            if row.revision == current && !plain {
                continue;
            }
            // The plain members of a sealed payload are put back, so that the event decodes in its old revision.
            let aggregate = AggregateId::new(row.instance_id, aggregate_type, row.aggregate_id.clone());
            let opened = open_with(erasure, &mut tx, &aggregate, row.sequence, row.payload).await?;
            // Members of an erased subject stay erased: they are not sealed again under a new key.
            let erased_members: Vec<String> = opened
                .as_object()
                .map(|members| {
                    members.iter().filter(|(_, value)| is_erased(value)).map(|(name, _)| name.clone()).collect()
                })
                .unwrap_or_default();
            let event = E::decode(&row.event_type, row.revision, opened)?;
            let (event_type, mut meant) = event.encode()?;
            for name in erased_members {
                if meant.get(&name).is_some() {
                    meant[name] = erased();
                }
            }
            if event_type != row.event_type {
                return Err(Error::Erasure(format!("event {} changed its type in its new form", row.position)));
            }
            let entry = entry_id(&aggregate, row.sequence);
            let place =
                Place { instance: row.instance_id, owner: row.owner, entry: &entry, subject: &row.aggregate_id };
            let sealed = seal_payload(erasure, &mut tx, place, E::erasable(&event_type), meant.clone()).await?;
            if !lifted {
                sqlx::query!("ALTER TABLE events DISABLE TRIGGER events_no_update_or_delete").execute(&mut *tx).await?;
                lifted = true;
            }
            sqlx::query!(
                "UPDATE events SET revision = $2, payload = $3 WHERE position = $1",
                row.position,
                current,
                sealed,
            )
            .execute(&mut *tx)
            .await?;
            let written = sqlx::query_scalar!("SELECT payload FROM events WHERE position = $1", row.position)
                .fetch_one(&mut *tx)
                .await?;
            let read = open_with(erasure, &mut tx, &aggregate, row.sequence, written).await?;
            if read != meant {
                return Err(Error::Erasure(format!("event {} did not read back as it was meant", row.position)));
            }
            done.rewritten += 1;
        }
        if lifted {
            sqlx::query!("ALTER TABLE events ENABLE TRIGGER events_no_update_or_delete").execute(&mut *tx).await?;
        }
        tx.commit().await?;
    }
    Ok(done)
}

/// `payload` of the event `sequence` of `aggregate` with its references opened on `connection`.
async fn open_with(
    erasure: &dyn Erasure,
    connection: &mut PgConnection,
    aggregate: &AggregateId,
    sequence: i64,
    mut payload: Value,
) -> Result<Value, Error> {
    let entry = entry_id(aggregate, sequence);
    let (names, sealed): (Vec<String>, Vec<Sealed>) = crate::references(&payload)
        .into_iter()
        .map(|(name, reference)| {
            let sealed =
                Sealed { instance: aggregate.instance_id, entry: entry.clone(), name: name.clone(), reference };
            (name, sealed)
        })
        .unzip();
    if sealed.is_empty() {
        return Ok(payload);
    }
    for (name, value) in names.into_iter().zip(erasure.open_on(connection, sealed).await?) {
        payload[name] = value;
    }
    Ok(payload)
}
