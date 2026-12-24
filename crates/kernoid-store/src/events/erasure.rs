// SPDX-License-Identifier: AGPL-3.0-or-later
//! Erasable members of events (KPR 0020, 2.3): personal data never stands in an event in the clear. An event type names
//! the members that hold it ([`DomainEvent::erasable`](super::aggregate::DomainEvent::erasable)); with an [`Erasure`]
//! set on the store, they are sealed under a key of their subject when the event is written – the event keeps only a
//! reference, `{"erasable": {"subject", "key", "hash"}}` – and opened again when it is read. Once the subject is
//! erased, its key is gone and readers see `{"erased": true}` in the member's place: they do not fail.
//!
//! Where the keys and the sealed bytes are kept is the [`Erasure`]'s (kernoid-privacy's `EventErasure`); the store only
//! says where a member stands: the instance is the log, `<aggregate type>/<aggregate id>/<sequence>` the entry.

use std::{fmt, future::Future, pin::Pin};

use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

pub use kernoid_privacy::erasable::{Reference, erased, is_erased};

use super::{AggregateId, Error};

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
