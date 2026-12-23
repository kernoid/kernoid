// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typed aggregates on top of the event store: state is folded from its events, commands decide on new events
//! against that state, and the store makes sure no one else wrote in between.
//!
//! ```ignore
//! #[derive(Serialize, Deserialize)]
//! #[serde(tag = "type", content = "data")]
//! enum AccountEvent {
//!     #[serde(rename = "account.added")]
//!     Added { name: String },
//!     #[serde(rename = "account.disabled")]
//!     Disabled,
//! }
//! ```
//!
//! The serde tag is the stored `event_type`, the content the stored payload – one name for both. When the payload of
//! an event type changes, raise its [`DomainEvent::revision`] and teach [`DomainEvent::upcast`] the older form:
//! stored events are never rewritten.

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{AggregateId, Error, Event, EventStore, Expected, InlineFuture, NewEvent};

/// How often a command is decided again when another writer changed the aggregate in between.
const ATTEMPTS: usize = 3;

/// The events of one kind of aggregate: a serde enum, adjacently tagged with `tag = "type", content = "data"`.
pub trait DomainEvent: Serialize + DeserializeOwned + Send + Sync {
    /// The current revision of the payload of `event_type`; 1 until it first changes.
    fn revision(_event_type: &str) -> i16 {
        1
    }

    /// Turns a stored payload of an older `revision` of `event_type` into the current form; called only for
    /// revisions older than [`revision`](Self::revision).
    fn upcast(_event_type: &str, revision: i16, _payload: Value) -> Result<Value, String> {
        Err(format!("no upcast from revision {revision}"))
    }

    /// The members of `event_type`'s payload that hold personal data (KPR 0020, 2.3): sealed under a key of the
    /// aggregate when written (see [`erasure`](super::erasure)). Raise the type's revision when this changes.
    fn erasable(_event_type: &str) -> &'static [&'static str] {
        &[]
    }

    /// What a reader takes for erasable member `member` of `event_type` once its subject was erased – a value the
    /// payload still decodes with. `null` unless the event type says otherwise.
    fn erased(_event_type: &str, _member: &str) -> Value {
        Value::Null
    }

    /// The stored form: event type and payload.
    fn encode(&self) -> Result<(String, Value), Error> {
        let mut value = serde_json::to_value(self).map_err(|error| Error::Encode(error.to_string()))?;
        let event_type = match value.get("type") {
            Some(Value::String(event_type)) => event_type.clone(),
            _ => return Err(Error::Encode("not an adjacently tagged enum (tag \"type\", content \"data\")".into())),
        };
        let payload = value.get_mut("data").map(Value::take).unwrap_or(Value::Null);
        Ok((event_type, payload))
    }

    /// Reads a stored event, upcasting older revisions.
    fn decode(event_type: &str, revision: i16, payload: Value) -> Result<Self, Error> {
        let decode_error = |message: String| Error::Decode { event_type: event_type.to_owned(), revision, message };
        let current = Self::revision(event_type);
        let mut payload = payload;
        if let Value::Object(members) = &mut payload {
            for (name, value) in members.iter_mut() {
                if super::erasure::is_erased(value) {
                    *value = Self::erased(event_type, name);
                }
            }
        }
        let payload = match revision {
            r if r == current => payload,
            r if r < current => Self::upcast(event_type, revision, payload).map_err(decode_error)?,
            _ => return Err(decode_error(format!("newer than this version of kernoid knows ({current})"))),
        };
        let tagged = match payload {
            Value::Null => json!({ "type": event_type }),
            data => json!({ "type": event_type, "data": data }),
        };
        serde_json::from_value(tagged).map_err(|error| decode_error(error.to_string()))
    }
}

/// State derived from the events of one aggregate.
pub trait Aggregate: Default + Send + Sync {
    /// The stored `aggregate_type`, e.g. `account`.
    const TYPE: &'static str;
    type Event: DomainEvent;

    fn apply(&mut self, event: Self::Event);
}

/// An aggregate's state and the sequence of its last event (0: it has none yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded<A> {
    pub id: AggregateId,
    pub state: A,
    pub sequence: i64,
}

impl<A> Loaded<A> {
    pub fn exists(&self) -> bool {
        self.sequence > 0
    }
}

/// Why a command did not take effect.
#[derive(Debug, thiserror::Error)]
pub enum CommandError<E> {
    /// The command was refused for the state it found.
    #[error("refused: {0}")]
    Refused(E),
    #[error(transparent)]
    Store(#[from] Error),
}

/// The events of an aggregate in the form the store appends.
fn encode_all<E: DomainEvent>(events: &[E], creator: &str) -> Result<Vec<NewEvent>, Error> {
    events
        .iter()
        .map(|event| {
            let (event_type, payload) = event.encode()?;
            let revision = E::revision(&event_type);
            let erasable = E::erasable(&event_type).iter().map(|name| (*name).to_owned()).collect();
            Ok(NewEvent { erasable, ..NewEvent::new(event_type, revision, payload, creator) })
        })
        .collect()
}

/// Several aggregates written in one transaction, for what must exist together or not at all. Everything else is one
/// command per aggregate ([`EventStore::execute`]). Dropped without [`commit`](Self::commit), nothing is written.
#[derive(Debug)]
pub struct Unit<'s> {
    store: &'s EventStore,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
}

impl Unit<'_> {
    /// The transaction, for reads that decide and for the projections of what was appended.
    pub fn connection(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// Appends `events` to the aggregate `id` and returns them as stored; the caller runs their projections.
    pub async fn append<A: Aggregate>(
        &mut self,
        (instance, owner): (Uuid, Uuid),
        id: &str,
        creator: &str,
        expected: Expected,
        events: &[A::Event],
    ) -> Result<Vec<Event>, Error> {
        self.store.append_on::<A>(&mut self.tx, (instance, owner), id, creator, expected, events).await
    }

    pub async fn commit(self) -> Result<(), Error> {
        Ok(self.tx.commit().await?)
    }
}

impl EventStore {
    /// Begins a transaction that writes several aggregates.
    pub async fn begin(&self) -> Result<Unit<'_>, Error> {
        Ok(Unit { store: self, tx: self.pool().begin().await? })
    }

    /// Appends `events` to the aggregate `id` in a transaction the caller has open – for an inline projection of one
    /// command that makes another aggregate move with it. As with [`Unit::append`], no [`Guard`](super::Guard) and no
    /// projection run here.
    pub async fn append_on<A: Aggregate>(
        &self,
        connection: &mut PgConnection,
        (instance, owner): (Uuid, Uuid),
        id: &str,
        creator: &str,
        expected: Expected,
        events: &[A::Event],
    ) -> Result<Vec<Event>, Error> {
        let aggregate = AggregateId::new(instance, A::TYPE, id);
        let events = encode_all(events, creator)?;
        self.append_in(connection, &aggregate, owner, expected, &events).await
    }

    /// Folds the events of aggregate `id` in `instance` into its state.
    pub async fn load<A: Aggregate>(&self, instance: Uuid, id: &str) -> Result<Loaded<A>, Error> {
        let aggregate = AggregateId::new(instance, A::TYPE, id);
        let mut state = A::default();
        let mut sequence = 0;
        for event in self.events(&aggregate).await? {
            sequence = event.sequence;
            state.apply(A::Event::decode(&event.event_type, event.revision, event.payload)?);
        }
        Ok(Loaded { id: aggregate, state, sequence })
    }

    /// Loads the aggregate, lets `decide` turn its state into new events (or refuse) and appends them – unless
    /// another writer changed the aggregate in between, in which case it is loaded and decided again.
    /// `owner` is the tenant the aggregate belongs to (the instance for instance-wide aggregates).
    pub async fn execute<A: Aggregate, E>(
        &self,
        instance: Uuid,
        owner: Uuid,
        id: &str,
        creator: &str,
        decide: impl Fn(&A) -> Result<Vec<A::Event>, E>,
    ) -> Result<Vec<Event>, CommandError<E>> {
        self.execute_with(instance, owner, id, creator, decide, super::no_inline).await
    }

    /// Like [`execute`](Self::execute), with inline projections run in the same transaction (see
    /// [`EventStore::append_with`]).
    pub async fn execute_with<A: Aggregate, E>(
        &self,
        instance: Uuid,
        owner: Uuid,
        id: &str,
        creator: &str,
        decide: impl Fn(&A) -> Result<Vec<A::Event>, E>,
        inline: impl for<'c> Fn(&'c mut PgConnection, &'c [Event]) -> InlineFuture<'c> + Send + Sync,
    ) -> Result<Vec<Event>, CommandError<E>> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let loaded = self.load::<A>(instance, id).await?;
            let events = decide(&loaded.state).map_err(CommandError::Refused)?;
            let new_events = encode_all(&events, creator)?;
            let expected = if loaded.exists() { Expected::Sequence(loaded.sequence) } else { Expected::New };
            match self.append_with(&loaded.id, owner, expected, &new_events, |c, e| inline(c, e)).await {
                Err(Error::Conflict { .. }) if attempt < ATTEMPTS => continue,
                result => return Ok(result?),
            }
        }
    }
}
