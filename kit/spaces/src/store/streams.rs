// SPDX-License-Identifier: MIT
//! What a device keeps of spaces of streams (KPR 0012): the roster, the streams it can open with their keys, how far it
//! has read each, which are due for a new generation, where each was linked from, the records received and the events
//! in them, and what this device wrote that still waits for the relay (the outbox: a space without a relay, or a device
//! offline). In the same database as the rest of the store.
//!
//! [`StreamBackend`] is what [`crate::streams::Streams`] keeps it in: [`Store`] in SQLite on a device (the feature
//! `sqlite`), or a server's store – kernoid-relay's `node` keeps a server's in PostgreSQL, so that a server is one
//! more node of a space (KPR 0012, 15).
//!
//! The secrets among it – the node's seed, the keys of streams, the events read, the outbox – are sealed: on a server
//! always, on a device when the program opens the store with a key ([`Store::open_sealed`]).

use std::collections::BTreeMap;

use kernoid_base::SpaceId;
use kernoid_base::log::{EventError, Log};
#[cfg(feature = "sqlite")]
use kernoid_base::{from_root, to_root};
use kernoid_crypt::{
    Domain,
    signed::{self, Signed, SignedError},
    stream::{PersonId, Roster, RosterRecord, StreamId, StreamKey},
};
#[cfg(feature = "sqlite")]
use rusqlite::{OptionalExtension, params};

#[cfg(feature = "sqlite")]
use super::Store;
use super::StoreError;

#[cfg(feature = "sqlite")]
pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS roster (
    space TEXT NOT NULL,
    seq INTEGER NOT NULL,
    canonical BLOB NOT NULL,
    PRIMARY KEY (space, seq)
) STRICT;
CREATE TABLE IF NOT EXISTS streams (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0, -- the relay's position read up to
    due INTEGER NOT NULL DEFAULT 0,      -- 1: a new generation before the next write
    inbox INTEGER NOT NULL DEFAULT 0,    -- a person's stream
    purging INTEGER NOT NULL DEFAULT 0,  -- 1: asked to be purged, kept hidden with its keys until the relay did it
    PRIMARY KEY (space, stream)
) STRICT;
CREATE TABLE IF NOT EXISTS stream_keys (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    generation INTEGER NOT NULL,
    key BLOB NOT NULL,
    PRIMARY KEY (space, stream, generation)
) STRICT;
CREATE TABLE IF NOT EXISTS stream_parents (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    kind TEXT NOT NULL,                  -- 'stream' or 'person'
    parent TEXT NOT NULL,
    PRIMARY KEY (space, stream, kind, parent)
) STRICT;
CREATE TABLE IF NOT EXISTS stream_records (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    position INTEGER NOT NULL,
    canonical BLOB NOT NULL,
    PRIMARY KEY (space, stream, position)
) STRICT;
CREATE TABLE IF NOT EXISTS stream_events (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    hash TEXT NOT NULL,
    canonical BLOB NOT NULL,
    PRIMARY KEY (space, stream, hash)
) STRICT;
-- What waits for the relay.
CREATE TABLE IF NOT EXISTS stream_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    kind TEXT NOT NULL,                  -- 'stream', 'event', 'link', 'original' or 'purge'
    payload BLOB NOT NULL,               -- what to send, in the clear: sealed only when it is sent
    record BLOB                          -- the record made for it, sent again as it is after a break
) STRICT;
CREATE INDEX IF NOT EXISTS stream_outbox_space ON stream_outbox (space, seq);
";

/// Where a stream's key came from: a link in a stream above, or one sealed to a person.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Parent {
    Stream(StreamId),
    Person(PersonId),
}

/// What the device knows of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamState {
    pub stream: StreamId,
    pub position: i64,
    pub due: bool,
    pub inbox: bool,
    /// Asked to be purged, which still waits in the outbox: hidden, but newer keys of it are taken until it is done.
    pub purging: bool,
}

/// Something written on this node that waits for the relay: kept in the clear until it is sent, so that it is sealed with
/// the stream's newest generation then (KPR 0012, 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// Its place in the order of the node's outbox.
    pub seq: i64,
    pub stream: StreamId,
    /// `stream`, `event`, `link`, `original` or `purge`.
    pub kind: String,
    /// The engine's own description of it (JSON).
    pub payload: Vec<u8>,
    /// The record made for it at the last attempt (canonical), if any – sent again as it is, so that a record the relay
    /// took before the answer was lost is not taken twice.
    pub record: Option<Vec<u8>>,
}

/// An event written on this node that is not stored yet, with its entry of the outbox ([`StreamBackend::add_new_events`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    pub space: SpaceId,
    pub stream: StreamId,
    /// The event's hash and its canonical encoding, as [`StreamBackend::add_stream_event`] takes them.
    pub hash: String,
    pub canonical: Vec<u8>,
    /// The kind and payload of the entry, as [`StreamBackend::enqueue`] takes them.
    pub kind: &'static str,
    pub payload: Vec<u8>,
}

/// Reads a stored identity – of a space, a stream or a person.
pub fn identity<T: std::str::FromStr>(text: String) -> Result<T, StoreError> {
    text.parse().map_err(|_| StoreError::Identity(text))
}

/// What a node keeps of its spaces of streams. Every write of a value that is there already leaves it as it is.
pub trait StreamBackend: Send {
    /// The state of a space of streams on this node (JSON, the engine's own) – it holds the node's seed.
    fn space_state(&self, space: &SpaceId) -> Result<Option<String>, StoreError>;

    /// Keeps the state of a space of streams.
    fn set_space_state(&self, space: &SpaceId, state: &str) -> Result<(), StoreError>;

    /// The spaces a state is kept of.
    fn spaces_with_state(&self) -> Result<Vec<SpaceId>, StoreError>;

    /// The roster's records of a space, in order.
    fn roster_records(&self, space: &SpaceId) -> Result<Vec<RosterRecord>, StoreError>;

    /// The roster of a space, every record checked again.
    fn roster(&self, domain: Domain, space: &SpaceId) -> Result<Roster, StoreError> {
        Roster::from_records(domain, space.clone(), &self.roster_records(space)?)
            .map_err(|error| StoreError::Record { space: space.clone(), error: error.to_string() })
    }

    /// Applies a record to the roster and stores it – only if it is the next valid one.
    fn add_roster_record(&mut self, domain: Domain, record: &RosterRecord) -> Result<(), StoreError>;

    /// Applies records to a space's roster and stores them, all or none, each only if it is the next valid one; with
    /// `due`, every stream of the space but persons' is marked as due for a new generation in the same step – someone
    /// was removed, and no break may leave the records without the mark. A backend without transactions marks first.
    fn add_roster_records(
        &mut self,
        domain: Domain,
        space: &SpaceId,
        records: &[RosterRecord],
        due: bool,
    ) -> Result<(), StoreError> {
        if due {
            for stream in self.streams(space)?.iter().filter(|stream| !stream.inbox) {
                self.set_due(space, &stream.stream, true)?;
            }
        }
        records.iter().try_for_each(|record| self.add_roster_record(domain, record))
    }

    /// The spaces of streams on this node, in order.
    fn stream_spaces(&self) -> Result<Vec<SpaceId>, StoreError>;

    /// Notes a stream the node can open; returns whether it was new.
    fn add_stream(&self, space: &SpaceId, stream: &StreamId, inbox: bool) -> Result<bool, StoreError>;

    /// The streams of a space the node can open, in order.
    fn streams(&self, space: &SpaceId) -> Result<Vec<StreamState>, StoreError>;

    fn stream(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<StreamState>, StoreError> {
        Ok(self.streams(space)?.into_iter().find(|state| state.stream == *stream))
    }

    /// Moves the position read up to forward – never back.
    fn set_position(&self, space: &SpaceId, stream: &StreamId, position: i64) -> Result<(), StoreError>;

    fn set_due(&self, space: &SpaceId, stream: &StreamId, due: bool) -> Result<(), StoreError>;

    /// Hides a stream whose purge waits in the outbox, or shows it again.
    fn set_purging(&self, space: &SpaceId, stream: &StreamId, purging: bool) -> Result<(), StoreError>;

    /// Forgets a space of streams with all the node kept of it – its roster, streams, keys and state –, all or none.
    fn remove_stream_space(&mut self, space: &SpaceId) -> Result<(), StoreError>;

    /// Forgets a stream with what the node kept of it, all or none.
    fn remove_stream(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), StoreError>;

    fn put_stream_key(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
    ) -> Result<(), StoreError>;

    /// The keys of a stream the node holds, by generation.
    fn stream_keys(&self, space: &SpaceId, stream: &StreamId) -> Result<BTreeMap<u32, StreamKey>, StoreError>;

    fn add_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError>;

    /// Forgets that a stream's key was linked from `parent` – a person taken out of its audience.
    fn remove_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError>;

    /// The streams and persons a stream's key was linked from.
    fn parents(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Parent>, StoreError>;

    /// The streams linked from `parent`, in order.
    fn children(&self, space: &SpaceId, parent: &Parent) -> Result<Vec<StreamId>, StoreError>;

    fn put_stream_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        position: i64,
        canonical: &[u8],
    ) -> Result<(), StoreError>;

    /// The records of a stream the node received, in the relay's order.
    fn stream_records(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<(i64, Vec<u8>)>, StoreError>;

    /// The last of them.
    fn last_stream_record(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
        Ok(self.stream_records(space, stream)?.pop())
    }

    /// The events of a stream as they are stored: each the canonical encoding of an event or of a signed event
    /// (KPR 0013, 1).
    fn stream_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Vec<u8>>, StoreError>;

    /// The events of a stream: its log – of a signed event, its event.
    fn stream_log(&self, space: &SpaceId, stream: &StreamId) -> Result<Log, StoreError> {
        log_of(space, &self.stream_events(space, stream)?)
    }

    /// The signed events of a stream (KPR 0013, 1), verified when they arrived.
    fn signed_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Signed>, StoreError> {
        let mut found = Vec::new();
        for stored in self.stream_events(space, stream)?.iter().filter(|stored| signed::is_signed(stored)) {
            found.push(read_signed(stored).map_err(|error| StoreError::Event { space: space.clone(), error })?);
        }
        Ok(found)
    }

    /// Stores an event of a stream (its canonical encoding); whether it was new.
    fn add_stream_event(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &str,
        canonical: &[u8],
    ) -> Result<bool, StoreError>;

    /// Stores events written on this node and puts each at the end of its space's outbox, all or none; returns their
    /// places there. The default does one after the other: a backend that wraps another hands this on, and one without
    /// transactions leaves the first ones when a later one fails.
    fn add_new_events(&mut self, events: &[NewEvent]) -> Result<Vec<i64>, StoreError> {
        let mut places = Vec::with_capacity(events.len());
        for NewEvent { space, stream, hash, canonical, kind, payload } in events {
            self.add_stream_event(space, stream, hash, canonical)?;
            places.push(self.enqueue(space, stream, kind, payload)?);
        }
        Ok(places)
    }

    /// Whether the node knows this stream.
    fn has_stream(&self, space: &SpaceId, stream: &StreamId) -> Result<bool, StoreError>;

    /// Puts something written on this node at the end of a space's outbox; returns its place.
    fn enqueue(&self, space: &SpaceId, stream: &StreamId, kind: &str, payload: &[u8]) -> Result<i64, StoreError>;

    /// A space's outbox, in order.
    fn outbox(&self, space: &SpaceId) -> Result<Vec<Outgoing>, StoreError>;

    /// Keeps the record made for an entry of the outbox – none to make a new one at the next attempt.
    fn set_outgoing_record(&self, space: &SpaceId, seq: i64, record: Option<&[u8]>) -> Result<(), StoreError>;

    /// Takes an entry out of the outbox: sent, or refused for good.
    fn dequeue(&self, space: &SpaceId, seq: i64) -> Result<(), StoreError>;

    /// Makes what was kept so far outlast the program – called before the engine sends what cannot be done over without
    /// it. For a backend whose writes last by themselves there is nothing to do.
    fn persist(&mut self) -> Result<(), StoreError> {
        Ok(())
    }

    /// The device's store, where it can hold spaces among peers (KPR 0012, 16): SQLite's alone.
    #[cfg(feature = "peer")]
    fn device_store(&self) -> Option<&Store> {
        None
    }
}

fn read_signed(stored: &[u8]) -> Result<Signed, EventError> {
    Signed::read(stored).map_err(|error| match error {
        SignedError::Event(error) => error,
        other => EventError::Payload(other.to_string()),
    })
}

/// The log of a stream's stored events ([`StreamBackend::stream_events`]): an event as it is, a signed event's event.
pub fn log_of(space: &SpaceId, stored: &[Vec<u8>]) -> Result<Log, StoreError> {
    let mut log = Log::new();
    for stored in stored {
        let received = if signed::is_signed(stored) {
            read_signed(stored).and_then(|signed| log.receive(signed.event_canonical()))
        } else {
            log.receive(stored)
        };
        received.map_err(|error| StoreError::Event { space: space.clone(), error })?;
    }
    Ok(log)
}

/// The setting of a space under which [`Store`] keeps the state of a space of streams.
#[cfg(feature = "sqlite")]
const STATE: &str = "streams";

#[cfg(feature = "sqlite")]
impl StreamBackend for Store {
    fn space_state(&self, space: &SpaceId) -> Result<Option<String>, StoreError> {
        let state = super::Backend::setting(self, Some(space), STATE)?;
        state.map(|state| self.unseal_text("a space's state", &["state", space.as_str()], &state)).transpose()
    }
    fn set_space_state(&self, space: &SpaceId, state: &str) -> Result<(), StoreError> {
        let state = self.seal_text(&["state", space.as_str()], state)?;
        super::Backend::set_setting(self, Some(space), STATE, &state)
    }
    fn spaces_with_state(&self) -> Result<Vec<SpaceId>, StoreError> {
        let mut statement = self.connection.prepare("SELECT space FROM settings WHERE key = ?1 ORDER BY space")?;
        let rows = statement.query_map([STATE], |row| row.get::<_, String>(0))?;
        rows.map(|id| identity(id?)).collect()
    }
    fn roster_records(&self, space: &SpaceId) -> Result<Vec<RosterRecord>, StoreError> {
        Store::roster_records(self, space)
    }
    fn add_roster_record(&mut self, domain: Domain, record: &RosterRecord) -> Result<(), StoreError> {
        Store::add_roster_record(self, domain, record)
    }
    fn add_roster_records(
        &mut self,
        domain: Domain,
        space: &SpaceId,
        records: &[RosterRecord],
        due: bool,
    ) -> Result<(), StoreError> {
        Store::add_roster_records(self, domain, space, records, due)
    }
    fn stream_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        Store::stream_spaces(self)
    }
    fn add_stream(&self, space: &SpaceId, stream: &StreamId, inbox: bool) -> Result<bool, StoreError> {
        Store::add_stream(self, space, stream, inbox)
    }
    fn streams(&self, space: &SpaceId) -> Result<Vec<StreamState>, StoreError> {
        Store::streams(self, space)
    }
    fn set_position(&self, space: &SpaceId, stream: &StreamId, position: i64) -> Result<(), StoreError> {
        Store::set_position(self, space, stream, position)
    }
    fn set_due(&self, space: &SpaceId, stream: &StreamId, due: bool) -> Result<(), StoreError> {
        Store::set_due(self, space, stream, due)
    }
    fn set_purging(&self, space: &SpaceId, stream: &StreamId, purging: bool) -> Result<(), StoreError> {
        Store::set_purging(self, space, stream, purging)
    }
    fn remove_stream_space(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        Store::remove_stream_space(self, space)
    }
    fn remove_stream(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), StoreError> {
        Store::remove_stream(self, space, stream)
    }
    fn put_stream_key(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
    ) -> Result<(), StoreError> {
        Store::put_stream_key(self, space, stream, generation, key)
    }
    fn stream_keys(&self, space: &SpaceId, stream: &StreamId) -> Result<BTreeMap<u32, StreamKey>, StoreError> {
        Store::stream_keys(self, space, stream)
    }
    fn add_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError> {
        Store::add_parent(self, space, stream, parent)
    }
    fn remove_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError> {
        Store::remove_parent(self, space, stream, parent)
    }
    fn parents(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Parent>, StoreError> {
        Store::parents(self, space, stream)
    }
    fn children(&self, space: &SpaceId, parent: &Parent) -> Result<Vec<StreamId>, StoreError> {
        Store::children(self, space, parent)
    }
    fn put_stream_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        position: i64,
        canonical: &[u8],
    ) -> Result<(), StoreError> {
        Store::put_stream_record(self, space, stream, position, canonical)
    }
    fn stream_records(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<(i64, Vec<u8>)>, StoreError> {
        Store::stream_records(self, space, stream)
    }
    fn last_stream_record(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
        Store::last_stream_record(self, space, stream)
    }
    fn stream_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Vec<u8>>, StoreError> {
        Store::stream_events(self, space, stream)
    }
    fn add_stream_event(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &str,
        canonical: &[u8],
    ) -> Result<bool, StoreError> {
        Store::add_stream_event(self, space, stream, hash, canonical)
    }
    fn add_new_events(&mut self, events: &[NewEvent]) -> Result<Vec<i64>, StoreError> {
        // Dropped without a commit, a transaction leaves nothing.
        let transaction = self.connection.unchecked_transaction()?;
        let mut places = Vec::with_capacity(events.len());
        for NewEvent { space, stream, hash, canonical, kind, payload } in events {
            Store::add_stream_event(self, space, stream, hash, canonical)?;
            places.push(Store::enqueue(self, space, stream, kind, payload)?);
        }
        transaction.commit()?;
        Ok(places)
    }
    fn has_stream(&self, space: &SpaceId, stream: &StreamId) -> Result<bool, StoreError> {
        Store::has_stream(self, space, stream)
    }
    fn enqueue(&self, space: &SpaceId, stream: &StreamId, kind: &str, payload: &[u8]) -> Result<i64, StoreError> {
        Store::enqueue(self, space, stream, kind, payload)
    }
    fn outbox(&self, space: &SpaceId) -> Result<Vec<Outgoing>, StoreError> {
        Store::outbox(self, space)
    }
    fn set_outgoing_record(&self, space: &SpaceId, seq: i64, record: Option<&[u8]>) -> Result<(), StoreError> {
        Store::set_outgoing_record(self, space, seq, record)
    }
    fn dequeue(&self, space: &SpaceId, seq: i64) -> Result<(), StoreError> {
        Store::dequeue(self, space, seq)
    }
    fn persist(&mut self) -> Result<(), StoreError> {
        self.write_out()
    }
    #[cfg(feature = "peer")]
    fn device_store(&self) -> Option<&Store> {
        Some(self)
    }
}

#[cfg(feature = "sqlite")]
impl Store {
    /// The roster's records of a space, in order.
    pub fn roster_records(&self, space: &SpaceId) -> Result<Vec<RosterRecord>, StoreError> {
        let mut statement = self.connection.prepare("SELECT canonical FROM roster WHERE space = ?1 ORDER BY seq")?;
        let rows = statement.query_map([space.as_str()], |row| row.get::<_, Vec<u8>>(0))?;
        rows.map(|row| {
            from_root(&row?).map_err(|error| StoreError::Record { space: space.clone(), error: error.to_string() })
        })
        .collect()
    }

    /// The roster of a space, every record checked again.
    pub fn roster(&self, domain: Domain, space: &SpaceId) -> Result<Roster, StoreError> {
        Roster::from_records(domain, space.clone(), &self.roster_records(space)?)
            .map_err(|error| StoreError::Record { space: space.clone(), error: error.to_string() })
    }

    /// Applies a record to the roster and stores it – only if it is the next valid one.
    pub fn add_roster_record(&mut self, domain: Domain, record: &RosterRecord) -> Result<(), StoreError> {
        self.add_roster_records(domain, &record.space, std::slice::from_ref(record), false)
    }

    /// Applies records to a space's roster and stores them, all or none; with `due`, its streams are marked as due for a
    /// new generation in the same transaction ([`StreamBackend::add_roster_records`]).
    pub fn add_roster_records(
        &mut self,
        domain: Domain,
        space: &SpaceId,
        records: &[RosterRecord],
        due: bool,
    ) -> Result<(), StoreError> {
        if records.is_empty() && !due {
            return Ok(());
        }
        let mut roster = self.roster(domain, space)?;
        let transaction = self.connection.transaction()?;
        for record in records {
            roster
                .apply(record.clone())
                .map_err(|error| StoreError::Record { space: space.clone(), error: error.to_string() })?;
            let canonical = to_root(record).expect("a record has a canonical encoding");
            transaction.execute(
                "INSERT INTO roster (space, seq, canonical) VALUES (?1, ?2, ?3)",
                params![space.as_str(), record.seq as i64, canonical],
            )?;
        }
        if due {
            transaction.execute("UPDATE streams SET due = 1 WHERE space = ?1 AND inbox = 0", [space.as_str()])?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// The spaces of streams on this device.
    pub fn stream_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        let mut statement = self.connection.prepare("SELECT DISTINCT space FROM roster ORDER BY space")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        rows.map(|id| identity(id?)).collect()
    }

    /// Notes a stream the device can open; returns whether it was new.
    pub fn add_stream(&self, space: &SpaceId, stream: &StreamId, inbox: bool) -> Result<bool, StoreError> {
        let added = self.connection.execute(
            "INSERT INTO streams (space, stream, inbox) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
            params![space.as_str(), stream.as_str(), inbox],
        )?;
        Ok(added > 0)
    }

    pub fn streams(&self, space: &SpaceId) -> Result<Vec<StreamState>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT stream, position, due, inbox, purging FROM streams WHERE space = ?1 ORDER BY stream")?;
        let rows = statement.query_map([space.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, bool>(2)?,
                row.get::<_, bool>(3)?,
                row.get::<_, bool>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (stream, position, due, inbox, purging) = row?;
            Ok(StreamState { stream: identity(stream)?, position, due, inbox, purging })
        })
        .collect()
    }

    pub fn stream(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<StreamState>, StoreError> {
        Ok(self.streams(space)?.into_iter().find(|state| state.stream == *stream))
    }

    /// Every stream of a space this node keeps – but those waiting to be purged –, with a stamp of the events it holds: their number and the newest one's
    /// place in the store – another stamp, other events. A search index compares them to find what changed (KPR 0017).
    pub fn stream_stamps(&self, space: &SpaceId) -> Result<Vec<(StreamId, String)>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT s.stream, count(e.hash), coalesce(max(e.rowid), 0) FROM streams s
             LEFT JOIN stream_events e ON e.space = s.space AND e.stream = s.stream
             WHERE s.space = ?1 AND s.purging = 0 GROUP BY s.stream ORDER BY s.stream",
        )?;
        let rows = statement.query_map([space.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
        })?;
        rows.map(|row| {
            let (stream, count, newest) = row?;
            Ok((identity(stream)?, format!("{count}.{newest}")))
        })
        .collect()
    }

    pub fn set_position(&self, space: &SpaceId, stream: &StreamId, position: i64) -> Result<(), StoreError> {
        self.connection.execute(
            "UPDATE streams SET position = max(position, ?3) WHERE space = ?1 AND stream = ?2",
            params![space.as_str(), stream.as_str(), position],
        )?;
        Ok(())
    }

    pub fn set_due(&self, space: &SpaceId, stream: &StreamId, due: bool) -> Result<(), StoreError> {
        self.connection.execute(
            "UPDATE streams SET due = ?3 WHERE space = ?1 AND stream = ?2",
            params![space.as_str(), stream.as_str(), due],
        )?;
        Ok(())
    }

    pub fn set_purging(&self, space: &SpaceId, stream: &StreamId, purging: bool) -> Result<(), StoreError> {
        self.connection.execute(
            "UPDATE streams SET purging = ?3 WHERE space = ?1 AND stream = ?2",
            params![space.as_str(), stream.as_str(), purging],
        )?;
        Ok(())
    }

    /// Seals the secrets of every space, kept in the clear until now ([`Store::open_sealed`]): each is read before the
    /// first is written.
    pub(super) fn seal_streams(&self) -> Result<(), StoreError> {
        type Row = (i64, [String; 3], Vec<u8>);
        let tables = [
            ("settings", "value", "space, '', ''", "WHERE key = 'streams'"),
            ("stream_keys", "key", "space, stream, CAST(generation AS TEXT)", ""),
            ("stream_events", "canonical", "space, stream, hash", ""),
            ("stream_outbox", "payload", "space, stream, kind", ""),
        ];
        for (table, column, place, only) in tables {
            let mut statement = self
                .connection
                .prepare(&format!("SELECT rowid, {place}, CAST({column} AS BLOB) FROM {table} {only}"))?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, [row.get(1)?, row.get(2)?, row.get(3)?], row.get(4)?)))?
                .collect::<Result<Vec<Row>, _>>()?;
            let update = format!("UPDATE {table} SET {column} = ?2 WHERE rowid = ?1");
            for (id, [space, stream, which], value) in rows {
                if table == "settings" {
                    let value = String::from_utf8(value).map_err(|_| StoreError::Identity("a state".into()))?;
                    self.connection.execute(&update, params![id, self.seal_text(&["state", &space], &value)?])?;
                } else {
                    let kind = match table {
                        "stream_keys" => "key",
                        "stream_events" => "event",
                        _ => "outbox",
                    };
                    self.connection
                        .execute(&update, params![id, self.seal(&[kind, &space, &stream, &which], &value)?.as_ref()])?;
                }
            }
        }
        Ok(())
    }

    /// Forgets a space of streams with all the device kept of it – its roster, streams, keys and settings – when the
    /// device was removed from it, or leaves it.
    pub fn remove_stream_space(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        let transaction = self.connection.transaction()?;
        for table in [
            "roster",
            "streams",
            "stream_keys",
            "stream_parents",
            "stream_records",
            "stream_events",
            "stream_outbox",
            "settings",
        ] {
            transaction.execute(&format!("DELETE FROM {table} WHERE space = ?1"), params![space.as_str()])?;
        }
        for table in super::peers::TABLES {
            transaction.execute(&format!("DELETE FROM {table} WHERE space = ?1"), params![space.as_str()])?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Forgets a stream – purged, or no longer reachable – with what the device kept of it; what waits in the outbox for
    /// it stays.
    pub fn remove_stream(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), StoreError> {
        let transaction = self.connection.transaction()?;
        for table in ["streams", "stream_keys", "stream_parents", "stream_records", "stream_events"] {
            transaction.execute(
                &format!("DELETE FROM {table} WHERE space = ?1 AND stream = ?2"),
                params![space.as_str(), stream.as_str()],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn put_stream_key(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
    ) -> Result<(), StoreError> {
        let sealed = self.seal(&["key", space.as_str(), stream.as_str(), &generation.to_string()], &key.0)?;
        self.connection.execute(
            "INSERT INTO stream_keys (space, stream, generation, key) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![space.as_str(), stream.as_str(), generation, sealed.as_ref()],
        )?;
        Ok(())
    }

    /// The keys of a stream the device holds, by generation.
    pub fn stream_keys(&self, space: &SpaceId, stream: &StreamId) -> Result<BTreeMap<u32, StreamKey>, StoreError> {
        let mut statement =
            self.connection.prepare("SELECT generation, key FROM stream_keys WHERE space = ?1 AND stream = ?2")?;
        let rows = statement.query_map(params![space.as_str(), stream.as_str()], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|row| {
            let (generation, key) = row?;
            let parts = ["key", space.as_str(), stream.as_str(), &generation.to_string()];
            let key = self.unseal("a stream's key", &parts, key)?;
            let key: [u8; 32] = key.try_into().map_err(|_| StoreError::Identity("a stream key".into()))?;
            Ok((generation, StreamKey(key)))
        })
        .collect()
    }

    pub fn add_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError> {
        let (kind, parent) = match parent {
            Parent::Stream(id) => ("stream", id.to_string()),
            Parent::Person(id) => ("person", id.to_string()),
        };
        self.connection.execute(
            "INSERT INTO stream_parents (space, stream, kind, parent) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![space.as_str(), stream.as_str(), kind, parent],
        )?;
        Ok(())
    }

    pub fn remove_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError> {
        let (kind, parent) = match parent {
            Parent::Stream(id) => ("stream", id.to_string()),
            Parent::Person(id) => ("person", id.to_string()),
        };
        self.connection.execute(
            "DELETE FROM stream_parents WHERE space = ?1 AND stream = ?2 AND kind = ?3 AND parent = ?4",
            params![space.as_str(), stream.as_str(), kind, parent],
        )?;
        Ok(())
    }

    /// The streams and persons a stream's key was linked from – its audience, as far as this device has seen.
    pub fn parents(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Parent>, StoreError> {
        let mut statement =
            self.connection.prepare("SELECT kind, parent FROM stream_parents WHERE space = ?1 AND stream = ?2")?;
        let rows = statement.query_map(params![space.as_str(), stream.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (kind, parent) = row?;
            Ok(if kind == "stream" { Parent::Stream(identity(parent)?) } else { Parent::Person(identity(parent)?) })
        })
        .collect()
    }

    /// The streams linked from `parent`.
    pub fn children(&self, space: &SpaceId, parent: &Parent) -> Result<Vec<StreamId>, StoreError> {
        let (kind, parent) = match parent {
            Parent::Stream(id) => ("stream", id.to_string()),
            Parent::Person(id) => ("person", id.to_string()),
        };
        let mut statement = self.connection.prepare(
            "SELECT stream FROM stream_parents WHERE space = ?1 AND kind = ?2 AND parent = ?3 ORDER BY stream",
        )?;
        let rows = statement.query_map(params![space.as_str(), kind, parent], |row| row.get::<_, String>(0))?;
        rows.map(|row| identity(row?)).collect()
    }

    pub fn put_stream_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        position: i64,
        canonical: &[u8],
    ) -> Result<(), StoreError> {
        self.connection.execute(
            "INSERT INTO stream_records (space, stream, position, canonical) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![space.as_str(), stream.as_str(), position, canonical],
        )?;
        Ok(())
    }

    /// The records of a stream the device received, in the relay's order.
    pub fn stream_records(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<(i64, Vec<u8>)>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT position, canonical FROM stream_records WHERE space = ?1 AND stream = ?2 ORDER BY position",
        )?;
        let rows =
            statement.query_map(params![space.as_str(), stream.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.map(|row| row.map_err(StoreError::from)).collect()
    }

    /// The last of them.
    pub fn last_stream_record(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT position, canonical FROM stream_records WHERE space = ?1 AND stream = ?2 ORDER BY position DESC LIMIT 1",
        )?;
        let mut rows =
            statement.query_map(params![space.as_str(), stream.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.next().transpose()?)
    }

    /// The events of a stream as they are stored: an event's or a signed event's canonical encoding each.
    pub fn stream_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut statement =
            self.connection.prepare("SELECT hash, canonical FROM stream_events WHERE space = ?1 AND stream = ?2")?;
        let rows = statement.query_map(params![space.as_str(), stream.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|row| {
            let (hash, kept) = row?;
            self.unseal("an event", &["event", space.as_str(), stream.as_str(), &hash], kept)
        })
        .collect()
    }

    /// The events of a stream: its log – of a signed event, its event.
    pub fn stream_log(&self, space: &SpaceId, stream: &StreamId) -> Result<Log, StoreError> {
        log_of(space, &self.stream_events(space, stream)?)
    }

    /// Stores an event of a stream (its canonical encoding); whether it was new.
    pub fn add_stream_event(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &str,
        canonical: &[u8],
    ) -> Result<bool, StoreError> {
        let sealed = self.seal(&["event", space.as_str(), stream.as_str(), hash], canonical)?;
        let added = self.connection.execute(
            "INSERT INTO stream_events (space, stream, hash, canonical) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![space.as_str(), stream.as_str(), hash, sealed.as_ref()],
        )?;
        Ok(added > 0)
    }

    /// Whether the device knows this stream.
    pub fn has_stream(&self, space: &SpaceId, stream: &StreamId) -> Result<bool, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT 1 FROM streams WHERE space = ?1 AND stream = ?2",
                params![space.as_str(), stream.as_str()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn enqueue(&self, space: &SpaceId, stream: &StreamId, kind: &str, payload: &[u8]) -> Result<i64, StoreError> {
        let sealed = self.seal(&["outbox", space.as_str(), stream.as_str(), kind], payload)?;
        self.connection.execute(
            "INSERT INTO stream_outbox (space, stream, kind, payload) VALUES (?1, ?2, ?3, ?4)",
            params![space.as_str(), stream.as_str(), kind, sealed.as_ref()],
        )?;
        Ok(self.connection.last_insert_rowid())
    }

    /// A space's outbox, in order.
    pub fn outbox(&self, space: &SpaceId) -> Result<Vec<Outgoing>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT seq, stream, kind, payload, record FROM stream_outbox WHERE space = ?1 ORDER BY seq")?;
        let rows = statement.query_map([space.as_str()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (seq, stream, kind, payload, record) = row?;
            let payload = self.unseal("the outbox", &["outbox", space.as_str(), &stream, &kind], payload)?;
            Ok(Outgoing { seq, stream: identity(stream)?, kind, payload, record })
        })
        .collect()
    }

    pub fn set_outgoing_record(&self, space: &SpaceId, seq: i64, record: Option<&[u8]>) -> Result<(), StoreError> {
        self.connection.execute(
            "UPDATE stream_outbox SET record = ?3 WHERE space = ?1 AND seq = ?2",
            params![space.as_str(), seq, record],
        )?;
        Ok(())
    }

    pub fn dequeue(&self, space: &SpaceId, seq: i64) -> Result<(), StoreError> {
        self.connection
            .execute("DELETE FROM stream_outbox WHERE space = ?1 AND seq = ?2", params![space.as_str(), seq])?;
        Ok(())
    }
}
