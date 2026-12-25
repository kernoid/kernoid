// SPDX-License-Identifier: AGPL-3.0-or-later
//! A server as one more node of spaces of streams (KPR 0012, 15): what a device keeps of its spaces in SQLite
//! (`kernoid_spaces::store::Store`), [`Node`] keeps in the server's database – PostgreSQL or, with the feature `sqlite`,
//! SQLite (KPR 0025, 3) –, so that a server – a program built on kernoid, its
//! identity built in – follows a space like a device does, holds every key it was given, writes when due and answers
//! for the people it acts for. The engine is kernoid-spaces' own: `Streams::open(domain, device, Node::new(…))`
//! – with `.as_server()`, which marks the node's devices as a server's in the roster (KPR 0012, 6).
//! The feature `node` of kernoid-relay: the relay is where spaces meet, a node is one of their members.
//!
//! The engine is synchronous, as on devices: run it on a thread of its own (`tokio::task::spawn_blocking`) – [`Node`]
//! waits for the database there through the runtime's handle, and must never be called on one of the runtime's workers.
//!
//! Where the relay runs in the same process, [`InProcess`] is the way to it and [`OnlyInProcess`] who founds spaces there.
//!
//! What only the node may read – the state of a space, which holds the node's seed, the keys of streams and the events
//! read from them – is sealed under the node's key ([`kernoid_crypt::seal::seal`]), bound to its node, space,
//! stream and kind, so that a value cannot be moved elsewhere – as is what waits in its outbox, which
//! holds events and keys in the clear until they are sent. The key is the program's: a secret of its own, like
//! kernoid's main key – losing it loses what the node read, which the relay still holds for it.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use kernoid_base::{SpaceId, from_root, to_root};
use kernoid_crypt::seal::{self, Key};
use kernoid_crypt::{
    Domain,
    stream::{RosterRecord, StreamId, StreamKey},
};
use kernoid_db::op::{above, below, is};
use kernoid_db::{Changes, Db, Find, Isolation, Object, One, Retry, Value, transaction};
use kernoid_spaces::store::StoreError;
use kernoid_spaces::store::streams::{NewEvent, Outgoing, Parent, StreamBackend, StreamState, identity};
use tokio::runtime::Handle;

pub use kernoid_db;

mod local;
mod tables;

pub use local::{InProcess, OnlyInProcess};
use tables::{OF_A_STREAM, of};
pub use tables::{migrate, part};

/// A node's spaces of streams in the server's database (`node_*`, [`part`]).
#[derive(Clone)]
pub struct Node {
    db: Db,
    node: String,
    key: Arc<Key>,
    runtime: Handle,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node").field("node", &self.node).finish_non_exhaustive()
    }
}

fn database(error: kernoid_db::Error) -> StoreError {
    StoreError::Backend(format!("database: {error}"))
}

/// Why records were not added to a roster.
enum Adding {
    Database(kernoid_db::Error),
    /// One of this number is there.
    There(u64),
}

impl From<kernoid_db::Error> for Adding {
    fn from(error: kernoid_db::Error) -> Self {
        Adding::Database(error)
    }
}

impl Retry for Adding {
    fn is_again(&self) -> bool {
        matches!(self, Adding::Database(error) if error.is_again())
    }
}

fn parent_parts(parent: &Parent) -> (&'static str, String) {
    match parent {
        Parent::Stream(id) => ("stream", id.to_string()),
        Parent::Person(id) => ("person", id.to_string()),
    }
}

impl Node {
    /// The node named `node` (1 to 128 characters) in a database – a sqlx pool of PostgreSQL or SQLite, or a [`Db`] –, its
    /// secrets sealed under `key`; `runtime` runs the queries the engine waits for.
    pub fn new(db: impl Into<Db>, node: &str, key: Key, runtime: Handle) -> Result<Self, StoreError> {
        if node.is_empty() || node.chars().count() > 128 {
            return Err(StoreError::Backend("a node's name has 1 to 128 characters".into()));
        }
        Ok(Node { db: db.into(), node: node.to_owned(), key: Arc::new(key), runtime })
    }

    /// The node's name.
    pub fn name(&self) -> &str {
        &self.node
    }

    fn wait<T>(&self, query: impl Future<Output = Result<T, kernoid_db::Error>>) -> Result<T, StoreError> {
        self.runtime.block_on(query).map_err(database)
    }

    /// The object of a space with the rest of its key.
    fn at(&self, name: &str, space: &SpaceId, rest: impl IntoIterator<Item = Value>) -> One {
        let key = [Value::from(&self.node), space.as_str().into()];
        of(name).at(key.into_iter().chain(rest))
    }

    /// Everything of a space in a collection, by its key.
    fn all(&self, name: &str, space: &SpaceId) -> Find {
        of(name).all().when(is("node", &self.node)).when(is("space", space.as_str()))
    }

    fn of_stream(&self, name: &str, space: &SpaceId, stream: &StreamId) -> Find {
        self.all(name, space).when(is("stream", stream.as_str()))
    }

    /// A new object of a stream.
    fn object(&self, space: &SpaceId, stream: &StreamId) -> Object {
        Object::new().set("node", &self.node).set("space", space.as_str()).set("stream", stream.as_str())
    }

    fn change_stream(&self, space: &SpaceId, stream: &StreamId, changes: Changes) -> Result<(), StoreError> {
        self.wait(self.db.change(self.at("node_streams", space, [stream.as_str().into()]), changes))?;
        Ok(())
    }

    /// Removes everything the finds name, or nothing.
    fn remove(&self, finds: &[Find]) -> Result<(), StoreError> {
        self.wait(async {
            transaction!(self.db, Isolation::Locked, |tx| {
                for find in finds {
                    tx.remove_all(find.clone()).await?;
                }
                Ok(())
            })
        })
    }

    fn context(&self, kind: &str, parts: &[&str]) -> Vec<u8> {
        let mut context = format!("kernoid-node\u{0}{kind}\u{0}{}", self.node);
        for part in parts {
            context.push('\u{0}');
            context.push_str(part);
        }
        context.into_bytes()
    }

    fn seal(&self, kind: &str, parts: &[&str], value: &[u8]) -> Result<Vec<u8>, StoreError> {
        seal::seal(&self.key, &self.context(kind, parts), value)
            .map_err(|error| StoreError::Backend(format!("sealing: {error}")))
    }

    fn open(&self, kind: &str, parts: &[&str], sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
        seal::open(&self.key, &self.context(kind, parts), sealed).map(|value| value.to_vec()).map_err(|_| {
            StoreError::Backend(format!("a sealed {kind} of node {} does not open with its key", self.node))
        })
    }
}

impl StreamBackend for Node {
    fn space_state(&self, space: &SpaceId) -> Result<Option<String>, StoreError> {
        let Some(row) = self.wait(self.db.get(self.at("node_spaces", space, [])))? else { return Ok(None) };
        let sealed: Vec<u8> = row.get("state").map_err(database)?;
        let state = self.open("state", &[space.as_str()], &sealed)?;
        String::from_utf8(state).map(Some).map_err(|_| StoreError::Identity("a state".into()))
    }

    fn set_space_state(&self, space: &SpaceId, state: &str) -> Result<(), StoreError> {
        let sealed = self.seal("state", &[space.as_str()], state.as_bytes())?;
        let object = Object::new().set("node", &self.node).set("space", space.as_str()).set("state", sealed);
        self.wait(self.db.put(of("node_spaces"), object))?;
        Ok(())
    }

    fn spaces_with_state(&self) -> Result<Vec<SpaceId>, StoreError> {
        let rows = self.wait(self.db.find(of("node_spaces").all().when(is("node", &self.node)).read(&["space"])))?;
        rows.iter().map(|row| identity(row.get("space").map_err(database)?)).collect()
    }

    fn roster_records(&self, space: &SpaceId) -> Result<Vec<RosterRecord>, StoreError> {
        let rows = self.wait(self.db.find(self.all("node_roster", space)))?;
        rows.iter()
            .map(|row| {
                from_root(&row.get::<Vec<u8>>("canonical").map_err(database)?)
                    .map_err(|error| StoreError::Record { space: space.clone(), error: error.to_string() })
            })
            .collect()
    }

    fn add_roster_record(&mut self, domain: Domain, record: &RosterRecord) -> Result<(), StoreError> {
        self.add_roster_records(domain, &record.space, std::slice::from_ref(record), false)
    }

    fn add_roster_records(
        &mut self,
        domain: Domain,
        space: &SpaceId,
        records: &[RosterRecord],
        due: bool,
    ) -> Result<(), StoreError> {
        let mut roster = self.roster(domain, space)?;
        let refused = |error: String| StoreError::Record { space: space.clone(), error };
        let mut objects = Vec::new();
        for record in records {
            roster.apply(record.clone()).map_err(|error| refused(error.to_string()))?;
            let object = Object::new()
                .set("node", &self.node)
                .set("space", space.as_str())
                .set("seq", record.seq as i64)
                .set("canonical", to_root(record).expect("a record has a canonical encoding"));
            objects.push((record.seq, object));
        }
        let added = self.runtime.block_on(async {
            transaction!(self.db, Isolation::Locked, |tx| {
                for (seq, object) in &objects {
                    // Two writers of the same record: the second is refused, as the roster would refuse it.
                    if !tx.insert(of("node_roster"), object.clone()).await? {
                        return Err(Adding::There(*seq));
                    }
                }
                if due {
                    let streams = self.all("node_streams", space).when(is("inbox", false));
                    tx.change_all(streams, Changes::new().set("due", true)).await?;
                }
                Ok(())
            })
        });
        added.map_err(|error| match error {
            Adding::Database(error) => database(error),
            Adding::There(seq) => refused(format!("record {seq} is there already")),
        })
    }

    fn stream_spaces(&self) -> Result<Vec<SpaceId>, StoreError> {
        // From one space to the next along the key, without reading the records between.
        let rows = self.wait(async {
            let mut found: Vec<String> = Vec::new();
            loop {
                let mut next = of("node_roster").all().when(is("node", &self.node)).read(&["space"]);
                if let Some(last) = found.last() {
                    next = next.when(above("space", last));
                }
                let Some(row) = self.db.first(next).await? else { return Ok(found) };
                found.push(row.get("space")?);
            }
        })?;
        rows.into_iter().map(identity).collect()
    }

    fn add_stream(&self, space: &SpaceId, stream: &StreamId, inbox: bool) -> Result<bool, StoreError> {
        self.wait(self.db.insert(of("node_streams"), self.object(space, stream).set("inbox", inbox)))
    }

    fn streams(&self, space: &SpaceId) -> Result<Vec<StreamState>, StoreError> {
        let rows = self.wait(self.db.find(self.all("node_streams", space)))?;
        rows.iter()
            .map(|row| {
                Ok(StreamState {
                    stream: identity(row.get("stream").map_err(database)?)?,
                    position: row.get("position").map_err(database)?,
                    due: row.get("due").map_err(database)?,
                    inbox: row.get("inbox").map_err(database)?,
                    purging: row.get("purging").map_err(database)?,
                })
            })
            .collect()
    }

    fn set_position(&self, space: &SpaceId, stream: &StreamId, position: i64) -> Result<(), StoreError> {
        // Forward only, whoever comes last.
        let behind = self.at("node_streams", space, [stream.as_str().into()]).when(below("position", position));
        self.wait(self.db.change(behind, Changes::new().set("position", position)))?;
        Ok(())
    }

    fn set_due(&self, space: &SpaceId, stream: &StreamId, due: bool) -> Result<(), StoreError> {
        self.change_stream(space, stream, Changes::new().set("due", due))
    }

    fn set_purging(&self, space: &SpaceId, stream: &StreamId, purging: bool) -> Result<(), StoreError> {
        self.change_stream(space, stream, Changes::new().set("purging", purging))
    }

    fn remove_stream_space(&mut self, space: &SpaceId) -> Result<(), StoreError> {
        let names = ["node_roster", "node_outbox", "node_spaces"];
        self.remove(&OF_A_STREAM.iter().chain(&names).map(|name| self.all(name, space)).collect::<Vec<_>>())
    }

    fn remove_stream(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), StoreError> {
        self.remove(&OF_A_STREAM.map(|name| self.of_stream(name, space, stream)))
    }

    fn put_stream_key(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
    ) -> Result<(), StoreError> {
        let sealed = self.seal("key", &[space.as_str(), stream.as_str(), &generation.to_string()], &key.0)?;
        let object = self.object(space, stream).set("generation", generation).set("key", sealed);
        self.wait(self.db.insert(of("node_stream_keys"), object))?;
        Ok(())
    }

    fn stream_keys(&self, space: &SpaceId, stream: &StreamId) -> Result<BTreeMap<u32, StreamKey>, StoreError> {
        let rows = self.wait(self.db.find(self.of_stream("node_stream_keys", space, stream)))?;
        rows.iter()
            .map(|row| {
                let generation = u32::try_from(row.get::<i64>("generation").map_err(database)?)
                    .map_err(|_| StoreError::Identity("a generation".into()))?;
                let sealed: Vec<u8> = row.get("key").map_err(database)?;
                let key = self.open("key", &[space.as_str(), stream.as_str(), &generation.to_string()], &sealed)?;
                let key: [u8; 32] = key.try_into().map_err(|_| StoreError::Identity("a stream key".into()))?;
                Ok((generation, StreamKey(key)))
            })
            .collect()
    }

    fn add_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError> {
        let (kind, parent) = parent_parts(parent);
        let object = self.object(space, stream).set("kind", kind).set("parent", parent);
        self.wait(self.db.insert(of("node_stream_parents"), object))?;
        Ok(())
    }

    fn remove_parent(&self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<(), StoreError> {
        let (kind, parent) = parent_parts(parent);
        let rest = [stream.as_str().into(), kind.into(), parent.into()];
        self.wait(self.db.remove(self.at("node_stream_parents", space, rest)))?;
        Ok(())
    }

    fn parents(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Parent>, StoreError> {
        let rows = self.wait(self.db.find(self.of_stream("node_stream_parents", space, stream)))?;
        rows.iter()
            .map(|row| {
                let parent: String = row.get("parent").map_err(database)?;
                Ok(match row.get::<String>("kind").map_err(database)?.as_str() {
                    "stream" => Parent::Stream(identity(parent)?),
                    _ => Parent::Person(identity(parent)?),
                })
            })
            .collect()
    }

    fn children(&self, space: &SpaceId, parent: &Parent) -> Result<Vec<StreamId>, StoreError> {
        let (kind, parent) = parent_parts(parent);
        // In the index's order, whose last part is the key: by stream.
        let children = of("node_stream_parents")
            .by("children")
            .when(is("node", &self.node))
            .when(is("space", space.as_str()))
            .when(is("kind", kind))
            .when(is("parent", parent));
        let rows = self.wait(self.db.find(children.read(&["stream"])))?;
        rows.iter().map(|row| identity(row.get("stream").map_err(database)?)).collect()
    }

    fn put_stream_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        position: i64,
        canonical: &[u8],
    ) -> Result<(), StoreError> {
        let object = self.object(space, stream).set("position", position).set("canonical", canonical);
        self.wait(self.db.insert(of("node_stream_records"), object))?;
        Ok(())
    }

    fn stream_records(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<(i64, Vec<u8>)>, StoreError> {
        let rows = self.wait(self.db.find(self.of_stream("node_stream_records", space, stream)))?;
        rows.iter()
            .map(|row| Ok((row.get("position")?, row.get("canonical")?)))
            .collect::<Result<_, _>>()
            .map_err(database)
    }

    fn last_stream_record(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
        let last = self.of_stream("node_stream_records", space, stream).backwards();
        let row = self.wait(self.db.first(last))?;
        row.map(|row| Ok((row.get("position")?, row.get("canonical")?))).transpose().map_err(database)
    }

    fn stream_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Vec<u8>>, StoreError> {
        let rows = self.wait(self.db.find(self.of_stream("node_stream_events", space, stream)))?;
        rows.iter()
            .map(|row| {
                let hash: String = row.get("hash").map_err(database)?;
                let sealed: Vec<u8> = row.get("canonical").map_err(database)?;
                self.open("event", &[space.as_str(), stream.as_str(), &hash], &sealed)
            })
            .collect()
    }

    fn add_stream_event(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &str,
        canonical: &[u8],
    ) -> Result<bool, StoreError> {
        let sealed = self.seal("event", &[space.as_str(), stream.as_str(), hash], canonical)?;
        let object = self.object(space, stream).set("hash", hash).set("canonical", sealed);
        self.wait(self.db.insert(of("node_stream_events"), object))
    }

    fn add_new_events(&mut self, events: &[NewEvent]) -> Result<Vec<i64>, StoreError> {
        let node = &*self;
        self.wait(async {
            transaction!(node.db, Isolation::Locked, |tx| {
                let now = tx.now().await?.as_microsecond();
                let mut places = Vec::with_capacity(events.len());
                for NewEvent { space, stream, hash, canonical, kind, payload } in events {
                    let context = [space.as_str(), stream.as_str(), hash.as_str()];
                    let sealed = node.seal("event", &context, canonical).map_err(kernoid_db::Error::database)?;
                    let object = node.object(space, stream).set("hash", hash).set("canonical", sealed);
                    tx.insert(of("node_stream_events"), object).await?;
                    // The place as in `enqueue`; this transaction sees the entries it made.
                    let last = tx.first(node.all("node_outbox", space).backwards().read(&["seq"])).await?;
                    let last = last.map(|row| row.get::<i64>("seq")).transpose()?;
                    let seq = now.max(last.map_or(0, |last| last + 1));
                    let context = [space.as_str(), &seq.to_string()];
                    let sealed = node.seal("outbox", &context, payload).map_err(kernoid_db::Error::database)?;
                    let object = node.object(space, stream).set("seq", seq).set("kind", *kind).set("payload", sealed);
                    if !tx.insert(of("node_outbox"), object).await? {
                        return Err(kernoid_db::Error::Again); // another writer took the place meanwhile
                    }
                    places.push(seq);
                }
                Ok(places)
            })
        })
    }

    fn has_stream(&self, space: &SpaceId, stream: &StreamId) -> Result<bool, StoreError> {
        let stream = self.at("node_streams", space, [stream.as_str().into()]);
        Ok(self.wait(self.db.get(stream.read(&["stream"])))?.is_some())
    }

    fn enqueue(&self, space: &SpaceId, stream: &StreamId, kind: &str, payload: &[u8]) -> Result<i64, StoreError> {
        // The place is the moment in microseconds, and after everything that waits: so no place is given twice, also
        // not after its entry was sent. It is bound into the seal, so it is known first; if another writer took it
        // meanwhile, the next one is after that.
        loop {
            let (last, now) = self.wait(async {
                let last = self.db.first(self.all("node_outbox", space).backwards().read(&["seq"])).await?;
                Ok((last.map(|row| row.get::<i64>("seq")).transpose()?, self.db.now().await?))
            })?;
            let seq = now.as_microsecond().max(last.map_or(0, |last| last + 1));
            let sealed = self.seal("outbox", &[space.as_str(), &seq.to_string()], payload)?;
            let object = self.object(space, stream).set("seq", seq).set("kind", kind).set("payload", sealed);
            if self.wait(self.db.insert(of("node_outbox"), object))? {
                return Ok(seq);
            }
        }
    }

    fn outbox(&self, space: &SpaceId) -> Result<Vec<Outgoing>, StoreError> {
        let rows = self.wait(self.db.find(self.all("node_outbox", space)))?;
        rows.iter()
            .map(|row| {
                let seq: i64 = row.get("seq").map_err(database)?;
                let sealed: Vec<u8> = row.get("payload").map_err(database)?;
                Ok(Outgoing {
                    seq,
                    stream: identity(row.get("stream").map_err(database)?)?,
                    kind: row.get("kind").map_err(database)?,
                    payload: self.open("outbox", &[space.as_str(), &seq.to_string()], &sealed)?,
                    record: row.get("record").map_err(database)?,
                })
            })
            .collect()
    }

    fn set_outgoing_record(&self, space: &SpaceId, seq: i64, record: Option<&[u8]>) -> Result<(), StoreError> {
        let changes = Changes::new().set("record", record.map(<[u8]>::to_vec));
        self.wait(self.db.change(self.at("node_outbox", space, [seq.into()]), changes))?;
        Ok(())
    }

    fn dequeue(&self, space: &SpaceId, seq: i64) -> Result<(), StoreError> {
        self.wait(self.db.remove(self.at("node_outbox", space, [seq.into()])))?;
        Ok(())
    }
}
