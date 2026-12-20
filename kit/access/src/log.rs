// SPDX-License-Identifier: MIT
//! Tuples from a space's log (KPR 0016, 8.2): changes as events of kind `kernoid_access`, each taking effect at its
//! position – the event's place in the log's order (its timestamp, then its identity) or, where a program wants
//! revocations nobody can backdate, the relay's order of records. A change whose actor did not have `granted by` at its
//! position is not taken and is listed as a conflict. An event that arrives late takes its place: the state goes
//! back to before it and every later change is checked again – every device with the same events has the same state.
//!
//! The event's members: `op` (`add` or `remove`), `tuple` (`{"object": "doc:1", "relation": "viewer", "subject":
//! "user:a", "from": …, "until": …}`) and `actor` (a subject, or `system`).

use std::collections::BTreeMap;

use kernoid_base::Sha256Hash;
use kernoid_base::log::{Event, Log};
use kernoid_crypt::{Domain, pq::HybridVerifyingKey, signed::Signed};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Access, GrantError,
    model::{Actor, At, Change, LogPosition, Op, Position, Tuple},
    store::Memory,
    time::Timestamp,
};

/// The kind of the events of tuple changes.
pub const KIND: &str = "kernoid_access";

/// A tuple change as an event says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogChange {
    /// Add or remove.
    pub op: Op,
    /// The tuple.
    pub tuple: Tuple,
    /// In whose name.
    pub actor: Actor,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    kind: String,
    op: Op,
    tuple: Tuple,
    actor: Actor,
}

/// Why an event of kind `kernoid_access` cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogError {
    /// Its members are not those of a tuple change.
    #[error("not a tuple change: {0}")]
    Members(String),
    /// Its timestamp is not a time.
    #[error("the event's time is not a timestamp")]
    Time,
    /// A signed event that does not verify.
    #[error("the signed event does not verify: {0}")]
    Signature(String),
}

impl LogChange {
    /// The payload of an event of this change, for `kernoid_base::log::Event::new` or `Log::append`.
    pub fn payload(&self) -> Value {
        let payload = Payload { kind: KIND.into(), op: self.op, tuple: self.tuple.clone(), actor: self.actor.clone() };
        serde_json::to_value(payload).expect("a change is JSON")
    }
}

impl From<&Change> for LogChange {
    fn from(change: &Change) -> Self {
        LogChange { op: change.op, tuple: change.tuple.clone(), actor: change.actor.clone() }
    }
}

/// The change an event says, if it is of kind `kernoid_access`.
pub fn read(event: &Event) -> Option<Result<LogChange, LogError>> {
    if event.kind != KIND {
        return None;
    }
    Some(
        event
            .payload::<Payload>()
            .map(|p| LogChange { op: p.op, tuple: p.tuple, actor: p.actor })
            .map_err(|e| LogError::Members(e.to_string())),
    )
}

/// The position of an event in its log's order.
pub fn position(event: &Event) -> Position {
    let canonical = event.to_canonical().expect("an event read has a canonical encoding");
    Position::Log(LogPosition { time: event.time.clone(), event: Sha256Hash::of(&canonical) })
}

fn time(event: &Event) -> Result<Timestamp, LogError> {
    i64::try_from(event.time.wall_ms).ok().and_then(Timestamp::from_millis).ok_or(LogError::Time)
}

/// A change refused at its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// Where.
    pub position: Position,
    /// What.
    pub change: LogChange,
    /// Why.
    pub error: GrantError,
}

#[derive(Debug, Clone)]
struct Entry {
    change: LogChange,
    time: Timestamp,
    signed: Option<String>,
    refused: Option<GrantError>,
}

/// The state of a log's tuples, replayed change by change (KPR 0016, 8.2).
#[derive(Debug, Clone)]
pub struct Replay<'a> {
    access: Access<'a>,
    memory: Memory,
    entries: BTreeMap<Position, Entry>,
}

impl<'a> Replay<'a> {
    /// No changes yet.
    pub fn new(access: Access<'a>) -> Self {
        Replay { access, memory: Memory::new(), entries: BTreeMap::new() }
    }

    /// Every change of a log, in its order.
    pub fn of_log(access: Access<'a>, log: &Log) -> Result<Self, LogError> {
        let mut replay = Replay::new(access);
        for (_, event) in log.ordered() {
            replay.receive(event)?;
        }
        Ok(replay)
    }

    /// Takes in an event at its log position; other kinds are passed over. `Ok(Some(Err))` is a conflict.
    pub fn receive(&mut self, event: &Event) -> Result<Option<Result<(), GrantError>>, LogError> {
        let Some(change) = read(event) else { return Ok(None) };
        Ok(Some(self.receive_at(position(event), time(event)?, change?, None)))
    }

    /// Takes in a signed event (KPR 0013) after verifying it with its signer's key; the tuple keeps the signed form,
    /// so that proofs carry it.
    pub fn receive_signed(
        &mut self,
        signed: &Signed,
        domain: Domain,
        key: &HybridVerifyingKey,
    ) -> Result<Option<Result<(), GrantError>>, LogError> {
        let event = signed.verify(domain, key).map_err(|e| LogError::Signature(e.to_string()))?;
        let Some(change) = read(event) else { return Ok(None) };
        let json = String::from_utf8(signed.to_canonical()).expect("canonical JSON is UTF-8");
        Ok(Some(self.receive_at(position(event), time(event)?, change?, Some(json))))
    }

    /// Takes in a change at a position of the caller's choice – the relay's place of the record, say – with the time
    /// it was written. A position already taken in is passed over.
    pub fn receive_at(
        &mut self,
        position: Position,
        time: Timestamp,
        change: LogChange,
        signed: Option<String>,
    ) -> Result<(), GrantError> {
        if let Some(entry) = self.entries.get(&position) {
            return entry.refused.clone().map_or(Ok(()), Err);
        }
        let late = self.entries.keys().next_back().is_some_and(|last| *last > position);
        self.entries.insert(position.clone(), Entry { change, time, signed, refused: None });
        if late {
            self.memory.rewind(&position);
            let later: Vec<Position> = self.entries.range(position.clone()..).map(|(p, _)| p.clone()).collect();
            for p in later {
                self.apply(&p);
            }
        } else {
            self.apply(&position);
        }
        self.entries[&position].refused.clone().map_or(Ok(()), Err)
    }

    fn apply(&mut self, position: &Position) {
        let entry = self.entries[position].clone();
        let change = Change {
            op: entry.change.op,
            tuple: entry.change.tuple.clone(),
            actor: entry.change.actor.clone(),
            accept_unchecked: false,
        };
        let at = At::as_of(entry.time, position.clone());
        let refused = self.access.admit(&self.memory, &change, &at).err();
        if refused.is_none() {
            match change.op {
                Op::Add => {
                    self.memory.add(change.tuple, change.actor, Some(position.clone()), entry.signed);
                }
                Op::Remove => {
                    self.memory.remove(&change.tuple, position.clone());
                }
            }
        }
        self.entries.get_mut(position).expect("taken in").refused = refused;
    }

    /// The tuples, with their history: questions at a position see the state there.
    pub fn tuples(&self) -> &Memory {
        &self.memory
    }

    /// The changes refused, in log order.
    pub fn conflicts(&self) -> Vec<Conflict> {
        self.entries
            .iter()
            .filter_map(|(position, entry)| {
                entry.refused.clone().map(|error| Conflict {
                    position: position.clone(),
                    change: entry.change.clone(),
                    error,
                })
            })
            .collect()
    }

    /// The last position taken in.
    pub fn last(&self) -> Option<&Position> {
        self.entries.keys().next_back()
    }
}
