// SPDX-License-Identifier: MIT
//! The outbox: what waits to be sent, and sending it (KPR 0012, 11).

use kernoid_base::log::Event;
use kernoid_base::{Bytes, Sha256Hash, SpaceId, from_root, to_root};
use kernoid_crypt::signed;
use kernoid_crypt::signed::Signed;
use kernoid_crypt::stream::{PersonId, StreamId, StreamKey, StreamRecord, Token};
use serde::{Deserialize, Serialize};

use super::Streams;
use super::client::{Client, Tokens, refused_status, stream_tokens, transient};
use super::sync::StreamsReport;
use crate::store::streams::{Outgoing, Parent, StreamBackend};
use crate::{SyncError, state_error};

/// An entry of the outbox the relay refused for good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub stream: StreamId,
    /// `stream`, `event`, `link`, `original` or `purge`.
    pub kind: String,
    /// Why.
    pub reason: String,
}

/// What waits in the outbox, in the clear: sealed, chained and given a generation only when it is sent.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Pending {
    /// A stream to register with the tokens of its generation 0.
    Stream,
    /// An event: its canonical encoding.
    Event { event: Bytes },
    /// The stream's newest key linked below a stream or sealed to a person.
    Link {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        above: Option<StreamId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        person: Option<PersonId>,
    },
    /// Parts of an original, sealed when they were kept and held in the store of originals.
    Original { parts: Vec<String> },
    /// A stream to remove at the relay: kept here, hidden, until that is done, so that it goes with the stream's newest
    /// key then. Up to 0.9 the stream was forgotten at once and the entry carried the key of that moment.
    Purge {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<Bytes>,
    },
}

impl Pending {
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Pending::Stream => "stream",
            Pending::Event { .. } => "event",
            Pending::Link { .. } => "link",
            Pending::Original { .. } => "original",
            Pending::Purge { .. } => "purge",
        }
    }

    pub(super) fn link(parent: &Parent) -> Self {
        match parent {
            Parent::Stream(above) => Pending::Link { above: Some(above.clone()), person: None },
            Parent::Person(person) => Pending::Link { above: None, person: Some(person.clone()) },
        }
    }
}

impl<B: StreamBackend> Streams<B> {
    /// How many entries of a space's outbox wait for the relay.
    pub fn queued(&self, space: &SpaceId) -> Result<usize, SyncError> {
        Ok(self.store.outbox(space)?.len())
    }

    pub(super) fn queue(&self, space: &SpaceId, stream: &StreamId, pending: &Pending) -> Result<i64, SyncError> {
        let payload = serde_json::to_vec(pending).expect("JSON");
        Ok(self.store.enqueue(space, stream, pending.kind(), &payload)?)
    }

    /// Sends the outbox of a space kept at a relay – unless it is being sent already. What could not be sent waits; the
    /// error of an entry of `seqs` that was refused for good is returned.
    pub(super) fn send_now(&mut self, space: &SpaceId, seqs: &[i64]) -> Result<(), SyncError> {
        let state = self.state(space)?;
        #[cfg(feature = "peer")]
        if state.among.is_some() {
            return self.flush_to_peers(space);
        }
        if self.flushing || state.relay.is_none() {
            return Ok(());
        }
        let mut report = StreamsReport::default();
        let mut refused = None;
        match self.flush_with(space, &mut report, |seq| seqs.contains(&seq), &mut refused) {
            Err(error) if transient(&error) => {}
            result => result?,
        }
        match refused {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Sends what waits in the outbox of a space, in order, and stops at the first entry that cannot be sent now.
    pub(super) fn flush(&mut self, space: &SpaceId, report: &mut StreamsReport) -> Result<(), SyncError> {
        self.flush_with(space, report, |_| false, &mut None)
    }

    fn flush_with(
        &mut self,
        space: &SpaceId,
        report: &mut StreamsReport,
        watched: impl Fn(i64) -> bool,
        refused: &mut Option<SyncError>,
    ) -> Result<(), SyncError> {
        let state = self.state(space)?;
        let Some(relay) = state.relay.clone() else { return Ok(()) };
        let keys = self.device_keys(&state)?;
        self.flushing = true;
        let result = (|| {
            for entry in self.store.outbox(space)? {
                let client = Client::new(&self.transport, &relay, self.domain, &keys);
                let mut outcome = self.send_outgoing(space, &client, &entry);
                // The stream moved on to a generation this device had not read of, or another device renewed it at
                // the same time: read, then once more – sealed anew, unless the relay had taken it before.
                if let Err(error) = &outcome
                    && matches!(refused_status(error), Some(403 | 409))
                {
                    match self.read_on(space) {
                        Err(error) if transient(&error) => return Ok(()),
                        result => result?,
                    };
                    let Some(mut entry) = self.store.outbox(space)?.into_iter().find(|o| o.seq == entry.seq) else {
                        continue;
                    };
                    outcome = if self.taken(space, &entry)? {
                        Ok(())
                    } else {
                        self.store.set_outgoing_record(space, entry.seq, None)?;
                        entry.record = None;
                        self.send_outgoing(space, &client, &entry)
                    };
                }
                match outcome {
                    Ok(()) => {
                        self.store.dequeue(space, entry.seq)?;
                        report.sent += 1;
                    }
                    Err(error) if transient(&error) => return Ok(()),
                    Err(error @ (SyncError::Store(_) | SyncError::Blob(_))) => return Err(error),
                    Err(error) => {
                        // A stream that stays at the relay is shown here again.
                        if entry.kind == "purge" {
                            self.store.set_purging(space, &entry.stream, false)?;
                        }
                        self.store.dequeue(space, entry.seq)?;
                        report.rejected.push(Rejected {
                            stream: entry.stream.clone(),
                            kind: entry.kind.clone(),
                            reason: error.to_string(),
                        });
                        if watched(entry.seq) && refused.is_none() {
                            *refused = Some(error);
                        }
                    }
                }
            }
            Ok(())
        })();
        self.flushing = false;
        report.queued = self.queued(space)?;
        result
    }

    /// Whether the record made for an entry is among those this node received back – the relay took it before.
    fn taken(&self, space: &SpaceId, entry: &Outgoing) -> Result<bool, SyncError> {
        let Some(record) = entry.record.as_deref().and_then(|bytes| from_root::<StreamRecord>(bytes).ok()) else {
            return Ok(false);
        };
        Ok(self
            .store
            .stream_records(space, &record.stream)?
            .iter()
            .any(|(_, canonical)| from_root::<StreamRecord>(canonical).is_ok_and(|kept| kept.id == record.id)))
    }

    /// The record kept for an entry if it is still of `generation`, or a new one – kept before it is sent, so that it
    /// goes again as it is after a break.
    pub(super) fn record_for(
        &self,
        space: &SpaceId,
        entry: Option<&Outgoing>,
        generation: u32,
        make: impl FnOnce() -> Result<StreamRecord, SyncError>,
    ) -> Result<StreamRecord, SyncError> {
        if let Some(record) = entry
            .and_then(|entry| entry.record.as_deref())
            .and_then(|bytes| from_root::<StreamRecord>(bytes).ok())
            .filter(|record| record.generation == generation)
        {
            return Ok(record);
        }
        let record = make()?;
        if let Some(entry) = entry {
            self.store.set_outgoing_record(space, entry.seq, Some(&to_root(&record).expect("canonical")))?;
        }
        Ok(record)
    }

    /// Sends one entry of the outbox.
    fn send_outgoing(&mut self, space: &SpaceId, client: &Client<'_>, entry: &Outgoing) -> Result<(), SyncError> {
        let pending: Pending = serde_json::from_slice(&entry.payload)
            .map_err(|e| state_error(format!("an entry of the outbox that is not one: {e}")))?;
        let stream = &entry.stream;
        match pending {
            Pending::Stream => {
                let key = self
                    .store
                    .stream_keys(space, stream)?
                    .remove(&0)
                    .ok_or_else(|| state_error(format!("no first key of {stream}")))?;
                client.expect(
                    "PUT",
                    &format!("/v2/spaces/{space}/streams/{stream}"),
                    Tokens::default(),
                    Some(stream_tokens(self.domain, &key, stream, 0)),
                    // Registered before the answer was lost.
                    &[201, 409],
                )?;
            }
            Pending::Event { event } => {
                self.renew_if_due(space, stream)?;
                let (_, keys, roster) = self.context(space)?;
                let (generation, key) = self.current(space, stream)?;
                // A signed event (KPR 0013, 1) goes as it was signed, any other is read again.
                let signed = if signed::is_signed(&event.0) {
                    Some(
                        Signed::read(&event.0)
                            .map_err(|e| state_error(format!("a signed event in the outbox: {e}")))?,
                    )
                } else {
                    None
                };
                let event = match &signed {
                    Some(_) => None,
                    None => Some(Event::read(&event.0)?),
                };
                let record = self.record_for(space, Some(entry), generation, || {
                    let writer = self.writer(space, &keys, &roster, stream)?;
                    Ok(match (&signed, &event) {
                        (Some(signed), _) => StreamRecord::signed_event(&writer, stream, generation, &key, signed),
                        (None, Some(event)) => StreamRecord::event(&writer, stream, generation, &key, event),
                        (None, None) => unreachable!("one of them"),
                    })
                })?;
                let write = key.token_text(self.domain, Token::Write, stream, generation);
                self.post_record(space, client, &record, Some(write))?;
            }
            Pending::Link { above, person } => {
                let parent = match (above, person) {
                    (Some(above), None) => Parent::Stream(above),
                    (None, Some(person)) => Parent::Person(person),
                    _ => return Err(state_error("a link to a stream or to a person")),
                };
                if let Parent::Stream(above) = &parent {
                    self.renew_if_due(space, above)?;
                }
                self.send_link(space, client, stream, &parent, Some(entry))?;
            }
            Pending::Original { parts } => {
                let blobs = self.blobs.clone().ok_or_else(|| state_error("no store of originals on this device"))?;
                let (generation, key) = self.current(space, stream)?;
                let write = key.token_text(self.domain, Token::Write, stream, generation);
                for part in parts {
                    let hash: Sha256Hash = part.parse().map_err(|_| state_error("not a hash of a part"))?;
                    let sealed = blobs
                        .get(&hash)?
                        .ok_or_else(|| state_error(format!("the part {hash} is no longer on this device")))?;
                    client.expect(
                        "PUT",
                        &format!("/v2/spaces/{space}/streams/{stream}/originals/{hash}"),
                        Tokens { write: Some(write.clone()), ..Tokens::default() },
                        Some(sealed),
                        &[200, 201],
                    )?;
                }
            }
            Pending::Purge { generation, key } => {
                let (generation, key) = match (generation, key) {
                    (Some(generation), Some(key)) => {
                        let key = key.0.try_into().map_err(|_| state_error("not a key of a stream"))?;
                        (generation, StreamKey(key))
                    }
                    _ if self.store.has_stream(space, stream)? => self.current(space, stream)?,
                    // Done before: only the entry was left.
                    _ => return Ok(()),
                };
                client.expect(
                    "DELETE",
                    &format!("/v2/spaces/{space}/streams/{stream}"),
                    Tokens {
                        write: Some(key.token_text(self.domain, Token::Write, stream, generation)),
                        ..Tokens::default()
                    },
                    None,
                    // Removed before the answer was lost, or by another device.
                    &[204, 404],
                )?;
                self.store.remove_stream(space, stream)?;
            }
        }
        Ok(())
    }
}
