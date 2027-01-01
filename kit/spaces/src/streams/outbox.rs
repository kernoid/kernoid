// SPDX-License-Identifier: MIT
//! The outbox: what waits to be sent, and sending it (KPR 0012, 11).

use std::collections::BTreeSet;

use kernoid_core::log::Event;
use kernoid_core::{Bytes, Sha256Hash, SpaceId, from_root, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::signed;
use kernoid_crypt::signed::Signed;
use kernoid_crypt::stream::{Permission, PersonId, StreamId, StreamRecord, Token};
use serde::{Deserialize, Serialize};

use super::Streams;
use super::client::{Client, Tokens, failed, refused_status, stream_tokens, transient};
use super::joining::now_s;
use super::sync::StreamsReport;
use crate::store::streams::{Outgoing, Parent, StreamBackend};
use crate::{RefusalCode, SyncError, state_error};

/// An entry of the outbox the relay refused for good.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected {
    pub stream: StreamId,
    /// `stream`, `event`, `link`, `original` or `purge`.
    pub kind: String,
    /// The hash of the event, as [`Streams::write`] returned it, or those of the original's parts, as
    /// [`Streams::put_original`] did. None for the others: the stream says it.
    pub hashes: Vec<Sha256Hash>,
    /// Why.
    pub reason: String,
}

/// An entry of the outbox the relay does not take for now ([`Streams::delayed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delayed {
    pub stream: StreamId,
    /// `stream`, `event`, `link`, `original` or `purge`.
    pub kind: String,
    /// The hash of the event or those of the original's parts, as in [`Rejected`].
    pub hashes: Vec<Sha256Hash>,
    /// What the relay said last.
    pub reason: String,
    /// Since when, in seconds since 1970.
    pub since: u64,
}

/// How many entries the relay may fail at while the outbox is sent: with more, it is not about what is sent.
const FAILURES: usize = 3;

/// How long an entry that may still be taken is tried, in seconds – long enough for the device that began to renew a
/// stream to come back – …
pub(super) const HOLD_FOR: u64 = 7 * 24 * 60 * 60;
/// … and how many times at least, however long this device was off or its clock wrong.
const HOLD_TRIES: u32 = 8;

/// What a device notes of an entry of its outbox the relay refused for now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Held {
    since: u64,
    tries: u32,
    reason: String,
}

/// What a refusal of an entry means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Final,
    /// It may pass later: another device is renewing the stream.
    ForNow,
    /// There is no room at the relay, or it failed at the entry: it passes when that is mended, whenever that is.
    Whenever,
}

/// Where the record made for something is kept until the relay has it, to be sent again as it is.
#[derive(Debug, Clone, Copy)]
pub(super) enum Keep<'a> {
    /// With an entry of the outbox.
    Entry(&'a Outgoing),
    /// With the renewal of a stream.
    Renewal(&'a StreamId),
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
    /// key then.
    Purge,
}

impl Pending {
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Pending::Stream => "stream",
            Pending::Event { .. } => "event",
            Pending::Link { .. } => "link",
            Pending::Original { .. } => "original",
            Pending::Purge => "purge",
        }
    }

    pub(super) fn link(parent: &Parent) -> Self {
        match parent {
            Parent::Stream(above) => Pending::Link { above: Some(above.clone()), person: None },
            Parent::Person(person) => Pending::Link { above: None, person: Some(person.clone()) },
        }
    }
}

/// The stream an entry of the outbox needs besides its own: the one it is linked below.
fn above(entry: &Outgoing) -> Option<StreamId> {
    match serde_json::from_slice(&entry.payload) {
        Ok(Pending::Link { above, .. }) => above,
        _ => None,
    }
}

/// What an entry of the outbox is known by to who wrote it.
fn hashes(entry: &Outgoing) -> Vec<Sha256Hash> {
    match serde_json::from_slice(&entry.payload) {
        Ok(Pending::Event { event }) if signed::is_signed(&event.0) => {
            Signed::read(&event.0).iter().map(|signed| Sha256Hash::of(signed.event_canonical())).collect()
        }
        Ok(Pending::Event { event }) => vec![Sha256Hash::of(&event.0)],
        Ok(Pending::Original { parts }) => parts.iter().filter_map(|part| part.parse().ok()).collect(),
        _ => Vec::new(),
    }
}

impl<B: StreamBackend> Streams<B> {
    /// The entries of a space's outbox the relay does not take for now – while another device renews the stream,
    /// without room for them, or because it fails at them –, with what it said. They are tried again with every synchronisation; those that wait
    /// for another device for a week at most, then they are refused for good ([`StreamsReport::rejected`]). They count
    /// in [`StreamsReport::queued`].
    pub fn delayed(&self, space: &SpaceId) -> Result<Vec<Delayed>, SyncError> {
        let held = self.state(space)?.held;
        Ok(self
            .store
            .outbox(space)?
            .into_iter()
            .filter_map(|entry| {
                let held = held.get(&entry.seq)?;
                let (reason, since) = (held.reason.clone(), held.since);
                Some(Delayed { hashes: hashes(&entry), stream: entry.stream, kind: entry.kind, reason, since })
            })
            .collect())
    }

    /// How many entries of a space's outbox wait for the relay.
    pub fn queued(&self, space: &SpaceId) -> Result<usize, SyncError> {
        Ok(self.store.outbox(space)?.len())
    }

    pub(super) fn queue(&self, space: &SpaceId, stream: &StreamId, pending: &Pending) -> Result<i64, SyncError> {
        let payload = serde_json::to_vec(pending).expect("JSON");
        Ok(self.store.enqueue(space, stream, pending.kind(), &payload)?)
    }

    /// Sends the outbox of a space kept at a relay – unless it is being sent already, or goes with the next
    /// synchronisation. What could not be sent waits; the
    /// error of an entry of `seqs` that was refused for good is returned.
    pub(super) fn send_now(&mut self, space: &SpaceId, seqs: &[i64]) -> Result<(), SyncError> {
        let state = self.state(space)?;
        #[cfg(feature = "peer")]
        if state.among.is_some() {
            return self.flush_to_peers(space);
        }
        if self.flushing || self.at_sync || state.relay.is_none() {
            return Ok(());
        }
        let mut report = StreamsReport::default();
        let mut refused = None;
        match self.flush_with(space, &mut report, |seq| seqs.contains(&seq), &mut refused) {
            Err(error) if transient(&error) => {}
            result => {
                result?;
            }
        }
        match refused {
            Some((error, rejected)) => {
                // Told with the error: no report names it again.
                let mut state = self.state(space)?;
                state.untold.rejected.retain(|untold| *untold != rejected);
                self.save_state(space, &state)?;
                Err(error)
            }
            None => Ok(()),
        }
    }

    /// Sends what waits in the outbox of a space, in order, once the renewals that broke off are done. Stops when the relay
    /// cannot be reached or fails at everything, and returns false; what it does not take for now stays, with everything that needs it.
    pub(super) fn flush(&mut self, space: &SpaceId, report: &mut StreamsReport) -> Result<bool, SyncError> {
        self.flush_with(space, report, |_| false, &mut None)
    }

    fn flush_with(
        &mut self,
        space: &SpaceId,
        report: &mut StreamsReport,
        watched: impl Fn(i64) -> bool,
        refused: &mut Option<(SyncError, Rejected)>,
    ) -> Result<bool, SyncError> {
        let state = self.state(space)?;
        let Some(relay) = state.relay.clone() else { return Ok(true) };
        let keys = self.device_keys(&state)?;
        self.flushing = true;
        let result = self.send_outbox(space, &relay, &keys, report, watched, refused);
        self.flushing = false;
        report.queued = self.queued(space)?;
        result
    }

    fn send_outbox(
        &mut self,
        space: &SpaceId,
        relay: &str,
        keys: &HybridKeys,
        report: &mut StreamsReport,
        watched: impl Fn(i64) -> bool,
        refused: &mut Option<(SyncError, Rejected)>,
    ) -> Result<bool, SyncError> {
        if !self.finish_renewals(space)? {
            return Ok(false);
        }
        // The streams an entry that stays is of: what follows of them, or needs them, stays behind it.
        let mut behind: BTreeSet<StreamId> = BTreeSet::new();
        // Reading again brought nothing the last time: another device is not done, no need to ask for every entry.
        let mut read_in_vain = false;
        let mut failures = 0;
        for entry in self.store.outbox(space)? {
            // A purge makes room, and what waits before it is of the stream it removes.
            if entry.kind != "purge"
                && (behind.contains(&entry.stream) || above(&entry).is_some_and(|above| behind.contains(&above)))
            {
                continue;
            }
            let client = Client::new(&self.transport, relay, self.domain, keys);
            let mut outcome = self.send_outgoing(space, &client, &entry);
            // The stream moved on to a generation this device had not read of, or another device renewed it at
            // the same time: read, then once more – sealed anew, unless the relay had taken it before.
            if let Err(error) = &outcome
                && matches!(refused_status(error), Some(403 | 409))
                && !read_in_vain
            {
                match self.read_on(space) {
                    Err(error) if transient(&error) => return Ok(false),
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
                read_in_vain = outcome.is_err();
            }
            let error = match outcome {
                Ok(()) => {
                    self.store.dequeue(space, entry.seq)?;
                    self.hold(space, entry.seq, None)?;
                    report.sent += 1;
                    continue;
                }
                Err(error) if transient(&error) && !failed(&error) => return Ok(false),
                Err(error @ (SyncError::Store(_) | SyncError::Blob(_) | SyncError::SpaceRemoved)) => return Err(error),
                Err(error) => error,
            };
            let refusal = if failed(&error) {
                failures += 1;
                Refusal::Whenever
            } else {
                match self.refusal(space, &client, &entry, &error) {
                    Err(error) if transient(&error) => return Ok(false),
                    refusal => refusal?,
                }
            };
            if refusal != Refusal::Final {
                let mut held = self.state(space)?.held.remove(&entry.seq).unwrap_or_else(|| Held {
                    since: now_s(),
                    tries: 0,
                    reason: String::new(),
                });
                held.tries = held.tries.saturating_add(1);
                held.reason = error.to_string();
                let long = now_s().saturating_sub(held.since) >= HOLD_FOR && held.tries >= HOLD_TRIES;
                if refusal == Refusal::Whenever || !long {
                    self.hold(space, entry.seq, Some(held))?;
                    behind.insert(entry.stream.clone());
                    if failures == FAILURES {
                        return Ok(false);
                    }
                    continue;
                }
            }
            // A stream that stays at the relay is shown here again.
            if entry.kind == "purge" {
                self.store.set_purging(space, &entry.stream, false)?;
            }
            let rejected = Rejected {
                stream: entry.stream.clone(),
                kind: entry.kind.clone(),
                hashes: hashes(&entry),
                reason: error.to_string(),
            };
            // Before it leaves the outbox: nothing else on this device says so afterwards.
            let mut state = self.state(space)?;
            state.held.remove(&entry.seq);
            if !state.untold.rejected.contains(&rejected) {
                state.untold.rejected.push(rejected.clone());
            }
            self.save_state(space, &state)?;
            self.store.dequeue(space, entry.seq)?;
            if watched(entry.seq) && refused.is_none() {
                *refused = Some((error, rejected));
            }
        }
        Ok(true)
    }

    /// Notes that an entry of the outbox stays for now, or no longer.
    fn hold(&self, space: &SpaceId, seq: i64, held: Option<Held>) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        let changed = match held {
            Some(held) => {
                state.held.insert(seq, held);
                true
            }
            None => state.held.remove(&seq).is_some(),
        };
        if changed { self.save_state(space, &state) } else { Ok(()) }
    }

    /// Whether an entry the relay refused – after this device read what is new – may still be taken later.
    fn refusal(
        &self,
        space: &SpaceId,
        client: &Client<'_>,
        entry: &Outgoing,
        error: &SyncError,
    ) -> Result<Refusal, SyncError> {
        let latest = match error {
            SyncError::Refused { code: Some(RefusalCode::Full), .. } => return Ok(Refusal::Whenever),
            SyncError::Refused { code: Some(RefusalCode::Again), .. } => return Ok(Refusal::ForNow),
            SyncError::Refused { code: Some(RefusalCode::Generation { latest }), .. } => *latest,
            // Whatever stands before the relay has limits of its own.
            SyncError::Refused { code: None, status: 413, .. } => return Ok(Refusal::ForNow),
            _ => return Ok(Refusal::Final),
        };
        // The newest generation is one this device cannot open yet: whoever makes it links it last – unless this
        // device may no longer write, or the stream is gone.
        let permission = if entry.kind == "purge" { Permission::Purge } else { Permission::Write };
        let stream = above(entry).unwrap_or_else(|| entry.stream.clone());
        if self.may(space, permission).is_err()
            || !self.store.has_stream(space, &stream)?
            || !self.is_shown(space, &stream, &mut BTreeSet::new())?
        {
            return Ok(Refusal::Final);
        }
        let (generation, key) = self.current(space, &stream)?;
        // The relay says so, or the stream still opens with the key this device has.
        if latest.is_some_and(|latest| latest > generation)
            || self.is_open_with(space, client, &stream, &key, generation)?
        {
            Ok(Refusal::ForNow)
        } else {
            Ok(Refusal::Final)
        }
    }

    /// Whether a stream is still shown to this device's person, as far as this device knows: whoever was taken out of the
    /// group it is below holds a key that opens what was written before, and gets none of a newer generation.
    fn is_shown(&self, space: &SpaceId, stream: &StreamId, seen: &mut BTreeSet<StreamId>) -> Result<bool, SyncError> {
        if !seen.insert(stream.clone()) {
            return Ok(false);
        }
        if let Some(audience) = self.audience_sent(space, stream)? {
            return Ok(audience.contains(&self.person(space)?));
        }
        let parents = self.store.parents(space, stream)?;
        for parent in &parents {
            match parent {
                Parent::Stream(above) if !self.is_shown(space, above, seen)? => {}
                _ => return Ok(true),
            }
        }
        Ok(parents.is_empty())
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

    /// The record kept for something if it is still of `generation`, or a new one – kept before it is sent, so that it
    /// goes again as it is after a break.
    pub(super) fn record_for(
        &self,
        space: &SpaceId,
        keep: Keep<'_>,
        generation: u32,
        make: impl FnOnce() -> Result<StreamRecord, SyncError>,
    ) -> Result<StreamRecord, SyncError> {
        let kept = match keep {
            Keep::Entry(entry) => entry.record.as_deref().and_then(|bytes| from_root::<StreamRecord>(bytes).ok()),
            Keep::Renewal(stream) => self.renewal_record(space, stream)?,
        };
        if let Some(record) = kept.filter(|record| record.generation == generation) {
            return Ok(record);
        }
        let record = make()?;
        match keep {
            Keep::Entry(entry) => {
                self.store.set_outgoing_record(space, entry.seq, Some(&to_root(&record).expect("canonical")))?;
            }
            Keep::Renewal(stream) => self.keep_renewal_record(space, stream, Some(&record))?,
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
                let record = self.record_for(space, Keep::Entry(entry), generation, || {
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
                self.send_link(space, client, stream, &parent, Keep::Entry(entry))?;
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
            Pending::Purge => {
                // Done before: only the entry was left.
                if !self.store.has_stream(space, stream)? {
                    return Ok(());
                }
                let (generation, key) = self.current(space, stream)?;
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
