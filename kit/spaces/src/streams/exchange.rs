// SPDX-License-Identifier: MIT
//! What two peers tell each other (KPR 0012, 20), without how: what one asks, what the other answers, and what is noted
//! of it. [`crate::peer`] carries it over connections.

use std::collections::BTreeSet;

use kernoid_base::{Sha256Hash, SpaceId, from_root, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{ChannelProof, Device, DeviceKeyId, Permission, RosterRecord, StreamId, StreamKey};
use serde::{Deserialize, Serialize};

use super::Streams;
use super::peers::{PeerReport, View};
use crate::store::streams::StreamBackend;
use crate::{SyncError, state_error};

/// How far a peer has read this device's arrival log: places and what is there, so that another log is noticed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Cursor {
    pub(crate) log: String,
    pub(crate) roster: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) roster_hash: String,
    pub(crate) at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) record: String,
}

/// A stream the asker reads, with the proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Offer {
    pub(crate) stream: StreamId,
    pub(crate) proof: kernoid_base::Bytes,
}

/// How much one answer holds at most.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Portion {
    pub(crate) records: usize,
    pub(crate) bytes: usize,
}

impl Portion {
    fn both(self) -> (usize, usize) {
        (self.records, self.bytes)
    }
}

/// What is new since a cursor.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pulled {
    /// The cursor asked with is not one of this log: read from the start.
    pub(crate) reset: bool,
    pub(crate) cursor: Cursor,
    /// Roster records, canonical.
    pub(crate) roster: Vec<Vec<u8>>,
    pub(crate) records: Vec<Vec<u8>>,
    pub(crate) more: bool,
}

/// The records of streams opened for the first time.
#[derive(Debug, Clone, Default)]
pub(crate) struct Backfilled {
    pub(crate) records: Vec<Vec<u8>>,
    /// How many of the streams asked for are complete.
    pub(crate) done: usize,
    /// Where to go on in the next one.
    pub(crate) after: i64,
}

/// What a device is to a space among peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
    Member,
    /// It was a device of the space, or is suspended.
    Removed,
    Unknown,
}

/// Whether every member keeps a stream: the space stream, and persons' streams, sealed to the person.
fn is_everyones(view: &View, stream: &StreamId) -> bool {
    stream == view.space_stream() || view.tree.is_inbox(stream)
}

impl<B: StreamBackend> Streams<B> {
    /// The spaces among peers this device is in, each with what its members prove knowing it by.
    pub(crate) fn peer_spaces(&self) -> Result<Vec<(SpaceId, ChannelProof)>, SyncError> {
        let mut found = Vec::new();
        for space in self.store.stream_spaces()? {
            if let Some(view) = self.view(&space)? {
                let founding = view.tree.founding().expect("a view has a roster");
                found.push((space, ChannelProof::of_space(self.domain, &founding)));
            }
        }
        Ok(found)
    }

    pub(crate) fn invitation_proof(&self, secret: &[u8; 16]) -> ChannelProof {
        ChannelProof::of_invitation(self.domain, secret)
    }

    pub(crate) fn peer_keys(&self, space: &SpaceId) -> Result<HybridKeys, SyncError> {
        self.device_keys(&self.state(space)?)
    }

    pub(crate) fn standing(&self, space: &SpaceId, device: &DeviceKeyId) -> Result<Standing, SyncError> {
        let view = self.peer_view(space)?;
        Ok(if view.resolved().is_member(device) {
            Standing::Member
        } else if view.tree.devices_ever(device).is_empty() || !view.known_as_removed(device) {
            Standing::Unknown
        } else {
            Standing::Removed
        })
    }

    /// A device as its signatures are checked: a member of the space.
    pub(crate) fn member(&self, space: &SpaceId, device: &DeviceKeyId) -> Result<Option<Device>, SyncError> {
        let view = self.peer_view(space)?;
        let resolved = view.resolved();
        Ok(resolved.line.device(device).filter(|_| resolved.is_member(device)).cloned())
    }

    /// Every record of the roster held, on and off the line.
    pub(crate) fn whole_roster(&self, space: &SpaceId) -> Result<Vec<Vec<u8>>, SyncError> {
        let records = self.peers()?.peer_roster(space, 0)?;
        Ok(records.iter().map(|(_, record)| to_root(record).expect("canonical")).collect())
    }

    // Asking

    /// The streams this device reads beside those every member keeps, but those in `known`, with the proof for a
    /// connection.
    pub(crate) fn offers(
        &self,
        space: &SpaceId,
        known: &BTreeSet<StreamId>,
        exporter: &[u8; 32],
        most: usize,
    ) -> Result<Vec<Offer>, SyncError> {
        let view = self.peer_view(space)?;
        let mut offers = Vec::new();
        for state in self.store.streams(space)? {
            if offers.len() == most {
                break;
            }
            if state.inbox || state.stream == *view.space_stream() || known.contains(&state.stream) {
                continue;
            }
            if let Some(root) = self.root(space, &state.stream)? {
                let proof = root.prove_reading(self.domain, &state.stream, exporter);
                offers.push(Offer { stream: state.stream, proof: kernoid_base::Bytes(proof.to_vec()) });
            }
        }
        Ok(offers)
    }

    /// The offer of one stream; none if this device cannot open it (any more). The space stream and persons' streams
    /// are offered without a proof: every member keeps them.
    pub(crate) fn offer(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        exporter: &[u8; 32],
    ) -> Result<Option<Offer>, SyncError> {
        let proof = if is_everyones(&*self.peer_view(space)?, stream) {
            Vec::new()
        } else {
            let root = self.root(space, stream)?.filter(|_| !self.is_purging(space, stream).unwrap_or(true));
            let Some(root) = root else { return Ok(None) };
            root.prove_reading(self.domain, stream, exporter).to_vec()
        };
        Ok(Some(Offer { stream: stream.clone(), proof: kernoid_base::Bytes(proof) }))
    }

    fn root(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<StreamKey>, SyncError> {
        Ok(self.store.stream_keys(space, stream)?.remove(&0))
    }

    pub(crate) fn cursor(&self, space: &SpaceId, peer: &DeviceKeyId) -> Result<Option<Cursor>, SyncError> {
        Ok(self.peers()?.peer_cursor(space, peer)?.and_then(|text| serde_json::from_str(&text).ok()))
    }

    /// Of streams a peer opened for this device: those whose records up to the cursor are still to be read. Without a
    /// cursor none: everything is read from the start.
    pub(crate) fn to_backfill(
        &self,
        space: &SpaceId,
        peer: &DeviceKeyId,
        opened: &[StreamId],
    ) -> Result<Vec<StreamId>, SyncError> {
        if self.cursor(space, peer)?.is_none() {
            for stream in opened {
                self.peers()?.add_peer_opened(space, peer, stream)?;
            }
            return Ok(Vec::new());
        }
        let known: BTreeSet<StreamId> = self.peers()?.peer_opened(space, peer)?.into_iter().collect();
        Ok(opened.iter().filter(|stream| !known.contains(stream)).cloned().collect())
    }

    /// Takes what a peer answered to a `pull`, with `kept` the cursor kept of it. `beyond`: it was asked from a later
    /// place, since what comes before is left there for want of room ([`PeerReport::left`]); then, and if records are
    /// left now, the place kept stays, but for the roster.
    pub(crate) fn take_pulled(
        &mut self,
        space: &SpaceId,
        peer: &DeviceKeyId,
        kept: Option<&Cursor>,
        beyond: bool,
        opened: &[StreamId],
        pulled: Pulled,
    ) -> Result<PeerReport, SyncError> {
        self.whole(space, |streams| {
            let mut report = streams.absorb_canonical(space, pulled.roster, pulled.records)?;
            // Another connection, or what was just taken, may have set the place back.
            if streams.cursor(space, peer)?.as_ref() == kept && !report.again {
                if pulled.reset && kept.is_some() {
                    streams.peers()?.reset_peers(space, Some(peer))?;
                    for stream in opened {
                        streams.peers()?.add_peer_opened(space, peer, stream)?;
                    }
                }
                let mut cursor = pulled.cursor;
                if beyond || report.left.is_some() {
                    let place = kept.filter(|_| !pulled.reset).map(|kept| (kept.at, kept.record.clone()));
                    (cursor.at, cursor.record) = place.unwrap_or_default();
                }
                let text = serde_json::to_string(&cursor).expect("JSON");
                streams.peers()?.set_peer_cursor(space, peer, &text)?;
            } else {
                report.again = true;
            }
            Ok(report)
        })
    }

    /// Takes what a peer answered to a `backfill`; `done` are the streams complete with it – unless records are left.
    pub(crate) fn take_backfilled(
        &mut self,
        space: &SpaceId,
        peer: &DeviceKeyId,
        asked: Option<&Cursor>,
        done: &[StreamId],
        records: Vec<Vec<u8>>,
    ) -> Result<PeerReport, SyncError> {
        self.whole(space, |streams| {
            let mut report = streams.absorb_canonical(space, Vec::new(), records)?;
            if streams.cursor(space, peer)?.as_ref() == asked && !report.again {
                for stream in done.iter().filter(|_| report.left.is_none()) {
                    streams.peers()?.add_peer_opened(space, peer, stream)?;
                }
            } else {
                report.again = true;
            }
            Ok(report)
        })
    }

    pub(crate) fn absorb_canonical(
        &mut self,
        space: &SpaceId,
        roster: Vec<Vec<u8>>,
        records: Vec<Vec<u8>>,
    ) -> Result<PeerReport, SyncError> {
        let all = roster.len();
        let roster: Vec<RosterRecord> = roster.iter().filter_map(|bytes| from_root(bytes).ok()).collect();
        let unread = all - roster.len();
        let mut report = self.absorb(space, roster, records)?;
        report.refused += unread;
        Ok(report)
    }

    /// The record for the keeper that moves this device's person on to a key of its own, if one is due.
    pub(crate) fn amendment(&self, space: &SpaceId, keeper: &DeviceKeyId) -> Result<Option<Vec<u8>>, SyncError> {
        let view = self.peer_view(space)?;
        let resolved = view.resolved();
        if resolved.keeper() != Some(*keeper) || !resolved.is_member(&self.device_id(space)?) {
            return Ok(None);
        }
        Ok(self.own_person_key(space, &view)?.map(|record| to_root(&record).expect("canonical")))
    }

    // Answering

    /// Those of `offers` this device knows and that are proven, or need no proof.
    pub(crate) fn accept(
        &self,
        space: &SpaceId,
        offers: &[Offer],
        exporter: &[u8; 32],
    ) -> Result<Vec<StreamId>, SyncError> {
        let view = self.peer_view(space)?;
        let mut accepted = Vec::new();
        for offer in offers {
            if is_everyones(&view, &offer.stream) {
                accepted.push(offer.stream.clone());
                continue;
            }
            let known = self.root(space, &offer.stream)?;
            if known.is_some_and(|root| root.proves_reading(self.domain, &offer.stream, exporter, &offer.proof.0)) {
                accepted.push(offer.stream.clone());
            }
        }
        Ok(accepted)
    }

    /// What is new in this device's arrival log since `cursor`, of the streams `opened` and those every member keeps.
    pub(crate) fn pull(
        &self,
        space: &SpaceId,
        cursor: Option<&Cursor>,
        opened: &BTreeSet<StreamId>,
        portion: Portion,
    ) -> Result<Pulled, SyncError> {
        let store = self.peers()?;
        let view = self.peer_view(space)?;
        let log = store.peer_log_id()?;
        let mut from = Cursor { log: log.clone(), ..Cursor::default() };
        let mut reset = false;
        if let Some(cursor) = cursor {
            let fits = cursor.log == log
                && (cursor.roster == 0 || store.peer_roster_at(space, cursor.roster, &cursor.roster_hash)?)
                && (cursor.at == 0 || store.peer_log_at(cursor.at)?.as_ref() == Some(&cursor.record));
            if fits {
                from = cursor.clone();
            } else {
                reset = true;
            }
        }
        let mut pulled = Pulled { reset, cursor: from.clone(), ..Pulled::default() };
        let mut size = 0;
        for (seq, record) in store.peer_roster(space, from.roster)? {
            let canonical = to_root(&record).expect("canonical");
            if !pulled.roster.is_empty() && size + canonical.len() > portion.bytes {
                pulled.more = true;
                return Ok(pulled);
            }
            size += canonical.len();
            pulled.cursor.roster = seq;
            pulled.cursor.roster_hash = record.hash().to_string();
            pulled.roster.push(canonical);
        }
        let (end, _) = store.peer_log_end()?;
        if end > from.at {
            let asked = |stream: &StreamId| opened.contains(stream) || is_everyones(&view, stream);
            let (records, read, more) = store.arrived(space, from.at, end, portion.both(), asked)?;
            pulled.records = records;
            pulled.more = more;
            pulled.cursor.at = read;
            pulled.cursor.record = store.peer_log_at(read)?.unwrap_or_default();
        }
        Ok(pulled)
    }

    /// The records of opened streams up to `until`; of the first one after `after`.
    pub(crate) fn backfill(
        &self,
        space: &SpaceId,
        streams: &[StreamId],
        mut after: i64,
        until: i64,
        portion: Portion,
    ) -> Result<Backfilled, SyncError> {
        let mut filled = Backfilled::default();
        let mut size = 0;
        for stream in streams {
            let left = Portion {
                records: portion.records.saturating_sub(filled.records.len()),
                bytes: portion.bytes.saturating_sub(size),
            };
            if left.records == 0 || left.bytes == 0 {
                filled.after = after;
                return Ok(filled);
            }
            let (records, read, more) = self.peers()?.arrived_of(space, stream, after, until, left.both())?;
            size += records.iter().map(Vec::len).sum::<usize>();
            filled.records.extend(records);
            if more {
                filled.after = read;
                return Ok(filled);
            }
            filled.done += 1;
            after = 0;
        }
        Ok(filled)
    }

    /// A range of a sealed part of an original of an opened stream, with the part's length; none if it is not here.
    pub(crate) fn part_of_original(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        part: &Sha256Hash,
        range: std::ops::Range<u64>,
    ) -> Result<Option<(u64, Vec<u8>)>, SyncError> {
        let Some(blobs) = &self.blobs else { return Ok(None) };
        if self.is_purging(space, stream)? || !self.peers()?.has_peer_original(space, stream, part)? {
            return Ok(None);
        }
        let Some(size) = blobs.size(part)? else { return Ok(None) };
        Ok(blobs.get_range(part, range)?.map(|bytes| (size, bytes)))
    }

    /// Keeps a part of an original a peer sent, `size` bytes – only if they are the ones asked for. Anything else is
    /// never stored: it could be another original this device has, which must not be touched for that.
    pub(crate) fn keep_original(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        part: &Sha256Hash,
        size: u64,
        sealed: &mut dyn std::io::Read,
    ) -> Result<(), SyncError> {
        let blobs = self.blobs.as_ref().ok_or_else(|| state_error("no store of originals on this device"))?;
        if self.is_purging(space, stream)? {
            return Ok(());
        }
        // Noted first: after a break in between it is only fetched again. The other way round it would be here, and
        // nobody would get it from this device.
        self.peers()?.add_peer_original(space, stream, part, Some(size))?;
        self.rooms.recount_originals();
        Ok(blobs.put_verified(part, size, sealed)?)
    }

    /// Notes that parts held already belong to a stream (too), so that this device hands them on to who reads it.
    pub fn note_originals(&self, space: &SpaceId, stream: &StreamId, parts: &[Sha256Hash]) -> Result<(), SyncError> {
        for part in parts {
            self.peers()?.add_peer_original(space, stream, part, None)?;
        }
        Ok(())
    }

    /// Whether this device could state cuts: it may write. For tests and programs that show it.
    pub fn may_write(&self, space: &SpaceId) -> bool {
        self.may(space, Permission::Write).is_ok()
    }
}
