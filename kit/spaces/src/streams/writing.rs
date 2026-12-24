// SPDX-License-Identifier: MIT
//! Writing events, signed ones and heads; reading them again.

use std::collections::BTreeMap;

use kernoid_base::log::checkpoint::{Behind, Checkpoint};
use kernoid_base::log::{Clock, DeviceId, EventHash, checkpoint};
use kernoid_base::{Bytes, SpaceId, from_root, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::signed;
use kernoid_crypt::signed::Signed;
use kernoid_crypt::stream::{Permission, Roster, StreamId, StreamRecord, Writer};
use serde::Serialize;
use serde_json::Value;

use super::Streams;
use super::client::{Client, Tokens};
use super::outbox::Pending;
use crate::store::streams::StreamBackend;
use crate::{SyncError, now_ms, state_error};

/// The largest event of a stream, in its canonical bytes: sealed into a record, it is what a relay still takes (KPR 0012,
/// 14). What is larger is an original.
pub const EVENT: usize = 1_500_000;

fn check_size(canonical: &[u8]) -> Result<(), SyncError> {
    if canonical.len() > EVENT {
        let size = canonical.len();
        return Err(state_error(format!("an event of {size} bytes: at most {EVENT}, more goes into an original")));
    }
    Ok(())
}

impl<B: StreamBackend> Streams<B> {
    /// The writer of this node's next record in a stream: its keys, the roster's position it has seen, and the record
    /// it wrote there before.
    pub(super) fn writer<'a>(
        &self,
        space: &'a SpaceId,
        keys: &'a HybridKeys,
        roster: &Roster,
        stream: &StreamId,
    ) -> Result<Writer<'a>, SyncError> {
        let at = (space.clone(), stream.clone());
        let known = self.heads.lock().expect("no panic while held").get(&at).copied();
        let previous = match known {
            Some(previous) => previous,
            None => {
                let me = keys.verifying().id();
                let mut previous = None;
                for (_, canonical) in self.store.stream_records(space, stream)? {
                    if let Ok(record) = from_root::<StreamRecord>(&canonical)
                        && record.author == me
                    {
                        previous = Some(record.id);
                    }
                }
                self.heads.lock().expect("no panic while held").insert(at, previous);
                previous
            }
        };
        Ok(Writer { domain: self.domain, space, keys, at: roster.records().len() as u64 - 1, previous })
    }

    /// Sends a record of this node's; what it keeps of it then – the record, at the position the relay gave it, and
    /// its identity as the one before the next – makes the chain of its records hold over a restart.
    pub(super) fn post_record(
        &self,
        space: &SpaceId,
        client: &Client<'_>,
        record: &StreamRecord,
        write: Option<String>,
    ) -> Result<(), SyncError> {
        let canonical = to_root(record).expect("canonical");
        let (status, answer) = client.send(
            "POST",
            &format!("/v2/spaces/{space}/streams/{}/records", record.stream),
            Tokens { write, ..Tokens::default() },
            Some(canonical.clone()),
        )?;
        if status != 200 && status != 201 {
            return Err(Client::refused(status, &answer));
        }
        let position = serde_json::from_slice::<Value>(&answer).ok().and_then(|answer| answer["position"].as_i64());
        if let Some(position) = position {
            self.store.put_stream_record(space, &record.stream, position, &canonical)?;
        }
        self.heads.lock().expect("no panic while held").insert((space.clone(), record.stream.clone()), Some(record.id));
        Ok(())
    }

    /// Writes an event of `payload` into a stream. It is in the stream's log here at once and goes to the relay when it
    /// can – sealed then with the stream's newest generation, made first when the stream is due since someone was
    /// removed. Offline, or in a space on this device alone, it waits in the outbox ([`Streams::sync`]); an error says
    /// the relay refused it for good, or that it is larger than [`EVENT`] and was not written. After
    /// [`SyncError::SpaceRemoved`] it is written, and waits here: do not write it again.
    pub fn write(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        payload: &impl Serialize,
    ) -> Result<EventHash, SyncError> {
        self.may(space, Permission::Write)?;
        self.shown(space, stream)?;
        let (hash, pending) = self.new_event(space, stream, payload)?;
        let seq = self.queue(space, stream, &pending)?;
        self.send_now(space, &[seq])?;
        Ok(hash)
    }

    /// An event of `payload` in a stream's log here, and what goes into the outbox of it.
    pub(super) fn new_event(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        payload: &impl Serialize,
    ) -> Result<(EventHash, Pending), SyncError> {
        if self.held_keys(space, stream)?.is_empty() {
            return Err(state_error(format!("this device cannot open {stream}")));
        }
        let mut log = self.store.stream_log(space, stream)?;
        if let Some(latest) = log.latest() {
            self.clock.observe(latest, now_ms());
        }
        let hash = log.append(&mut self.clock, now_ms(), payload)?;
        let canonical = log.get(&hash).expect("just written").to_canonical().expect("canonical");
        check_size(&canonical)?;
        self.store.add_stream_event(space, stream, &hash.to_string(), &canonical)?;
        Ok((hash, Pending::Event { event: Bytes(canonical) }))
    }

    /// Writes a signed event of `payload` into a stream (KPR 0013, 1): signed with this device's hybrid key, its
    /// device that key's ([`kernoid_crypt::signed::device_of`]) – a chain of its own beside the device's plain events.
    /// Readers check that the signer is the record's author; the signed form stays readable without the space's keys
    /// ([`Streams::signed_events`]). Otherwise as [`Streams::write`].
    pub fn write_signed(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        payload: &impl Serialize,
    ) -> Result<Signed, SyncError> {
        self.may(space, Permission::Write)?;
        self.shown(space, stream)?;
        if self.held_keys(space, stream)?.is_empty() {
            return Err(state_error(format!("this device cannot open {stream}")));
        }
        let (_, keys, _) = self.context(space)?;
        let mut log = self.store.stream_log(space, stream)?;
        let mut clock = Clock::new(signed::device_of(keys.verifying()));
        if let Some(latest) = log.latest() {
            clock.observe(latest, now_ms());
            self.clock.observe(latest, now_ms());
        }
        let hash = log.append(&mut clock, now_ms(), payload)?;
        let event = log.get(&hash).expect("just written").clone();
        let signed = Signed::sign(event, &keys).map_err(|e| state_error(format!("signing an event: {e}")))?;
        let canonical = signed.to_canonical();
        check_size(&canonical)?;
        self.store.add_stream_event(space, stream, &hash.to_string(), &canonical)?;
        let seq = self.queue(space, stream, &Pending::Event { event: Bytes(canonical) })?;
        self.send_now(space, &[seq])?;
        Ok(signed)
    }

    /// The signed events of a stream on this device (KPR 0013, 1) – each verified as it arrived, readable in plain
    /// text by anyone who has its signer's verifying key (`Device::verifying` in the roster).
    pub fn signed_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Signed>, SyncError> {
        Ok(self.store.signed_events(space, stream)?)
    }

    /// Writes this device's head of a stream (KPR 0013, 3): a signed statement of what it holds of the stream's log,
    /// now – a checkpoint of the log as an event of kind `kernoid_head`, signed as [`Streams::write_signed`] signs. It
    /// goes into the log it describes (KPR 0013, 2), so the next head covers it. Returns the head and its checkpoint.
    pub fn write_head(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(Signed, Checkpoint), SyncError> {
        let checkpoint = Checkpoint::of(&self.store.stream_log(space, stream)?);
        let signed = self.write_signed(space, stream, &checkpoint.payload(true))?;
        Ok((signed, checkpoint))
    }

    /// The newest head of each device in a stream, by the device of its signer ([`signed::device_of`]) – from the
    /// signed events this device holds, each verified as it arrived. A head that does not read as a checkpoint is
    /// passed over.
    pub fn heads(&self, space: &SpaceId, stream: &StreamId) -> Result<BTreeMap<DeviceId, Checkpoint>, SyncError> {
        let mut heads: BTreeMap<DeviceId, (kernoid_base::log::Hlc, Checkpoint)> = BTreeMap::new();
        for signed in self.store.signed_events(space, stream)? {
            let event = signed.event();
            if event.kind != checkpoint::HEAD {
                continue;
            }
            let Ok(head) = Checkpoint::from_event(event) else { continue };
            let newer = heads.get(event.device()).is_none_or(|(time, _)| event.time > *time);
            if newer {
                heads.insert(event.device().clone(), (event.time.clone(), head));
            }
        }
        Ok(heads.into_iter().map(|(device, (_, head))| (device, head)).collect())
    }

    /// The devices whose chains in a stream another device's head names further than this device holds them
    /// (KPR 0013, 3): events the relay held back, or that have not arrived yet – by device, the furthest end a head
    /// names.
    pub fn behind(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Behind>, SyncError> {
        let log = self.store.stream_log(space, stream)?;
        let mut behind: BTreeMap<DeviceId, Behind> = BTreeMap::new();
        for head in self.heads(space, stream)?.values() {
            for found in head.behind(&log) {
                let further = behind.get(&found.device).is_none_or(|known| found.named.seq > known.named.seq);
                if further {
                    behind.insert(found.device.clone(), found);
                }
            }
        }
        Ok(behind.into_values().collect())
    }
}
