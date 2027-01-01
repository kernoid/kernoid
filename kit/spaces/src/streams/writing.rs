// SPDX-License-Identifier: MIT
//! Writing events, signed ones and heads; reading them again.

use std::collections::{BTreeMap, btree_map::Entry};

use kernoid_core::log::checkpoint::{Behind, Checkpoint};
use kernoid_core::log::{DeviceId, Event, EventError, EventHash, Log, checkpoint};
use kernoid_core::{Bytes, SpaceId, from_root, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::signed;
use kernoid_crypt::signed::Signed;
use kernoid_crypt::stream::{Permission, Roster, StreamId, StreamRecord, Writer};
use serde::Serialize;
use serde_json::Value;

use super::Streams;
use super::ahead::{check_follows, is_last, latest};
use super::client::{Client, Tokens};
use super::outbox::Pending;
use crate::store::streams::{NewEvent, StreamBackend};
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
        let (hash, pending) = self.new_event(space, stream, payload, true)?;
        let seq = self.queue(space, stream, &pending)?;
        self.send_now(space, &[seq])?;
        Ok(hash)
    }

    /// Writes events the program made itself, in one stream or several, of one space or several: all of them or, with
    /// an error before anything was sent, none. For what belongs together – both sides of a transfer –, and for a
    /// program that has to know an event's hash before it is written.
    ///
    /// Each must be this device's next event in its stream, as the ones before it in `events` leave the stream: its
    /// device [`Streams::device_name`], its `seq` and `prev` the head of the device's chain there
    /// ([`Streams::chain_head`]), its time after every event shown there and not further ahead of this device's clock than
    /// what is shown ([`Streams::ahead`]). Otherwise as [`Streams::write`]; an error of the relay's
    /// says it refused one for good, after all were written here.
    pub fn write_events(&mut self, events: &[(SpaceId, StreamId, Event)]) -> Result<Vec<EventHash>, SyncError> {
        let mut logs: BTreeMap<(&SpaceId, &StreamId), (Log, Option<u64>)> = BTreeMap::new();
        let mut new = Vec::with_capacity(events.len());
        let mut hashes = Vec::with_capacity(events.len());
        for (space, stream, event) in events {
            if let Entry::Vacant(unread) = logs.entry((space, stream)) {
                self.may(space, Permission::Write)?;
                self.shown(space, stream)?;
                if self.held_keys(space, stream)?.is_empty() {
                    return Err(state_error(format!("this device cannot open {stream}")));
                }
                unread.insert((self.store.stream_log(space, stream)?, self.until(space)?));
            }
            let (log, until) = logs.get_mut(&(space, stream)).expect("just read");
            if *event.device() != self.device {
                return Err(state_error(format!("an event of {}, not of this device", event.device())));
            }
            let latest = latest(log, *until);
            if latest.is_some_and(is_last) {
                return Err(SyncError::ClockExhausted);
            }
            if until.is_some_and(|until| event.time.wall_ms > until) {
                return Err(state_error(format!(
                    "event {} is dated more than a day ahead: nobody would see it",
                    event.seq
                )));
            }
            if (event.seq, event.prev) != log.chain_head(&self.device)
                || latest.is_some_and(|latest| event.time <= *latest)
            {
                return Err(state_error(format!("event {} is not this device's next in {stream}", event.seq)));
            }
            let (hash, _) = log.insert(event.clone()).map_err(EventError::from)?;
            let canonical = log.canonical(&hash).expect("just written").to_vec();
            check_size(&canonical)?;
            let pending = Pending::Event { event: Bytes(canonical.clone()) };
            new.push(NewEvent {
                space: space.clone(),
                stream: stream.clone(),
                hash: hash.to_string(),
                canonical,
                kind: pending.kind(),
                payload: serde_json::to_vec(&pending).expect("JSON"),
            });
            hashes.push(hash);
        }
        let places = self.store.add_new_events(&new)?;
        let mut sending: BTreeMap<&SpaceId, Vec<i64>> = BTreeMap::new();
        for ((space, _, event), place) in events.iter().zip(places) {
            let clock = self.clock_after(&self.device, Some(&event.time), self.until(space)?);
            self.keep_clock(clock);
            sending.entry(space).or_default().push(place);
        }
        // One space that fails keeps no other from being sent.
        let mut refused = Ok(());
        for (space, places) in sending {
            let sent = self.send_now(space, &places);
            refused = refused.and(sent);
        }
        refused.map(|()| hashes)
    }

    /// An event of `payload` in a stream's log here, and what goes into the outbox of it. `in_order`: refused if nothing can
    /// come after what is there ([`SyncError::ClockExhausted`]) – the foundation's own events are written all the same.
    pub(super) fn new_event(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        payload: &impl Serialize,
        in_order: bool,
    ) -> Result<(EventHash, Pending), SyncError> {
        if self.held_keys(space, stream)?.is_empty() {
            return Err(state_error(format!("this device cannot open {stream}")));
        }
        let mut log = self.store.stream_log(space, stream)?;
        let until = self.until(space)?;
        let latest = latest(&log, until).cloned();
        let mut clock = self.clock_after(&self.device, latest.as_ref(), until);
        let hash = log.append(&mut clock, now_ms(), payload)?;
        let event = log.get(&hash).expect("just written");
        if in_order {
            check_follows(&event.time, latest.as_ref())?;
        }
        let canonical = event.to_canonical().expect("canonical");
        check_size(&canonical)?;
        self.keep_clock(clock);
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
        let until = self.until(space)?;
        let latest = latest(&log, until).cloned();
        let mut clock = self.clock_after(&signed::device_of(keys.verifying()), latest.as_ref(), until);
        let own = self.clock_after(&self.device, latest.as_ref(), until);
        self.keep_clock(own);
        let hash = log.append(&mut clock, now_ms(), payload)?;
        let event = log.get(&hash).expect("just written").clone();
        check_follows(&event.time, latest.as_ref())?;
        let signed = Signed::sign(event, &keys).map_err(|e| state_error(format!("signing an event: {e}")))?;
        let canonical = signed.to_canonical();
        check_size(&canonical)?;
        self.store.add_stream_event(space, stream, &hash.to_string(), &canonical)?;
        let seq = self.queue(space, stream, &Pending::Event { event: Bytes(canonical) })?;
        self.send_now(space, &[seq])?;
        Ok(signed)
    }

    /// The signed events of a stream on this device (KPR 0013, 1) – each verified as it arrived, readable in plain
    /// text by anyone who has its signer's verifying key (`Device::verifying` in the roster). Without those dated too far
    /// ahead to be shown yet ([`Streams::ahead`]).
    pub fn signed_events(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Signed>, SyncError> {
        let until = self.until(space)?;
        let mut signed = self.store.signed_events(space, stream)?;
        signed.retain(|signed| until.is_none_or(|until| signed.event().time.wall_ms <= until));
        Ok(signed)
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
        let mut heads: BTreeMap<DeviceId, (kernoid_core::log::Hlc, Checkpoint)> = BTreeMap::new();
        for signed in self.signed_events(space, stream)? {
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

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use kernoid_crypt::Domain;
    use serde_json::json;

    use kernoid_core::log::Clock;

    use super::*;
    use crate::store::Store;

    fn next(log: &Log, clock: &mut Clock, n: u32) -> Event {
        let (seq, prev) = log.chain_head(clock.device());
        Event::new(clock.now(now_ms()), seq, prev, &json!({ "kind": "moved", "n": n })).unwrap()
    }

    #[test]
    fn several_events_are_written_all_or_none() {
        let mut streams = Streams::open(Domain::KERNOID, "laptop".parse().unwrap(), Store::in_memory().unwrap());
        let (one, _) = streams.found_local(None, None).unwrap();
        let (two, _) = streams.found_local(None, None).unwrap();
        let (a, b) = (streams.space_stream(&one).unwrap(), streams.space_stream(&two).unwrap());
        let mut clock = Clock::new("laptop".parse().unwrap());
        let waiting = |streams: &Streams| (streams.queued(&one).unwrap(), streams.queued(&two).unwrap());
        let before = waiting(&streams);

        // Two in one stream, one in another space: the program knows the hashes before they are written.
        let mut log = Log::new();
        let first = next(&log, &mut clock, 1);
        let (hash, _) = log.insert(first.clone()).unwrap();
        let second = next(&log, &mut clock, 2);
        let other = next(&Log::new(), &mut clock, 3);
        let batch =
            [(one.clone(), a.clone(), first), (one.clone(), a.clone(), second), (two.clone(), b.clone(), other)];
        let hashes = streams.write_events(&batch).unwrap();
        assert_eq!((hashes.len(), hashes[0]), (3, hash));
        assert_eq!(waiting(&streams), (before.0 + 2, before.1 + 1));
        let log = streams.log(&one, &a).unwrap().shown;
        assert!(log.len() == 2 && log.verify().is_empty());

        // One that does not follow keeps all of them out – as does one of another device or before what is there.
        let good = next(&log, &mut clock, 4);
        let mut stranger = Clock::new("phone".parse().unwrap());
        let mut late = next(&streams.log(&two, &b).unwrap().shown, &mut clock, 5);
        late.time.wall_ms = 1;
        for bad in [batch[2].2.clone(), next(&Log::new(), &mut stranger, 6), late] {
            let refused = [(one.clone(), a.clone(), good.clone()), (two.clone(), b.clone(), bad)];
            assert!(streams.write_events(&refused).is_err());
            assert_eq!(waiting(&streams), (before.0 + 2, before.1 + 1));
            assert_eq!(streams.log(&one, &a).unwrap().shown.len(), 2);
        }

        // Nor does the store keep the first when it fails at a later one.
        streams
            .store_mut()
            .connection()
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON stream_outbox WHEN (SELECT count(*) FROM stream_events) > 3
             BEGIN SELECT RAISE(ABORT, 'full'); END",
            )
            .unwrap();
        assert!(streams.write_events(&[(one.clone(), a.clone(), good.clone())]).is_err());
        assert_eq!(streams.log(&one, &a).unwrap().shown.len(), 2);
        streams.store_mut().connection().execute_batch("DROP TRIGGER full").unwrap();
        streams.write_events(&[(one.clone(), a.clone(), good)]).unwrap();

        // What the engine writes itself comes after.
        streams.write(&one, &a, &json!({ "kind": "moved" })).unwrap();
        assert!(streams.log(&one, &a).unwrap().shown.verify().is_empty());
    }
}
