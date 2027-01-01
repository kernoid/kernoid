// SPDX-License-Identifier: MIT
//! Events dated ahead of this device's clock (KPR 0012, 12). At a relay – which takes a request only from a device whose
//! clock is right – those more than a day ahead are kept and not shown until their time has come: every device then
//! shows the same again, in whatever order it got them, and no clock goes along with a false one. Nothing is noted of an
//! event itself; whether it is held back follows from its time whenever a log is read.

use std::collections::BTreeMap;

use kernoid_core::log::{Clock, DeviceId, EventHash, Hlc, Log};
use kernoid_core::{MAX_SAFE_INTEGER, SpaceId};
use kernoid_crypt::stream::{PersonId, Roster, StreamId};

use super::sync::StreamsReport;
use super::{State, Streams};
use crate::store::streams::StreamBackend;
use crate::{SyncError, now_ms};

/// How far ahead of this device's clock an event is still taken, in milliseconds.
const AHEAD: u64 = 24 * 60 * 60 * 1000;

/// How old the note of this device's clock in a space gets before a synchronisation renews it, in milliseconds.
const NOTED: u64 = 60 * 60 * 1000;

/// Events one device dated more than a day ahead of this device's clock in a stream ([`Streams::ahead`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ahead {
    pub stream: StreamId,
    /// The author of the events: a name in the roster, or of signed events the name of the key.
    pub device: DeviceId,
    /// Whose device it is; none if devices of several persons had the name.
    pub person: Option<PersonId>,
    /// How many events.
    pub events: usize,
    /// The time of the last of them, in milliseconds since 1970.
    pub time: u64,
    /// Whether they are held back; among peers and in a space on this device alone they are shown.
    pub held: bool,
}

/// The events of a stream on this device ([`Streams::log`]): those that are shown, and those dated more than a day ahead of
/// its clock, which a space at a relay holds back until their time has come.
///
/// What is held back can be honest: written by a device whose clock was wrong, or by one of an earlier version that
/// went along with a false time. A program that shows only `shown` says that something is missing, above all where it adds
/// up, and never takes what is held back for deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamLog {
    /// What counts, in the order of its times.
    pub shown: Log,
    /// What does not count yet, as its authors wrote it. Empty among peers and in a space on this device alone, where everything
    /// is shown. Nothing of it is to be written once more: it comes in itself when its time has come.
    pub held_back: Log,
}

impl StreamLog {
    /// Everything there is, in the order of its times – false ones among them.
    pub fn all(mut self) -> Log {
        self.shown.merge(&self.held_back);
        self.shown
    }
}

/// Up to which time events of a space are shown; no limit without a relay: nobody vouches for this device's clock there.
fn limit(state: &State) -> Option<u64> {
    (state.relay.is_some() && state.among.is_none()).then(|| now_ms().max(state.clock).saturating_add(AHEAD))
}

fn shown(time: &Hlc, until: Option<u64>) -> bool {
    until.is_none_or(|until| time.wall_ms <= until)
}

/// The latest time in a log that is shown.
pub(super) fn latest(log: &Log, until: Option<u64>) -> Option<&Hlc> {
    log.latest()
        .filter(|time| shown(time, until))
        .or_else(|| log.hashes().filter_map(|hash| Some(&log.get(hash)?.time)).filter(|time| shown(time, until)).max())
}

/// Whether a time is the last there is. Of two such the device's name would decide which is later: nothing is.
pub(super) fn is_last(time: &Hlc) -> bool {
    (time.wall_ms, time.counter) == (MAX_SAFE_INTEGER, u32::MAX)
}

/// Refuses a new event if none can come after the latest one there.
pub(super) fn check_follows(time: &Hlc, latest: Option<&Hlc>) -> Result<(), SyncError> {
    let Some(latest) = latest else { return Ok(()) };
    if is_last(latest) || time <= latest {
        return Err(SyncError::ClockExhausted);
    }
    Ok(())
}

/// The person whose device wrote under a name; none if that is not certain.
fn person_of(roster: &Roster, device: &DeviceId) -> Option<PersonId> {
    let added = roster.records().iter().flat_map(|record| &record.add_devices);
    let mut persons =
        added.filter(|known| known.device == *device || known.id.hex() == device.as_str()).map(|known| &known.person);
    let person = persons.next()?;
    persons.all(|other| other == person).then(|| person.clone())
}

impl<B: StreamBackend> Streams<B> {
    /// Up to which time events of a space are shown.
    pub(super) fn until(&self, space: &SpaceId) -> Result<Option<u64>, SyncError> {
        if self.store.space_state(space)?.is_none() {
            return Ok(None);
        }
        Ok(limit(&self.state(space)?))
    }

    /// The events of a stream, those held back apart.
    pub(super) fn log_apart(&self, space: &SpaceId, stream: &StreamId) -> Result<StreamLog, SyncError> {
        let log = self.store.stream_log(space, stream)?;
        // The limit is never lower than this: nearly always there is nothing to look up.
        if log.latest().is_none_or(|latest| shown(latest, Some(now_ms().saturating_add(AHEAD)))) {
            return Ok(StreamLog { shown: log, held_back: Log::new() });
        }
        apart(log, self.until(space)?)
    }

    /// Where this device's chain in a stream goes on: the `seq` and `prev` of its next event for
    /// [`Streams::write_events`]. It counts events of this device that are held back, too ([`StreamLog`]).
    pub fn chain_head(&self, space: &SpaceId, stream: &StreamId) -> Result<(u64, Option<EventHash>), SyncError> {
        Ok(self.store.stream_log(space, stream)?.chain_head(&self.device))
    }

    /// The events dated more than a day ahead of this device's clock, by stream and author – this device's own among
    /// them, if its clock was wrong. At a relay they are held back ([`StreamLog`]), and every synchronisation names them
    /// ([`StreamsReport::ahead`]). What a program makes of it – naming the member, removing it – is its own. It reads every log.
    pub fn ahead(&self, space: &SpaceId) -> Result<Vec<Ahead>, SyncError> {
        self.ahead_in(space, self.streams(space)?.into_iter().map(|state| state.stream))
    }

    /// What is held back now, by what was noted of it.
    pub(super) fn noted_ahead(&self, space: &SpaceId) -> Result<Vec<Ahead>, SyncError> {
        let noted = self.state(space)?.ahead;
        if noted.is_empty() { Ok(Vec::new()) } else { self.ahead_in(space, noted.into_keys()) }
    }

    fn ahead_in(&self, space: &SpaceId, streams: impl Iterator<Item = StreamId>) -> Result<Vec<Ahead>, SyncError> {
        let limit = self.until(space)?;
        let until = Some(limit.unwrap_or_else(|| now_ms().saturating_add(AHEAD)));
        let roster = self.roster(space)?;
        let mut found = Vec::new();
        for stream in streams {
            let log = self.store.stream_log(space, &stream)?;
            let mut devices: BTreeMap<&DeviceId, (usize, u64)> = BTreeMap::new();
            for event in log.hashes().filter_map(|hash| log.get(hash)).filter(|event| !shown(&event.time, until)) {
                let (events, time) = devices.entry(event.device()).or_default();
                *events += 1;
                *time = event.time.wall_ms.max(*time);
            }
            found.extend(devices.into_iter().map(|(device, (events, time))| Ahead {
                stream: stream.clone(),
                device: device.clone(),
                person: person_of(&roster, device),
                events,
                time,
                held: limit.is_some(),
            }));
        }
        Ok(found)
    }

    /// The clock for the next event of `device` – this one's name or its key's – after `latest`. This device's goes on from
    /// what it wrote elsewhere, unless another space drew it along.
    pub(super) fn clock_after(&self, device: &DeviceId, latest: Option<&Hlc>, until: Option<u64>) -> Clock {
        let goes_on = *device == self.device && shown(&self.clock.clone().now(0), until);
        let mut clock = if goes_on { self.clock.clone() } else { Clock::new(device.clone()) };
        if let Some(latest) = latest {
            clock.observe(latest, now_ms());
        }
        clock
    }

    /// Goes on from `clock` – not from one that was drawn along: other spaces have nothing to do with it.
    pub(super) fn keep_clock(&mut self, clock: Clock) {
        if shown(&clock.clone().now(0), Some(now_ms().saturating_add(AHEAD))) {
            self.clock = clock;
        }
    }

    /// Whether an event that arrived is held back; notes when to look at its stream again.
    pub(super) fn holds_back(&self, space: &SpaceId, stream: &StreamId, time: &Hlc) -> Result<bool, SyncError> {
        if shown(time, Some(now_ms().saturating_add(AHEAD))) {
            return Ok(false);
        }
        let mut state = self.state(space)?;
        if shown(time, limit(&state)) {
            return Ok(false);
        }
        state.clock = state.clock.max(now_ms());
        let first = state.ahead.entry(stream.clone()).or_insert(time.wall_ms);
        *first = time.wall_ms.min(*first);
        self.save_state(space, &state)?;
        Ok(true)
    }

    /// Takes in what was held back and whose time has come, as if it arrived now. Called when the relay just took a
    /// request: this device's clock is right, and is noted – should it fall back later, nothing shown disappears.
    pub(super) fn take_due(&mut self, space: &SpaceId, report: &mut StreamsReport) -> Result<(), SyncError> {
        let state = self.state(space)?;
        let now = now_ms().max(state.clock);
        let first = state.clock == 0;
        if !first && state.ahead.is_empty() && now < state.clock.saturating_add(NOTED) {
            return Ok(());
        }
        let (before, until) = (Some(state.clock.saturating_add(AHEAD)), Some(now.saturating_add(AHEAD)));
        let streams: Vec<StreamId> = if first {
            // A store of an earlier version may have such events.
            self.store.streams(space)?.into_iter().map(|state| state.stream).collect()
        } else {
            state.ahead.iter().filter(|(_, time)| Some(**time) <= until).map(|(stream, _)| stream.clone()).collect()
        };
        let mut next = BTreeMap::new();
        let mut received = 0;
        for stream in &streams {
            let log = self.store.stream_log(space, stream)?;
            let events = || log.hashes().filter_map(|hash| Some((hash, log.get(hash)?)));
            if let Some(time) = events().map(|(_, e)| &e.time).filter(|time| !shown(time, until)).min() {
                next.insert(stream.clone(), time.wall_ms);
            }
            if first {
                continue;
            }
            let mut due = 0;
            for (hash, _) in events().filter(|(_, e)| !shown(&e.time, before) && shown(&e.time, until)) {
                // It is there and stays as it is; a backend that notes what changed hears of it.
                let canonical = log.canonical(hash).expect("listed");
                self.store.add_stream_event(space, stream, &hash.to_string(), canonical)?;
                due += 1;
            }
            if due > 0 {
                received += due;
                let audience = super::groups::newest_audience(&apart(log, before)?.shown, &[]);
                self.reconcile(space, stream, audience.as_ref(), true)?;
            }
        }
        let mut state = self.state(space)?;
        state.clock = now;
        state.ahead.retain(|stream, _| !streams.contains(stream));
        state.ahead.extend(next);
        self.save_state(space, &state)?;
        // Only now: what breaks off before is looked at again, and would count twice.
        report.received += received;
        Ok(())
    }
}

/// The events of a log up to a time, and those after it.
fn apart(log: Log, until: Option<u64>) -> Result<StreamLog, SyncError> {
    if log.latest().is_none_or(|latest| shown(latest, until)) {
        return Ok(StreamLog { shown: log, held_back: Log::new() });
    }
    let mut out = StreamLog::default();
    for hash in log.hashes() {
        let Some(event) = log.get(hash) else { continue };
        let side = if shown(&event.time, until) { &mut out.shown } else { &mut out.held_back };
        side.receive(log.canonical(hash).expect("listed"))?;
    }
    Ok(out)
}
