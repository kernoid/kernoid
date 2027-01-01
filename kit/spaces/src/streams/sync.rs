// SPDX-License-Identifier: MIT
//! Synchronising: the roster, the person's key, and following every stream the device can open.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kernoid_core::log::{Event, EventError};
use kernoid_core::{Sha256Hash, SpaceId, from_root, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::signed::Signed;
use kernoid_crypt::stream::{
    Device, DeviceKeyId, LinkBody, Permission, PersonId, RecordKind, Roster, RosterRecord, StreamId, StreamKey,
    StreamRecord, Token, person_key,
};
use kernoid_crypt::{EncryptionError, signed};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::{Client, Tokens, says_removed};
use super::groups::audience_of;
use super::joining::{Asking, NotLetIn};
use super::outbox::Rejected;
use super::renewing::someone_left;
use super::{AUDIENCE, Ahead, Streams};
use crate::store::streams::{Parent, StreamBackend};
use crate::{SyncError, relay_error, state_error};

/// How many streams a relay takes in one request to follow them.
const MAX_FOLLOW: usize = 1000;

/// What a synchronisation did – with what happened before and no report that was returned has told: when a synchronisation
/// broke off, or a change read what is new first ([`Streams::read_on`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamsReport {
    /// Events received – those dated too far ahead once their time has come ([`Streams::ahead`]).
    pub received: usize,
    /// What the space holds back now, by stream and author: entries that seem to be missing until their time has come. A
    /// program tells its user.
    pub ahead: Vec<Ahead>,
    /// Streams this device can now open that it could not before.
    pub new_streams: Vec<StreamId>,
    /// Devices added by invitation from here. Each is named once, by the first [`Streams::sync`] that returns a report
    /// after it came in. One that left again before that is not named. [`Streams::came_with`] says with which invitation
    /// a device came, at any time: a program that must not miss one, even if it ends before it has dealt with this
    /// report, asks that for the devices of the roster.
    pub added: Vec<DeviceKeyId>,
    /// Devices that asked with an invitation from here and that the relay refused to let in. They go on waiting and hear
    /// nothing of it; each synchronisation tries again and names them again, until the invitation has expired.
    pub not_let_in: Vec<NotLetIn>,
    /// Devices that asked with an invitation from here that lets nobody in by itself ([`Streams::invite_as`]), and that
    /// were not chosen: [`Streams::let_in`] chooses. Each synchronisation names them again while they wait.
    pub asking: Vec<Asking>,
    /// Whether this device still waits to be added.
    pub waiting: bool,
    /// Records the relay handed out that this device did not take: not authentic, not their author's to write, of a
    /// generation that had ended, or not to be opened. They are passed over – one of them does not stop the rest.
    pub refused: usize,
    /// Records that name one before them this device was not handed: something a device wrote was left out, or came
    /// out of order. What a program makes of it is its own – the relay is not to be trusted with what it shows.
    pub missing: usize,
    /// Entries of the outbox sent.
    pub sent: usize,
    /// Entries of the outbox the relay refused for good – the device lost `write`, the stream was purged, someone else
    /// renewed it in a way this device cannot follow. What they wrote stays on this device; nobody else sees it. Each is
    /// named once; one whose refusal was the error of what wrote it, as with [`Streams::write`], is not named here.
    pub rejected: Vec<Rejected>,
    /// Entries still waiting in the outbox: the relay could not be reached, or does not take them for now
    /// ([`Streams::delayed`]).
    pub queued: usize,
    /// The space is on this device alone – nothing was sent or received ([`Streams::publish`]).
    pub local: bool,
}

/// What no report that was returned has told yet: of a [`StreamsReport`] what the next synchronisation would not find
/// again by itself. Devices that came in and entries that were refused are put here in the step that settles them, the
/// rest when a report is not returned.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Untold {
    received: usize,
    new_streams: Vec<StreamId>,
    pub(super) added: Vec<DeviceKeyId>,
    refused: usize,
    missing: usize,
    sent: usize,
    pub(super) rejected: Vec<Rejected>,
}

impl Untold {
    pub(super) fn is_empty(&self) -> bool {
        *self == Untold::default()
    }
}

/// What a round of following knows of a stream from the records the node keeps of it.
#[derive(Default)]
struct Seen {
    /// The newest generation whose generation record was taken.
    begun: u32,
    /// The identities of each device's records.
    records: BTreeMap<DeviceKeyId, BTreeSet<Sha256Hash>>,
}

impl Seen {
    /// Whether a record shows that one before it was not handed out: it names one that was not, or none although its
    /// author wrote here before. That another names the same one leaves no gap – a device whose record was taken without its
    /// learning of it seals what it said again when the stream got a new generation meanwhile (KPR 0012, 11).
    fn lacks_one_before(&self, record: &StreamRecord) -> bool {
        let known = self.records.get(&record.author);
        match &record.previous {
            Some(previous) => !known.is_some_and(|known| known.contains(previous)),
            None => known.is_some(),
        }
    }
}

enum Taken {
    /// A record that is not taken: not authentic, not its author's to write, or not to be opened.
    Refused,
    Event,
    Stream(StreamId),
    /// A newer key of a stream known already.
    Key,
    Nothing,
    Later,
}

impl<B: StreamBackend> Streams<B> {
    /// The keys the roster gives this device: its person's stream, one generation per generation of the person's key –
    /// the relay makes it from the roster –, and the space stream's. Returns the person's seeds.
    pub(super) fn hold_keys(
        &mut self,
        space: &SpaceId,
        keys: &HybridKeys,
        roster: &Roster,
        me: &Device,
        report: &mut StreamsReport,
    ) -> Result<BTreeMap<u32, [u8; 32]>, SyncError> {
        let seeds = roster.person_seeds(keys)?;
        let person_stream = self.person_stream(space, &me.person);
        self.store.add_stream(space, &person_stream, true)?;
        for (generation, seed) in &seeds {
            let key = StreamKey::of_person(self.domain, &me.person, seed);
            self.store.put_stream_key(space, &person_stream, *generation, &key)?;
        }
        let space_stream = roster.space_stream().cloned().ok_or_else(|| state_error("no space stream"))?;
        for (generation, key) in roster.space_keys(keys)? {
            self.store.put_stream_key(space, &space_stream, generation, &key)?;
        }
        if self.store.add_stream(space, &space_stream, false)? {
            report.new_streams.push(space_stream);
        }
        Ok(seeds)
    }

    /// Reads the roster's new records from the relay, checks them on top of `roster` and returns the result. The last
    /// one known is asked for again: a relay without it is behind this device ([`SyncError::RelayBehind`]). With
    /// `founding`, the roster must begin with the record of that hash: what this device knows the space by. To a device
    /// that `waits` to be let in the relay hands nothing, whatever it has of the roster from relays of 0.14.0 and earlier.
    pub(super) fn fetch_roster(
        &self,
        client: &Client<'_>,
        space: &SpaceId,
        roster: &Roster,
        founding: Option<&str>,
        waits: bool,
    ) -> Result<Roster, SyncError> {
        let after = (roster.records().len() as i64 - 2).max(-1);
        let records: Vec<Value> =
            client.json("GET", &format!("/v2/spaces/{space}/roster?after={after}"), Tokens::default(), None)?;
        let mut roster = roster.clone();
        if waits && records.is_empty() {
            return Ok(roster);
        }
        let mut records = records.into_iter();
        if let Some(last) = roster.records().last() {
            let again = records.next().and_then(|record| from_root::<RosterRecord>(record.to_string().as_bytes()).ok());
            if again.as_ref().map(RosterRecord::hash) != Some(last.hash()) {
                return Err(SyncError::RelayBehind(Vec::new()));
            }
        }
        for record in records {
            let record: RosterRecord = from_root(record.to_string().as_bytes()).map_err(relay_error)?;
            roster.apply(record).map_err(|e| relay_error(format!("the roster is not valid: {e}")))?;
        }
        if let (Some(expected), Some(found)) = (founding, roster.founding())
            && found.hex() != expected
        {
            return Err(relay_error("the roster is not the one of the space this device came to"));
        }
        Ok(roster)
    }

    /// Keeps the records of `roster` beyond those of `before`. If someone left in them, every stream this device knows gets a
    /// new generation before it is written to again: marked in the same step, whatever breaks off after it.
    fn keep_roster(&mut self, space: &SpaceId, before: &Roster, roster: &Roster) -> Result<(), SyncError> {
        let new = &roster.records()[before.records().len()..];
        Ok(self.store.add_roster_records(self.domain, space, new, someone_left(new))?)
    }

    /// Synchronises a space: the roster, requests to join made with invitations from here, and every stream this
    /// device can open – following links down to streams it did not know.
    ///
    /// What waits in the outbox is sent first – once the roster is read, so that it is sealed with every stream's newest
    /// generation; what the relay refuses for good is named in [`StreamsReport::rejected`], and what cannot be sent now
    /// waits ([`StreamsReport::queued`]). A space on this device alone has nothing to synchronise
    /// ([`StreamsReport::local`]). A relay that lost what this device had from it is told of when everything else is done
    /// ([`SyncError::RelayBehind`]).
    pub fn sync(&mut self, space: &SpaceId) -> Result<StreamsReport, SyncError> {
        let mut report = StreamsReport::default();
        if let Err(error) = self.synchronise(space, &mut report) {
            self.keep_untold(space, report)?;
            return Err(error);
        }
        let mut state = self.state(space)?;
        if state.untold.is_empty() {
            return Ok(report);
        }
        let untold = std::mem::take(&mut state.untold);
        let roster = self.roster(space)?;
        report.added = untold.added;
        report.added.retain(|device| roster.device(device).is_some());
        report.rejected = untold.rejected;
        if !untold.new_streams.is_empty() {
            let here: BTreeSet<StreamId> = self.streams(space)?.into_iter().map(|state| state.stream).collect();
            let found = std::mem::take(&mut report.new_streams);
            report.new_streams = untold.new_streams.into_iter().filter(|stream| here.contains(stream)).collect();
            report.new_streams.extend(found);
        }
        report.received += untold.received;
        report.refused += untold.refused;
        report.missing += untold.missing;
        report.sent += untold.sent;
        self.save_state(space, &state)?;
        Ok(report)
    }

    /// Keeps what a report says that is not returned, for the next one.
    fn keep_untold(&self, space: &SpaceId, report: StreamsReport) -> Result<(), SyncError> {
        let StreamsReport { received, new_streams, refused, missing, sent, .. } = report;
        let new = Untold { received, new_streams, refused, missing, sent, ..Untold::default() };
        if new.is_empty() {
            return Ok(());
        }
        let mut state = self.state(space)?;
        let untold = &mut state.untold;
        untold.received += new.received;
        untold.new_streams.extend(new.new_streams);
        untold.refused += new.refused;
        untold.missing += new.missing;
        untold.sent += new.sent;
        self.save_state(space, &state)
    }

    /// As [`Streams::sync`], but for what is kept to be told ([`Untold`]).
    fn synchronise(&mut self, space: &SpaceId, report: &mut StreamsReport) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        #[cfg(feature = "peer")]
        if state.among.is_some() {
            // Among peers, others' records come through [`crate::peer`]; what this device has to do itself is done here.
            if self.view(space)?.is_some() {
                self.settle(space)?;
                self.flush_to_peers(space)?;
            }
            (report.local, report.waiting) = (true, !state.joined);
            return Ok(());
        }
        let Some(relay) = state.relay.clone() else {
            (report.local, report.queued) = (true, self.queued(space)?);
            return Ok(());
        };
        if state.asking.is_some() && !state.joined {
            self.ask(space)?;
            state = self.state(space)?;
        }
        let keys = self.device_keys(&state)?;
        let client = Client::new(&self.transport, &relay, self.domain, &keys);
        let before = self.store.roster(self.domain, space)?;
        if state.founding.is_none() {
            return Err(state_error("this device does not know what the space's roster begins with"));
        }
        let mut roster = match self.fetch_roster(&client, space, &before, state.founding.as_deref(), !state.joined) {
            // The relay hands the roster to the space's devices alone: one it no longer knows was removed.
            Err(error) if state.joined && says_removed(&error) => {
                return Err(state_error("this device was removed from the space"));
            }
            roster => roster?,
        };
        let Some(me) = roster.device(&keys.verifying().id()).cloned() else {
            self.keep_roster(space, &before, &roster)?;
            if state.joined {
                return Err(state_error("this device was removed from the space"));
            }
            report.waiting = true;
            return Ok(());
        };
        // The person's key this device made when it asked to join: the roster must give the person that one, not a
        // key of whoever added it.
        if let Some(made) = &state.person_seed {
            let seeds = roster.person_seeds(&keys)?;
            if seeds.get(&0).map(kernoid_codec::hex::encode).as_ref() != Some(made) {
                return Err(state_error("the roster gives this person a key this device did not make"));
            }
        }
        self.keep_roster(space, &before, &roster)?;
        if !state.codes.is_empty() {
            self.forget_codes(space, &roster)?;
            state = self.state(space)?;
        }
        if !state.joined || state.person.as_ref() != Some(&me.person) || state.person_seed.is_some() {
            state.joined = true;
            state.person = Some(me.person.clone());
            state.person_seed = None;
            state.asked = None;
            self.save_state(space, &state)?;
        }
        // Another person's device made this person's key (it removed one of the person's devices) and so knows its
        // seed: move on to a seed of this person's own.
        if self.rekey(space, &client, &keys, &roster, &me)? {
            roster = self.roster(space)?;
        }

        // The person's stream and the space stream.
        let seeds = self.hold_keys(space, &keys, &roster, &me, report)?;

        // Requests to join made with invitations from here.
        if !state.invited.is_empty() {
            self.admit(space, &client, &keys, &me, &mut state, report)?;
        }

        // What was held back until now.
        self.take_due(space, report)?;

        // What waits in the outbox.
        if !self.flushing {
            self.flush(space, report)?;
        }

        // Every stream this device can open, until no new one turns up.
        let mut behind = BTreeSet::new();
        loop {
            let mut more = false;
            let known = report.new_streams.len();
            self.follow(space, &client, &me.person, &seeds, report, &mut more, &mut behind)?;
            if report.new_streams.len() == known && !more {
                break;
            }
        }
        report.ahead = self.noted_ahead(space)?;
        if !behind.is_empty() {
            return Err(SyncError::RelayBehind(behind.into_iter().collect()));
        }
        report.queued = self.queued(space)?;
        Ok(())
    }

    /// Reads what is new, before a change that follows from it: as [`Streams::sync`], but streams the relay lost
    /// records of are no obstacle – what is there was read, and the next synchronisation tells of them, as it does of
    /// everything that happened here ([`StreamsReport`]). A program that never takes a report uses [`Streams::catch_up`].
    pub fn read_on(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        let mut report = StreamsReport::default();
        let result = self.synchronise(space, &mut report);
        self.keep_untold(space, report)?;
        match result {
            Err(SyncError::RelayBehind(streams)) if !streams.is_empty() => Ok(()),
            result => result,
        }
    }

    /// As [`Streams::read_on`], for a program that takes no reports of a space: what there is to tell is forgotten, also
    /// what earlier calls kept.
    pub fn catch_up(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        self.read_on(space)?;
        let mut state = self.state(space)?;
        if !state.untold.is_empty() {
            state.untold = Untold::default();
            self.save_state(space, &state)?;
        }
        Ok(())
    }

    /// Moves this device's person on to a key of its own making when the current one was made by another person's
    /// device – which removed one of the person's devices, and so knows the seed (KPR 0012, 9). The seed before is
    /// chained, so that what was linked to it stays read. Whether a record was written.
    fn rekey(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        keys: &HybridKeys,
        roster: &Roster,
        me: &Device,
    ) -> Result<bool, SyncError> {
        let Some(current) = roster.person_key(&me.person).map(|key| key.generation) else { return Ok(false) };
        let foreign = current > 0
            && roster.person_key_author(&me.person, current).is_some_and(|author| author.person != me.person);
        if !foreign {
            return Ok(false);
        }
        let Ok(seeds) = roster.person_seeds(keys) else { return Ok(false) };
        let Some(known) = seeds.get(&current) else { return Ok(false) };
        let devices: Vec<&Device> = roster.devices_of(&me.person).collect();
        let seed: [u8; 32] = kernoid_core::random();
        let Ok(next) = person_key(self.domain, space, &me.person, current + 1, &seed, Some(known), &devices) else {
            return Ok(false);
        };
        let record = roster.next(RosterRecord { person_keys: vec![next], ..RosterRecord::blank(space) }).sign(keys);
        let (status, _) = client.send(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
        )?;
        // Refused: another device of the person was first, or the roster moved on – the next round sees.
        if status != 201 {
            return Ok(false);
        }
        self.store.add_roster_record(self.domain, &record)?;
        Ok(true)
    }

    /// One round of following: what is new in every stream this device can open, with the streams newly found. The last
    /// record kept of a stream is asked for again; streams the relay does not have it of are `behind`. A stream the
    /// relay does not know at all may have been purged, so nothing is said of it.
    #[allow(clippy::too_many_arguments)]
    fn follow(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        person: &PersonId,
        seeds: &BTreeMap<u32, [u8; 32]>,
        report: &mut StreamsReport,
        more: &mut bool,
        behind: &mut BTreeSet<StreamId>,
    ) -> Result<(), SyncError> {
        let mut roster = self.roster(space)?;
        let me = client.keys.verifying().id();
        let space_stream = roster.space_stream().cloned();
        // What to ask for: every stream after what was read of it, then those the relay has more of.
        let mut wanted = VecDeque::new();
        let mut known = BTreeMap::new();
        for state in self.store.streams(space)? {
            if self.store.stream_keys(space, &state.stream)?.is_empty() {
                continue;
            }
            let mut after = state.position;
            if let Some((position, canonical)) = self.store.last_stream_record(space, &state.stream)? {
                // One this device wrote may lie beyond what it has read.
                after = if position == after { after - 1 } else { after };
                known.insert(state.stream.clone(), (state.position, position, canonical));
            }
            wanted.push_back((state.stream, after));
        }
        while !wanted.is_empty() {
            let page: Vec<(StreamId, i64)> = wanted.drain(..wanted.len().min(MAX_FOLLOW)).collect();
            let answer = self.ask_for(space, client, &page)?;
            // The roster is read again once an answer at most, however many records name a position beyond it: read after
            // the answer, it has every position an honest author can have seen.
            let mut refreshed = false;
            let mut unfinished = Vec::new();
            for (stream, result) in answer["streams"].as_object().into_iter().flatten() {
                let Ok(stream) = stream.parse::<StreamId>() else { continue };
                let Some(records) = result["records"].as_array() else { continue };
                let mut records = records.as_slice();
                let Some((_, after)) = page.iter().find(|(asked, _)| *asked == stream) else { continue };
                let last = records.last().and_then(|item| item["position"].as_i64()).unwrap_or(*after);
                if result["more"].as_bool() == Some(true) {
                    unfinished.push((stream.clone(), last, last > *after));
                }
                if let Some((read, position, canonical)) = known.remove(&stream) {
                    let at = |item: &Value| item["position"].as_i64().unwrap_or(0);
                    // Beyond the answer's end when there is more; before what was read when that ended with a refused one.
                    let reached =
                        result["more"].as_bool() != Some(true) || records.last().is_some_and(|r| at(r) >= position);
                    let same = |item: &Value| {
                        from_root::<StreamRecord>(item["record"].to_string().as_bytes())
                            .is_ok_and(|record| to_root(&record).is_ok_and(|record| record == canonical))
                    };
                    if position >= read && reached && !records.iter().any(|item| at(item) == position && same(item)) {
                        behind.insert(stream.clone());
                    }
                    records = &records[records.partition_point(|item| at(item) <= read)..];
                }
                if records.is_empty() {
                    continue;
                }
                // The audience before these records: whoever is not in it after them has left.
                let before = self.audience(space, &stream)?;
                // The space stream's keys are the roster's: its generation records bring none.
                let chained = space_stream.as_ref() != Some(&stream);
                if chained {
                    self.unchain(space, &stream, &roster, records)?;
                }
                let mut seen: Option<Seen> = None;
                let mut events = false;
                for item in records {
                    let position = item["position"].as_i64().unwrap_or(0);
                    let Ok(record) = from_root::<StreamRecord>(item["record"].to_string().as_bytes()) else {
                        report.refused += 1;
                        self.store.set_position(space, &stream, position)?;
                        continue;
                    };
                    // Written by a device that had seen more of the roster than this one has: read the roster again –
                    // for this round alone; the next synchronisation takes its records in, with what follows from them.
                    if record.at >= roster.records().len() as u64 && !refreshed {
                        roster = self.fetch_roster(client, space, &roster, None, false)?;
                        refreshed = true;
                    }
                    // Not its author's: passed over, and not kept.
                    let Some(author) = self.author(space, &stream, &roster, &record) else {
                        report.refused += 1;
                        self.store.set_position(space, &stream, position)?;
                        continue;
                    };
                    let seen = self.seen(space, &stream, position, &mut seen)?;
                    // A generation that has ended in the relay's order: what is of it after that is written with a key
                    // someone was to lose, and not taken.
                    let ended = record.kind != RecordKind::Sealed
                        && record.kind != RecordKind::Generation
                        && seen.begun > record.generation;
                    let missing = author.id != me && seen.lacks_one_before(&record);
                    let taken = if ended {
                        Taken::Refused
                    } else {
                        match self.take(space, client, &stream, &roster, &author, person, seeds, &record, chained) {
                            Ok(taken) => taken,
                            // What does not open, or opens to what is not an event or a link, is passed over.
                            Err(SyncError::Encryption(_) | SyncError::Event(_)) => Taken::Refused,
                            Err(error) => return Err(error),
                        }
                    };
                    let refused = matches!(taken, Taken::Refused);
                    match taken {
                        Taken::Event => {
                            report.received += 1;
                            events = true;
                        }
                        Taken::Stream(child) => report.new_streams.push(child),
                        Taken::Key => *more = true,
                        Taken::Nothing => {}
                        Taken::Refused => report.refused += 1,
                        // A key this device does not have yet: read on from here once a link brings it.
                        Taken::Later => {
                            unfinished.retain(|(unfinished, ..)| *unfinished != stream);
                            break;
                        }
                    }
                    if missing {
                        report.missing += 1;
                    }
                    seen.records.entry(author.id).or_default().insert(record.id);
                    if record.kind == RecordKind::Generation && !refused {
                        seen.begun = seen.begun.max(record.generation);
                    }
                    self.store.put_stream_record(space, &stream, position, &to_root(&record).expect("canonical"))?;
                    self.store.set_position(space, &stream, position)?;
                }
                // A new audience: whoever left it is no longer linked, and what lies below gets new keys.
                if events {
                    self.reconcile(space, &stream, before.as_ref(), true)?;
                }
            }
            // The relay gives a part of what is new at a time – of the streams it did not come to, nothing. One that says
            // there is more and gives nothing of any stream is not asked for ever.
            if unfinished.iter().any(|(.., grew)| *grew) || !wanted.is_empty() {
                wanted.extend(unfinished.into_iter().map(|(stream, last, _)| (stream, last)));
            }
        }
        Ok(())
    }

    /// What the relay has of streams, each after a position, read with the newest key this device holds of it.
    fn ask_for(&self, space: &SpaceId, client: &Client<'_>, streams: &[(StreamId, i64)]) -> Result<Value, SyncError> {
        let mut asked = Vec::new();
        for (stream, after) in streams {
            let keys = self.store.stream_keys(space, stream)?;
            let Some((generation, key)) = keys.iter().next_back() else { continue };
            asked.push(json!({
                "stream": stream, "after": after,
                "read": key.token_text(self.domain, Token::Read, stream, *generation),
            }));
        }
        client.json(
            "POST",
            &format!("/v2/spaces/{space}/follow"),
            Tokens::default(),
            Some(serde_json::to_vec(&asked).expect("JSON")),
        )
    }

    /// What the records this node keeps of a stream before a position say – read once a round. What it wrote itself may
    /// lie beyond what it has read: a generation of its own ends nothing that the relay had before it.
    fn seen<'s>(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        before: i64,
        seen: &'s mut Option<Seen>,
    ) -> Result<&'s mut Seen, SyncError> {
        if seen.is_none() {
            let mut known = Seen::default();
            for (position, canonical) in self.store.stream_records(space, stream)? {
                if position >= before {
                    break;
                }
                let Ok(record) = from_root::<StreamRecord>(&canonical) else { continue };
                if record.kind == RecordKind::Generation {
                    known.begun = known.begun.max(record.generation);
                }
                known.records.entry(record.author).or_default().insert(record.id);
            }
            *seen = Some(known);
        }
        Ok(seen.as_mut().expect("just set"))
    }

    /// The device a record is of, if it is authentic: a device of the roster with `write` at the position the record
    /// names, which signed it.
    fn author(&self, space: &SpaceId, stream: &StreamId, roster: &Roster, record: &StreamRecord) -> Option<Device> {
        let author = roster.device_at(&record.author, record.at)?;
        (author.may(Permission::Write)
            && record.space == *space
            && record.stream == *stream
            && record.is_authentic(self.domain, &author))
        .then_some(author)
    }

    /// Keys of older generations from newer ones this device holds, out of the generation records among `records`
    /// (each seals the key before with its own) – what a device linked to a newer generation only reads back with: a
    /// person taken into a group again. The records are checked as [`Streams::take`] checks them; one that is not
    /// authentic or does not open brings no key.
    fn unchain(&self, space: &SpaceId, stream: &StreamId, roster: &Roster, records: &[Value]) -> Result<(), SyncError> {
        let mut generations = Vec::new();
        for item in records {
            let Ok(record) = from_root::<StreamRecord>(item["record"].to_string().as_bytes()) else { continue };
            if record.kind != RecordKind::Generation
                || record.generation == 0
                || self.author(space, stream, roster, &record).is_none()
            {
                continue;
            }
            generations.push(record);
        }
        generations.sort_by_key(|record| std::cmp::Reverse(record.generation));
        for record in generations {
            let keys = self.store.stream_keys(space, stream)?;
            if let Some(key) = keys.get(&record.generation)
                && !keys.contains_key(&(record.generation - 1))
                && let Ok(previous) = record.open_generation(key)
            {
                self.store.put_stream_key(space, stream, record.generation - 1, &previous)?;
            }
        }
        Ok(())
    }

    /// What a received record brings.
    #[allow(clippy::too_many_arguments)]
    fn take(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        stream: &StreamId,
        roster: &Roster,
        author: &Device,
        person: &PersonId,
        seeds: &BTreeMap<u32, [u8; 32]>,
        record: &StreamRecord,
        chained: bool,
    ) -> Result<Taken, SyncError> {
        let keys = self.store.stream_keys(space, stream)?;
        if record.kind == RecordKind::Sealed {
            let Some(seed) = seeds.get(&record.generation) else { return Ok(Taken::Nothing) };
            let Ok(body) = record.open_sealed(&HybridKeys::from_seed(self.domain, *seed)) else {
                return Ok(Taken::Refused);
            };
            return self.learn(space, client, roster, &body, Parent::Person(person.clone()));
        }
        let Some(key) = keys.get(&record.generation) else { return Ok(Taken::Later) };
        match record.kind {
            RecordKind::Event => {
                let canonical = record.open_event(key, roster)?;
                // A signed event (KPR 0013, 1) is kept as it came, its event is what the log holds; `open_event`
                // checked that its signer is the record's author.
                let event = if signed::is_signed(&canonical) {
                    Signed::read(&canonical)
                        .map_err(|_| SyncError::Encryption(EncryptionError::Format("a signed event")))?
                        .event()
                        .clone()
                } else {
                    Event::read(&canonical)?
                };
                // Who names a group's members is one of them: someone taken out does not write themself back in
                // (what the members may beyond that is the program's, KPR 0012, 8).
                if event.kind == AUDIENCE {
                    if audience_of(&event).is_none() {
                        return Ok(Taken::Refused);
                    }
                    if self.audience(space, stream)?.is_some_and(|members| !members.contains(&author.person)) {
                        return Ok(Taken::Refused);
                    }
                }
                let hash = Sha256Hash::of(&event.to_canonical().map_err(EventError::from)?);
                let held = self.holds_back(space, stream, &event.time)?;
                Ok(if self.store.add_stream_event(space, stream, &hash.to_string(), &canonical)? && !held {
                    Taken::Event
                } else {
                    Taken::Nothing
                })
            }
            RecordKind::Generation => {
                if chained && record.generation > 0 {
                    let previous = record.open_generation(key)?;
                    self.store.put_stream_key(space, stream, record.generation - 1, &previous)?;
                }
                Ok(Taken::Nothing)
            }
            RecordKind::Link => {
                let body = record.open_link(key)?;
                self.learn(space, client, roster, &body, Parent::Stream(stream.clone()))
            }
            RecordKind::Sealed => unreachable!("handled above"),
        }
    }

    /// Takes a key a link brings – if it is the stream's. A link is what its writer says: any device with `write`
    /// seals one into anyone's stream. So a key is taken only when the stream's own records vouch for it: a newer
    /// generation of a stream this device reads must lead back, through the generation records, to the key it holds;
    /// a stream it does not read yet, or an older generation, must be one the relay keeps under that key's read token.
    /// The space stream and persons' streams take their keys from the roster alone.
    fn learn(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        roster: &Roster,
        body: &LinkBody,
        parent: Parent,
    ) -> Result<Taken, SyncError> {
        let Ok(key) = <[u8; 32]>::try_from(body.key.0.as_slice()) else { return Ok(Taken::Refused) };
        let key = StreamKey(key);
        let of_roster = roster.space_stream() == Some(&body.stream)
            || roster
                .records()
                .iter()
                .flat_map(|record| &record.add_persons)
                .any(|person| StreamId::of_person(self.domain, space, &person.id) == body.stream);
        if of_roster {
            return Ok(Taken::Refused);
        }
        let held = self.store.stream_keys(space, &body.stream)?;
        let known = held.contains_key(&body.generation);
        match (held.get(&body.generation), held.iter().next_back()) {
            (Some(held), _) if *held != key => return Ok(Taken::Refused),
            (Some(_), _) => {}
            (None, Some((newest, newest_key))) if body.generation > *newest => {
                let Some(chain) = self.chain_down(
                    space,
                    client,
                    roster,
                    &body.stream,
                    (body.generation, &key),
                    (*newest, newest_key),
                )?
                else {
                    return Ok(Taken::Refused);
                };
                for (generation, key) in chain {
                    self.store.put_stream_key(space, &body.stream, generation, &key)?;
                }
            }
            (None, _) => {
                let read = key.token_text(self.domain, Token::Read, &body.stream, body.generation);
                let (status, answer) = client.send(
                    "GET",
                    &format!("/v2/spaces/{space}/streams/{}/records?after=0&limit=1", body.stream),
                    Tokens { read: Some(read), ..Tokens::default() },
                    None,
                )?;
                match status {
                    200 => self.store.put_stream_key(space, &body.stream, body.generation, &key)?,
                    403 | 404 => return Ok(Taken::Refused),
                    _ => return Err(Client::refused(status, &answer)),
                }
            }
        }
        self.store.add_parent(space, &body.stream, &parent)?;
        let new_stream = self.store.add_stream(space, &body.stream, false)?;
        // A new stream, or a new generation of one: either may hold records this device could not read before.
        Ok(match (new_stream, known) {
            (true, _) => Taken::Stream(body.stream.clone()),
            (false, false) => Taken::Key,
            (false, true) => Taken::Nothing,
        })
    }

    /// The keys from a newer generation `to` a link brings down to the generation `from` this device holds, through
    /// the stream's generation records at the relay (read with the new key's token): each seals the key before. None
    /// unless the chain ends at the very key held – only who held that key could have made it.
    fn chain_down(
        &self,
        space: &SpaceId,
        client: &Client<'_>,
        roster: &Roster,
        stream: &StreamId,
        to: (u32, &StreamKey),
        from: (u32, &StreamKey),
    ) -> Result<Option<Vec<(u32, StreamKey)>>, SyncError> {
        let read = to.1.token_text(self.domain, Token::Read, stream, to.0);
        let mut after = self.store.stream(space, stream)?.map_or(0, |state| state.position);
        let mut generations: BTreeMap<u32, StreamRecord> = BTreeMap::new();
        // At most this many pages: a stream with more between two keys of one device is read on later.
        for _ in 0..64 {
            let (status, answer) = client.send(
                "GET",
                &format!("/v2/spaces/{space}/streams/{stream}/records?after={after}"),
                Tokens { read: Some(read.clone()), ..Tokens::default() },
                None,
            )?;
            if status == 403 || status == 404 {
                return Ok(None);
            }
            if status != 200 {
                return Err(Client::refused(status, &answer));
            }
            let answer: Value = serde_json::from_slice(&answer).map_err(relay_error)?;
            for item in answer["records"].as_array().into_iter().flatten() {
                after = after.max(item["position"].as_i64().unwrap_or(after));
                let Ok(record) = from_root::<StreamRecord>(item["record"].to_string().as_bytes()) else { continue };
                if record.kind == RecordKind::Generation
                    && record.generation > from.0
                    && record.generation <= to.0
                    && self.author(space, stream, roster, &record).is_some()
                {
                    generations.entry(record.generation).or_insert(record);
                }
            }
            if answer["more"].as_bool() != Some(true) || generations.len() as u32 == to.0 - from.0 {
                break;
            }
        }
        let mut chain = Vec::new();
        let mut key = to.1.clone();
        for generation in (from.0 + 1..=to.0).rev() {
            let Some(previous) = generations.get(&generation).and_then(|record| record.open_generation(&key).ok())
            else {
                return Ok(None);
            };
            chain.push((generation, key));
            key = previous;
        }
        Ok((key == *from.1).then_some(chain))
    }
}
