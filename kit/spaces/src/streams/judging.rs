// SPDX-License-Identifier: MIT
//! Which records of others a device takes among peers (KPR 0012, 18): by the roster's line and by cuts, never by who
//! brought them or when.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_core::log::{Event, EventError};
use kernoid_core::{Sha256Hash, SpaceId, from_root};
use kernoid_crypt::signed::{self, Signed};
use kernoid_crypt::stream::{
    Device, LinkBody, Permission, RecordKind, RosterRecord, StreamId, StreamKey, StreamRecord,
};
use serde::Serialize;
use serde_json::{Value, json};

use super::Streams;
use super::peers::{CUT, PURGE, PeerReport, View};
use crate::store::peers::{Kept, Verdict};
use crate::store::streams::{Parent, StreamBackend};
use crate::{SyncError, state_error};

/// How many records a device keeps aside in a space (KPR 0012, 21).
const MOST_ASIDE: usize = 100_000;

/// What a record holds.
enum Content {
    /// Nothing for this device: sealed to someone else, or not what it says it is.
    Nothing,
    Event {
        event: Event,
        canonical: Vec<u8>,
    },
    Link {
        body: LinkBody,
        parent: Parent,
    },
}

pub(super) fn hash_of(event: &Event) -> Result<Sha256Hash, SyncError> {
    Ok(Sha256Hash::of(&event.to_canonical().map_err(EventError::from)?))
}

/// The record a cut names, and – of a cut for a person's stream, written into the space stream – that stream.
pub(super) fn cut_of(event: &Event) -> (Option<Sha256Hash>, Option<StreamId>) {
    if event.kind != CUT {
        return (None, None);
    }
    let text = |name: &str| event.members.get(name).and_then(Value::as_str);
    (text("last").and_then(|last| last.parse().ok()), text("stream").and_then(|stream| stream.parse().ok()))
}

impl<B: StreamBackend> Streams<B> {
    /// Takes records of the roster and of streams another device – or this one – hands over: all of them as a whole.
    /// Those that are not authentic are counted and passed over; about the others the rules decide.
    pub(crate) fn absorb(
        &mut self,
        space: &SpaceId,
        roster: Vec<RosterRecord>,
        records: Vec<Vec<u8>>,
    ) -> Result<PeerReport, SyncError> {
        self.whole(space, |streams| {
            let mut report = PeerReport::default();
            let mut judge: BTreeSet<StreamId> = streams.take_roster(space, roster, &mut report)?;
            for canonical in records {
                streams.take_record(space, canonical, &mut judge, &mut report)?;
            }
            streams.judge_all(space, judge, &mut report)?;
            Ok(report)
        })
    }

    /// Takes records of the roster; the streams whose records have to be judged again.
    fn take_roster(
        &mut self,
        space: &SpaceId,
        records: Vec<RosterRecord>,
        report: &mut PeerReport,
    ) -> Result<BTreeSet<StreamId>, SyncError> {
        if records.is_empty() {
            return Ok(BTreeSet::new());
        }
        let before = self.peer_view(space)?;
        let mut tree = before.tree.clone();
        let mut added = false;
        for record in records {
            match tree.insert(record.clone()) {
                Ok(true) => {
                    self.peers()?.add_peer_roster(&record)?;
                    added = true;
                }
                Ok(false) => {}
                Err(_) => report.refused += 1,
            }
        }
        if !added {
            return Ok(BTreeSet::new());
        }
        let view = self.view_of(space, &self.state(space)?, tree)?;
        let (old, new) = (before.resolved(), view.resolved());
        if old.line.head() != new.line.head() || old.suspended != new.suspended {
            report.roster = true;
        }
        self.peers()?.set_roster(space, new.line.records())?;
        // Where the line only went on, what steady writers wrote stays as it is; positions of another line are other ones.
        let goes_on = new.line.records().get(old.line.records().len() - 1).map(RosterRecord::hash) == old.line.head();
        let steady: Vec<_> = new
            .line
            .devices()
            .map(|device| device.id)
            .filter(|device| goes_on && new.is_member(device) && new.always_wrote(device))
            .collect();
        self.views.lock().expect("no panic while held").insert(space.clone(), Some(std::sync::Arc::new(view)));
        self.keep_own_streams(space)?;
        let mut judge: BTreeSet<StreamId> = self.peers()?.streams_of_others(space, &steady)?.into_iter().collect();
        judge.extend(self.peers()?.unsettled_streams(space)?);
        Ok(judge)
    }

    fn take_record(
        &mut self,
        space: &SpaceId,
        canonical: Vec<u8>,
        judge: &mut BTreeSet<StreamId>,
        report: &mut PeerReport,
    ) -> Result<(), SyncError> {
        let view = self.peer_view(space)?;
        let Ok(record) = from_root::<StreamRecord>(&canonical) else {
            report.refused += 1;
            return Ok(());
        };
        let stream = record.stream.clone();
        if self.peers()?.has_peer_record(space, &stream, &record.id)? {
            return Ok(());
        }
        let inbox = view.tree.is_inbox(&stream);
        let fits = record.space == *space
            && record.kind != RecordKind::Generation
            && (record.kind == RecordKind::Sealed) == inbox
            && (inbox || self.store.has_stream(space, &stream)?);
        let authors = view.tree.devices_ever(&record.author);
        if !fits || !authors.first().is_some_and(|author| record.is_authentic(self.domain, author)) {
            report.refused += 1;
            return Ok(());
        }
        let content = self.content(space, &view, &record, &authors)?;
        let resolved = view.resolved();
        let rightly = resolved.wrote_rightly(&record.author, record.at);
        let kept = described(&record, content.as_ref(), if rightly { Verdict::Taken } else { Verdict::Aside })?;
        // Of a purged stream only what says so, and cuts, are kept.
        let purging = !inbox && self.is_purging(space, &stream)?;
        if purging && !kept.purge && kept.cut.is_none() && kept.opened {
            return Ok(());
        }
        if !rightly && self.peers()?.count_aside(space)? >= MOST_ASIDE {
            let mut state = self.state(space)?;
            if let Some(among) = state.among.as_mut().filter(|among| !among.dropped) {
                among.dropped = true;
                self.save_state(space, &state)?;
            }
            return Ok(());
        }
        let size = canonical.len() as u64;
        let makes_room = rightly && (kept.purge || kept.cut.is_some());
        if !self.has_room_for_record(space, &record.author, size, makes_room)? {
            report.left = Some(report.left.map_or(size, |least| least.min(size)));
            return Ok(());
        }
        self.peers()?.add_peer_record(space, &stream, &kept, &canonical)?;
        self.count_record(space, &record.author, size);
        report.received += 1;
        if !rightly || kept.cut.is_some() || kept.purge {
            judge.insert(stream);
        } else if let Some(content) = content {
            self.show(space, &stream, content, judge, report)?;
        }
        Ok(())
    }

    /// Opens a record; none if no key this device holds opens it.
    fn content(
        &self,
        space: &SpaceId,
        view: &View,
        record: &StreamRecord,
        authors: &[Device],
    ) -> Result<Option<Content>, SyncError> {
        if record.kind == RecordKind::Sealed {
            if view.inbox.as_ref() != Some(&record.stream) {
                return Ok(Some(Content::Nothing));
            }
            let Some(person) = self.state(space)?.person else { return Ok(None) };
            return Ok(view
                .person_keys
                .get(&record.generation)
                .into_iter()
                .flatten()
                .find_map(|keys| record.open_sealed(keys).ok())
                .map(|body| Content::Link { body, parent: Parent::Person(person) }));
        }
        for key in self.keys_to_try(space, &record.stream, record.generation, view)? {
            if record.open(&key).is_err() {
                continue;
            }
            return Ok(Some(match record.kind {
                RecordKind::Link => match record.open_link(&key) {
                    Ok(body) => Content::Link { body, parent: Parent::Stream(record.stream.clone()) },
                    Err(_) => Content::Nothing,
                },
                _ => authors
                    .iter()
                    .find_map(|author| record.open_event_of(self.domain, &key, Some(author)).ok())
                    .and_then(|canonical| {
                        let event = if signed::is_signed(&canonical) {
                            Signed::read(&canonical).ok()?.event().clone()
                        } else {
                            Event::read(&canonical).ok()?
                        };
                        Some(Content::Event { event, canonical })
                    })
                    .unwrap_or(Content::Nothing),
            }));
        }
        Ok(None)
    }

    /// Lets a taken record have its effect.
    fn show(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        content: Content,
        judge: &mut BTreeSet<StreamId>,
        report: &mut PeerReport,
    ) -> Result<(), SyncError> {
        match content {
            Content::Event { event, canonical } => {
                self.store.add_stream_event(space, stream, &hash_of(&event)?.to_string(), &canonical)?;
            }
            Content::Link { body, parent } => self.learn_root(space, &body, parent, judge, report)?,
            Content::Nothing => {}
        }
        Ok(())
    }

    /// Takes what a link brings: the root of a stream, if the stream is named after it (KPR 0012, 19); or, of the space
    /// stream, a key a losing branch of the roster names.
    fn learn_root(
        &mut self,
        space: &SpaceId,
        body: &LinkBody,
        parent: Parent,
        judge: &mut BTreeSet<StreamId>,
        report: &mut PeerReport,
    ) -> Result<(), SyncError> {
        let Ok(key) = <[u8; 32]>::try_from(body.key.0.as_slice()).map(StreamKey) else {
            report.refused += 1;
            return Ok(());
        };
        let view = self.peer_view(space)?;
        if body.stream == *view.space_stream() {
            let read = key.read_hash(self.domain, &body.stream, body.generation);
            let named =
                view.resolved().branches.iter().any(|branch| branch.roster.space_read(body.generation) == Some(read));
            if !named {
                report.refused += 1;
                return Ok(());
            }
            self.peers()?.add_peer_space_key(space, body.generation, &read, &key)?;
            if !view.lost.iter().any(|(_, known, _)| *known == read) {
                let view = self.view_of(space, &self.state(space)?, view.tree.clone())?;
                self.views.lock().expect("no panic while held").insert(space.clone(), Some(std::sync::Arc::new(view)));
                judge.extend(self.peers()?.unsettled_streams(space)?);
            }
            return Ok(());
        }
        if body.generation != 0 || key.identity(self.domain, space) != body.stream || view.tree.is_inbox(&body.stream) {
            report.refused += 1;
            return Ok(());
        }
        self.store.put_stream_key(space, &body.stream, 0, &key)?;
        self.store.add_parent(space, &body.stream, &parent)?;
        if self.store.add_stream(space, &body.stream, false)? {
            report.new_streams.push(body.stream.clone());
        }
        Ok(())
    }

    /// Judges the records of streams until nothing more follows. The space stream goes first: cuts of persons' streams
    /// are in it.
    fn judge_all(
        &mut self,
        space: &SpaceId,
        mut judge: BTreeSet<StreamId>,
        report: &mut PeerReport,
    ) -> Result<(), SyncError> {
        let first = self.peer_view(space)?.space_stream().clone();
        while let Some(stream) = judge.take(&first).or_else(|| judge.pop_first()) {
            judge.extend(self.judge(space, &stream, report)?);
        }
        Ok(())
    }

    /// Decides about every record of a stream anew: the least set that satisfies the rule (KPR 0012, 18). Returns the
    /// streams to judge next.
    pub(super) fn judge(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        report: &mut PeerReport,
    ) -> Result<BTreeSet<StreamId>, SyncError> {
        let mut next = BTreeSet::new();
        let view = self.peer_view(space)?;
        let resolved = view.resolved();
        let mut rows = self.peers()?.peer_records(space, stream)?;
        // What did not open may now.
        let mut fresh: BTreeSet<Sha256Hash> = BTreeSet::new();
        for row in rows.iter_mut().filter(|row| !row.opened) {
            let (record, content) = self.read_again(space, stream, &view, &row.id)?;
            if let Some(content) = &content {
                *row = described(&record, Some(content), row.verdict)?;
                fresh.insert(row.id);
            }
        }
        let inbox = view.tree.is_inbox(stream);
        let by_id: BTreeMap<Sha256Hash, &Kept> = rows.iter().map(|row| (row.id, row)).collect();
        let mut taken: BTreeSet<Sha256Hash> =
            rows.iter().filter(|row| resolved.wrote_rightly(&row.author, row.at)).map(|row| row.id).collect();
        // Cuts that are taken cover a record and all its author wrote before it; those may be cuts themselves.
        let mut cuts: Vec<Sha256Hash> = rows
            .iter()
            .filter(|row| row.cut_stream.is_none() && taken.contains(&row.id))
            .filter_map(|row| row.cut)
            .collect();
        if inbox {
            let of_space = self.peers()?.peer_records(space, view.space_stream())?;
            cuts.extend(
                of_space
                    .iter()
                    .filter(|row| row.verdict == Verdict::Taken && row.cut_stream.as_ref() == Some(stream))
                    .filter_map(|row| row.cut),
            );
        }
        let mut unknown = false;
        let mut reached: BTreeSet<Sha256Hash> = BTreeSet::new();
        while let Some(last) = cuts.pop() {
            unknown |= !by_id.contains_key(&last);
            let mut at = by_id.get(&last).copied();
            while let Some(row) = at.filter(|row| reached.insert(row.id)) {
                if taken.insert(row.id) && row.cut_stream.is_none() {
                    cuts.extend(row.cut);
                }
                at = row.previous.and_then(|previous| by_id.get(&previous).copied()).filter(|p| p.author == row.author);
            }
        }
        let me = self.device_id(space)?;
        // What this device will state a cut for stays shown meanwhile; and one that was removed keeps what it had.
        let keeps = resolved.may(&me, Permission::Write) || !resolved.is_member(&me);
        let mut changed: Vec<Kept> = Vec::new();
        let (mut shown, mut hidden): (BTreeSet<String>, BTreeSet<String>) = (BTreeSet::new(), BTreeSet::new());
        let mut purged = false;
        for row in &rows {
            let verdict = match (taken.contains(&row.id), row.verdict) {
                (true, _) => Verdict::Taken,
                (false, Verdict::Aside) => Verdict::Aside,
                (false, _) => Verdict::Held,
            };
            let visible = verdict == Verdict::Taken || (verdict == Verdict::Held && keeps);
            if let Some(event) = &row.event {
                if visible { &mut shown } else { &mut hidden }.insert(event.clone());
            }
            purged |= visible && row.purge && resolved.may_have_purged(&row.author);
            if verdict != row.verdict || fresh.contains(&row.id) {
                let released = row.verdict == Verdict::Aside && verdict == Verdict::Taken;
                let now = Kept { verdict, ..row.clone() };
                self.peers()?.update_peer_record(space, stream, &now, released)?;
                if visible && (released || fresh.contains(&row.id)) {
                    changed.push(now.clone());
                }
                next.extend(now.cut_stream.clone());
            }
        }
        for event in hidden.difference(&shown) {
            self.peers()?.remove_stream_event(space, stream, event)?;
        }
        let present: BTreeSet<String> = self.peers()?.stream_event_hashes(space, stream)?;
        for row in
            rows.iter().filter(|row| row.event.as_ref().is_some_and(|e| shown.contains(e) && !present.contains(e)))
        {
            changed.push(row.clone());
        }
        // A new cut of the space stream for a person's stream may come with records taken from the start.
        next.extend(rows.iter().filter(|row| taken.contains(&row.id)).filter_map(|row| row.cut_stream.clone()));
        if purged {
            self.purge_here(space, stream, &rows)?;
            return Ok(next);
        }
        if !inbox && self.is_purging(space, stream)? {
            // Whoever purged it could not: everything of it is read again.
            self.store.set_purging(space, stream, false)?;
            self.peers()?.reset_peers(space, None)?;
            report.again = true;
        }
        for row in changed {
            if let (_, Some(content)) = self.read_again(space, stream, &view, &row.id)? {
                self.show(space, stream, content, &mut next, report)?;
            }
        }
        if unknown {
            let mut state = self.state(space)?;
            if let Some(among) = state.among.as_mut().filter(|among| among.dropped) {
                among.dropped = false;
                self.save_state(space, &state)?;
                self.peers()?.reset_peers(space, None)?;
                report.again = true;
            }
        }
        next.remove(stream);
        Ok(next)
    }

    fn read_again(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        view: &View,
        id: &Sha256Hash,
    ) -> Result<(StreamRecord, Option<Content>), SyncError> {
        let canonical =
            self.peers()?.peer_record(space, stream, id)?.ok_or_else(|| state_error("a record that is not here"))?;
        let record: StreamRecord =
            from_root(&canonical).map_err(|e| state_error(format!("a record kept here: {e}")))?;
        let content = self.content(space, view, &record, &view.tree.devices_ever(&record.author))?;
        Ok((record, content))
    }

    /// Drops what a purged stream held; what ended it, and cuts, stay.
    fn purge_here(&mut self, space: &SpaceId, stream: &StreamId, rows: &[Kept]) -> Result<(), SyncError> {
        let store = self.peers()?;
        for row in rows {
            if !row.purge && row.cut.is_none() {
                store.remove_peer_record(space, stream, &row.id)?;
            }
        }
        for event in store.stream_event_hashes(space, stream)? {
            store.remove_stream_event(space, stream, &event)?;
        }
        let free = store.remove_peer_originals(space, stream)?;
        store.set_purging(space, stream, true)?;
        self.rooms.recount(space);
        if let Some(blobs) = &self.blobs {
            for hash in free {
                blobs.remove(&hash)?;
            }
        }
        Ok(())
    }

    /// States a cut for everything this device had taken of devices that may no longer write, where none covers it
    /// (KPR 0012, 18).
    pub(super) fn state_cuts(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        let first = self.peer_view(space)?.space_stream().clone();
        for stream in self.peers()?.unsettled_streams(space)? {
            let rows = self.peers()?.peer_records(space, &stream)?;
            let held: Vec<&Kept> = rows.iter().filter(|row| row.verdict == Verdict::Held).collect();
            let followed: BTreeSet<Sha256Hash> = held.iter().filter_map(|row| row.previous).collect();
            let ends: Vec<&Kept> = held.into_iter().filter(|row| !followed.contains(&row.id)).collect();
            if ends.is_empty() {
                continue;
            }
            let inbox = self.peer_view(space)?.tree.is_inbox(&stream);
            self.whole(space, |streams| {
                for end in ends {
                    let mut cut = json!({ "kind": CUT, "device": end.author, "last": end.id });
                    if inbox {
                        cut["stream"] = json!(stream);
                    }
                    streams.append_event(space, if inbox { &first } else { &stream }, &cut)?;
                }
                streams.judge_all(space, [stream.clone()].into(), &mut PeerReport::default())
            })?;
        }
        Ok(())
    }

    /// Writes an event of the foundation's into a stream, purged or not.
    pub(super) fn append_event(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        payload: &impl Serialize,
    ) -> Result<(), SyncError> {
        let (_, pending) = self.new_event(space, stream, payload, false)?;
        self.keep_pending(space, stream, pending)
    }
}

fn described(record: &StreamRecord, content: Option<&Content>, verdict: Verdict) -> Result<Kept, SyncError> {
    let event = match content {
        Some(Content::Event { event, .. }) => Some(event),
        _ => None,
    };
    let (cut, cut_stream) = event.map(cut_of).unwrap_or_default();
    Ok(Kept {
        id: record.id,
        author: record.author,
        at: record.at,
        previous: record.previous,
        verdict,
        opened: content.is_some(),
        event: event.map(|event| hash_of(event).map(|hash| hash.to_string())).transpose()?,
        cut,
        cut_stream,
        purge: event.is_some_and(|event| event.kind == PURGE),
    })
}
