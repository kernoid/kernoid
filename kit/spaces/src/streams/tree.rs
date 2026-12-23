// SPDX-License-Identifier: MIT
//! The tree of keys: making streams, linking them below others and to persons, new generations.

use kernoid_base::{Bytes, SpaceId, to_root};
use kernoid_crypt::stream::{
    LinkBody, Permission, PersonId, Roster, RosterRecord, StreamId, StreamKey, StreamRecord, Token,
    new_space_generation_from,
};

use super::Streams;
use super::client::{Client, Tokens, published, stream_tokens};
use super::outbox::Pending;
use super::sync::StreamsReport;
use crate::store::streams::{Outgoing, Parent, StreamBackend};
use crate::{SyncError, state_error};

impl<B: StreamBackend> Streams<B> {
    /// Makes a new generation of a stream first if it is due – someone left – or, for the space stream, if the roster
    /// names a generation this device cannot open (its links were broken).
    pub(super) fn renew_if_due(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        let roster = self.roster(space)?;
        let behind = roster.space_stream() == Some(stream)
            && roster.space_generation() != self.store.stream_keys(space, stream)?.keys().next_back().copied();
        if behind || self.store.stream(space, stream)?.is_some_and(|s| s.due) {
            self.renew(space, stream)?;
        }
        Ok(())
    }

    /// Makes a stream below `parent`: a stream (a folder for a document) or a person alone. Returns it. Like writing,
    /// it is here at once and goes to the relay when it can.
    pub fn new_stream(&mut self, space: &SpaceId, parent: &Parent) -> Result<StreamId, SyncError> {
        self.may(space, Permission::Write)?;
        self.may_hold(space, parent)?;
        let key = StreamKey::generate();
        // Named after its first key, so that no link can lead to another one among peers (KPR 0012, 19).
        let stream = key.identity(self.domain, space);
        self.store.add_stream(space, &stream, false)?;
        self.store.put_stream_key(space, &stream, 0, &key)?;
        let made = self.queue(space, &stream, &Pending::Stream)?;
        let linked = self.link(space, &stream, parent)?;
        self.send_now(space, &[made, linked])?;
        Ok(stream)
    }

    /// Shows a stream to a person: its current key, sealed into the person's stream.
    pub fn share(&mut self, space: &SpaceId, stream: &StreamId, person: &PersonId) -> Result<(), SyncError> {
        let seq = self.link(space, stream, &Parent::Person(person.clone()))?;
        self.send_now(space, &[seq])
    }

    /// Links a stream below another one too – what moving a document into another folder needs: whoever opens
    /// `above` can open `stream` from now on.
    pub fn link_below(&mut self, space: &SpaceId, stream: &StreamId, above: &StreamId) -> Result<(), SyncError> {
        let seq = self.link(space, stream, &Parent::Stream(above.clone()))?;
        self.send_now(space, &[seq])
    }

    /// Refuses what no stream can be linked under from here.
    fn may_hold(&self, space: &SpaceId, parent: &Parent) -> Result<(), SyncError> {
        match parent {
            Parent::Stream(above) => {
                self.shown(space, above)?;
                self.current(space, above)?;
            }
            Parent::Person(person) => {
                if self.roster(space)?.person_key(person).is_none() {
                    return Err(state_error(format!("no person {person} here")));
                }
            }
        }
        Ok(())
    }

    /// Notes that `stream` is linked under `parent` and puts the link into the outbox: it carries the stream's newest
    /// key when it is sent.
    fn link(&mut self, space: &SpaceId, stream: &StreamId, parent: &Parent) -> Result<i64, SyncError> {
        self.may(space, Permission::Write)?;
        self.shown(space, stream)?;
        self.current(space, stream)?;
        self.may_hold(space, parent)?;
        self.store.add_parent(space, stream, parent)?;
        self.queue(space, stream, &Pending::link(parent))
    }

    /// Sends the current key of `stream` under `parent` – for an entry of the outbox, or for a new generation.
    pub(super) fn send_link(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        stream: &StreamId,
        parent: &Parent,
        entry: Option<&Outgoing>,
    ) -> Result<(), SyncError> {
        let (_, keys, roster) = self.context(space)?;
        let (generation, key) = self.current(space, stream)?;
        let body = LinkBody { stream: stream.clone(), generation, key: Bytes(key.0.to_vec()) };
        match parent {
            Parent::Stream(above) => {
                let (above_generation, above_key) = self.current(space, above)?;
                let record = self.record_for(space, entry, above_generation, || {
                    let writer = self.writer(space, &keys, &roster, above)?;
                    Ok(StreamRecord::link(&writer, above, above_generation, &above_key, &body))
                })?;
                let write = above_key.token_text(self.domain, Token::Write, above, above_generation);
                self.post_record(space, client, &record, Some(write))?;
            }
            Parent::Person(person) => {
                let key = roster.person_key(person).ok_or_else(|| state_error(format!("no person {person} here")))?;
                let person_stream = self.person_stream(space, person);
                let record = self.record_for(space, entry, key.generation, || {
                    let writer = self.writer(space, &keys, &roster, &person_stream)?;
                    Ok(StreamRecord::sealed_link(&writer, &person_stream, key, &body)?)
                })?;
                self.post_record(space, client, &record, None)?;
            }
        }
        Ok(())
    }

    /// A new generation of a stream: registered at the relay, chained to the one before, and linked again for every
    /// parent still there – what is written from now on, nobody removed can read. A stream with an audience is linked
    /// to every person of it, also those this device did not share it with itself. Needs the relay: what waits in the
    /// outbox is sent first.
    pub fn renew(&mut self, space: &SpaceId, stream: &StreamId) -> Result<u32, SyncError> {
        self.at_a_relay(space)?;
        if !self.flushing {
            let mut report = StreamsReport::default();
            self.flush(space, &mut report)?;
            if report.queued > 0 {
                return Err(SyncError::Unreachable("what waits in the outbox could not be sent".into()));
            }
        }
        self.reconcile(space, stream, None, false)?;
        // The space stream's generation is a record of the roster, which follows its newest one: read what is new
        // first (all of it, so that who left since marks the streams due).
        if self.store.roster(self.domain, space)?.space_stream() == Some(stream) {
            self.read_on(space)?;
        }
        let (state, keys, roster) = self.context(space)?;
        let client = Client::new(&self.transport, published(&state)?, self.domain, &keys);
        let (generation, previous) = self.current(space, stream)?;
        let mut next = generation + 1;
        let key = StreamKey::generate();
        let is_space = roster.space_stream() == Some(stream);
        if is_space {
            // The space stream's key goes to every person through the roster – chained to the newest generation this
            // device opens, which is not the roster's current one when that one's links were broken.
            let links = new_space_generation_from(&roster, &key, Some((generation, &previous)))?;
            next = links.generation;
            let record =
                roster.next(RosterRecord { space_links: Some(links), ..RosterRecord::blank(space) }).sign(&keys);
            client.expect(
                "POST",
                &format!("/v2/spaces/{space}/roster"),
                Tokens::default(),
                Some(to_root(&record).expect("canonical")),
                &[201],
            )?;
            self.store.add_roster_record(self.domain, &record)?;
        }
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/streams/{stream}/generations"),
            Tokens {
                write: Some(previous.token_text(self.domain, Token::Write, stream, generation)),
                ..Tokens::default()
            },
            Some(stream_tokens(self.domain, &key, stream, next)),
            &[201],
        )?;
        self.store.put_stream_key(space, stream, next, &key)?;
        let roster = self.roster(space)?;
        let writer = self.writer(space, &keys, &roster, stream)?;
        // The record that says the generation began, with the key before – of the generation before: one that skips
        // a broken generation of the space stream holds none (the roster chains it).
        let before = if next == generation + 1 { previous.clone() } else { StreamKey([0; 32]) };
        let record = StreamRecord::generation(&writer, stream, next, &key, &before);
        self.post_record(space, &client, &record, Some(key.token_text(self.domain, Token::Write, stream, next)))?;
        self.store.set_due(space, stream, false)?;
        if !is_space {
            for parent in self.link_targets(space, stream, &roster)? {
                if let Parent::Stream(above) = &parent
                    && self.store.stream(space, above)?.is_some_and(|s| s.due)
                {
                    self.renew(space, above)?;
                }
                self.store.add_parent(space, stream, &parent)?;
                self.send_link(space, &client, stream, &parent, None)?;
            }
        }
        Ok(next)
    }

    /// Where a new generation of a stream is linked: the streams above it still here, and the persons of its audience
    /// – or, without one, the persons this device linked it to – still in the space.
    fn link_targets(&self, space: &SpaceId, stream: &StreamId, roster: &Roster) -> Result<Vec<Parent>, SyncError> {
        let mut targets = Vec::new();
        for parent in self.store.parents(space, stream)? {
            match &parent {
                Parent::Stream(above) if self.store.stream(space, above)?.is_some_and(|above| !above.purging) => {
                    targets.push(parent)
                }
                Parent::Person(_) | Parent::Stream(_) => {}
            }
        }
        let persons: Vec<PersonId> = match self.audience(space, stream)? {
            Some(audience) => audience.into_iter().collect(),
            None => self
                .store
                .parents(space, stream)?
                .into_iter()
                .filter_map(|parent| match parent {
                    Parent::Person(person) => Some(person),
                    Parent::Stream(_) => None,
                })
                .collect(),
        };
        targets.extend(persons.into_iter().filter(|person| roster.person(person).is_some()).map(Parent::Person));
        Ok(targets)
    }

    pub(super) fn mark_due(&self, space: &SpaceId) -> Result<(), SyncError> {
        for stream in self.store.streams(space)? {
            if !stream.inbox {
                self.store.set_due(space, &stream.stream, true)?;
            }
        }
        Ok(())
    }
}
