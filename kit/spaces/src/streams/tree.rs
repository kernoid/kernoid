// SPDX-License-Identifier: MIT
//! The tree of keys: making streams, linking them below others and to persons.

use kernoid_base::{Bytes, SpaceId};
use kernoid_crypt::stream::{LinkBody, Permission, PersonId, StreamId, StreamKey, StreamRecord, Token};

use super::Streams;
use super::client::Client;
use super::outbox::{Keep, Pending};
use crate::store::streams::{Parent, StreamBackend};
use crate::{SyncError, state_error};

impl<B: StreamBackend> Streams<B> {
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
        keep: Keep<'_>,
    ) -> Result<(), SyncError> {
        let (_, keys, roster) = self.context(space)?;
        let (generation, key) = self.current(space, stream)?;
        let body = LinkBody { stream: stream.clone(), generation, key: Bytes(key.0.to_vec()) };
        match parent {
            Parent::Stream(above) => {
                let (above_generation, above_key) = self.current(space, above)?;
                let record = self.record_for(space, keep, above_generation, || {
                    let writer = self.writer(space, &keys, &roster, above)?;
                    Ok(StreamRecord::link(&writer, above, above_generation, &above_key, &body))
                })?;
                let write = above_key.token_text(self.domain, Token::Write, above, above_generation);
                self.post_record(space, client, &record, Some(write))?;
            }
            Parent::Person(person) => {
                let key = roster.person_key(person).ok_or_else(|| state_error(format!("no person {person} here")))?;
                let person_stream = self.person_stream(space, person);
                let record = self.record_for(space, keep, key.generation, || {
                    let writer = self.writer(space, &keys, &roster, &person_stream)?;
                    Ok(StreamRecord::sealed_link(&writer, &person_stream, key, &body)?)
                })?;
                self.post_record(space, client, &record, None)?;
            }
        }
        Ok(())
    }
}
