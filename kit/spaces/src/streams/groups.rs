// SPDX-License-Identifier: MIT
//! Groups: streams that name their audience (KPR 0012, 8).

use std::collections::BTreeSet;

use kernoid_core::SpaceId;
use kernoid_core::log::{Event, Log};
use kernoid_crypt::stream::{PersonId, StreamId};
use serde_json::json;

use super::outbox::Pending;
use super::{AUDIENCE, Streams};
use crate::store::streams::{Parent, StreamBackend};
use crate::{SyncError, state_error};

/// The persons an event of kind [`AUDIENCE`] names; none if it names something that is no person.
pub(super) fn audience_of(event: &Event) -> Option<BTreeSet<PersonId>> {
    event.members.get("persons")?.as_array()?.iter().map(|person| person.as_str()?.parse().ok()).collect()
}

/// The audience the newest event of kind [`AUDIENCE`] in a log names, those of `without` left aside.
pub(super) fn newest_audience(log: &Log, without: &[Vec<u8>]) -> Option<BTreeSet<PersonId>> {
    log.ordered()
        .into_iter()
        .rev()
        .filter(|(_, event)| {
            event.kind == AUDIENCE && !event.to_canonical().is_ok_and(|event| without.contains(&event))
        })
        .find_map(|(_, e)| audience_of(e))
}

impl<B: StreamBackend> Streams<B> {
    /// The persons a stream is shown to as its audience names them – a group's members –, from the newest event of kind
    /// [`AUDIENCE`] in it; none if it names none.
    pub fn audience(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<BTreeSet<PersonId>>, SyncError> {
        self.audience_without(space, stream, &[])
    }

    /// The audience of a stream without what waits in the outbox: as the others know it.
    pub(super) fn audience_sent(
        &self,
        space: &SpaceId,
        stream: &StreamId,
    ) -> Result<Option<BTreeSet<PersonId>>, SyncError> {
        let waiting: Vec<Vec<u8>> = self
            .store
            .outbox(space)?
            .into_iter()
            .filter(|entry| entry.stream == *stream)
            .filter_map(|entry| match serde_json::from_slice(&entry.payload) {
                Ok(Pending::Event { event }) => Some(event.0),
                _ => None,
            })
            .collect();
        self.audience_without(space, stream, &waiting)
    }

    fn audience_without(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        without: &[Vec<u8>],
    ) -> Result<Option<BTreeSet<PersonId>>, SyncError> {
        Ok(newest_audience(&self.log_apart(space, stream)?.shown, without))
    }

    /// Follows a stream's audience: a person no longer in it – no longer than in `before`, or linked by this device
    /// – is forgotten as a parent, and every stream below it is due for a new generation, as the person holds their
    /// keys of now; with `due_too`, the stream itself as well. Whether someone left.
    pub(super) fn reconcile(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        before: Option<&BTreeSet<PersonId>>,
        due_too: bool,
    ) -> Result<bool, SyncError> {
        let Some(audience) = self.audience(space, stream)? else { return Ok(false) };
        let mut left = before.is_some_and(|before| before.iter().any(|person| !audience.contains(person)));
        for parent in self.store.parents(space, stream)? {
            if let Parent::Person(person) = &parent
                && !audience.contains(person)
            {
                self.store.remove_parent(space, stream, &parent)?;
                left = true;
            }
        }
        if left {
            if due_too {
                self.mark_due(space, stream)?;
            }
            let mut below = self.store.children(space, &Parent::Stream(stream.clone()))?;
            let mut seen = BTreeSet::new();
            while let Some(child) = below.pop() {
                if seen.insert(child.clone()) {
                    self.mark_due(space, &child)?;
                    below.extend(self.store.children(space, &Parent::Stream(child))?);
                }
            }
        }
        Ok(left)
    }

    /// Makes a group: a stream shown to `persons` – sealed into their streams – that names them as its audience.
    /// Streams shown to the group are linked below it ([`Streams::show_to_group`]); whoever is in the group opens them.
    pub fn new_group(&mut self, space: &SpaceId, persons: &[PersonId]) -> Result<StreamId, SyncError> {
        self.at_a_relay(space)?;
        let (first, rest) = persons.split_first().ok_or_else(|| state_error("a group of nobody"))?;
        let group = self.new_stream(space, &Parent::Person(first.clone()))?;
        for person in rest {
            self.share(space, &group, person)?;
        }
        self.write_audience(space, &group, persons.iter())?;
        Ok(group)
    }

    /// Shows a stream to a group: whoever is in the group, now or later, opens it.
    pub fn show_to_group(&mut self, space: &SpaceId, stream: &StreamId, group: &StreamId) -> Result<(), SyncError> {
        self.link_below(space, stream, group)
    }

    /// Adds a person to a group: the group's key sealed to the person, the audience written anew.
    pub fn add_to_group(&mut self, space: &SpaceId, group: &StreamId, person: &PersonId) -> Result<(), SyncError> {
        let mut audience = self.audience(space, group)?.ok_or_else(|| state_error("not a group"))?;
        if !audience.insert(person.clone()) {
            return Ok(());
        }
        self.share(space, group, person)?;
        self.write_audience(space, group, audience.iter())
    }

    /// Takes a person out of a group: the audience written without the person, a new generation of the group linked to
    /// those left, and every stream below it due for a new one before it is written again – what is written from then
    /// on, the person cannot read. What the person read before stays read.
    pub fn remove_from_group(&mut self, space: &SpaceId, group: &StreamId, person: &PersonId) -> Result<(), SyncError> {
        // The newest audience first, as another device may have changed it.
        self.read_on(space)?;
        let mut audience = self.audience(space, group)?.ok_or_else(|| state_error("not a group"))?;
        if !audience.remove(person) {
            return Ok(());
        }
        if audience.is_empty() {
            return Err(state_error("a group keeps one person at least"));
        }
        let before = self.audience(space, group)?;
        self.write_audience(space, group, audience.iter())?;
        // The group too: if the relay cannot be reached now, it is renewed before it is next written to.
        self.reconcile(space, group, before.as_ref(), true)?;
        self.renew(space, group)?;
        Ok(())
    }

    fn write_audience<'a>(
        &mut self,
        space: &SpaceId,
        group: &StreamId,
        persons: impl Iterator<Item = &'a PersonId>,
    ) -> Result<(), SyncError> {
        let persons: Vec<String> = persons.map(ToString::to_string).collect();
        self.write(space, group, &json!({"kind": AUDIENCE, "persons": persons}))?;
        Ok(())
    }
}
