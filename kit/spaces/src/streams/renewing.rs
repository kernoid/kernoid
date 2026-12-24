// SPDX-License-Identifier: MIT
//! New generations of streams (KPR 0012, 9). A generation is made in several steps at the relay: its tokens are
//! registered, its record is sent, the new key is linked wherever the stream is linked. Whoever breaks off in between
//! and forgets the key leaves a stream nobody can write to. So a renewal is kept with the state of the space before its
//! first step, and goes on where it stopped: with the next synchronisation, or before the stream is written to.

use kernoid_base::{Bytes, SpaceId, base64url, from_base64url, from_root, to_root};
use kernoid_crypt::stream::{
    Roster, RosterRecord, StreamId, StreamKey, StreamRecord, Token, new_space_generation_from,
};
use serde::{Deserialize, Serialize};

use super::Streams;
use super::client::{Client, Tokens, failed, published, refused_status, stream_tokens, transient};
use super::joining::now_s;
use super::outbox::{HOLD_FOR, Keep};
use super::sync::StreamsReport;
use crate::store::streams::{Parent, StreamBackend};
use crate::{SyncError, state_error};

/// A new generation of a stream on its way.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Renewal {
    generation: u32,
    /// The generation's key.
    key: Bytes,
    /// How many records the roster had when the key was made: who was removed since then may hold it.
    roster: u64,
    /// When, in seconds since 1970.
    began: u64,
    /// Whether the relay has its tokens.
    #[serde(default)]
    registered: bool,
    /// The record to be sent next (canonical, base64url), the same again after a break: the generation's own, then the
    /// link to the first of `links`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record: Option<String>,
    /// Where the key is still to be linked; none until the generation's own record is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    links: Option<Vec<Parent>>,
    /// Someone lost access meanwhile: once this generation is there, another one follows.
    #[serde(default)]
    again: bool,
}

impl Renewal {
    /// For another device of the same person: the record made for it is signed by the one before.
    pub(super) fn sign_anew(&mut self) {
        self.record = None;
    }
}

/// How far a renewal went.
#[derive(Debug, PartialEq, Eq)]
enum Renewed {
    /// All of it, or there was none.
    Done,
    /// The new key is in use, but some stream above does not take a link yet: tried again later.
    Waits,
    /// Another device was first, or someone lost access meanwhile: the stream is still due.
    Superseded,
}

/// Whether one of `records` removes a device or a person: every stream is due for a new generation then.
pub(super) fn someone_left(records: &[RosterRecord]) -> bool {
    records.iter().any(|record| !record.remove_devices.is_empty() || !record.remove_persons.is_empty())
}

fn refused_for_now(error: &SyncError) -> bool {
    matches!(refused_status(error), Some(403 | 409))
}

impl<B: StreamBackend> Streams<B> {
    fn renewal(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<Renewal>, SyncError> {
        Ok(self.state(space)?.renewals.remove(stream))
    }

    fn keep_renewal(&self, space: &SpaceId, stream: &StreamId, renewal: Option<&Renewal>) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        match renewal {
            Some(renewal) => state.renewals.insert(stream.clone(), renewal.clone()),
            None => state.renewals.remove(stream),
        };
        self.save_state(space, &state)
    }

    /// The record a renewal is to send next, if one was made.
    pub(super) fn renewal_record(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<StreamRecord>, SyncError> {
        let record = self.renewal(space, stream)?.and_then(|renewal| renewal.record);
        Ok(record.and_then(|text| from_base64url(&text)).and_then(|bytes| from_root(&bytes).ok()))
    }

    /// Keeps the record a renewal is to send next.
    pub(super) fn keep_renewal_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        record: Option<&StreamRecord>,
    ) -> Result<(), SyncError> {
        let Some(mut renewal) = self.renewal(space, stream)? else { return Ok(()) };
        renewal.record = record.map(|record| base64url(&to_root(record).expect("canonical")));
        self.keep_renewal(space, stream, Some(&renewal))
    }

    /// Marks a stream as due for a new generation; one on its way was made before whoever left had left, and another
    /// follows it.
    pub(super) fn mark_due(&self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        if let Some(mut renewal) = self.renewal(space, stream)?
            && !renewal.again
        {
            renewal.again = true;
            self.keep_renewal(space, stream, Some(&renewal))?;
        }
        Ok(self.store.set_due(space, stream, true)?)
    }

    /// A new generation of a stream: registered at the relay, chained to the one before, and linked again for every
    /// parent still there – what is written from now on, nobody removed can read. A stream with an audience is linked
    /// to every person of it, also those this device did not share it with itself. Needs the relay: what waits in the
    /// outbox is sent first. If the relay cannot be reached, the stream stays due, and what was begun goes on later.
    pub fn renew(&mut self, space: &SpaceId, stream: &StreamId) -> Result<u32, SyncError> {
        self.at_a_relay(space)?;
        published(&self.state(space)?)?;
        self.current(space, stream)?;
        self.mark_due(space, stream)?;
        if self.flushing {
            self.renew_if_due(space, stream)?;
        } else {
            if !self.flush(space, &mut StreamsReport::default())? {
                return Err(SyncError::Unreachable("what waits in the outbox could not be sent".into()));
            }
            // What is read meanwhile sends nothing more.
            self.flushing = true;
            let renewed = self.renew_if_due(space, stream);
            self.flushing = false;
            renewed?;
        }
        Ok(self.current(space, stream)?.0)
    }

    /// Makes a new generation of a stream first if it is due – someone left –, going on with one that was begun; or, for
    /// the space stream, if the roster names a generation this device cannot open (its links were broken).
    pub(super) fn renew_if_due(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        let due = |this: &Self| Ok::<_, SyncError>(this.store.stream(space, stream)?.is_some_and(|s| s.due));
        let roster = self.roster(space)?;
        if roster.space_stream() == Some(stream) {
            let newest = self.store.stream_keys(space, stream)?.keys().next_back().copied();
            if roster.space_generation() != newest || due(self)? {
                self.renew_space_stream(space, stream)?;
            }
            return Ok(());
        }
        // Being renewed right now: a stream further down leads back to this one.
        if self.renewing.contains(stream) {
            return Ok(());
        }
        // Again when another device was first, or someone left meanwhile.
        for _ in 0..4 {
            if self.renewal(space, stream)?.is_none() {
                if !due(self)? {
                    return Ok(());
                }
                self.begin_renewal(space, stream)?;
            }
            if self.finish_renewal(space, stream)? == Renewed::Waits {
                return Ok(());
            }
        }
        if due(self)? {
            return Err(SyncError::Unreachable("others renew the stream at the same time".into()));
        }
        Ok(())
    }

    /// Goes on with the renewals that broke off. Whether the relay could be reached.
    pub(super) fn finish_renewals(&mut self, space: &SpaceId) -> Result<bool, SyncError> {
        for stream in self.state(space)?.renewals.into_keys() {
            if self.renewing.contains(&stream) {
                continue;
            }
            match self.finish_renewal(space, &stream) {
                Err(error) if transient(&error) && !failed(&error) => return Ok(false),
                Err(error @ (SyncError::Store(_) | SyncError::Blob(_) | SyncError::SpaceRemoved)) => return Err(error),
                // Refused, or the relay failed at it: the stream is still due, and whoever writes to it learns why.
                _ => {}
            }
        }
        Ok(true)
    }

    fn begin_renewal(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        self.reconcile(space, stream, None, false)?;
        let (generation, _) = self.current(space, stream)?;
        let renewal = Renewal {
            generation: generation + 1,
            key: Bytes(StreamKey::generate().0.to_vec()),
            roster: self.roster(space)?.records().len() as u64,
            began: now_s(),
            registered: false,
            record: None,
            links: None,
            again: false,
        };
        self.keep_renewal(space, stream, Some(&renewal))?;
        // Before the relay hears of it: without the key nobody could write to the stream any more.
        Ok(self.store.persist()?)
    }

    fn finish_renewal(&mut self, space: &SpaceId, stream: &StreamId) -> Result<Renewed, SyncError> {
        self.renewing.push(stream.clone());
        let renewed = self.go_on_renewing(space, stream);
        self.renewing.pop();
        renewed
    }

    fn go_on_renewing(&mut self, space: &SpaceId, stream: &StreamId) -> Result<Renewed, SyncError> {
        let Some(mut renewal) = self.renewal(space, stream)? else { return Ok(Renewed::Done) };
        if !self.store.has_stream(space, stream)? {
            self.keep_renewal(space, stream, None)?;
            return Ok(Renewed::Done);
        }
        let (state, keys, _) = self.context(space)?;
        let relay = published(&state)?.to_owned();
        let client = Client::new(&self.transport, &relay, self.domain, &keys);
        let generation = renewal.generation;
        let key = <[u8; 32]>::try_from(renewal.key.0.as_slice()).map_err(|_| state_error("not a key of a stream"))?;
        let key = StreamKey(key);
        let before = generation
            .checked_sub(1)
            .and_then(|before| self.store.stream_keys(space, stream).map(|mut keys| keys.remove(&before)).transpose())
            .ok_or_else(|| state_error(format!("no key of {stream} before its new one")))??;

        if !renewal.registered {
            let registered = client.expect(
                "POST",
                &format!("/v2/spaces/{space}/streams/{stream}/generations"),
                Tokens {
                    write: Some(before.token_text(self.domain, Token::Write, stream, generation - 1)),
                    ..Tokens::default()
                },
                Some(stream_tokens(self.domain, &key, stream, generation)),
                &[201],
            );
            if let Err(error) = registered {
                if !refused_for_now(&error) {
                    return Err(error);
                }
                // The relay has a newer generation than the one before: this one – the answer was lost – if it takes
                // its read token, else another device's.
                if !self.is_open_with(space, &client, stream, &key, generation)? {
                    self.keep_renewal(space, stream, None)?;
                    self.read_on(space)?;
                    let newest = self.current(space, stream)?.0;
                    return if newest >= generation { Ok(Renewed::Superseded) } else { Err(error) };
                }
            }
            self.store.put_stream_key(space, stream, generation, &key)?;
            renewal.registered = true;
            self.keep_renewal(space, stream, Some(&renewal))?;
        }

        if renewal.links.is_none() {
            let roster = self.roster(space)?;
            // The record that says the generation began, with the key before.
            let record = match self.renewal_record(space, stream)? {
                Some(record) => record,
                None => {
                    let writer = self.writer(space, &keys, &roster, stream)?;
                    let record = StreamRecord::generation(&writer, stream, generation, &key, &before);
                    self.keep_renewal_record(space, stream, Some(&record))?;
                    record
                }
            };
            let write = key.token_text(self.domain, Token::Write, stream, generation);
            if let Err(error) = self.post_record(space, &client, &record, Some(write)) {
                if !refused_for_now(&error) {
                    return Err(error);
                }
                // Followed by another generation already.
                self.keep_renewal(space, stream, None)?;
                self.read_on(space)?;
                let newest = self.current(space, stream)?.0;
                return if newest > generation { Ok(Renewed::Superseded) } else { Err(error) };
            }
            let links = self.link_targets(space, stream, &roster)?;
            // `again` may have been set meanwhile.
            renewal = self.renewal(space, stream)?.unwrap_or(renewal);
            renewal.record = None;
            renewal.links = Some(links);
            self.keep_renewal(space, stream, Some(&renewal))?;
        }

        for _ in 0..renewal.links.as_ref().map_or(0, Vec::len) {
            if self.is_outdated(space, stream)? {
                break;
            }
            let Some(parent) =
                self.renewal(space, stream)?.and_then(|renewal| renewal.links).and_then(|links| links.first().cloned())
            else {
                break;
            };
            let mut linked = self.link_renewed(space, &client, stream, &parent);
            if linked.as_ref().is_err_and(refused_for_now) {
                // The stream above moved on: read its newer key, then once more.
                self.read_on(space)?;
                self.keep_renewal_record(space, stream, None)?;
                linked = self.link_renewed(space, &client, stream, &parent);
            }
            let waits = match linked {
                Ok(()) => false,
                Err(error @ (SyncError::Store(_) | SyncError::Blob(_))) => return Err(error),
                Err(error) if transient(&error) => return Err(error),
                // Another device renews the stream above, or the relay has no room: later again, not for ever.
                Err(_) => now_s().saturating_sub(renewal.began) < HOLD_FOR,
            };
            let Some(mut kept) = self.renewal(space, stream)? else { break };
            if let Some(links) = &mut kept.links
                && !links.is_empty()
            {
                let link = links.remove(0);
                if waits {
                    links.push(link);
                }
            }
            kept.record = None;
            self.keep_renewal(space, stream, Some(&kept))?;
        }
        if self.is_outdated(space, stream)? {
            // Still due: the next generation is linked instead, and leads back to this one.
            self.keep_renewal(space, stream, None)?;
            return Ok(Renewed::Superseded);
        }
        if self.renewal(space, stream)?.and_then(|renewal| renewal.links).is_some_and(|links| !links.is_empty()) {
            return Ok(Renewed::Waits);
        }
        self.store.set_due(space, stream, false)?;
        self.keep_renewal(space, stream, None)?;
        Ok(Renewed::Done)
    }

    /// Whether someone lost access since the key of a stream's new generation was made.
    fn is_outdated(&self, space: &SpaceId, stream: &StreamId) -> Result<bool, SyncError> {
        let Some(renewal) = self.renewal(space, stream)? else { return Ok(false) };
        let roster = self.roster(space)?;
        let since = roster.records().get(renewal.roster as usize..).unwrap_or_default();
        Ok(renewal.again || someone_left(since))
    }

    /// Links a stream's new key under one of the streams and persons it is linked to, if that one is still there.
    fn link_renewed(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        stream: &StreamId,
        parent: &Parent,
    ) -> Result<(), SyncError> {
        let roster = self.roster(space)?;
        if !self.link_targets(space, stream, &roster)?.contains(parent) {
            return Ok(());
        }
        if let Parent::Stream(above) = parent {
            self.renew_if_due(space, above)?;
        }
        self.store.add_parent(space, stream, parent)?;
        self.send_link(space, client, stream, parent, Keep::Renewal(stream))
    }

    /// Whether the relay takes the read token of a generation of a stream: only then does it have that generation.
    pub(super) fn is_open_with(
        &self,
        space: &SpaceId,
        client: &Client<'_>,
        stream: &StreamId,
        key: &StreamKey,
        generation: u32,
    ) -> Result<bool, SyncError> {
        let read = key.token_text(self.domain, Token::Read, stream, generation);
        let (status, answer) = client.send(
            "GET",
            &format!("/v2/spaces/{space}/streams/{stream}/records?after=0&limit=1"),
            Tokens { read: Some(read), ..Tokens::default() },
            None,
        )?;
        match status {
            200 => Ok(true),
            403 | 404 => Ok(false),
            _ => Err(Client::refused(status, &answer)),
        }
    }

    /// A new generation of the space stream: its key goes to every person through the roster – chained to the newest
    /// generation this device opens, which is not the roster's current one when that one's links were broken. Nothing of
    /// it needs to be kept: what the roster took, this device reads back from there, and the stream is due until all of
    /// it is done – a generation nobody registered is followed by the next.
    fn renew_space_stream(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        self.store.set_due(space, stream, true)?;
        self.reconcile(space, stream, None, false)?;
        // The space stream's generation is a record of the roster, which follows its newest one: read what is new
        // first (all of it, so that who left since marks the streams due).
        self.read_on(space)?;
        let (state, keys, roster) = self.context(space)?;
        let client = Client::new(&self.transport, published(&state)?, self.domain, &keys);
        let (generation, previous) = self.current(space, stream)?;
        let key = StreamKey::generate();
        let links = new_space_generation_from(&roster, &key, Some((generation, &previous)))?;
        let next = links.generation;
        let record = roster.next(RosterRecord { space_links: Some(links), ..RosterRecord::blank(space) }).sign(&keys);
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        )?;
        self.store.add_roster_record(self.domain, &record)?;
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
        let writer = self.writer(space, &keys, &self.roster(space)?, stream)?;
        // One that skips a broken generation holds no key before (the roster chains it).
        let before = if next == generation + 1 { previous } else { StreamKey([0; 32]) };
        let record = StreamRecord::generation(&writer, stream, next, &key, &before);
        self.post_record(space, &client, &record, Some(key.token_text(self.domain, Token::Write, stream, next)))?;
        Ok(self.store.set_due(space, stream, false)?)
    }

    /// Where a new generation of a stream is linked: the streams above it still here, and the persons of its audience
    /// – or, without one, the persons this device linked it to – still in the space.
    fn link_targets(&self, space: &SpaceId, stream: &StreamId, roster: &Roster) -> Result<Vec<Parent>, SyncError> {
        let parents = self.store.parents(space, stream)?;
        let mut targets = Vec::new();
        for parent in &parents {
            if let Parent::Stream(above) = parent
                && self.store.stream(space, above)?.is_some_and(|above| !above.purging)
            {
                targets.push(parent.clone());
            }
        }
        let audience = self.audience(space, stream)?;
        let persons = match audience {
            Some(audience) => audience.into_iter().map(Parent::Person).collect(),
            None => parents,
        };
        targets.extend(persons.into_iter().filter(|parent| match parent {
            Parent::Person(person) => roster.person(person).is_some(),
            Parent::Stream(_) => false,
        }));
        Ok(targets)
    }
}
