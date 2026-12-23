// SPDX-License-Identifier: MIT
//! A space among peers (KPR 0012, 16 to 22): founding it, the roster as a tree with its line, the keys that follow from
//! it, removing and adding, and what a device writes. What is taken of others' records is [`super::judging`]'s, the
//! exchange [`crate::peer`]'s.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use kernoid_base::log::Event;
use kernoid_base::{Bytes, Sha256Hash, SpaceId, base64url, from_base64url, from_root, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::signed::{self, Signed};
use kernoid_crypt::stream::{
    Device, DeviceKeyId, Fork, Joining, LinkBody, Permission, Person, PersonId, PersonPermissions, Resolved,
    RosterRecord, RosterTree, StreamId, StreamKey, StreamRecord, Writer, new_space_generation_from, person_key,
};
use serde_json::json;

use super::joining::now_s;
use super::outbox::Pending;
use super::room::Taken;
use super::{Among, State, Streams};
use crate::store::Store;
use crate::store::peers::{Kept, Verdict};
use crate::store::streams::{Parent, StreamBackend};
use crate::{INVITATION_LIFETIME, SyncError, state_error};

/// The kind of the event that says how far a device's records in a stream are taken after it lost the right to write.
pub(crate) const CUT: &str = "kernoid_cut";
/// The kind of the event that ends a stream among peers.
pub(crate) const PURGE: &str = "kernoid_purge";
/// How an invitation among peers begins.
pub(crate) const SCHEME: &str = "kernoid-peer://";

/// What an exchange brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerReport {
    /// Records taken in, whatever was decided about them.
    pub received: usize,
    /// Streams this device can now open that it could not before.
    pub new_streams: Vec<StreamId>,
    /// Records – also of the roster – that are not authentic or not valid: not kept.
    pub refused: usize,
    /// Whether the roster's line or who is suspended changed.
    pub roster: bool,
    /// Whether everything is read again: something is needed that was dropped before.
    pub again: bool,
    /// Records are left with the other device for want of room ([`super::Room`]): the size of the smallest.
    pub left: Option<u64>,
}

impl PeerReport {
    pub fn add(&mut self, other: PeerReport) {
        self.received += other.received;
        self.new_streams.extend(other.new_streams);
        self.refused += other.refused;
        self.roster |= other.roster;
        self.again |= other.again;
        self.left = self.left.into_iter().chain(other.left).min();
    }

    /// Whether anything of the space changed here.
    pub fn is_news(&self) -> bool {
        self.received > 0 || self.roster || !self.new_streams.is_empty()
    }
}

/// Where a keeper is reached, the invitation's secret, and the request to be added.
pub(crate) type Asking = (Vec<String>, [u8; 16], Vec<u8>);

/// How a space among peers stands on this device.
#[derive(Debug, Clone, Default)]
pub struct PeerStatus {
    /// Whether this device is a device of the space: `false` while it waits to be added, and once it was removed.
    pub member: bool,
    /// The device that adds others (KPR 0012, 17).
    pub keeper: Option<Device>,
    /// The devices of the space now.
    pub devices: Vec<Device>,
    /// Devices another device removed at the same time as the line went on: treated as removed.
    pub suspended: Vec<Device>,
    /// What fell off the line, and with it who has to ask again.
    pub forks: Vec<Fork>,
    /// Records whose author's right is not shown (yet): neither shown nor handed on.
    pub aside: usize,
    /// Records that name one before them this device was not handed.
    pub missing: usize,
    /// What is kept of others, and whether something was left with them for want of room.
    pub room: Taken,
}

/// What a device computes from the roster's tree and its keys, kept until either changes.
#[derive(Debug)]
pub(crate) struct View {
    pub(crate) tree: RosterTree,
    /// The space stream's keys by generation: the line's first, then those of losing branches.
    pub(super) space_keys: BTreeMap<u32, Vec<StreamKey>>,
    /// Which of them are of losing branches, with the hash of the read token the branch names.
    pub(super) lost: Vec<(u32, Sha256Hash, StreamKey)>,
    /// This person's keys by generation, the line's first.
    pub(super) person_keys: BTreeMap<u32, Vec<HybridKeys>>,
    pub(super) inbox: Option<StreamId>,
}

impl View {
    pub(crate) fn resolved(&self) -> &Resolved {
        self.tree.resolved().expect("a view has a roster")
    }

    pub(super) fn space_stream(&self) -> &StreamId {
        self.resolved().line.space_stream().expect("record 0 names it")
    }
}

impl View {
    /// Whether the line, or a losing branch that still counts, removed a device – rather than a losing branch alone
    /// having added it.
    pub(crate) fn known_as_removed(&self, device: &DeviceKeyId) -> bool {
        self.resolved().suspended.contains(device) || self.resolved().line.device_ever(device).is_some()
    }
}

/// The views of the spaces among peers; none for a space at a relay.
pub(super) type Views = Mutex<BTreeMap<SpaceId, Option<Arc<View>>>>;

impl<B: StreamBackend> Streams<B> {
    pub(crate) fn peers(&self) -> Result<&Store, SyncError> {
        self.store.device_store().ok_or_else(|| state_error("spaces among peers are kept in a device's store"))
    }

    /// The view of a space among peers; none for a space at a relay, on this device alone, or not here yet.
    pub(crate) fn view(&self, space: &SpaceId) -> Result<Option<Arc<View>>, SyncError> {
        if let Some(known) = self.views.lock().expect("no panic while held").get(space) {
            return Ok(known.clone());
        }
        let Some(state) = self.store.space_state(space)?.is_some().then(|| self.state(space)).transpose()? else {
            return Ok(None);
        };
        let mut view = None;
        if state.among.is_some() {
            let mut tree = RosterTree::new(self.domain, space.clone());
            for (_, record) in self.peers()?.peer_roster(space, 0)? {
                tree.insert(record).map_err(|e| state_error(format!("the roster kept here: {e}")))?;
            }
            if !tree.is_empty() {
                view = Some(Arc::new(self.view_of(space, &state, tree)?));
            }
        }
        self.views.lock().expect("no panic while held").insert(space.clone(), view.clone());
        Ok(view)
    }

    pub(crate) fn peer_view(&self, space: &SpaceId) -> Result<Arc<View>, SyncError> {
        self.view(space)?.ok_or_else(|| state_error("not a space among peers here"))
    }

    pub(super) fn forget_view(&self, space: &SpaceId) {
        self.views.lock().expect("no panic while held").remove(space);
        self.heads.lock().expect("no panic while held").retain(|(of, _), _| of != space);
        self.rooms.recount(space);
    }

    pub(super) fn view_of(&self, space: &SpaceId, state: &State, tree: RosterTree) -> Result<View, SyncError> {
        let me = self.device_keys(state)?;
        let resolved = tree.resolved().expect("not empty");
        let mut space_keys: BTreeMap<u32, Vec<StreamKey>> = BTreeMap::new();
        let mut person_keys: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
        let mut lost: Vec<(u32, Sha256Hash, StreamKey)> = Vec::new();
        // A device that is no longer in the line opens nothing new; what it had stays.
        for (generation, key) in resolved.line.space_keys(&me).unwrap_or_default() {
            space_keys.entry(generation).or_default().push(key);
        }
        for (generation, seed) in resolved.line.person_seeds(&me).unwrap_or_default() {
            person_keys.entry(generation).or_default().push(seed);
        }
        let stream = resolved.line.space_stream().expect("record 0 names it").clone();
        for branch in &resolved.branches {
            for (generation, key) in branch.roster.space_keys(&me).unwrap_or_default() {
                let read = key.read_hash(self.domain, &stream, generation);
                if resolved.line.space_read(generation) != Some(read) {
                    lost.push((generation, read, key));
                }
            }
            for (generation, seed) in branch.roster.person_seeds(&me).unwrap_or_default() {
                let known = person_keys.entry(generation).or_default();
                if !known.contains(&seed) {
                    known.push(seed);
                }
            }
        }
        lost.extend(self.peers()?.peer_space_keys(space)?);
        lost.sort_by_key(|(generation, read, _)| (*generation, *read));
        lost.dedup_by_key(|(generation, read, _)| (*generation, *read));
        // One that was off the line may be on it again.
        lost.retain(|(generation, read, _)| resolved.line.space_read(*generation) != Some(*read));
        for (generation, _, key) in &lost {
            space_keys.entry(*generation).or_default().push(key.clone());
        }
        let person_keys = person_keys
            .into_iter()
            .map(|(generation, seeds)| {
                (generation, seeds.into_iter().map(|seed| HybridKeys::from_seed(self.domain, seed)).collect())
            })
            .collect();
        let inbox = self
            .tree_person(&tree, &me.verifying().id())
            .map(|person| StreamId::of_person(self.domain, space, &person));
        Ok(View { tree, space_keys, lost, person_keys, inbox })
    }

    fn tree_person(&self, tree: &RosterTree, me: &DeviceKeyId) -> Option<PersonId> {
        let resolved = tree.resolved()?;
        resolved
            .line
            .device(me)
            .map(|device| device.person.clone())
            .or_else(|| tree.devices_ever(me).first().map(|device| device.person.clone()))
    }

    /// The keys of a stream on the line, by generation – with every generation the space stream has.
    pub(super) fn keys_among_peers(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        view: &View,
    ) -> Result<BTreeMap<u32, StreamKey>, SyncError> {
        let line = &view.resolved().line;
        let on_line = view.space_keys.iter().filter_map(|(generation, keys)| {
            let key = keys.first()?;
            (line.space_read(*generation) == Some(key.read_hash(self.domain, view.space_stream(), *generation)))
                .then_some((*generation, key))
        });
        if stream == view.space_stream() {
            return Ok(on_line.map(|(generation, key)| (generation, key.clone())).collect());
        }
        let Some(root) = self.store.stream_keys(space, stream)?.remove(&0) else { return Ok(BTreeMap::new()) };
        Ok(on_line
            .map(|(generation, key)| (generation, root.among_peers(self.domain, space, stream, generation, key)))
            .collect())
    }

    /// Every key a record of a generation of a stream may be sealed with: the line's, then losing branches'.
    pub(super) fn keys_to_try(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        generation: u32,
        view: &View,
    ) -> Result<Vec<StreamKey>, SyncError> {
        let Some(space_keys) = view.space_keys.get(&generation) else { return Ok(Vec::new()) };
        if stream == view.space_stream() {
            return Ok(space_keys.clone());
        }
        let Some(root) = self.store.stream_keys(space, stream)?.remove(&0) else { return Ok(Vec::new()) };
        Ok(space_keys.iter().map(|key| root.among_peers(self.domain, space, stream, generation, key)).collect())
    }

    /// Every key an original of a stream may be sealed with, the newest first. A stream made before the space was one
    /// among peers sealed with its root.
    pub(super) fn keys_of_originals(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<StreamKey>, SyncError> {
        let Some(view) = self.view(space)? else {
            return Ok(self.store.stream_keys(space, stream)?.into_values().rev().collect());
        };
        let mut keys = Vec::new();
        for generation in view.space_keys.keys().rev() {
            keys.extend(self.keys_to_try(space, stream, *generation, &view)?);
        }
        keys.extend(self.store.stream_keys(space, stream)?.into_values());
        Ok(keys)
    }

    /// Founds a space among peers (KPR 0012, 16) with this device alone: others come in by invitation
    /// ([`Streams::invite_among_peers`]). Unlike a space at a relay it has no recovery code: whoever loses every
    /// device loses it.
    pub fn found_among_peers(
        &mut self,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<SpaceId, SyncError> {
        let (space, ..) = self.found_here(device_name, person_name)?;
        self.share_among_peers(&space)?;
        Ok(space)
    }

    /// Makes a space founded on this device alone ([`Streams::found_local`]) one among peers; what was written into it
    /// waits no longer. It cannot be brought to a relay any more.
    pub fn share_among_peers(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        if state.among.is_some() {
            return Ok(());
        }
        if state.relay.is_some() {
            return Err(state_error("the space is kept at a relay (KPR 0012, 16)"));
        }
        let roster = self.roster(space)?;
        for stream in self.store.streams(space)?.into_iter().filter(|stream| !stream.inbox) {
            let named = self
                .store
                .stream_keys(space, &stream.stream)?
                .get(&0)
                .is_some_and(|root| root.identity(self.domain, space) == stream.stream);
            if !named && roster.space_stream() != Some(&stream.stream) {
                return Err(state_error("this space was begun with a version before 0.10: make a new one"));
            }
        }
        let store = self.peers()?;
        for record in roster.records() {
            store.add_peer_roster(record)?;
        }
        state.among = Some(Among::default());
        self.save_state(space, &state)?;
        self.forget_view(space);
        self.keep_own_streams(space)?;
        self.flush_to_peers(space)
    }

    /// Whether a space is one among peers.
    pub fn is_among_peers(&self, space: &SpaceId) -> Result<bool, SyncError> {
        Ok(self.state(space)?.among.is_some())
    }

    /// The space stream and this person's own, as streams this device has.
    pub(super) fn keep_own_streams(&self, space: &SpaceId) -> Result<(), SyncError> {
        let view = self.peer_view(space)?;
        self.store.add_stream(space, view.space_stream(), false)?;
        if let Some(inbox) = &view.inbox {
            self.store.add_stream(space, inbox, true)?;
        }
        Ok(())
    }

    /// How a space among peers stands.
    pub fn peer_status(&self, space: &SpaceId) -> Result<PeerStatus, SyncError> {
        let Some(view) = self.view(space)? else {
            self.state(space)?.among.ok_or_else(|| state_error("not a space among peers"))?;
            return Ok(PeerStatus::default());
        };
        let resolved = view.resolved();
        let (suspended, devices) =
            resolved.line.devices().cloned().partition(|device| resolved.suspended.contains(&device.id));
        let store = self.peers()?;
        Ok(PeerStatus {
            member: resolved.is_member(&self.device_id(space)?),
            keeper: resolved.keeper().and_then(|id| resolved.line.device(&id).cloned()),
            devices,
            suspended,
            forks: resolved.forks.clone(),
            aside: store.count_aside(space)?,
            missing: store.count_missing(space)?,
            room: self.room_taken(space)?,
        })
    }

    // Writing

    pub(super) fn peer_writer<'a>(
        &self,
        space: &'a SpaceId,
        keys: &'a HybridKeys,
        view: &View,
        stream: &StreamId,
    ) -> Result<Writer<'a>, SyncError> {
        let place = (space.clone(), stream.clone());
        let known = self.heads.lock().expect("no panic while held").get(&place).copied();
        let previous = match known {
            Some(previous) => previous,
            None => {
                let me = keys.verifying().id();
                let mine: Vec<Kept> =
                    self.peers()?.peer_records(space, stream)?.into_iter().filter(|kept| kept.author == me).collect();
                let followed: BTreeSet<Sha256Hash> = mine.iter().filter_map(|kept| kept.previous).collect();
                let last = mine.iter().rev().find(|kept| !followed.contains(&kept.id)).map(|kept| kept.id);
                self.heads.lock().expect("no panic while held").insert(place, last);
                last
            }
        };
        let at = view.resolved().line.records().len() as u64 - 1;
        Ok(Writer { domain: self.domain, space, keys, at, previous })
    }

    /// Keeps a record this device made: it is in the arrival log from then on.
    fn keep_own(&self, space: &SpaceId, record: &StreamRecord, event: Option<&Event>) -> Result<(), SyncError> {
        let (cut, cut_stream) = event.map(super::judging::cut_of).unwrap_or_default();
        let kept = Kept {
            id: record.id,
            author: record.author,
            at: record.at,
            previous: record.previous,
            verdict: Verdict::Taken,
            opened: true,
            event: event.map(|event| Ok::<_, SyncError>(super::judging::hash_of(event)?.to_string())).transpose()?,
            cut,
            cut_stream,
            purge: event.is_some_and(|event| event.kind == PURGE),
        };
        self.peers()?.add_peer_record(space, &record.stream, &kept, &to_root(record).expect("canonical"))?;
        self.heads.lock().expect("no panic while held").insert((space.clone(), record.stream.clone()), Some(record.id));
        Ok(())
    }

    /// Seals what waits in the outbox into records: among peers nothing waits for anyone.
    pub(super) fn flush_to_peers(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        for entry in self.store.outbox(space)? {
            self.whole(space, |streams| {
                let pending: Pending = serde_json::from_slice(&entry.payload)
                    .map_err(|e| state_error(format!("an entry of the outbox that is not one: {e}")))?;
                streams.keep_pending(space, &entry.stream, pending)?;
                Ok(streams.store.dequeue(space, entry.seq)?)
            })?;
        }
        Ok(())
    }

    /// Does `work` with the database as a whole: what it did stays, or – if it fails – nothing of it.
    pub(super) fn whole<T>(
        &mut self,
        space: &SpaceId,
        work: impl FnOnce(&mut Self) -> Result<T, SyncError>,
    ) -> Result<T, SyncError> {
        self.peers()?.peer_begin()?;
        let result = work(self);
        self.peers()?.peer_end(result.is_ok())?;
        if result.is_err() {
            self.forget_view(space);
        }
        result
    }

    pub(super) fn keep_pending(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        pending: Pending,
    ) -> Result<(), SyncError> {
        let view = self.peer_view(space)?;
        let (_, keys, _) = self.context(space)?;
        match pending {
            Pending::Stream => {}
            Pending::Event { event } => {
                let (generation, key) = self.current(space, stream)?;
                let writer = self.peer_writer(space, &keys, &view, stream)?;
                if signed::is_signed(&event.0) {
                    let signed = Signed::read(&event.0)
                        .map_err(|e| state_error(format!("a signed event in the outbox: {e}")))?;
                    let record = StreamRecord::signed_event(&writer, stream, generation, &key, &signed);
                    self.keep_own(space, &record, Some(signed.event()))?;
                } else {
                    let event = Event::read(&event.0)?;
                    let record = StreamRecord::event(&writer, stream, generation, &key, &event);
                    self.keep_own(space, &record, Some(&event))?;
                }
            }
            Pending::Link { above, person } => {
                let root = self
                    .store
                    .stream_keys(space, stream)?
                    .remove(&0)
                    .ok_or_else(|| state_error(format!("this device cannot open {stream}")))?;
                let body = LinkBody { stream: stream.clone(), generation: 0, key: Bytes(root.0.to_vec()) };
                self.keep_link(space, &keys, &view, above.as_ref(), person.as_ref(), &body)?;
            }
            Pending::Original { parts } => {
                for part in parts {
                    let hash: Sha256Hash = part.parse().map_err(|_| state_error("not a hash of a part"))?;
                    self.peers()?.add_peer_original(space, stream, &hash, None)?;
                }
            }
            Pending::Purge { .. } => self.purge_among_peers(space, stream)?,
        }
        Ok(())
    }

    /// Ends a stream: an event that says so, by which every device drops what it holds of it (KPR 0012, 18).
    pub(super) fn purge_among_peers(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        self.may(space, Permission::Write)?;
        self.whole(space, |streams| {
            streams.store.set_purging(space, stream, false)?;
            streams.append_event(space, stream, &json!({ "kind": PURGE }))?;
            streams.judge(space, stream, &mut PeerReport::default()).map(|_| ())
        })
    }

    fn keep_link(
        &self,
        space: &SpaceId,
        keys: &HybridKeys,
        view: &View,
        above: Option<&StreamId>,
        person: Option<&PersonId>,
        body: &LinkBody,
    ) -> Result<(), SyncError> {
        let record = match (above, person) {
            (Some(above), None) => {
                let (generation, key) = self.current(space, above)?;
                StreamRecord::link(&self.peer_writer(space, keys, view, above)?, above, generation, &key, body)
            }
            (None, Some(person)) => {
                let key = view
                    .resolved()
                    .line
                    .person_key(person)
                    .ok_or_else(|| state_error(format!("no person {person} here")))?;
                let inbox = self.person_stream(space, person);
                StreamRecord::sealed_link(&self.peer_writer(space, keys, view, &inbox)?, &inbox, key, body)?
            }
            _ => return Err(state_error("a link to a stream or to a person")),
        };
        self.keep_own(space, &record, None)
    }

    // The roster

    /// Takes a record of this device's own into the roster.
    fn append(&mut self, space: &SpaceId, record: RosterRecord) -> Result<(), SyncError> {
        let hash = record.hash();
        self.absorb(space, vec![record], Vec::new())?;
        if !self.peer_view(space)?.tree.contains(&hash) {
            return Err(state_error("the roster does not take this change"));
        }
        self.settle(space)
    }

    /// The device that adds others must be this one (KPR 0012, 17).
    fn as_keeper(&self, space: &SpaceId) -> Result<(), SyncError> {
        let view = self.peer_view(space)?;
        let keeper = view.resolved().keeper();
        if keeper == Some(self.device_id(space)?) {
            return Ok(());
        }
        Err(state_error(match keeper.and_then(|id| view.resolved().line.device(&id).cloned()) {
            Some(device) => format!(
                "only the space's keeper adds devices and changes permissions: {}",
                device.name.unwrap_or_else(|| device.device.to_string())
            ),
            None => "no device is left that may manage this space's members".into(),
        }))
    }

    /// An invitation of a space among peers: `addresses` are where this device listens, as the invited one reaches them
    /// (`host:port`). Otherwise as [`Streams::invite_with`]. Only the space's keeper invites (KPR 0012, 17).
    pub fn invite_among_peers(
        &self,
        space: &SpaceId,
        addresses: &[String],
        new_person: bool,
        permissions: &[Permission],
    ) -> Result<String, SyncError> {
        self.as_keeper(space)?;
        if addresses.is_empty() || addresses.iter().any(|at| at.is_empty() || at.contains([',', '#', '/', ' '])) {
            return Err(state_error("an invitation names the addresses this device is reached at, host:port"));
        }
        let (secret, founding) = self.invited(space, new_person, permissions)?;
        let place = format!("{SCHEME}{}", addresses.join(","));
        Ok(super::invitation_text(&place, space, &secret, new_person, &founding))
    }

    /// Notes an invitation among peers and makes this device's request ([`crate::peer::join`] brings it to the
    /// keeper). The space is here, waiting, from then on.
    pub fn accept_among_peers(
        &mut self,
        invitation: &str,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<SpaceId, SyncError> {
        let (place, space, secret, new_person, founding) = super::joining::parse_invitation(invitation)?;
        let addresses = place
            .strip_prefix(SCHEME)
            .ok_or_else(|| state_error("this invitation is to a space at a relay"))?
            .split(',')
            .map(str::to_owned)
            .collect();
        if let Some(text) = self.store.space_state(&space)? {
            let state: State = serde_json::from_str(&text).map_err(|e| state_error(e.to_string()))?;
            // The same invitation again, after a break.
            let again = kernoid_codec::hex::encode(secret);
            if !state.joined && state.among.as_ref().is_some_and(|among| among.secret.as_ref() == Some(&again)) {
                return Ok(space);
            }
            return Err(state_error("this space is on this device already"));
        }
        let (keys, person, person_seed, request) =
            self.request_to_join(&space, &secret, new_person, device_name, person_name)?;
        let among = Among {
            keeper: addresses,
            secret: Some(kernoid_codec::hex::encode(secret)),
            joining: Some(base64url(&to_root(&request).expect("canonical"))),
            ..Among::default()
        };
        let state = State {
            relay: None,
            seed: kernoid_codec::hex::encode(keys.seed()),
            person,
            joined: false,
            invited: vec![],
            founding: Some(founding.hex()),
            person_seed,
            among: Some(among),
            ..State::default()
        };
        self.save_state(&space, &state)?;
        Ok(space)
    }

    /// Of a space this device asked to join: where its keeper is, the secret, and the request. None once it is in.
    pub(crate) fn joining_among_peers(&self, space: &SpaceId) -> Result<Option<Asking>, SyncError> {
        let state = self.state(space)?;
        let Some(among) = state.among.filter(|_| !state.joined) else { return Ok(None) };
        let (Some(secret), Some(joining)) = (secret_of(among.secret.as_deref()), among.joining) else {
            return Ok(None);
        };
        let request = from_base64url(&joining).ok_or_else(|| state_error("the request kept here is not one"))?;
        Ok(Some((among.keeper, secret, request)))
    }

    /// Where the keeper of a space this device asked to join is reached; nothing once it is in.
    pub fn joining_at(&self, space: &SpaceId) -> Result<Vec<String>, SyncError> {
        Ok(self.joining_among_peers(space)?.map(|(addresses, ..)| addresses).unwrap_or_default())
    }

    /// Takes the roster the keeper answered a request to join with: the space the invitation named, with this device in
    /// it.
    pub(crate) fn joined_among_peers(&mut self, space: &SpaceId, records: Vec<RosterRecord>) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        let keys = self.device_keys(&state)?;
        let founding = records.first().map(RosterRecord::hash);
        if state.founding != founding.map(|hash| hash.hex()) {
            return Err(state_error("the roster is not the one of the space this device was invited to"));
        }
        let mut tree = RosterTree::new(self.domain, space.clone());
        for record in &records {
            tree.insert(record.clone()).map_err(|e| state_error(format!("the roster is not valid: {e}")))?;
        }
        let resolved = tree.resolved().expect("not empty");
        let me = resolved
            .line
            .device(&keys.verifying().id())
            .cloned()
            .ok_or_else(|| state_error("this device was not added"))?;
        if let Some(made) = &state.person_seed {
            let seeds = resolved.line.person_seeds(&keys)?;
            if seeds.get(&0).map(kernoid_codec::hex::encode).as_ref() != Some(made) {
                return Err(state_error("the roster gives this person a key this device did not make"));
            }
        }
        state.joined = true;
        state.person = Some(me.person);
        state.person_seed = None;
        let generation = resolved.line.person_key(state.person.as_ref().expect("just set")).map_or(0, |k| k.generation);
        state.among = Some(Among { sealed_to: generation, ..Among::default() });
        self.whole(space, |streams| {
            let store = streams.peers()?;
            for record in &records {
                store.add_peer_roster(record)?;
            }
            store.set_roster(space, tree.resolved().expect("not empty").line.records())?;
            streams.save_state(space, &state)?;
            streams.forget_view(space);
            streams.keep_own_streams(space)
        })
    }

    /// The secrets of invitations that are open, and those used by a device – which may ask again.
    pub(crate) fn invitations_among_peers(&self, space: &SpaceId) -> Result<Vec<[u8; 16]>, SyncError> {
        let state = self.state(space)?;
        Ok(state
            .invited
            .iter()
            .filter(|invited| now_s().saturating_sub(invited.made) < INVITATION_LIFETIME)
            .filter_map(|invited| secret_of(Some(&invited.secret)))
            .collect())
    }

    /// Adds the device that asked with one of this device's invitations (KPR 0012, 20). One it added before with the
    /// same invitation is told so again.
    pub(crate) fn admit_peer(&mut self, space: &SpaceId, secret: &[u8; 16], request: &[u8]) -> Result<(), SyncError> {
        let joining: Joining = from_root(request).map_err(|_| state_error("not a request to join"))?;
        let mut state = self.state(space)?;
        let hex = kernoid_codec::hex::encode(secret);
        let index = state
            .invited
            .iter()
            .position(|invited| {
                invited.secret == hex
                    && now_s().saturating_sub(invited.made) < INVITATION_LIFETIME
                    && invited.new_person == joining.person.is_some()
            })
            .filter(|_| joining.proves(secret))
            .ok_or_else(|| state_error("no invitation for this request"))?;
        let view = self.peer_view(space)?;
        if let Some(used) = &state.invited[index].used {
            return if *used == joining.device.id.to_string() && view.resolved().is_member(&joining.device.id) {
                Ok(())
            } else {
                Err(state_error("this invitation was used"))
            };
        }
        self.as_keeper(space)?;
        let (_, keys, roster) = self.context(space)?;
        let me = roster.device(&keys.verifying().id()).cloned().expect("checked");
        let (_, space_key) = self.current(space, view.space_stream())?;
        let record = self
            .admission(space, &roster, &keys, &me, &state.invited[index], &joining, Some(&space_key))?
            .ok_or_else(|| state_error("the request does not fit the space"))?;
        roster.clone().apply(record.clone()).map_err(|e| state_error(format!("the request: {e}")))?;
        state.invited[index].used = Some(joining.device.id.to_string());
        // Used and added in one: an invitation whose device was not added stays good.
        self.whole(space, |streams| {
            streams.save_state(space, &state)?;
            streams.append(space, record)
        })
    }

    /// The record that removes devices and persons: every person that loses a device gets a new key, and the space
    /// stream a new one for everyone left – in one (KPR 0012, 17).
    fn removal(
        &self,
        space: &SpaceId,
        devices: &[DeviceKeyId],
        persons: &[PersonId],
    ) -> Result<RosterRecord, SyncError> {
        let (_, keys, roster) = self.context(space)?;
        let me = roster.device(&keys.verifying().id()).cloned().expect("checked");
        if !(me.may(Permission::Members) && me.may(Permission::Write)) {
            return Err(state_error("this device may not remove others: that takes `members` and `write`"));
        }
        let mut persons: BTreeSet<PersonId> = persons.iter().cloned().collect();
        let mut targets: Vec<Device> = Vec::new();
        for id in devices {
            let target = roster.device(id).cloned().ok_or_else(|| state_error("no such device in the space"))?;
            if !targets.iter().any(|known| known.id == target.id) {
                targets.push(target);
            }
        }
        // A person whose last device goes, goes too.
        for target in &targets {
            if roster.devices_of(&target.person).all(|device| targets.iter().any(|gone| gone.id == device.id)) {
                persons.insert(target.person.clone());
            }
        }
        targets.retain(|target| !persons.contains(&target.person));
        if persons.contains(&me.person) || targets.iter().any(|target| target.id == me.id) {
            return Err(state_error("this device cannot remove itself"));
        }
        let change = RosterRecord {
            remove_devices: targets.iter().map(|target| target.id).collect(),
            remove_persons: persons.into_iter().collect(),
            person_keys: self.rotated(space, &keys, &roster, &me, &targets)?,
            ..RosterRecord::blank(space)
        };
        // The new key goes to the persons' keys as this very record leaves them.
        let mut after = roster.clone();
        after.apply(roster.next(change.clone()).sign(&keys)).map_err(|e| state_error(format!("this removal: {e}")))?;
        let current = self.current(space, roster.space_stream().expect("record 0 names it"))?;
        let links = new_space_generation_from(&after, &StreamKey::generate(), Some((current.0, &current.1)))?;
        Ok(roster.next(RosterRecord { space_links: Some(links), ..change }).sign(&keys))
    }

    pub(super) fn remove_among_peers(
        &mut self,
        space: &SpaceId,
        devices: &[DeviceKeyId],
        persons: &[PersonId],
    ) -> Result<(), SyncError> {
        let record = self.removal(space, devices, persons)?;
        self.append(space, record)
    }

    pub(super) fn set_permissions_among_peers(
        &mut self,
        space: &SpaceId,
        given: PersonPermissions,
    ) -> Result<(), SyncError> {
        self.as_keeper(space)?;
        let (_, keys, roster) = self.context(space)?;
        let record =
            roster.next(RosterRecord { set_permissions: vec![given], ..RosterRecord::blank(space) }).sign(&keys);
        roster.clone().apply(record.clone()).map_err(|e| state_error(format!("these permissions: {e}")))?;
        self.append(space, record)
    }

    /// What this device has to do after the roster or its records changed: remove again who a losing branch removed (as
    /// the keeper), move its person on to a key of its own, state cuts, and bring keys to those who come later. Called
    /// at the end of every exchange.
    pub(crate) fn settle(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        let me = self.device_id(space)?;
        // Each step may change the roster once; more rounds than that would be a fault.
        for _ in 0..8 {
            let view = self.peer_view(space)?;
            let resolved = view.resolved();
            if !resolved.is_member(&me) {
                return Ok(());
            }
            let write = resolved.may(&me, Permission::Write);
            let keeper = resolved.keeper() == Some(me);
            if keeper && write && !resolved.suspended.is_empty() {
                let suspended: Vec<DeviceKeyId> = resolved.suspended.iter().copied().collect();
                let record = self.removal(space, &suspended, &[])?;
                self.absorb(space, vec![record], Vec::new())?;
                continue;
            }
            if keeper && let Some(record) = self.own_person_key(space, &view)? {
                self.absorb(space, vec![record], Vec::new())?;
                continue;
            }
            break;
        }
        let view = self.peer_view(space)?;
        if !view.resolved().may(&me, Permission::Write) {
            return Ok(());
        }
        self.state_cuts(space)?;
        // Keys of losing branches, for those added later.
        let linked: Vec<Sha256Hash> =
            self.peers()?.peer_space_keys(space)?.into_iter().map(|(_, read, _)| read).collect();
        for (generation, read, key) in view.lost.iter().filter(|(_, read, _)| !linked.contains(read)) {
            let (_, keys, _) = self.context(space)?;
            let stream = view.space_stream().clone();
            let body = LinkBody { stream: stream.clone(), generation: *generation, key: Bytes(key.0.to_vec()) };
            self.whole(space, |streams| {
                streams.keep_link(space, &keys, &view, Some(&stream), None, &body)?;
                Ok(streams.peers()?.add_peer_space_key(space, *generation, read, key)?)
            })?;
        }
        self.seal_roots_again(space, &view)
    }

    /// The record that moves this device's person on to a key of its own, when another person's device made the
    /// current one (KPR 0012, 9). The keeper takes it in; another device hands it to the keeper.
    pub(crate) fn own_person_key(&self, space: &SpaceId, view: &View) -> Result<Option<RosterRecord>, SyncError> {
        let (state, line) = (self.state(space)?, &view.resolved().line);
        let keys = self.device_keys(&state)?;
        let Some(me) = line.device(&keys.verifying().id()) else { return Ok(None) };
        let Some(current) = line.person_key(&me.person).map(|key| key.generation).filter(|g| *g > 0) else {
            return Ok(None);
        };
        if line.person_key_author(&me.person, current).is_none_or(|author| author.person == me.person) {
            return Ok(None);
        }
        let Some(known) = line.person_seeds(&keys)?.get(&current).copied() else { return Ok(None) };
        let devices: Vec<&Device> = line.devices_of(&me.person).collect();
        let seed: [u8; 32] = kernoid_base::random();
        let next = person_key(self.domain, space, &me.person, current + 1, &seed, Some(&known), &devices)?;
        Ok(Some(line.next(RosterRecord { person_keys: vec![next], ..RosterRecord::blank(space) }).sign(&keys)))
    }

    /// Takes the record another device moves its person on with – as the keeper, and nothing else.
    pub(crate) fn amend(&mut self, space: &SpaceId, from: &DeviceKeyId, record: RosterRecord) -> Result<(), SyncError> {
        self.as_keeper(space)?;
        let view = self.peer_view(space)?;
        let line = &view.resolved().line;
        let person = line.device(from).map(|device| device.person.clone());
        let only_key = RosterRecord {
            person_keys: record.person_keys.clone(),
            seq: record.seq,
            prev: record.prev,
            author: *from,
            signature: record.signature.clone(),
            ..RosterRecord::blank(space)
        };
        if record != only_key
            || record.prev != line.head()
            || record.person_keys.iter().any(|key| Some(&key.person) != person.as_ref())
        {
            return Err(state_error("not a change the keeper takes from another device"));
        }
        self.append(space, record)
    }

    /// Seals the roots shown to this device's person alone to its newest key, once each time that moved on.
    fn seal_roots_again(&mut self, space: &SpaceId, view: &View) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        let (Some(person), Some(among)) = (state.person.clone(), state.among.as_mut()) else { return Ok(()) };
        let Some(current) = view.resolved().line.person_key(&person).map(|key| key.generation) else { return Ok(()) };
        // A key another person made is moved on from first.
        if among.sealed_to == current || self.own_person_key(space, view)?.is_some() {
            return Ok(());
        }
        among.sealed_to = current;
        self.whole(space, |streams| {
            for stream in streams.store.children(space, &Parent::Person(person.clone()))? {
                if streams.store.stream(space, &stream)?.is_some_and(|stream| !stream.purging) {
                    streams.keep_pending(space, &stream, Pending::link(&Parent::Person(person.clone())))?;
                }
            }
            streams.save_state(space, &state)
        })
    }

    /// Whether a person's name is known – for a program that shows who is here.
    pub fn person_named(&self, space: &SpaceId, person: &PersonId) -> Result<Option<Person>, SyncError> {
        Ok(self.roster(space)?.person(person).cloned())
    }
}

fn secret_of(hex: Option<&str>) -> Option<[u8; 16]> {
    kernoid_codec::hex::decode(hex?).ok()?.try_into().ok()
}
