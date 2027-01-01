// SPDX-License-Identifier: MIT
//! A device's spaces of streams (KPR 0012), synchronised through a relay.
//!
//! [`Streams`] founds a space, invites devices and persons, follows the streams the device can open – starting at its
//! person's stream and the space stream, going down the links it finds –, writes events into a stream (making a new
//! generation first when the stream is due since someone was removed), makes streams below others or for a person
//! alone, shares a stream with a person, keeps originals of a stream (large ones in parts), and purges a stream.
//!
//! A space lives on the device first (KPR 0012, 11): [`Streams::found_local`] founds one without a relay, and what is
//! written – events, new streams, links, originals, purges – is done here at once and waits in the store's outbox in the
//! clear. [`Streams::publish`] brings such a space to a relay later; [`Streams::sync`] sends what waits first, sealed
//! with each stream's newest generation then, and a device that is offline keeps writing into its outbox the same way.
//!
//! With the feature `peer`, a space can also live among devices that reach each other directly, without a relay (KPR
//! 0012, 16 to 22): [`Streams::found_among_peers`], [`crate::peer`].

mod ahead;
#[cfg(all(test, feature = "sqlite"))]
mod ahead_tests;
mod client;
#[cfg(feature = "peer")]
pub(crate) mod exchange;
mod founding;
mod groups;
mod joining;
#[cfg(feature = "peer")]
mod judging;
mod members;
mod originals;
mod outbox;
#[cfg(feature = "peer")]
pub(crate) mod peers;
#[cfg(all(test, feature = "peer"))]
pub(crate) mod peers_tests;
mod renewing;
#[cfg(feature = "peer")]
mod room;
mod sync;
mod tree;
mod writing;

use std::collections::BTreeMap;
use std::sync::Arc;

use joining::Invited;
use kernoid_blob::Blobs;
use kernoid_core::log::{Clock, DeviceId};
use kernoid_core::{Sha256Hash, SpaceId};
use kernoid_crypt::Domain;
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{DeviceKeyId, Permission, PersonId, Roster, StreamId, StreamKey};
use serde::{Deserialize, Serialize};

#[cfg(feature = "sqlite")]
use crate::store::Store;
use crate::store::streams::{StreamBackend, StreamState};
use crate::transport::Transport;
use crate::{SyncError, state_error};

pub use ahead::{Ahead, StreamLog};
pub use joining::{Asking, Inviting, NotLetIn, invitation_id, invitation_text};
pub use originals::PART;
pub use outbox::{Delayed, Rejected};
#[cfg(feature = "peer")]
pub use peers::{PeerReport, PeerStatus};
#[cfg(feature = "peer")]
pub use room::{Room, Taken};
pub use sync::StreamsReport;
pub use writing::EVENT;

/// The kind of the event that names a stream's audience – the members of a group (KPR 0012, 8): the persons whose
/// streams its keys are sealed into. Kinds beginning with `kernoid_` are the foundation's.
pub const AUDIENCE: &str = "kernoid_audience";

/// The state of a space of streams on this device.
#[derive(Clone, Default, Serialize, Deserialize)]
struct State {
    /// The relay the space is kept at; none for a space on this device alone, until [`Streams::publish`].
    #[serde(default)]
    relay: Option<String>,
    /// The device's seed, hexadecimal.
    seed: String,
    person: Option<PersonId>,
    joined: bool,
    #[serde(default)]
    invited: Vec<Invited>,
    /// The hash of record 0 of the roster, hexadecimal: what the space was known by when this device came to it – from
    /// the invitation, the recovery code's proof, or its own founding. A roster that begins otherwise is another space.
    #[serde(default)]
    founding: Option<String>,
    /// The seed of the person's key this device made when it asked to join as a new person, hexadecimal: the key the
    /// roster gives the person must be this one. Gone once checked.
    #[serde(default)]
    person_seed: Option<String>,
    /// Of a space among peers (KPR 0012, 16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    among: Option<Among>,
    /// New generations of streams that are not finished: kept before the relay hears of them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    renewals: BTreeMap<StreamId, renewing::Renewal>,
    /// Entries of the outbox the relay refused for now, by their place.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    held: BTreeMap<i64, outbox::Held>,
    /// The request this device asks to join with (canonical, base64url), until the relay has it: the same again after a
    /// break, as the inviting device takes an invitation once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asking: Option<String>,
    /// The hash of that request, until this device is in ([`Streams::asked_with`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asked: Option<Sha256Hash>,
    /// The recovery codes of persons added from here, until a device of theirs came in with one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    codes: Vec<joining::Code>,
    /// The invitations devices came in with from here, by the hash of the invitation's secret ([`invitation_id`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    came: BTreeMap<DeviceKeyId, Sha256Hash>,
    /// Those of them that no synchronisation named yet in the report it returned ([`StreamsReport::added`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unnamed: Vec<DeviceKeyId>,
    /// The latest time of this device's clock when the relay took a request of its, which it does only from a clock that
    /// is right; in milliseconds since 1970, 0 before.
    #[serde(default, skip_serializing_if = "is_zero")]
    clock: u64,
    /// The streams with events that are held back, each with the time of the first of them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ahead: BTreeMap<StreamId, u64>,
}

fn is_zero(number: &u64) -> bool {
    *number == 0
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("relay", &self.relay)
            .field("person", &self.person)
            .field("joined", &self.joined)
            .field("founding", &self.founding)
            .finish_non_exhaustive()
    }
}

/// What a device notes of a space among peers. Kept by a build without the feature `peer` too, which changes nothing
/// of it.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Among {
    /// Where the keeper is reached and the secret of the invitation (hexadecimal), until this device is added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keeper: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
    /// The request this device asked to join with (canonical, base64url): the same again after a break.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    joining: Option<String>,
    /// The generation of the person's key the roots shown to the person are sealed to.
    #[serde(default)]
    sealed_to: u32,
    /// Records set aside were dropped: a cut that names an unknown one makes this device read everything again.
    #[serde(default)]
    dropped: bool,
}

/// Whether a node was removed from a space it had: its device is no longer in the roster at the relay.
pub fn is_removed(error: &SyncError) -> bool {
    matches!(error, SyncError::State(message) if message.contains("removed from the space"))
}

/// What one node – a device, or a server – holds of its spaces of streams, and how it synchronises them; kept in a
/// [`StreamBackend`]: SQLite on a device ([`Store`], the default), PostgreSQL on a server (kernoid-relay's `node`).
#[cfg(feature = "sqlite")]
pub struct Streams<B: StreamBackend = Store> {
    domain: Domain,
    device: DeviceId,
    store: B,
    clock: Clock,
    transport: Arc<dyn Transport>,
    server: bool,
    /// Whether what is written waits for the next synchronisation ([`Streams::sending_at_sync`]).
    at_sync: bool,
    heads: Heads,
    blobs: Option<Arc<dyn Blobs>>,
    /// Whether the outbox is being sent: what that does inside (renewing, reading again) sends nothing more.
    flushing: bool,
    /// The streams being renewed, each because the one before it is linked below it.
    renewing: Vec<StreamId>,
    #[cfg(feature = "peer")]
    views: peers::Views,
    #[cfg(feature = "peer")]
    rooms: room::Rooms,
}

/// What one node – a device, or a server – holds of its spaces of streams, and how it synchronises them; kept in a
/// [`StreamBackend`] – PostgreSQL on a server (kernoid-relay's `node`).
#[cfg(not(feature = "sqlite"))]
pub struct Streams<B: StreamBackend> {
    domain: Domain,
    device: DeviceId,
    store: B,
    clock: Clock,
    transport: Arc<dyn Transport>,
    server: bool,
    /// Whether what is written waits for the next synchronisation ([`Streams::sending_at_sync`]).
    at_sync: bool,
    heads: Heads,
    blobs: Option<Arc<dyn Blobs>>,
    /// Whether the outbox is being sent: what that does inside (renewing, reading again) sends nothing more.
    flushing: bool,
    /// The streams being renewed, each because the one before it is linked below it.
    renewing: Vec<StreamId>,
    #[cfg(feature = "peer")]
    views: peers::Views,
    #[cfg(feature = "peer")]
    rooms: room::Rooms,
}

/// The identity of the record this node wrote last into each stream it wrote into since it started: what its next
/// record there names as the one before.
type Heads = std::sync::Mutex<BTreeMap<(SpaceId, StreamId), Option<Sha256Hash>>>;

impl<B: StreamBackend> std::fmt::Debug for Streams<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streams").field("domain", &self.domain).field("device", &self.device).finish_non_exhaustive()
    }
}

impl<B: StreamBackend> Streams<B> {
    /// The spaces of streams of a device named `device`, kept in `store`.
    pub fn open(domain: Domain, device: DeviceId, store: B) -> Self {
        Self::with_transport(domain, device, store, crate::transport::default_transport())
    }

    /// The same, reaching relays through `transport` – e.g. a web page's worker.
    pub fn with_transport(domain: Domain, device: DeviceId, store: B, transport: Arc<dyn Transport>) -> Self {
        Streams {
            domain,
            clock: Clock::new(device.clone()),
            device,
            store,
            transport,
            server: false,
            at_sync: false,
            heads: Heads::default(),
            blobs: None,
            flushing: false,
            renewing: Vec::new(),
            #[cfg(feature = "peer")]
            views: peers::Views::default(),
            #[cfg(feature = "peer")]
            rooms: room::Rooms::default(),
        }
    }

    /// Keeps originals in `blobs` too – sealed, as the relay keeps them: [`Streams::put_original`] then works without a
    /// relay, and [`Streams::original`] reads them here first (and keeps what it fetched).
    pub fn with_blobs(mut self, blobs: Arc<dyn Blobs>) -> Self {
        self.blobs = Some(blobs);
        self
    }

    /// A server's node: its devices say so in the roster (`Device::server`), so that every member sees that its
    /// operator can read what the node is shown.
    pub fn as_server(mut self) -> Self {
        self.server = true;
        self
    }

    /// Sends what is written with the next synchronisation only: writing, making and linking streams, keeping an
    /// original ([`Streams::with_blobs`]) and purging reach for no network and wait for none, however slow it is. What the
    /// relay refuses for good is then told by [`StreamsReport::rejected`] alone. What asks the relay for something – to
    /// join, to remove a device, to fetch an original – does so at once as ever; so does keeping an original without a
    /// store of originals. Among peers nothing changes.
    pub fn sending_at_sync(mut self) -> Self {
        self.at_sync = true;
        self
    }

    /// The store, to change it as a whole – e.g. to keep it elsewhere than in a file.
    pub fn store_mut(&mut self) -> &mut B {
        &mut self.store
    }

    pub fn store(&self) -> &B {
        &self.store
    }

    /// The spaces of streams on this device – without those it waits to be let into ([`Streams::waiting`]).
    pub fn spaces(&self) -> Result<Vec<SpaceId>, SyncError> {
        let mut spaces = self.store.stream_spaces()?;
        let waiting = self.waiting()?;
        spaces.retain(|space| !waiting.contains(space));
        Ok(spaces)
    }

    /// The spaces this device asked to join and is not let into yet, also after a restart: each becomes one of
    /// [`Streams::spaces`] when it is synchronised – or, among peers, reaches the inviting device – after that device added
    /// this one. [`Streams::forget`] gives up waiting.
    pub fn waiting(&self) -> Result<Vec<SpaceId>, SyncError> {
        let mut waiting = Vec::new();
        for space in self.store.spaces_with_state()? {
            if !self.state(&space)?.joined {
                waiting.push(space);
            }
        }
        Ok(waiting)
    }

    /// A relay makes the label from the scheme: with another one it would take no signature. Better said before there
    /// are keys of it.
    fn named_as_relays_do(&self) -> Result<(), SyncError> {
        let Domain { label, scheme } = self.domain;
        if label.strip_suffix("/crypt") == Some(scheme) {
            return Ok(());
        }
        Err(state_error(format!("the label of the domain {scheme:?} has to be \"{scheme}/crypt\", not {label:?}")))
    }

    fn state(&self, space: &SpaceId) -> Result<State, SyncError> {
        let text = self.store.space_state(space)?.ok_or_else(|| state_error("not a space of streams here"))?;
        serde_json::from_str(&text).map_err(|e| state_error(e.to_string()))
    }

    fn save_state(&self, space: &SpaceId, state: &State) -> Result<(), SyncError> {
        Ok(self.store.set_space_state(space, &serde_json::to_string(state).expect("JSON"))?)
    }

    fn device_keys(&self, state: &State) -> Result<HybridKeys, SyncError> {
        let seed: [u8; 32] = kernoid_codec::hex::decode(&state.seed)
            .ok()
            .and_then(|seed| seed.try_into().ok())
            .ok_or_else(|| state_error("the stored seed is not valid"))?;
        Ok(HybridKeys::from_seed(self.domain, seed))
    }

    /// The roster of a space as this device has it.
    pub fn roster(&self, space: &SpaceId) -> Result<Roster, SyncError> {
        #[cfg(feature = "peer")]
        if let Some(view) = self.view(space)? {
            return Ok(view.resolved().line.clone());
        }
        Ok(self.store.roster(self.domain, space)?)
    }

    /// This device's person in a space.
    pub fn person(&self, space: &SpaceId) -> Result<PersonId, SyncError> {
        self.state(space)?.person.ok_or_else(|| state_error("this device is not added yet"))
    }

    /// The identity of this device in a space.
    pub fn device_id(&self, space: &SpaceId) -> Result<DeviceKeyId, SyncError> {
        Ok(self.device_keys(&self.state(space)?)?.verifying().id())
    }

    /// The space stream: every person reads it.
    pub fn space_stream(&self, space: &SpaceId) -> Result<StreamId, SyncError> {
        self.roster(space)?.space_stream().cloned().ok_or_else(|| state_error("the space has no roster yet"))
    }

    /// A person's stream, where links shown to the person alone go.
    pub fn person_stream(&self, space: &SpaceId, person: &PersonId) -> StreamId {
        StreamId::of_person(self.domain, space, person)
    }

    /// The streams this device can open – without those asked to be purged ([`Streams::purge`]).
    pub fn streams(&self, space: &SpaceId) -> Result<Vec<StreamState>, SyncError> {
        Ok(self.store.streams(space)?.into_iter().filter(|state| !state.purging).collect())
    }

    /// Whether a stream was asked to be purged, which still waits in the outbox.
    fn is_purging(&self, space: &SpaceId, stream: &StreamId) -> Result<bool, SyncError> {
        Ok(self.store.stream(space, stream)?.is_some_and(|state| state.purging))
    }

    /// Refuses a stream that was asked to be purged.
    fn shown(&self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        if self.is_purging(space, stream)? {
            return Err(state_error(format!("{stream} was purged")));
        }
        Ok(())
    }

    /// This device's name in the logs: the author of its events ([`kernoid_core::log::Event::device`]).
    pub fn device_name(&self) -> &DeviceId {
        self.clock.device()
    }

    /// The events of a stream on this device: what is shown, and apart from it what is dated too far ahead to be shown yet.
    pub fn log(&self, space: &SpaceId, stream: &StreamId) -> Result<StreamLog, SyncError> {
        if self.is_purging(space, stream)? {
            return Ok(StreamLog::default());
        }
        self.log_apart(space, stream)
    }

    /// Forgets a space on this device – after it was removed from it, before it comes in again with a recovery code.
    pub fn forget(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        #[cfg(feature = "peer")]
        self.forget_view(space);
        Ok(self.store.remove_stream_space(space)?)
    }

    /// Whether this device was removed from a space it had: its device is no longer in the roster at the relay. The
    /// same as [`is_removed`], which needs no type of store.
    pub fn is_removed(error: &SyncError) -> bool {
        is_removed(error)
    }

    /// Whether this device is a device of the space already (it may still wait to be added).
    pub fn has_space(&self, space: &SpaceId) -> Result<bool, SyncError> {
        Ok(self.store.space_state(space)?.is_some())
    }

    /// The relay a space is kept at; none for a space on this device alone.
    pub fn relay(&self, space: &SpaceId) -> Result<Option<String>, SyncError> {
        Ok(self.state(space)?.relay)
    }

    /// Refuses what a space among peers does not do (KPR 0012, 16).
    fn at_a_relay(&self, space: &SpaceId) -> Result<(), SyncError> {
        match self.state(space)?.among {
            Some(_) => Err(state_error("not in a space among peers (KPR 0012, 16)")),
            None => Ok(()),
        }
    }

    fn context(&self, space: &SpaceId) -> Result<(State, HybridKeys, Roster), SyncError> {
        let state = self.state(space)?;
        let keys = self.device_keys(&state)?;
        let roster = self.roster(space)?;
        if roster.device(&keys.verifying().id()).is_none() {
            return Err(state_error("this device is not a device of the space (yet)"));
        }
        #[cfg(feature = "peer")]
        if self.view(space)?.is_some_and(|view| !view.resolved().is_member(&keys.verifying().id())) {
            return Err(state_error("this device was removed from the space by another one"));
        }
        Ok((state, keys, roster))
    }

    /// The newest key of a stream this device holds, with its generation.
    fn current(&self, space: &SpaceId, stream: &StreamId) -> Result<(u32, StreamKey), SyncError> {
        self.held_keys(space, stream)?
            .into_iter()
            .next_back()
            .ok_or_else(|| state_error(format!("this device cannot open {stream}")))
    }

    /// The keys of a stream this device holds, by generation. Among peers they follow from the stream's root and the
    /// space stream's keys (KPR 0012, 19).
    fn held_keys(&self, space: &SpaceId, stream: &StreamId) -> Result<BTreeMap<u32, StreamKey>, SyncError> {
        #[cfg(feature = "peer")]
        if let Some(view) = self.view(space)? {
            return self.keys_among_peers(space, stream, &view);
        }
        Ok(self.store.stream_keys(space, stream)?)
    }

    /// Whether this device may do what `permission` allows, as the roster it holds says.
    fn may(&self, space: &SpaceId, permission: Permission) -> Result<(), SyncError> {
        let (_, keys, roster) = self.context(space)?;
        let me = roster.device(&keys.verifying().id());
        // What it wrote now would wait for ever: the relay takes nothing of it.
        if me.is_some_and(|device| device.is_over(joining::now_s())) {
            return Err(state_error("this device's access to the space has ended"));
        }
        if !me.is_some_and(|device| device.may(permission)) {
            return Err(state_error(format!("this device may not {permission:?}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let state = State {
            seed: "seed-secret".into(),
            person_seed: Some("person-secret".into()),
            asking: Some("asking-secret".into()),
            ..State::default()
        };
        assert!(!format!("{state:?}").contains("secret"));
    }
}
