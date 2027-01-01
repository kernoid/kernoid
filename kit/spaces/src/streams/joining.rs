// SPDX-License-Identifier: MIT
//! Coming in: invitations, requests to join and letting them in, recovery codes, adding a person with one.

use std::collections::BTreeSet;

use kernoid_core::log::DeviceId;
use kernoid_core::{Sha256Hash, SpaceId, base64url, from_base64url, from_root, to_root};
use kernoid_crypt::RecoveryCode;
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{
    Device, DeviceKeyId, Joining, Permission, Person, PersonId, Roster, RosterRecord, SpaceLinks, StreamKey,
    link_to_person, person_key, proves_recovery, recovery_proof,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::client::{Client, Tokens, published, transient};
use super::renewing::Renewal;
use super::sync::StreamsReport;
use super::{State, Streams};
use crate::store::streams::StreamBackend;
use crate::{INVITATION_LIFETIME, SyncError, now_ms, state_error};

pub(super) fn now_s() -> u64 {
    now_ms() / 1000
}

/// What an invitation is to be ([`Streams::invite_as`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inviting {
    /// For a new person, or for another device of this device's person.
    pub new_person: bool,
    /// What the invited device may do once it is added – none: reading ([`Streams::invite_with`]).
    pub permissions: Vec<Permission>,
    /// When the access of the invited device ends, in seconds since 1970 ([`Streams::invite_until`]).
    pub until: Option<u64>,
    /// How long the invitation is good for, in seconds: no longer than [`INVITATION_LIFETIME`], which it is without.
    pub lasts: Option<u64>,
    /// Whether nobody comes in with it until [`Streams::let_in`] says who: [`StreamsReport::asking`] names who asks.
    pub asks: bool,
}

/// A device that asked with an invitation that lets nobody in by itself ([`Inviting::asks`]).
///
/// Whoever has the invitation can ask, and under any name. What tells the right device from another is `request`, which
/// that device shows its own person ([`Streams::asked_with`]): the two are to be the same.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Asking {
    /// The hash of the whole request, with the keys the space's would be sealed to: what [`Streams::let_in`] takes.
    pub request: Sha256Hash,
    /// Which invitation it asked with ([`invitation_id`]).
    pub invitation: Sha256Hash,
    pub device: DeviceKeyId,
    /// What the device calls itself: a claim.
    pub device_name: Option<String>,
    /// What the new person calls itself: a claim, too.
    pub person_name: Option<String>,
}

/// Begins the kept secret of an invitation that asks. Versions before 0.14.1 do not know such ones: to them this is no
/// secret, so that they let nobody in with it instead of everybody.
const ASKS: &str = "asks:";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Invited {
    /// Hexadecimal; after [`ASKS`] where nobody is let in without being chosen.
    pub(super) secret: String,
    /// When it was made, in seconds since 1970 – one that is good for less than [`INVITATION_LIFETIME`] is kept as made
    /// that much earlier, which earlier versions go by as well.
    pub(super) made: u64,
    /// A new person, or a device of this device's person.
    pub(super) new_person: bool,
    /// What the invited device may once it is added – none: reading.
    permissions: Vec<Permission>,
    /// When the access of the invited device ends, in seconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<u64>,
    /// Among peers: the device it was used by, which may ask again after a break.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) used: Option<String>,
    /// Of an invitation that asks: the request that is let in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chosen: Option<Sha256Hash>,
}

impl Invited {
    fn asks(&self) -> bool {
        self.secret.starts_with(ASKS)
    }

    fn secret(&self) -> Option<[u8; 16]> {
        let secret = self.secret.strip_prefix(ASKS).unwrap_or(&self.secret);
        kernoid_codec::hex::decode(secret).ok()?.try_into().ok()
    }

    /// What it is known by ([`invitation_id`]).
    fn id(&self) -> Option<Sha256Hash> {
        self.secret().map(|secret| Sha256Hash::of(&secret))
    }

    pub(super) fn is_open(&self, now: u64) -> bool {
        now.saturating_sub(self.made) < INVITATION_LIFETIME && self.until.is_none_or(|until| until > now)
    }
}

/// What a request to join is known by on both sides: its hash, with everything in it.
fn request_id(request: &Joining) -> Sha256Hash {
    Sha256Hash::of(&to_root(request).expect("canonical"))
}

impl State {
    /// Notes which invitation a device is about to come in with, and forgets those of devices that left – but none while
    /// its invitation is kept: whether the device came in may not be known yet.
    pub(super) fn note_coming(&mut self, roster: &Roster, device: DeviceKeyId, invitation: usize) {
        let kept: BTreeSet<Sha256Hash> = self.invited.iter().filter_map(Invited::id).collect();
        self.came.retain(|known, with| roster.device(known).is_some() || kept.contains(with));
        self.came.insert(device, self.invited[invitation].id().expect("it proved the request"));
    }

    /// The device that came in with an invitation, as the roster's records say – also one that left again.
    fn who_came(&self, roster: &Roster, invitation: &Sha256Hash) -> Option<DeviceKeyId> {
        let added = |device: &DeviceKeyId| {
            roster.records().iter().any(|record| record.add_devices.iter().any(|added| added.id == *device))
        };
        self.came.iter().find(|(device, with)| *with == invitation && added(device)).map(|(device, _)| *device)
    }

    /// Whether an invitation is kept: while it is open, and until it is known what became of a device that was about to
    /// come in with it.
    fn keeps(&self, invited: &Invited, now: u64) -> bool {
        let tried = || invited.id().is_some_and(|id| self.came.values().any(|with| *with == id));
        invited.is_open(now) || (invited.used.is_none() && tried())
    }
}

/// What relays of 0.10.1 and earlier answer to a record with a device whose access ends.
const EARLIER_RELAYS_SAY: &str = "the record's signature is not its author's";

/// A device the relay refused to let in ([`StreamsReport::not_let_in`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotLetIn {
    /// Which invitation it asked with ([`invitation_id`]).
    pub invitation: Sha256Hash,
    /// When its access would have ended ([`Streams::invite_until`]), in seconds since 1970.
    pub until: Option<u64>,
    /// Whether the relay most likely does not know access that ends, as those of kernoid 0.10.1 and earlier: it has to be
    /// updated, then the device comes in. Such a relay does not say so; this is told by its answer, which finds fault
    /// with a signature this device has checked. False for every other refusal.
    pub ends_unknown: bool,
    /// Why, in the relay's words.
    pub reason: String,
}

/// The recovery code of a person added from here.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Code {
    person: PersonId,
    /// Hexadecimal.
    code: String,
    made: u64,
}

/// An invitation to a space of streams as text: the relay, `#streams=`, the space, the secret, `p` for a new
/// person or `d` for a device of the inviting person, and the hash of record 0 of the roster – what the invited device
/// knows the space by, so that a relay cannot hand it a roster of its own making.
pub fn invitation_text(
    relay: &str,
    space: &SpaceId,
    secret: &[u8; 16],
    new_person: bool,
    founding: &Sha256Hash,
) -> String {
    let kind = if new_person { "p" } else { "d" };
    format!("{}#streams={space}.{}.{kind}.{}", relay.trim_end_matches('/'), base64url(secret), base64url(&founding.0))
}

/// What an invitation is known by without telling its secret: the hash of the secret – none if the text is not an
/// invitation. [`Streams::came_with`] names the invitation a device came in with by it.
pub fn invitation_id(text: &str) -> Option<Sha256Hash> {
    parse_invitation(text).ok().map(|(_, _, secret, ..)| Sha256Hash::of(&secret))
}

/// The relay (or the peers), the space, the secret, whether it is for a new person, and the roster's first record.
pub(super) type Invitation = (String, SpaceId, [u8; 16], bool, Sha256Hash);

pub(super) fn parse_invitation(text: &str) -> Result<Invitation, SyncError> {
    let invalid = || state_error("not an invitation to a space of streams");
    let (relay, rest) = text.trim().split_once("#streams=").ok_or_else(invalid)?;
    let mut parts = rest.split('.');
    let (space, secret, kind, founding) = (parts.next(), parts.next(), parts.next(), parts.next());
    // Without the roster's first record nothing tells the space from a forgery.
    let founding: [u8; 32] = from_base64url(
        founding
            .ok_or_else(|| state_error("an invitation that does not name the roster it is for: ask for a new one"))?,
    )
    .ok_or_else(invalid)?
    .try_into()
    .map_err(|_| invalid())?;
    let space: SpaceId = space.ok_or_else(invalid)?.parse().map_err(|_| invalid())?;
    let secret: [u8; 16] =
        from_base64url(secret.ok_or_else(invalid)?).ok_or_else(invalid)?.try_into().map_err(|_| invalid())?;
    let new_person = match kind {
        Some("p") => true,
        Some("d") => false,
        _ => return Err(invalid()),
    };
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok((relay.to_owned(), space, secret, new_person, Sha256Hash(founding)))
}

/// A request to join as a state keeps it.
fn asked(request: &str) -> Result<Joining, SyncError> {
    let bytes = from_base64url(request).ok_or_else(|| state_error("the kept request to join is not one"))?;
    from_root(&bytes).map_err(|_| state_error("the kept request to join is not one"))
}

impl<B: StreamBackend> Streams<B> {
    /// An invitation: for a new person, or for another device of this device's person. The invited device may write
    /// once it is added if this one may – else it reads; [`Streams::invite_with`] gives it other permissions.
    pub fn invite(&self, space: &SpaceId, new_person: bool) -> Result<String, SyncError> {
        let may_write = self.may(space, Permission::Write).is_ok();
        self.invite_with(space, new_person, if may_write { &[Permission::Write] } else { &[] })
    }

    /// An invitation whose device may do `permissions` once it is added – none: reading. They stay with this device
    /// and are given when it adds the invited one: the invitation does not carry them, and what the invited device
    /// asks for does not count. Only permissions this device has (the roster would refuse more).
    pub fn invite_with(
        &self,
        space: &SpaceId,
        new_person: bool,
        permissions: &[Permission],
    ) -> Result<String, SyncError> {
        self.invite_as(space, &Inviting { new_person, permissions: permissions.to_vec(), ..Inviting::default() })
    }

    /// An invitation as of [`Streams::invite_with`] whose device has access until then, in seconds since 1970: the relay
    /// serves it nothing from that moment on, whether or not any other device is there to remove it – which
    /// [`Streams::remove_ended`] does. A device whose own access ends gives none that lasts longer, whatever it invites
    /// with. Every device of the space, and its relay, has to know of such ends: earlier versions do not read the roster.
    /// A relay that does not know them never lets the device in, which [`StreamsReport::not_let_in`] says here.
    pub fn invite_until(
        &self,
        space: &SpaceId,
        new_person: bool,
        permissions: &[Permission],
        until: u64,
    ) -> Result<String, SyncError> {
        let permissions = permissions.to_vec();
        self.invite_as(space, &Inviting { new_person, permissions, until: Some(until), ..Inviting::default() })
    }

    /// An invitation as `inviting` says. With [`Inviting::asks`] whoever found the invitation does not come in by it: each
    /// synchronisation names who asks ([`StreamsReport::asking`]), and [`Streams::let_in`] chooses. The invited device
    /// notices nothing but that it waits longer.
    pub fn invite_as(&self, space: &SpaceId, inviting: &Inviting) -> Result<String, SyncError> {
        if inviting.until.is_some_and(|until| until <= now_s()) {
            return Err(state_error("access that has ended already"));
        }
        if inviting.lasts.is_some_and(|lasts| lasts == 0 || lasts > INVITATION_LIFETIME) {
            return Err(state_error(format!("an invitation is good for 1 to {INVITATION_LIFETIME} seconds")));
        }
        self.at_a_relay(space)?;
        let relay = published(&self.state(space)?)?.to_owned();
        let (secret, founding) = self.invited(space, inviting)?;
        Ok(invitation_text(&relay, space, &secret, inviting.new_person, &founding))
    }

    /// Lets in the device that asked with this request ([`StreamsReport::asking`]), and no other: the next
    /// synchronisation adds it, or the one after a break. Until then another choice takes its place. Only when the person
    /// at that device reads the same [`Streams::asked_with`] is it theirs – names and the device's identity are not
    /// enough, for the identity does not cover the key the space's keys are sealed to.
    pub fn let_in(&self, space: &SpaceId, invitation: &Sha256Hash, request: &Sha256Hash) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        if state.who_came(&self.roster(space)?, invitation).is_some() {
            return Err(state_error("a device came in with this invitation already"));
        }
        let now = now_s();
        let open = |invited: &&mut Invited| invited.asks() && invited.is_open(now) && invited.id() == Some(*invitation);
        let invited = state.invited.iter_mut().find(open);
        let invited = invited.ok_or_else(|| state_error("no open invitation here that asks whom to let in"))?;
        invited.chosen = Some(*request);
        self.save_state(space, &state)
    }

    /// Takes back an invitation made here, by its [`invitation_id`]: nobody comes in with it any more. Whether there was
    /// one that was open; whoever came in already stays ([`Streams::remove_device`]). Where the last synchronisation broke
    /// off while it let a device in, only the next one knows whether that came in, and says so ([`StreamsReport::added`]).
    pub fn withdraw(&self, space: &SpaceId, invitation: &Sha256Hash) -> Result<bool, SyncError> {
        let mut state = self.state(space)?;
        let now = now_s();
        let open = |invited: &Invited| invited.used.is_none() && invited.is_open(now);
        let Some(index) = state.invited.iter().position(|i| open(i) && i.id() == Some(*invitation)) else {
            return Ok(false);
        };
        if state.who_came(&self.roster(space)?, invitation).is_some() {
            return Ok(false);
        }
        // Ended, and kept until it is known whether a device came in with it.
        state.invited[index].made = 0;
        if !state.keeps(&state.invited[index], now) {
            state.invited.remove(index);
        }
        self.save_state(space, &state)?;
        Ok(true)
    }

    /// What this device asked to join a space with, while it waits: who invited it reads the same in [`Asking::request`]
    /// and lets in the device whose person says so. A program shows both alike, and enough of it: what is shortened can
    /// be made to match by whoever has the invitation and the relay's help, the sooner the shorter it is.
    ///
    /// None once it is in, and where it asked with a version before 0.14.1.
    pub fn asked_with(&self, space: &SpaceId) -> Result<Option<Sha256Hash>, SyncError> {
        let state = self.state(space)?;
        Ok(state.asked.filter(|_| !state.joined))
    }

    /// Notes an invitation; returns its secret and what the space is known by.
    pub(super) fn invited(&self, space: &SpaceId, inviting: &Inviting) -> Result<([u8; 16], Sha256Hash), SyncError> {
        let mut state = self.state(space)?;
        let keys = self.device_keys(&state)?;
        let roster = self.roster(space)?;
        let me = roster.device(&keys.verifying().id()).ok_or_else(|| state_error("this device is not added yet"))?;
        if inviting.new_person && !me.may(Permission::Members) {
            return Err(state_error("only a device with `members` invites new persons"));
        }
        if let Some(missing) = inviting.permissions.iter().find(|p| !me.may(**p)) {
            return Err(state_error(format!("this device cannot give a permission it does not have: {missing:?}")));
        }
        let mut permissions = inviting.permissions.clone();
        permissions.sort();
        permissions.dedup();
        let secret: [u8; 16] = kernoid_core::random();
        let now = now_s();
        let kept = state.invited.iter().filter(|invited| state.keeps(invited, now)).cloned().collect();
        state.invited = kept;
        state.invited.push(Invited {
            secret: format!("{}{}", if inviting.asks { ASKS } else { "" }, kernoid_codec::hex::encode(secret)),
            made: now_s() - (INVITATION_LIFETIME - inviting.lasts.unwrap_or(INVITATION_LIFETIME)),
            new_person: inviting.new_person,
            permissions,
            until: inviting.until,
            used: None,
            chosen: None,
        });
        self.save_state(space, &state)?;
        let founding = roster.founding().ok_or_else(|| state_error("the space has no roster yet"))?;
        Ok((secret, founding))
    }

    /// The invitation a device of the space came in with, by its [`invitation_id`] – for a program that keeps something
    /// about an invitation. None for a device that was not added from here by one, and for one no longer in the space.
    pub fn came_with(&self, space: &SpaceId, device: &DeviceKeyId) -> Result<Option<Sha256Hash>, SyncError> {
        if self.roster(space)?.device(device).is_none() {
            return Ok(None);
        }
        Ok(self.state(space)?.came.get(device).copied())
    }

    /// Asks to join a space with an invitation; the space arrives once the inviting device has added this one. If the
    /// relay cannot be reached, the request is kept: joining again with the invitation, or synchronising, sends the same
    /// one again. Until this device is added, the space is one of [`Streams::waiting`], not of [`Streams::spaces`]:
    /// synchronise it until [`StreamsReport::waiting`] is false.
    pub fn join(
        &mut self,
        invitation: &str,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<SpaceId, SyncError> {
        self.named_as_relays_do()?;
        let (relay, space, secret, new_person, founding) = parse_invitation(invitation)?;
        if self.has_space(&space)? {
            let state = self.state(&space)?;
            // One that never reached the relay, as far as this device knows.
            let Some(asking) = state.asking.as_deref().filter(|_| !state.joined).map(asked).transpose()? else {
                return Err(state_error("this space is on this device already"));
            };
            if asking.proves(&secret) {
                self.ask(&space)?;
                return Ok(space);
            }
        }
        if relay.starts_with("kernoid-peer:") {
            return Err(state_error("this invitation is to a space among peers, which is joined another way"));
        }
        let (keys, person, person_seed, request) =
            self.request_to_join(&space, &secret, new_person, device_name, person_name)?;
        let state = State {
            relay: Some(relay),
            seed: kernoid_codec::hex::encode(keys.seed()),
            person,
            founding: Some(founding.hex()),
            person_seed,
            asking: Some(base64url(&to_root(&request).expect("canonical"))),
            asked: Some(request_id(&request)),
            ..State::default()
        };
        // Before the relay has it: whoever invited adds the device of the first request, and none after it.
        self.save_state(&space, &state)?;
        self.store.persist()?;
        if let Err(error) = self.ask(&space) {
            if !transient(&error) {
                self.store.remove_stream_space(&space)?;
            }
            return Err(error);
        }
        Ok(space)
    }

    /// Sends the request to join this device keeps, if the relay may not have it yet.
    pub(super) fn ask(&mut self, space: &SpaceId) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        let Some(request) = &state.asking else { return Ok(()) };
        let request = asked(request)?;
        let keys = self.device_keys(&state)?;
        let client = Client::new(&self.transport, published(&state)?, self.domain, &keys);
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/requests"),
            Tokens::default(),
            Some(to_root(&request).expect("canonical")),
            &[201],
        )?;
        state.asking = None;
        self.save_state(space, &state)
    }

    /// The keys of a device that asks to join, its person and that person's seed (hexadecimal) if it is a new one, and
    /// the request.
    #[allow(clippy::type_complexity)]
    pub(super) fn request_to_join(
        &self,
        space: &SpaceId,
        secret: &[u8; 16],
        new_person: bool,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<(HybridKeys, Option<PersonId>, Option<String>, Joining), SyncError> {
        let keys = HybridKeys::generate(self.domain);
        let mut person_seed = None;
        let (person, request) = if new_person {
            let person = PersonId::generate();
            let seed: [u8; 32] = kernoid_core::random();
            person_seed = Some(kernoid_codec::hex::encode(seed));
            let device = Device::new(&keys, person.clone(), self.device.clone(), device_name.map(str::to_owned))
                .with(&[Permission::Write]);
            let device = if self.server { device.as_server() } else { device };
            let key = person_key(self.domain, space, &person, 0, &seed, None, &[&device])?;
            let who = Person { id: person.clone(), name: person_name.map(str::to_owned) };
            (Some(person), Joining::new(secret, device, Some((who, key))))
        } else {
            // A device of the inviting person: the person is known once it is added.
            let placeholder = PersonId::generate();
            let device = Device::new(&keys, placeholder, self.device.clone(), device_name.map(str::to_owned));
            let device = if self.server { device.as_server() } else { device };
            (None, Joining::new(secret, device, None))
        };
        Ok((keys, person, person_seed, request))
    }

    /// Brings a person back on this device with a recovery code – the one made when the space was founded, or the one
    /// a person was added with. The roster the relay hands out must carry the code's proof ([`recovery_proof`]): a
    /// relay that makes a roster up, with the code's device copied into it, does not have it.
    ///
    /// A space this device was removed from may still be here ([`Streams::is_removed`]): it comes in again under a new
    /// identity, and what waited in the outbox is sent under that one – but signed events, which are the old one's. A
    /// device of the person that is in the space only synchronises.
    pub fn recover(
        &mut self,
        relay: &str,
        space: &SpaceId,
        code: &RecoveryCode,
        device_name: Option<&str>,
    ) -> Result<StreamsReport, SyncError> {
        let recovery = HybridKeys::from_seed(self.domain, code.0);
        let client = Client::new(&self.transport, relay, self.domain, &recovery);
        let roster = self.fetch_roster(&client, space, &Roster::new(self.domain, space.clone()), None, false)?;
        let rdevice = roster
            .device(&recovery.verifying().id())
            .cloned()
            .ok_or_else(|| state_error("not a recovery code of this space"))?;
        if !proves_recovery(&roster, &code.0) {
            return Err(state_error("the roster the relay hands out is not the one this recovery code was made for"));
        }
        let before = if self.has_space(space)? { Some(self.state(space)?) } else { None };
        if let Some(before) = &before
            && before.joined
            && roster
                .device(&self.device_keys(before)?.verifying().id())
                .is_some_and(|device| device.person == rdevice.person)
        {
            return self.sync(space);
        }
        let founding = roster.founding().map(|hash| hash.hex());
        let seeds = roster.person_seeds(&recovery)?;
        let (generation, seed) =
            seeds.iter().next_back().map(|(g, s)| (*g, *s)).ok_or_else(|| state_error("no key of the person"))?;
        let keys = HybridKeys::generate(self.domain);
        let permissions: Vec<Permission> = rdevice.permissions.iter().copied().collect();
        let device = Device::new(&keys, rdevice.person.clone(), self.device.clone(), device_name.map(str::to_owned))
            .with(&permissions)
            .ending(rdevice.until);
        let seals = person_key(self.domain, space, &rdevice.person, generation, &seed, None, &[&device])?;
        let record = roster
            .next(RosterRecord { add_devices: vec![device], person_keys: vec![seals], ..RosterRecord::blank(space) })
            .sign(&recovery);
        let mut state = State {
            relay: Some(relay.to_owned()),
            seed: kernoid_codec::hex::encode(keys.seed()),
            person: Some(rdevice.person),
            joined: true,
            founding,
            ..State::default()
        };
        if let Some(before) = &before {
            state.codes = before.codes.clone();
            // What the device before had begun goes on under the new one; its records it signed itself.
            state.renewals = before.renewals.clone();
            state.renewals.values_mut().for_each(Renewal::sign_anew);
            for entry in self.store.outbox(space)? {
                self.store.set_outgoing_record(space, entry.seq, None)?;
            }
        }
        // Before the relay has the device: a break leaves no device of the person nobody has the keys of.
        self.save_state(space, &state)?;
        self.store.persist()?;
        self.heads.lock().expect("no panic while held").retain(|(of, _), _| of != space);
        let added = client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        );
        if let Err(error) = added {
            if !transient(&error) {
                match &before {
                    Some(before) => self.save_state(space, before)?,
                    None => self.store.remove_stream_space(space)?,
                }
            }
            return Err(error);
        }
        self.sync(space)
    }

    /// The recovery codes of the persons added from here ([`Streams::add_person`]) none of whose devices came in yet: to
    /// hand one over again when its way was interrupted.
    pub fn recovery_codes(&self, space: &SpaceId) -> Result<Vec<(PersonId, RecoveryCode)>, SyncError> {
        let roster = self.roster(space)?;
        let mut codes = Vec::new();
        for kept in self.state(space)?.codes {
            if roster.person(&kept.person).is_none() || roster.devices_of(&kept.person).count() > 1 {
                continue;
            }
            let code = kernoid_codec::hex::decode(&kept.code).ok().and_then(|code| code.try_into().ok());
            codes.push((kept.person, RecoveryCode(code.ok_or_else(|| state_error("a kept code that is not one"))?)));
        }
        Ok(codes)
    }

    /// Forgets the codes of persons who came in, who left, or who never were added.
    pub(super) fn forget_codes(&self, space: &SpaceId, roster: &Roster) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        let kept = state.codes.len();
        state.codes.retain(|code| match roster.person(&code.person) {
            Some(_) => roster.devices_of(&code.person).count() < 2,
            // The relay may just not have it yet.
            None => now_s().saturating_sub(code.made) < INVITATION_LIFETIME,
        });
        if state.codes.len() < kept { self.save_state(space, &state) } else { Ok(()) }
    }

    /// Adds a person without asking them: the person, its key, the space stream linked to it, and a recovery code
    /// whose device brings the person's first device in ([`Streams::recover`]) with `permissions` – none: reading. For
    /// handing a space to someone over another channel – kernoid's vaults give the code to an account's OpenPGP key
    /// (KPR 0006, 10). Whoever adds the person knew the code: until the person's devices remove the recovery device,
    /// its maker could act as the person. This device keeps the code
    /// until a device came in with it ([`Streams::recovery_codes`]). Needs `members`.
    pub fn add_person(
        &mut self,
        space: &SpaceId,
        name: Option<&str>,
        permissions: &[Permission],
    ) -> Result<(PersonId, RecoveryCode), SyncError> {
        self.at_a_relay(space)?;
        // A record follows the roster's newest one: read what is new first.
        self.read_on(space)?;
        let (mut state, keys, roster) = self.context(space)?;
        if !roster.device(&keys.verifying().id()).is_some_and(|d| d.may(Permission::Members)) {
            return Err(state_error("only a device with `members` adds persons"));
        }
        let code = RecoveryCode::generate();
        let recovery = HybridKeys::from_seed(self.domain, code.0);
        let person = PersonId::generate();
        let seed: [u8; 32] = kernoid_core::random();
        let device_name: DeviceId =
            format!("recovery-{}", &recovery.verifying().id().hex()[..12]).parse().expect("a device name");
        let founding = roster.founding().ok_or_else(|| state_error("the space has no roster yet"))?;
        let device = Device::new(&recovery, person.clone(), device_name, Some("Recovery code".into()))
            .with(permissions)
            .with_proof(recovery_proof(self.domain, &code.0, space, &founding));
        let key = person_key(self.domain, space, &person, 0, &seed, None, &[&device])?;
        let current = roster.space_generation().ok_or_else(|| state_error("no space stream"))?;
        let space_stream = roster.space_stream().cloned().ok_or_else(|| state_error("no space stream"))?;
        let space_key = self
            .store
            .stream_keys(space, &space_stream)?
            .remove(&current)
            .ok_or_else(|| state_error("no current key of the space stream"))?;
        let link = link_to_person(self.domain, space, &space_stream, current, &space_key, &key)?;
        let record = roster
            .next(RosterRecord {
                add_persons: vec![Person { id: person.clone(), name: name.map(str::to_owned) }],
                add_devices: vec![device],
                person_keys: vec![key],
                space_links: Some(SpaceLinks {
                    generation: current,
                    read: None,
                    links: vec![link],
                    previous: None,
                    previous_generation: None,
                }),
                ..RosterRecord::blank(space)
            })
            .sign(&keys);
        let client = Client::new(&self.transport, published(&state)?, self.domain, &keys);
        // Kept before the relay has the person: without the code nobody comes in as them.
        let kept = Code { person: person.clone(), code: kernoid_codec::hex::encode(code.0), made: now_s() };
        state.codes.push(kept);
        self.save_state(space, &state)?;
        self.store.persist()?;
        let added = client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        );
        if let Err(error) = added {
            if !transient(&error) {
                state.codes.pop();
                self.save_state(space, &state)?;
            }
            return Err(error);
        }
        self.store.add_roster_record(self.domain, &record)?;
        Ok((person, code))
    }

    /// Adds the devices and persons that asked with an invitation from here, and reports them and those the relay refused.
    pub(super) fn admit(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        keys: &HybridKeys,
        me: &Device,
        state: &mut State,
        report: &mut StreamsReport,
    ) -> Result<(), SyncError> {
        // An invitation is good once: the relay may have added a device whose answer did not arrive here.
        let invited = state.invited.len();
        let roster = self.roster(space)?;
        let mut settled = BTreeSet::new();
        for id in state.invited.iter().filter_map(Invited::id) {
            if let Some(device) = state.who_came(&roster, &id) {
                settled.insert(id);
                state.unnamed.push(device);
            }
        }
        // And for a day at most, whenever its request arrives: whoever finds it later does not come in.
        let now = now_s();
        state.invited.retain(|invited| invited.is_open(now) && invited.id().is_none_or(|id| !settled.contains(&id)));
        if state.invited.len() < invited {
            self.save_state(space, state)?;
        }
        if state.invited.is_empty() {
            return Ok(());
        }
        let requests: Vec<Value> =
            client.json("GET", &format!("/v2/spaces/{space}/requests"), Tokens::default(), None)?;
        for request in requests {
            let Ok(joining) = from_root::<Joining>(request.to_string().as_bytes()) else { continue };
            let Some(index) = state.invited.iter().position(|invited| {
                invited.new_person == joining.person.is_some()
                    && invited.secret().is_some_and(|secret| joining.proves(&secret))
            }) else {
                continue;
            };
            let invited = &state.invited[index];
            let asked = request_id(&joining);
            if invited.asks() && invited.chosen != Some(asked) {
                report.asking.push(Asking {
                    request: asked,
                    invitation: invited.id().expect("it proved the request"),
                    device: joining.device.id,
                    device_name: joining.device.name.clone(),
                    person_name: joining.person.as_ref().and_then(|(person, _)| person.name.clone()),
                });
                continue;
            }
            let roster = self.roster(space)?;
            // Where the space stream moved on to a key this device does not hold yet, a later round admits.
            let space_key = match (roster.space_stream(), roster.space_generation()) {
                (Some(stream), Some(current)) => self.store.stream_keys(space, stream)?.remove(&current),
                _ => None,
            };
            let invited = &state.invited[index];
            let Some(record) = self.admission(space, &roster, keys, me, invited, &joining, space_key.as_ref())? else {
                continue;
            };
            // A request the roster's rules refuse (a person or a device name taken, a key of another generation) is
            // passed over: it must not stop this device's synchronisation.
            if roster.clone().apply(record.clone()).is_err() {
                continue;
            }
            // Before the relay has it: whatever breaks off then, no device is in whose invitation is not known.
            state.note_coming(&roster, joining.device.id, index);
            self.save_state(space, state)?;
            let (status, answer) = client.send(
                "POST",
                &format!("/v2/spaces/{space}/roster"),
                Tokens::default(),
                Some(to_root(&record).expect("canonical")),
            )?;
            if status == 201 {
                self.store.add_roster_record(self.domain, &record)?;
                state.invited.remove(index);
                state.unnamed.push(joining.device.id);
                self.save_state(space, state)?;
            } else if status == 403 {
                let until = record.add_devices.iter().find_map(|device| device.until);
                let reason = match Client::refused(status, &answer) {
                    SyncError::Refused { message, .. } => message,
                    other => other.to_string(),
                };
                report.not_let_in.push(NotLetIn {
                    invitation: state.came[&joining.device.id],
                    until,
                    // A relay that does not know `until` leaves it out of what it checks the signature over.
                    ends_unknown: until.is_some() && reason == EARLIER_RELAYS_SAY,
                    reason,
                });
            }
        }
        // Those that asked with an invitation someone came in with just now are not asked about any more.
        report.asking.retain(|asking| state.invited.iter().any(|invited| invited.id() == Some(asking.invitation)));
        Ok(())
    }

    /// Names the devices that came in with invitations from here and were not named yet: only in a report that is returned,
    /// whatever broke off since they came in. One that left again is not named.
    pub(super) fn name_added(&self, space: &SpaceId, report: &mut StreamsReport) -> Result<(), SyncError> {
        let mut state = self.state(space)?;
        if state.unnamed.is_empty() {
            return Ok(());
        }
        let roster = self.roster(space)?;
        report.added = std::mem::take(&mut state.unnamed);
        report.added.retain(|device| roster.device(device).is_some());
        self.save_state(space, &state)
    }

    /// The record that adds the device that asked with an invitation – and its person, if it is a new one; none if the
    /// request does not fit the roster, or without the space stream's current key for a new person.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn admission(
        &self,
        space: &SpaceId,
        roster: &Roster,
        keys: &HybridKeys,
        me: &Device,
        invitation: &Invited,
        joining: &Joining,
        space_key: Option<&StreamKey>,
    ) -> Result<Option<RosterRecord>, SyncError> {
        // What an invited device may is what the inviting device gave its invitation, not what it asks for – and
        // never more than the inviting device may now (its permissions may have changed since).
        let permissions = invitation.permissions.iter().copied().filter(|p| me.may(*p)).collect::<BTreeSet<_>>();
        let until = [invitation.until, me.until].into_iter().flatten().min();
        let invited = |person: PersonId| Device {
            person,
            permissions: permissions.clone(),
            until,
            // What a device says of itself to be trusted less, it may say.
            proof: None,
            ..joining.device.clone()
        };
        let record = match &joining.person {
            Some((person, key)) => {
                let current = roster.space_generation().ok_or_else(|| state_error("no space stream"))?;
                let space_stream = roster.space_stream().cloned().ok_or_else(|| state_error("no space stream"))?;
                let Some(space_key) = space_key else { return Ok(None) };
                let Ok(link) = link_to_person(self.domain, space, &space_stream, current, space_key, key) else {
                    return Ok(None);
                };
                RosterRecord {
                    add_persons: vec![person.clone()],
                    add_devices: vec![invited(person.id.clone())],
                    person_keys: vec![key.clone()],
                    space_links: Some(SpaceLinks {
                        generation: current,
                        read: None,
                        links: vec![link],
                        previous: None,
                        previous_generation: None,
                    }),
                    ..RosterRecord::blank(space)
                }
            }
            None => {
                let seeds = roster.person_seeds(keys)?;
                let (generation, seed) = seeds
                    .iter()
                    .next_back()
                    .map(|(g, s)| (*g, *s))
                    .ok_or_else(|| state_error("no key of the person"))?;
                let device = invited(me.person.clone());
                let Ok(seals) = person_key(self.domain, space, &me.person, generation, &seed, None, &[&device]) else {
                    return Ok(None);
                };
                RosterRecord { add_devices: vec![device], person_keys: vec![seals], ..RosterRecord::blank(space) }
            }
        };
        Ok(Some(roster.next(record).sign(keys)))
    }
}
