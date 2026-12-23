// SPDX-License-Identifier: MIT
//! Coming in: invitations, requests to join and letting them in, recovery codes, adding a person with one.

use std::collections::BTreeSet;

use kernoid_base::log::DeviceId;
use kernoid_base::{Sha256Hash, SpaceId, base64url, from_base64url, from_root, to_root};
use kernoid_crypt::RecoveryCode;
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{
    Device, DeviceKeyId, Joining, Permission, Person, PersonId, Roster, RosterRecord, SpaceLinks, StreamKey,
    link_to_person, person_key, proves_recovery, recovery_proof,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::client::{Client, Tokens, published};
use super::sync::StreamsReport;
use super::{State, Streams};
use crate::store::streams::StreamBackend;
use crate::{INVITATION_LIFETIME, SyncError, now_ms, state_error};

pub(super) fn now_s() -> u64 {
    now_ms() / 1000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Invited {
    pub(super) secret: String,
    pub(super) made: u64,
    /// A new person, or a device of this device's person.
    pub(super) new_person: bool,
    /// What the invited device may once it is added – none: reading. Invitations of before 0.8.2 gave `write`.
    #[serde(default = "write_only")]
    permissions: Vec<Permission>,
    /// Among peers: the device it was used by, which may ask again after a break.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) used: Option<String>,
}

fn write_only() -> Vec<Permission> {
    vec![Permission::Write]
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

/// The relay (or the peers), the space, the secret, whether it is for a new person, and the roster's first record.
pub(super) type Invitation = (String, SpaceId, [u8; 16], bool, Sha256Hash);

pub(super) fn parse_invitation(text: &str) -> Result<Invitation, SyncError> {
    let invalid = || state_error("not an invitation to a space of streams");
    let (relay, rest) = text.trim().split_once("#streams=").ok_or_else(invalid)?;
    let mut parts = rest.split('.');
    let (space, secret, kind, founding) = (parts.next(), parts.next(), parts.next(), parts.next());
    // An invitation without the roster's first record is one of before 0.7.0: it cannot tell the space from a forgery.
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
        self.at_a_relay(space)?;
        let relay = published(&self.state(space)?)?.to_owned();
        let (secret, founding) = self.invited(space, new_person, permissions)?;
        Ok(invitation_text(&relay, space, &secret, new_person, &founding))
    }

    /// Notes an invitation; returns its secret and what the space is known by.
    pub(super) fn invited(
        &self,
        space: &SpaceId,
        new_person: bool,
        permissions: &[Permission],
    ) -> Result<([u8; 16], Sha256Hash), SyncError> {
        let mut state = self.state(space)?;
        let keys = self.device_keys(&state)?;
        let roster = self.roster(space)?;
        let me = roster.device(&keys.verifying().id()).ok_or_else(|| state_error("this device is not added yet"))?;
        if new_person && !me.may(Permission::Members) {
            return Err(state_error("only a device with `members` invites new persons"));
        }
        if let Some(missing) = permissions.iter().find(|p| !me.may(**p)) {
            return Err(state_error(format!("this device cannot give a permission it does not have: {missing:?}")));
        }
        let mut permissions = permissions.to_vec();
        permissions.sort();
        permissions.dedup();
        let secret: [u8; 16] = kernoid_base::random();
        state.invited.retain(|i| now_s().saturating_sub(i.made) < INVITATION_LIFETIME);
        state.invited.push(Invited {
            secret: kernoid_codec::hex::encode(secret),
            made: now_s(),
            new_person,
            permissions,
            used: None,
        });
        self.save_state(space, &state)?;
        let founding = roster.founding().ok_or_else(|| state_error("the space has no roster yet"))?;
        Ok((secret, founding))
    }

    /// Asks to join a space with an invitation; the space arrives once the inviting device has added this one.
    pub fn join(
        &mut self,
        invitation: &str,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<SpaceId, SyncError> {
        let (relay, space, secret, new_person, founding) = parse_invitation(invitation)?;
        if self.store.space_state(&space)?.is_some() {
            return Err(state_error("this space is on this device already"));
        }
        if relay.starts_with("kernoid-peer:") {
            return Err(state_error("this invitation is to a space among peers, which is joined another way"));
        }
        let (keys, person, person_seed, request) =
            self.request_to_join(&space, &secret, new_person, device_name, person_name)?;
        let client = Client::new(&self.transport, &relay, self.domain, &keys);
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/requests"),
            Tokens::default(),
            Some(to_root(&request).expect("canonical")),
            &[201],
        )?;
        let state = State {
            relay: Some(relay),
            seed: kernoid_codec::hex::encode(keys.seed()),
            person,
            joined: false,
            invited: vec![],
            founding: Some(founding.hex()),
            person_seed,
            among: None,
        };
        self.save_state(&space, &state)?;
        Ok(space)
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
            let seed: [u8; 32] = kernoid_base::random();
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
    pub fn recover(
        &mut self,
        relay: &str,
        space: &SpaceId,
        code: &RecoveryCode,
        device_name: Option<&str>,
    ) -> Result<StreamsReport, SyncError> {
        let recovery = HybridKeys::from_seed(self.domain, code.0);
        let client = Client::new(&self.transport, relay, self.domain, &recovery);
        let roster = self.fetch_roster(&client, space, &Roster::new(self.domain, space.clone()), None)?;
        let rdevice = roster
            .device(&recovery.verifying().id())
            .cloned()
            .ok_or_else(|| state_error("not a recovery code of this space"))?;
        if !proves_recovery(&roster, &code.0) {
            return Err(state_error("the roster the relay hands out is not the one this recovery code was made for"));
        }
        let founding = roster.founding().map(|hash| hash.hex());
        let seeds = roster.person_seeds(&recovery)?;
        let (generation, seed) =
            seeds.iter().next_back().map(|(g, s)| (*g, *s)).ok_or_else(|| state_error("no key of the person"))?;
        let keys = HybridKeys::generate(self.domain);
        let permissions: Vec<Permission> = rdevice.permissions.iter().copied().collect();
        let device = Device::new(&keys, rdevice.person.clone(), self.device.clone(), device_name.map(str::to_owned))
            .with(&permissions);
        let seals = person_key(self.domain, space, &rdevice.person, generation, &seed, None, &[&device])?;
        let record = roster
            .next(RosterRecord { add_devices: vec![device], person_keys: vec![seals], ..RosterRecord::blank(space) })
            .sign(&recovery);
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        )?;
        let state = State {
            relay: Some(relay.to_owned()),
            seed: kernoid_codec::hex::encode(keys.seed()),
            person: Some(rdevice.person),
            joined: true,
            invited: vec![],
            founding,
            person_seed: None,
            among: None,
        };
        self.save_state(space, &state)?;
        self.sync(space)
    }

    /// Adds a person without asking them: the person, its key, the space stream linked to it, and a recovery code
    /// whose device brings the person's first device in ([`Streams::recover`]) with `permissions` – none: reading. For
    /// handing a space to someone over another channel – kernoid's vaults give the code to an account's OpenPGP key
    /// (KPR 0006, 10). Whoever adds the person knew the code: until the person's devices remove the recovery device,
    /// its maker could act as the person. Needs `members`.
    pub fn add_person(
        &mut self,
        space: &SpaceId,
        name: Option<&str>,
        permissions: &[Permission],
    ) -> Result<(PersonId, RecoveryCode), SyncError> {
        self.at_a_relay(space)?;
        // A record follows the roster's newest one: read what is new first.
        self.read_on(space)?;
        let (state, keys, roster) = self.context(space)?;
        if !roster.device(&keys.verifying().id()).is_some_and(|d| d.may(Permission::Members)) {
            return Err(state_error("only a device with `members` adds persons"));
        }
        let code = RecoveryCode::generate();
        let recovery = HybridKeys::from_seed(self.domain, code.0);
        let person = PersonId::generate();
        let seed: [u8; 32] = kernoid_base::random();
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
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        )?;
        self.store.add_roster_record(self.domain, &record)?;
        Ok((person, code))
    }

    /// Adds the devices and persons that asked with an invitation from here.
    pub(super) fn admit(
        &mut self,
        space: &SpaceId,
        client: &Client<'_>,
        keys: &HybridKeys,
        me: &Device,
        state: &mut State,
    ) -> Result<Vec<DeviceKeyId>, SyncError> {
        let requests: Vec<Value> =
            client.json("GET", &format!("/v2/spaces/{space}/requests"), Tokens::default(), None)?;
        let mut added = Vec::new();
        for request in requests {
            let Ok(joining) = from_root::<Joining>(request.to_string().as_bytes()) else { continue };
            let Some(index) = state.invited.iter().position(|invited| {
                kernoid_codec::hex::decode(&invited.secret)
                    .ok()
                    .and_then(|s| <[u8; 16]>::try_from(s).ok())
                    .is_some_and(|secret| joining.proves(&secret) && invited.new_person == joining.person.is_some())
            }) else {
                continue;
            };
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
            let (status, _) = client.send(
                "POST",
                &format!("/v2/spaces/{space}/roster"),
                Tokens::default(),
                Some(to_root(&record).expect("canonical")),
            )?;
            if status == 201 {
                self.store.add_roster_record(self.domain, &record)?;
                added.push(joining.device.id);
                state.invited.remove(index);
                self.save_state(space, state)?;
            }
        }
        Ok(added)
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
        let invited = |person: PersonId| Device {
            person,
            permissions: permissions.clone(),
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
