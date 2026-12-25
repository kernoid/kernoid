// SPDX-License-Identifier: MIT
//! Removing devices and persons, and what a person may do.

use std::collections::BTreeSet;

use kernoid_base::{SpaceId, to_root};
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{
    Device, DeviceKeyId, Permission, PersonId, PersonKey, PersonPermissions, Roster, RosterRecord, person_key,
};

use super::Streams;
use super::client::{Client, Tokens, published};
use super::joining::now_s;
use crate::store::streams::StreamBackend;
use crate::{SyncError, state_error};

impl<B: StreamBackend> Streams<B> {
    /// Removes a device of the space. Its person gets a new key for the devices left; every stream this device knows
    /// gets a new generation before it is written again.
    ///
    /// A device adds devices of its own person without anyone's leave: one that fell into other hands may have added
    /// others first. [`Roster::added_by`] names them; [`Streams::remove_devices`] removes them with it.
    pub fn remove_device(&mut self, space: &SpaceId, device: &DeviceKeyId) -> Result<(), SyncError> {
        self.remove_devices(space, std::slice::from_ref(device))
    }

    /// Removes devices of the space in one record: each person that loses one gets a new key for its devices left.
    pub fn remove_devices(&mut self, space: &SpaceId, devices: &[DeviceKeyId]) -> Result<(), SyncError> {
        #[cfg(feature = "peer")]
        if self.is_among_peers(space)? {
            return self.remove_among_peers(space, devices, &[]);
        }
        // A record follows the roster's newest one: read what is new first.
        self.read_on(space)?;
        let (state, keys, roster) = self.context(space)?;
        let me = roster.device(&keys.verifying().id()).cloned().expect("checked");
        let mut targets = Vec::new();
        for device in devices {
            let target = roster.device(device).cloned().ok_or_else(|| state_error("no such device in the space"))?;
            if target.id == me.id {
                return Err(state_error("this device cannot remove itself"));
            }
            if !targets.iter().any(|known: &Device| known.id == target.id) {
                targets.push(target);
            }
        }
        let rotated = self.rotated(space, &keys, &roster, &me, &targets)?;
        let record = roster
            .next(RosterRecord {
                remove_devices: targets.iter().map(|target| target.id).collect(),
                person_keys: rotated,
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
        // With the mark on every stream here, in one step.
        Ok(self.store.add_roster_records(self.domain, space, std::slice::from_ref(&record), true)?)
    }

    /// Removes the devices whose access has ended ([`Streams::invite_until`]), by this device's clock, and the persons
    /// left without any; returns the devices. The relay serves them nothing since their end: this takes them out of the
    /// roster, and every stream they read gets a new generation before it is written again. Needs `members`.
    pub fn remove_ended(&mut self, space: &SpaceId) -> Result<Vec<DeviceKeyId>, SyncError> {
        self.at_a_relay(space)?;
        self.read_on(space)?;
        let (_, keys, roster) = self.context(space)?;
        let (me, now) = (keys.verifying().id(), now_s());
        let ended: Vec<&Device> = roster.devices().filter(|device| device.id != me && device.is_over(now)).collect();
        let my_person = self.person(space)?;
        let (mut devices, mut persons) = (Vec::new(), BTreeSet::new());
        for device in &ended {
            if device.person != my_person && roster.devices_of(&device.person).all(|other| other.is_over(now)) {
                persons.insert(&device.person);
            } else {
                devices.push(device.id);
            }
        }
        if !devices.is_empty() {
            self.remove_devices(space, &devices)?;
        }
        for person in persons {
            self.remove_person(space, person)?;
        }
        Ok(ended.iter().map(|device| device.id).collect())
    }

    /// A new key of each person that loses one of `targets`, for its devices left.
    pub(super) fn rotated(
        &self,
        space: &SpaceId,
        keys: &HybridKeys,
        roster: &Roster,
        me: &Device,
        targets: &[Device],
    ) -> Result<Vec<PersonKey>, SyncError> {
        let persons: BTreeSet<PersonId> = targets.iter().map(|target| target.person.clone()).collect();
        let mut rotated = Vec::new();
        for person in persons {
            let current = roster.person_key(&person).map_or(0, |k| k.generation);
            let staying: Vec<&Device> =
                roster.devices_of(&person).filter(|d| !targets.iter().any(|target| target.id == d.id)).collect();
            let seed: [u8; 32] = kernoid_base::random();
            // The person's own device chains the seed before; another person's device cannot.
            let previous = if me.person == person { roster.person_seeds(keys)?.get(&current).copied() } else { None };
            rotated.push(person_key(self.domain, space, &person, current + 1, &seed, previous.as_ref(), &staying)?);
        }
        Ok(rotated)
    }

    /// Removes a person with all its devices; every stream this device knows gets a new generation before it is
    /// written again.
    pub fn remove_person(&mut self, space: &SpaceId, person: &PersonId) -> Result<(), SyncError> {
        #[cfg(feature = "peer")]
        if self.is_among_peers(space)? {
            return self.remove_among_peers(space, &[], std::slice::from_ref(person));
        }
        // A record follows the roster's newest one: read what is new first.
        self.read_on(space)?;
        let (state, keys, roster) = self.context(space)?;
        if roster.device(&keys.verifying().id()).is_some_and(|d| d.person == *person) {
            return Err(state_error("this device cannot remove its own person"));
        }
        let record = roster
            .next(RosterRecord { remove_persons: vec![person.clone()], ..RosterRecord::blank(space) })
            .sign(&keys);
        let client = Client::new(&self.transport, published(&state)?, self.domain, &keys);
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        )?;
        // With the mark on every stream here, in one step.
        Ok(self.store.add_roster_records(self.domain, space, std::slice::from_ref(&record), true)?)
    }

    /// Gives a person permissions (KPR 0012, 6): every device of the person has them from the roster's next record on –
    /// more or fewer than before –, and the person's devices added later have at most them. Needs `members`; the relay
    /// enforces `write`, `members` and `purge` at once, and devices check what a device wrote by the roster at the
    /// position its record names. A space keeps at least one device with `members`.
    pub fn set_permissions(
        &mut self,
        space: &SpaceId,
        person: &PersonId,
        permissions: &[Permission],
    ) -> Result<(), SyncError> {
        let given = PersonPermissions { person: person.clone(), permissions: permissions.iter().copied().collect() };
        #[cfg(feature = "peer")]
        if self.is_among_peers(space)? {
            return self.set_permissions_among_peers(space, given);
        }
        self.read_on(space)?;
        let (state, keys, roster) = self.context(space)?;
        let record = roster.next(RosterRecord { set_permissions: vec![given], ..RosterRecord::blank(space) });
        let record = record.sign(&keys);
        let mut checked = roster.clone();
        checked.apply(record.clone()).map_err(|e| state_error(format!("these permissions: {e}")))?;
        let client = Client::new(&self.transport, published(&state)?, self.domain, &keys);
        client.expect(
            "POST",
            &format!("/v2/spaces/{space}/roster"),
            Tokens::default(),
            Some(to_root(&record).expect("canonical")),
            &[201],
        )?;
        self.store.add_roster_record(self.domain, &record)?;
        Ok(())
    }
}
