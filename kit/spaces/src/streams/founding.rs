// SPDX-License-Identifier: MIT
//! Founding a space – on the device alone or at a relay – and bringing it to one.

use kernoid_base::log::DeviceId;
use kernoid_base::{SpaceId, from_root, to_root};
use kernoid_crypt::RecoveryCode;
use kernoid_crypt::pq::HybridKeys;
use kernoid_crypt::stream::{Device, Permission, RosterRecord, found_as, person_key, recovery_proof};
use serde_json::Value;

use super::client::{Client, Tokens, stream_tokens};
use super::sync::StreamsReport;
use super::{State, Streams};
use crate::store::streams::StreamBackend;
use crate::{SyncError, now_ms, relay_error, state_error};

impl<B: StreamBackend> Streams<B> {
    /// Founds a space at a relay: this device, its person, the space stream and the person's stream; a recovery code
    /// that brings the person back on a new device when every device is lost. `founder` is an account's token where
    /// the relay asks for one. The same as [`Streams::found_local`] and [`Streams::publish`] at once.
    pub fn found(
        &mut self,
        relay: &str,
        founder: Option<&str>,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<(SpaceId, RecoveryCode), SyncError> {
        let (space, code) = self.found_local(device_name, person_name)?;
        if let Err(error) = self.publish(&space, relay, founder) {
            self.store.remove_stream_space(&space)?;
            return Err(error);
        }
        Ok((space, code))
    }

    /// Founds a space on this device alone: this device, its person, the space stream and the person's stream, and a
    /// recovery code – kept here, nothing sent. Write into it, make streams and keep originals as in a space at a
    /// relay; it waits in the outbox until [`Streams::publish`]. Inviting, adding and removing need the relay.
    pub fn found_local(
        &mut self,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<(SpaceId, RecoveryCode), SyncError> {
        let (space, keys, person_seed) = self.found_here(device_name, person_name)?;
        let first = self.roster(&space)?.founding().expect("just founded");
        let person = self.person(&space)?;

        // The recovery code: a device of the person that may only add devices.
        let code = RecoveryCode::generate();
        let recovery = HybridKeys::from_seed(self.domain, code.0);
        let roster = self.roster(&space)?;
        let name: DeviceId =
            format!("recovery-{}", &recovery.verifying().id().hex()[..12]).parse().expect("a device name");
        // What the recovery code's device may, the devices it brings back may.
        let device = Device::new(&recovery, person.clone(), name, Some("Recovery code".into()))
            .with(&[Permission::Write, Permission::Members, Permission::Purge])
            .with_proof(recovery_proof(self.domain, &code.0, &space, &first));
        let seals = person_key(self.domain, &space, &person, 0, &person_seed, None, &[&device])?;
        let record = roster.next(RosterRecord {
            add_devices: vec![device],
            person_keys: vec![seals],
            ..RosterRecord::blank(&space)
        });
        self.store.add_roster_record(self.domain, &record.sign(&keys))?;
        let roster = self.roster(&space)?;
        let me = roster.device(&keys.verifying().id()).cloned().expect("the founding device");
        self.hold_keys(&space, &keys, &roster, &me, &mut StreamsReport::default())?;
        Ok((space, code))
    }

    /// Founds a space with this device alone: record 0 of its roster, its person and the space stream. Returns the
    /// device's keys and the person's seed.
    pub(super) fn found_here(
        &mut self,
        device_name: Option<&str>,
        person_name: Option<&str>,
    ) -> Result<(SpaceId, HybridKeys, [u8; 32]), SyncError> {
        let space = SpaceId::generate(now_ms());
        let keys = HybridKeys::generate(self.domain);
        let founding = found_as(
            self.domain,
            &space,
            &keys,
            self.device.clone(),
            device_name.map(str::to_owned),
            person_name.map(str::to_owned),
            self.server,
        )?;
        self.store.add_roster_record(self.domain, &founding.record)?;
        let first = founding.record.hash();
        let state = State {
            relay: None,
            seed: kernoid_codec::hex::encode(keys.seed()),
            person: Some(founding.person.clone()),
            joined: true,
            invited: vec![],
            founding: Some(first.hex()),
            person_seed: None,
            among: None,
        };
        self.save_state(&space, &state)?;
        let stream = &founding.space_stream;
        self.store.add_stream(&space, stream, false)?;
        self.store.put_stream_key(&space, stream, 0, &founding.space_key)?;
        Ok((space, keys, founding.person_seed))
    }

    /// Brings a space founded on this device ([`Streams::found_local`]) to a relay: the roster in order – record 0 with
    /// `founder`, an account's token where the relay asks for one –, the space stream, then everything of the outbox.
    /// From then on it is a space like any other: invitations, joining, other devices. A publication that broke off goes
    /// on where it stopped when called again.
    pub fn publish(&mut self, space: &SpaceId, relay: &str, founder: Option<&str>) -> Result<StreamsReport, SyncError> {
        let mut state = self.state(space)?;
        if let Some(at) = &state.relay {
            if at.trim_end_matches('/') == relay.trim_end_matches('/') {
                return self.sync(space);
            }
            return Err(state_error(format!("the space is kept at {at} already")));
        }
        if state.among.is_some() {
            return Err(state_error("a space among peers cannot be brought to a relay (KPR 0012, 16)"));
        }
        let keys = self.device_keys(&state)?;
        let roster = self.roster(space)?;
        let me = keys.verifying().id();
        if roster.space_generation_author(0) != Some(me) {
            return Err(state_error("a space is published by the device that founded it"));
        }
        let client = Client::new(&self.transport, relay, self.domain, &keys);
        let roster_path = format!("/v2/spaces/{space}/roster");
        // What the relay holds of it already: a publication that broke off goes on.
        let held: Vec<Value> = client.json("GET", &format!("{roster_path}?after=-1"), Tokens::default(), None)?;
        if held.len() > roster.records().len() {
            return Err(relay_error("the relay holds more of this space than this device"));
        }
        if let Some(first) = held.first() {
            let first: RosterRecord = from_root(first.to_string().as_bytes()).map_err(relay_error)?;
            if roster.founding() != Some(first.hash()) {
                return Err(relay_error("the relay holds another space of this identity"));
            }
        }
        for record in &roster.records()[held.len()..] {
            let tokens = Tokens {
                founder: (record.seq == 0).then(|| founder.map(str::to_owned)).flatten(),
                ..Tokens::default()
            };
            client.expect("POST", &roster_path, tokens, Some(to_root(record).expect("canonical")), &[201])?;
        }
        // The space stream, under the read token record 0 names.
        let stream = roster.space_stream().cloned().ok_or_else(|| state_error("no space stream"))?;
        let key = self
            .store
            .stream_keys(space, &stream)?
            .remove(&0)
            .ok_or_else(|| state_error("no first key of the space stream"))?;
        client.expect(
            "PUT",
            &format!("/v2/spaces/{space}/streams/{stream}"),
            Tokens::default(),
            Some(stream_tokens(self.domain, &key, &stream, 0)),
            &[201, 409],
        )?;
        state.relay = Some(relay.to_owned());
        self.save_state(space, &state)?;
        self.sync(space)
    }

    /// Whether a space is kept at a relay – not on this device alone.
    pub fn is_published(&self, space: &SpaceId) -> Result<bool, SyncError> {
        Ok(self.state(space)?.relay.is_some())
    }
}
