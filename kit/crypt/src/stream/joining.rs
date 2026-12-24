// SPDX-License-Identifier: MIT
//! Founding a space and asking to join one.

use kernoid_base::log::DeviceId;
use kernoid_base::{Bytes, Object, SpaceId, random, to_canonical_vec};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::ids::{PersonId, StreamId};
use super::keys::StreamKey;
use super::links::{link_to_person, person_key};
use super::roster::{Device, Permission, Person, PersonKey, RosterRecord, SpaceLinks};
use crate::pq::HybridKeys;
use crate::{Domain, EncryptionError};

/// A request to join a space with a device: a device of an existing person, or of a new person who brings its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Joining {
    pub device: Device,
    /// A new person: who, and the key of its first generation, sealed to `device`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<(Person, PersonKey)>,
    /// HMAC-SHA256 with the invitation's secret over the canonical encoding of the rest.
    pub proof: Bytes,
}

impl Object for Joining {
    const TYPE: &'static str = "joining";
}

impl Joining {
    fn mac(secret: &[u8; 16], device: &Device, person: &Option<(Person, PersonKey)>) -> hmac::Hmac<Sha256> {
        use hmac::Mac;
        let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(secret).expect("HMAC takes any key");
        let body = serde_json::json!({ "device": device, "person": person });
        mac.update(&to_canonical_vec(&body).expect("a request has a canonical encoding"));
        mac
    }

    pub fn new(secret: &[u8; 16], device: Device, person: Option<(Person, PersonKey)>) -> Self {
        use hmac::Mac;
        let proof = Bytes(Self::mac(secret, &device, &person).finalize().into_bytes().to_vec());
        Joining { device, person, proof }
    }

    pub fn proves(&self, secret: &[u8; 16]) -> bool {
        use hmac::Mac;
        Self::mac(secret, &self.device, &self.person).verify_slice(&self.proof.0).is_ok()
    }
}

/// What founding a space gives the founding device.
#[derive(Clone)]
pub struct Founding {
    /// Record 0 of the roster.
    pub record: RosterRecord,
    pub person: PersonId,
    pub person_seed: [u8; 32],
    pub space_stream: StreamId,
    pub space_key: StreamKey,
}

impl std::fmt::Debug for Founding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Founding")
            .field("record", &self.record)
            .field("person", &self.person)
            .field("space_stream", &self.space_stream)
            .field("space_key", &self.space_key)
            .finish_non_exhaustive()
    }
}

/// Record 0 of a new space: a person, its device with every permission, the person's key and the space stream linked
/// to it.
pub fn found(
    domain: Domain,
    space: &SpaceId,
    keys: &HybridKeys,
    device: DeviceId,
    device_name: Option<String>,
    person_name: Option<String>,
) -> Result<Founding, EncryptionError> {
    found_as(domain, space, keys, device, device_name, person_name, false)
}

/// [`found`], by a server's node if `server` says so: its device is marked as one.
pub fn found_as(
    domain: Domain,
    space: &SpaceId,
    keys: &HybridKeys,
    device: DeviceId,
    device_name: Option<String>,
    person_name: Option<String>,
    server: bool,
) -> Result<Founding, EncryptionError> {
    let person = PersonId::generate();
    let person_seed: [u8; 32] = random();
    let founder = Device::new(keys, person.clone(), device, device_name).with(&[
        Permission::Write,
        Permission::Members,
        Permission::Purge,
    ]);
    let founder = if server { founder.as_server() } else { founder };
    let key = person_key(domain, space, &person, 0, &person_seed, None, &[&founder])?;
    let space_stream = StreamId::generate();
    let space_key = StreamKey::generate();
    let link = link_to_person(domain, space, &space_stream, 0, &space_key, &key)?;
    let read = Some(space_key.read_hash(domain, &space_stream, 0));
    let record = RosterRecord {
        space_stream: Some(space_stream.clone()),
        add_persons: vec![Person { id: person.clone(), name: person_name }],
        add_devices: vec![founder],
        person_keys: vec![key],
        space_links: Some(SpaceLinks {
            generation: 0,
            read,
            links: vec![link],
            previous: None,
            previous_generation: None,
        }),
        ..RosterRecord::blank(space)
    }
    .sign(keys);
    Ok(Founding { record, person, person_seed, space_stream, space_key })
}
