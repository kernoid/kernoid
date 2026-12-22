// SPDX-License-Identifier: MIT
//! Persons' keys and what is sealed to persons and chained: their seeds for their devices, the space stream's links.

use kernoid_base::{Bytes, SpaceId};

use super::ids::{PersonId, StreamId};
use super::keys::{StreamKey, derive};
use super::roster::{Device, DeviceKeyId, PersonKey, PersonLink, Roster, Seal, SpaceLinks};
use crate::pq::{HybridKeys, HybridReceivingKey};
use crate::{Domain, EncryptionError, pq};

pub(super) fn person_seal_context(
    domain: Domain,
    space: &SpaceId,
    person: &PersonId,
    generation: u32,
    device: &DeviceKeyId,
) -> Vec<u8> {
    format!("{} person key {space} {person} {generation} {device}", domain.label).into_bytes()
}

pub(super) fn person_chain_label(domain: Domain, person: &PersonId, generation: u32) -> String {
    format!("{} person chain {person} {generation}", domain.label)
}

pub(super) fn stream_chain_label(domain: Domain, stream: &StreamId, generation: u32) -> String {
    format!("{} stream chain {stream} {generation}", domain.label)
}

/// The context a stream's key of a generation is sealed in to a person.
pub fn link_context(domain: Domain, space: &SpaceId, stream: &StreamId, generation: u32) -> Vec<u8> {
    format!("{} link {space} {stream} {generation}", domain.label).into_bytes()
}

/// A person's key of a new generation: the seed sealed to the person's devices, chained to the one before.
pub fn person_key(
    domain: Domain,
    space: &SpaceId,
    person: &PersonId,
    generation: u32,
    seed: &[u8; 32],
    previous: Option<&[u8; 32]>,
    devices: &[&Device],
) -> Result<PersonKey, EncryptionError> {
    let keys = HybridKeys::from_seed(domain, *seed);
    let mut seals = Vec::new();
    for device in devices {
        let sealed = pq::seal(
            domain,
            &HybridReceivingKey(device.receiving.0.clone()),
            &person_seal_context(domain, space, person, generation, &device.id),
            seed,
        )?;
        seals.push(Seal { device: device.id, sealed: Bytes(sealed) });
    }
    let previous = previous.map(|previous| {
        StreamKey(derive(seed, &format!("{} person chain", domain.label)))
            .chain(&person_chain_label(domain, person, generation), previous)
    });
    let inbox = StreamId::of_person(domain, space, person);
    let inbox_key = StreamKey::of_person(domain, person, seed);
    Ok(PersonKey {
        person: person.clone(),
        generation,
        receiving: Bytes(keys.receiving().0.clone()),
        inbox_read: inbox_key.read_hash(domain, &inbox, generation),
        inbox_write: inbox_key.write_hash(domain, &inbox, generation),
        seals,
        previous,
    })
}

/// Seals a stream's key of a generation to a person's key of a generation.
pub fn link_to_person(
    domain: Domain,
    space: &SpaceId,
    stream: &StreamId,
    generation: u32,
    key: &StreamKey,
    person: &PersonKey,
) -> Result<PersonLink, EncryptionError> {
    let sealed = pq::seal(
        domain,
        &HybridReceivingKey(person.receiving.0.clone()),
        &link_context(domain, space, stream, generation),
        &key.0,
    )?;
    Ok(PersonLink { person: person.person.clone(), person_generation: person.generation, sealed: Bytes(sealed) })
}

/// A new generation of the space stream, linked to every current person; `previous` is the key of the roster's
/// current generation.
pub fn new_space_generation(
    roster: &Roster,
    key: &StreamKey,
    previous: Option<&StreamKey>,
) -> Result<SpaceLinks, EncryptionError> {
    new_space_generation_from(roster, key, previous.map(|previous| (roster.space_generation.unwrap_or(0), previous)))
}

/// A new generation of the space stream, linked to every current person and chained to the key of the generation
/// `previous` names – the roster's current one, or the newest this device can open when that one is broken.
pub fn new_space_generation_from(
    roster: &Roster,
    key: &StreamKey,
    previous: Option<(u32, &StreamKey)>,
) -> Result<SpaceLinks, EncryptionError> {
    let domain = roster.domain;
    let stream = roster.space_stream.clone().ok_or(EncryptionError::NoKey(0))?;
    let generation = roster.space_generation.map_or(0, |g| g + 1);
    let links = roster
        .persons
        .keys()
        .filter_map(|person| roster.person_key(person))
        .map(|person| link_to_person(domain, &roster.space, &stream, generation, key, person))
        .collect::<Result<_, _>>()?;
    let previous_generation = previous.map(|(to, _)| to).filter(|to| to + 1 != generation);
    let previous =
        previous.map(|(_, previous)| key.chain(&stream_chain_label(domain, &stream, generation), &previous.0));
    let read = Some(key.read_hash(domain, &stream, generation));
    Ok(SpaceLinks { generation, read, links, previous, previous_generation })
}
