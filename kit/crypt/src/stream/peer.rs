// SPDX-License-Identifier: MIT
//! Spaces among peers, without a relay (KPR 0012, 16 to 22): the roster as a tree of records with a line chosen by
//! rule, the keys of streams derived from the space stream's, and the proofs two devices give each other inside a
//! connection. New constructions, **not reviewed yet**.

use std::collections::{BTreeMap, BTreeSet};

use hkdf::Hkdf;
use kernoid_base::{Sha256Hash, SpaceId};
use sha2::Sha256;

use super::ids::{PersonId, StreamId};
use super::keys::{StreamKey, derive};
use super::roster::{Device, DeviceKeyId, Permission, Roster, RosterProblem, RosterRecord};
use crate::Domain;
use crate::pq::HybridKeys;

/// How many records of the roster a device keeps off the line (KPR 0012, 17).
pub const MAX_BRANCH_RECORDS: usize = 1024;

impl StreamKey {
    /// The identity of the stream this root is of (KPR 0012, 19): whoever is handed a root sees whether it is the
    /// stream's.
    pub fn identity(&self, domain: Domain, space: &SpaceId) -> StreamId {
        let bits = derive(&self.0, &format!("{} stream identity {space}", domain.label));
        StreamId::of_bits(bits[..16].try_into().expect("16 bytes"))
    }

    /// The key of a generation of the stream whose root this is, among peers (KPR 0012, 19): from the root and the
    /// space stream's key of that generation – neither gives it alone.
    pub fn among_peers(
        &self,
        domain: Domain,
        space: &SpaceId,
        stream: &StreamId,
        generation: u32,
        space_key: &StreamKey,
    ) -> StreamKey {
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&space_key.0), &self.0)
            .expand(format!("{} peer stream {space} {stream} {generation}", domain.label).as_bytes(), &mut out)
            .expect("32 bytes from HKDF-SHA256");
        StreamKey(out)
    }

    fn reading(&self, domain: Domain, stream: &StreamId, exporter: &[u8; 32]) -> hmac::Hmac<Sha256> {
        mac(&derive(&self.0, &format!("{} peer read {stream}", domain.label)), &[b"read", exporter])
    }

    /// Proves inside a connection – `exporter` is its exported keying material – that one holds this root of a stream.
    pub fn prove_reading(&self, domain: Domain, stream: &StreamId, exporter: &[u8; 32]) -> [u8; 32] {
        use hmac::Mac;
        self.reading(domain, stream, exporter).finalize().into_bytes().into()
    }

    pub fn proves_reading(&self, domain: Domain, stream: &StreamId, exporter: &[u8; 32], proof: &[u8]) -> bool {
        use hmac::Mac;
        self.reading(domain, stream, exporter).verify_slice(proof).is_ok()
    }
}

fn mac(key: &[u8; 32], parts: &[&[u8]]) -> hmac::Hmac<Sha256> {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC takes any key");
    for part in parts {
        mac.update(part);
    }
    mac
}

/// Which side of a connection someone is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Who opened the connection: proves itself first.
    Dial,
    /// Who was reached.
    Listen,
}

impl PeerRole {
    fn label(self) -> &'static str {
        match self {
            PeerRole::Dial => "dial",
            PeerRole::Listen => "listen",
        }
    }
}

/// What both ends of a connection know before either says who it is (KPR 0012, 20): the space by record 0 of its
/// roster, or an invitation by its secret.
#[derive(Clone)]
pub struct ChannelProof {
    key: [u8; 32],
    domain: Domain,
}

impl std::fmt::Debug for ChannelProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelProof(…)")
    }
}

impl ChannelProof {
    /// Of a space, for its members: from the hash of record 0 of the roster.
    pub fn of_space(domain: Domain, founding: &Sha256Hash) -> Self {
        ChannelProof { key: derive(&founding.0, &format!("{} peer space", domain.label)), domain }
    }

    /// Of an invitation, for the one device invited.
    pub fn of_invitation(domain: Domain, secret: &[u8; 16]) -> Self {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(secret);
        ChannelProof { key: derive(&seed, &format!("{} peer invitation", domain.label)), domain }
    }

    pub fn tag(&self, role: PeerRole, exporter: &[u8; 32]) -> [u8; 32] {
        use hmac::Mac;
        mac(&self.key, &[role.label().as_bytes(), exporter]).finalize().into_bytes().into()
    }

    pub fn verify(&self, role: PeerRole, exporter: &[u8; 32], tag: &[u8]) -> bool {
        use hmac::Mac;
        mac(&self.key, &[role.label().as_bytes(), exporter]).verify_slice(tag).is_ok()
    }

    fn statement(domain: Domain, space: &SpaceId, role: PeerRole, exporter: &[u8; 32]) -> Vec<u8> {
        let mut text = format!("{} peer {} {space} ", domain.label, role.label()).into_bytes();
        text.extend_from_slice(exporter);
        text
    }

    /// The signature of a device over this connection, in its role.
    pub fn sign(&self, space: &SpaceId, role: PeerRole, exporter: &[u8; 32], keys: &HybridKeys) -> Vec<u8> {
        keys.sign(&Self::statement(self.domain, space, role, exporter))
    }

    pub fn signed_by(
        &self,
        space: &SpaceId,
        role: PeerRole,
        exporter: &[u8; 32],
        device: &Device,
        signature: &[u8],
    ) -> bool {
        device.verify(self.domain, &Self::statement(self.domain, space, role, exporter), signature)
    }
}

/// What a losing branch of the roster held, for people to see (KPR 0012, 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fork {
    /// The position of the first record that differs.
    pub at: u64,
    /// Who wrote records of it.
    pub authors: BTreeSet<DeviceKeyId>,
    /// The devices it removed (they are suspended until they are removed in the line).
    pub removed: BTreeSet<DeviceKeyId>,
    /// The devices it added that are not in the line: they have to ask again.
    pub added: BTreeSet<DeviceKeyId>,
    pub added_persons: BTreeSet<PersonId>,
}

/// The end of a losing branch, with the roster as it was there.
#[derive(Debug, Clone)]
pub struct ForkedBranch {
    pub roster: Roster,
    /// The position of its first record off the line.
    pub at: u64,
}

/// What the tree says: the line, and what follows from the rest.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub line: Roster,
    pub branches: Vec<ForkedBranch>,
    /// Devices of the line some losing branch removed: treated as removed until the keeper did it in the line.
    pub suspended: BTreeSet<DeviceKeyId>,
    pub forks: Vec<Fork>,
    /// Since which position each device of the line that may write now has been able to without a break.
    write_since: BTreeMap<DeviceKeyId, u64>,
    /// Every device that has, or had, `purge` in the line.
    purgers: BTreeSet<DeviceKeyId>,
    seniority: BTreeMap<DeviceKeyId, (u64, usize)>,
}

impl Resolved {
    /// Whether a device is one of the space now: in the line and not suspended.
    pub fn is_member(&self, device: &DeviceKeyId) -> bool {
        self.line.device(device).is_some() && !self.suspended.contains(device)
    }

    /// Whether a device may do something now.
    pub fn may(&self, device: &DeviceKeyId, permission: Permission) -> bool {
        self.is_member(device) && self.line.device(device).is_some_and(|device| device.may(permission))
    }

    /// Whether a record naming position `at` is its author's to write by the line alone (KPR 0012, 18, 2).
    pub fn wrote_rightly(&self, device: &DeviceKeyId, at: u64) -> bool {
        self.write_since.get(device).is_some_and(|since| *since <= at)
    }

    /// Whether a device has had `write` since it was first added, without a break.
    pub fn always_wrote(&self, device: &DeviceKeyId) -> bool {
        self.write_since.get(device).is_some_and(|since| self.seniority.get(device).is_some_and(|(at, _)| at == since))
    }

    /// Whether a device has, or had, `purge`.
    pub fn may_have_purged(&self, device: &DeviceKeyId) -> bool {
        self.purgers.contains(device)
    }

    /// The device that adds to the roster (KPR 0012, 17): the most senior one with `members`.
    pub fn keeper(&self) -> Option<DeviceKeyId> {
        self.line
            .devices()
            .filter(|device| {
                device.may(Permission::Members) && device.proof.is_none() && !self.suspended.contains(&device.id)
            })
            .min_by_key(|device| self.seniority.get(&device.id).copied().unwrap_or((u64::MAX, usize::MAX)))
            .map(|device| device.id)
    }
}

#[derive(Debug, Clone)]
struct Node {
    record: RosterRecord,
    next: Vec<Sha256Hash>,
}

/// Every valid record of a space's roster a device was handed, and the line chosen from them (KPR 0012, 17). The line
/// is a function of the set of records alone.
#[derive(Debug, Clone)]
pub struct RosterTree {
    domain: Domain,
    space: SpaceId,
    nodes: BTreeMap<Sha256Hash, Node>,
    first: Option<Sha256Hash>,
    resolved: Option<Resolved>,
}

impl RosterTree {
    pub fn new(domain: Domain, space: SpaceId) -> Self {
        RosterTree { domain, space, nodes: BTreeMap::new(), first: None, resolved: None }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn contains(&self, hash: &Sha256Hash) -> bool {
        self.nodes.contains_key(hash)
    }

    /// The hash of record 0.
    pub fn founding(&self) -> Option<Sha256Hash> {
        self.first
    }

    fn path(&self, to: &Sha256Hash) -> Vec<RosterRecord> {
        let mut path = Vec::new();
        let mut at = Some(*to);
        while let Some(node) = at.and_then(|hash| self.nodes.get(&hash)) {
            path.push(node.record.clone());
            at = node.record.prev;
        }
        path.reverse();
        path
    }

    /// Adds a record that follows one held (or is the first): `false` for one held already. The record is checked on
    /// top of the records before it, wherever in the tree it is.
    pub fn insert(&mut self, record: RosterRecord) -> Result<bool, RosterProblem> {
        let hash = record.hash();
        if self.nodes.contains_key(&hash) {
            return Ok(false);
        }
        let before = match (&record.prev, self.first) {
            (None, None) => Roster::new(self.domain, self.space.clone()),
            (Some(prev), Some(_)) if self.nodes.contains_key(prev) => {
                match self.resolved.as_ref().filter(|resolved| resolved.line.head() == Some(*prev)) {
                    Some(resolved) => resolved.line.clone(),
                    None => {
                        let line = self.resolved.as_ref().map_or(0, |resolved| resolved.line.records().len());
                        if self.nodes.len() >= line + MAX_BRANCH_RECORDS {
                            return Err(RosterProblem::NotAllowed("too many records off the line"));
                        }
                        Roster::from_records(self.domain, self.space.clone(), &self.path(prev))?
                    }
                }
            }
            _ => return Err(RosterProblem::NotNext),
        };
        let mut after = before;
        after.apply(record.clone())?;
        if let Some(prev) = record.prev {
            let next = &mut self.nodes.get_mut(&prev).expect("just seen").next;
            next.push(hash);
            next.sort();
        } else {
            self.first = Some(hash);
        }
        let alone = record.prev.is_none_or(|prev| self.nodes[&prev].next.len() == 1);
        self.nodes.insert(hash, Node { record, next: Vec::new() });
        // Most records follow the line where nothing ever forked.
        let straight = alone && self.resolved.as_ref().is_none_or(|resolved| resolved.branches.is_empty());
        self.resolved = Some(if straight && after.records().len() == self.nodes.len() {
            summarise(after, Vec::new())
        } else {
            self.resolve()?
        });
        Ok(true)
    }

    /// The line and what follows from the rest; none before the first record.
    pub fn resolved(&self) -> Option<&Resolved> {
        self.resolved.as_ref()
    }

    /// Everything from a record on.
    fn below(&self, from: &Sha256Hash) -> Vec<Sha256Hash> {
        let mut found = vec![*from];
        let mut at = 0;
        while at < found.len() {
            found.extend(self.nodes[&found[at]].next.iter().copied());
            at += 1;
        }
        found
    }

    /// The devices the records of a branch remove, by the roster before it and what the branch adds.
    fn removed_in(&self, records: &[Sha256Hash], before: &[Sha256Hash]) -> BTreeSet<DeviceKeyId> {
        let persons_of = |person: &PersonId| -> Vec<DeviceKeyId> {
            before
                .iter()
                .chain(records)
                .flat_map(|hash| &self.nodes[hash].record.add_devices)
                .filter(|device| device.person == *person)
                .map(|device| device.id)
                .collect()
        };
        let mut removed = BTreeSet::new();
        for hash in records {
            let record = &self.nodes[hash].record;
            removed.extend(record.remove_devices.iter().copied());
            removed.extend(record.remove_persons.iter().flat_map(&persons_of));
        }
        removed
    }

    fn resolve(&self) -> Result<Resolved, RosterProblem> {
        let mut at = self.first.ok_or(RosterProblem::Founding)?;
        let mut line = vec![at];
        let mut losing: Vec<(u64, Vec<Sha256Hash>)> = Vec::new();
        loop {
            let next = &self.nodes[&at].next;
            let chosen = match next.as_slice() {
                [] => break,
                [only] => *only,
                several => {
                    let chosen = self.choose(several, &line);
                    for branch in several.iter().filter(|branch| **branch != chosen) {
                        losing.push((line.len() as u64, self.below(branch)));
                    }
                    chosen
                }
            };
            line.push(chosen);
            at = chosen;
        }
        let roster = Roster::from_records(self.domain, self.space.clone(), &self.path(&at))?;
        let mut branches = Vec::new();
        for (from, records) in &losing {
            let removed = self.removed_in(records, &line[..*from as usize]);
            for leaf in records.iter().filter(|hash| self.nodes[*hash].next.is_empty()) {
                let roster = Roster::from_records(self.domain, self.space.clone(), &self.path(leaf))?;
                branches.push((ForkedBranch { roster, at: *from }, removed.clone(), records.clone()));
            }
        }
        let forks = losing
            .iter()
            .map(|(from, records)| {
                let all = || records.iter().map(|hash| &self.nodes[hash].record);
                Fork {
                    at: *from,
                    authors: all().map(|record| record.author).collect(),
                    removed: self.removed_in(records, &line[..*from as usize]),
                    added: all()
                        .flat_map(|record| &record.add_devices)
                        .map(|device| device.id)
                        .filter(|id| roster.device_ever(id).is_none())
                        .collect(),
                    added_persons: all()
                        .flat_map(|record| &record.add_persons)
                        .map(|person| person.id.clone())
                        .filter(|id| roster.person(id).is_none())
                        .collect(),
                }
            })
            .collect::<Vec<_>>();
        let mut resolved = summarise(roster, branches.into_iter().map(|(branch, ..)| branch).collect());
        // Removed in a losing branch, and not removed in the line since the fork: suspended.
        for fork in &forks {
            for device in &fork.removed {
                let Some(current) = resolved.line.device(device) else { continue };
                let done = resolved.line.records()[fork.at as usize..].iter().any(|record| {
                    record.remove_devices.contains(device) || record.remove_persons.contains(&current.person)
                });
                if !done {
                    resolved.suspended.insert(*device);
                }
            }
        }
        let suspended = resolved.suspended.clone();
        resolved.write_since.retain(|device, _| !suspended.contains(device));
        resolved.forks = forks;
        Ok(resolved)
    }

    /// Which of several records after the same one goes on the line (KPR 0012, 17).
    fn choose(&self, several: &[Sha256Hash], line: &[Sha256Hash]) -> Sha256Hash {
        let author = |hash: &Sha256Hash| self.nodes[hash].record.author;
        let removed: Vec<BTreeSet<DeviceKeyId>> =
            several.iter().map(|branch| self.removed_in(&self.below(branch), line)).collect();
        let mut left: Vec<usize> = (0..several.len())
            .filter(|a| {
                !(0..several.len()).any(|b| {
                    b != *a && removed[b].contains(&author(&several[*a])) && !removed[*a].contains(&author(&several[b]))
                })
            })
            .collect();
        if left.is_empty() {
            left = (0..several.len()).collect();
        }
        let seniority = seniority(line.iter().map(|hash| &self.nodes[hash].record));
        let best = left
            .into_iter()
            .min_by_key(|index| {
                let hash = several[*index];
                (seniority.get(&author(&hash)).copied().unwrap_or((u64::MAX, usize::MAX)), hash)
            })
            .expect("several");
        several[best]
    }

    /// A device as some valid record added it – what its signatures are checked with. More than one if it was added
    /// under other names again.
    pub fn devices_ever(&self, id: &DeviceKeyId) -> Vec<Device> {
        let mut found: Vec<Device> = Vec::new();
        for node in self.nodes.values() {
            for device in node.record.add_devices.iter().filter(|device| device.id == *id) {
                if !found.iter().any(|known| known.device == device.device && known.person == device.person) {
                    found.push(device.clone());
                }
            }
        }
        found
    }

    /// Whether a stream is a person's – of anyone some valid record added.
    pub fn is_inbox(&self, stream: &StreamId) -> bool {
        self.nodes
            .values()
            .flat_map(|node| &node.record.add_persons)
            .any(|person| StreamId::of_person(self.domain, &self.space, &person.id) == *stream)
    }
}

fn seniority<'a>(line: impl Iterator<Item = &'a RosterRecord>) -> BTreeMap<DeviceKeyId, (u64, usize)> {
    let mut places = BTreeMap::new();
    for record in line {
        for (index, device) in record.add_devices.iter().enumerate() {
            places.entry(device.id).or_insert((record.seq, index));
        }
    }
    places
}

fn summarise(line: Roster, branches: Vec<ForkedBranch>) -> Resolved {
    let mut write_since: BTreeMap<DeviceKeyId, u64> = BTreeMap::new();
    let mut purgers = BTreeSet::new();
    let mut persons: BTreeMap<DeviceKeyId, PersonId> = BTreeMap::new();
    for record in line.records() {
        for device in &record.remove_devices {
            persons.remove(device);
            write_since.remove(device);
        }
        for person in &record.remove_persons {
            persons.retain(|device, of| {
                if of == person {
                    write_since.remove(device);
                }
                of != person
            });
        }
        for device in &record.add_devices {
            persons.insert(device.id, device.person.clone());
            if device.may(Permission::Write) {
                write_since.insert(device.id, record.seq);
            }
            if device.may(Permission::Purge) {
                purgers.insert(device.id);
            }
        }
        for set in &record.set_permissions {
            for device in persons.iter().filter(|(_, of)| **of == set.person).map(|(device, _)| *device) {
                if set.permissions.contains(&Permission::Write) {
                    write_since.entry(device).or_insert(record.seq);
                } else {
                    write_since.remove(&device);
                }
                if set.permissions.contains(&Permission::Purge) {
                    purgers.insert(device);
                }
            }
        }
    }
    let seniority = seniority(line.records().iter());
    Resolved { line, branches, suspended: BTreeSet::new(), forks: Vec::new(), write_since, purgers, seniority }
}

#[cfg(test)]
mod tests {
    use kernoid_base::random;

    use super::super::roster::SpaceLinks;
    use super::super::{Person, found, link_to_person, new_space_generation_from, person_key};
    use super::*;

    const DOMAIN: Domain = Domain::KERNOID;

    struct Member {
        keys: HybridKeys,
        person: PersonId,
    }

    fn space() -> SpaceId {
        "0192f1e4-0000-7000-8000-000000000001".parse().unwrap()
    }

    /// A space founded by `a`, with its first record.
    fn founded() -> (Member, StreamKey, RosterRecord) {
        let keys = HybridKeys::generate(DOMAIN);
        let founding = found(DOMAIN, &space(), &keys, "a".parse().unwrap(), None, None).unwrap();
        (Member { keys, person: founding.person }, founding.space_key, founding.record)
    }

    /// A record that adds a person with a device.
    fn add(roster: &Roster, by: &Member, key: &StreamKey, name: &str, may: &[Permission]) -> (Member, RosterRecord) {
        let keys = HybridKeys::generate(DOMAIN);
        let person = PersonId::generate();
        let device = Device::new(&keys, person.clone(), name.parse().unwrap(), None).with(may);
        let of = person_key(DOMAIN, &space(), &person, 0, &random(), None, &[&device]).unwrap();
        let stream = roster.space_stream().unwrap().clone();
        let generation = roster.space_generation().unwrap();
        let link = link_to_person(DOMAIN, &space(), &stream, generation, key, &of).unwrap();
        let record = roster.next(RosterRecord {
            add_persons: vec![Person { id: person.clone(), name: None }],
            add_devices: vec![device],
            person_keys: vec![of],
            space_links: Some(SpaceLinks {
                generation,
                read: None,
                links: vec![link],
                previous: None,
                previous_generation: None,
            }),
            ..RosterRecord::blank(&space())
        });
        (Member { keys, person }, record.sign(&by.keys))
    }

    /// A record that removes a person and gives the space stream a new key.
    fn remove(roster: &Roster, by: &Member, key: &StreamKey, who: &Member) -> (StreamKey, RosterRecord) {
        let blank = || RosterRecord { remove_persons: vec![who.person.clone()], ..RosterRecord::blank(&space()) };
        let mut after = roster.clone();
        after.apply(roster.next(blank()).sign(&by.keys)).unwrap();
        let next = StreamKey::generate();
        let links = new_space_generation_from(&after, &next, roster.space_generation().map(|g| (g, key))).unwrap();
        (next, roster.next(RosterRecord { space_links: Some(links), ..blank() }).sign(&by.keys))
    }

    const ALL: &[Permission] = &[Permission::Write, Permission::Members, Permission::Purge];

    fn id(member: &Member) -> DeviceKeyId {
        member.keys.verifying().id()
    }

    /// The tree of `records`, added in an order `order` decides – whatever follows waits for what is before it.
    fn grown(records: &[RosterRecord], order: u64) -> RosterTree {
        let mut waiting: Vec<RosterRecord> = records.to_vec();
        let mut tree = RosterTree::new(DOMAIN, space());
        let mut state = order;
        while !waiting.is_empty() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let index = (state >> 33) as usize % waiting.len();
            match tree.insert(waiting[index].clone()) {
                Ok(_) => drop(waiting.remove(index)),
                Err(RosterProblem::NotNext) => {}
                Err(error) => panic!("{error}"),
            }
        }
        tree
    }

    #[test]
    fn the_line_does_not_depend_on_the_order() {
        let (a, key, first) = founded();
        let mut roster = Roster::new(DOMAIN, space());
        roster.apply(first.clone()).unwrap();
        let (b, add_b) = add(&roster, &a, &key, "b", ALL);
        roster.apply(add_b.clone()).unwrap();
        let (c, add_c) = add(&roster, &a, &key, "c", &[Permission::Write]);
        roster.apply(add_c.clone()).unwrap();
        // At once: a adds d, b removes c, and goes on.
        let (d, add_d) = add(&roster, &a, &key, "d", &[Permission::Write]);
        let (key_b, remove_c) = remove(&roster, &b, &key, &c);
        let mut other = roster.clone();
        other.apply(remove_c.clone()).unwrap();
        let (e, add_e) = add(&other, &b, &key_b, "e", &[Permission::Write]);
        let records = [first, add_b, add_c, add_d.clone(), remove_c, add_e];
        for order in 0..24 {
            let tree = grown(&records, order);
            let resolved = tree.resolved().unwrap();
            // a is senior: its record goes on; the removal is not lost.
            assert_eq!(resolved.line.head(), Some(add_d.hash()));
            assert_eq!(resolved.keeper(), Some(id(&a)));
            assert!(resolved.suspended.contains(&id(&c)) && !resolved.is_member(&id(&c)));
            assert!(!resolved.wrote_rightly(&id(&c), 2));
            assert!(resolved.wrote_rightly(&id(&d), 3) && !resolved.wrote_rightly(&id(&d), 2));
            assert_eq!(resolved.forks.len(), 1);
            assert_eq!(resolved.forks[0].added, [id(&e)].into());
            assert_eq!(resolved.forks[0].removed, [id(&c)].into());
        }
        // The keeper removes c in the line: nothing is left to do.
        let mut tree = grown(&records, 1);
        let line = tree.resolved().unwrap().line.clone();
        let (_, again) = remove(&line, &a, &key, &c);
        assert!(tree.insert(again).unwrap());
        let resolved = tree.resolved().unwrap();
        assert!(resolved.suspended.is_empty() && resolved.line.device(&id(&c)).is_none());
    }

    #[test]
    fn a_removed_device_does_not_win_the_line() {
        let (a, key, first) = founded();
        let mut roster = Roster::new(DOMAIN, space());
        roster.apply(first.clone()).unwrap();
        let (b, add_b) = add(&roster, &a, &key, "b", ALL);
        roster.apply(add_b.clone()).unwrap();
        // b removes a, the most senior; a, not knowing, adds c.
        let (_, remove_a) = remove(&roster, &b, &key, &a);
        let (c, add_c) = add(&roster, &a, &key, "c", ALL);
        for order in 0..12 {
            let tree = grown(&[first.clone(), add_b.clone(), remove_a.clone(), add_c.clone()], order);
            let resolved = tree.resolved().unwrap();
            assert_eq!(resolved.line.head(), Some(remove_a.hash()));
            assert_eq!(resolved.keeper(), Some(id(&b)));
            assert_eq!(resolved.forks[0].added, [id(&c)].into());
        }
        // Both removed each other: the senior's record is the line, and both are out.
        let (_, remove_b) = remove(&roster, &a, &key, &b);
        for order in 0..12 {
            let tree = grown(&[first.clone(), add_b.clone(), remove_a.clone(), remove_b.clone()], order);
            let resolved = tree.resolved().unwrap();
            assert_eq!(resolved.line.head(), Some(remove_b.hash()));
            assert!(!resolved.is_member(&id(&a)) && !resolved.is_member(&id(&b)));
            assert_eq!(resolved.keeper(), None);
        }
    }

    #[test]
    fn a_record_that_is_not_valid_where_it_stands_is_refused() {
        let (a, key, first) = founded();
        let mut roster = Roster::new(DOMAIN, space());
        roster.apply(first.clone()).unwrap();
        let (b, add_b) = add(&roster, &a, &key, "b", &[Permission::Write]);
        roster.apply(add_b.clone()).unwrap();
        let mut tree = grown(&[first, add_b.clone()], 0);
        assert!(!tree.insert(add_b).unwrap());
        // b has no `members`.
        let (_, bad) = add(&roster, &b, &key, "x", &[]);
        assert!(matches!(tree.insert(bad), Err(RosterProblem::NotAllowed(_))));
        let (_, mut forged) = add(&roster, &a, &key, "y", &[]);
        forged.signature.0[3] ^= 1;
        assert_eq!(tree.insert(forged), Err(RosterProblem::Signature));
        assert_eq!(tree.len(), 2);
    }

    #[test]
    fn keys_and_identities_come_from_the_root() {
        let (root, other) = (StreamKey([1; 32]), StreamKey([2; 32]));
        let stream = root.identity(DOMAIN, &space());
        assert_eq!(stream, root.identity(DOMAIN, &space()));
        assert_ne!(stream, other.identity(DOMAIN, &space()));
        let key = root.among_peers(DOMAIN, &space(), &stream, 1, &StreamKey([3; 32]));
        assert_ne!(key, root.among_peers(DOMAIN, &space(), &stream, 2, &StreamKey([3; 32])));
        assert_ne!(key, root.among_peers(DOMAIN, &space(), &stream, 1, &StreamKey([4; 32])));
        assert_ne!(key, other.among_peers(DOMAIN, &space(), &stream, 1, &StreamKey([3; 32])));
        let proof = root.prove_reading(DOMAIN, &stream, &[7; 32]);
        assert!(root.proves_reading(DOMAIN, &stream, &[7; 32], &proof));
        assert!(!root.proves_reading(DOMAIN, &stream, &[8; 32], &proof));
        assert!(!other.proves_reading(DOMAIN, &stream, &[7; 32], &proof));
    }

    #[test]
    fn a_proof_is_of_one_side_of_one_connection() {
        let proof = ChannelProof::of_space(DOMAIN, &Sha256Hash([5; 32]));
        let tag = proof.tag(PeerRole::Dial, &[7; 32]);
        assert!(proof.verify(PeerRole::Dial, &[7; 32], &tag));
        assert!(!proof.verify(PeerRole::Listen, &[7; 32], &tag));
        assert!(!proof.verify(PeerRole::Dial, &[8; 32], &tag));
        assert!(!ChannelProof::of_invitation(DOMAIN, &[5; 16]).verify(PeerRole::Dial, &[7; 32], &tag));
        let (keys, person) = (HybridKeys::generate(DOMAIN), PersonId::generate());
        let device = Device::new(&keys, person, "a".parse().unwrap(), None);
        let signature = proof.sign(&space(), PeerRole::Dial, &[7; 32], &keys);
        assert!(proof.signed_by(&space(), PeerRole::Dial, &[7; 32], &device, &signature));
        assert!(!proof.signed_by(&space(), PeerRole::Listen, &[7; 32], &device, &signature));
        assert!(!proof.signed_by(&space(), PeerRole::Dial, &[9; 32], &device, &signature));
    }
}
