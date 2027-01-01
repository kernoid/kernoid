// SPDX-License-Identifier: MIT
//! Spaces among peers without a network: random partitions, orders, repetitions and breaks between two to five devices
//! (KPR 0012, 17 to 20).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kernoid_blob::MemoryBlobs;
use kernoid_core::SpaceId;
use kernoid_crypt::Domain;
use kernoid_crypt::stream::{DeviceKeyId, Permission, StreamId};
use serde_json::json;

use super::Streams;
use super::exchange::{Portion, Standing};
use super::peers::PeerReport;
use crate::store::Store;
use crate::store::peers::Verdict;
use crate::store::streams::Parent;

const E: [u8; 32] = [7; 32];
pub(crate) const FULL: Portion = Portion { records: 2048, bytes: 4 << 20 };
pub(crate) const ALL: &[Permission] = &[Permission::Write, Permission::Members, Permission::Purge];

pub(crate) fn device(name: &str) -> Streams {
    Streams::open(Domain::KERNOID, name.parse().unwrap(), Store::in_memory().unwrap())
        .with_blobs(Arc::new(MemoryBlobs::default()))
}

fn id(streams: &Streams, space: &SpaceId) -> DeviceKeyId {
    streams.device_id(space).unwrap()
}

/// Brings a device in with an invitation of `keeper`'s, as `crate::peer` does.
pub(crate) fn join(keeper: &mut Streams, new: &mut Streams, space: &SpaceId, person: bool, may: &[Permission]) {
    let invitation = keeper.invite_among_peers(space, &["here:1".into()], person, may).unwrap();
    new.accept_among_peers(&invitation, None, None).unwrap();
    let (addresses, secret, request) = new.joining_among_peers(space).unwrap().unwrap();
    assert_eq!(addresses, ["here:1"]);
    assert!(keeper.invitations_among_peers(space).unwrap().contains(&secret));
    keeper.admit_peer(space, &secret, &request).unwrap();
    // Asked again after a break, it is told again; the record is there once.
    keeper.admit_peer(space, &secret, &request).unwrap();
    let records = keeper.whole_roster(space).unwrap();
    let records = records.iter().map(|record| kernoid_core::from_root(record).unwrap()).collect();
    new.joined_among_peers(space, records).unwrap();
}

/// `asker` asks `from` – as `crate::peer` does over a connection –, for at most `steps` answers. Whether it has all.
pub(crate) fn ask(
    asker: &mut Streams,
    from: &mut Streams,
    space: &SpaceId,
    portion: Portion,
    mut steps: usize,
) -> bool {
    let (me, peer) = (id(asker, space), id(from, space));
    if asker.standing(space, &peer).unwrap() == Standing::Unknown
        || from.standing(space, &me).unwrap() == Standing::Unknown
    {
        return hand_over(asker, from, space);
    }
    if from.standing(space, &me).unwrap() == Standing::Removed
        || asker.standing(space, &peer).unwrap() == Standing::Removed
    {
        return true;
    }
    let mut opened: BTreeSet<StreamId> = BTreeSet::new();
    loop {
        let offers = asker.offers(space, &opened, &E, 100).unwrap();
        let accepted = from.accept(space, &offers, &E).unwrap();
        opened.extend(accepted.iter().cloned());
        let cursor = asker.cursor(space, &peer).unwrap();
        let mut missing = asker.to_backfill(space, &peer, &accepted).unwrap();
        let mut after = 0;
        while let (false, Some(cursor)) = (missing.is_empty(), &cursor) {
            let filled = from.backfill(space, &missing, after, cursor.at, portion).unwrap();
            let done: Vec<StreamId> = missing.drain(..filled.done).collect();
            after = filled.after;
            let report = asker.take_backfilled(space, &peer, Some(cursor), &done, filled.records).unwrap();
            assert_eq!(report.refused, 0);
            steps = steps.saturating_sub(1);
            if steps == 0 || report.again {
                return false;
            }
        }
        let pulled = from.pull(space, cursor.as_ref(), &opened, portion).unwrap();
        let more = pulled.more;
        let all: Vec<StreamId> = opened.iter().cloned().collect();
        let report = asker.take_pulled(space, &peer, cursor.as_ref(), false, &all, pulled).unwrap();
        assert_eq!(report.refused, 0, "nothing honest devices hand on is refused");
        steps = steps.saturating_sub(1);
        if steps == 0 {
            return false;
        }
        if !more {
            asker.settle(space).unwrap();
            if let Some(record) = asker.amendment(space, &peer).unwrap() {
                let record = kernoid_core::from_root(&record).unwrap();
                // Refused if the keeper went on meanwhile: tried again the next time.
                let _ = from.amend(space, &me, record);
            }
            if !report.is_news() {
                return true;
            }
        }
    }
}

fn hand_over(a: &mut Streams, b: &mut Streams, space: &SpaceId) -> bool {
    let (of_a, of_b) = (a.whole_roster(space).unwrap(), b.whole_roster(space).unwrap());
    a.absorb_canonical(space, of_b, vec![]).unwrap();
    b.absorb_canonical(space, of_a, vec![]).unwrap();
    a.settle(space).unwrap();
    b.settle(space).unwrap();
    false
}

/// Everyone asks everyone until nothing is new.
pub(crate) fn converge(devices: &mut [Streams], space: &SpaceId) {
    for _ in 0..30 {
        let before: Vec<_> = devices.iter().map(|device| stamp(device, space)).collect();
        for a in 0..devices.len() {
            for b in 0..devices.len() {
                if a != b {
                    let (one, other) = pair(devices, a, b);
                    for _ in 0..50 {
                        if ask(one, other, space, FULL, 1000) {
                            break;
                        }
                    }
                }
            }
        }
        if before == devices.iter().map(|device| stamp(device, space)).collect::<Vec<_>>() {
            return;
        }
    }
    panic!("the devices do not come to rest");
}

pub(crate) fn pair(devices: &mut [Streams], a: usize, b: usize) -> (&mut Streams, &mut Streams) {
    let [one, other] = devices.get_disjoint_mut([a, b]).unwrap();
    (one, other)
}

fn stamp(device: &Streams, space: &SpaceId) -> (i64, usize) {
    let store = device.store();
    (store.peer_log_end().unwrap().0, store.peer_roster(space, 0).unwrap().len())
}

fn titles(device: &Streams, space: &SpaceId, stream: &StreamId) -> BTreeSet<String> {
    let log = device.log(space, stream).unwrap().shown;
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

fn write(device: &mut Streams, space: &SpaceId, stream: &StreamId, title: &str) -> Result<(), crate::SyncError> {
    device.write(space, stream, &json!({ "kind": "note", "title": title })).map(|_| ())
}

pub(crate) fn two() -> (SpaceId, Vec<Streams>) {
    let (mut a, mut b) = (device("a"), device("b"));
    let space = a.found_among_peers(Some("A"), Some("Ann")).unwrap();
    join(&mut a, &mut b, &space, true, ALL);
    (space, vec![a, b])
}

#[test]
fn two_devices_write_apart_and_meet() {
    let (space, mut devices) = two();
    let root = devices[0].space_stream(&space).unwrap();
    write(&mut devices[0], &space, &root, "one").unwrap();
    write(&mut devices[1], &space, &root, "two").unwrap();
    let folder = devices[1].new_stream(&space, &Parent::Stream(root.clone())).unwrap();
    write(&mut devices[1], &space, &folder, "three").unwrap();
    let ann = devices[0].person(&space).unwrap();
    let mine = devices[1].person(&space).unwrap();
    let private = devices[1].new_stream(&space, &Parent::Person(mine)).unwrap();
    write(&mut devices[1], &space, &private, "secret").unwrap();
    converge(&mut devices, &space);
    for device in &devices {
        assert_eq!(titles(device, &space, &root), ["one".into(), "two".into()].into());
        assert_eq!(titles(device, &space, &folder), ["three".into()].into());
    }
    assert!(!devices[0].store().has_stream(&space, &private).unwrap());
    // Shown later: what was written before arrives too.
    devices[1].share(&space, &private, &ann).unwrap();
    converge(&mut devices, &space);
    assert_eq!(titles(&devices[0], &space, &private), ["secret".into()].into());
}

#[test]
fn a_removed_device_is_out_and_what_it_wrote_before_stays() {
    let (space, mut devices) = two();
    let root = devices[0].space_stream(&space).unwrap();
    let mut c = device("c");
    join(&mut devices[0], &mut c, &space, true, &[Permission::Write]);
    devices.push(c);
    write(&mut devices[2], &space, &root, "before").unwrap();
    converge(&mut devices, &space);
    // c goes on alone; b removes it.
    write(&mut devices[2], &space, &root, "after").unwrap();
    let gone = id(&devices[2], &space);
    devices[1].remove_device(&space, &gone).unwrap();
    let folder = devices[1].new_stream(&space, &Parent::Stream(root.clone())).unwrap();
    write(&mut devices[1], &space, &folder, "for the others").unwrap();
    converge(&mut devices, &space);
    for device in &devices[..2] {
        assert_eq!(titles(device, &space, &root), ["before".into()].into());
        assert_eq!(titles(device, &space, &folder), ["for the others".into()].into());
        let status = device.peer_status(&space).unwrap();
        assert_eq!(status.devices.len(), 2);
        assert!(status.suspended.is_empty() && status.forks.is_empty());
        assert_eq!(status.aside, 0, "nobody hands on what c wrote after");
    }
    assert!(!devices[2].store().has_stream(&space, &folder).unwrap());
    // Handed c's record all the same – by a member that had it –, nobody takes it.
    let id = devices[2].store().peer_records(&space, &root).unwrap().pop().unwrap().id;
    let record = devices[2].store().peer_record(&space, &root, &id).unwrap().unwrap();
    let report = devices[0].absorb_canonical(&space, vec![], vec![record]).unwrap();
    assert_eq!(report.received, 1);
    assert_eq!(titles(&devices[0], &space, &root), ["before".into()].into());
    assert_eq!(devices[0].peer_status(&space).unwrap().aside, 1);
}

#[test]
fn an_invitation_is_used_only_with_the_device_added() {
    let mut keeper = device("alice-laptop");
    let space = keeper.found_among_peers(None, None).unwrap();
    let invitation = keeper.invite_among_peers(&space, &["here:1".into()], false, ALL).unwrap();
    let mut phone = device("alice-phone");
    phone.accept_among_peers(&invitation, None, None).unwrap();
    let (_, secret, request) = phone.joining_among_peers(&space).unwrap().unwrap();
    // The database takes nothing more for a while.
    let full = "CREATE TEMP TRIGGER full BEFORE INSERT ON peer_roster BEGIN SELECT RAISE(ABORT, 'full'); END";
    keeper.store().connection().execute_batch(full).unwrap();
    assert!(keeper.admit_peer(&space, &secret, &request).is_err());
    keeper.store().connection().execute_batch("DROP TRIGGER full").unwrap();
    keeper.admit_peer(&space, &secret, &request).unwrap();
    assert_eq!(keeper.whole_roster(&space).unwrap().len(), 2);
}

#[test]
fn removals_at_the_same_time_are_both_kept() {
    let (space, mut devices) = two();
    let root = devices[0].space_stream(&space).unwrap();
    for name in ["c", "d"] {
        let mut new = device(name);
        join(&mut devices[0], &mut new, &space, true, &[Permission::Write]);
        devices.push(new);
    }
    converge(&mut devices, &space);
    let (c, d) = (id(&devices[2], &space), id(&devices[3], &space));
    devices[0].remove_device(&space, &c).unwrap();
    devices[1].remove_device(&space, &d).unwrap();
    // Each writes with a key the other does not have yet.
    write(&mut devices[0], &space, &root, "a's").unwrap();
    write(&mut devices[1], &space, &root, "b's").unwrap();
    let folder = devices[1].new_stream(&space, &Parent::Stream(root.clone())).unwrap();
    write(&mut devices[1], &space, &folder, "b's folder").unwrap();
    converge(&mut devices, &space);
    for device in &devices[..2] {
        let status = device.peer_status(&space).unwrap();
        assert_eq!(status.devices.len(), 2, "neither c nor d");
        assert_eq!(status.forks.len(), 1);
        assert_eq!(titles(device, &space, &root), ["a's".into(), "b's".into()].into());
        assert_eq!(titles(device, &space, &folder), ["b's folder".into()].into());
    }
    // A device added after the fork reads what was written in the losing branch.
    let mut late = device("late");
    join(&mut devices[0], &mut late, &space, true, &[]);
    devices.push(late);
    converge(&mut devices, &space);
    assert_eq!(titles(&devices[4], &space, &folder), ["b's folder".into()].into());
}

#[test]
fn a_purged_stream_is_gone_everywhere() {
    let (space, mut devices) = two();
    let root = devices[0].space_stream(&space).unwrap();
    let folder = devices[0].new_stream(&space, &Parent::Stream(root)).unwrap();
    write(&mut devices[0], &space, &folder, "x").unwrap();
    let parts = devices[0].put_original(&space, &folder, b"bytes").unwrap();
    converge(&mut devices, &space);
    write(&mut devices[0], &space, &folder, "y").unwrap();
    devices[1].purge(&space, &folder).unwrap();
    converge(&mut devices, &space);
    for device in &devices {
        assert!(!device.streams(&space).unwrap().iter().any(|state| state.stream == folder));
        assert!(titles(device, &space, &folder).is_empty());
        assert_eq!(device.store().stream_event_hashes(&space, &folder).unwrap().len(), 0);
    }
    assert_eq!(devices[0].missing_originals(&parts).unwrap(), parts);
}

#[test]
fn what_a_member_may_not_do_is_refused() {
    let (space, mut devices) = two();
    let root = devices[0].space_stream(&space).unwrap();
    let mut reader = device("reader");
    join(&mut devices[0], &mut reader, &space, true, &[]);
    converge(&mut devices, &space);
    assert!(write(&mut reader, &space, &root, "no").is_err());
    assert!(reader.new_stream(&space, &Parent::Stream(root.clone())).is_err());
    let a = id(&devices[0], &space);
    assert!(reader.remove_device(&space, &a).is_err());
    // Not the keeper.
    assert!(devices[1].invite_among_peers(&space, &["x:1".into()], true, &[]).is_err());
    assert!(reader.publish(&space, "https://relay.example", None).is_err());
    assert!(devices[0].renew(&space, &root).is_err());
    // An invitation is used once.
    let invitation = devices[0].invite_among_peers(&space, &["here:1".into()], true, &[]).unwrap();
    let (mut one, mut two) = (device("one"), device("two"));
    for new in [&mut one, &mut two] {
        new.accept_among_peers(&invitation, None, None).unwrap();
    }
    let (_, secret, request) = one.joining_among_peers(&space).unwrap().unwrap();
    devices[0].admit_peer(&space, &secret, &request).unwrap();
    let (_, _, request) = two.joining_among_peers(&space).unwrap().unwrap();
    assert!(devices[0].admit_peer(&space, &secret, &request).is_err());
    // A stream is opened only with the proof of its key.
    let private = {
        let me = devices[0].person(&space).unwrap();
        devices[0].new_stream(&space, &Parent::Person(me)).unwrap()
    };
    let mut offers = devices[0].offers(&space, &BTreeSet::new(), &E, 10).unwrap();
    assert_eq!(devices[0].accept(&space, &offers, &E).unwrap(), std::slice::from_ref(&private));
    assert!(devices[0].accept(&space, &offers, &[8; 32]).unwrap().is_empty());
    offers[0].proof.0[0] ^= 1;
    assert!(devices[0].accept(&space, &offers, &E).unwrap().is_empty());
    // Without it, its records are not handed out.
    write(&mut devices[0], &space, &private, "mine").unwrap();
    let pulled = devices[0].pull(&space, None, &BTreeSet::new(), FULL).unwrap();
    assert!(!pulled.records.iter().any(|record| {
        kernoid_core::from_root::<kernoid_crypt::stream::StreamRecord>(record).unwrap().stream == private
    }));
}

/// A small generator of numbers (xorshift): the same run for the same seed.
pub(crate) struct Dice(pub(crate) u64);

impl Dice {
    pub(crate) fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % most
    }
}

fn run(seed: u64) {
    let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let count = 2 + dice.below(4);
    let mut devices = vec![device("d0")];
    let space = devices[0].found_among_peers(None, None).unwrap();
    for index in 1..count {
        let may: &[Permission] = match dice.below(4) {
            0 | 1 => ALL,
            2 => &[Permission::Write],
            _ => &[],
        };
        let mut new = device(&format!("d{index}"));
        let person = dice.below(3) > 0;
        join(&mut devices[0], &mut new, &space, person, if person { may } else { &[Permission::Write] });
        devices.push(new);
    }
    let root = devices[0].space_stream(&space).unwrap();
    let ids: Vec<DeviceKeyId> = devices.iter().map(|device| id(device, &space)).collect();
    let persons: Vec<_> = devices.iter().map(|device| device.person(&space).unwrap()).collect();
    let mut removed: BTreeSet<usize> = BTreeSet::new();
    let mut written: BTreeMap<String, usize> = BTreeMap::new();
    for step in 0..40 {
        let one = dice.below(count);
        let other = (one + 1 + dice.below(count - 1)) % count;
        match dice.below(20) {
            0..=6 => {
                let streams: Vec<_> =
                    devices[one].streams(&space).unwrap().into_iter().filter(|state| !state.inbox).collect();
                let stream = &streams[dice.below(streams.len())].stream;
                let title = format!("{step}");
                if write(&mut devices[one], &space, stream, &title).is_ok() {
                    written.insert(title, one);
                }
            }
            7 => {
                let _ = devices[one].new_stream(&space, &Parent::Stream(root.clone()));
            }
            8 => {
                let parent = Parent::Person(persons[one].clone());
                if let Ok(stream) = devices[one].new_stream(&space, &parent) {
                    let _ = devices[one].share(&space, &stream, &persons[other]);
                }
            }
            9 => {
                if devices[one].remove_device(&space, &ids[other]).is_ok() {
                    removed.insert(other);
                }
            }
            10 => {
                let _ = devices[one].set_permissions(&space, &persons[other], &[Permission::Write]);
            }
            // A break: what is not in the database is gone.
            11 => {
                devices[one].forget_view(&space);
                devices[one].settle_if_member(&space);
            }
            // Everything once more.
            12 => devices[one].store().reset_peers(&space, Some(&ids[other])).unwrap(),
            _ => {
                let portion = Portion { records: 1 + dice.below(5), bytes: 1 << (8 + dice.below(12)) };
                let steps = 1 + dice.below(6);
                let (asker, from) = pair(&mut devices, one, other);
                ask(asker, from, &space, portion, steps);
            }
        }
    }
    converge(&mut devices, &space);
    // A device that was removed is told nothing more: one that nobody tried to remove knows best.
    let Some(first) = (0..count).find(|index| !removed.contains(index)) else { return };
    let line = |device: &Streams| device.roster(&space).unwrap().head();
    let taken = |device: &Streams, stream: &StreamId| -> BTreeSet<_> {
        let records = device.store().peer_records(&space, stream).unwrap();
        records.into_iter().filter(|kept| kept.verdict == Verdict::Taken).map(|kept| kept.id).collect()
    };
    let members: Vec<usize> =
        (0..count).filter(|index| devices[first].member(&space, &ids[*index]).unwrap().is_some()).collect();
    // Every removal that reached it holds, on the line or off it. (One by a device that was itself removed before it met
    // anyone reaches nobody.)
    for (_, record) in devices[first].store().peer_roster(&space, 0).unwrap() {
        for index in &members {
            let gone = record.remove_devices.contains(&ids[*index]) || record.remove_persons.contains(&persons[*index]);
            assert!(!gone, "seed {seed}: the removal of {index} was lost");
        }
    }
    for index in &members {
        let (one, other) = (&devices[first], &devices[*index]);
        assert_eq!(line(one), line(other), "seed {seed}: the lines of {first} and {index}");
        let (a, b) = (one.peer_status(&space).unwrap(), other.peer_status(&space).unwrap());
        assert_eq!((a.suspended, a.forks), (b.suspended, b.forks), "seed {seed}");
        assert_eq!(b.missing, 0, "seed {seed}: {index} lacks records");
        let streams: BTreeSet<StreamId> = one.streams(&space).unwrap().into_iter().map(|state| state.stream).collect();
        for state in other.streams(&space).unwrap().into_iter().filter(|state| streams.contains(&state.stream)) {
            assert_eq!(
                taken(one, &state.stream),
                taken(other, &state.stream),
                "seed {seed}: the records of {} on {first} and {index}",
                state.stream
            );
            assert_eq!(titles(one, &space, &state.stream), titles(other, &space, &state.stream), "seed {seed}");
        }
        // What a member wrote is there for itself at least.
        for (title, _) in written.iter().filter(|(_, by)| *by == index) {
            let found = other.streams(&space).unwrap().iter().any(|s| titles(other, &space, &s.stream).contains(title));
            assert!(found, "seed {seed}: {index} lost its {title}");
        }
    }
}

impl Streams {
    fn settle_if_member(&mut self, space: &SpaceId) {
        if self.peer_status(space).unwrap().member {
            self.settle(space).unwrap();
        }
    }
}

#[test]
fn devices_converge_whatever_happened() {
    let seeds: u64 = std::env::var("KERNOID_TEST_SEEDS").ok().and_then(|text| text.parse().ok()).unwrap_or(12);
    let from: u64 = std::env::var("KERNOID_TEST_SEED").ok().and_then(|text| text.parse().ok()).unwrap_or(1);
    for seed in from..from + seeds {
        run(seed);
    }
}

#[test]
fn reports_add_up() {
    let mut one = PeerReport { received: 1, ..PeerReport::default() };
    one.add(PeerReport { received: 2, roster: true, ..PeerReport::default() });
    assert!(one.received == 3 && one.is_news());
}
