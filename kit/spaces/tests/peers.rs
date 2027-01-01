// SPDX-License-Identifier: MIT
//! Spaces among peers over real connections on this machine (KPR 0012, 16 to 22): joining, news, originals, a removal,
//! and what a stranger gets.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kernoid_blob::MemoryBlobs;
use kernoid_core::SpaceId;
use kernoid_crypt::Domain;
use kernoid_crypt::stream::{Permission, StreamId};
use kernoid_spaces::SyncError;
use kernoid_spaces::peer::{Limits, PeerNode, Room, join};
use kernoid_spaces::store::{Store, streams::Parent};
use kernoid_spaces::streams::Streams;
use serde_json::json;

const ALL: &[Permission] = &[Permission::Write, Permission::Members, Permission::Purge];

fn device(name: &str) -> Streams {
    Streams::open(Domain::KERNOID, name.parse().unwrap(), Store::in_memory().unwrap())
        .with_blobs(Arc::new(MemoryBlobs::default()))
}

fn limits() -> Limits {
    Limits {
        retry: (Duration::from_millis(50), Duration::from_secs(1)),
        proof: Duration::from_secs(5),
        ..Limits::default()
    }
}

fn node(streams: Streams) -> (PeerNode, SocketAddr) {
    let node = PeerNode::new(streams, limits()).unwrap();
    let address = node.listen("127.0.0.1:0".parse().unwrap()).unwrap();
    (node, address)
}

/// Lets a new device in through the node that keeps the space.
fn invited(keeper: &PeerNode, at: SocketAddr, space: &SpaceId, name: &str, may: &[Permission]) -> Streams {
    let invitation = keeper.with(|s| s.invite_among_peers(space, &[at.to_string()], true, may)).unwrap();
    let mut new = device(name);
    assert_eq!(new.accept_among_peers(&invitation, None, Some(name)).unwrap(), *space);
    // Asked for, and in the store: a program finds it again after a restart.
    assert_eq!((new.waiting().unwrap(), new.spaces().unwrap()), (vec![space.clone()], vec![]));
    join(&mut new, space, &limits()).unwrap();
    assert_eq!((new.waiting().unwrap(), new.spaces().unwrap()), (vec![], vec![space.clone()]));
    new
}

fn write(node: &PeerNode, space: &SpaceId, stream: &StreamId, title: &str) {
    node.with(|s| s.write(space, stream, &json!({ "kind": "note", "title": title }))).unwrap();
}

fn titles(node: &PeerNode, space: &SpaceId, stream: &StreamId) -> Vec<String> {
    let log = node.with(|s| s.log(space, stream)).unwrap().shown;
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

fn until(node: &PeerNode, what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    let mut seen = 0;
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(60), "not in time: {what}; {:?}", node.problems());
        seen = node.wait(seen, Duration::from_millis(100));
    }
}

fn founded() -> (SpaceId, StreamId, PeerNode, SocketAddr) {
    let mut first = device("a");
    let space = first.found_among_peers(Some("A"), Some("Ann")).unwrap();
    let root = first.space_stream(&space).unwrap();
    let (a, at) = node(first);
    (space, root, a, at)
}

#[test]
fn devices_keep_in_step_over_one_reachable_side() {
    let (space, root, a, at) = founded();
    write(&a, &space, &root, "one");
    let b = PeerNode::new(invited(&a, at, &space, "b", ALL), limits()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    until(&b, "a's note", || titles(&b, &space, &root) == ["one"]);
    // b does not listen; what it writes arrives at a all the same, and soon.
    let folder = b.with(|s| s.new_stream(&space, &Parent::Stream(root.clone()))).unwrap();
    write(&b, &space, &folder, "two");
    let began = Instant::now();
    until(&a, "b's note", || titles(&a, &space, &folder) == ["two"]);
    assert!(began.elapsed() < Duration::from_secs(10), "without waiting for the next question");
    assert_eq!(a.connected().len(), 1);
    // An original of two parts.
    let bytes: Vec<u8> = (0..17u32 << 20).map(|n| (n ^ (n >> 9)) as u8).collect();
    let parts = a.with(|s| s.put_original(&space, &folder, &bytes)).unwrap();
    assert_eq!(parts.len(), 2);
    b.want(&space, &folder, &parts);
    until(&b, "the original", || b.with(|s| s.missing_originals(&parts)).unwrap().is_empty());
    assert_eq!(b.with(|s| s.original(&space, &folder, &parts)).unwrap(), bytes);
}

/// The space stream has no key made with it, only the roster's: its originals arrive all the same, both ways, also at a
/// device let in after its keys were changed.
#[test]
fn originals_of_the_space_stream_arrive() {
    let (space, root, a, at) = founded();
    let made = |size: u32, salt: u32| -> Vec<u8> { (0..size).map(|n| (n ^ (n >> 9) ^ salt) as u8).collect() };
    let put = |node: &PeerNode, bytes: &[u8]| node.with(|s| s.put_original(&space, &root, bytes)).unwrap();
    let (small, large) = (made(1000, 1), made(17 << 20, 2));
    let before = put(&a, &small);
    // Someone comes and goes: the space stream has another key from then on.
    let gone = invited(&a, at, &space, "gone", ALL).device_id(&space).unwrap();
    a.with(|s| s.remove_device(&space, &gone)).unwrap();
    let b = PeerNode::new(invited(&a, at, &space, "b", ALL), limits()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    let after = put(&a, &large);
    let (theirs, more) = (put(&b, &small), put(&b, &large));
    assert_eq!((after.len(), more.len()), (2, 2));
    for (node, parts, bytes) in [(&b, before, &small), (&b, after, &large), (&a, theirs, &small), (&a, more, &large)] {
        node.want(&space, &root, &parts);
        until(node, "the original", || node.with(|s| s.missing_originals(&parts)).unwrap().is_empty());
        assert!(node.with(|s| s.original(&space, &root, &parts)).unwrap() == *bytes);
    }
}

/// An original of a stream this device cannot open is not said to have arrived, and nobody who waits is woken by it.
#[test]
fn an_original_nobody_can_give_is_told() {
    let (space, _, a, at) = founded();
    let b = PeerNode::new(invited(&a, at, &space, "b", ALL), limits()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    let unknown = StreamId::generate();
    let part = kernoid_core::Sha256Hash::of(b"nothing");
    b.want(&space, &unknown, &[part]);
    until(&b, "being told", || b.problems().contains_key(unknown.as_str()));
    // What the connection itself brings is over at some time.
    let mut seen = b.wait(0, Duration::from_millis(10));
    let mut woken = 0;
    for _ in 0..10 {
        b.want(&space, &unknown, &[part]);
        let now = b.wait(seen, Duration::from_millis(100));
        woken += usize::from(now != seen);
        seen = now;
    }
    assert!(woken < 5, "woken {woken} times for nothing");
    assert_eq!(b.with(|s| s.missing_originals(&[part])).unwrap(), [part]);
}

#[test]
fn a_third_device_passes_on_and_both_may_dial() {
    let (space, root, a, at) = founded();
    let (b, to_b) = node(invited(&a, at, &space, "b", ALL));
    let (c, to_c) = node(invited(&a, at, &space, "c", &[Permission::Write]));
    // a – b – c: a and c never meet. a and b both dial.
    a.connect(&space, &to_b.to_string()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    c.connect(&space, &to_b.to_string()).unwrap();
    b.connect(&space, &to_c.to_string()).unwrap();
    write(&a, &space, &root, "from a");
    write(&c, &space, &root, "from c");
    for node in [&a, &b, &c] {
        until(node, "both notes", || titles(node, &space, &root).len() == 2);
    }
    // Removed by b: nobody serves c any more, and it is told why.
    let gone = c.with(|s| s.device_id(&space)).unwrap();
    b.with(|s| s.remove_device(&space, &gone)).unwrap();
    until(&a, "the removal", || a.with(|s| s.peer_status(&space)).unwrap().devices.len() == 2);
    write(&a, &space, &root, "without c");
    until(&b, "a's note", || titles(&b, &space, &root).len() == 3);
    until(&c, "being told", || c.problems().values().any(|problem| problem.contains("removed")));
    assert_eq!(titles(&c, &space, &root).len(), 2);
}

#[test]
fn an_offline_device_catches_up() {
    let (space, root, a, at) = founded();
    let b = invited(&a, at, &space, "b", ALL);
    let mut folders = Vec::new();
    for index in 0..20 {
        let folder = a.with(|s| s.new_stream(&space, &Parent::Stream(root.clone()))).unwrap();
        write(&a, &space, &folder, &format!("{index}"));
        folders.push(folder);
    }
    let b = PeerNode::new(b, limits()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    until(&b, "all twenty", || folders.iter().all(|folder| titles(&b, &space, folder).len() == 1));
    // a is gone for a while; b goes on.
    a.stop();
    write(&b, &space, &root, "alone");
    let (a, to_a) = {
        // The same spaces in a new process, so to say.
        let bytes = a.with(|s| std::mem::replace(s.store_mut(), Store::in_memory().unwrap()));
        node(Streams::open(Domain::KERNOID, "a".parse().unwrap(), bytes).with_blobs(Arc::new(MemoryBlobs::default())))
    };
    b.connect(&space, &to_a.to_string()).unwrap();
    until(&a, "what b wrote alone", || titles(&a, &space, &root) == ["alone"]);
}

/// A member with write can fill the disks of the others only up to where they let it (KPR 0012, 21): what does not fit
/// is told, stays with those who have it, and comes once there is room.
#[test]
fn a_full_device_loses_nothing() {
    let (space, root, a, at) = founded();
    let folder = a.with(|s| s.new_stream(&space, &Parent::Stream(root.clone()))).unwrap();
    let b = invited(&a, at, &space, "b", ALL);
    let room = |kib: u64| Room { records: Some(kib << 10), originals: None };
    let limits = Limits { wait: Duration::from_millis(300), room: room(120), ..limits() };
    let b = PeerNode::new(b, limits).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    let state = |node: &PeerNode| node.with(|s| s.peer_status(&space)).unwrap();
    until(&b, "the folder", || b.with(|s| s.streams(&space)).unwrap().iter().any(|known| known.stream == folder));
    assert!(!state(&b).room.records_left);

    let long = "x".repeat(20_000);
    for number in 0..6 {
        write(&a, &space, if number < 4 { &folder } else { &root }, &format!("{number}{long}"));
    }
    until(&b, "being full", || state(&b).room.records_left);
    let full = state(&b);
    assert!(full.room.records <= 120 << 10 && full.room.records > 40 << 10, "{:?}", full.room);
    // What is small still fits, whoever is let in is known, and what it writes itself goes out, however much.
    write(&a, &space, &root, "short");
    until(&b, "the short one", || titles(&b, &space, &root).contains(&"short".into()));
    invited(&a, at, &space, "c", ALL);
    until(&b, "the third device", || state(&b).devices.len() == 3);
    for number in 0..5 {
        write(&b, &space, &root, &format!("own {number}{long}"));
    }
    until(&a, "b's own", || titles(&a, &space, &root).iter().filter(|title| title.starts_with("own")).count() == 5);
    assert!(state(&b).room.records <= 120 << 10);
    // The folder is purged: that arrives although it is full, and makes room for the rest.
    a.with(|s| s.purge(&space, &folder)).unwrap();
    until(&b, "all of the space stream", || titles(&b, &space, &root).len() == 8);
    until(&b, "nothing left", || !state(&b).room.records_left);
    assert_eq!(state(&b).missing, 0);

    // Lowered, it removes nothing; raised, what was left comes.
    b.with(|s| s.set_room(room(1)));
    write(&a, &space, &root, &format!("late{long}"));
    until(&b, "being full again", || state(&b).room.records_left);
    assert_eq!(titles(&b, &space, &root).len(), 8);
    b.with(|s| s.set_room(Room { records: None, originals: None }));
    until(&b, "the late one", || titles(&b, &space, &root).len() == 9);
    assert_eq!((state(&b).missing, state(&b).room.records_left), (0, false));
}

/// The same of what was there before it came to read the stream, and across a restart.
#[test]
fn a_device_too_full_for_an_old_stream_reads_it_later() {
    let (space, root, a, at) = founded();
    let folder = a.with(|s| s.new_stream(&space, &Parent::Stream(root))).unwrap();
    for number in 0..5 {
        write(&a, &space, &folder, &format!("{number}{}", "x".repeat(20_000)));
    }
    let small = || Limits { room: Room { records: Some(120 << 10), originals: None }, ..limits() };
    let b = PeerNode::new(invited(&a, at, &space, "b", ALL), small()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    let state = |node: &PeerNode| node.with(|s| s.peer_status(&space)).unwrap();
    until(&b, "being full", || state(&b).room.records_left && !titles(&b, &space, &folder).is_empty());
    assert!(titles(&b, &space, &folder).len() < 5);
    b.stop();
    let store = b.with(|s| std::mem::replace(s.store_mut(), Store::in_memory().unwrap()));
    let again = Streams::open(Domain::KERNOID, "b".parse().unwrap(), store);
    let b = PeerNode::new(again, limits()).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    until(&b, "all five", || titles(&b, &space, &folder).len() == 5);
    assert_eq!(state(&b).missing, 0);
}

#[test]
fn originals_beyond_the_limit_are_left() {
    let (space, root, a, at) = founded();
    let folder = a.with(|s| s.new_stream(&space, &Parent::Stream(root))).unwrap();
    let limits = Limits { room: Room { records: None, originals: Some(3 << 20) }, ..limits() };
    let b = PeerNode::new(invited(&a, at, &space, "b", ALL), limits).unwrap();
    b.connect(&space, &at.to_string()).unwrap();
    until(&b, "the folder", || b.with(|s| s.streams(&space)).unwrap().iter().any(|known| known.stream == folder));
    let state = || b.with(|s| s.peer_status(&space)).unwrap().room;
    let missing = |parts: &[_]| b.with(|s| s.missing_originals(parts)).unwrap().len();
    let make = |byte: u8| a.with(|s| s.put_original(&space, &folder, &vec![byte; 2 << 20])).unwrap();
    let (one, two) = (make(1), make(2));
    b.want(&space, &folder, &one);
    until(&b, "the first", || missing(&one) == 0);
    b.want(&space, &folder, &two);
    until(&b, "being full", || state().originals_left);
    assert_eq!(missing(&two), 1);
    assert!((2 << 20..3 << 20).contains(&state().originals));
    // Its own do not count, and are never refused.
    b.with(|s| s.put_original(&space, &folder, &vec![3; 5 << 20])).unwrap();
    assert!(state().originals < 3 << 20);
    // The first is not needed any more: the second is fetched, without being asked for again.
    b.with(|s| s.discard_original(&one[0])).unwrap();
    until(&b, "the second", || missing(&two) == 0);
    assert!(!state().originals_left && state().originals > 0);
}

#[test]
fn a_stranger_learns_nothing_and_gets_nowhere() {
    let (space, root, a, at) = founded();
    write(&a, &space, &root, "ours");
    // Someone who does not speak TLS, and someone who says nothing.
    let mut socket = TcpStream::connect(at).unwrap();
    socket.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut answer = Vec::new();
    let _ = socket.read_to_end(&mut answer);
    assert!(answer.len() < 16, "a TLS alert at most");
    let mut silent = TcpStream::connect(at).unwrap();
    silent.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let began = Instant::now();
    assert_eq!(silent.read(&mut [0; 8]).unwrap_or(0), 0);
    assert!(began.elapsed() < Duration::from_secs(10), "closed after the time to prove oneself");
    // A device of another space: nobody it knows.
    let mut other = device("x");
    let theirs = other.found_among_peers(None, None).unwrap();
    let other = PeerNode::new(other, limits()).unwrap();
    other.connect(&theirs, &at.to_string()).unwrap();
    until(&other, "a refusal", || other.problems().values().any(|p| p.contains("no device of this space")));
    assert!(a.connected().is_empty() && other.connected().is_empty());
    // An invitation that is made up, one that is used, and one to another device's address.
    let good = a.with(|s| s.invite_among_peers(&space, &[at.to_string()], true, &[])).unwrap();
    let (place, rest) = good.split_once("#streams=").unwrap();
    let mut fields: Vec<&str> = rest.split('.').collect();
    fields[1] = "AAAAAAAAAAAAAAAAAAAAAA";
    let forged = format!("{place}#streams={}", fields.join("."));
    let mut liar = device("liar");
    liar.accept_among_peers(&forged, None, None).unwrap();
    assert!(matches!(join(&mut liar, &space, &limits()), Err(SyncError::Unreachable(_))));
    let (mut one, mut two) = (device("one"), device("two"));
    for new in [&mut one, &mut two] {
        new.accept_among_peers(&good, None, None).unwrap();
    }
    join(&mut one, &space, &limits()).unwrap();
    join(&mut one, &space, &limits()).unwrap();
    assert!(matches!(join(&mut two, &space, &limits()), Err(SyncError::State(_))));
}

#[test]
fn too_many_who_do_not_prove_themselves_are_turned_away() {
    let mut first = device("a");
    let space = first.found_among_peers(None, None).unwrap();
    let few = Limits { unproven: 2, ..limits() };
    let a = PeerNode::new(first, few).unwrap();
    let at = a.listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut open: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(at).unwrap()).collect();
    let last = open.last_mut().unwrap();
    last.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(last.read(&mut [0; 1]).unwrap_or(0), 0, "closed at once");
    // Once they are gone there is room again.
    drop(open);
    std::thread::sleep(Duration::from_millis(300));
    invited(&a, at, &space, "b", &[]);
}
