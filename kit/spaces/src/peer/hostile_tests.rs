// SPDX-License-Identifier: MIT
//! Peers that do not keep to the protocol: a device that was removed and still knows the space (KPR 0012, 22), and a
//! member that answers with something else than it was asked for.

use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kernoid_base::{Bytes, Sha256Hash, SpaceId};
use kernoid_blob::{Blobs, MemoryBlobs};
use kernoid_crypt::Domain;
use kernoid_crypt::stream::{ChannelProof, PeerRole};

use super::channel::{Channel, Tls};
use super::link::{Answer, Ask, Hello, Purpose, Welcome};
use super::{Limits, PeerNode, join};
use crate::store::Store;
use crate::store::streams::Parent;
use crate::streams::Streams;

fn device(name: &str, blobs: &Arc<MemoryBlobs>) -> Streams {
    Streams::open(Domain::KERNOID, name.parse().unwrap(), Store::in_memory().unwrap()).with_blobs(blobs.clone())
}

fn limits() -> Limits {
    Limits { retry: (Duration::from_millis(50), Duration::from_secs(1)), ..Limits::default() }
}

/// A node with a space, and another device of it: a member, or one that was removed.
fn two(removed: bool) -> (PeerNode, String, SpaceId, Streams, Arc<MemoryBlobs>) {
    let blobs = Arc::new(MemoryBlobs::default());
    let mut a = device("a", &blobs);
    let space = a.found_among_peers(None, None).unwrap();
    let a = PeerNode::new(a, limits()).unwrap();
    let at = a.listen("127.0.0.1:0".parse().unwrap()).unwrap().to_string();
    let invitation = a.with(|s| s.invite_among_peers(&space, std::slice::from_ref(&at), true, &[])).unwrap();
    let mut b = device("b", &Arc::default());
    b.accept_among_peers(&invitation, None, None).unwrap();
    join(&mut b, &space, &limits()).unwrap();
    if removed {
        a.with(|s| s.remove_device(&space, &b.device_id(&space).unwrap())).unwrap();
    }
    (a, at, space, b, blobs)
}

fn proof(streams: &Streams, space: &SpaceId) -> ChannelProof {
    streams.peer_spaces().unwrap().into_iter().find(|(of, _)| of == space).unwrap().1
}

fn hello(streams: &Streams, space: &SpaceId, role: PeerRole, exporter: &[u8; 32]) -> Hello {
    let keys = streams.peer_keys(space).unwrap();
    Hello {
        device: keys.verifying().id(),
        signature: Bytes(proof(streams, space).sign(space, role, exporter, &keys)),
        purpose: Some(Purpose::News),
        asks: true,
    }
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(30), "not in time: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waits at an address `node` reaches and answers the first connection as `streams`' device, up to its [`Hello`].
fn waylay(node: &PeerNode, space: &SpaceId, streams: &Streams, first: &Welcome) -> Channel {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    node.connect(space, &listener.local_addr().unwrap().to_string()).unwrap();
    let tls = Tls::new().unwrap();
    loop {
        let (socket, _) = listener.accept().unwrap();
        let mut channel = Channel::accept(&tls, socket, &limits()).unwrap();
        let _: [u8; 32] = channel.read_raw().unwrap();
        let exporter = channel.exporter;
        channel.write_raw(&proof(streams, space).tag(PeerRole::Listen, &exporter)).unwrap();
        let (theirs, _): (Hello, _) = channel.receive().unwrap();
        // Only the connection on which it asks for originals is of use to someone who answers.
        if *first == Welcome::Known && !(theirs.asks && theirs.purpose == Some(Purpose::Originals)) {
            continue;
        }
        channel.send(first, &[]).unwrap();
        channel.send(&hello(streams, space, PeerRole::Listen, &exporter), &[]).unwrap();
        return channel;
    }
}

#[test]
fn a_removed_device_that_is_dialled_gets_no_roster() {
    let (a, _, space, gone, _) = two(true);
    let mut channel = waylay(&a, &space, &gone, &Welcome::Unknown);
    channel.expect_roster(&limits());
    assert!(channel.receive::<serde_json::Value>().is_err(), "nothing more is said to it");
}

#[test]
fn nobody_passes_for_the_device_it_dials() {
    let (a, at, space, gone, _) = two(true);
    let mut channel = Channel::dial(&Tls::new().unwrap(), &at, &limits(), drop).unwrap();
    let exporter = channel.exporter;
    channel.write_raw(&proof(&gone, &space).tag(PeerRole::Dial, &exporter)).unwrap();
    let _: [u8; 32] = channel.read_raw().unwrap();
    let mut said = hello(&gone, &space, PeerRole::Dial, &exporter);
    said.device = a.with(|s| s.device_id(&space)).unwrap();
    channel.send(&said, &[]).unwrap();
    let (welcome, _): (Welcome, _) = channel.receive().unwrap();
    assert_eq!(welcome, Welcome::Removed);
    assert!(channel.receive::<serde_json::Value>().is_err(), "neither its proof nor the roster");
}

#[test]
fn an_answer_with_another_original_changes_nothing() {
    let (a, _, space, b, blobs) = two(false);
    let root = a.with(|s| s.space_stream(&space)).unwrap();
    let (stream, ours) = a.with(|s| {
        let stream = s.new_stream(&space, &Parent::Stream(root)).unwrap();
        let ours = s.put_original(&space, &stream, b"the only copy").unwrap();
        (stream, ours)
    });
    // A member that has that original sends it for another one that is asked for.
    let sealed = blobs.get(&ours[0]).unwrap().unwrap();
    let other = Sha256Hash::of(b"another one");
    a.want(&space, &stream, &[other]);
    let mut channel = waylay(&a, &space, &b, &Welcome::Known);
    let (_, _): (Welcome, _) = channel.receive().unwrap();
    channel.proven(&limits());
    let (ask, _): (Ask, _) = channel.receive().unwrap();
    assert!(matches!(ask, Ask::Original { part, from: 0, .. } if part == other));
    channel.send(&Answer::Original { size: Some(sealed.len() as u64) }, &sealed).unwrap();
    assert!(channel.receive::<serde_json::Value>().is_err(), "and is not asked again on this connection");
    assert_eq!(a.with(|s| s.original(&space, &stream, &ours)).unwrap(), b"the only copy");
    // Bytes that are nobody's are not kept either.
    let before = blobs.list().unwrap();
    let kept = a.with(|s| s.keep_original(&space, &stream, &other, 4, &mut &b"junk"[..]));
    assert!(kept.is_err());
    assert!(a.with(|s| s.keep_original(&space, &stream, &other, 3, &mut &b"another one"[..])).is_err());
    assert_eq!(blobs.list().unwrap(), before);
    until("the reason", || !a.problems().is_empty());
}

#[test]
fn one_address_does_not_take_every_place() {
    let blobs = Arc::new(MemoryBlobs::default());
    let mut a = device("a", &blobs);
    a.found_among_peers(None, None).unwrap();
    let a = PeerNode::new(a, Limits { unproven_per_address: 2, ..limits() }).unwrap();
    let at = a.listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut silent: Vec<_> = (0..3).map(|_| std::net::TcpStream::connect(at).unwrap()).collect();
    let last = silent.last_mut().unwrap();
    last.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(std::io::Read::read(last, &mut [0; 1]).unwrap_or(0), 0, "the third is closed at once");
}
