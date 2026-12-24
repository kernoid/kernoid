// SPDX-License-Identifier: MIT
//! What happens on a connection: who is there, then one side asking and the other answering (KPR 0012, 20).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kernoid_base::{Bytes, Sha256Hash, SpaceId, from_root};
use kernoid_crypt::stream::{ChannelProof, DeviceKeyId, PeerRole, RosterRecord, StreamId};
use serde::{Deserialize, Serialize};

use super::channel::{Channel, Tls, join, part};
use super::{Held, Limits, Shared, Want, held};
use crate::SyncError;
use crate::streams::exchange::{Cursor, Offer, Portion, Pulled, Standing};

/// How long a second connection for the same purpose waits before it looks again.
const BUSY: Duration = Duration::from_secs(60);
/// How long until someone who did not have a part of an original is asked again.
const LACKING: Duration = Duration::from_secs(30);
/// How long until an original there was no room for is looked at again: nobody else is asked for that.
const NO_ROOM: Duration = Duration::from_secs(5);
/// How many streams are offered at once, and how many unknown ones are remembered on a connection.
const OFFERS: usize = 4096;
const PENDING: usize = 100_000;

/// What a connection is for: records, or the bytes of originals – which do not hold up the former.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Purpose {
    News,
    Originals,
}

/// What this device does on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Side {
    Asks,
    Answers,
}

/// Who is there.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Hello {
    pub(super) device: DeviceKeyId,
    pub(super) signature: Bytes,
    /// Of the dialler: what the connection is for, and whether it asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) purpose: Option<Purpose>,
    #[serde(default)]
    pub(super) asks: bool,
}

/// What a side says to the other's [`Hello`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Welcome {
    Known,
    /// Not a device of the roster held here: the roster, please.
    Unknown,
    Removed,
    /// There is a connection for this already.
    Busy,
}

/// Lengths of the parts of a message's bytes.
#[derive(Debug, Serialize, Deserialize)]
struct Parts {
    parts: Vec<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "join", rename_all = "snake_case")]
enum Joined {
    Added { parts: Vec<u32> },
    Refused { reason: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub(super) enum Ask {
    Open {
        offers: Vec<Offer>,
    },
    Pull {
        #[serde(default)]
        cursor: Option<Cursor>,
    },
    Backfill {
        streams: Vec<StreamId>,
        after: i64,
        until: i64,
    },
    Original {
        offer: Offer,
        part: Sha256Hash,
        from: u64,
    },
    /// A record of the roster for the keeper: the message's bytes.
    Amend,
    Ping,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub(super) enum Answer {
    Opened {
        streams: Vec<StreamId>,
    },
    Pulled {
        #[serde(default)]
        reset: bool,
        cursor: Cursor,
        roster: Vec<u32>,
        records: Vec<u32>,
        #[serde(default)]
        more: bool,
        /// Streams offered before that this device knows now: what is up to the cursor is to be asked for.
        #[serde(default)]
        opened: Vec<StreamId>,
    },
    Backfilled {
        records: Vec<u32>,
        done: usize,
        after: i64,
    },
    /// The length of the part, if it is here.
    Original {
        size: Option<u64>,
    },
    Done,
    Removed,
}

fn failed(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn unexpected() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "an answer to something else")
}

fn removed() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "one of the devices was removed from the space")
}

/// A socket the node knows of, until this is dropped.
struct Open<'a> {
    shared: &'a Shared,
    number: u64,
}

impl<'a> Open<'a> {
    fn new(shared: &'a Shared, socket: TcpStream, from: Option<IpAddr>) -> Self {
        let number = shared.number();
        held(&shared.ledger).sockets.insert(number, (socket, from, false));
        let open = Open { shared, number };
        if shared.stopping() {
            open.shut();
        }
        open
    }

    fn shut(&self) {
        if let Some((socket, ..)) = held(&self.shared.ledger).sockets.get(&self.number) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    fn proven(&self) {
        if let Some((_, _, proven)) = held(&self.shared.ledger).sockets.get_mut(&self.number) {
            *proven = true;
        }
    }

    /// Registers the connection for its purpose. One the same device made before gives way – it knows that it has none
    /// –; if this device made one, the new one is not needed.
    fn register(&self, key: &Key, dialled: bool) -> bool {
        let mut ledger = held(&self.shared.ledger);
        let Some(socket) = ledger.sockets.get(&self.number).and_then(|(socket, ..)| socket.try_clone().ok()) else {
            return false;
        };
        let Ok(address) = socket.peer_addr() else { return false };
        if let Some(before) = ledger.links.get(key) {
            if before.dialled != dialled || dialled {
                return false;
            }
            let _ = before.socket.shutdown(Shutdown::Both);
        }
        ledger.links.insert(key.clone(), Held { number: self.number, dialled, address, socket });
        true
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        let mut ledger = held(&self.shared.ledger);
        ledger.sockets.remove(&self.number);
        ledger.links.retain(|_, link| link.number != self.number);
    }
}

pub(super) type Key = (SpaceId, DeviceKeyId, Purpose, Side);

// Reaching others

/// Dials an address for one purpose, and again when the connection ends, until the node stops.
pub(super) fn keep_dialling(shared: &Arc<Shared>, space: &SpaceId, address: &str, purpose: Purpose, side: Side) {
    let (least, most) = shared.limits.retry;
    let mut delay = least;
    let mut known: Option<DeviceKeyId> = None;
    while !shared.stopping() {
        // The device there may have dialled this one meanwhile.
        let there = known
            .is_some_and(|device| held(&shared.ledger).links.contains_key(&(space.clone(), device, purpose, side)));
        if there {
            shared.sleep(most.min(BUSY));
            continue;
        }
        let began = Instant::now();
        match dial(shared, space, address, purpose, side, &mut known) {
            Ok(Welcome::Busy) => {
                shared.problem(address, None);
                shared.sleep(most.min(BUSY));
                continue;
            }
            Ok(_) => {}
            Err(error) => {
                if !shared.stopping() {
                    shared.problem(address, Some(error.to_string()));
                }
            }
        }
        if began.elapsed() > most {
            delay = least;
        }
        let share: [u8; 1] = kernoid_base::random();
        shared.sleep(delay + delay.mul_f64(f64::from(share[0]) / 1024.0));
        delay = (delay * 2).min(most);
    }
}

fn dial(
    shared: &Shared,
    space: &SpaceId,
    address: &str,
    purpose: Purpose,
    side: Side,
    known: &mut Option<DeviceKeyId>,
) -> io::Result<Welcome> {
    let proof = held(&shared.streams)
        .peer_spaces()
        .map_err(failed)?
        .into_iter()
        .find(|(of, _)| of == space)
        .map(|(_, proof)| proof)
        .ok_or_else(|| failed("the space is not here, or not among peers"))?;
    let mut open = None;
    let mut channel =
        Channel::dial(&shared.tls, address, &shared.limits, |socket| open = Some(Open::new(shared, socket, None)))?;
    let open = open.ok_or_else(|| failed("no connection"))?;
    let exporter = channel.exporter;
    channel.write_raw(&proof.tag(PeerRole::Dial, &exporter))?;
    let tag: [u8; 32] = channel.read_raw().map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof { failed("no device of this space there") } else { e }
    })?;
    if !proof.verify(PeerRole::Listen, &exporter, &tag) {
        return Err(failed("no device of this space there"));
    }
    let keys = held(&shared.streams).peer_keys(space).map_err(failed)?;
    let me = keys.verifying().id();
    let hello = Hello {
        device: me,
        signature: Bytes(proof.sign(space, PeerRole::Dial, &exporter, &keys)),
        purpose: Some(purpose),
        asks: side == Side::Asks,
    };
    channel.send(&hello, &[])?;
    let (mut welcome, _): (Welcome, _) = channel.receive()?;
    if welcome == Welcome::Unknown {
        // Whoever is there knows the space, but that may be a device removed since: the roster is only for a member.
        let (theirs, _): (Hello, _) = channel.receive()?;
        if !signed_by_member(shared, space, &proof, PeerRole::Listen, &exporter, &theirs)? {
            return Err(failed("the device there does not know this one, nor this one it"));
        }
        send_roster(shared, &mut channel, space)?;
        (welcome, _) = channel.receive()?;
    }
    match welcome {
        Welcome::Known => {}
        Welcome::Busy => return Ok(Welcome::Busy),
        Welcome::Removed => return Err(removed()),
        Welcome::Unknown => return Err(failed("the device there does not know this one")),
    }
    let (theirs, _): (Hello, _) = channel.receive()?;
    if theirs.device == me {
        return Err(failed("this is the address of this device"));
    }
    if !is_there(shared, &mut channel, space, &proof, PeerRole::Listen, &theirs, None)? {
        return Err(removed());
    }
    *known = Some(theirs.device);
    let key: Key = (space.clone(), theirs.device, purpose, side);
    if !open.register(&key, true) {
        channel.send(&Welcome::Busy, &[])?;
        return Ok(Welcome::Busy);
    }
    channel.send(&Welcome::Known, &[])?;
    channel.proven(&shared.limits);
    open.proven();
    shared.problem(address, None);
    run(shared, &mut channel, &key).map(|()| Welcome::Known)
}

fn send_roster(shared: &Shared, channel: &mut Channel, space: &SpaceId) -> io::Result<()> {
    let records = held(&shared.streams).whole_roster(space).map_err(failed)?;
    let (parts, bytes) = join(&records);
    channel.send(&Parts { parts }, &bytes)
}

/// Whether a [`Hello`] is signed by a member of the space, as this device knows it now.
fn signed_by_member(
    shared: &Shared,
    space: &SpaceId,
    proof: &ChannelProof,
    role: PeerRole,
    exporter: &[u8; 32],
    hello: &Hello,
) -> io::Result<bool> {
    let member = held(&shared.streams).member(space, &hello.device).map_err(failed)?;
    Ok(member.is_some_and(|device| proof.signed_by(space, role, exporter, &device, &hello.signature.0)))
}

/// Whether the other side is the member it says – asking for its roster if it is not known here. One that was dialled
/// is given a roster only by a member: `me`, sent with the question.
fn is_there(
    shared: &Shared,
    channel: &mut Channel,
    space: &SpaceId,
    proof: &ChannelProof,
    role: PeerRole,
    hello: &Hello,
    me: Option<&Hello>,
) -> io::Result<bool> {
    let standing = || held(&shared.streams).standing(space, &hello.device).map_err(failed);
    let mut found = standing()?;
    if found == Standing::Unknown {
        channel.send(&Welcome::Unknown, &[])?;
        if let Some(me) = me {
            channel.send(me, &[])?;
        }
        channel.expect_roster(&shared.limits);
        let (Parts { parts }, bytes) = channel.receive()?;
        let records = part(&parts, &bytes)?;
        let report = shared
            .with(|streams| {
                let report = streams.absorb_canonical(space, records, Vec::new())?;
                streams.settle(space)?;
                Ok::<_, SyncError>(report)
            })
            .map_err(failed)?;
        if report.is_news() {
            shared.news();
        }
        found = standing()?;
    }
    if signed_by_member(shared, space, proof, role, &channel.exporter, hello)? {
        return Ok(true);
    }
    let said = if found == Standing::Unknown { Welcome::Unknown } else { Welcome::Removed };
    channel.send(&said, &[])?;
    Ok(false)
}

// Being reached

pub(super) fn listen(shared: &Arc<Shared>, listener: &TcpListener) {
    let mut threads = Vec::new();
    while !shared.stopping() {
        let Ok((socket, from)) = listener.accept() else {
            // Too many files open, for example: not at once again.
            shared.sleep(Duration::from_millis(200));
            continue;
        };
        if shared.stopping() {
            break;
        }
        threads.retain(|thread: &std::thread::JoinHandle<()>| !thread.is_finished());
        let limits = &shared.limits;
        let from = from.ip();
        let room = {
            let ledger = held(&shared.ledger);
            let reached = || ledger.sockets.values().filter_map(|(_, from, proven)| from.map(|from| (from, *proven)));
            ledger.sockets.len() < limits.connections
                && reached().filter(|(other, _)| *other == from).count() < limits.per_address
                && reached().filter(|(_, proven)| !proven).count() < limits.unproven
                && reached().filter(|(other, proven)| *other == from && !proven).count() < limits.unproven_per_address
        };
        let Some(clone) = socket.try_clone().ok().filter(|_| room) else { continue };
        let theirs = shared.clone();
        let number = {
            let number = shared.number();
            held(&shared.ledger).sockets.insert(number, (clone, Some(from), false));
            number
        };
        let thread = std::thread::Builder::new().name("peer-reached".into()).spawn(move || {
            let open = Open { shared: &theirs, number };
            // Whoever does not belong here is told nothing.
            let _ = reached(&theirs, socket, &open);
        });
        match thread {
            Ok(thread) => threads.push(thread),
            Err(_) => drop(Open { shared, number }),
        }
    }
    for thread in threads {
        let _ = thread.join();
    }
}

fn reached(shared: &Shared, socket: TcpStream, open: &Open<'_>) -> io::Result<()> {
    let mut channel = Channel::accept(&shared.tls, socket, &shared.limits)?;
    let exporter = channel.exporter;
    let tag: [u8; 32] = channel.read_raw()?;
    let spaces = held(&shared.streams).peer_spaces().map_err(failed)?;
    let Some((space, proof)) = spaces.iter().find(|(_, proof)| proof.verify(PeerRole::Dial, &exporter, &tag)).cloned()
    else {
        return invited(shared, &mut channel, spaces.into_iter().map(|(space, _)| space), &tag);
    };
    channel.write_raw(&proof.tag(PeerRole::Listen, &exporter))?;
    let (hello, _): (Hello, _) = channel.receive()?;
    let purpose = hello.purpose.ok_or_else(unexpected)?;
    let keys = held(&shared.streams).peer_keys(&space).map_err(failed)?;
    let me = keys.verifying().id();
    let signature = Bytes(proof.sign(&space, PeerRole::Listen, &exporter, &keys));
    let mine = Hello { device: me, signature, purpose: None, asks: false };
    // Also of one that says it is this very device: it may have dialled itself, or only have heard of it.
    if !is_there(shared, &mut channel, &space, &proof, PeerRole::Dial, &hello, Some(&mine))? {
        return Err(removed());
    }
    let key: Key = (space.clone(), hello.device, purpose, if hello.asks { Side::Answers } else { Side::Asks });
    if hello.device != me && !open.register(&key, false) {
        return channel.send(&Welcome::Busy, &[]);
    }
    channel.send(&Welcome::Known, &[])?;
    channel.send(&mine, &[])?;
    if hello.device == me {
        return Ok(());
    }
    let (mut welcome, _): (Welcome, _) = channel.receive()?;
    if welcome == Welcome::Unknown {
        send_roster(shared, &mut channel, &space)?;
        (welcome, _) = channel.receive()?;
    }
    if welcome != Welcome::Known {
        return Ok(());
    }
    channel.proven(&shared.limits);
    open.proven();
    run(shared, &mut channel, &key)
}

/// Someone with an invitation, perhaps.
fn invited(
    shared: &Shared,
    channel: &mut Channel,
    spaces: impl Iterator<Item = SpaceId>,
    tag: &[u8; 32],
) -> io::Result<()> {
    let exporter = channel.exporter;
    for space in spaces {
        let secrets = held(&shared.streams).invitations_among_peers(&space).map_err(failed)?;
        for secret in secrets {
            let proof = held(&shared.streams).invitation_proof(&secret);
            if !proof.verify(PeerRole::Dial, &exporter, tag) {
                continue;
            }
            channel.write_raw(&proof.tag(PeerRole::Listen, &exporter))?;
            let (_, request): (serde_json::Value, _) = channel.receive()?;
            let answer = shared.with(|streams| {
                streams.admit_peer(&space, &secret, &request)?;
                streams.whole_roster(&space)
            });
            return match answer {
                Ok(records) => {
                    shared.news();
                    let (parts, bytes) = join(&records);
                    channel.send(&Joined::Added { parts }, &bytes)
                }
                Err(error) => channel.send(&Joined::Refused { reason: error.to_string() }, &[]),
            };
        }
    }
    Err(failed("a stranger"))
}

/// Brings a request to join to the keeper: the roster with this device in it, or why not.
pub(super) fn ask_to_join(
    tls: &Tls,
    address: &str,
    proof: &ChannelProof,
    request: &[u8],
    limits: &Limits,
) -> io::Result<Result<Vec<RosterRecord>, String>> {
    let mut channel = Channel::dial(tls, address, limits, drop)?;
    let exporter = channel.exporter;
    channel.write_raw(&proof.tag(PeerRole::Dial, &exporter))?;
    let nobody = "nobody there knows this invitation: it is over, or the address is another device's";
    let tag: [u8; 32] =
        channel.read_raw().map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { failed(nobody) } else { e })?;
    if !proof.verify(PeerRole::Listen, &exporter, &tag) {
        return Err(failed(nobody));
    }
    channel.send(&serde_json::json!({}), request)?;
    channel.expect_roster(limits);
    let (joined, bytes): (Joined, _) = channel.receive()?;
    channel.close();
    Ok(match joined {
        Joined::Refused { reason } => Err(reason),
        Joined::Added { parts } => Ok(part(&parts, &bytes)?
            .iter()
            .map(|record| from_root(record).map_err(failed))
            .collect::<io::Result<_>>()?),
    })
}

// Asking and answering

fn run(shared: &Shared, channel: &mut Channel, key: &Key) -> io::Result<()> {
    let (space, peer, purpose, side) = key;
    match (side, purpose) {
        (Side::Answers, _) => answer(shared, channel, space, peer),
        (Side::Asks, Purpose::News) => ask_for_news(shared, channel, space, peer),
        (Side::Asks, Purpose::Originals) => ask_for_originals(shared, channel, space, peer),
    }
}

fn portion(limits: &Limits) -> Portion {
    Portion { records: limits.records, bytes: limits.record_bytes }
}

fn lengths(parts: &[Vec<u8>]) -> Vec<u32> {
    parts.iter().map(|part| part.len() as u32).collect()
}

fn answer(shared: &Shared, channel: &mut Channel, space: &SpaceId, peer: &DeviceKeyId) -> io::Result<()> {
    let mut opened: BTreeSet<StreamId> = BTreeSet::new();
    let mut pending: BTreeMap<StreamId, Offer> = BTreeMap::new();
    let exporter = channel.exporter;
    loop {
        let (ask, bytes): (Ask, _) = channel.receive()?;
        if held(&shared.streams).standing(space, peer).map_err(failed)? != Standing::Member {
            return channel.send(&Answer::Removed, &[]);
        }
        match ask {
            Ask::Open { offers } => {
                let streams = held(&shared.streams).accept(space, &offers, &exporter).map_err(failed)?;
                opened.extend(streams.iter().cloned());
                for offer in offers {
                    if !opened.contains(&offer.stream) && pending.len() < PENDING {
                        pending.insert(offer.stream.clone(), offer);
                    }
                }
                channel.send(&Answer::Opened { streams }, &[])?;
            }
            Ask::Pull { cursor } => {
                let (pulled, opened) = pull(shared, space, peer, cursor, &mut opened, &mut pending, &exporter)?;
                let mut bytes = pulled.roster.concat();
                bytes.extend(pulled.records.iter().flatten());
                let answer = Answer::Pulled {
                    reset: pulled.reset,
                    cursor: pulled.cursor,
                    roster: lengths(&pulled.roster),
                    records: lengths(&pulled.records),
                    more: pulled.more,
                    opened,
                };
                channel.send(&answer, &bytes)?;
            }
            Ask::Backfill { streams, after, until } => {
                if streams.iter().any(|stream| !opened.contains(stream)) {
                    return Err(failed("records of a stream that was not opened"));
                }
                let filled = held(&shared.streams)
                    .backfill(space, &streams, after, until, portion(&shared.limits))
                    .map_err(failed)?;
                let (records, bytes) = join(&filled.records);
                channel.send(&Answer::Backfilled { records, done: filled.done, after: filled.after }, &bytes)?;
            }
            Ask::Original { offer, part, from } => {
                let found = {
                    let streams = held(&shared.streams);
                    let proven =
                        !streams.accept(space, std::slice::from_ref(&offer), &exporter).map_err(failed)?.is_empty();
                    let range = from..from.saturating_add(shared.limits.range);
                    if proven {
                        streams.part_of_original(space, &offer.stream, &part, range).map_err(failed)?
                    } else {
                        None
                    }
                };
                match found {
                    Some((size, bytes)) => channel.send(&Answer::Original { size: Some(size) }, &bytes)?,
                    None => channel.send(&Answer::Original { size: None }, &[])?,
                }
            }
            Ask::Amend => {
                if let Ok(record) = from_root::<RosterRecord>(&bytes)
                    && shared.with(|streams| streams.amend(space, peer, record)).is_ok()
                {
                    shared.news();
                }
                channel.send(&Answer::Done, &[])?;
            }
            Ask::Ping => channel.send(&Answer::Done, &[])?,
        }
    }
}

/// What is new, waiting for it a while if there is nothing; and the streams offered before that this device has come
/// to know.
fn pull(
    shared: &Shared,
    space: &SpaceId,
    peer: &DeviceKeyId,
    mut cursor: Option<Cursor>,
    opened: &mut BTreeSet<StreamId>,
    pending: &mut BTreeMap<StreamId, Offer>,
    exporter: &[u8; 32],
) -> io::Result<(Pulled, Vec<StreamId>)> {
    let until = Instant::now() + shared.limits.wait;
    let mut streams = held(&shared.streams);
    let mut reset = false;
    loop {
        let mut pulled = streams.pull(space, cursor.as_ref(), opened, portion(&shared.limits)).map_err(failed)?;
        reset |= pulled.reset;
        pulled.reset = reset;
        // Only streams this device has are looked up: a stream comes to be known with a record.
        let known: Vec<Offer> = pending
            .values()
            .filter(|offer| streams.store().has_stream(space, &offer.stream).unwrap_or(false))
            .cloned()
            .collect();
        for offer in &known {
            pending.remove(&offer.stream);
        }
        let new = streams.accept(space, &known, exporter).map_err(failed)?;
        opened.extend(new.iter().cloned());
        let nothing = pulled.roster.is_empty() && pulled.records.is_empty() && new.is_empty() && !pulled.more;
        let left = until.saturating_duration_since(Instant::now());
        let over = left.is_zero() || shared.stopping();
        if streams.standing(space, peer).map_err(failed)? != Standing::Member {
            // Removed just now: it is handed the record that says so, and nothing else any more.
            return Ok((Pulled { records: Vec::new(), more: false, ..pulled }, Vec::new()));
        }
        if !nothing || over {
            return Ok((pulled, new));
        }
        cursor = Some(pulled.cursor);
        streams = shared.changed.wait_timeout(streams, left).unwrap_or_else(|e| e.into_inner()).0;
    }
}

fn request(channel: &mut Channel, ask: &Ask, bytes: &[u8]) -> io::Result<(Answer, Vec<u8>)> {
    channel.send(ask, bytes)?;
    match channel.receive()? {
        (Answer::Removed, _) => Err(removed()),
        answer => Ok(answer),
    }
}

fn ask_for_news(shared: &Shared, channel: &mut Channel, space: &SpaceId, peer: &DeviceKeyId) -> io::Result<()> {
    let exporter = channel.exporter;
    let mut offered: BTreeSet<StreamId> = BTreeSet::new();
    let mut opened: BTreeSet<StreamId> = BTreeSet::new();
    // Records are left there for want of room: the size of the smallest, the place read on from meanwhile, so that what
    // makes room and the roster still come, and the streams of which some are left from before the place kept.
    let mut left: Option<u64> = None;
    let mut beyond: Option<Cursor> = None;
    let mut waiting: BTreeSet<StreamId> = BTreeSet::new();
    let news = |report: &crate::streams::PeerReport| {
        if report.is_news() {
            shared.news();
        }
    };
    loop {
        if held(&shared.streams).standing(space, peer).map_err(failed)? != Standing::Member {
            return Err(removed());
        }
        // The streams this device has come to read.
        loop {
            let offers = held(&shared.streams).offers(space, &offered, &exporter, OFFERS).map_err(failed)?;
            if offers.is_empty() {
                break;
            }
            let names: BTreeSet<StreamId> = offers.iter().map(|offer| offer.stream.clone()).collect();
            let (Answer::Opened { streams }, _) = request(channel, &Ask::Open { offers }, &[])? else {
                return Err(unexpected());
            };
            opened.extend(streams.into_iter().filter(|stream| names.contains(stream)));
            offered.extend(names);
        }
        // What they hold already.
        let (cursor, mut missing) = {
            let streams = held(&shared.streams);
            if let Some(size) = left
                && streams.has_room_again(space, size).map_err(failed)?
            {
                (left, beyond) = (None, None);
                waiting.clear();
            }
            let all: Vec<StreamId> = opened.difference(&waiting).cloned().collect();
            let cursor = streams.cursor(space, peer).map_err(failed)?;
            (cursor, streams.to_backfill(space, peer, &all).map_err(failed)?)
        };
        // What is read here may name further streams – a directory in a directory –, to be offered before the wait below.
        let (mut after, again) = (0, cursor.is_some() && !missing.is_empty());
        let mut set_back = false;
        while let (false, Some(place)) = (missing.is_empty() || set_back, &cursor) {
            let streams: Vec<StreamId> = missing.iter().take(OFFERS).cloned().collect();
            let asked = streams.len();
            let ask = Ask::Backfill { streams, after, until: place.at };
            let (Answer::Backfilled { records, done, after: next }, bytes) = request(channel, &ask, &[])? else {
                return Err(unexpected());
            };
            // It has to come to an end.
            if done > asked || (done == 0 && next <= after) {
                return Err(unexpected());
            }
            let read: Vec<StreamId> = missing.drain(..done).collect();
            after = next;
            let records = part(&records, &bytes)?;
            let done: Vec<StreamId> = read.iter().filter(|stream| !waiting.contains(stream)).cloned().collect();
            let report = shared
                .with(|streams| streams.take_backfilled(space, peer, cursor.as_ref(), &done, records))
                .map_err(failed)?;
            news(&report);
            if report.left.is_some() {
                // Which of them, is not told; the one it stopped in, too.
                waiting.extend(read.into_iter().chain(missing.first().filter(|_| after > 0).cloned()));
                if left.is_none() {
                    shared.news();
                }
                left = left.into_iter().chain(report.left).min();
            }
            set_back = report.again;
        }
        if again {
            continue;
        }
        let ask = Ask::Pull { cursor: beyond.clone().or_else(|| cursor.clone()) };
        let (Answer::Pulled { reset, cursor: next, roster, records, more, opened: known }, bytes) =
            request(channel, &ask, &[])?
        else {
            return Err(unexpected());
        };
        let mut of_roster = part_all(&roster, &records, &bytes)?;
        let records = of_roster.split_off(roster.len());
        let pulled = Pulled { reset, cursor: next.clone(), roster: of_roster, records, more };
        let all: Vec<StreamId> = opened.iter().cloned().collect();
        let report = shared
            .with(|streams| {
                let report = streams.take_pulled(space, peer, cursor.as_ref(), beyond.is_some(), &all, pulled)?;
                if !more {
                    streams.settle(space)?;
                }
                Ok::<_, SyncError>(report)
            })
            .map_err(failed)?;
        news(&report);
        if report.left.is_some() && left.is_none() {
            shared.news();
        }
        left = left.into_iter().chain(report.left).min();
        beyond = (left.is_some() && !report.again).then_some(next);
        opened.extend(known.into_iter().filter(|stream| offered.contains(stream)));
        if !more {
            let record = held(&shared.streams).amendment(space, peer).map_err(failed)?;
            if let Some(record) = record {
                request(channel, &Ask::Amend, &record)?;
            }
        }
    }
}

fn part_all(first: &[u32], second: &[u32], bytes: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    part(&[first, second].concat(), bytes)
}

/// What has arrived of a part: in a file, or in memory without a folder for it.
enum Partial {
    Kept(PathBuf, File),
    Loose(Vec<u8>),
}

impl Partial {
    fn open(shared: &Shared, want: &Want) -> io::Result<(Self, u64)> {
        let Some(folder) = &shared.partials else { return Ok((Partial::Loose(Vec::new()), 0)) };
        let path = folder.join(format!("{}.part", want.part.hex()));
        let mut file = OpenOptions::new().read(true).append(true).create(true).open(&path)?;
        let length = file.seek(SeekFrom::End(0))?;
        Ok((Partial::Kept(path, file), length))
    }

    fn add(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Partial::Kept(_, file) => file.write_all(bytes),
            Partial::Loose(kept) => {
                kept.extend_from_slice(bytes);
                Ok(())
            }
        }
    }

    /// Hands over what is there; nothing of it is left here afterwards.
    fn finish(self, keep: impl FnOnce(&mut dyn Read) -> Result<(), SyncError>) -> io::Result<()> {
        match self {
            Partial::Kept(path, mut file) => {
                file.seek(SeekFrom::Start(0))?;
                let result = keep(&mut file).map_err(failed);
                drop(file);
                std::fs::remove_file(path)?;
                result
            }
            Partial::Loose(kept) => keep(&mut kept.as_slice()).map_err(failed),
        }
    }
}

fn ask_for_originals(shared: &Shared, channel: &mut Channel, space: &SpaceId, peer: &DeviceKeyId) -> io::Result<()> {
    let mut lacking: BTreeMap<Want, Instant> = BTreeMap::new();
    let mut spoke = Instant::now();
    loop {
        if shared.stopping() {
            return Ok(());
        }
        lacking.retain(|_, until| *until > Instant::now());
        let want = {
            let mut ledger = held(&shared.ledger);
            let index = ledger.wants.iter().position(|want| want.space == *space && !lacking.contains_key(want));
            match index.and_then(|index| ledger.wants.remove(index)) {
                Some(want) => Some(want),
                None => {
                    let left = shared.limits.wait.saturating_sub(spoke.elapsed()).min(Duration::from_secs(5));
                    drop(shared.wanted.wait_timeout(ledger, left).unwrap_or_else(|e| e.into_inner()));
                    None
                }
            }
        };
        let Some(want) = want else {
            // Whoever is no longer a member is not asked any more.
            if held(&shared.streams).standing(space, peer).map_err(failed)? != Standing::Member {
                return Err(removed());
            }
            if spoke.elapsed() >= shared.limits.wait {
                request(channel, &Ask::Ping, &[])?;
                spoke = Instant::now();
            }
            continue;
        };
        let result = fetch(shared, channel, &want);
        spoke = Instant::now();
        let mut ledger = held(&shared.ledger);
        // Not wanted any more meanwhile: it is not put back.
        let wanted = ledger.known.contains(&want);
        match result {
            Ok(Fetched::Kept) => {
                ledger.known.remove(&want);
                drop(ledger);
                shared.news();
            }
            // Nothing arrived: whoever waits for it is not woken.
            Ok(Fetched::Gone) => {
                ledger.known.remove(&want);
                drop(ledger);
                let why = "an original of this stream was not fetched: the stream is not open on this device";
                shared.problem(want.stream.as_str(), Some(why.into()));
            }
            Ok(not) => {
                let time = if matches!(not, Fetched::NoRoom) { NO_ROOM } else { LACKING };
                lacking.insert(want.clone(), Instant::now() + time);
                if wanted {
                    ledger.wants.push_back(want);
                }
                drop(ledger);
                shared.wanted.notify_all();
            }
            Err(error) => {
                if wanted {
                    ledger.wants.push_front(want);
                }
                drop(ledger);
                shared.wanted.notify_all();
                return Err(error);
            }
        }
    }
}

enum Fetched {
    Kept,
    /// The other side does not have it.
    Lacking,
    /// It is more than this device takes in ([`crate::streams::Room`]).
    NoRoom,
    /// This device cannot open the stream, or no longer: nobody would give it.
    Gone,
}

/// Fetches a part of an original in ranges, from where it stopped; whether it is here now.
fn fetch(shared: &Shared, channel: &mut Channel, want: &Want) -> io::Result<Fetched> {
    let offer = {
        let streams = held(&shared.streams);
        if streams.missing_originals(&[want.part]).map_err(failed)?.is_empty() {
            streams.note_originals(&want.space, &want.stream, &[want.part]).map_err(failed)?;
            return Ok(Fetched::Kept);
        }
        streams.offer(&want.space, &want.stream, &channel.exporter).map_err(failed)?
    };
    let Some(offer) = offer else { return Ok(Fetched::Gone) };
    let has_room = |size: Option<u64>| {
        let has = held(&shared.streams).has_room_for_part(&want.space, &want.stream, &want.part, size);
        has.map_err(failed)
    };
    if !has_room(None)? {
        return Ok(Fetched::NoRoom);
    }
    let (mut partial, mut length) = Partial::open(shared, want)?;
    loop {
        let ask = Ask::Original { offer: offer.clone(), part: want.part, from: length };
        let (Answer::Original { size }, bytes) = request(channel, &ask, &[])? else { return Err(unexpected()) };
        let Some(size) = size else { return Ok(Fetched::Lacking) };
        if size > shared.limits.bytes as u64 {
            return Err(failed("a part of an original longer than allowed"));
        }
        if !has_room(Some(size))? {
            shared.news();
            return Ok(Fetched::NoRoom);
        }
        partial.add(&bytes)?;
        length += bytes.len() as u64;
        if length >= size {
            // Outside the lock on the spaces only this file is read; the hash is checked as it is kept.
            return partial
                .finish(|sealed| {
                    held(&shared.streams).keep_original(&want.space, &want.stream, &want.part, length, sealed)
                })
                .map(|()| Fetched::Kept);
        }
        if bytes.is_empty() {
            return Err(unexpected());
        }
    }
}
