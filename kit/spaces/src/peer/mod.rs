// SPDX-License-Identifier: MIT
//! Spaces among peers over the network (KPR 0012, 16 to 22): devices that synchronise directly, without a relay.
//!
//! A [`PeerNode`] holds a device's spaces ([`Streams`]) and keeps them in step with the devices it reaches: it listens
//! where it is told to – not at all until then – and dials the addresses it is given (`host:port`: a machine of the local
//! network or of a VPN), again and again until it is stopped. One side that can be reached is enough. Connections are TLS
//! 1.3 with X25519MLKEM768 alone, and inside them each side proves a device of the space's roster; a stranger learns
//! neither that a space is here nor which. Everything runs on threads of its own; the program calls [`PeerNode::with`] to
//! read and write, and [`PeerNode::wait`] to learn of news.
//!
//! These constructions are **not reviewed yet**; KPR 0012, 22 says what they guarantee and what not.

mod channel;
#[cfg(test)]
mod hostile_tests;
mod link;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use kernoid_base::{Sha256Hash, SpaceId};
use kernoid_crypt::stream::{DeviceKeyId, StreamId};

use self::channel::Tls;
use self::link::{Purpose, Side};
use crate::SyncError;
use crate::streams::Streams;
pub use crate::streams::{PeerReport, PeerStatus, Room, Taken};

/// What a node allows others (KPR 0012, 21).
#[derive(Debug, Clone)]
pub struct Limits {
    /// Connections at once, all in all.
    pub connections: usize,
    /// Of them, from one address.
    pub per_address: usize,
    /// Of them, whose device has not proven itself yet.
    pub unproven: usize,
    /// Of those, from one address: one alone cannot take the places of all.
    pub unproven_per_address: usize,
    /// How long a device may take to prove itself.
    pub proof: Duration,
    /// A message's header, and its bytes, before that.
    pub unproven_bytes: usize,
    /// A roster handed over.
    pub roster: usize,
    /// A message's header, and its bytes, afterwards.
    pub header: usize,
    pub bytes: usize,
    /// The records of one answer.
    pub records: usize,
    pub record_bytes: usize,
    /// A range of an original.
    pub range: u64,
    /// How long an answer to what is new waits for something new.
    pub wait: Duration,
    /// How long nothing may come on a connection.
    pub idle: Duration,
    /// The shortest and the longest time between two attempts to reach a device.
    pub retry: (Duration, Duration),
    /// The most that is kept of what others wrote into one space; [`Streams::set_room`] changes it later. What does not
    /// fit is left with them and fetched once there is room; [`PeerStatus::room`] says so.
    pub room: Room,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connections: 256,
            per_address: 64,
            unproven: 64,
            unproven_per_address: 16,
            proof: Duration::from_secs(10),
            unproven_bytes: 64 * 1024,
            roster: 16 << 20,
            header: 4 << 20,
            bytes: 24 << 20,
            records: 2048,
            record_bytes: 4 << 20,
            range: 1 << 20,
            wait: Duration::from_secs(25),
            idle: Duration::from_secs(90),
            retry: (Duration::from_secs(1), Duration::from_secs(60)),
            room: Room::default(),
        }
    }
}

/// A device this one is connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connected {
    pub space: SpaceId,
    pub device: DeviceKeyId,
    pub address: SocketAddr,
}

/// A part of an original the program asked for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Want {
    space: SpaceId,
    stream: StreamId,
    part: Sha256Hash,
}

struct Held {
    number: u64,
    dialled: bool,
    address: SocketAddr,
    socket: TcpStream,
}

#[derive(Default)]
struct Ledger {
    /// The connections of proven devices: one for each purpose.
    links: BTreeMap<link::Key, Held>,
    /// Every socket open, to close them when the node stops.
    sockets: BTreeMap<u64, (TcpStream, Option<IpAddr>, bool)>,
    /// What is wanted and nobody is fetching, in order.
    wants: VecDeque<Want>,
    /// All that is wanted and not here yet, being fetched or not.
    known: BTreeSet<Want>,
    /// Why an address could not be reached.
    problems: BTreeMap<String, String>,
}

/// What the threads of a node share.
struct Shared {
    streams: Mutex<Streams>,
    /// Told whenever something was done with the streams, a want was added, or the node stops.
    changed: Condvar,
    /// Counts what arrived.
    news: Mutex<u64>,
    arrived: Condvar,
    ledger: Mutex<Ledger>,
    wanted: Condvar,
    numbers: AtomicU64,
    stopping: AtomicBool,
    limits: Limits,
    tls: Tls,
    partials: Option<PathBuf>,
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A thread that panicked left whole transactions behind, or none.
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Shared {
    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    fn with<T>(&self, work: impl FnOnce(&mut Streams) -> T) -> T {
        let result = work(&mut held(&self.streams));
        self.changed.notify_all();
        result
    }

    fn news(&self) {
        *held(&self.news) += 1;
        self.arrived.notify_all();
    }

    /// Sleeps unless the node stops.
    fn sleep(&self, time: Duration) {
        let until = Instant::now() + time;
        let mut ledger = held(&self.ledger);
        while !self.stopping() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            ledger = self.wanted.wait_timeout(ledger, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    fn number(&self) -> u64 {
        self.numbers.fetch_add(1, Ordering::Relaxed)
    }

    fn problem(&self, about: &str, problem: Option<String>) {
        let mut ledger = held(&self.ledger);
        match problem {
            Some(problem) => ledger.problems.insert(about.to_owned(), problem),
            None => ledger.problems.remove(about),
        };
    }
}

/// A device's spaces, kept in step with the devices it reaches. It stops when it is dropped.
pub struct PeerNode {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    listening: Mutex<Vec<SocketAddr>>,
    dialled: Mutex<BTreeSet<(SpaceId, String)>>,
}

impl std::fmt::Debug for PeerNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerNode").field("listening", &*held(&self.listening)).finish_non_exhaustive()
    }
}

impl PeerNode {
    /// A node of the spaces in `streams`, which has a store of originals ([`Streams::with_blobs`]) if originals are to
    /// be exchanged. It does nothing until it is told to listen or whom to reach.
    pub fn new(streams: Streams, limits: Limits) -> io::Result<Self> {
        Self::with_partials(streams, limits, None)
    }

    /// The same, keeping what has arrived of an original in a folder, so that it goes on after a restart where it
    /// stopped. The folder is the node's alone.
    pub fn with_partials(mut streams: Streams, limits: Limits, partials: Option<PathBuf>) -> io::Result<Self> {
        if let Some(folder) = &partials {
            std::fs::create_dir_all(folder)?;
        }
        streams.set_room(limits.room);
        Ok(PeerNode {
            shared: Arc::new(Shared {
                streams: Mutex::new(streams),
                changed: Condvar::new(),
                news: Mutex::new(0),
                arrived: Condvar::new(),
                ledger: Mutex::new(Ledger::default()),
                wanted: Condvar::new(),
                numbers: AtomicU64::new(0),
                stopping: AtomicBool::new(false),
                limits,
                tls: Tls::new()?,
                partials,
            }),
            threads: Mutex::new(Vec::new()),
            listening: Mutex::new(Vec::new()),
            dialled: Mutex::new(BTreeSet::new()),
        })
    }

    fn spawn(&self, name: &str, work: impl FnOnce(Arc<Shared>) + Send + 'static) -> io::Result<()> {
        let shared = self.shared.clone();
        let thread = std::thread::Builder::new().name(name.into()).spawn(move || work(shared))?;
        held(&self.threads).push(thread);
        Ok(())
    }

    /// Works with the spaces; what is written goes to the devices connected at once. Nothing arrives meanwhile: keep
    /// it short.
    pub fn with<T>(&self, work: impl FnOnce(&mut Streams) -> T) -> T {
        self.shared.with(work)
    }

    /// Listens at an address of this machine (`192.0.2.1:7420`, `[2001:db8::1]:7420`; port 0 for any free one) and
    /// returns it. Name the address of the network the other devices are in: `0.0.0.0` and `[::]` are every one.
    pub fn listen(&self, address: SocketAddr) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        held(&self.listening).push(address);
        self.spawn("peer-listen", move |shared| link::listen(&shared, &listener))?;
        Ok(address)
    }

    /// Reaches a device of a space at an address – `host:port`, with an IPv4 address, an IPv6 address in brackets, or
    /// a name –, and goes on doing so until the node stops.
    pub fn connect(&self, space: &SpaceId, address: &str) -> io::Result<()> {
        if !held(&self.dialled).insert((space.clone(), address.to_owned())) {
            return Ok(());
        }
        for purpose in [Purpose::News, Purpose::Originals] {
            for side in [Side::Asks, Side::Answers] {
                let (space, address) = (space.clone(), address.to_owned());
                self.spawn("peer-dial", move |shared| link::keep_dialling(&shared, &space, &address, purpose, side))?;
            }
        }
        Ok(())
    }

    /// Asks for parts of an original that are not here ([`Streams::missing_originals`]): they are fetched from whoever
    /// has them, now or once such a device is there. [`PeerNode::wait`] tells when one arrived. Of a stream this device
    /// cannot open nothing is fetched: [`PeerNode::problems`] says so.
    pub fn want(&self, space: &SpaceId, stream: &StreamId, parts: &[Sha256Hash]) {
        let mut ledger = held(&self.shared.ledger);
        ledger.problems.remove(stream.as_str());
        for part in parts {
            let want = Want { space: space.clone(), stream: stream.clone(), part: *part };
            if ledger.known.insert(want.clone()) {
                ledger.wants.push_back(want);
            }
        }
        drop(ledger);
        self.shared.wanted.notify_all();
    }

    /// Asks no longer for what was asked of a stream.
    pub fn forget_wants(&self, space: &SpaceId, stream: &StreamId) {
        let mut ledger = held(&self.shared.ledger);
        ledger.wants.retain(|want| want.space != *space || want.stream != *stream);
        ledger.known.retain(|want| want.space != *space || want.stream != *stream);
        ledger.problems.remove(stream.as_str());
        drop(ledger);
        held(&self.shared.streams).forget_left(space, stream);
    }

    /// Waits until something arrived since `seen` – what this returned before, 0 at first – or the time is over; returns
    /// what to ask with next.
    pub fn wait(&self, seen: u64, time: Duration) -> u64 {
        let until = Instant::now() + time;
        let mut news = held(&self.shared.news);
        while *news == seen && !self.shared.stopping() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            news = self.shared.arrived.wait_timeout(news, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        *news
    }

    /// Ends every [`PeerNode::wait`] now.
    pub fn wake(&self) {
        self.shared.news();
    }

    /// The devices connected now.
    pub fn connected(&self) -> Vec<Connected> {
        let ledger = held(&self.shared.ledger);
        let mut found: Vec<Connected> = Vec::new();
        for ((space, device, ..), link) in &ledger.links {
            if !found.iter().any(|known| known.space == *space && known.device == *device) {
                found.push(Connected { space: space.clone(), device: *device, address: link.address });
            }
        }
        found
    }

    /// Why an address could not be reached the last time, by address; and why originals asked for are no longer waited
    /// for, by stream: this device cannot open it, or no longer.
    pub fn problems(&self) -> BTreeMap<String, String> {
        held(&self.shared.ledger).problems.clone()
    }

    /// Ends every connection and waits for the threads.
    pub fn stop(&self) {
        if self.shared.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        for (socket, ..) in held(&self.shared.ledger).sockets.values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        // The lock is taken once, so that nobody goes to sleep between looking and being told.
        drop(held(&self.shared.streams));
        self.shared.changed.notify_all();
        self.shared.wanted.notify_all();
        self.shared.news();
        for address in held(&self.listening).drain(..) {
            let ip = match address.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                ip => ip,
            };
            let _ = TcpStream::connect_timeout(&SocketAddr::new(ip, address.port()), Duration::from_secs(2));
        }
        let threads = std::mem::take(&mut *held(&self.threads));
        for thread in threads {
            let _ = thread.join();
        }
    }
}

impl Drop for PeerNode {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Asks the keeper of a space to be added, with the invitation this device took ([`Streams::accept_among_peers`]). An
/// error that is not [`SyncError::Unreachable`] is the keeper's refusal; after the other, ask again.
pub fn join(streams: &mut Streams, space: &SpaceId, limits: &Limits) -> Result<(), SyncError> {
    let Some((addresses, secret, request)) = streams.joining_among_peers(space)? else { return Ok(()) };
    let tls = Tls::new().map_err(|e| SyncError::State(e.to_string()))?;
    let mut last = SyncError::Unreachable("no address".into());
    for address in addresses {
        match link::ask_to_join(&tls, &address, &streams.invitation_proof(&secret), &request, limits) {
            Ok(Ok(records)) => return streams.joined_among_peers(space, records),
            Ok(Err(refusal)) => return Err(SyncError::State(format!("the keeper refuses: {refusal}"))),
            Err(error) => last = SyncError::Unreachable(format!("{address}: {error}")),
        }
    }
    Err(last)
}
