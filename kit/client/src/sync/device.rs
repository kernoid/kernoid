// SPDX-License-Identifier: MIT
//! A device that keeps a folder in step with others without a server, from the first step on: it founds the space or
//! comes in with an invitation, listens where it is told to, reaches the others at the addresses it was given, and does
//! what it is asked while it runs. What a program for it needs, with a window or without; `kernoid-tui sync` is one.
//!
//! What a device knows lies in a directory of its own, apart from the folder and only for its user: `space.db` with the
//! keys of the space (**not sealed**: whoever can read it can read the space), `originals` with the contents, sealed,
//! `partial` with what has arrived of others, `folder.db` and `device.db`. It must not be copied to another device: two
//! that are the same one are not told apart. One process works with it at a time; others ask that one ([`ask`]).

use std::fs::{File, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use kernoid_base::SpaceId;
use kernoid_blob::FolderBlobs;
use kernoid_crypt::stream::{Device as Member, Permission};
use kernoid_spaces::SyncError;
use kernoid_spaces::peer::{Limits, PeerNode, join};
use kernoid_spaces::store::Store;
use kernoid_spaces::vault::{self, tree, tree::Tree};
use serde::{Deserialize, Serialize};

use super::space::SpaceFolder;
use super::state::State;
use super::{Error, Report, Result};

/// The longest question or answer between two processes.
const ASKED: u64 = 1 << 20;

/// What a device that comes in may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Reading only.
    Read,
    /// Changing what is in the folder.
    #[default]
    Write,
    /// Also removing devices, and inviting them once the one that does now is gone.
    Full,
}

impl Access {
    fn permissions(self) -> &'static [Permission] {
        match self {
            Access::Read => &[],
            Access::Write => &[Permission::Write],
            Access::Full => &[Permission::Write, Permission::Members, Permission::Purge],
        }
    }

    fn of(device: &Member) -> Self {
        match (device.may(Permission::Members), device.may(Permission::Write)) {
            (true, _) => Access::Full,
            (false, true) => Access::Write,
            (false, false) => Access::Read,
        }
    }
}

/// What a device can be asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "kebab-case")]
pub enum Question {
    Status,
    /// An invitation for one device: of this person, or of another one.
    Invite {
        access: Access,
        other_person: bool,
        /// Where this device is reached, if not where it always is.
        addresses: Vec<String>,
    },
    /// Removes a device, by its name or the beginning of its id.
    Remove {
        device: String,
    },
    /// Reaches another device at an address from now on.
    AddPeer {
        address: String,
    },
    RemovePeer {
        address: String,
    },
    /// What was deleted.
    Trash,
    /// Brings something back from there, by its name or the beginning of its id.
    Restore {
        entry: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "kebab-case")]
pub enum Answer {
    Status(Box<Status>),
    Invitation { invitation: String },
    Trash { entries: Vec<Trashed> },
    Done,
    Failed { why: String },
}

/// Something in the trash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trashed {
    pub id: String,
    pub name: String,
    pub directory: bool,
}

/// How a device's folder stands.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub name: Option<String>,
    pub folder: PathBuf,
    /// Whether this device is one of the space's: not while it waits to be let in, nor after it was removed.
    pub member: bool,
    pub waiting: bool,
    pub listen: Option<String>,
    pub peers: Vec<String>,
    pub devices: Vec<DeviceStatus>,
    /// Why an address was not reached the last time.
    pub problems: Vec<(String, String)>,
    /// Records whose author's right is not shown, and gaps in what a device wrote (KPR 0012, 18).
    pub aside: usize,
    pub missing: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub id: String,
    pub name: Option<String>,
    pub access: Access,
    /// Whether it is this one.
    pub this: bool,
    /// Whether it lets others in.
    pub keeper: bool,
    /// Removed by one device while another one changed the members: treated as removed.
    pub suspended: bool,
    /// Where it is connected from or to.
    pub connected: Option<SocketAddr>,
}

/// How a new device begins.
#[derive(Debug, Clone, Default)]
pub struct Setup {
    /// The folder to keep in step: made if it is not there; what is in it goes to the others.
    pub folder: PathBuf,
    /// What the others see this device as.
    pub device: String,
    /// Where it listens, if it does: an address of the network the others are in, and a port.
    pub listen: Option<SocketAddr>,
    /// Where the others reach it, `host:port`, if that is not `listen`: a name, for example.
    pub reached: Vec<String>,
}

/// What happens while a device runs.
#[derive(Debug)]
pub enum Happening {
    Listening(SocketAddr),
    /// Not let in yet, and why: it goes on asking.
    Waiting(String),
    /// Let in.
    In,
    Round(Report),
    Problem(String),
}

/// A device of a space without a server, and its folder.
#[derive(Debug)]
pub struct Device {
    shared: Arc<Shared>,
    folder: SpaceFolder,
    // Held as long as the device is open: no second process works with it.
    _lock: File,
}

#[derive(Debug)]
struct Shared {
    node: PeerNode,
    space: SpaceId,
    settings: State,
    dir: PathBuf,
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::State(error.to_string())
}

/// Makes a device's directory, for its user alone.
fn private(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    #[cfg(unix)]
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

fn lock(dir: &Path) -> Result<Option<File>> {
    let file = File::options().create(true).truncate(false).write(true).open(dir.join("lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Tries for a while: one that only asked something is done soon, one that begins can be asked soon.
fn patiently<T>(mut attempt: impl FnMut() -> Result<Option<T>>) -> Result<Option<T>> {
    let began = Instant::now();
    loop {
        let found = attempt()?;
        if found.is_some() || began.elapsed() > Duration::from_secs(5) {
            return Ok(found);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn streams(dir: &Path, device: &str) -> Result<kernoid_spaces::streams::Streams> {
    let store = Store::open(&dir.join("space.db")).map_err(failed)?;
    let blobs = FolderBlobs::open(&dir.join("originals")).map_err(failed)?;
    Ok(vault::open(store, device, None)?.with_blobs(Arc::new(blobs)))
}

impl Device {
    /// Whether there is a device in a directory.
    pub fn is_there(dir: &Path) -> bool {
        dir.join("device.db").exists()
    }

    /// Begins a new space called `name` with this device alone.
    pub fn found(dir: &Path, setup: &Setup, name: &str) -> Result<Device> {
        Self::begin(dir, setup, |streams| {
            Ok((vault::found_among_peers(streams, Some(&setup.device), None, name)?, Vec::new()))
        })
    }

    /// Takes an invitation: the device that made it lets this one in once it is reached ([`Device::run`] asks until
    /// then). `person`: who this is, if the invitation is for another person.
    pub fn invited(dir: &Path, setup: &Setup, invitation: &str, person: Option<&str>) -> Result<Device> {
        Self::begin(dir, setup, |streams| {
            let space = streams.accept_among_peers(invitation.trim(), Some(&setup.device), person)?;
            let addresses = streams.joining_at(&space)?;
            Ok((space, addresses))
        })
    }

    fn begin(
        dir: &Path,
        setup: &Setup,
        how: impl FnOnce(&mut kernoid_spaces::streams::Streams) -> Result<(SpaceId, Vec<String>)>,
    ) -> Result<Device> {
        if Self::is_there(dir) {
            return Err(failed(format!("{} is a device's already", dir.display())));
        }
        private(dir)?;
        let _lock = lock(dir)?.ok_or_else(|| failed("another process is at work here"))?;
        std::fs::create_dir_all(&setup.folder)?;
        let folder = std::path::absolute(&setup.folder)?;
        if std::path::absolute(dir)?.starts_with(&folder) {
            return Err(failed("what the device knows must not lie in the folder itself"));
        }
        let mut streams = streams(dir, &setup.device)?;
        let (space, peers) = how(&mut streams)?;
        drop(streams);
        // Written under another name first: without this file there is no device here.
        let path = dir.join("device.db");
        let making = dir.join("device.new");
        let _ = std::fs::remove_file(&making);
        {
            let settings = State::open(&making)?;
            settings.set_meta("space", &space.to_string())?;
            settings.set_meta("folder", folder.to_str().ok_or_else(|| failed("a folder's name that is not text"))?)?;
            settings.set_meta("device", &setup.device)?;
            settings.set_meta("listen", &setup.listen.map(|at| at.to_string()).unwrap_or_default())?;
            settings.set_meta("reached", &serde_json::to_string(&setup.reached).map_err(failed)?)?;
            settings.set_meta("peers", &serde_json::to_string(&peers).map_err(failed)?)?;
        }
        std::fs::rename(&making, &path)?;
        drop(_lock);
        Self::open(dir)
    }

    /// The device in a directory. Fails while another process works with it.
    pub fn open(dir: &Path) -> Result<Device> {
        if !Self::is_there(dir) {
            return Err(failed(format!("there is no device in {}", dir.display())));
        }
        let lock = patiently(|| lock(dir))?.ok_or_else(|| failed("another process is at work with this device"))?;
        let settings = State::open(&dir.join("device.db"))?;
        let meta = |key: &str| settings.meta(key)?.ok_or_else(|| failed(format!("the device's {key} is missing")));
        let space: SpaceId = meta("space")?.parse().map_err(|_| failed("the space's id is not one"))?;
        let streams = streams(dir, &meta("device")?)?;
        let node = PeerNode::with_partials(streams, Limits::default(), Some(dir.join("partial")))?;
        let folder = SpaceFolder::open(meta("folder")?, &space, &dir.join("folder.db"))?;
        let shared = Arc::new(Shared { node, space, settings, dir: dir.to_owned() });
        Ok(Device { shared, folder, _lock: lock })
    }

    /// Answers a question.
    pub fn answer(&self, question: &Question) -> Result<Answer> {
        self.shared.answer(question)
    }

    /// Keeps the folder in step until `stop` is set: it listens, reaches the others and goes on doing so. The folder is
    /// looked at every `every`, what comes from others is there at once. `emptied`: an empty folder means that
    /// everything was deleted ([`SpaceFolder::round`]). Ends with an error if it cannot listen, if it is refused, or
    /// once the device was removed.
    pub fn run(
        &mut self,
        every: Duration,
        mut emptied: bool,
        stop: &AtomicBool,
        mut on: impl FnMut(Happening),
    ) -> Result<()> {
        let shared = self.shared.clone();
        let done = Arc::new(AtomicBool::new(false));
        let (asked, over) = (shared.clone(), done.clone());
        #[cfg(unix)]
        let control = match control(&shared.dir) {
            Ok(listener) => Some(std::thread::spawn(move || attend(&listener, &asked, &over))),
            Err(error) => {
                on(Happening::Problem(format!("no other process can ask this one: {error}")));
                None
            }
        };
        #[cfg(not(unix))]
        let control: Option<std::thread::JoinHandle<()>> = {
            let _ = (asked, over);
            None
        };
        let result = self.work(every, &mut emptied, stop, &mut on);
        done.store(true, Ordering::SeqCst);
        if let Some(control) = control {
            let _ = control.join();
            let _ = std::fs::remove_file(shared.dir.join("control"));
        }
        shared.node.stop();
        result
    }

    fn work(
        &mut self,
        every: Duration,
        emptied: &mut bool,
        stop: &AtomicBool,
        on: &mut dyn FnMut(Happening),
    ) -> Result<()> {
        let shared = self.shared.clone();
        let (node, space) = (&shared.node, &shared.space);
        let pause = |time: Duration| {
            let until = Instant::now() + time;
            while !stop.load(Ordering::SeqCst) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(100).min(time));
            }
        };
        let mut wait = Duration::from_secs(1);
        while !node.with(|streams| streams.joining_at(space))?.is_empty() {
            match node.with(|streams| join(streams, space, &Limits::default())) {
                Ok(()) => on(Happening::In),
                Err(SyncError::Unreachable(why)) => {
                    on(Happening::Waiting(why));
                    pause(wait);
                    wait = (wait * 2).min(Duration::from_secs(60));
                }
                Err(error) => return Err(error.into()),
            }
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
        }
        if let Some(address) = shared.listen()? {
            let address = node.listen(address).map_err(|e| failed(format!("cannot listen at {address}: {e}")))?;
            on(Happening::Listening(address));
        }
        for address in shared.list("peers")? {
            node.connect(space, &address)?;
        }
        let mut seen = 0;
        let mut trouble = None;
        while !stop.load(Ordering::SeqCst) {
            if !node.with(|streams| streams.peer_status(space))?.member {
                return Err(failed("this device was removed from the space; the folder stays as it is"));
            }
            let began = Instant::now();
            let mut again = false;
            // What arrives from here on is for the next round.
            seen = node.wait(seen, Duration::ZERO);
            match self.folder.round(node, *emptied) {
                Ok(report) => {
                    again = !report.conflicts.is_empty();
                    trouble = None;
                    on(Happening::Round(report));
                }
                Err(error) => {
                    let error = error.to_string();
                    if trouble.as_ref() != Some(&error) {
                        on(Happening::Problem(error.clone()));
                    }
                    trouble = Some(error);
                }
            }
            *emptied = false;
            // Much that arrives one by one is taken together: a round costs a look at the whole folder.
            pause(began.elapsed().clamp(Duration::from_millis(100), Duration::from_secs(10)));
            let until = Instant::now() + every;
            while !again && !stop.load(Ordering::SeqCst) && Instant::now() < until {
                let left = until.saturating_duration_since(Instant::now()).min(Duration::from_millis(500));
                if node.wait(seen, left) != seen {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl Shared {
    fn listen(&self) -> Result<Option<SocketAddr>> {
        let kept = self.settings.meta("listen")?.filter(|at| !at.is_empty());
        kept.map(|at| at.parse().map_err(|_| failed(format!("{at} is not an address to listen at")))).transpose()
    }

    fn list(&self, key: &str) -> Result<Vec<String>> {
        Ok(match self.settings.meta(key)? {
            Some(list) => serde_json::from_str(&list).map_err(failed)?,
            None => Vec::new(),
        })
    }

    fn answer(&self, question: &Question) -> Result<Answer> {
        let (node, space) = (&self.node, &self.space);
        match question {
            Question::Status => Ok(Answer::Status(Box::new(self.status()?))),
            Question::Invite { access, other_person, addresses } => {
                let mut addresses = addresses.clone();
                if addresses.is_empty() {
                    addresses = self.list("reached")?;
                }
                if addresses.is_empty() {
                    let listen = self.listen()?.ok_or_else(|| {
                        failed("this device does not listen: nobody can come in here (set it up with an address)")
                    })?;
                    if listen.ip().is_unspecified() || listen.port() == 0 {
                        return Err(failed("say where the other device reaches this one: host:port"));
                    }
                    addresses.push(listen.to_string());
                }
                let invitation = node.with(|streams| {
                    streams.invite_among_peers(space, &addresses, *other_person, access.permissions())
                })?;
                Ok(Answer::Invitation { invitation })
            }
            Question::Remove { device } => {
                let status = node.with(|streams| streams.peer_status(space))?;
                let named =
                    |member: &&Member| member.name.as_deref() == Some(device) || begins(&member.id.to_string(), device);
                let found: Vec<&Member> = status.devices.iter().filter(named).collect();
                let [found] = found[..] else {
                    return Err(failed(match found.len() {
                        0 => format!("no device {device}"),
                        _ => format!("more than one device {device}: name it by its id"),
                    }));
                };
                // The last device of a person goes with the person.
                let last = status.devices.iter().filter(|other| other.person == found.person).count() == 1;
                node.with(|streams| {
                    if last {
                        streams.remove_person(space, &found.person)
                    } else {
                        streams.remove_device(space, &found.id)
                    }
                })?;
                node.wake();
                Ok(Answer::Done)
            }
            Question::AddPeer { address } => {
                let port = address.rsplit_once(':').and_then(|(host, port)| {
                    (!host.is_empty() && !address.contains(['/', ',', ' '])).then(|| port.parse::<u16>().ok())?
                });
                if port.is_none() {
                    return Err(failed("an address is host:port"));
                }
                let mut peers = self.list("peers")?;
                if !peers.contains(address) {
                    peers.push(address.clone());
                    self.settings.set_meta("peers", &serde_json::to_string(&peers).map_err(failed)?)?;
                }
                Ok(Answer::Done)
            }
            Question::RemovePeer { address } => {
                let mut peers = self.list("peers")?;
                let before = peers.len();
                peers.retain(|peer| peer != address);
                if peers.len() == before {
                    return Err(failed(format!("no address {address}")));
                }
                self.settings.set_meta("peers", &serde_json::to_string(&peers).map_err(failed)?)?;
                Ok(Answer::Done)
            }
            Question::Trash => {
                let tree = node.with(|streams| Tree::read(streams, space))?;
                let entries = tree.trashed.values().map(|item| Trashed {
                    id: item.stream.to_string(),
                    name: item.name.clone(),
                    directory: item.directory,
                });
                Ok(Answer::Trash { entries: entries.collect() })
            }
            Question::Restore { entry } => {
                node.with(|streams| restore(streams, space, entry))?;
                node.wake();
                Ok(Answer::Done)
            }
        }
    }

    fn status(&self) -> Result<Status> {
        let (node, space) = (&self.node, &self.space);
        let mut status = Status {
            folder: self.settings.meta("folder")?.unwrap_or_default().into(),
            listen: self.listen()?.map(|at| at.to_string()),
            peers: self.list("peers")?,
            problems: node.problems().into_iter().collect(),
            ..Status::default()
        };
        if !node.with(|streams| streams.joining_at(space))?.is_empty() {
            status.waiting = true;
            return Ok(status);
        }
        let (known, me, name) = node.with(|streams| {
            Ok::<_, SyncError>((streams.peer_status(space)?, streams.device_id(space)?, vault::name(streams, space)?))
        })?;
        let connected = node.connected();
        let keeper = known.keeper.as_ref().map(|device| device.id);
        let show = |device: &Member, suspended: bool| DeviceStatus {
            id: device.id.to_string(),
            name: device.name.clone(),
            access: Access::of(device),
            this: device.id == me,
            keeper: keeper == Some(device.id),
            suspended,
            connected: connected.iter().find(|other| other.device == device.id).map(|other| other.address),
        };
        status.devices = known.devices.iter().map(|device| show(device, false)).collect();
        status.devices.extend(known.suspended.iter().map(|device| show(device, true)));
        (status.member, status.aside, status.missing, status.name) = (known.member, known.aside, known.missing, name);
        Ok(status)
    }
}

/// Whether an id begins so, with its `sha256:` or without; a few digits have to be there.
fn begins(id: &str, with: &str) -> bool {
    let digits = |id: &str| id.strip_prefix("sha256:").unwrap_or(id).to_owned();
    digits(with).len() >= 4 && digits(id).starts_with(&digits(with))
}

/// Brings something back from the trash to where it was – to the top if that is gone –, a directory with what is in it.
fn restore(
    streams: &mut kernoid_spaces::streams::Streams,
    space: &SpaceId,
    entry: &str,
) -> std::result::Result<(), SyncError> {
    let tree = Tree::read(streams, space)?;
    let found: Vec<_> = tree
        .trashed
        .values()
        .filter(|item| item.name == entry || begins(item.stream.as_str(), entry))
        .cloned()
        .collect();
    let [first] = &found[..] else {
        return Err(SyncError::State(match found.len() {
            0 => format!("nothing in the trash is {entry}"),
            _ => format!("more than one thing in the trash is {entry}: name it by its id"),
        }));
    };
    let mut pending = vec![first.clone()];
    while let Some(item) = pending.pop() {
        let to = item.parent.clone();
        tree::place(streams, space, &item, &to, &item.name)?;
        if item.directory {
            let now = Tree::read(streams, space)?;
            pending.extend(now.trashed.into_values().filter(|below| below.parent == item.stream));
        }
    }
    Ok(())
}

/// Asks the device in a directory: the process that works with it, or – if there is none – the directory itself.
pub fn ask(dir: &Path, question: &Question) -> Result<Answer> {
    if !Device::is_there(dir) {
        return Err(failed(format!("there is no device in {}", dir.display())));
    }
    let mut problem = None;
    let answer = patiently(|| {
        if lock(dir)?.is_some() {
            return Device::open(dir)?.answer(question).map(Some);
        }
        match ask_running(dir, question) {
            Ok(answer) => Ok(Some(answer)),
            // Nobody listens there yet, or any more.
            Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
                problem = Some(error);
                Ok(None)
            }
            Err(error) => Err(failed(format!("the process at work with this device: {error}"))),
        }
    })?;
    let answer = answer.ok_or_else(|| {
        let why = problem.map(|error| error.to_string()).unwrap_or_default();
        failed(format!("the process at work with this device does not answer: {why}"))
    })?;
    match answer {
        Answer::Failed { why } => Err(Error::State(why)),
        answer => Ok(answer),
    }
}

#[cfg(unix)]
fn ask_running(dir: &Path, question: &Question) -> io::Result<Answer> {
    let mut socket = std::os::unix::net::UnixStream::connect(dir.join("control"))?;
    socket.set_read_timeout(Some(Duration::from_secs(120)))?;
    serde_json::to_writer(&mut socket, question)?;
    socket.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(socket.take(ASKED)).read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}

#[cfg(not(unix))]
fn ask_running(_: &Path, _: &Question) -> io::Result<Answer> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "cannot be asked on this system: stop it first"))
}

/// Where other processes of the same user ask: a socket in the device's directory, which only they can enter.
#[cfg(unix)]
fn control(dir: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    let path = dir.join("control");
    // Left behind by a process that was killed: this one has the lock.
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[cfg(unix)]
fn attend(listener: &std::os::unix::net::UnixListener, shared: &Shared, over: &AtomicBool) {
    while !over.load(Ordering::SeqCst) {
        let Ok((mut socket, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let _ = (|| {
            socket.set_nonblocking(false)?;
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut line = String::new();
            BufReader::new(socket.try_clone()?.take(ASKED)).read_line(&mut line)?;
            let answer = serde_json::from_str::<Question>(&line).map_err(failed).and_then(|question| {
                let answer = shared.answer(&question)?;
                if let Question::AddPeer { address } = &question {
                    shared.node.connect(&shared.space, address)?;
                }
                Ok(answer)
            });
            let answer = answer.unwrap_or_else(|error| Answer::Failed { why: error.to_string() });
            serde_json::to_writer(&mut socket, &answer)?;
            socket.write_all(b"\n")
        })();
    }
}
