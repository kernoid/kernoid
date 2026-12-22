// SPDX-License-Identifier: MIT
//! A folder kept in step with a vault on a space without a server (the feature `peer`): its devices exchange it directly
//! (KPR 0012, 16 to 22), and every one of them has the whole of it. What to do is decided as for a folder kept in step
//! with a store of kernoid ([`plan`]) – the store being this device's own copy of the space, whether another device is
//! there or not.
//!
//! What was done at the same time on several devices comes out the same on each ([`kernoid_spaces::vault::tree`]), and
//! nothing is lost:
//!
//! - Of two changes of one file the later one is the file; the device that made the other keeps it beside it, as a copy
//!   that goes to all.
//! - Two files made under one name both stay: the older one has the name, the other one is shown with a part of its id.
//!   The same content twice is shown once.
//! - Two directories made under one name are shown as one.
//! - What was deleted here while it was changed elsewhere stays.
//!
//! Everything is synchronous: [`super::device`] runs it on a thread.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kernoid_base::{Hasher, Sha256Hash, SpaceId};
use kernoid_crypt::stream::{Permission, StreamId};
use kernoid_spaces::peer::PeerNode;
use kernoid_spaces::store::streams::Parent;
use kernoid_spaces::streams::{PART, Streams};
use kernoid_spaces::vault::tree::{self, Item, Tree};
use kernoid_spaces::vault::{Event, stream_id};

use super::plan::{self, Action, Base, Local, RelPath, Remote};
use super::state::State;
use super::{Error, Names, Report, Result, action_path, count, forget, partial_of, scan, stat};

impl From<kernoid_spaces::SyncError> for Error {
    fn from(error: kernoid_spaces::SyncError) -> Self {
        Error::State(error.to_string())
    }
}

/// How often what was agreed on is written down within a long round.
const SAVED: Duration = Duration::from_secs(5);

/// What is shown at the paths of the folder.
#[derive(Debug, Default)]
struct View {
    /// The streams a directory's path stands for: the first is where new things go.
    directories: BTreeMap<RelPath, Vec<Item>>,
    /// A file, and others of the same name and content.
    files: BTreeMap<RelPath, (Item, Vec<Item>)>,
    remote: BTreeMap<RelPath, Remote>,
    skipped: Vec<String>,
}

/// A folder kept in step with this device's copy of a space.
#[derive(Debug)]
pub struct SpaceFolder {
    root: PathBuf,
    space: SpaceId,
    state: State,
    names: Names,
    /// What was read of the space, as of which news.
    view: Option<(u64, View)>,
    wanted: BTreeMap<StreamId, Vec<Sha256Hash>>,
    /// Streams made for files that changed while they were read, by directory and name: the next attempt takes them.
    begun: BTreeMap<(StreamId, String), StreamId>,
    /// Whether it was seen to that this device hands on all it has.
    noted: bool,
}

impl SpaceFolder {
    /// The folder at `root` for the vault on `space`, with what was agreed on kept in the database `state`.
    pub fn open(root: impl Into<PathBuf>, space: &SpaceId, state: &Path) -> Result<SpaceFolder> {
        let root = root.into();
        let state = State::open(state)?;
        match state.meta("space")? {
            Some(known) if known != space.to_string() => {
                return Err(Error::State(format!("this state belongs to the space {known}, not {space}")));
            }
            Some(_) => {}
            None => state.set_meta("space", &space.to_string())?,
        }
        if state.base()?.is_empty() {
            std::fs::create_dir_all(&root)?;
        }
        Ok(SpaceFolder {
            root,
            space: space.clone(),
            state,
            names: Names::default(),
            view: None,
            wanted: BTreeMap::new(),
            begun: BTreeMap::new(),
            noted: false,
        })
    }

    /// Other rules for names than the system's.
    pub fn set_names(&mut self, names: Names) {
        self.names = names;
        self.view = None;
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// One round: what changed in the folder goes into the space, what changed in the space into the folder – as far as
    /// the contents are on this device; the others are asked for ([`Report::waiting`]).
    ///
    /// A folder that is gone, or empty and another one than before, is not taken as everything deleted – a disk that is
    /// not there looks the same – unless `emptied` says so.
    pub fn round(&mut self, node: &PeerNode, emptied: bool) -> Result<Report> {
        let mut base = self.state.base()?;
        let missing = !self.root.is_dir();
        let known = self.state.meta("root")?;
        let now = |root: &Path| Ok::<_, Error>(stat(root)?.file.to_string());
        if !base.is_empty() && !emptied {
            // Without ids of files on this system any empty folder is suspicious.
            let other = missing || known.as_deref().is_none_or(|known| known == "0") || known != Some(now(&self.root)?);
            if missing || (other && std::fs::read_dir(&self.root)?.next().is_none()) {
                return Err(Error::State(format!(
                    "{} is gone, or empty and not the folder it was, but {} entries were in it: nothing is deleted \
                     elsewhere",
                    self.root.display(),
                    base.len()
                )));
            }
        }
        if missing {
            std::fs::create_dir_all(&self.root)?;
        }
        let id = now(&self.root)?;
        if known.as_ref() != Some(&id) {
            self.state.set_meta("root", &id)?;
        }
        let local = scan(&self.root)?;
        let news = node.wait(u64::MAX, Duration::ZERO);
        let mut view = match self.view.take() {
            Some((at, view)) if at == news => view,
            _ => show(&node.with(|streams| Tree::read(streams, &self.space))?, self.names),
        };
        // A break can have left a content here that is not noted as the file's: nobody would get it from this device.
        if !self.noted {
            node.with(|streams| {
                for (file, _) in view.files.values() {
                    let Some(latest) = file.latest() else { continue };
                    let missing = streams.missing_originals(&latest.parts)?;
                    let here: Vec<_> = latest.parts.iter().filter(|part| !missing.contains(part)).copied().collect();
                    streams.note_originals(&self.space, &file.stream, &here)?;
                }
                Ok::<_, kernoid_spaces::SyncError>(())
            })?;
            self.noted = true;
        }
        // A directory's path may stand for another of its streams now.
        for (path, known) in base.iter_mut().filter(|(_, known)| known.remote.directory) {
            if let (Some(shown), Some(now)) = (view.directories.get(path), view.remote.get(path))
                && shown.iter().any(|item| item.stream.as_str() == known.remote.id)
            {
                known.remote.id = now.id.clone();
            }
        }
        // What is no longer shown is not waited for: it would come and be of no use.
        let shown: BTreeSet<&StreamId> = view.files.values().map(|(file, _)| &file.stream).collect();
        self.wanted.retain(|stream, _| {
            let still = shown.contains(stream);
            if !still {
                node.forget_wants(&self.space, stream);
            }
            still
        });
        let may_write = node.with(|streams| may_write(streams, &self.space))?;
        let mut round = Round {
            folder: self,
            node,
            view: &mut view,
            local: local.clone(),
            base: &mut base,
            report: Report::default(),
            wrote: false,
            spelled: BTreeSet::new(),
        };
        round.report.skipped = round.view.skipped.clone();
        let actions = in_order(plan::plan(round.base, &round.view.remote, &local));
        let mut saved = Instant::now();
        // Paths whose content came out the same on both sides, or is not here yet: nothing more to do at them.
        let mut done: BTreeSet<RelPath> = BTreeSet::new();
        for action in actions {
            let path = action_path(&action).to_owned();
            if done.contains(&path) {
                continue;
            }
            let outward = matches!(
                action,
                Action::MakeRemoteDirectory(_)
                    | Action::Upload { .. }
                    | Action::DeleteRemote { .. }
                    | Action::MoveRemote { .. }
            );
            let result = if outward && !may_write {
                Err(Error::State("this device may only read the space".into()))
            } else {
                round.run(&action)
            };
            match result {
                Ok(Done::Yes) => count(&mut round.report, &action),
                Ok(Done::Same) => {
                    done.insert(path);
                }
                Ok(Done::Waiting) => {
                    round.report.waiting.push(path.clone());
                    done.insert(path);
                }
                Err(error) => {
                    done.insert(path.clone());
                    round.report.failed.push((path, error.to_string()));
                }
            }
            if saved.elapsed() > SAVED {
                let agreed = round.base.clone();
                round.folder.state.set_base(&agreed)?;
                saved = Instant::now();
            }
        }
        let (report, wrote) = (round.report, round.wrote);
        self.state.set_base(&base)?;
        if !wrote {
            self.view = Some((news, view));
        }
        Ok(report)
    }

    fn local(&self, path: &str) -> PathBuf {
        path.split('/').fold(self.root.clone(), |at, part| at.join(part))
    }

    /// The path in the folder for writing: no directory on the way may be a link that leads elsewhere.
    fn inside(&self, path: &str) -> Result<PathBuf> {
        let mut at = self.root.clone();
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            at.push(part);
            let link = std::fs::symlink_metadata(&at).is_ok_and(|meta| meta.is_symlink());
            if link {
                return Err(Error::State(format!("{} is a link: nothing is written there", at.display())));
            }
            if parts.peek().is_none() {
                break;
            }
        }
        Ok(at)
    }
}

enum Done {
    Yes,
    /// Both sides have the same.
    Same,
    /// The content is not on this device yet.
    Waiting,
}

struct Round<'a> {
    folder: &'a mut SpaceFolder,
    node: &'a PeerNode,
    view: &'a mut View,
    local: BTreeMap<RelPath, Local>,
    base: &'a mut BTreeMap<RelPath, Base>,
    report: Report,
    wrote: bool,
    /// Paths found to be called as they should ([`Round::spelled`]).
    spelled: BTreeSet<RelPath>,
}

impl Round<'_> {
    fn run(&mut self, action: &Action) -> Result<Done> {
        match action {
            Action::KeepLocalCopy(path) => self.keep_copy(path),
            Action::DeleteLocal(path) => self.delete_here(path),
            Action::MakeLocalDirectory(path) => {
                self.spelled(path)?;
                let at = self.folder.inside(path)?;
                std::fs::create_dir_all(&at)?;
                self.adopt(path)
            }
            Action::Adopt(path) => self.adopt(path).map(|_| Done::Yes),
            Action::Download { path, .. } => self.fetch(path),
            Action::MoveLocal { from, to } => {
                self.spelled(plan::parent(to))?;
                let target = self.folder.inside(to)?;
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if std::fs::symlink_metadata(&target).is_ok() {
                    return Err(Error::State(format!("{to}: there is something now")));
                }
                std::fs::rename(self.folder.inside(from)?, &target)?;
                plan::rename(self.base, from, to);
                plan::rename(&mut self.local, from, to);
                Ok(Done::Yes)
            }
            Action::MakeRemoteDirectory(path) => {
                // Made already, for something moved into it.
                if self.view.directories.contains_key(path) {
                    return Ok(Done::Same);
                }
                self.wrote = true;
                let (parent, name) = self.place(path)?;
                let space = &self.folder.space;
                let stream = self.node.with(|streams| {
                    kernoid_spaces::vault::make_directory(streams, space, Some(parent.clone()), &name)
                })?;
                let id = stream.to_string();
                let item = Item { stream, parent, name, directory: true, versions: Vec::new() };
                self.view.directories.insert(path.clone(), vec![item]);
                let remote = Remote { id, directory: true, blob: None, size: 0, vault: None };
                let local = stat(&self.folder.local(path))?;
                self.base.insert(path.clone(), Base { remote, local });
                Ok(Done::Yes)
            }
            Action::Upload { path, id } => self.send(path, id.as_deref()),
            Action::DeleteRemote { path, .. } => {
                self.wrote = true;
                self.trash_below(path)?;
                forget(self.base, path);
                Ok(Done::Yes)
            }
            Action::MoveRemote { from, to, .. } => {
                self.wrote = true;
                let (parent, name) = self.place(to)?;
                let space = &self.folder.space;
                let mut moved = self.view.directories.get(from).cloned().unwrap_or_default();
                if let Some((file, twins)) = self.view.files.get(from) {
                    moved.push(file.clone());
                    for twin in twins {
                        self.node.with(|streams| tree::trash(streams, space, twin))?;
                    }
                }
                for item in &moved {
                    self.node.with(|streams| tree::place(streams, space, item, &parent, &name))?;
                }
                plan::rename(self.base, from, to);
                plan::rename(&mut self.view.directories, from, to);
                plan::rename(&mut self.view.files, from, to);
                plan::rename(&mut self.view.remote, from, to);
                for item in self.view.directories.get_mut(to).into_iter().flatten() {
                    (item.parent, item.name) = (parent.clone(), name.clone());
                }
                if let Some((file, twins)) = self.view.files.get_mut(to) {
                    (file.parent, file.name) = (parent, name);
                    twins.clear();
                }
                Ok(Done::Yes)
            }
        }
    }

    /// Fails if a path leads to something of another name. File systems that tell fewer names apart than a space does
    /// (letters composed or not, capitals) find it all the same: two directories would become one here, and what is not
    /// seen under its own name would be taken as deleted.
    fn spelled(&mut self, path: &str) -> Result<()> {
        let mut at = String::new();
        for name in path.split('/').filter(|name| !name.is_empty()) {
            let parent = self.folder.local(&at);
            at = if at.is_empty() { name.to_owned() } else { format!("{at}/{name}") };
            if self.local.contains_key(&at) || self.spelled.contains(&at) {
                continue;
            }
            if std::fs::symlink_metadata(self.folder.local(&at)).is_err() {
                return Ok(());
            }
            let same = std::fs::read_dir(parent)?.any(|entry| entry.is_ok_and(|entry| entry.file_name() == name));
            if !same {
                return Err(Error::State(
                    "there is something of nearly the same name, which this disk takes for it".into(),
                ));
            }
            self.spelled.insert(at.clone());
        }
        Ok(())
    }

    /// The directory a path lies in, and its name there. A directory that is only here yet is made first.
    fn place(&mut self, path: &str) -> Result<(StreamId, String)> {
        let name = path.rsplit('/').next().unwrap_or(path).to_owned();
        let parent = plan::parent(path);
        if !self.view.directories.contains_key(parent) && self.local.get(parent).is_some_and(|here| here.directory) {
            self.run(&Action::MakeRemoteDirectory(parent.to_owned()))?;
            self.report.directories += 1;
        }
        let shown = self.view.directories.get(parent).and_then(|shown| shown.first());
        Ok((shown.ok_or_else(|| super::gone(parent))?.stream.clone(), name))
    }

    fn adopt(&mut self, path: &str) -> Result<Done> {
        let remote = self.view.remote.get(path).ok_or_else(|| super::gone(path))?.clone();
        let local = stat(&self.folder.local(path))?;
        self.base.insert(path.to_owned(), Base { remote, local });
        Ok(Done::Yes)
    }

    /// Before the space's version takes the place of what is here: whether that is the same, whether the new one can be
    /// written at all, and else the copy.
    fn keep_copy(&mut self, path: &str) -> Result<Done> {
        if let Some((file, _)) = self.view.files.get(path) {
            let (stream, latest) = (file.stream.clone(), file.latest().cloned().ok_or_else(|| super::gone(path))?);
            let here = self.local.get(path).ok_or_else(|| super::gone(path))?;
            if !here.directory && here.size == latest.size && latest.hash.is_some() {
                let at = self.folder.local(path);
                let hash = hash_of(&at)?;
                if Some(hash) == latest.hash && stat(&at)? == *here {
                    self.adopt(path)?;
                    return Ok(Done::Same);
                }
            }
            if !self.is_here(&stream, &latest.parts)? {
                return Ok(Done::Waiting);
            }
        }
        self.copy_beside(path)?;
        Ok(Done::Yes)
    }

    fn copy_beside(&mut self, path: &str) -> Result<()> {
        let from = self.folder.inside(path)?;
        // Another device may have made a copy of the same name, which is still to come.
        let parent = plan::parent(path);
        let coming = |copy: &Path| {
            let name = copy.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
            let path = if parent.is_empty() { name.into_owned() } else { format!("{parent}/{name}") };
            self.view.remote.contains_key(&path)
        };
        std::fs::rename(&from, super::conflict_copy_unless(&from, coming))?;
        forget(self.base, path);
        Ok(())
    }

    /// Whether an original is on this device; it is asked for if not.
    fn is_here(&mut self, stream: &StreamId, parts: &[Sha256Hash]) -> Result<bool> {
        let missing = self.node.with(|streams| streams.missing_originals(parts))?;
        let space = &self.folder.space;
        if missing.is_empty() {
            self.node.with(|streams| streams.note_originals(space, stream, parts))?;
            self.folder.wanted.remove(stream);
            return Ok(true);
        }
        if self.folder.wanted.get(stream).is_none_or(|wanted| wanted != parts) {
            self.node.forget_wants(space, stream);
            self.node.want(space, stream, &missing);
            self.folder.wanted.insert(stream.clone(), parts.to_vec());
        }
        Ok(false)
    }

    /// Brings the space's version of a file into the folder.
    fn fetch(&mut self, path: &str) -> Result<Done> {
        let (file, _) = self.view.files.get(path).cloned().ok_or_else(|| super::gone(path))?;
        let latest = file.latest().ok_or_else(|| super::gone(path))?;
        if !self.is_here(&file.stream, &latest.parts)? {
            return Ok(Done::Waiting);
        }
        let known = self.base.get(path).cloned();
        // A version this device made that another one, made without knowing of it, came after: it is kept.
        let mine = known.as_ref().and_then(|known| known.remote.blob.as_deref()).and_then(|blob| {
            let me = self.node.with(|streams| streams.device_name().clone());
            let version = file.versions.iter().find(|version| version.id == blob && version.device == me)?;
            (!file.supersedes(blob) && (version.hash.is_none() || version.hash != latest.hash)).then_some(())
        });
        self.spelled(path)?;
        let at = self.folder.inside(path)?;
        if mine.is_some() && self.local.contains_key(path) {
            self.unchanged(path, &at)?;
            self.copy_beside(path)?;
            self.report.conflicts.push(path.to_owned());
        }
        if let Some(parent) = at.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let partial = partial_of(&at);
        let mut out = File::create(&partial)?;
        let (mut hasher, mut size) = (Hasher::default(), 0u64);
        for part in &latest.parts {
            let space = &self.folder.space;
            let bytes = self.node.with(|streams| streams.original(space, &file.stream, &[*part]))?;
            hasher.update(&bytes);
            size += bytes.len() as u64;
            out.write_all(&bytes)?;
        }
        if size != latest.size || latest.hash.is_some_and(|hash| hash != hasher.finish()) {
            drop(out);
            std::fs::remove_file(&partial)?;
            return Err(Error::State("the content is not what its version says".into()));
        }
        let modified = latest.modified.as_deref().and_then(|time| time.parse::<jiff::Timestamp>().ok());
        if let Some(since) = modified.and_then(|time| u64::try_from(time.as_nanosecond()).ok()) {
            out.set_modified(std::time::UNIX_EPOCH + Duration::from_nanos(since))?;
        }
        out.sync_all()?;
        drop(out);
        // What was changed meanwhile is not written over: the next round sees both.
        if let Err(error) = self.unchanged(path, &at) {
            std::fs::remove_file(&partial)?;
            return Err(error);
        }
        std::fs::rename(&partial, &at)?;
        self.adopt(path)
    }

    /// Fails if what is at a path is not what was there when the round began.
    fn unchanged(&self, path: &str, at: &Path) -> Result<()> {
        let now = match std::fs::symlink_metadata(at) {
            Ok(_) => Some(stat(at)?),
            Err(_) => None,
        };
        // Moved away as a copy by this round, or there as it was.
        if now.is_none() || now.as_ref() == self.local.get(path) {
            return Ok(());
        }
        Err(Error::State("changed meanwhile".into()))
    }

    /// Deletes here what the space has no longer – only what was there when the round began: anything else in a
    /// directory keeps it.
    fn delete_here(&mut self, path: &str) -> Result<Done> {
        let prefix = format!("{path}/");
        let mut below: Vec<&RelPath> =
            self.local.keys().filter(|known| *known == path || known.starts_with(&prefix)).collect();
        below.reverse();
        for known in below {
            let at = self.folder.inside(known)?;
            if self.local[known].directory {
                let _ = std::fs::remove_dir(&at);
                continue;
            }
            self.unchanged(known, &at)?;
            match std::fs::remove_file(&at) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        forget(self.base, path);
        Ok(Done::Yes)
    }

    /// Puts what is at a path into the space's trash, what lies below it first.
    fn trash_below(&mut self, path: &str) -> Result<()> {
        let prefix = format!("{path}/");
        let at = |known: &str| known == path || known.starts_with(&prefix);
        let space = &self.folder.space;
        let mut items: Vec<Item> = Vec::new();
        for (known, (file, twins)) in &self.view.files {
            if at(known) {
                items.push(file.clone());
                items.extend(twins.iter().cloned());
            }
        }
        for (known, shown) in self.view.directories.iter().rev() {
            if at(known) {
                items.extend(shown.iter().cloned());
            }
        }
        for item in items {
            self.node.with(|streams| tree::trash(streams, space, &item))?;
        }
        self.view.files.retain(|known, _| !at(known));
        self.view.directories.retain(|known, _| !at(known));
        Ok(())
    }

    /// Seals a file into `parts`; its size and hash. Fails if it changes meanwhile.
    fn seal(
        &self,
        stream: &StreamId,
        at: &Path,
        local: &Local,
        parts: &mut Vec<Sha256Hash>,
    ) -> Result<(u64, Sha256Hash)> {
        let space = &self.folder.space;
        let mut file = File::open(at)?;
        let (mut hasher, mut size) = (Hasher::default(), 0u64);
        loop {
            let mut chunk = Vec::new();
            (&mut file).take(PART as u64).read_to_end(&mut chunk)?;
            if chunk.is_empty() && !parts.is_empty() {
                break;
            }
            hasher.update(&chunk);
            size += chunk.len() as u64;
            parts.extend(self.node.with(|streams| streams.put_original(space, stream, &chunk))?);
            // Longer than it was: the rest is not worth sealing.
            if chunk.len() < PART || size > local.size {
                break;
            }
        }
        if stat(at)? != *local || size != local.size {
            return Err(Error::State("the file changed while it was read".into()));
        }
        Ok((size, hasher.finish()))
    }

    /// Puts a file into the space: a new one, or a new version.
    fn send(&mut self, path: &str, id: Option<&str>) -> Result<Done> {
        let at = self.folder.local(path);
        // As it is before it is read: a change meanwhile shows afterwards.
        let local = stat(&at)?;
        let existing = id.map(stream_id).transpose()?;
        let known = self.view.files.get(path).cloned();
        let latest = known.as_ref().and_then(|(file, _)| file.latest());
        if existing.is_some() && latest.is_some_and(|latest| latest.size == local.size && latest.hash.is_some()) {
            // Touched, not changed.
            if Some(hash_of(&at)?) == latest.and_then(|latest| latest.hash) {
                self.adopt(path)?;
                return Ok(Done::Same);
            }
        }
        self.wrote = true;
        let (parent, name) = self.place(path)?;
        let space = self.folder.space.clone();
        let is_new = existing.is_none();
        let called = name.clone();
        let stream = match existing {
            Some(stream) => stream,
            None => match self.folder.begun.get(&(parent.clone(), name.clone())) {
                Some(stream) => stream.clone(),
                None => {
                    let stream =
                        self.node.with(|streams| streams.new_stream(&space, &Parent::Stream(parent.clone())))?;
                    self.folder.begun.insert((parent.clone(), name.clone()), stream.clone());
                    stream
                }
            },
        };
        let mut parts = Vec::new();
        let (size, hash) = match self.seal(&stream, &at, &local, &mut parts) {
            Ok(sealed) => sealed,
            Err(error) => {
                // Sealed for nothing: only this call knows of these parts.
                for part in &parts {
                    self.node.with(|streams| streams.discard_original(part))?;
                }
                return Err(error);
            }
        };
        let modified = std::fs::metadata(&at)?.modified().ok().and_then(|time| jiff::Timestamp::try_from(time).ok());
        let version = parts.first().map(ToString::to_string);
        let base = self.base.get(path).and_then(|known| known.remote.blob.clone()).filter(|_| !is_new);
        let event = Event::Version {
            parts,
            size,
            media_type: Some(crate::files::media_type(&name).to_owned()),
            modified: modified.map(|time| time.to_string()),
            base,
            hash: Some(hash),
        };
        self.node.with(|streams| {
            streams.write(&space, &stream, &event)?;
            if is_new {
                // Named only now: a file without content would show a break.
                let entry = Event::Entry {
                    stream: stream.clone(),
                    name,
                    directory: false,
                    trashed: false,
                    seen: None,
                    emptied: false,
                };
                streams.write(&space, &parent, &entry)?;
            }
            Ok::<_, kernoid_spaces::SyncError>(())
        })?;
        self.folder.begun.remove(&(parent, called));
        // Others of the same content would show as another file now.
        for twin in known.into_iter().flat_map(|(_, twins)| twins) {
            self.node.with(|streams| tree::trash(streams, &space, &twin))?;
        }
        let remote = Remote { id: stream.to_string(), directory: false, blob: version, size, vault: None };
        self.base.insert(path.to_owned(), Base { remote, local });
        Ok(Done::Yes)
    }
}

/// The actions as they are done here: what was moved is moved first, so that everything else finds the space's entries
/// where the plan sees them; a move into a directory that is itself still to be moved comes after that one.
fn in_order(actions: Vec<Action>) -> Vec<Action> {
    let (mut here, mut there, mut rest) = (Vec::new(), VecDeque::new(), Vec::new());
    for action in actions {
        match action {
            Action::MoveLocal { .. } => here.push(action),
            Action::MoveRemote { from, to, id } => there.push_back((from, to, id)),
            _ => rest.push(action),
        }
    }
    let mut put_off = 0;
    while let Some((from, to, id)) = there.pop_front() {
        let waits = there.iter().any(|(_, other, _)| to.starts_with(&format!("{other}/")));
        if waits && put_off <= there.len() {
            put_off += 1;
            there.push_back((from, to, id));
        } else {
            put_off = 0;
            here.push(Action::MoveRemote { from, to, id });
        }
    }
    here.extend(rest);
    here
}

/// Whether this device may change the space.
fn may_write(streams: &Streams, space: &SpaceId) -> Result<bool> {
    let me = streams.device_id(space)?;
    let status = streams.peer_status(space)?;
    Ok(status.devices.iter().any(|device| device.id == me && device.may(Permission::Write)))
}

fn hash_of(path: &Path) -> Result<Sha256Hash> {
    let (mut file, mut hasher, mut buffer) = (File::open(path)?, Hasher::default(), vec![0; 1 << 20]);
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hasher.finish()),
            read => hasher.update(&buffer[..read]),
        }
    }
}

/// The paths of a vault's files and directories.
fn show(tree: &Tree, names: Names) -> View {
    let mut view = View::default();
    let mut children: BTreeMap<&StreamId, Vec<&Item>> = BTreeMap::new();
    for item in tree.items.values() {
        children.entry(&item.parent).or_default().push(item);
    }
    let top = Item {
        stream: tree.root.clone(),
        parent: tree.root.clone(),
        name: String::new(),
        directory: true,
        versions: Vec::new(),
    };
    view.directories.insert(String::new(), vec![top]);
    let key = |name: &str| if names.ignore_case { name.to_lowercase() } else { name.to_owned() };
    let mut pending: Vec<(RelPath, Vec<&StreamId>)> = vec![(String::new(), vec![&tree.root])];
    while let Some((at, streams)) = pending.pop() {
        let path = |name: &str| if at.is_empty() { name.to_owned() } else { format!("{at}/{name}") };
        let mut named: BTreeMap<String, (Vec<&Item>, Vec<&Item>)> = BTreeMap::new();
        for item in streams.iter().flat_map(|stream| children.get(stream).into_iter().flatten()) {
            if !names.usable(&item.name) {
                view.skipped.push(path(&item.name));
                continue;
            }
            let (directories, files) = named.entry(key(&item.name)).or_default();
            if item.directory { directories.push(item) } else { files.push(item) }
        }
        let taken: BTreeSet<String> = named.keys().cloned().collect();
        for (mut directories, mut files) in named.into_values() {
            directories.sort_by_key(|item| &item.stream);
            files.sort_by_key(|item| item.since());
            let mut shown: Vec<(String, &Item, Vec<Item>)> = Vec::new();
            for file in files {
                let hash = file.latest().and_then(|latest| latest.hash);
                if let Some((.., twins)) = shown
                    .iter_mut()
                    .find(|(_, other, _)| hash.is_some() && other.latest().and_then(|latest| latest.hash) == hash)
                {
                    twins.push(file.clone());
                    continue;
                }
                let name = if shown.is_empty() && directories.is_empty() {
                    file.name.clone()
                } else {
                    let name = beside(&file.name, file.stream.as_str(), 8);
                    if taken.contains(&key(&name)) { beside(&file.name, file.stream.as_str(), 64) } else { name }
                };
                shown.push((name, file, Vec::new()));
            }
            for (name, file, twins) in shown {
                if !names.usable(&name) {
                    view.skipped.push(path(&name));
                    continue;
                }
                let latest = file.latest();
                let remote = Remote {
                    id: file.stream.to_string(),
                    directory: false,
                    blob: latest.map(|latest| latest.id.clone()),
                    size: latest.map_or(0, |latest| latest.size),
                    vault: None,
                };
                view.remote.insert(path(&name), remote);
                view.files.insert(path(&name), (file.clone(), twins));
            }
            if let Some(first) = directories.first() {
                let path = path(&first.name);
                let remote = Remote { id: first.stream.to_string(), directory: true, blob: None, size: 0, vault: None };
                view.remote.insert(path.clone(), remote);
                pending.push((path.clone(), directories.iter().map(|item| &item.stream).collect()));
                view.directories.insert(path, directories.into_iter().cloned().collect());
            }
        }
    }
    view.skipped.sort_unstable();
    view
}

/// `plan (conflict 1a2b3c4d).txt`: the name of a file beside another one of its name, the same on every device.
fn beside(name: &str, id: &str, digits: usize) -> String {
    let id: String = id.chars().filter(char::is_ascii_alphanumeric).collect();
    let id = &id[id.len().saturating_sub(digits)..];
    match name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty()) {
        Some((stem, extension)) => format!("{stem} (conflict {id}).{extension}"),
        None => format!("{name} (conflict {id})"),
    }
}
