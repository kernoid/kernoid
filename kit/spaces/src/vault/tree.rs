// SPDX-License-Identifier: MIT
//! A vault as a whole, as devices without a relay between them need it (KPR 0012, 22): every device comes to the same
//! tree from the same events, whatever was done at the same time on several of them.
//!
//! - What two devices moved to different places is where it was put last; directories moved into each other are untied
//!   at the top.
//! - What was put into the trash while another device changed it – or put something into a directory – is not in the
//!   trash.
//! - Of two versions made without knowing of each other the later one is the file's; the other one stays in its history
//!   ([`Item::supersedes`]), and the device that made it keeps it beside the file.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_base::log::DeviceId;
use kernoid_base::{Sha256Hash, SpaceId, log::Hlc};
use kernoid_crypt::stream::StreamId;
use serde_json::Value;

use super::{Event, Result, relocate};
use crate::streams::Streams;

/// A version of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The identity of its original's first part: what [`super::Entry::version`] says.
    pub id: String,
    pub parts: Vec<Sha256Hash>,
    pub size: u64,
    pub modified: Option<String>,
    /// The SHA-256 of its content; none from devices that did not say.
    pub hash: Option<Sha256Hash>,
    /// The version it was made from.
    base: Option<String>,
    /// The device that made it ([`Streams::device_name`]).
    pub device: DeviceId,
    made: Hlc,
}

/// A file or a directory of a vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub stream: StreamId,
    /// The directory it lies in, whose events say so.
    pub parent: StreamId,
    pub name: String,
    pub directory: bool,
    /// A file's versions, in the order every device agrees on; the last one is its content.
    pub versions: Vec<Version>,
}

impl Item {
    pub fn latest(&self) -> Option<&Version> {
        self.versions.last()
    }

    /// Whether the file's content was made from `version`, directly or by way of others, or is it.
    pub fn supersedes(&self, version: &str) -> bool {
        self.latest().is_some_and(|latest| descends(&self.versions, &latest.id, version))
    }

    /// What tells which of several files was there first.
    pub fn since(&self) -> (Option<&Hlc>, &StreamId) {
        (self.versions.first().map(|version| &version.made), &self.stream)
    }
}

/// Whether `version` is `from`, or one it was made from.
fn descends(versions: &[Version], from: &str, version: &str) -> bool {
    let mut at = Some(from);
    for _ in 0..=versions.len() {
        match at {
            Some(id) if id == version => return true,
            Some(id) => at = versions.iter().find(|v| v.id == id).and_then(|v| v.base.as_deref()),
            None => return false,
        }
    }
    false
}

/// Whether a file has a version that whoever saw `seen` did not know of.
pub(super) fn changed_since(streams: &Streams, space: &SpaceId, file: &StreamId, seen: Option<&str>) -> Result<bool> {
    let Some(seen) = seen else { return Ok(false) };
    Ok(unseen(&said(streams, space, file)?.versions, seen))
}

fn unseen(versions: &[Version], seen: &str) -> bool {
    versions.last().is_some_and(|latest| !descends(versions, seen, &latest.id))
}

struct Entry {
    /// When it was said: the last one counts.
    at: (Hlc, Sha256Hash),
    name: String,
    directory: bool,
    trashed: bool,
    seen: Option<String>,
    emptied: bool,
}

#[derive(Default)]
struct Said {
    entries: BTreeMap<StreamId, Entry>,
    versions: Vec<Version>,
}

/// What a stream says, as a directory or as a file.
fn said(streams: &Streams, space: &SpaceId, stream: &StreamId) -> Result<Said> {
    let log = streams.log(space, stream)?;
    let mut said = Said::default();
    for (hash, event) in log.ordered() {
        let mut members = event.members.clone();
        members.insert("kind".into(), Value::String(event.kind.clone()));
        let Ok(read) = serde_json::from_value(Value::Object(members)) else { continue };
        match read {
            Event::Entry { stream, name, directory, trashed, seen, emptied } => {
                let at = (event.time.clone(), hash);
                said.entries.insert(stream, Entry { at, name, directory, trashed, seen, emptied });
            }
            Event::Gone { stream } => {
                said.entries.remove(&stream);
            }
            Event::Version { parts, size, modified, base, hash, .. } => {
                let Some(id) = parts.first().map(ToString::to_string) else { continue };
                // Without a word of it, made from the one before.
                let base = base.or_else(|| said.versions.last().map(|version| version.id.clone()));
                let (device, made) = (event.device().clone(), event.time.clone());
                said.versions.push(Version { id, parts, size, modified, hash, base, device, made });
            }
            Event::Vault { .. } => {}
        }
    }
    Ok(said)
}

/// A vault's files and directories.
#[derive(Debug, Clone)]
pub struct Tree {
    pub root: StreamId,
    /// What is not in the trash, by stream. Files without a version are left out: they are still being put there.
    pub items: BTreeMap<StreamId, Item>,
    /// What is in the trash – without what lies below it.
    pub trashed: BTreeMap<StreamId, Item>,
}

impl Tree {
    pub fn read(streams: &Streams, space: &SpaceId) -> Result<Tree> {
        let root = streams.space_stream(space)?;
        let mut said_by: BTreeMap<StreamId, Said> = BTreeMap::new();
        for state in streams.streams(space)?.into_iter().filter(|state| !state.inbox) {
            let said = said(streams, space, &state.stream)?;
            said_by.insert(state.stream, said);
        }
        // Where each one was put last.
        let mut placed: BTreeMap<&StreamId, (&StreamId, &Entry)> = BTreeMap::new();
        for (parent, said) in &said_by {
            for (child, entry) in &said.entries {
                if *child == root || !said_by.contains_key(child) {
                    continue;
                }
                match placed.get(child) {
                    Some((_, other)) if other.at > entry.at => {}
                    _ => {
                        placed.insert(child, (parent, entry));
                    }
                }
            }
        }
        untie(&root, &mut placed);
        let mut below: BTreeMap<&StreamId, Vec<&StreamId>> = BTreeMap::new();
        for (child, (parent, _)) in &placed {
            below.entry(parent).or_default().push(child);
        }
        // From the top down, and back up: a directory in the trash is there after all if something in it is.
        let mut order: Vec<&StreamId> = vec![&root];
        let mut next = 0;
        while let Some(at) = order.get(next).copied() {
            order.extend(below.get(at).into_iter().flatten());
            next += 1;
        }
        let mut alive: BTreeSet<&StreamId> = BTreeSet::from([&root]);
        for stream in order.iter().rev() {
            let Some((_, entry)) = placed.get(*stream) else { continue };
            let versions = &said_by[*stream].versions;
            let lives = if entry.directory {
                let kept = || below.get(*stream).into_iter().flatten().any(|child| alive.contains(child));
                !entry.trashed || (entry.emptied && kept())
            } else {
                !versions.is_empty()
                    && (!entry.trashed || entry.seen.as_deref().is_some_and(|seen| unseen(versions, seen)))
            };
            if lives {
                alive.insert(stream);
            }
        }
        let (mut items, mut trashed) = (BTreeMap::new(), BTreeMap::new());
        for stream in order {
            let Some((parent, entry)) = placed.get(stream) else { continue };
            if **parent != root && !items.contains_key(*parent) {
                continue;
            }
            let item = Item {
                stream: stream.clone(),
                parent: (*parent).clone(),
                name: entry.name.clone(),
                directory: entry.directory,
                versions: said_by[stream].versions.clone(),
            };
            if alive.contains(stream) {
                items.insert(stream.clone(), item);
            } else if entry.trashed {
                trashed.insert(stream.clone(), item);
            }
        }
        Ok(Tree { root, items, trashed })
    }

    /// What lies in a directory.
    pub fn children<'a>(&'a self, directory: &'a StreamId) -> impl Iterator<Item = &'a Item> {
        self.items.values().filter(move |item| item.parent == *directory)
    }
}

/// Directories moved into each other hang nowhere: of such a ring the one with the smallest name goes to the top.
fn untie<'a>(root: &'a StreamId, placed: &mut BTreeMap<&'a StreamId, (&'a StreamId, &'a Entry)>) {
    let mut fine: BTreeSet<&StreamId> = BTreeSet::from([root]);
    let all: Vec<&StreamId> = placed.keys().copied().collect();
    for start in all {
        let mut path: Vec<&StreamId> = Vec::new();
        let mut on_path: BTreeSet<&StreamId> = BTreeSet::new();
        let mut at = start;
        while !fine.contains(at) {
            if !on_path.insert(at) {
                let from = path.iter().position(|stream| *stream == at).unwrap_or(0);
                let least = path[from..].iter().min().copied().unwrap_or(at);
                if let Some(place) = placed.get_mut(least) {
                    place.0 = root;
                }
                break;
            }
            path.push(at);
            match placed.get(at) {
                Some((parent, _)) => at = parent,
                // A directory no other one names (any more): what is in it cannot be reached.
                None => break,
            }
        }
        fine.extend(path);
    }
}

/// Puts an item into the trash, as it is seen here: a file changed elsewhere meanwhile comes back. Of a directory, what
/// is in it has to go first.
pub fn trash(streams: &mut Streams, space: &SpaceId, item: &Item) -> Result<()> {
    let event = Event::Entry {
        stream: item.stream.clone(),
        name: item.name.clone(),
        directory: item.directory,
        trashed: true,
        seen: item.latest().map(|version| version.id.clone()),
        emptied: item.directory,
    };
    streams.write(space, &item.parent, &event).map(drop)
}

/// Moves an item into a directory under a name – the same directory to rename it, or back out of the trash.
pub fn place(streams: &mut Streams, space: &SpaceId, item: &Item, to: &StreamId, name: &str) -> Result<()> {
    relocate(streams, space, &item.parent, item.stream.clone(), item.directory, to, name)
}
