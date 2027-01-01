// SPDX-License-Identifier: MIT
//! A vault as a whole, as devices without a relay between them need it (KPR 0006, 10): every device comes to the same
//! tree from the same events, whatever was done at the same time on several of them.
//!
//! - What two devices moved to different places is where it was put last; directories moved into each other are untied
//!   at the top.
//! - What was put into the trash while another device changed it – or put something into a directory – is not in the
//!   trash.
//! - Of two versions made without knowing of each other the later one is the file's; the other one stays in its history
//!   ([`Item::supersedes`]), and the device that made it keeps it beside the file.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_core::log::DeviceId;
use kernoid_core::{Sha256Hash, SpaceId, log::Hlc};
use kernoid_crypt::stream::StreamId;
use serde::Deserialize;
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

/// Whether a directory that was put into the trash is there after all, because something in it is.
pub(super) fn is_there(streams: &Streams, space: &SpaceId, directory: &StreamId) -> Result<bool> {
    // Most are not, which what is in them says; only then the whole tree is needed: something that was put elsewhere
    // since does not count.
    Ok(holds_something(streams, space, directory, &mut BTreeSet::new())?
        && Tree::read(streams, space)?.items.contains_key(directory))
}

fn holds_something(
    streams: &Streams,
    space: &SpaceId,
    directory: &StreamId,
    looked: &mut BTreeSet<StreamId>,
) -> Result<bool> {
    if !looked.insert(directory.clone()) || !streams.streams(space)?.iter().any(|state| state.stream == *directory) {
        return Ok(false);
    }
    for (stream, entry) in said(streams, space, directory)?.entries {
        let there = match (entry.trashed, entry.directory) {
            (false, _) => true,
            (true, true) => entry.emptied && holds_something(streams, space, &stream, looked)?,
            (true, false) => changed_since(streams, space, &stream, entry.seen.as_deref())?,
        };
        if there {
            return Ok(true);
        }
    }
    Ok(false)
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
    /// Hashes in events this version cannot read: it does not know what they are for.
    unread: BTreeSet<Sha256Hash>,
}

fn hashes_in(value: &Value, found: &mut BTreeSet<Sha256Hash>) {
    match value {
        Value::String(text) => found.extend(text.parse::<Sha256Hash>().ok()),
        Value::Array(values) => values.iter().for_each(|value| hashes_in(value, found)),
        Value::Object(members) => members.values().for_each(|value| hashes_in(value, found)),
        _ => {}
    }
}

/// What a stream says, as a directory or as a file.
fn said(streams: &Streams, space: &SpaceId, stream: &StreamId) -> Result<Said> {
    let log = streams.log(space, stream)?.shown;
    let mut said = Said::default();
    for (hash, event) in log.ordered() {
        let mut members = event.members.clone();
        members.insert("kind".into(), Value::String(event.kind.clone()));
        let value = Value::Object(members);
        let Ok(read) = Event::deserialize(&value) else {
            hashes_in(&value, &mut said.unread);
            continue;
        };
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
        Ok(Self::read_all(streams, space)?.0)
    }

    /// The tree, and the versions of every file that is not in it.
    fn read_all(streams: &Streams, space: &SpaceId) -> Result<(Tree, Rest)> {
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
        let mut below_trash: BTreeSet<&StreamId> = BTreeSet::new();
        for stream in order {
            let Some((parent, entry)) = placed.get(stream) else { continue };
            if **parent != root && !items.contains_key(*parent) {
                if trashed.contains_key(*parent) || below_trash.contains(parent) {
                    below_trash.insert(stream);
                }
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
        let mut rest = Rest::default();
        for (stream, said) in &said_by {
            rest.unread.extend(&said.unread);
            let parts = said.versions.iter().flat_map(|version| &version.parts);
            if below_trash.contains(stream) {
                rest.below_trash.extend(parts);
            } else if !items.contains_key(stream) && !trashed.contains_key(stream) {
                rest.loose.extend(parts);
            }
        }
        Ok((Tree { root, items, trashed }, rest))
    }

    /// What lies in a directory.
    pub fn children<'a>(&'a self, directory: &'a StreamId) -> impl Iterator<Item = &'a Item> {
        self.items.values().filter(move |item| item.parent == *directory)
    }
}

#[derive(Default)]
struct Rest {
    below_trash: BTreeSet<Sha256Hash>,
    loose: BTreeSet<Sha256Hash>,
    unread: BTreeSet<Sha256Hash>,
}

/// What the contents – the sealed parts of originals – that events name are there for. A part is in one of the sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contents {
    /// The content of every file that is there. Of a file whose content is not on this device yet, all its versions:
    /// they are what there is. And whatever this version of the program does not understand.
    pub needed: BTreeSet<Sha256Hash>,
    /// Versions that others came after.
    pub old: BTreeSet<Sha256Hash>,
    /// What is in the trash, also below directories there.
    pub trashed: BTreeSet<Sha256Hash>,
    /// Files no directory names: on their way from one to another, or left by a break. Whoever has them may still say.
    pub loose: BTreeSet<Sha256Hash>,
}

impl Contents {
    /// What the vaults of all spaces need. Of a space that is not among peers it is everything.
    pub fn read(streams: &Streams) -> Result<Contents> {
        let mut all = Contents::default();
        for space in streams.spaces()? {
            if !streams.streams(&space)?.iter().any(|state| !state.inbox) {
                continue;
            }
            let (tree, rest) = Tree::read_all(streams, &space)?;
            all.needed.extend(rest.unread);
            all.trashed.extend(rest.below_trash);
            all.loose.extend(rest.loose);
            for item in tree.items.values() {
                let Some((latest, before)) = item.versions.split_last() else { continue };
                all.needed.extend(&latest.parts);
                let here = streams.missing_originals(&latest.parts)?.is_empty();
                let of = if here { &mut all.old } else { &mut all.needed };
                of.extend(before.iter().flat_map(|version| &version.parts));
            }
            all.trashed.extend(tree.trashed.values().flat_map(|item| &item.versions).flat_map(|v| &v.parts));
            #[cfg(feature = "peer")]
            let among_peers = streams.is_among_peers(&space)?;
            #[cfg(not(feature = "peer"))]
            let among_peers = false;
            if !among_peers {
                for set in [&mut all.old, &mut all.trashed, &mut all.loose] {
                    all.needed.append(set);
                }
            }
        }
        // A part named twice is there for the more important of the two.
        all.loose.retain(|part| !all.needed.contains(part));
        all.trashed.retain(|part| !all.needed.contains(part) && !all.loose.contains(part));
        all.old.retain(|part| ![&all.needed, &all.loose, &all.trashed].iter().any(|set| set.contains(part)));
        Ok(all)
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

#[cfg(all(test, feature = "peer", feature = "sqlite"))]
mod tests {
    use kernoid_crypt::Domain;

    use super::*;
    use crate::store::Store;
    use crate::vault::{FileInfo, found_among_peers, list, make_directory, put_file, remove};

    fn vault() -> (Streams, SpaceId) {
        let streams = Streams::open(Domain::KERNOID, "one".parse().unwrap(), Store::in_memory().unwrap());
        let mut streams = streams.with_blobs(std::sync::Arc::new(kernoid_blob::MemoryBlobs::new()));
        let space = found_among_peers(&mut streams, Some("one"), None, "Vault").unwrap();
        (streams, space)
    }

    fn file(streams: &mut Streams, space: &SpaceId, at: Option<&StreamId>, name: &str, data: &[u8]) -> StreamId {
        put_file(streams, space, at.cloned(), name, data, FileInfo::default(), None).unwrap()
    }

    #[test]
    fn directories_moved_into_each_other_are_untied_at_the_top() {
        let (mut streams, space) = vault();
        let root = streams.space_stream(&space).unwrap();
        let a = make_directory(&mut streams, &space, None, "a").unwrap();
        let b = make_directory(&mut streams, &space, None, "b").unwrap();
        let inside = file(&mut streams, &space, Some(&a), "f", b"f");
        let before = Tree::read(&streams, &space).unwrap();
        // As two devices would that do not know of each other's move.
        place(&mut streams, &space, &before.items[&a], &b, "a").unwrap();
        place(&mut streams, &space, &before.items[&b], &a, "b").unwrap();
        let tree = Tree::read(&streams, &space).unwrap();
        let (top, below) = if a < b { (&a, &b) } else { (&b, &a) };
        assert_eq!(tree.items[top].parent, root);
        assert_eq!(tree.items[below].parent, *top);
        assert_eq!(tree.items[&inside].parent, a);
        assert_eq!(tree.items.len(), 3);
    }

    #[test]
    fn what_was_changed_unseen_is_not_in_the_trash() {
        let (mut streams, space) = vault();
        let dir = make_directory(&mut streams, &space, None, "dir").unwrap();
        let f = file(&mut streams, &space, Some(&dir), "f", b"one");
        let seen = Tree::read(&streams, &space).unwrap();
        trash(&mut streams, &space, &seen.items[&f]).unwrap();
        trash(&mut streams, &space, &seen.items[&dir]).unwrap();
        let tree = Tree::read(&streams, &space).unwrap();
        assert!(tree.items.is_empty());
        assert_eq!(tree.trashed.keys().collect::<Vec<_>>(), [&dir]);

        // Another device had changed the file: it is back, and the directory with it.
        put_file(&mut streams, &space, Some(dir.clone()), "f", b"two", FileInfo::default(), Some(f.clone())).unwrap();
        let tree = Tree::read(&streams, &space).unwrap();
        assert!(tree.items.contains_key(&f) && tree.items.contains_key(&dir), "{tree:?}");
        assert!(tree.trashed.is_empty());
        assert!(!list(&streams, &space, Some(dir)).unwrap()[0].trashed);
    }

    /// Both views of a vault say the same about every directory: [`list`] once called one trashed whose file had come
    /// back.
    #[test]
    fn the_list_and_the_tree_agree_on_the_trash() {
        let (mut streams, space) = vault();
        let outer = make_directory(&mut streams, &space, None, "outer").unwrap();
        let inner = make_directory(&mut streams, &space, Some(outer.clone()), "inner").unwrap();
        let f = file(&mut streams, &space, Some(&inner), "f", b"one");
        let empty = make_directory(&mut streams, &space, None, "empty").unwrap();
        let seen = Tree::read(&streams, &space).unwrap();
        for stream in [&f, &inner, &outer, &empty] {
            trash(&mut streams, &space, &seen.items[stream]).unwrap();
        }
        let trashed = |streams: &Streams, at: Option<&StreamId>| -> Vec<(String, bool)> {
            list(streams, &space, at.cloned()).unwrap().into_iter().map(|entry| (entry.name, entry.trashed)).collect()
        };
        let all = |outer, empty| vec![("empty".to_owned(), empty), ("outer".to_owned(), outer)];
        assert_eq!(trashed(&streams, None), all(true, true));
        // Changed by another device meanwhile: it is back, with every directory above it, and nothing else.
        put_file(&mut streams, &space, Some(inner.clone()), "f", b"two", FileInfo::default(), Some(f.clone())).unwrap();
        assert_eq!(trashed(&streams, None), all(false, true));
        assert_eq!(trashed(&streams, Some(&outer)), [("inner".to_owned(), false)]);
        // Put elsewhere by yet another one, whose `gone` is not here yet: the directory is empty, and trashed, again.
        let back = Tree::read(&streams, &space).unwrap();
        let root = streams.space_stream(&space).unwrap();
        let entry = |trashed| Event::Entry {
            stream: f.clone(),
            name: "f".into(),
            directory: false,
            trashed,
            seen: None,
            emptied: false,
        };
        streams.write(&space, &root, &entry(false)).unwrap();
        assert!(back.items.contains_key(&outer));
        let tree = Tree::read(&streams, &space).unwrap();
        assert!(tree.trashed.contains_key(&outer) && tree.items[&f].parent == root);
        assert_eq!(trashed(&streams, None)[1], ("outer".to_owned(), true));
    }

    #[test]
    fn a_later_version_supersedes_what_it_was_made_from() {
        let (mut streams, space) = vault();
        let f = file(&mut streams, &space, None, "f", b"one");
        put_file(&mut streams, &space, None, "f", b"two", FileInfo::default(), Some(f.clone())).unwrap();
        let tree = Tree::read(&streams, &space).unwrap();
        let item = &tree.items[&f];
        assert_eq!(item.versions.len(), 2);
        assert!(item.supersedes(&item.versions[0].id) && item.supersedes(&item.versions[1].id));
        assert!(!item.supersedes("sha256:other"));
        remove(&mut streams, &space, None, f).unwrap();
        assert!(Tree::read(&streams, &space).unwrap().items.is_empty());
    }
}
