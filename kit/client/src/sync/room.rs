// SPDX-License-Identifier: MIT
//! The room a device of a space without a server takes on its disk, and how it gets some back (KPR 0012, 22).
//!
//! Next to the folder a device keeps the contents sealed, to hand them on: the current version of every file, the
//! versions before it, and what is in the trash. The first are never removed. The others are, some time after they were
//! last of use – **on this device alone**: nothing is written into the space, so nobody else loses anything by it, and
//! a device that was away for long finds what it did meanwhile where it left it.
//!
//! How long something has been of no use is not read off the clock, which can be wrong or jump, but counted: the time
//! this device was at work **and** connected with another one ([`sweep`]'s `passed`). While nobody is reached nothing
//! is removed, since what is here may be nowhere else.
//!
//! What was removed does not come back: devices ask each other for the current version of a file that is there, and for
//! nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use kernoid_base::Sha256Hash;
use kernoid_spaces::peer::{Room, Taken};
use kernoid_spaces::streams::Streams;
use kernoid_spaces::vault::tree::Contents;
use serde::{Deserialize, Serialize};

use super::Result;
use super::state::State;

/// How many days old versions and what is in the trash are kept unless told otherwise.
pub const KEPT: u32 = 30;
/// The shortest time for what no event names (yet): it may be on its way here, or just being sent.
const DAY: u64 = 24 * 60 * 60;

/// So many parts of contents, and their size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amount {
    pub parts: u64,
    pub bytes: u64,
}

impl Amount {
    fn add(&mut self, bytes: u64) {
        self.parts += 1;
        self.bytes += bytes;
    }
}

/// What a device keeps beside the folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// The files as they are.
    pub files: Amount,
    /// Versions before that.
    pub old: Amount,
    pub trashed: Amount,
    /// What belongs to no file: left by something that broke off, or not known yet what for.
    pub loose: Amount,
    /// What has arrived of contents that are not whole.
    pub arriving: Amount,
    /// The database with the keys and what was written.
    pub database: u64,
    /// How many days old versions and the trash are kept; none for ever.
    pub days: Option<u32>,
    /// What of it came from others, and how much of that this device takes.
    pub others: Others,
}

/// What this device keeps of what others wrote, against the most it takes (KPR 0012, 21), in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Others {
    /// Names, versions, who may what – as they came.
    pub records: u64,
    /// Contents of files, old versions and the trash with them.
    pub contents: u64,
    /// The most; none: no limit.
    pub most_records: Option<u64>,
    pub most_contents: Option<u64>,
    /// Whether something was left with the others for want of room: it comes once there is some.
    pub records_left: bool,
    pub contents_left: bool,
}

impl Others {
    pub(super) fn of(taken: Taken, room: Room) -> Self {
        Others {
            records: taken.records,
            contents: taken.originals,
            most_records: room.records,
            most_contents: room.originals,
            records_left: taken.records_left,
            contents_left: taken.originals_left,
        }
    }

    /// Whether anything was left.
    pub fn is_full(&self) -> bool {
        self.records_left || self.contents_left
    }
}

/// What is held here, and what for.
struct Held {
    contents: Contents,
    parts: Vec<(Sha256Hash, u64)>,
    /// By the part they are of.
    arriving: Vec<(String, u64)>,
}

impl Held {
    fn read(streams: &Streams, partial: &Path) -> Result<Held> {
        // What is held first: of what is added after that nothing is said.
        let parts = streams.held_originals()?;
        let mut arriving = Vec::new();
        if partial.is_dir() {
            for file in std::fs::read_dir(partial)? {
                let file = file?;
                if let Some(part) = file.file_name().to_str().and_then(|name| name.strip_suffix(".part"))
                    && let Some(about) = there(file.metadata())?
                {
                    arriving.push((part.to_owned(), about.len()));
                }
            }
        }
        Ok(Held { contents: Contents::read(streams)?, parts, arriving })
    }
}

/// None for a file that is gone: a content that has arrived in full leaves its place while this looks.
fn there<T>(found: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// What a device keeps, with what has arrived of others in the directory `partial`.
pub fn usage(streams: &Streams, partial: &Path) -> Result<Usage> {
    let held = Held::read(streams, partial)?;
    let mut usage = Usage::default();
    for (part, size) in &held.parts {
        let what = if held.contents.needed.contains(part) {
            &mut usage.files
        } else if held.contents.old.contains(part) {
            &mut usage.old
        } else if held.contents.trashed.contains(part) {
            &mut usage.trashed
        } else {
            &mut usage.loose
        };
        what.add(*size);
    }
    for (_, size) in &held.arriving {
        usage.arriving.add(*size);
    }
    Ok(usage)
}

/// Removes what has been of no use for `days` (none: for ever), given that `passed` went by since the last time –
/// time in which another device could have asked for something. Current versions are never removed, nor older ones of a
/// file whose current version is not here yet. What no event names stays for a day at least, whatever `days` says.
pub fn sweep(streams: &Streams, state: &State, partial: &Path, passed: Duration, days: Option<u32>) -> Result<Amount> {
    let held = Held::read(streams, partial)?;
    let before = state.unused()?;
    let mut unused: BTreeMap<String, u64> = BTreeMap::new();
    let mut removed = Amount::default();
    // Counted from when it was first seen to be of no use: what came into use again begins anew.
    let age = |name: &str| before.get(name).map_or(0, |age| age.saturating_add(passed.as_secs()));
    let enough = days.map(|days| u64::from(days) * DAY);
    let loose = u64::from(days.unwrap_or(KEPT)).max(1) * DAY;
    for (part, size) in &held.parts {
        if held.contents.needed.contains(part) {
            continue;
        }
        let name = part.to_string();
        let age = age(&name);
        let known = held.contents.old.contains(part) || held.contents.trashed.contains(part);
        if if known { enough.is_some_and(|enough| age >= enough) } else { age >= loose } {
            streams.discard_original(part)?;
            removed.add(*size);
        } else {
            unused.insert(name, age);
        }
    }
    let here: BTreeSet<&Sha256Hash> = held.parts.iter().map(|(part, _)| part).collect();
    let coming: BTreeSet<String> =
        held.contents.needed.iter().filter(|part| !here.contains(part)).map(Sha256Hash::hex).collect();
    for (part, size) in &held.arriving {
        if coming.contains(part) {
            continue;
        }
        let name = format!("{part}.part");
        let age = age(&name);
        if age >= DAY {
            if there(std::fs::remove_file(partial.join(&name)))?.is_some() {
                removed.add(*size);
            }
        } else {
            unused.insert(name, age);
        }
    }
    state.set_unused(&unused)?;
    Ok(removed)
}
