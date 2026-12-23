// SPDX-License-Identifier: MIT
//! How much of others' a device takes in for a space among peers (KPR 0012, 21): a setting of the program. What does not
//! fit is left with the others – neither refused nor marked as read –, and taken once there is room.

use std::collections::BTreeMap;
use std::sync::Mutex;

use kernoid_base::{Sha256Hash, SpaceId};
use kernoid_crypt::stream::{DeviceKeyId, StreamId};

use super::Streams;
use crate::SyncError;
use crate::store::streams::StreamBackend;

/// What ends a stream, or says how far a removed device's records count, is taken this far beyond the limit: it is what
/// makes room.
const RESERVE: u64 = 16 << 20;

/// The most a device keeps of what others wrote into one space, in bytes; none for no limit. What this device writes
/// itself is never refused, and does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// Of records, as they travel; the database takes about twice as much for them.
    pub records: Option<u64>,
    /// Of parts of originals fetched from others.
    pub originals: Option<u64>,
}

impl Default for Room {
    fn default() -> Self {
        Room { records: Some(1 << 30), originals: Some(100 << 30) }
    }
}

/// How a space stands to the limit ([`PeerStatus::room`](super::PeerStatus)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Taken {
    /// What others wrote and is kept here, in bytes.
    pub records: u64,
    pub originals: u64,
    /// Whether records, or originals this device wants, were left with others for want of room.
    pub records_left: bool,
    pub originals_left: bool,
}

#[derive(Debug, Default)]
struct OfSpace {
    /// Of this device, and what the records of others take: counted once, and kept up.
    counted: Option<(DeviceKeyId, u64)>,
    originals: Option<u64>,
    /// The smallest record left.
    record: Option<u64>,
    /// The parts left, with their size.
    parts: BTreeMap<(StreamId, Sha256Hash), u64>,
}

#[derive(Debug, Default)]
pub(super) struct Rooms {
    room: Room,
    spaces: Mutex<BTreeMap<SpaceId, OfSpace>>,
}

impl Rooms {
    fn at<T>(&self, space: &SpaceId, work: impl FnOnce(&mut OfSpace) -> T) -> T {
        work(self.spaces.lock().expect("no panic while held").entry(space.clone()).or_default())
    }

    /// What is kept changed otherwise than by taking a record: it is counted anew.
    pub(super) fn recount(&self, space: &SpaceId) {
        self.at(space, |known| (known.counted, known.originals) = (None, None));
    }

    /// Originals came or went, in whatever space.
    pub(super) fn recount_originals(&self) {
        let mut spaces = self.spaces.lock().expect("no panic while held");
        spaces.values_mut().for_each(|known| known.originals = None);
    }
}

fn fits(used: u64, more: u64, limit: Option<u64>) -> bool {
    limit.is_none_or(|limit| used.saturating_add(more) <= limit)
}

impl<B: StreamBackend> Streams<B> {
    /// Sets how much of others' is taken in for each space. A lower limit removes nothing.
    pub fn set_room(&mut self, room: Room) {
        self.rooms.room = room;
    }

    pub fn room(&self) -> Room {
        self.rooms.room
    }

    fn counted(&self, space: &SpaceId) -> Result<(DeviceKeyId, u64), SyncError> {
        if let Some(counted) = self.rooms.at(space, |known| known.counted) {
            return Ok(counted);
        }
        let me = self.device_id(space)?;
        let counted = (me, self.peers()?.size_of_records(space, &me)?);
        self.rooms.at(space, |known| known.counted = Some(counted));
        Ok(counted)
    }

    fn counted_originals(&self, space: &SpaceId) -> Result<u64, SyncError> {
        if let Some(counted) = self.rooms.at(space, |known| known.originals) {
            return Ok(counted);
        }
        let counted = self.peers()?.size_of_originals(space)?;
        self.rooms.at(space, |known| known.originals = Some(counted));
        Ok(counted)
    }

    /// Whether there is room for a record; if not, that is noted.
    pub(super) fn has_room_for_record(
        &self,
        space: &SpaceId,
        author: &DeviceKeyId,
        size: u64,
        makes_room: bool,
    ) -> Result<bool, SyncError> {
        let (me, used) = self.counted(space)?;
        let limit = self.rooms.room.records.map(|limit| if makes_room { limit.saturating_add(RESERVE) } else { limit });
        let has = *author == me || fits(used, size, limit);
        if !has {
            self.rooms.at(space, |known| known.record = Some(known.record.map_or(size, |least| least.min(size))));
        }
        Ok(has)
    }

    /// Counts a record that was taken.
    pub(super) fn count_record(&self, space: &SpaceId, author: &DeviceKeyId, size: u64) {
        self.rooms.at(space, |known| {
            if let Some((me, used)) = &mut known.counted
                && me != author
            {
                *used += size;
            }
        });
    }

    /// Whether a record of this size, left before, would be taken now.
    pub(crate) fn has_room_again(&self, space: &SpaceId, size: u64) -> Result<bool, SyncError> {
        Ok(fits(self.counted(space)?.1, size, self.rooms.room.records))
    }

    /// Whether there is room for a part of an original; if not, that is noted. Without a size: as far as is known.
    pub(crate) fn has_room_for_part(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        part: &Sha256Hash,
        size: Option<u64>,
    ) -> Result<bool, SyncError> {
        let place = (stream.clone(), *part);
        let Some(size) = size.or_else(|| self.rooms.at(space, |known| known.parts.get(&place).copied())) else {
            return Ok(true);
        };
        // One that was fetched before and got lost counts already.
        let had = self.peers()?.size_of_original(space, stream, part)?;
        let has = fits(self.counted_originals(space)?.saturating_sub(had), size, self.rooms.room.originals);
        self.rooms.at(space, |known| if has { known.parts.remove(&place) } else { known.parts.insert(place, size) });
        Ok(has)
    }

    /// The parts of a stream that were left are not wanted any more.
    pub(crate) fn forget_left(&self, space: &SpaceId, stream: &StreamId) {
        self.rooms.at(space, |known| known.parts.retain(|(of, _), _| of != stream));
    }

    pub(super) fn room_taken(&self, space: &SpaceId) -> Result<Taken, SyncError> {
        let (records, originals) = (self.counted(space)?.1, self.counted_originals(space)?);
        let room = self.rooms.room;
        Ok(self.rooms.at(space, |known| {
            known.record = known.record.filter(|size| !fits(records, *size, room.records));
            known.parts.retain(|_, size| !fits(originals, *size, room.originals));
            Taken { records, originals, records_left: known.record.is_some(), originals_left: !known.parts.is_empty() }
        }))
    }
}
