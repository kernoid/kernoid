// SPDX-License-Identifier: MIT
//! The streams a device follows as a source (KPR 0017, 3.1): each stream of a space is a document `<space>/<stream>`,
//! its stamp the events the device holds of it ([`kernoid_spaces::store::Store::stream_stamps`]); the scope is the
//! space. The program's indexer reads the stream's events ([`kernoid_spaces::streams::Streams::log`]) and makes the
//! document – or none, for streams that are not documents of its own.
//!
//! A space whose streams did not change since the last round costs one query; a space the device left or forgot is
//! removed from the index with all its documents.

use std::collections::BTreeMap;

use kernoid_base::{Sha256Hash, SpaceId};
use kernoid_crypt::stream::StreamId;
use kernoid_spaces::streams::Streams;

use crate::source::{Change, Changes, Source, SourceError};

/// A document's id of a stream.
pub fn id(space: &SpaceId, stream: &StreamId) -> String {
    format!("{}/{}", space.as_str(), stream.as_str())
}

/// The space and stream of a document's id.
pub fn parse_id(id: &str) -> Option<(SpaceId, StreamId)> {
    let (space, stream) = id.split_once('/')?;
    Some((space.parse().ok()?, stream.parse().ok()?))
}

/// The streams of some spaces of a device.
#[derive(Debug)]
pub struct StreamSource<'a> {
    streams: &'a Streams,
    /// `None`: every space of the device.
    spaces: Option<Vec<SpaceId>>,
}

impl<'a> StreamSource<'a> {
    /// The streams of every space on the device.
    pub fn all(streams: &'a Streams) -> Self {
        StreamSource { streams, spaces: None }
    }

    /// The streams of these spaces.
    pub fn of(streams: &'a Streams, spaces: Vec<SpaceId>) -> Self {
        StreamSource { streams, spaces: Some(spaces) }
    }
}

fn failed(error: impl std::fmt::Display) -> SourceError {
    SourceError(error.to_string())
}

/// The stamps of a space's streams, and their digest.
pub(crate) fn stamps(streams: &Streams, space: &SpaceId) -> Result<(Vec<(StreamId, String)>, String), SourceError> {
    let stamps = streams.store().stream_stamps(space).map_err(failed)?;
    let mut all = String::new();
    for (stream, stamp) in &stamps {
        all.push_str(stream.as_str());
        all.push(' ');
        all.push_str(stamp);
        all.push('\n');
    }
    Ok((stamps, Sha256Hash::of(all.as_bytes()).to_string()))
}

impl Source for StreamSource<'_> {
    /// Per space, the digest of its streams' stamps when it was last listed.
    type Cursor = BTreeMap<String, String>;

    fn changes(&self, cursor: Option<&Self::Cursor>, _limit: usize) -> Result<Changes<Self::Cursor>, SourceError> {
        let on_device = self.streams.spaces().map_err(failed)?;
        let spaces: Vec<SpaceId> = match &self.spaces {
            Some(spaces) => spaces.iter().filter(|s| on_device.contains(s)).cloned().collect(),
            None => on_device,
        };
        let before = cursor.cloned().unwrap_or_default();
        let mut after = BTreeMap::new();
        let mut changes = Vec::new();
        let mut complete = Vec::new();
        for space in &spaces {
            let (stamps, digest) = stamps(self.streams, space)?;
            if before.get(space.as_str()) != Some(&digest) {
                changes.extend(
                    stamps.iter().map(|(stream, stamp)| Change { id: id(space, stream), stamp: Some(stamp.clone()) }),
                );
                complete.push(space.as_str().to_owned());
            }
            after.insert(space.as_str().to_owned(), digest);
        }
        // Spaces gone from the device (or from those asked for): nothing of them is left.
        for gone in before.keys().filter(|s| !after.contains_key(*s)) {
            complete.push(gone.clone());
        }
        Ok(Changes { changes, cursor: after, more: false, complete })
    }
}
