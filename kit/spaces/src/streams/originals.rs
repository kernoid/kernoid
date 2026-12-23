// SPDX-License-Identifier: MIT
//! Originals, and purging a stream with them.

use kernoid_base::{Sha256Hash, SpaceId};
use kernoid_crypt::EncryptionError;
use kernoid_crypt::stream::{Permission, StreamId, StreamKey, Token};

use super::Streams;
use super::client::{Client, Tokens};
use super::outbox::Pending;
use crate::store::streams::StreamBackend;
use crate::{SyncError, relay_error, state_error};

/// The largest part of an original: the relay takes requests of at most 64 MiB.
pub const PART: usize = 16 * 1024 * 1024;

impl<B: StreamBackend> Streams<B> {
    /// Keeps an original in a stream, sealed with its current key, in parts of at most [`PART`] bytes; returns the
    /// parts' identities, in order – what an event names to refer to it. With a store of originals
    /// ([`Streams::with_blobs`]) the parts are kept there and go to the relay through the outbox – the only way in a
    /// space on this device alone; without one, they go to the relay at once.
    pub fn put_original(
        &mut self,
        space: &SpaceId,
        stream: &StreamId,
        bytes: &[u8],
    ) -> Result<Vec<Sha256Hash>, SyncError> {
        self.may(space, Permission::Write)?;
        self.shown(space, stream)?;
        let (generation, key) = self.current(space, stream)?;
        let chunks: Vec<&[u8]> = if bytes.is_empty() { vec![&[][..]] } else { bytes.chunks(PART).collect() };
        if let Some(blobs) = self.blobs.clone() {
            let mut parts = Vec::new();
            for chunk in chunks {
                parts.push(blobs.put(&key.seal_original(self.domain, stream, chunk))?);
            }
            let pending = Pending::Original { parts: parts.iter().map(ToString::to_string).collect() };
            let seq = self.queue(space, stream, &pending)?;
            self.send_now(space, &[seq])?;
            return Ok(parts);
        }
        let (state, keys, _) = self.context(space)?;
        let relay = state.relay.as_deref().ok_or_else(|| {
            state_error("a space on this device alone keeps originals in a store of originals (`Streams::with_blobs`)")
        })?;
        let client = Client::new(&self.transport, relay, self.domain, &keys);
        let write = key.token_text(self.domain, Token::Write, stream, generation);
        let mut parts = Vec::new();
        for chunk in chunks {
            let sealed = key.seal_original(self.domain, stream, chunk);
            let hash = Sha256Hash::of(&sealed);
            client.expect(
                "PUT",
                &format!("/v2/spaces/{space}/streams/{stream}/originals/{hash}"),
                Tokens { write: Some(write.clone()), ..Tokens::default() },
                Some(sealed),
                &[200, 201],
            )?;
            parts.push(hash);
        }
        Ok(parts)
    }

    /// The keys the originals of a stream may be sealed with, the newest first.
    fn keys_for_originals(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<StreamKey>, SyncError> {
        #[cfg(feature = "peer")]
        if self.view(space)?.is_some() {
            return self.keys_of_originals(space, stream);
        }
        Ok(self.store.stream_keys(space, stream)?.into_values().rev().collect())
    }

    /// Those of `parts` that are not in the store of originals here: among peers they have to be fetched first.
    pub fn missing_originals(&self, parts: &[Sha256Hash]) -> Result<Vec<Sha256Hash>, SyncError> {
        let Some(blobs) = &self.blobs else { return Ok(parts.to_vec()) };
        let mut missing = Vec::new();
        for part in parts {
            if !blobs.contains(part)? {
                missing.push(*part);
            }
        }
        Ok(missing)
    }

    /// The parts in the store of originals of this device, whatever they belong to, with their sizes.
    pub fn held_originals(&self) -> Result<Vec<(Sha256Hash, u64)>, SyncError> {
        let Some(blobs) = &self.blobs else { return Ok(Vec::new()) };
        let mut held = Vec::new();
        for part in blobs.list()? {
            held.push((part, blobs.size(&part)?.unwrap_or_default()));
        }
        Ok(held)
    }

    /// Removes a part from this device alone, for good: what refers to it is the caller's concern
    /// ([`Contents`](crate::vault::tree::Contents)), and that others may ask for it. Nothing is written into the space:
    /// other devices keep theirs.
    #[cfg(feature = "peer")]
    pub fn discard_original(&self, part: &Sha256Hash) -> Result<(), SyncError> {
        if let Some(blobs) = &self.blobs {
            blobs.remove(part)?;
        }
        self.rooms.recount_originals();
        Ok(self.peers()?.forget_peer_original(part)?)
    }

    /// The bytes of an original of a stream from its parts: from the store of originals where it holds them, else from
    /// the relay (and kept in the store of originals).
    pub fn original(&self, space: &SpaceId, stream: &StreamId, parts: &[Sha256Hash]) -> Result<Vec<u8>, SyncError> {
        let (state, keys, _) = self.context(space)?;
        let held = self.keys_for_originals(space, stream)?;
        let (generation, key) = self.current(space, stream)?;
        let read = key.token_text(self.domain, Token::Read, stream, generation);
        let mut bytes = Vec::new();
        for hash in parts {
            let sealed = match self.blobs.as_ref().map(|blobs| blobs.get(hash)).transpose()?.flatten() {
                Some(sealed) => sealed,
                None => {
                    let relay = state.relay.as_deref().ok_or_else(|| {
                        state_error(format!("the part {hash} is not on this device, and the space at no relay"))
                    })?;
                    let client = Client::new(&self.transport, relay, self.domain, &keys);
                    let (status, sealed) = client.send(
                        "GET",
                        &format!("/v2/spaces/{space}/streams/{stream}/originals/{hash}"),
                        Tokens { read: Some(read.clone()), ..Tokens::default() },
                        None,
                    )?;
                    if status != 200 {
                        return Err(Client::refused(status, &sealed));
                    }
                    if Sha256Hash::of(&sealed) != *hash {
                        return Err(relay_error("an original that is not the one asked for"));
                    }
                    if let Some(blobs) = &self.blobs {
                        blobs.put(&sealed)?;
                    }
                    sealed
                }
            };
            // Sealed under whichever generation was current then.
            let part = held
                .iter()
                .find_map(|key| key.open_original(self.domain, stream, &sealed).ok())
                .ok_or(SyncError::Encryption(EncryptionError::Decrypt))?;
            bytes.extend_from_slice(&part);
        }
        Ok(bytes)
    }

    /// Removes a stream with its records and originals at the relay (`purge`). Here it is hidden at once and forgotten
    /// when the relay removed it: until then its keys are kept, and newer ones taken, so that a purge that waited goes
    /// through although another device renewed the stream meanwhile. If the relay refuses it for good, the stream shows
    /// again ([`StreamsReport::rejected`](super::StreamsReport::rejected)). A stream that never reached the relay is
    /// only forgotten, with what waits in the outbox for it.
    pub fn purge(&mut self, space: &SpaceId, stream: &StreamId) -> Result<(), SyncError> {
        self.may(space, Permission::Purge)?;
        self.current(space, stream)?;
        if self.is_purging(space, stream)? {
            return Ok(());
        }
        #[cfg(feature = "peer")]
        if self.is_among_peers(space)? {
            return self.purge_among_peers(space, stream);
        }
        let outbox = self.store.outbox(space)?;
        let unsent = outbox.iter().any(|entry| entry.stream == *stream && entry.kind == Pending::Stream.kind());
        if unsent {
            for entry in outbox.iter().filter(|entry| entry.stream == *stream) {
                self.store.dequeue(space, entry.seq)?;
            }
            self.store.remove_stream(space, stream)?;
            return Ok(());
        }
        self.store.set_purging(space, stream, true)?;
        let seq = self.queue(space, stream, &Pending::Purge { generation: None, key: None })?;
        self.send_now(space, &[seq])
    }
}
