// SPDX-License-Identifier: MIT
//! The records of a stream: events, generations, links.

use kernoid_base::log::Event;
use kernoid_base::{Bytes, MAX_SAFE_INTEGER, Object, Sha256Hash, SpaceId, to_canonical_vec, to_root, unsigned};
use serde::{Deserialize, Serialize};

use super::ids::StreamId;
use super::keys::StreamKey;
use super::roster::{Device, DeviceKeyId, PersonKey, Roster};
use crate::pq::{HybridKeys, HybridReceivingKey};
use crate::signed::Signed;
use crate::{Domain, EncryptionError, pq, signed};

// Records of streams

/// What a record of a stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordKind {
    /// An event of the program (`kernoid_base::log::Event`), sealed with the stream's key.
    Event,
    /// A new generation: the key before, sealed with the new one.
    Generation,
    /// The key of a stream below, sealed with this stream's key.
    Link,
    /// The key of a stream, sealed to the person whose stream this is (`generation` names the person's key) – what
    /// a device writes into another person's stream without its key.
    Sealed,
}

/// What a link carries: a stream's key of a generation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkBody {
    pub stream: StreamId,
    pub generation: u32,
    pub key: Bytes,
}

impl std::fmt::Debug for LinkBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkBody")
            .field("stream", &self.stream)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Object for LinkBody {
    const TYPE: &'static str = "link";
}

/// A record of a stream, as the relay keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRecord {
    pub space: SpaceId,
    pub stream: StreamId,
    /// The generation of the key it is sealed with – of the stream, or for `sealed` of the person's key.
    pub generation: u32,
    pub author: DeviceKeyId,
    /// The roster's position the author had seen; a program checks rights there.
    pub at: u64,
    pub kind: RecordKind,
    /// The identity of the record its author wrote into this stream before – none for the first: a chain per device
    /// and stream, by which a reader sees that a record was left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Sha256Hash>,
    #[serde(default, skip_serializing_if = "Bytes::is_empty")]
    pub nonce: Bytes,
    pub ciphertext: Bytes,
    /// SHA-256 over the header (what the encryption is bound to), the nonce and the ciphertext.
    pub id: Sha256Hash,
    pub signature: Bytes,
}

trait EmptyBytes {
    fn is_empty(&self) -> bool;
}

impl EmptyBytes for Bytes {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Object for StreamRecord {
    const TYPE: &'static str = "stream_record";
}

fn record_aad(
    space: &SpaceId,
    stream: &StreamId,
    generation: u32,
    author: &DeviceKeyId,
    at: u64,
    kind: RecordKind,
    previous: Option<&Sha256Hash>,
) -> Vec<u8> {
    let header = serde_json::json!({
        "space": space, "stream": stream, "generation": generation, "author": author, "at": at, "kind": kind,
        "previous": previous,
    });
    to_canonical_vec(&header).expect("a header has a canonical encoding")
}

/// Who writes a record: the device's keys and the roster position it has seen.
#[derive(Debug, Clone, Copy)]
pub struct Writer<'a> {
    pub domain: Domain,
    pub space: &'a SpaceId,
    pub keys: &'a HybridKeys,
    pub at: u64,
    /// The identity of the record this device wrote into the stream before.
    pub previous: Option<Sha256Hash>,
}

impl StreamRecord {
    fn identity(&self) -> Sha256Hash {
        Sha256Hash::of(&[self.aad().as_slice(), &self.nonce.0, &self.ciphertext.0].concat())
    }

    fn finish(mut self, writer: &Writer<'_>) -> Self {
        self.id = self.identity();
        self.signature = Bytes(writer.keys.sign(&unsigned(&self)));
        self
    }

    fn sealed(
        writer: &Writer<'_>,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
        kind: RecordKind,
        plaintext: &[u8],
    ) -> Self {
        let author = writer.keys.verifying().id();
        let aad = record_aad(writer.space, stream, generation, &author, writer.at, kind, writer.previous.as_ref());
        let (nonce, ciphertext) = key.seal(plaintext, &aad);
        StreamRecord {
            space: writer.space.clone(),
            stream: stream.clone(),
            generation,
            author,
            at: writer.at,
            kind,
            previous: writer.previous,
            nonce: Bytes(nonce.to_vec()),
            ciphertext: Bytes(ciphertext),
            id: Sha256Hash([0; 32]),
            signature: Bytes(vec![]),
        }
        .finish(writer)
    }

    /// A signed event ([`crate::signed`], KPR 0013, 1), sealed with the stream's key of `generation`: the record's
    /// author must be the event's signer, or readers pass it over.
    pub fn signed_event(
        writer: &Writer<'_>,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
        event: &Signed,
    ) -> Self {
        Self::sealed(writer, stream, generation, key, RecordKind::Event, &event.to_canonical())
    }

    /// An event, sealed with the stream's key of `generation`.
    pub fn event(writer: &Writer<'_>, stream: &StreamId, generation: u32, key: &StreamKey, event: &Event) -> Self {
        let plaintext = event.to_canonical().expect("an event written here has a canonical encoding");
        Self::sealed(writer, stream, generation, key, RecordKind::Event, &plaintext)
    }

    /// A new generation `generation` of a stream: the key before, sealed with the new key.
    pub fn generation(
        writer: &Writer<'_>,
        stream: &StreamId,
        generation: u32,
        key: &StreamKey,
        previous: &StreamKey,
    ) -> Self {
        Self::sealed(writer, stream, generation, key, RecordKind::Generation, &previous.0)
    }

    /// A link in `stream` (under its key of `generation`) to the key of a stream below.
    pub fn link(writer: &Writer<'_>, stream: &StreamId, generation: u32, key: &StreamKey, body: &LinkBody) -> Self {
        let plaintext = to_root(body).expect("a link has a canonical encoding");
        Self::sealed(writer, stream, generation, key, RecordKind::Link, &plaintext)
    }

    /// A link sealed to a person, written into the person's stream.
    pub fn sealed_link(
        writer: &Writer<'_>,
        person_stream: &StreamId,
        person: &PersonKey,
        body: &LinkBody,
    ) -> Result<Self, EncryptionError> {
        let author = writer.keys.verifying().id();
        let aad = record_aad(
            writer.space,
            person_stream,
            person.generation,
            &author,
            writer.at,
            RecordKind::Sealed,
            writer.previous.as_ref(),
        );
        let plaintext = to_root(body).expect("a link has a canonical encoding");
        let sealed = pq::seal(writer.domain, &HybridReceivingKey(person.receiving.0.clone()), &aad, &plaintext)?;
        Ok(StreamRecord {
            space: writer.space.clone(),
            stream: person_stream.clone(),
            generation: person.generation,
            author,
            at: writer.at,
            kind: RecordKind::Sealed,
            previous: writer.previous,
            nonce: Bytes(vec![]),
            ciphertext: Bytes(sealed),
            id: Sha256Hash([0; 32]),
            signature: Bytes(vec![]),
        }
        .finish(writer))
    }

    /// Whether the identity is that of the ciphertext and the signature is that of the device it names.
    pub fn is_authentic(&self, domain: Domain, author: &Device) -> bool {
        // A position no canonical encoding holds is nobody's.
        self.at <= MAX_SAFE_INTEGER
            && author.id == self.author
            && self.id == self.identity()
            && author.verify(domain, &unsigned(self), &self.signature.0)
    }

    fn aad(&self) -> Vec<u8> {
        record_aad(&self.space, &self.stream, self.generation, &self.author, self.at, self.kind, self.previous.as_ref())
    }

    /// The plaintext of a record sealed with the stream's key.
    pub fn open(&self, key: &StreamKey) -> Result<Vec<u8>, EncryptionError> {
        if self.kind == RecordKind::Sealed {
            return Err(EncryptionError::Format("a record sealed with the stream's key"));
        }
        key.open(&self.nonce.0, &self.ciphertext.0, &self.aad())
    }

    /// The key before, of a `generation` record.
    pub fn open_generation(&self, key: &StreamKey) -> Result<StreamKey, EncryptionError> {
        if self.kind != RecordKind::Generation {
            return Err(EncryptionError::Format("a generation"));
        }
        Ok(StreamKey(self.open(key)?.try_into().map_err(|_| EncryptionError::Decrypt)?))
    }

    /// The link of a `link` record.
    pub fn open_link(&self, key: &StreamKey) -> Result<LinkBody, EncryptionError> {
        if self.kind != RecordKind::Link {
            return Err(EncryptionError::Format("a link"));
        }
        kernoid_base::from_root(&self.open(key)?).map_err(|_| EncryptionError::Format("a link"))
    }

    /// The link of a `sealed` record, with the person's keys of its generation.
    pub fn open_sealed(&self, person: &HybridKeys) -> Result<LinkBody, EncryptionError> {
        if self.kind != RecordKind::Sealed {
            return Err(EncryptionError::Format("a sealed link"));
        }
        let plaintext = person.open(&self.aad(), &self.ciphertext.0)?;
        kernoid_base::from_root(&plaintext).map_err(|_| EncryptionError::Format("a link"))
    }

    /// The canonical event of an `event` record; its device must be the device name its author had at the roster's
    /// position the record names. Or a signed event's canonical encoding ([`crate::signed`]): its signature must be
    /// the record's author's, its device that key's.
    pub fn open_event(&self, key: &StreamKey, roster: &Roster) -> Result<Vec<u8>, EncryptionError> {
        self.open_event_of(roster.domain, key, roster.device_at(&self.author, self.at).as_ref())
    }

    /// [`StreamRecord::open_event`] for a reader who knows the author otherwise – among peers from any valid record of
    /// the roster (KPR 0012, 18).
    pub fn open_event_of(
        &self,
        domain: Domain,
        key: &StreamKey,
        author: Option<&Device>,
    ) -> Result<Vec<u8>, EncryptionError> {
        if self.kind != RecordKind::Event {
            return Err(EncryptionError::Format("an event"));
        }
        let plaintext = self.open(key)?;
        // A signed event (KPR 0013, 1): its signer is the record's author, and its device that key's – the roster's
        // device name is not what it carries.
        if signed::is_signed(&plaintext) {
            let event = Signed::read(&plaintext).map_err(|_| EncryptionError::Format("a signed event"))?;
            let author = author.ok_or(EncryptionError::Signature)?;
            if *event.key() != self.author {
                return Err(EncryptionError::Signature);
            }
            event.verify(domain, &author.verifying_key()).map_err(|_| EncryptionError::Signature)?;
            return Ok(plaintext);
        }
        let event = Event::read(&plaintext)?;
        if author.map(|device| &device.device) != Some(&event.time.device) {
            return Err(EncryptionError::Signature);
        }
        Ok(plaintext)
    }
}
