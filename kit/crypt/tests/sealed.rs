// SPDX-License-Identifier: MIT
//! What the spaces sealed before keeps opening: an envelope of protocol 1, an original, a generation and a link of a
//! stream, and a seed sealed to a hybrid receiving key – written by kernoid-crypt 0.8.6 (`tests/data/sealed-0.8.6.json`,
//! never written again), opened with the keys they were sealed with, and refused when a byte changes.

use std::collections::BTreeMap;

use kernoid_base::{Bytes, SpaceId};
use kernoid_crypt::{
    Domain, EncryptionError, Envelope, SpaceKey,
    pq::{self, HybridKeys},
    stream::{LinkBody, StreamId, StreamKey, StreamRecord},
};
use serde_json::Value;

const D: Domain = Domain::KERNOID;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("data/sealed-0.8.6.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    kernoid_codec::hex::decode(value.as_str().unwrap()).unwrap()
}

fn flip(bytes: &[u8], position: usize) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[position] ^= 0x01;
    changed
}

#[test]
fn envelopes_stay_as_they_were() {
    let fixtures = fixtures();
    let envelope: Envelope = serde_json::from_value(fixtures["envelope"].clone()).unwrap();
    let keys = BTreeMap::from([(3, SpaceKey([7; 32]))]);
    assert_eq!(envelope.open(&keys).unwrap(), b"an original of a space");
    assert_eq!(envelope.open(&BTreeMap::from([(3, SpaceKey([6; 32]))])), Err(EncryptionError::Decrypt));
    let mut short = envelope.clone();
    short.nonce = Bytes(short.nonce.0[1..].to_vec());
    // The identity covers the nonce: a changed nonce is no longer the author's.
    assert_eq!(short.open(&keys), Err(EncryptionError::Signature));
}

#[test]
fn originals_stay_as_they_were() {
    let fixtures = fixtures();
    let stream: StreamId = fixtures["stream"].as_str().unwrap().parse().unwrap();
    let sealed = hex(&fixtures["original"]);
    let key = StreamKey([8; 32]);
    assert_eq!(key.open_original(D, &stream, &sealed).unwrap(), b"the bytes of an original");
    for position in [0, 23, 24, sealed.len() - 1] {
        assert_eq!(key.open_original(D, &stream, &flip(&sealed, position)), Err(EncryptionError::Decrypt));
    }
    assert_eq!(key.open_original(D, &StreamId::generate(), &sealed), Err(EncryptionError::Decrypt));
    assert_eq!(key.open_original(D, &stream, &sealed[..23]), Err(EncryptionError::Format("original")));
    assert_eq!(key.open_original(D, &stream, &sealed[..24]), Err(EncryptionError::Decrypt));
}

#[test]
fn records_of_streams_stay_as_they_were() {
    let fixtures = fixtures();
    let space: SpaceId = fixtures["space"].as_str().unwrap().parse().unwrap();
    let key = StreamKey([9; 32]);

    let generation: StreamRecord = serde_json::from_value(fixtures["generation"].clone()).unwrap();
    assert_eq!(generation.space, space);
    assert_eq!(generation.open_generation(&key).unwrap(), StreamKey([10; 32]));
    assert_eq!(generation.open_generation(&StreamKey([10; 32])), Err(EncryptionError::Decrypt));

    let link: StreamRecord = serde_json::from_value(fixtures["link"].clone()).unwrap();
    let body: LinkBody = link.open_link(&key).unwrap();
    assert_eq!((body.generation, body.key), (4, Bytes(vec![12; 32])));
    let mut changed = link.clone();
    changed.at += 1;
    assert_eq!(changed.open_link(&key), Err(EncryptionError::Decrypt), "the header is bound to the ciphertext");
    changed = link.clone();
    changed.ciphertext = Bytes(flip(&link.ciphertext.0, 0));
    assert_eq!(changed.open_link(&key), Err(EncryptionError::Decrypt));
    changed = link;
    changed.nonce = Bytes(changed.nonce.0[1..].to_vec());
    assert_eq!(changed.open_link(&key), Err(EncryptionError::Format("nonce")));
}

#[test]
fn what_was_sealed_to_a_hybrid_key_stays_as_it_was() {
    let sealed = hex(&fixtures()["pq"]);
    let person = HybridKeys::from_seed(D, [13; 32]);
    assert_eq!(sealed.len(), pq::CIPHERTEXT_LEN + 24 + 25 + 16);
    assert_eq!(person.open(b"a context", &sealed).unwrap(), b"a seed sealed to a person");
    assert_eq!(person.open(b"another context", &sealed), Err(EncryptionError::Decrypt));
    assert_eq!(HybridKeys::from_seed(D, [14; 32]).open(b"a context", &sealed), Err(EncryptionError::Decrypt));
    for position in [0, pq::CIPHERTEXT_LEN, pq::CIPHERTEXT_LEN + 24, sealed.len() - 1] {
        assert_eq!(person.open(b"a context", &flip(&sealed, position)), Err(EncryptionError::Decrypt), "{position}");
    }
    assert_eq!(
        person.open(b"a context", &sealed[..pq::CIPHERTEXT_LEN + 23]),
        Err(EncryptionError::Format("sealed data"))
    );
}
