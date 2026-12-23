// SPDX-License-Identifier: AGPL-3.0-or-later
//! Encryption of content before it leaves kernoid (whitepaper, Security: "a key per tenant"), on the kit's one
//! sealing, `kernoid_crypt::seal` – this module is what the store makes of it: the main key and the tenant keys it
//! wraps, and the format of sealed objects.
//!
//! - The **main key** comes from the configuration. It only wraps tenant keys; losing it loses all content.
//! - Each tenant has **tenant keys** (random, 256 bit), stored wrapped by the main key in `tenant_keys`, numbered from
//!   1. Wrapping binds the key to its tenant and number, so a wrapped key cannot be moved to another tenant.
//! - **Content** is encrypted with XChaCha20-Poly1305 in the STREAM construction (Hoang, Reyhanitabar, Rogaway,
//!   Vizár 2015; kernoid's own, `kernoid_crypt::seal::chunks`) in chunks of 64 KiB, each with its own tag; the last
//!   chunk is marked.
//!   Every chunk authenticates the header and the object's path, so reordering, truncating, extending or moving an
//!   object to another path or tenant is detected.
//!
//! Sealed format, version 1:
//!
//! ```text
//! "KRNO" | version 1 (1 byte) | key number (u32, big endian) | stream nonce (19 random bytes) | chunks …
//! chunk: ciphertext of 64 KiB plaintext + 16-byte tag; the last chunk has less than 64 KiB (possibly none)
//! ```
//!
//! Secrets kernoid must read again (signing keys, client secrets) are sealed with `kernoid_crypt::seal::seal`, bound
//! to a context saying what and whose they are – through [`crate::keys::MainKeys::seal_secret`] with the main keys.

use sha2::{Digest, Sha256};

use kernoid_crypt::seal::{self as sealing, TAG_LEN, chunks};
pub use kernoid_crypt::seal::{KEY_LEN, Key, SealError};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"KRNO";
const VERSION: u8 = 1;
const STREAM_NONCE_LEN: usize = chunks::NONCE_PREFIX_LEN;
const HEADER_LEN: usize = MAGIC.len() + 1 + 4 + STREAM_NONCE_LEN;
const CHUNK: usize = 64 * 1024;
const TAG: usize = TAG_LEN;
const WRAP_CONTEXT: &[u8] = b"kernoid/tenant-key/v1";

fn random<const N: usize>() -> Result<[u8; N], SealError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| SealError::Random)?;
    Ok(bytes)
}

/// Identifies a main key without revealing it: the first 8 bytes of SHA-256 over a fixed context and the key.
pub fn fingerprint(key: &Key) -> [u8; 8] {
    let digest = Sha256::new().chain_update(b"kernoid/main-key-fingerprint/v1").chain_update(key.as_bytes()).finalize();
    digest[..8].try_into().expect("SHA-256 is longer than 8 bytes")
}

pub(crate) fn wrap_aad(tenant: Uuid, number: u32) -> Vec<u8> {
    [WRAP_CONTEXT, tenant.as_bytes(), &number.to_be_bytes()].concat()
}

/// Wraps tenant key `key` (number `number` of `tenant`) with the main key: nonce followed by ciphertext and tag.
pub fn wrap(main: &Key, tenant: Uuid, number: u32, key: &Key) -> Result<Vec<u8>, SealError> {
    sealing::seal(main, &wrap_aad(tenant, number), key.as_bytes())
}

/// Unwraps a key made by [`wrap`] for the same tenant and number.
pub fn unwrap(main: &Key, tenant: Uuid, number: u32, wrapped: &[u8]) -> Result<Key, SealError> {
    let plain: Zeroizing<Vec<u8>> = sealing::open(main, &wrap_aad(tenant, number), wrapped)?;
    Key::from_slice(&plain).ok_or(SealError::Format)
}

/// Encrypts `plaintext`, stored at `path`, with tenant key number `number`.
pub fn seal(key: &Key, number: u32, path: &str, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
    seal_with_nonce(key, number, path, &random()?, plaintext)
}

/// [`seal`] with a given stream nonce – only for [`seal`] and the tests that pin the format.
fn seal_with_nonce(
    key: &Key,
    number: u32,
    path: &str,
    stream_nonce: &[u8; STREAM_NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&number.to_be_bytes());
    header.extend_from_slice(stream_nonce);
    // Segments M_i are the full chunks, the last one M_{m−1} what is left (possibly nothing); A is the header and
    // the path.
    let aad = [&header[..], path.as_bytes()].concat();
    let sealed = chunks::seal(key, *stream_nonce, &aad, CHUNK, plaintext)?;
    Ok([header, sealed].concat())
}

/// The tenant key number `sealed` was encrypted with.
pub fn key_number(sealed: &[u8]) -> Result<u32, SealError> {
    if sealed.len() < HEADER_LEN + TAG || &sealed[..4] != MAGIC || sealed[4] != VERSION {
        return Err(SealError::Format);
    }
    Ok(u32::from_be_bytes(sealed[5..9].try_into().map_err(|_| SealError::Format)?))
}

/// Decrypts content made by [`seal`] for the same `path`, with the key named by [`key_number`].
pub fn open(key: &Key, path: &str, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
    key_number(sealed)?;
    let (header, rest) = sealed.split_at(HEADER_LEN);
    let stream_nonce = header[HEADER_LEN - STREAM_NONCE_LEN..].try_into().map_err(|_| SealError::Format)?;
    let aad = [header, path.as_bytes()].concat();
    chunks::open(key, stream_nonce, &aad, CHUNK, rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "tenants/00000000-0000-0000-0000-000000000001/mail/1";

    fn content(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn round_trip_at_chunk_boundaries() {
        let key = Key::random().unwrap();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 7] {
            let plain = content(len);
            let sealed = seal(&key, 7, PATH, &plain).unwrap();
            assert_eq!(key_number(&sealed).unwrap(), 7);
            assert_eq!(open(&key, PATH, &sealed).unwrap(), plain, "{len}");
            if len >= 16 {
                assert!(!sealed.windows(16).any(|window| window == &plain[..16]), "plaintext visible at {len}");
            }
        }
    }

    /// Content sealed in format version 1 before kernoid had its own STREAM (by aead-stream 0.6.0, `StreamBE32`, in
    /// the commit "Store: fixtures of sealed content in format 1" – never written again), in `src/crypto/testdata/`:
    /// what is stored must keep opening, and the same inputs must seal to the same bytes.
    struct Fixture {
        name: &'static str,
        key: &'static str,
        number: u32,
        path: &'static str,
        len: usize,
    }

    const KEY_A: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const KEY_B: &str = "f0e1d2c3b4a5968778695a4b3c2d1e0fffeeddccbbaa99887766554433221100";

    const FIXTURES: &[Fixture] = &[
        Fixture { name: "empty", key: KEY_A, number: 1, path: PATH, len: 0 },
        Fixture { name: "one-byte", key: KEY_A, number: 2, path: "tenants/a/files/1", len: 1 },
        Fixture { name: "chunk-minus-one", key: KEY_A, number: 1, path: PATH, len: CHUNK - 1 },
        Fixture { name: "one-chunk", key: KEY_B, number: 3, path: PATH, len: CHUNK },
        Fixture { name: "chunk-plus-one", key: KEY_A, number: 1, path: "tenants/b/mail/2", len: CHUNK + 1 },
        Fixture { name: "two-chunks", key: KEY_B, number: 1, path: PATH, len: 2 * CHUNK },
        Fixture { name: "short-last", key: KEY_B, number: u32::MAX, path: "tenants/ü/files/ä b", len: 3 * CHUNK + 7 },
    ];

    fn fixture_path(name: &str) -> std::path::PathBuf {
        [env!("CARGO_MANIFEST_DIR"), "src/crypto/testdata", &format!("{name}.sealed")].iter().collect()
    }

    fn fixture_nonce(index: usize) -> [u8; STREAM_NONCE_LEN] {
        std::array::from_fn(|i| (i * 13 + index * 7) as u8)
    }

    #[test]
    fn stored_content_keeps_opening_and_seals_the_same() {
        for (index, fixture) in FIXTURES.iter().enumerate() {
            let key = Key::from_hex(fixture.key).unwrap();
            let stored = std::fs::read(fixture_path(fixture.name)).unwrap();
            assert_eq!(key_number(&stored).unwrap(), fixture.number, "{}", fixture.name);
            assert_eq!(open(&key, fixture.path, &stored).unwrap(), content(fixture.len), "{}", fixture.name);
            let sealed =
                seal_with_nonce(&key, fixture.number, fixture.path, &fixture_nonce(index), &content(fixture.len))
                    .unwrap();
            assert!(sealed == stored, "{} seals differently", fixture.name);
        }
    }

    #[test]
    fn every_sealing_is_different() {
        let key = Key::random().unwrap();
        assert_ne!(seal(&key, 1, PATH, b"same").unwrap(), seal(&key, 1, PATH, b"same").unwrap());
    }

    #[test]
    fn tampering_is_detected() {
        let key = Key::random().unwrap();
        let plain = content(2 * CHUNK + 100);
        let sealed = seal(&key, 1, PATH, &plain).unwrap();

        for position in [0, 4, 5, 9, HEADER_LEN, HEADER_LEN + CHUNK + 3, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[position] ^= 1;
            assert!(open(&key, PATH, &changed).is_err(), "byte {position}");
        }
        // Cut at a chunk boundary, cut inside a chunk, extended, or chunks swapped.
        assert!(open(&key, PATH, &sealed[..HEADER_LEN + CHUNK + TAG]).is_err());
        assert!(open(&key, PATH, &sealed[..sealed.len() - 1]).is_err());
        assert!(open(&key, PATH, &[&sealed[..], &[0; 16]].concat()).is_err());
        let first = HEADER_LEN..HEADER_LEN + CHUNK + TAG;
        let second = HEADER_LEN + CHUNK + TAG..HEADER_LEN + 2 * (CHUNK + TAG);
        let swapped =
            [&sealed[..HEADER_LEN], &sealed[second], &sealed[first], &sealed[HEADER_LEN + 2 * (CHUNK + TAG)..]]
                .concat();
        assert_eq!(open(&key, PATH, &swapped), Err(SealError::Authentication));
    }

    #[test]
    fn broken_streams_are_refused() {
        let key = Key::random().unwrap();
        let sealed = seal(&key, 1, PATH, &content(3 * CHUNK + 5)).unwrap();
        let header = &sealed[..HEADER_LEN];
        let chunks: Vec<&[u8]> = sealed[HEADER_LEN..].chunks(CHUNK + TAG).collect();
        assert_eq!(chunks.len(), 4);
        let stream = |parts: &[&[u8]]| [&[header][..], parts].concat().concat();
        assert_eq!(open(&key, PATH, &stream(&chunks)).unwrap(), content(3 * CHUNK + 5));

        let refused = [
            ("last chunk missing", stream(&chunks[..3])),
            ("last two chunks missing", stream(&chunks[..2])),
            ("a chunk missing", stream(&[chunks[0], chunks[2], chunks[3]])),
            ("a chunk repeated", stream(&[chunks[0], chunks[0], chunks[1], chunks[2], chunks[3]])),
            ("chunks reordered", stream(&[chunks[1], chunks[0], chunks[2], chunks[3]])),
            ("the last chunk repeated", stream(&[chunks[0], chunks[1], chunks[2], chunks[3], chunks[3]])),
            ("the last chunk moved forward", stream(&[chunks[3], chunks[0], chunks[1], chunks[2]])),
            ("a full chunk as the last one", stream(&[chunks[0], chunks[1], chunks[2], chunks[0]])),
            ("only the last chunk", stream(&[chunks[3]])),
        ];
        for (what, changed) in refused {
            assert_eq!(open(&key, PATH, &changed), Err(SealError::Authentication), "{what}");
        }
        assert_eq!(open(&key, PATH, header), Err(SealError::Format), "header alone");

        // Every bit of the header and of each chunk's ciphertext and tag is authenticated.
        for position in [5, 9, 27, HEADER_LEN + 1, HEADER_LEN + CHUNK + 1, sealed.len() - TAG, sealed.len() - 6] {
            for bit in [0, 7] {
                let mut changed = sealed.clone();
                changed[position] ^= 1 << bit;
                assert!(open(&key, PATH, &changed).is_err(), "byte {position} bit {bit}");
            }
        }
        // Another stream's chunk at the same position does not open: N differs.
        let other = seal(&key, 1, PATH, &content(3 * CHUNK + 5)).unwrap();
        let spliced = [&sealed[..HEADER_LEN + CHUNK + TAG], &other[HEADER_LEN + CHUNK + TAG..]].concat();
        assert_eq!(open(&key, PATH, &spliced), Err(SealError::Authentication));
    }

    #[test]
    fn content_is_bound_to_its_path_and_key() {
        let key = Key::random().unwrap();
        let sealed = seal(&key, 1, PATH, b"hello").unwrap();
        let other_path = "tenants/00000000-0000-0000-0000-000000000002/mail/1";
        assert_eq!(open(&key, other_path, &sealed), Err(SealError::Authentication));
        assert_eq!(open(&Key::random().unwrap(), PATH, &sealed), Err(SealError::Authentication));
        assert_eq!(key_number(b"not sealed at all, just text"), Err(SealError::Format));
    }

    #[test]
    fn wrapped_keys_are_bound_to_tenant_and_number() {
        let main = Key::random().unwrap();
        let key = Key::random().unwrap();
        let tenant = Uuid::from_u128(1);
        let wrapped = wrap(&main, tenant, 1, &key).unwrap();
        let unwrapped = unwrap(&main, tenant, 1, &wrapped).unwrap();
        assert_eq!(unwrapped.as_bytes(), key.as_bytes());
        assert!(unwrap(&main, Uuid::from_u128(2), 1, &wrapped).is_err());
        assert!(unwrap(&main, tenant, 2, &wrapped).is_err());
        assert!(unwrap(&Key::random().unwrap(), tenant, 1, &wrapped).is_err());
    }

    #[test]
    fn fingerprints_tell_keys_apart() {
        let (a, b) = (Key::random().unwrap(), Key::random().unwrap());
        assert_eq!(fingerprint(&a), fingerprint(&a.clone()));
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert!(!a.as_bytes().windows(8).any(|window| window == fingerprint(&a)));
    }

    /// Main keys, tenant keys and secrets sealed before the store's sealing moved into kernoid-crypt (written by
    /// `crypto::wrap` and `crypto::seal_secret` of kernoid-store 0.8.6): they must keep opening.
    const SEALED_SECRET: &str =
        "8e880cd3ee8dd0b9c1d202d5237390c2da4321de004be02792177c0614d5438a765bc46aa58358b829e23bbc95ebe01347ea097d91";
    const WRAPPED_KEY: &str = concat!(
        "55c7a38a114e1b19b691f542bc2177c898062082f3b72bf471a84b182f405eb5a49105cd5a5df04ac3dfddd113357acbe657ac3aa3bf",
        "ec8dd52254caeb1696789a19be511d2f2c65",
    );

    fn hex(text: &str) -> Vec<u8> {
        kernoid_codec::hex::decode(text).unwrap()
    }

    #[test]
    fn secrets_and_wrapped_keys_sealed_before_keep_opening() {
        let main = Key::from_hex(KEY_A).unwrap();
        let opened = sealing::open(&main, b"kernoid/signing-key/v1/instance/kid", &hex(SEALED_SECRET)).unwrap();
        assert_eq!(opened.as_slice(), b"a private key");
        let tenant = Uuid::from_u128(0x0123_4567_89ab_cdef);
        let unwrapped = unwrap(&main, tenant, 3, &hex(WRAPPED_KEY)).unwrap();
        assert_eq!(unwrapped.as_bytes(), Key::from_hex(KEY_B).unwrap().as_bytes());
        assert_eq!(unwrap(&main, tenant, 2, &hex(WRAPPED_KEY)).unwrap_err(), SealError::Authentication);
        assert_eq!(unwrap(&main, tenant, 3, &hex(WRAPPED_KEY)[..20]).unwrap_err(), SealError::Format);
        // A wrapped key is a sealing of the key's bytes, bound to tenant and number.
        let sealed = sealing::seal(&main, &wrap_aad(tenant, 3), b"too short for a key").unwrap();
        assert_eq!(unwrap(&main, tenant, 3, &sealed).unwrap_err(), SealError::Format);
    }
}
