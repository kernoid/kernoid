// SPDX-License-Identifier: MIT
//! Sealing with a symmetric key – kernoid's one sealing with XChaCha20-Poly1305 (feature `seal`): what the server
//! keeps in object storage and PostgreSQL (kernoid-store's tenant keys, wrapped keys and secrets), erasable payloads
//! (kernoid-privacy), a device's sealed store of vaults (kernoid-spaces).
//!
//! - [`seal`] and [`open`]: one message at once – a random nonce of 24 bytes, then the ciphertext and its tag of 16
//!   bytes; the associated data the caller gives says what and whose it is, so that sealed bytes open nowhere else.
//!   [`seal_detached`] and [`open_detached`] are the same with the nonce kept apart, for formats that carry it in a
//!   field of its own (the envelopes and records of spaces, `crate::stream`, `crate::pq`).
//! - [`chunks`]: the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár 2015) over the same AEAD, for content
//!   cut into segments, each with its own tag – and [`chunks::seal`]/[`chunks::open`] for a message held whole.
//!
//! What a format around the sealed bytes says – kernoid-store's header with its key number and the object's path,
//! the magic of a sealed store of vaults, the place of an erasable member, the fields of a space's envelope – is its
//! owner's; the bytes this module
//! writes for the same key, nonce, associated data and message never change (tests pin them where they are used).
//!
//! **Part of the external audit before 1.0.** Change it only with review, and with tests of what it refuses.

pub mod chunks;

use std::fmt;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

/// The length of a key.
pub const KEY_LEN: usize = 32;
/// The length of the nonce in front of what [`seal`] seals.
pub const NONCE_LEN: usize = 24;
/// The length of the tag after every ciphertext (and every segment of [`chunks`]).
pub const TAG_LEN: usize = 16;

/// Errors say as little as possible: which check failed is no business of a caller.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("no randomness available")]
    Random,
    #[error("not sealed content of a known version")]
    Format,
    #[error("content or key failed authentication")]
    Authentication,
    #[error("a key must be {KEY_LEN} bytes as 64 hex characters")]
    InvalidKey,
}

/// A 256-bit key; zeroed when dropped, never printed.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; KEY_LEN]>);

impl Key {
    /// A new random key.
    pub fn random() -> Result<Self, SealError> {
        let mut bytes = Zeroizing::new([0; KEY_LEN]);
        getrandom::fill(bytes.as_mut()).map_err(|_| SealError::Random)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// From a slice of exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; KEY_LEN]>::try_from(bytes).ok().map(Self::from_bytes)
    }

    /// From 64 hexadecimal digits of either case, with white space around them.
    pub fn from_hex(hex: &str) -> Result<Self, SealError> {
        let mut bytes = Zeroizing::new([0; KEY_LEN]);
        kernoid_codec::hex::decode_to_slice(hex.trim(), bytes.as_mut()).map_err(|_| SealError::InvalidKey)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        let key = <&chacha20poly1305::Key>::try_from(self.0.as_slice()).expect("KEY_LEN is the key size of XChaCha20");
        XChaCha20Poly1305::new(key)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(***)")
    }
}

fn random<const N: usize>() -> Result<[u8; N], SealError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| SealError::Random)?;
    Ok(bytes)
}

/// Seals `plaintext` with `key`, bound to `aad` – what it is and whose it is: a random nonce of [`NONCE_LEN`] bytes,
/// then the ciphertext and its tag.
pub fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
    seal_with_nonce(key, &random()?, aad, plaintext)
}

/// [`seal`] with a given nonce – only for [`seal`] and the tests that pin the format: a nonce must never be used
/// twice with one key.
pub(crate) fn seal_with_nonce(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let sealed = seal_detached_with_nonce(key, nonce, aad, plaintext)?;
    Ok([&nonce[..], &sealed].concat())
}

/// [`seal`] with the nonce kept apart: the random nonce, and the ciphertext with its tag – the same bytes [`seal`]
/// writes after the nonce.
pub fn seal_detached(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<([u8; NONCE_LEN], Vec<u8>), SealError> {
    let nonce = random()?;
    let sealed = seal_detached_with_nonce(key, &nonce, aad, plaintext)?;
    Ok((nonce, sealed))
}

fn seal_detached_with_nonce(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    key.cipher().encrypt(&XNonce::from(*nonce), Payload { msg: plaintext, aad }).map_err(|_| SealError::Authentication)
}

/// Opens what [`seal`] sealed with the same key and `aad`.
pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN).ok_or(SealError::Format)?;
    open_detached(key, nonce, aad, ciphertext)
}

/// Opens what [`seal_detached`] sealed with the same key and `aad`, its nonce of [`NONCE_LEN`] bytes given apart;
/// a nonce of another length is [`SealError::Format`].
pub fn open_detached(key: &Key, nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let nonce = <&XNonce>::try_from(nonce).map_err(|_| SealError::Format)?;
    key.cipher()
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| SealError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        kernoid_codec::hex::decode(text).unwrap()
    }

    /// The AEAD under [`seal`]: XChaCha20-Poly1305's test vector of draft-irtf-cfrg-xchacha-03, A.3.1.
    #[test]
    fn the_aead_is_xchacha20_poly1305() {
        let key = Key::from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
        let nonce: [u8; NONCE_LEN] = hex("404142434445464748494a4b4c4d4e4f5051525354555657").try_into().unwrap();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, \
                          sunscreen would be it.";
        let sealed = seal_with_nonce(&key, &nonce, &aad, plaintext).unwrap();
        let expected = hex(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49",
        ));
        assert_eq!(&sealed[..NONCE_LEN], &nonce);
        assert_eq!(&sealed[NONCE_LEN..], &expected[..]);
        assert_eq!(open(&key, &aad, &sealed).unwrap().as_slice(), plaintext);
    }

    #[test]
    fn sealed_bytes_are_bound_to_key_and_associated_data() {
        let key = Key::random().unwrap();
        let sealed = seal(&key, b"signing-key/instance-1/kid-1", b"private").unwrap();
        assert_eq!(sealed.len(), NONCE_LEN + 7 + TAG_LEN);
        assert_eq!(open(&key, b"signing-key/instance-1/kid-1", &sealed).unwrap().as_slice(), b"private");
        assert_eq!(open(&key, b"signing-key/instance-2/kid-1", &sealed), Err(SealError::Authentication));
        assert_eq!(
            open(&Key::random().unwrap(), b"signing-key/instance-1/kid-1", &sealed),
            Err(SealError::Authentication)
        );
        assert_ne!(sealed, seal(&key, b"signing-key/instance-1/kid-1", b"private").unwrap());
    }

    #[test]
    fn changed_or_short_bytes_are_refused() {
        let key = Key::random().unwrap();
        let sealed = seal(&key, b"A", b"message").unwrap();
        for position in [0, NONCE_LEN - 1, NONCE_LEN, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[position] ^= 0x80;
            assert_eq!(open(&key, b"A", &changed), Err(SealError::Authentication), "byte {position}");
        }
        assert_eq!(open(&key, b"A", &sealed[..NONCE_LEN - 1]), Err(SealError::Format));
        assert_eq!(open(&key, b"A", &sealed[..NONCE_LEN + TAG_LEN - 1]), Err(SealError::Authentication));
        assert_eq!(open(&key, b"A", &sealed[..sealed.len() - 1]), Err(SealError::Authentication));
        assert_eq!(open(&key, b"A", &[&sealed[..], &[0]].concat()), Err(SealError::Authentication));
    }

    #[test]
    fn detached_is_the_same_with_the_nonce_apart() {
        let key = Key::from_bytes([3; KEY_LEN]);
        let (nonce, ciphertext) = seal_detached(&key, b"A", b"message").unwrap();
        assert_eq!(ciphertext.len(), 7 + TAG_LEN);
        assert_eq!([&nonce[..], &ciphertext].concat(), seal_with_nonce(&key, &nonce, b"A", b"message").unwrap());
        assert_eq!(open_detached(&key, &nonce, b"A", &ciphertext).unwrap().as_slice(), b"message");
        assert_eq!(open(&key, b"A", &[&nonce[..], &ciphertext].concat()).unwrap().as_slice(), b"message");
        assert_eq!(open_detached(&key, &nonce, b"B", &ciphertext), Err(SealError::Authentication));
        assert_eq!(open_detached(&key, &nonce[1..], b"A", &ciphertext), Err(SealError::Format));
        assert_eq!(open_detached(&key, &[&nonce[..], &[0]].concat(), b"A", &ciphertext), Err(SealError::Format));
        assert_eq!(open_detached(&key, &nonce, b"A", &ciphertext[..TAG_LEN - 1]), Err(SealError::Authentication));
        assert_ne!(seal_detached(&key, b"A", b"message").unwrap().0, nonce);
    }

    #[test]
    fn keys() {
        let key = Key::from_hex(&"0f".repeat(KEY_LEN)).unwrap();
        assert_eq!(key.as_bytes(), &[0x0f; KEY_LEN]);
        assert_eq!(Key::from_hex(&format!(" {}\n", "0F".repeat(KEY_LEN))).unwrap().as_bytes(), &[0x0f; KEY_LEN]);
        for bad in ["", "00", &"0g".repeat(KEY_LEN), &"00".repeat(KEY_LEN + 1), &"0".repeat(2 * KEY_LEN - 1)] {
            assert_eq!(Key::from_hex(bad).unwrap_err(), SealError::InvalidKey);
        }
        assert_eq!(format!("{key:?}"), "Key(***)");
        assert!(Key::from_slice(&[0; KEY_LEN - 1]).is_none());
        assert_eq!(Key::from_slice(&[9; KEY_LEN]).unwrap().as_bytes(), &[9; KEY_LEN]);
        assert_ne!(Key::random().unwrap().as_bytes(), Key::random().unwrap().as_bytes());
    }
}
