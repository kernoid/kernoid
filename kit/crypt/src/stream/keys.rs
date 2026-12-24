// SPDX-License-Identifier: MIT
//! A stream's key and what derives from it: the tokens a relay checks, originals; the proof of a recovery code.

use std::fmt;

use hkdf::Hkdf;
use kernoid_base::{Bytes, Sha256Hash, SpaceId, base64url, random};
use sha2::Sha256;
use zeroize::Zeroize as _;

use super::ids::{PersonId, StreamId};
use super::roster::Roster;
use crate::pq::HybridKeys;
use crate::{Domain, EncryptionError, open_apart, seal, seal_apart};

/// The key of one generation of a stream: 32 random bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct StreamKey(pub [u8; 32]);

impl Drop for StreamKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamKey(…)")
    }
}

/// Which token of a stream's generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Read,
    Write,
}

impl StreamKey {
    pub fn generate() -> Self {
        StreamKey(random())
    }

    /// The key of a person's stream in one generation of the person's key.
    pub fn of_person(domain: Domain, person: &PersonId, seed: &[u8; 32]) -> Self {
        StreamKey(derive(seed, &format!("{} person stream {person}", domain.label)))
    }

    /// A token of this generation (KPR 0012, 4): what the relay asks of whoever reads or writes the stream.
    pub fn token(&self, domain: Domain, which: Token, stream: &StreamId, generation: u32) -> [u8; 32] {
        let what = match which {
            Token::Read => "read",
            Token::Write => "write",
        };
        derive(&self.0, &format!("{} stream {what} {stream} {generation}", domain.label))
    }

    /// SHA-256 of the read token of this generation: what the relay keeps of it, and what the roster names of a
    /// generation of the space stream so that every person knows its key for the one everyone else has.
    pub fn read_hash(&self, domain: Domain, stream: &StreamId, generation: u32) -> Sha256Hash {
        token_hash(&self.token(domain, Token::Read, stream, generation))
    }

    /// SHA-256 of the write token of this generation.
    pub fn write_hash(&self, domain: Domain, stream: &StreamId, generation: u32) -> Sha256Hash {
        token_hash(&self.token(domain, Token::Write, stream, generation))
    }

    /// The token as a request carries it, base64url.
    pub fn token_text(&self, domain: Domain, which: Token, stream: &StreamId, generation: u32) -> String {
        base64url(&self.token(domain, which, stream, generation))
    }

    /// The key that seals: the stream key itself only derives – this one and the tokens –, so that no key is used
    /// for two things. Zeroed when dropped.
    fn sealing(&self) -> seal::Key {
        seal::Key::from_bytes(derive(&self.0, "kernoid stream seal v1"))
    }

    /// Sealed with the sealing key through [`seal`]: the nonce and the ciphertext, which records keep apart.
    pub(super) fn seal(&self, plaintext: &[u8], aad: &[u8]) -> ([u8; seal::NONCE_LEN], Vec<u8>) {
        seal_apart(&self.sealing(), plaintext, aad)
    }

    pub(super) fn open(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        open_apart(&self.sealing(), nonce, ciphertext, aad)
    }

    /// `previous`, sealed with this key – what lets whoever has this generation read the ones before.
    pub(super) fn chain(&self, label: &str, previous: &[u8; 32]) -> Bytes {
        let (nonce, ciphertext) = self.seal(previous, label.as_bytes());
        Bytes([nonce.as_slice(), &ciphertext].concat())
    }

    pub(super) fn unchain(&self, label: &str, chained: &Bytes) -> Result<[u8; 32], EncryptionError> {
        if chained.0.len() < 24 {
            return Err(EncryptionError::Format("chained key"));
        }
        let (nonce, ciphertext) = chained.0.split_at(24);
        self.open(nonce, ciphertext, label.as_bytes())?.try_into().map_err(|_| EncryptionError::Decrypt)
    }

    /// Encrypts bytes of an original of the stream: the nonce, then the ciphertext. The original's identity is the
    /// hash of what this returns.
    pub fn seal_original(&self, domain: Domain, stream: &StreamId, plaintext: &[u8]) -> Vec<u8> {
        let (nonce, ciphertext) = self.seal(plaintext, format!("{} original {stream}", domain.label).as_bytes());
        [nonce.as_slice(), &ciphertext].concat()
    }

    pub fn open_original(&self, domain: Domain, stream: &StreamId, sealed: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        if sealed.len() < 24 {
            return Err(EncryptionError::Format("original"));
        }
        let (nonce, ciphertext) = sealed.split_at(24);
        self.open(nonce, ciphertext, format!("{} original {stream}", domain.label).as_bytes())
    }
}

/// SHA-256 of a token: all the relay keeps of it.
pub fn token_hash(token: &[u8]) -> Sha256Hash {
    Sha256Hash::of(token)
}

pub(super) fn derive(seed: &[u8; 32], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, seed).expand(info.as_bytes(), &mut out).expect("32 bytes from HKDF-SHA256");
    out
}

fn recovery_mac(domain: Domain, seed: &[u8; 32], space: &SpaceId, founding: &Sha256Hash) -> hmac::Hmac<Sha256> {
    use hmac::Mac;
    let key = derive(seed, &format!("{} recovery anchor", domain.label));
    let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key).expect("HMAC takes any key");
    mac.update(format!("{space} {}", founding.hex()).as_bytes());
    mac
}

/// What only who knows a recovery code can make: HMAC-SHA256, keyed from the code's seed, over the space and the hash
/// of record 0 of its roster. The code's device carries it in the roster ([`Device::proof`](super::Device::proof)); whoever comes back with
/// the code checks it ([`proves_recovery`]) before trusting a roster a relay hands out.
pub fn recovery_proof(domain: Domain, seed: &[u8; 32], space: &SpaceId, founding: &Sha256Hash) -> Bytes {
    use hmac::Mac;
    Bytes(recovery_mac(domain, seed, space, founding).finalize().into_bytes().to_vec())
}

/// Whether the roster is the one the recovery code of `seed` was made for: the code's device is in it, with the
/// code's proof of the roster's record 0.
pub fn proves_recovery(roster: &Roster, seed: &[u8; 32]) -> bool {
    use hmac::Mac;
    let keys = HybridKeys::from_seed(roster.domain, *seed);
    let (Some(device), Some(founding)) = (roster.device(&keys.verifying().id()), roster.founding()) else {
        return false;
    };
    device
        .proof
        .as_ref()
        .is_some_and(|proof| recovery_mac(roster.domain, seed, &roster.space, &founding).verify_slice(&proof.0).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form of a key before, sealed with a stream's key, stays.
    #[test]
    fn chained_keys_stay_as_they_were() {
        let chained = Bytes(
            kernoid_codec::hex::decode(concat!(
                "80d525d8745c500152484abf0ccfe2e3f01231bb983ee6718eb9efae2c5f2583",
                "2e9d1338243664aac88c705ccbdb90c813218c3527108357ae40ceae2e60ee81",
                "33b9135b28b3584d",
            ))
            .unwrap(),
        );
        let key = StreamKey([9; 32]);
        assert_eq!(key.unchain("kernoid/crypt chain label", &chained).unwrap(), [10; 32]);
        // Sealed again with its nonce, through `seal`, the same bytes.
        let nonce = chained.0[..seal::NONCE_LEN].try_into().unwrap();
        let again = seal::seal_with_nonce(&key.sealing(), nonce, b"kernoid/crypt chain label", &[10; 32]);
        assert_eq!(again.unwrap(), chained.0);
        assert_eq!(key.unchain("kernoid/crypt chain other", &chained), Err(EncryptionError::Decrypt));
        assert_eq!(StreamKey([10; 32]).unchain("kernoid/crypt chain label", &chained), Err(EncryptionError::Decrypt));
        assert_eq!(
            key.unchain("kernoid/crypt chain label", &Bytes(chained.0[..23].to_vec())),
            Err(EncryptionError::Format("chained key"))
        );
    }
}
