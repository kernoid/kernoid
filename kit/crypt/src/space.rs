// SPDX-License-Identifier: MIT
//! What the keys and streams of a space share (feature `spaces`, re-exported at the crate's root): the labels of a
//! program's keys, why something failed, deriving from a seed, sealing through [`crate::seal`], and recovery codes.

use std::{fmt, str::FromStr};

use hkdf::Hkdf;
use kernoid_base::{ObjectError, log::EventError, random};
use sha2::Sha256;

use crate::seal;

/// The labels keys are derived and requests signed with. Keys of one domain never open anything of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    /// The prefix of the labels of key derivation, wrapping and chaining: `<scheme>/crypt`, e.g. `kernoid/crypt`. A
    /// relay is told the scheme alone and makes the label from it (KPR 0012, 12).
    pub label: &'static str,
    /// The scheme of the header `Authorization` of a request to a relay, e.g. `kernoid`.
    pub scheme: &'static str,
}

impl Domain {
    /// kernoid's own. A program built on kernoid passes its own (e.g. `example/crypt`, `example`), so that its keys
    /// open nothing of another program's.
    pub const KERNOID: Domain = Domain { label: "kernoid/crypt", scheme: "kernoid" };
}

/// Why something of the encryption failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncryptionError {
    /// A key, identity or code that cannot be read.
    #[error("not a valid {0}")]
    Format(&'static str),
    /// A signature that is not the author's.
    #[error("the signature is not valid")]
    Signature,
    /// Ciphertext that does not open with the key, or was changed.
    #[error("cannot decrypt: wrong key or changed data")]
    Decrypt,
    /// No key for this device, or a key missing from the chain.
    #[error("no key {0} for this device")]
    NoKey(u32),
    /// Content that is not what it should be.
    #[error(transparent)]
    Object(#[from] ObjectError),
    /// An event that is not one.
    #[error(transparent)]
    Event(#[from] EventError),
}

/// HKDF-SHA256 of a seed, without salt, with an info label.
pub(crate) fn derive(seed: &[u8; 32], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, seed).expand(info.as_bytes(), &mut out).expect("32 bytes from HKDF-SHA256");
    out
}

/// [`seal::seal_detached`] as the spaces use it: a key of 32 bytes always seals, and randomness missing is as fatal as
/// for [`kernoid_base::random`], with which the spaces make their keys.
pub(crate) fn seal_apart(key: &seal::Key, plaintext: &[u8], aad: &[u8]) -> ([u8; seal::NONCE_LEN], Vec<u8>) {
    seal::seal_detached(key, aad, plaintext)
        .expect("the operating system's random numbers, and XChaCha20-Poly1305 seals any length")
}

/// [`seal::open_detached`] with the spaces' errors: a nonce of the wrong length is a format error, anything else a
/// failed decryption.
pub(crate) fn open_apart(
    key: &seal::Key,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    match seal::open_detached(key, nonce, aad, ciphertext) {
        Ok(mut opened) => Ok(std::mem::take(&mut *opened)),
        Err(seal::SealError::Format) => Err(EncryptionError::Format("nonce")),
        Err(_) => Err(EncryptionError::Decrypt),
    }
}

/// Crockford's base32 alphabet.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A recovery code: the seed of a person's recovery device, in Crockford's base32 with a check character, in groups of four.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode(pub [u8; 32]);

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode(…)")
    }
}

impl RecoveryCode {
    /// A new code.
    pub fn generate() -> Self {
        RecoveryCode(random())
    }
}

impl fmt::Display for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut digits = Vec::with_capacity(53);
        let (mut buffer, mut bits) = (0u32, 0u32);
        for byte in self.0 {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                digits.push(CROCKFORD[((buffer >> bits) & 31) as usize]);
            }
        }
        if bits > 0 {
            digits.push(CROCKFORD[((buffer << (5 - bits)) & 31) as usize]);
        }
        let check = self.0.iter().map(|b| u32::from(*b)).sum::<u32>() % 32;
        digits.push(CROCKFORD[check as usize]);
        let groups: Vec<String> = digits.chunks(4).map(|g| String::from_utf8_lossy(g).into_owned()).collect();
        f.write_str(&groups.join("-"))
    }
}

impl FromStr for RecoveryCode {
    type Err = EncryptionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = EncryptionError::Format("recovery code");
        let mut values = Vec::with_capacity(53);
        for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let value = CROCKFORD.iter().position(|d| char::from(*d) == c).ok_or(invalid.clone())?;
            values.push(value as u32);
        }
        if values.len() != 53 {
            return Err(invalid);
        }
        let check = values.pop().expect("53 values");
        let (mut buffer, mut bits, mut bytes) = (0u32, 0u32, Vec::with_capacity(32));
        for value in values {
            buffer = (buffer << 5) | value;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes.push((buffer >> bits) as u8);
            }
        }
        let seed: [u8; 32] = bytes.try_into().map_err(|_| invalid.clone())?;
        if seed.iter().map(|b| u32::from(*b)).sum::<u32>() % 32 != check {
            return Err(invalid);
        }
        Ok(RecoveryCode(seed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_read_back_and_check_themselves() {
        let code = RecoveryCode::generate();
        let text = code.to_string();
        assert_eq!((text.len(), text.matches('-').count()), (53 + 13, 13));
        assert_eq!(text.to_lowercase().replace('0', "o").parse::<RecoveryCode>().unwrap(), code);
        let mut wrong = text.clone().into_bytes();
        let i = wrong.iter().position(|b| *b != b'-').unwrap();
        let value = CROCKFORD.iter().position(|d| *d == wrong[i]).unwrap();
        wrong[i] = CROCKFORD[value ^ 1];
        assert!(String::from_utf8(wrong).unwrap().parse::<RecoveryCode>().is_err());
    }
}
