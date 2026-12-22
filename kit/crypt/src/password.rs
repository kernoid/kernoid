// SPDX-License-Identifier: MIT
//! Password hashing with Argon2id (RFC 9106), version 0x13. Hashes are PHC strings
//! (`$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>`, salt of 16 random bytes, hash of 32 bytes), so that each records its
//! own cost: [`verify`] checks a hash with the cost it names, [`needs_rehash`] says whether it was made with another
//! cost than the one asked for now. Argon2 itself through the crate argon2 (RustCrypto).
//!
//! The costs kernoid uses are [`Cost`]'s constants: [`Cost::LOGIN`] for passwords checked at every login,
//! [`Cost::PROTECTED_KEY`] for the protected copies of OpenPGP keys (feature `openpgp`, computed by rpgp as RFC 9580's
//! Argon2 S2K).

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version, password_hash};
use zeroize::Zeroizing;

/// The cost of one Argon2id: memory in KiB, passes over it, lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl Cost {
    /// For passwords checked at a login: the minimum OWASP recommends – 19 MiB, 2 passes, 1 lane.
    pub const LOGIN: Cost = Cost { memory_kib: 19 * 1024, passes: 2, lanes: 1 };
    /// For keys protected with a passphrase: RFC 9106's second recommended option – 64 MiB, 3 passes, 4 lanes.
    pub const PROTECTED_KEY: Cost = Cost { memory_kib: 64 * 1024, passes: 3, lanes: 4 };

    fn params(self) -> Result<Params, PasswordError> {
        Params::new(self.memory_kib, self.passes, self.lanes, None).map_err(|_| PasswordError::Cost)
    }
}

/// Why a password is not hashed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PasswordError {
    #[error("not a cost Argon2 takes")]
    Cost,
    #[error("cannot hash the password")]
    Hash,
}

fn argon2(cost: Cost) -> Result<Argon2<'static>, PasswordError> {
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, cost.params()?))
}

/// `password` hashed with `cost` and a new random salt, as a PHC string. Takes as long as the cost says – tens of
/// milliseconds for [`Cost::LOGIN`]: call it off async threads.
pub fn hash(password: &[u8], cost: Cost) -> Result<String, PasswordError> {
    let salt = password_hash::SaltString::encode_b64(&kernoid_base::random::<16>()).map_err(|_| PasswordError::Hash)?;
    argon2(cost)?.hash_password(password, &salt).map(|hash| hash.to_string()).map_err(|_| PasswordError::Hash)
}

/// A key of 32 bytes made from a passphrase with `salt` (at least 8 bytes, 16 random ones are right) and `cost`: what
/// wraps a key that is kept on a device ([`Cost::PROTECTED_KEY`]). The same three give the same key, so whoever keeps
/// what it wraps keeps salt and cost beside it.
pub fn derive(passphrase: &[u8], salt: &[u8], cost: Cost) -> Result<Zeroizing<[u8; 32]>, PasswordError> {
    let mut key = Zeroizing::new([0; 32]);
    argon2(cost)?.hash_password_into(passphrase, salt, key.as_mut()).map_err(|_| PasswordError::Hash)?;
    Ok(key)
}

/// Whether `password` matches the PHC string `hash` – Argon2id, Argon2i or Argon2d, with the cost the string names.
/// A string that is no hash never matches.
pub fn verify(hash: &str, password: &[u8]) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| Argon2::default().verify_password(password, &parsed).is_ok())
}

/// Whether `hash` was made otherwise than Argon2id with `cost` – to be made again at the next successful check.
pub fn needs_rehash(hash: &str, cost: Cost) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else { return true };
    parsed.algorithm.as_str() != "argon2id"
        || Params::try_from(&parsed).map_or(true, |params| {
            (params.m_cost(), params.t_cost(), params.p_cost()) != (cost.memory_kib, cost.passes, cost.lanes)
        })
}
