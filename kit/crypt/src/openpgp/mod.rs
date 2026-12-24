// SPDX-License-Identifier: MIT
//! End-to-end encryption of kernoid's apps (KPR 0006): an account's OpenPGP key and the protected copies of its
//! secret key (`keys`), encrypting and decrypting data (`message`), mail as PGP/MIME with header protection and the
//! summary the apps show in lists (`mime`), and mail built and read in the client (`compose`). All of the
//! cryptography is rpgp; nothing here is cryptography of its own – but for [`wkd_hash`], the name the Web Key
//! Directory finds a key by.

pub mod compose;
pub mod keys;
pub mod message;
pub mod mime;
#[cfg(feature = "openpgp-wasm")]
mod wasm;

pub use keys::{Kind, PublicKey, SecretKey};

/// The hash the Web Key Directory names a local part by (draft-koch-openpgp-webkey-service, 3.1): SHA-1 of the local
/// part in lower case, in z-base-32 – 32 characters. SHA-1 only because the draft names it; it identifies, it protects
/// nothing.
pub fn wkd_hash(local: &str) -> String {
    use sha1::Digest;
    kernoid_codec::base64::base32::Z_BASE_32.encode(sha1::Sha1::digest(local.to_lowercase().as_bytes()))
}

/// What can go wrong. Decryption failures are one `Decrypt` – which key or packet failed is not for the user.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not an OpenPGP key: {0}")]
    Key(String),
    #[error("the key has no usable subkey for encryption")]
    NoEncryptionKey,
    #[error("wrong passphrase, or the protected key is damaged")]
    Unlock,
    #[error("cannot decrypt the message with these keys")]
    Decrypt,
    #[error("not an encrypted message")]
    NotEncrypted,
    #[error("not a mail message")]
    NotMail,
    #[error("OpenPGP: {0}")]
    Pgp(String),
}

impl From<pgp::errors::Error> for Error {
    fn from(error: pgp::errors::Error) -> Self {
        Error::Pgp(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    #[test]
    fn debug_of_a_key_shows_nothing() {
        let key = super::SecretKey::generate(super::Kind::Compatible, &["anna@example.org"]).unwrap();
        assert_eq!(format!("{key:?}"), "SecretKey(…)");
    }

    #[test]
    fn the_wkd_hash_is_the_drafts() {
        // The example of draft-koch-openpgp-webkey-service, 3.1: Joe.Doe@Example.ORG.
        assert_eq!(super::wkd_hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(super::wkd_hash("joe.doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        // What kernoid's server named local parts by before it moved here (aws-lc-rs's SHA-1, its own z-base-32).
        assert_eq!(super::wkd_hash("alice"), "kei1q4tipxxu1yj79k9kfukdhfy631xe");
        assert_eq!(super::wkd_hash(""), "5eh48516ppfo4c1iz9z3kaya1nz7obaj");
        assert_eq!(super::wkd_hash("Jörg.ÜBER"), "37gin4zpn8xc1kh75bkg8fpodjt3tzh3");
    }
}
