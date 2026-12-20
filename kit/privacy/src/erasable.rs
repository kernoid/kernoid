// SPDX-License-Identifier: MIT
//! Erasable payloads (KPR 0020, 2): personal data never stands in a log entry in the clear. A member that holds it is
//! written as a [`Reference`] –
//!
//! ```json
//! {"erasable": {"subject": "<subject id>", "key": 1, "hash": "<sha256 of the sealed bytes, hex>"}}
//! ```
//!
//! – and the value itself is sealed under a [`SubjectKey`] and kept apart from the log. Destroying the key (and the
//! sealed bytes) erases what the entry said about the person; the entry, its hash, its signature and every chain
//! through it stay valid. The hash is over the *sealed* bytes, so after erasure nobody can test guesses against it.
//!
//! The sealed bytes are kernoid-crypt's `seal` – a random nonce of 24 bytes and the XChaCha20-Poly1305 ciphertext of
//! the member's canonical JSON value –, with associated data that binds them to the log, the entry and the member's name:
//! `kernoid erasable v1\0` followed by each of log id, entry id and name as a 4-byte big-endian length and its UTF-8
//! bytes – lengths, so that no two different triples give the same associated data.

use std::fmt;

use kernoid_base::to_canonical_vec;
use kernoid_crypt::seal::{self as sealing, Key};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The label every associated data starts with.
const LABEL: &[u8] = b"kernoid erasable v1\0";
/// The length of a subject key.
pub const KEY_LEN: usize = sealing::KEY_LEN;

/// Why an erasable payload could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErasableError {
    /// The value cannot be encoded canonically (floating-point numbers, integers beyond 2^53 − 1).
    #[error("the value cannot be sealed: {0}")]
    Value(String),
    /// The sealed bytes do not have the hash the reference names.
    #[error("the sealed bytes do not match the reference's hash")]
    Hash,
    /// The key is not the subject's, or the bytes were changed, or they belong to another log, entry or member.
    #[error("cannot open: wrong key or changed data")]
    Open,
    /// The reference names another subject or key number than the key given.
    #[error("the key is not the reference's: {0}")]
    WrongKey(String),
}

/// A key of one subject (32 random bytes); several numbered keys after rotation. Zeroed when dropped.
#[derive(Clone)]
pub struct SubjectKey(Key);

impl PartialEq for SubjectKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for SubjectKey {}

impl SubjectKey {
    /// A new random key.
    pub fn generate() -> Self {
        SubjectKey(Key::random().expect("the operating system's random numbers"))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        SubjectKey(Key::from_bytes(bytes))
    }

    /// From a slice of exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        Key::from_slice(bytes).map(SubjectKey)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for SubjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubjectKey(…)")
    }
}

/// Where a payload belongs: the log, the entry in it and the member's name. Sealed bytes open only in their place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// The log, e.g. an instance of kernoid or a space.
    pub log: &'a str,
    /// The entry in the log, e.g. `account/<id>/3` (aggregate and sequence) or an event's hash.
    pub entry: &'a str,
    /// The member of the entry, e.g. `display_name`.
    pub name: &'a str,
}

impl Place<'_> {
    fn associated_data(&self) -> Vec<u8> {
        let mut aad = LABEL.to_vec();
        for part in [self.log, self.entry, self.name] {
            aad.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
            aad.extend_from_slice(part.as_bytes());
        }
        aad
    }
}

/// What an entry holds in place of a member with personal data.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Reference {
    /// The subject whose key sealed it.
    pub subject: String,
    /// The number of that key.
    pub key: u32,
    /// SHA-256 of the sealed bytes, 64 lower-case hexadecimal digits.
    pub hash: String,
}

impl Reference {
    /// The member's value in the entry: `{"erasable": {…}}`.
    pub fn to_value(&self) -> Value {
        json!({ "erasable": self })
    }

    /// The reference, when `value` is one – an object with the single member `erasable`.
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.len() != 1 {
            return None;
        }
        serde_json::from_value(object.get("erasable")?.clone()).ok()
    }

    /// Whether `sealed` are the bytes this reference names.
    pub fn matches(&self, sealed: &[u8]) -> bool {
        hash_hex(sealed) == self.hash
    }
}

/// What a reader puts where a member was erased (its key is gone): `{"erased": true}`. A reader that meets a
/// reference without its key shows the member as erased; it does not fail.
pub fn erased() -> Value {
    json!({ "erased": true })
}

/// Whether `value` is the mark of an erased member.
pub fn is_erased(value: &Value) -> bool {
    value.as_object().is_some_and(|object| object.len() == 1 && object.get("erased") == Some(&Value::Bool(true)))
}

/// SHA-256 of `bytes` as lower-case hexadecimal digits.
pub fn hash_hex(bytes: &[u8]) -> String {
    kernoid_codec::hex::encode(Sha256::digest(bytes))
}

/// Seals `value` for `subject` under key number `number`, in `place`: the reference to put in the entry and the
/// sealed bytes to keep apart from the log.
pub fn seal(
    key: &SubjectKey,
    subject: &str,
    number: u32,
    place: Place<'_>,
    value: &Value,
) -> Result<(Reference, Vec<u8>), ErasableError> {
    let plaintext = Zeroizing::new(to_canonical_vec(value).map_err(|error| ErasableError::Value(error.to_string()))?);
    let sealed = sealing::seal(&key.0, &place.associated_data(), &plaintext).map_err(|_| ErasableError::Open)?;
    let reference = Reference { subject: subject.to_owned(), key: number, hash: hash_hex(&sealed) };
    Ok((reference, sealed))
}

/// Opens the sealed bytes of `reference` with the subject's key of its number, in `place`. Refuses bytes that are not
/// the ones the reference names, a key of another subject or number, and bytes of another place.
pub fn open(
    key: &SubjectKey,
    subject: &str,
    number: u32,
    reference: &Reference,
    place: Place<'_>,
    sealed: &[u8],
) -> Result<Value, ErasableError> {
    if reference.subject != subject || reference.key != number {
        return Err(ErasableError::WrongKey(format!("{}#{}", reference.subject, reference.key)));
    }
    if !reference.matches(sealed) {
        return Err(ErasableError::Hash);
    }
    let plaintext = sealing::open(&key.0, &place.associated_data(), sealed).map_err(|_| ErasableError::Open)?;
    serde_json::from_slice(&plaintext).map_err(|_| ErasableError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACE: Place<'static> = Place { log: "instance-1", entry: "account/a/1", name: "display_name" };

    #[test]
    fn sealed_values_open_in_their_place_only() {
        let key = SubjectKey::generate();
        let value = json!("Anna Müller");
        let (reference, sealed) = seal(&key, "a", 1, PLACE, &value).unwrap();
        assert!(reference.matches(&sealed));
        assert_eq!(open(&key, "a", 1, &reference, PLACE, &sealed).unwrap(), value);
        // Another member, entry or log of the same bytes does not open.
        for place in [
            Place { name: "address", ..PLACE },
            Place { entry: "account/a/2", ..PLACE },
            Place { log: "instance-2", ..PLACE },
        ] {
            assert_eq!(open(&key, "a", 1, &reference, place, &sealed), Err(ErasableError::Open));
        }
    }

    #[test]
    fn a_wrong_key_is_refused() {
        let key = SubjectKey::generate();
        let (reference, sealed) = seal(&key, "a", 1, PLACE, &json!("x")).unwrap();
        assert_eq!(open(&SubjectKey::generate(), "a", 1, &reference, PLACE, &sealed), Err(ErasableError::Open));
        assert!(matches!(open(&key, "b", 1, &reference, PLACE, &sealed), Err(ErasableError::WrongKey(_))));
        assert!(matches!(open(&key, "a", 2, &reference, PLACE, &sealed), Err(ErasableError::WrongKey(_))));
        let mut changed = sealed.clone();
        changed[30] ^= 1;
        assert_eq!(open(&key, "a", 1, &reference, PLACE, &changed), Err(ErasableError::Hash));
    }

    #[test]
    fn the_hash_is_of_the_sealed_bytes_and_tells_nothing_of_the_value() {
        let key = SubjectKey::generate();
        let (first, _) = seal(&key, "a", 1, PLACE, &json!("Anna")).unwrap();
        let (second, _) = seal(&key, "a", 1, PLACE, &json!("Anna")).unwrap();
        // A random nonce: the same value never gives the same hash, so guesses cannot be tested against it.
        assert_ne!(first.hash, second.hash);
        assert_ne!(first.hash, hash_hex(b"\"Anna\""));
    }

    #[test]
    fn references_and_erased_marks_are_recognised() {
        let reference = Reference { subject: "a".into(), key: 3, hash: "00".repeat(32) };
        let value = reference.to_value();
        assert_eq!(Reference::from_value(&value), Some(reference));
        assert_eq!(Reference::from_value(&json!({"erasable": {"subject": "a"}})), None);
        assert_eq!(Reference::from_value(&json!({"erasable": {}, "other": 1})), None);
        assert_eq!(Reference::from_value(&json!("text")), None);
        assert!(is_erased(&erased()));
        assert!(!is_erased(&json!({"erased": false})));
    }

    /// A payload sealed before the sealing moved into kernoid-crypt (by kernoid-privacy 0.8.6): it keeps opening.
    #[test]
    fn payloads_sealed_before_keep_opening() {
        let key = SubjectKey::from_bytes(std::array::from_fn(|i| i as u8));
        let sealed = kernoid_codec::hex::decode(concat!(
            "e1744023a3f60bebbd12759cc96d93a6a47f35af419a8281eac7414a4f20616d739a55c64c83fa60e2fc168be6d3f6b8d311",
            "5c302d5490bc0a9721ad38607be5b03b734add",
        ))
        .unwrap();
        let reference = Reference {
            subject: "a".into(),
            key: 1,
            hash: "29329603ed48dbfbc39ae46785747ac243c0bfd6f24684b45d7c16df59980f3c".into(),
        };
        assert_eq!(open(&key, "a", 1, &reference, PLACE, &sealed).unwrap(), json!({"name": "Anna Müller", "n": 3}));
        assert_eq!(open(&key, "a", 1, &reference, Place { name: "n", ..PLACE }, &sealed), Err(ErasableError::Open));
        // What is sealed now has the same form: nonce, ciphertext, tag.
        let (_, now) = seal(&key, "a", 1, PLACE, &json!({"name": "Anna Müller", "n": 3})).unwrap();
        assert_eq!(now.len(), sealed.len());
    }

    #[test]
    fn values_that_are_not_canonical_are_refused() {
        let key = SubjectKey::generate();
        assert!(matches!(seal(&key, "a", 1, PLACE, &json!(1.5)), Err(ErasableError::Value(_))));
    }
}
