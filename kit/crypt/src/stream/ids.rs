// SPDX-License-Identifier: MIT
//! The identities of streams and persons.

use std::fmt;
use std::str::FromStr;

use kernoid_base::{ParseError, Sha256Hash, SpaceId, random};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::Domain;

/// Crockford's base32 in lower case: the characters of the identities of streams and persons.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// 26 characters of [`ALPHABET`] from 16 random bytes (128 bits; the last character carries 3).
fn random_name() -> String {
    let bytes: [u8; 16] = random();
    let mut bits = u128::from_be_bytes(bytes);
    let mut name = [0u8; 26];
    for slot in name.iter_mut().rev() {
        *slot = ALPHABET[(bits & 31) as usize];
        bits >>= 5;
    }
    String::from_utf8(name.to_vec()).expect("ASCII")
}

fn valid_name(text: &str, prefix: &str) -> bool {
    text.strip_prefix(prefix).is_some_and(|rest| rest.len() == 26 && rest.bytes().all(|b| ALPHABET.contains(&b)))
}

macro_rules! name {
    ($name:ident, $prefix:literal, $what:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// A new random identity.
            pub fn generate() -> Self {
                $name(format!("{}{}", $prefix, random_name()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                if valid_name(s, $prefix) { Ok($name(s.to_owned())) } else { Err(ParseError::new($what, s)) }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
            }
        }
    };
}

name!(StreamId, "s-", "stream identity");

impl StreamId {
    /// The stream of a person in a space: derived, so that every device can write links sealed to the person into it.
    pub fn of_person(domain: Domain, space: &SpaceId, person: &PersonId) -> Self {
        let hash = Sha256Hash::of(format!("{} person stream {space} {person}", domain.label).as_bytes());
        let mut bits = u128::from_be_bytes(hash.0[..16].try_into().expect("16 bytes"));
        let mut name = [0u8; 26];
        for slot in name.iter_mut().rev() {
            *slot = ALPHABET[(bits & 31) as usize];
            bits >>= 5;
        }
        StreamId(format!("s-{}", String::from_utf8(name.to_vec()).expect("ASCII")))
    }
}

name!(PersonId, "p-", "person identity");
