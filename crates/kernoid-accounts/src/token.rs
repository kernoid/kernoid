// SPDX-License-Identifier: AGPL-3.0-or-later
//! Secrets kernoid hands out once: a prefix, by which scanners recognise a leaked one, and 256 random bits. Only the
//! hash is kept.

use std::fmt;

use kernoid_crypt::secret;
use zeroize::Zeroizing;

use crate::{IdentityError, Result};

/// The characters after the prefix: 32 bytes in base64url.
const CHARS: usize = 43;
/// The least a chosen one must be spread like; 43 random characters are far above it.
const MIN_CHOSEN_BITS: f64 = 128.0;

/// A secret to be shown once; `Debug` prints `***`.
#[derive(Clone)]
pub struct Token(Zeroizing<String>);

impl Token {
    pub(crate) fn generate(prefix: &str) -> Result<Self> {
        Ok(Self(Zeroizing::new(format!("{prefix}{}", secret::token()?))))
    }

    /// A token made elsewhere – by a deployment that stores it before kernoid knows it –, if it has the form of one.
    pub fn parse(prefix: &str, value: &str) -> Result<Self> {
        let value = value.trim();
        let random = value.strip_prefix(prefix).unwrap_or_default();
        let good =
            random.len() == CHARS && random.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !good {
            return Err(IdentityError::Refused(format!(
                "the secret has the form {prefix}… with 32 random bytes in base64url ({CHARS} characters)"
            )));
        }
        Ok(Self(Zeroizing::new(value.to_owned())))
    }

    /// A token someone chose, over an API that takes it from anyone allowed to set one: also spread like random
    /// characters, since it is kept by its hash alone.
    pub fn chosen(prefix: &str, value: &str) -> Result<Self> {
        let token = Self::parse(prefix, value)?;
        if secret::spread(token.0.strip_prefix(prefix).unwrap_or_default()) < MIN_CHOSEN_BITS {
            return Err(IdentityError::Refused("the secret is too easy to guess; use 32 random bytes".into()));
        }
        Ok(token)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub(crate) fn hash(&self) -> Vec<u8> {
        hash(&self.0)
    }
}

pub(crate) fn hash(value: &str) -> Vec<u8> {
    secret::lookup_hash(value).to_vec()
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_read_back_and_never_printed() {
        let token = Token::generate("kss1.").unwrap();
        assert_eq!(Token::parse("kss1.", &format!("{}\n", token.expose())).unwrap().hash(), token.hash());
        assert_eq!(format!("{token:?}"), "***");
        for wrong in ["", "kss1.", "kss1.short", token.expose().trim_start_matches("kss1.")] {
            let error = Token::parse("kss1.", wrong).unwrap_err().to_string();
            assert!(wrong.is_empty() || wrong == "kss1." || !error.contains(wrong), "{error}");
        }
        assert!(Token::parse("kpl1.", token.expose()).is_err());
    }

    #[test]
    fn a_chosen_token_looks_random() {
        let token = Token::generate("kss1.").unwrap();
        assert_eq!(Token::chosen("kss1.", token.expose()).unwrap().hash(), token.hash());
        for weak in ["a".repeat(43), "password-".repeat(5)[..43].to_owned()] {
            assert!(Token::parse("kss1.", &format!("kss1.{weak}")).is_ok());
            let error = Token::chosen("kss1.", &format!("kss1.{weak}")).unwrap_err().to_string();
            assert!(!error.contains(&weak), "{error}");
        }
    }
}
