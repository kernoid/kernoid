// SPDX-License-Identifier: AGPL-3.0-or-later
//! Secrets kernoid hands out once: a prefix, by which scanners recognise a leaked one, and 256 random bits. Only the
//! hash is kept.

use std::fmt;

use kernoid_crypt::secret;
use zeroize::Zeroizing;

use crate::{IdentityError, Result};

/// The characters after the prefix: 32 bytes in base64url.
const CHARS: usize = 43;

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
}
