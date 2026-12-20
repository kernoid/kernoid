// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passwords of accounts: the policy, and hashes through `kernoid_crypt::password` – Argon2id with the cost OWASP
//! recommends as a minimum (`Cost::LOGIN`: 19 MiB, 2 passes, 1 lane), as PHC strings, so that each records its own
//! cost; a hash made with another cost is replaced at the next successful login.

use std::sync::LazyLock;

use kernoid_crypt::password::{self as argon2id, Cost};

use crate::IdentityError;

/// Shortest password, in characters (NIST SP 800-63B asks for at least 8; kernoid asks for more).
pub const MIN_CHARS: usize = 12;
/// Longest password, in bytes – long enough for passphrases, short enough not to be a way to occupy the server.
pub const MAX_BYTES: usize = 1024;

/// Checked against when an account has no password or does not exist, so that the time an answer takes does not
/// tell whether an address exists.
static DUMMY: LazyLock<String> = LazyLock::new(|| hash_unchecked("not a password of anyone").expect("hashing works"));

pub(crate) fn check_policy(password: &str) -> Result<(), IdentityError> {
    if password.chars().count() < MIN_CHARS || password.len() > MAX_BYTES {
        return Err(IdentityError::Refused(format!(
            "a password has at least {MIN_CHARS} characters and at most {MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

fn hash_unchecked(password: &str) -> Result<String, IdentityError> {
    argon2id::hash(password.as_bytes(), Cost::LOGIN)
        .map_err(|error| IdentityError::Refused(format!("cannot hash the password: {error}")))
}

/// Hashes `password` after checking the policy. Takes tens of milliseconds: call it off the async threads.
pub(crate) fn hash(password: &str) -> Result<String, IdentityError> {
    check_policy(password)?;
    hash_unchecked(password)
}

/// Whether `password` matches `hash`; with no hash, checks against a dummy and says no.
pub(crate) fn verify(hash: Option<&str>, password: &str) -> bool {
    let matches = argon2id::verify(hash.unwrap_or(DUMMY.as_str()), password.as_bytes());
    matches && hash.is_some()
}

/// Whether `hash` was made with another cost than the current one.
pub(crate) fn needs_rehash(hash: &str) -> bool {
    argon2id::needs_rehash(hash, Cost::LOGIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_verify_and_differ() {
        let first = hash("correct horse battery staple").unwrap();
        let second = hash("correct horse battery staple").unwrap();
        assert!(first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{first}");
        assert_ne!(first, second, "every hash has its own salt");
        assert!(verify(Some(&first), "correct horse battery staple"));
        assert!(!verify(Some(&first), "correct horse battery stapl"));
        assert!(!verify(None, "not a password of anyone"), "the dummy never lets anyone in");
        assert!(!needs_rehash(&first));
    }

    #[test]
    fn old_parameters_are_rehashed() {
        let weak = argon2id::hash(b"correct horse battery staple", Cost { memory_kib: 8 * 1024, passes: 1, lanes: 1 })
            .unwrap();
        assert!(verify(Some(&weak), "correct horse battery staple"));
        assert!(needs_rehash(&weak));
        assert!(needs_rehash("not a phc string"));
    }

    #[test]
    fn policy() {
        assert!(hash("short").is_err());
        assert!(hash(&"x".repeat(MAX_BYTES + 1)).is_err());
        assert!(check_policy("zwölf Zeichen").is_ok(), "counted in characters, not bytes");
    }
}
