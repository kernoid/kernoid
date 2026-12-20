// SPDX-License-Identifier: MIT
//! Proof Key for Code Exchange (RFC 7636) with the method `S256` (feature `pkce`): a client makes a [`verifier`] and
//! sends its [`challenge`] with the authorization request; the authorization server checks the verifier that comes
//! with the code against the challenge it kept ([`verify`]). `plain` is not offered.

use kernoid_codec::base64::URL_SAFE_NO_PAD;

use crate::secret::{self, NoRandomness};

/// A new code verifier: 32 random bytes in base64url – 43 characters, 256 bits (RFC 7636, 4.1 recommends this).
pub fn verifier() -> Result<String, NoRandomness> {
    secret::token()
}

/// The challenge of a verifier: `BASE64URL(SHA256(ASCII(code_verifier)))` (RFC 7636, 4.2, `S256`).
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(secret::lookup_hash(verifier))
}

/// Whether `value` has the form of a code verifier – and of an `S256` challenge, which is 43 characters of the same
/// set: 43 to 128 unreserved characters, `[A-Za-z0-9-._~]` (RFC 7636, 4.1).
pub fn valid(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Whether `verifier` is a valid verifier whose challenge is `challenge` – compared in constant time (RFC 7636, 4.6).
pub fn verify(verifier: &str, challenge: &str) -> bool {
    let expected = self::challenge(verifier);
    // Both sides are evaluated: the time does not tell which check failed.
    valid(verifier) & secret::eq(expected.as_bytes(), challenge.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7636, appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn the_example_of_rfc_7636() {
        assert_eq!(challenge(VERIFIER), CHALLENGE);
        assert!(verify(VERIFIER, CHALLENGE));
        assert!(valid(VERIFIER) && valid(CHALLENGE));
    }

    #[test]
    fn verifiers_are_fresh_and_valid() {
        let (a, b) = (verifier().unwrap(), verifier().unwrap());
        assert_ne!(a, b);
        assert!(valid(&a) && a.len() == 43);
        assert!(verify(&a, &challenge(&a)));
    }

    #[test]
    fn what_is_refused() {
        assert!(!verify(VERIFIER, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"));
        assert!(!verify(VERIFIER, &CHALLENGE[..42]));
        assert!(!verify(VERIFIER, ""));
        // The challenge itself is not a verifier of itself, nor is `plain` taken.
        assert!(!verify(VERIFIER, VERIFIER));
        // A verifier of the wrong form is refused even when its challenge matches.
        let short = "abc";
        assert!(!verify(short, &challenge(short)));
        let plus = format!("{}+", "a".repeat(43));
        assert!(!verify(&plus, &challenge(&plus)));
        assert!(valid(&"a".repeat(43)) && valid(&"~".repeat(128)));
        assert!(!valid(&"a".repeat(42)) && !valid(&"a".repeat(129)));
        assert!(!valid(&format!("{}=", "a".repeat(43))) && !valid(&format!("{} ", "a".repeat(43))));
        assert!(!valid(&"ä".repeat(30)));
    }
}
