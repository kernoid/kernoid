// SPDX-License-Identifier: MIT
//! Secrets (feature `secret`): the small pieces every service repeats – random bytes from the operating system, bearer
//! tokens, the SHA-256 they are found by, comparing them in time that does not depend on their contents, keyed hashes
//! (HMAC-SHA-256) and codes a person types, drawn from an alphabet without bias.
//!
//! What a token looks like around its random part – a prefix such as `ks1.`, an id, groups of four letters – and what
//! a hash is bound to beside the secret are the caller's. For the same input, [`lookup_hash`], [`keyed`] and the
//! encodings never change: tokens and hashes stored before keep matching (tests pin them where they are used).

use hmac::{Hmac, KeyInit, Mac};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// The operating system gave no random numbers.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[error("no randomness available")]
pub struct NoRandomness;

/// Fills `bytes` with random bytes of the operating system.
pub fn fill(bytes: &mut [u8]) -> Result<(), NoRandomness> {
    getrandom::fill(bytes).map_err(|_| NoRandomness)
}

/// `N` random bytes.
pub fn random<const N: usize>() -> Result<[u8; N], NoRandomness> {
    let mut bytes = [0; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

/// The length of a [`token`]'s random part in bytes: 256 bits.
pub const TOKEN_BYTES: usize = 32;

/// A bearer token: [`TOKEN_BYTES`] random bytes in base64url without padding – 43 characters.
pub fn token() -> Result<String, NoRandomness> {
    Ok(URL_SAFE_NO_PAD.encode(random::<TOKEN_BYTES>()?))
}

/// `bytes` random bytes in base64url without padding – for values shorter than a [`token`] (a `state`, a nonce).
pub fn token_of(bytes: usize) -> Result<String, NoRandomness> {
    let mut buffer = vec![0; bytes];
    fill(&mut buffer)?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

/// The hash a secret is stored and found by: SHA-256 of its bytes. Enough for secrets of 128 bits and more, which no
/// one guesses; what a person chose (a password) needs [`crate::password`] instead.
pub fn lookup_hash(secret: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(secret.as_ref()).into()
}

/// How many random bits the characters of `secret` are spread like: a check on secrets someone chose, which are kept by
/// their [`lookup_hash`] and so must be as hard to guess as the generated ones. It catches words, repetitions and
/// placeholders, not a secret made to look random.
pub fn spread(secret: &str) -> f64 {
    let mut counts = [0u32; 256];
    secret.bytes().for_each(|byte| counts[usize::from(byte)] += 1);
    let length = secret.len() as f64;
    counts.iter().filter(|n| **n > 0).map(|n| f64::from(*n) * (length / f64::from(*n)).log2()).sum()
}

/// Whether `a` and `b` are equal, in time that depends on their length only – never on where they differ.
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let difference = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    // Hidden from the optimiser, so that the loop is neither cut short nor turned into a comparison that stops early.
    std::hint::black_box(difference) == 0
}

/// A keyed hash: HMAC-SHA-256 (RFC 2104) of `message` under `key` – a value that names something without revealing
/// it, and cannot be computed from a guess without the key.
pub fn keyed(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// A uniformly random number below `bound` (which must not be 0): the lowest 2^32 mod `bound` values, which would
/// favour the small results, are drawn again.
pub fn below(bound: u32) -> Result<u32, NoRandomness> {
    assert!(bound > 0, "a number below 0");
    let rejected = bound.wrapping_neg() % bound;
    loop {
        let value = u32::from_le_bytes(random()?);
        if value >= rejected {
            return Ok(value % bound);
        }
    }
}

/// `length` characters drawn from `alphabet` (2 to 256 ASCII characters), each uniformly: random bytes that
/// would favour the first characters are drawn again.
pub fn code(alphabet: &[u8], length: usize) -> Result<String, NoRandomness> {
    assert!((2..=256).contains(&alphabet.len()) && alphabet.is_ascii(), "an alphabet of 2 to 256 ASCII characters");
    // The largest multiple of the alphabet's length up to 256: bytes from there up are skipped.
    let accepted = 256 / alphabet.len() * alphabet.len();
    let mut code = String::with_capacity(length);
    let mut bytes = [0u8; 32];
    while code.len() < length {
        fill(&mut bytes)?;
        for byte in bytes.into_iter().filter(|byte| usize::from(*byte) < accepted) {
            if code.len() < length {
                code.push(char::from(alphabet[usize::from(byte) % alphabet.len()]));
            }
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernoid_codec::base64::hex;

    #[test]
    fn lookup_hashes_are_sha256() {
        // FIPS 180-2, B.1.
        assert_eq!(hex::encode(lookup_hash("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(lookup_hash(b"abc"), lookup_hash(String::from("abc")));
    }

    #[test]
    fn keyed_hashes_are_hmac_sha256() {
        // RFC 4231, 4.2 (test case 1), 4.3 (test case 2) and 4.7 (test case 6: a key longer than a block).
        assert_eq!(
            hex::encode(keyed(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(keyed(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode(keyed(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert_eq!(keyed(&[], b""), keyed(&[], b""));
    }

    #[test]
    fn comparisons() {
        assert!(eq(b"same", b"same"));
        assert!(eq(b"", b""));
        assert!(!eq(b"same", b"sane"));
        assert!(!eq(b"same", b"same!"));
        assert!(!eq(b"same!", b"same"));
        assert!(!eq(b"\x00", b""));
        assert!(!eq(&[0x80], &[0x00]));
    }

    #[test]
    fn tokens() {
        let (a, b) = (token().unwrap(), token().unwrap());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert_eq!(URL_SAFE_NO_PAD.decode(&a).unwrap().len(), TOKEN_BYTES);
        assert_eq!(token_of(16).unwrap().len(), 22);
        assert_eq!(token_of(0).unwrap(), "");
        let x: [u8; 24] = random().unwrap();
        assert_ne!(x, [0; 24]);
    }

    #[test]
    fn what_is_random_is_spread() {
        for _ in 0..100 {
            assert!(spread(&token().unwrap()) > 160.0);
        }
        assert_eq!(spread(""), 0.0);
        assert_eq!(spread(&"a".repeat(43)), 0.0);
        assert_eq!(spread("abcd"), 8.0);
        assert!(spread(&"secret".repeat(7)) < 128.0);
    }

    #[test]
    fn numbers_below_a_bound() {
        assert_eq!(below(1).unwrap(), 0);
        for bound in [2, 3, 7, 10, 1_000_000, u32::MAX] {
            for _ in 0..200 {
                assert!(below(bound).unwrap() < bound);
            }
        }
        // Every value of a small bound comes up.
        let mut seen = [false; 6];
        for _ in 0..2000 {
            seen[below(6).unwrap() as usize] = true;
        }
        assert!(seen.iter().all(|seen| *seen));
    }

    #[test]
    #[should_panic(expected = "below 0")]
    fn no_number_below_zero() {
        let _ = below(0);
    }

    #[test]
    fn codes() {
        for alphabet in [&b"01"[..], b"0123456789", b"abcdefghijklmnopqrstuvwxyz234567", b"BCDFGHJKLMNPQRSTVWXZ"] {
            let code = code(alphabet, 40).unwrap();
            assert_eq!(code.len(), 40);
            assert!(code.bytes().all(|byte| alphabet.contains(&byte)), "{code}");
        }
        assert_eq!(code(b"ab", 0).unwrap(), "");
        // 256 characters: every byte is taken.
        let all: Vec<u8> = (0..=255u8).map(|b| b & 0x7f).collect();
        assert_eq!(code(&all, 64).unwrap().len(), 64);
        // Over many draws from 31 characters every one comes up – the rejection keeps all of them reachable.
        let alphabet = b"abcdefghjkmnpqrstuvwxyz23456789";
        let drawn = code(alphabet, 4000).unwrap();
        assert!(alphabet.iter().all(|letter| drawn.as_bytes().contains(letter)));
    }

    #[test]
    #[should_panic(expected = "an alphabet")]
    fn no_code_from_one_letter() {
        let _ = code(b"a", 4);
    }

    #[test]
    #[should_panic(expected = "an alphabet")]
    fn no_code_from_more_than_ascii() {
        let _ = code("äb".as_bytes(), 4);
    }
}
