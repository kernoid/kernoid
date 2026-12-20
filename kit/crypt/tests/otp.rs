// SPDX-License-Identifier: MIT
//! HOTP and TOTP (`kernoid_crypt::otp`) against the test vectors of RFC 4226 and RFC 6238, and what they refuse.

use kernoid_crypt::otp::{Algorithm, Totp, hotp};

const SEED_SHA1: &[u8] = b"12345678901234567890";
const SEED_SHA256: &[u8] = b"12345678901234567890123456789012";
const SEED_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

/// RFC 4226, Appendix D: six digits, counters 0 to 9.
#[test]
fn rfc_4226_test_values() {
    let expected = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
    for (counter, value) in expected.into_iter().enumerate() {
        assert_eq!(hotp(Algorithm::Sha1, SEED_SHA1, counter as u64, 6), value, "{counter}");
    }
}

/// RFC 6238, Appendix B: eight digits, 30-second steps, SHA-1, SHA-256 and SHA-512 with their seeds.
#[test]
fn rfc_6238_test_vectors() {
    let table: [(u64, &str, &str, &str); 6] = [
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ];
    for (time, sha1, sha256, sha512) in table {
        for (algorithm, seed, expected) in [
            (Algorithm::Sha1, SEED_SHA1, sha1),
            (Algorithm::Sha256, SEED_SHA256, sha256),
            (Algorithm::Sha512, SEED_SHA512, sha512),
        ] {
            let totp = Totp { algorithm, digits: 8, step: 30 };
            assert_eq!(totp.code(seed, totp.step_at(time)), expected, "{time} {algorithm:?}");
        }
        // Six digits are the last six of eight.
        let totp = Totp::DEFAULT;
        assert_eq!(totp.code(SEED_SHA1, totp.step_at(time)), sha1[2..], "{time}");
    }
}

#[test]
fn steps_next_to_now_match() {
    let totp = Totp::DEFAULT;
    let now = 1_000_000;
    for step in [now - 1, now, now + 1] {
        assert_eq!(totp.matching_step(SEED_SHA1, &totp.code(SEED_SHA1, step), now, 1), Some(step));
    }
    assert_eq!(totp.matching_step(SEED_SHA1, &format!(" {} ", totp.code(SEED_SHA1, now)), now, 1), Some(now));
    assert_eq!(totp.matching_step(SEED_SHA1, &totp.code(SEED_SHA1, now + 2), now, 1), None);
    assert_eq!(totp.matching_step(SEED_SHA1, &totp.code(SEED_SHA1, now - 2), now, 1), None);
    assert_eq!(totp.matching_step(SEED_SHA1, &totp.code(SEED_SHA1, now + 1), now, 0), None);
    assert_eq!(totp.matching_step(b"another secret", &totp.code(SEED_SHA1, now), now, 1), None);
    // The very first step: nothing before it.
    assert_eq!(totp.matching_step(SEED_SHA1, &totp.code(SEED_SHA1, 0), 0, 1), Some(0));
}

#[test]
fn refuses_what_is_not_a_code() {
    let totp = Totp::DEFAULT;
    let now = 1_000_000;
    let code = totp.code(SEED_SHA1, now);
    for given in
        ["", "12345", "1234567", "abcdef", "12 345", "１２３４５６", &format!("{code}0"), &format!("+{}", &code[1..])]
    {
        assert_eq!(totp.matching_step(SEED_SHA1, given, now, 1), None, "{given:?}");
    }
}

#[test]
fn names_for_otpauth() {
    assert_eq!(
        [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512].map(Algorithm::name),
        ["SHA1", "SHA256", "SHA512"]
    );
}
