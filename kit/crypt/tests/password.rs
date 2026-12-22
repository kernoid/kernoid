// SPDX-License-Identifier: MIT
//! Password hashing (`kernoid_crypt::password`): hashes stored before keep verifying – PHC strings of the reference
//! implementation and of the crate argon2 0.6.0, which kernoid's identity used until 0.8.6 – and what is refused.

use kernoid_crypt::password::{self, Cost};

const PASSWORD: &[u8] = b"correct horse battery staple";

/// Written by kernoid 0.8.6's identity (argon2 0.6.0) with the cost of a login: what `account_passwords` holds.
const STORED_LOGIN: [&str; 2] = [
    "$argon2id$v=19$m=19456,t=2,p=1$AQqcPGgZFDBbPBFmp0Bpzw$vaDF0m22d/JkEdol8wICS5OsmE81FS1qLtDiRRY1fbg",
    "$argon2id$v=19$m=19456,t=2,p=1$OMd87/g1cYavt6OTYvql/g$fukzoKfU4/VrKLcsI2dLbI7/a6PbFeeGQllN0riVxxc",
];
/// Written by the same with an older, smaller cost.
const STORED_WEAK: &str =
    "$argon2id$v=19$m=8192,t=1,p=1$bgXGE4e6ykqI4f/UEeF9ew$4NzBEnNHdDMf9UEhzUqeVrPrLigC5Db2JTnZGHr/X/E";

#[test]
fn hashes_stored_before_keep_verifying() {
    for stored in STORED_LOGIN {
        assert!(password::verify(stored, PASSWORD), "{stored}");
        assert!(!password::verify(stored, b"correct horse battery stapl"));
        assert!(!password::needs_rehash(stored, Cost::LOGIN));
    }
    assert!(password::verify(STORED_WEAK, PASSWORD));
    assert!(password::needs_rehash(STORED_WEAK, Cost::LOGIN));
}

/// The reference implementation's test of Argon2id, version 0x13 (phc-winner-argon2, `src/test.c`): "password" with
/// the salt "somesalt", 64 MiB, 2 passes, 1 lane.
#[test]
fn the_reference_implementations_hash_verifies() {
    let reference = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
    assert!(password::verify(reference, b"password"));
    assert!(!password::verify(reference, b"Password"));
    assert!(password::needs_rehash(reference, Cost::LOGIN));
}

#[test]
fn new_hashes_have_the_form_of_those_before() {
    let first = password::hash(PASSWORD, Cost::LOGIN).unwrap();
    let second = password::hash(PASSWORD, Cost::LOGIN).unwrap();
    assert_ne!(first, second, "every hash has its own salt");
    for hash in [&first, &second] {
        // The same shape as what is stored: a salt of 16 bytes (22 characters), a hash of 32 (43).
        let fields: Vec<&str> = hash.split('$').collect();
        assert_eq!(fields[..4], ["", "argon2id", "v=19", "m=19456,t=2,p=1"], "{hash}");
        assert_eq!((fields[4].len(), fields[5].len()), (22, 43), "{hash}");
        assert_eq!(hash.len(), STORED_LOGIN[0].len());
        assert!(password::verify(hash, PASSWORD));
        assert!(!password::needs_rehash(hash, Cost::LOGIN));
        assert!(password::needs_rehash(hash, Cost { memory_kib: 8 * 1024, passes: 1, lanes: 1 }));
    }
}

#[test]
fn refuses_what_is_no_hash() {
    for hash in [
        "",
        "not a phc string",
        "$argon2id$v=19$m=19456,t=2,p=1$",
        // Another algorithm's name.
        "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E",
        // The stored hash, its last character changed.
        "$argon2id$v=19$m=19456,t=2,p=1$AQqcPGgZFDBbPBFmp0Bpzw$vaDF0m22d/JkEdol8wICS5OsmE81FS1qLtDiRRY1fbh",
    ] {
        assert!(!password::verify(hash, PASSWORD), "{hash:?}");
        assert!(password::needs_rehash(hash, Cost::LOGIN) || hash.starts_with("$argon2id$v=19$m=19456"), "{hash:?}");
    }
    assert!(password::needs_rehash("not a phc string", Cost::LOGIN));
    assert_eq!(
        password::hash(PASSWORD, Cost { memory_kib: 1, passes: 1, lanes: 1 }),
        Err(password::PasswordError::Cost)
    );
}

#[test]
fn the_cost_of_protected_keys() {
    // RFC 9106, 4, the second recommended option; OpenPGP writes the memory as a power of two (2^16 KiB).
    assert_eq!(Cost::PROTECTED_KEY, Cost { memory_kib: 1 << 16, passes: 3, lanes: 4 });
}

/// Keys derived from a passphrase are Argon2id's output itself: the same as in the reference implementation's hash.
#[test]
fn a_derived_key_is_the_reference_implementations_output() {
    let cost = Cost { memory_kib: 65536, passes: 2, lanes: 1 };
    let key = password::derive(b"password", b"somesalt", cost).unwrap();
    let hash = kernoid_codec::base64::STANDARD_NO_PAD.encode(*key);
    assert_eq!(hash, "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc");
    assert!(password::derive(b"password", b"short", cost).is_err());
}
