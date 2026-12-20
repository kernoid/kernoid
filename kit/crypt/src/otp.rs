// SPDX-License-Identifier: MIT
//! One-time passwords: HOTP (RFC 4226) – a code from a secret and a counter, cut from an HMAC by dynamic truncation –
//! and TOTP (RFC 6238), whose counter is the number of time steps since the Unix epoch. HMAC through aws-lc-rs.
//!
//! What an authenticator app needs to know (`otpauth://` URIs, their QR codes) and what a server stores (the secret,
//! the last step taken, so that a code works once) are the caller's.

use aws_lc_rs::hmac;

/// The hash of the HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1, what authenticator apps take by default – RFC 4226's own.
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    fn hmac(self) -> hmac::Algorithm {
        match self {
            Algorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Algorithm::Sha256 => hmac::HMAC_SHA256,
            Algorithm::Sha512 => hmac::HMAC_SHA512,
        }
    }

    /// Its name in an `otpauth://` URI.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }
}

/// The HOTP value of `secret` at `counter` with `digits` digits (6 to 9; RFC 4226, 5.3): the HMAC of the counter,
/// dynamically truncated to 31 bits, modulo 10^digits.
pub fn hotp(algorithm: Algorithm, secret: &[u8], counter: u64, digits: u32) -> u32 {
    assert!((6..=9).contains(&digits), "HOTP has 6 to 9 digits");
    let mac = hmac::sign(&hmac::Key::new(algorithm.hmac(), secret), &counter.to_be_bytes());
    let mac = mac.as_ref();
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([mac[offset] & 0x7f, mac[offset + 1], mac[offset + 2], mac[offset + 3]]);
    value % 10u32.pow(digits)
}

/// The parameters of TOTP (RFC 6238, 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totp {
    pub algorithm: Algorithm,
    /// Digits of a code, 6 to 9.
    pub digits: u32,
    /// The time step in seconds (X), from the Unix epoch (T0 = 0).
    pub step: u64,
}

impl Totp {
    /// What authenticator apps take without being told otherwise: HMAC-SHA-1, six digits, 30-second steps.
    pub const DEFAULT: Totp = Totp { algorithm: Algorithm::Sha1, digits: 6, step: 30 };

    /// The step of the time `unix_seconds`.
    pub fn step_at(&self, unix_seconds: u64) -> u64 {
        unix_seconds / self.step
    }

    /// The code of `step`, with leading zeros.
    pub fn code(&self, secret: &[u8], step: u64) -> String {
        format!("{:0width$}", hotp(self.algorithm, secret, step, self.digits), width = self.digits as usize)
    }

    /// The step `given` is the code of, among the `window` steps before and after `now` and `now` itself. Every
    /// candidate is computed and compared in constant time, so that the time taken does not tell which one matched;
    /// anything but exactly `digits` ASCII digits (surrounding white space aside) never matches.
    pub fn matching_step(&self, secret: &[u8], given: &str, now: u64, window: u64) -> Option<u64> {
        let given = given.trim();
        if given.len() != self.digits as usize || !given.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut found = None;
        for step in now.saturating_sub(window)..=now.saturating_add(window) {
            if constant_time_eq(self.code(secret, step).as_bytes(), given.as_bytes()) {
                found = Some(step);
            }
        }
        found
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
