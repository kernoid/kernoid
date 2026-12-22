// SPDX-License-Identifier: MIT
//! End-to-end encryption of a space (feature `spaces`, on by default): members and their keys from a seed, the chain of space keys, the strictly ordered member list beside the unordered events, envelopes
//! for events and originals, signed requests to a relay, invitations and recovery codes – with the hybrid keys of
//! [`pq`], the streams of [`stream`] and the signed events of [`signed`].
//!
//! | Purpose | Algorithm |
//! |---|---|
//! | signing | Ed25519 (RFC 8032) – hybrid with ML-DSA-65 and X-Wing for what is new: [`pq`] |
//! | wrapping a key for a member | HPKE (RFC 9180), mode Base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305 |
//! | encrypting events, originals and earlier keys | XChaCha20-Poly1305, random 24-byte nonce – [`seal`], the nonce kept apart |
//! | deriving keys from a seed | HKDF-SHA256 (RFC 5869) |
//! | proving an invitation | HMAC-SHA256 (RFC 2104) |
//!
//! Limits, part of the design: removing a member protects the future, not the past; a compromised device reads until
//! the next change of key; losing every key and the recovery code loses the space; a relay sees which spaces it
//! holds, who sends when and how much, and the member list – not the events.
//!
//! With the feature `openpgp`: the end-to-end encryption of kernoid's apps (KPR 0006) – OpenPGP keys, messages and
//! PGP/MIME – in [`openpgp`]. With the feature `jose`: JWS, JWK, JWT checks and JWE (`jose`); with `cose`:
//! COSE_Key and COSE_Sign1 (`cose`) – both on the keys of `signing`, every signature through aws-lc-rs.
//!
//! With the feature `pki`: checking X.509 – certificates, CRLs and chains to anchors, OCSP, CMS `SignedData` of one
//! signer – and issuing it (keys, certificates, requests kernoid makes) in [`pki`].
//! With the feature `seal`: sealing with a symmetric key – XChaCha20-Poly1305 for one message and in STREAM segments –
//! in [`seal`]; `spaces` seals through it. A user of `seal` alone (kernoid-privacy, say) turns the default features
//! off and takes none of the spaces' hybrid keys (HPKE, ML-KEM, ML-DSA, Ed25519).
//! Further procedures, each behind its feature: Web Push's message encryption (`ece`), password hashing with Argon2id
//! (`password`), HOTP and TOTP (`otp`), secrets – random tokens, their lookup hashes, comparing in constant time, keyed
//! hashes, codes (`secret`) – and PKCE (`pkce`).

#[cfg(feature = "cose")]
pub mod cose;
#[cfg(feature = "ece")]
pub mod ece;
#[cfg(any(test, fuzzing))]
pub mod fuzz;
#[cfg(feature = "jose")]
pub mod jose;
#[cfg(feature = "openpgp")]
pub mod openpgp;
#[cfg(feature = "otp")]
pub mod otp;
#[cfg(feature = "password")]
pub mod password;
#[cfg(feature = "pkce")]
pub mod pkce;
#[cfg(feature = "pki")]
pub mod pki;
#[cfg(feature = "spaces")]
pub mod pq;
#[cfg(feature = "seal")]
pub mod seal;
#[cfg(feature = "secret")]
pub mod secret;
#[cfg(feature = "spaces")]
pub mod signed;
#[cfg(any(feature = "jose", feature = "cose"))]
pub mod signing;
#[cfg(feature = "spaces")]
mod space;
#[cfg(feature = "spaces")]
pub mod stream;

#[cfg(feature = "spaces")]
pub use space::*;
#[cfg(feature = "spaces")]
use space::{derive, open_apart, seal_apart};
