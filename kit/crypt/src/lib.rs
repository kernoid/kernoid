// SPDX-License-Identifier: MIT
//! End-to-end encryption of a space (feature `spaces`, on by default): the hybrid keys of [`pq`], the streams of
//! [`stream`] – roster, keys, records, links, signed requests to a relay –, the signed events of [`signed`] and
//! recovery codes ([`RecoveryCode`]).
//!
//! | Purpose | Algorithm |
//! |---|---|
//! | signing | Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204), both halves: [`pq`] |
//! | sealing to a person or device | X-Wing: ML-KEM-768 (FIPS 203) and X25519, then XChaCha20-Poly1305: [`pq`] |
//! | encrypting events, originals and earlier keys | XChaCha20-Poly1305, random 24-byte nonce – [`seal`], the nonce kept apart |
//! | deriving keys from a seed | HKDF-SHA256 (RFC 5869) |
//! | proving an invitation | HMAC-SHA256 (RFC 2104) |
//!
//! Limits, part of the design: removing a person protects the future, not the past; a compromised device reads until
//! the next generation of a key; losing every key and the recovery code loses the space; a relay sees which spaces it
//! holds, who sends when and how much, and the roster – not the events.
//!
//! With the feature `openpgp`: the end-to-end encryption of kernoid's apps (KPR 0006) – OpenPGP keys, messages and
//! PGP/MIME – in [`openpgp`]. With the feature `jose`: JWS, JWK, JWT checks and JWE (`jose`); with `cose`:
//! COSE_Key and COSE_Sign1 (`cose`) – both on the keys of `signing`, every signature through aws-lc-rs.
//!
//! With the feature `pki`: checking X.509 – certificates, CRLs and chains to anchors, OCSP, CMS `SignedData` of one
//! signer – and issuing it (keys, certificates, requests kernoid makes) in [`pki`].
//! With the feature `seal`: sealing with a symmetric key – XChaCha20-Poly1305 for one message and in STREAM segments –
//! in [`seal`]; `spaces` seals through it. A user of `seal` alone (kernoid-privacy, say) turns the default features
//! off and takes none of the spaces' hybrid keys (ML-KEM, ML-DSA, Ed25519).
//! Further procedures, each behind its feature: Web Push's message encryption (`ece`), password hashing with Argon2id
//! (`password`), HOTP and TOTP (`otp`), secrets – random tokens, their lookup hashes, comparing in constant time, keyed
//! hashes, codes (`secret`) –, PKCE (`pkce`) and the signatures of webhooks (`webhook`).
//!
//! With the feature `keystore`: where a program keeps such secrets on a computer – the system's key store ([`keystore`]).

#![cfg_attr(not(feature = "keystore"), forbid(unsafe_code))]

#[cfg(feature = "cose")]
pub mod cose;
#[cfg(feature = "ece")]
pub mod ece;
#[cfg(any(test, fuzzing))]
pub mod fuzz;
#[cfg(feature = "jose")]
pub mod jose;
#[cfg(feature = "keystore")]
pub mod keystore;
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
#[cfg(feature = "webhook")]
pub mod webhook;

#[cfg(feature = "spaces")]
pub use space::*;
#[cfg(feature = "spaces")]
use space::{derive, open_apart, seal_apart};
