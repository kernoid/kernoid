// SPDX-License-Identifier: MIT
//! kernoid's one implementation of binary encodings, each a feature, each written once from its standard – the
//! server, the kit and the apps share them. No I/O beyond the `Read` and `Write` a caller hands in.
//!
//! - `base64` – bytes as text (RFC 4648): [`base64`] and base64url, [`base32`], base16 ([`hex`]); strict reading.
//! - `ber` – BER (X.690) as LDAP sends it: [`ber`], on [`der`]'s types.
//! - `der` – DER (X.690), read strictly and written ([`der`]), with the times it carries ([`time`]).
//! - `deflate` – raw deflate (RFC 1951): compressing, inflating with a limit ([`deflate`]).
//! - `x509` – certificates, names, extensions, CRLs and certification requests ([`x509`]), and PEM ([`x509::pem`]).
//! - `zip` – ZIP archives with ZIP64, written as a stream and read whole ([`zip`]).

#[cfg(feature = "base64")]
pub mod base64;
#[cfg(feature = "ber")]
pub mod ber;
#[cfg(feature = "deflate")]
pub mod deflate;
#[cfg(feature = "der")]
pub mod der;
#[cfg(feature = "der")]
pub mod time;
#[cfg(feature = "x509")]
pub mod x509;
#[cfg(feature = "zip")]
pub mod zip;

#[cfg(feature = "base64")]
pub use base64::{base32, hex};
