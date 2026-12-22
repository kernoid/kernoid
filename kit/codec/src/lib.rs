// SPDX-License-Identifier: MIT
//! kernoid's one implementation of encodings, each a feature, each written once from its standard – the
//! server, the kit and the apps share them. No I/O beyond the `Read` and `Write` a caller hands in.
//!
//! - `base64` – bytes as text (RFC 4648): [`base64`] and base64url, [`base32`], base16 ([`hex`]); strict reading.
//! - `cbor` – CBOR (RFC 8949): decoding with profiles (WebAuthn's, deterministic), deterministic encoding ([`cbor`]).
//! - `ber` – BER (X.690) as LDAP sends it: [`ber`], on [`der`]'s types.
//! - `der` – DER (X.690), read strictly and written ([`der`]), with the times it carries ([`time`]).
//! - `deflate` – raw deflate (RFC 1951): compressing, inflating with a limit ([`deflate`]).
//! - `idna` – internationalized domain names: Punycode (RFC 3492) and UTS #46 ([`idna`]).
//! - `percent` – percent-encoding (RFC 3986) and `application/x-www-form-urlencoded` (WHATWG URL) ([`percent`]).
//! - `protobuf` – protocol buffers' wire format, written and read ([`protobuf`]).
//! - `qr` – QR codes (ISO/IEC 18004) as modules to draw ([`qr`]).
//! - `quoted-printable` – quoted-printable (RFC 2045) and the `Q` encoding of RFC 2047 ([`quoted_printable`]).
//! - `x509` – certificates, names, extensions, CRLs and certification requests ([`x509`]), and PEM ([`x509::pem`]).
//! - `zip` – ZIP archives with ZIP64, written as a stream and read whole ([`zip`]).

#[cfg(feature = "base64")]
pub mod base64;
#[cfg(feature = "ber")]
pub mod ber;
#[cfg(feature = "cbor")]
pub mod cbor;
#[cfg(feature = "deflate")]
pub mod deflate;
#[cfg(feature = "der")]
pub mod der;
#[cfg(any(test, fuzzing))]
pub mod fuzz;
#[cfg(feature = "idna")]
pub mod idna;
#[cfg(feature = "percent")]
pub mod percent;
#[cfg(feature = "protobuf")]
pub mod protobuf;
#[cfg(feature = "qr")]
pub mod qr;
#[cfg(feature = "quoted-printable")]
pub mod quoted_printable;
#[cfg(feature = "der")]
pub mod time;
#[cfg(feature = "x509")]
pub mod x509;
#[cfg(feature = "zip")]
pub mod zip;

#[cfg(feature = "base64")]
pub use base64::{base32, hex};
