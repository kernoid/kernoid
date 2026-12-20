// SPDX-License-Identifier: MIT
//! kernoid's one implementation of encodings, each behind a feature of the same name and without dependencies:
//! what a server, an app or a program built on kernoid reads and writes in a fixed format of bytes or characters.

#[cfg(feature = "cbor")]
pub mod cbor;
#[cfg(feature = "idna")]
pub mod idna;
#[cfg(feature = "protobuf")]
pub mod protobuf;
#[cfg(feature = "qr")]
pub mod qr;
#[cfg(feature = "quoted-printable")]
pub mod quoted_printable;
