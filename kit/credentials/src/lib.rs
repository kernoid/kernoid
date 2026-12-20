// SPDX-License-Identifier: MIT
//! Digital credentials (kernoid's KPR 0022): the formats and checks a verifier, an issuer and a holder share, as pure
//! functions without I/O.
//!
//! - [`jose`]: JSON Web Keys, Signatures and Encryption – what the formats and protocols below need of JOSE.

pub mod jose;
pub mod sdjwt;
pub mod status;
