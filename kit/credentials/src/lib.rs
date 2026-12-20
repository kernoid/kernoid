// SPDX-License-Identifier: MIT
//! Digital credentials (kernoid's KPR 0022): the formats and checks a verifier, an issuer and a holder share, as pure
//! functions without I/O.
//!
//! - [`jose`]: JSON Web Keys, Signatures and Encryption – what the formats and protocols below need of JOSE;
//! - [`sdjwt`]: SD-JWT (RFC 9901) – issuing, reading with every refusal, key binding, presenting a subset;
//! - [`vc`]: SD-JWT VC – the format `dc+sd-jwt`, issuer keys from `x5c` or issuer metadata;
//! - [`status`]: token status lists;
//! - [`dcql`]: DCQL queries – matching credentials, checking responses, keeping only what was asked for;
//! - [`holder`]: what an app holds, which credentials answer a request, the response with only what was asked for;
//! - [`openid4vci`]: OpenID4VCI – offers, issuer metadata, proofs, credential requests and responses, DPoP;
//! - [`openid4vp`]: OpenID4VP – the verifier's request and its checks of a response, the wallet's checks of a request
//!   and its encrypted response;
//! - [`trust`]: chains to trust anchors and the client identifiers that name certificates;
//! - [`testing`] (feature `testing`): a certification authority for tests.

pub mod dcql;
pub mod holder;
pub mod jose;
pub mod openid4vci;
pub mod openid4vp;
pub mod sdjwt;
pub mod status;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod trust;
pub mod vc;
