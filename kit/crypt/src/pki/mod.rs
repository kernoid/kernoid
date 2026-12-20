// SPDX-License-Identifier: MIT
//! Checking X.509 (feature `pki`): kernoid's own checks of certificates, CRLs and chains to the caller's anchors
//! ([`x509`]), OCSP ([`ocsp`], RFC 6960) and CMS `SignedData` of one signer ([`cms`]) – written from RFC 5280,
//! RFC 5652, RFC 5035, RFC 6960 and RFC 8954; signatures and hashes through aws-lc-rs, nothing weaker than SHA-2 and
//! RSA of 2048 bits. DER, the times it carries and X.509's structures are kernoid-codec's ([`der`], [`time`]).
//!
//! kernoid-proof's time stamps (RFC 3161) and kernoid-credentials' trust anchors and chains check their certificates
//! here. Nothing here reaches the network: what has to be fetched – an OCSP response – goes through the caller's
//! [`Transport`].
//!
//! TLS servers' certificates have a profile of their own ([`tls`]: RFC 5280 with RFC 6125 and 9525's host names,
//! `serverAuth`, name constraints, P-521 and Ed25519, an anchor the caller vouches for) – DANE's (`kernoid-smtp`).
//!
//! Issuing is here too ([`issue`]): keys, certificates and PKCS #10 requests kernoid makes itself – the SAML key's,
//! ACME's, the CAs of digital credentials kernoid certifies, and those of tests.

pub mod cms;
pub mod issue;
pub mod ocsp;
pub mod tls;
pub mod x509;

pub use kernoid_codec::{der, time};

/// Why a transport could not deliver a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TransportError(pub String);

/// How requests reach a TSA or an OCSP responder: HTTP `POST` with a media type, the reply's body back – a device's
/// HTTP client, kernoid's `outbound`, a recording in tests.
pub trait Transport {
    /// Posts `body` as `media_type` to `url` and returns the reply's body; a reply that is not a success is an error.
    fn post(&self, url: &str, media_type: &str, body: &[u8]) -> Result<Vec<u8>, TransportError>;
}
