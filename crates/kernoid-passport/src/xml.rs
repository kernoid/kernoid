// SPDX-License-Identifier: AGPL-3.0-or-later
//! The XML kernoid verifies signatures of – SAML's messages (`saml`) and trusted lists of digital credentials
//! (`credentials::trusted_list`): the tree (`dom`, on kernoid-markup's strict reader), Exclusive XML Canonicalization
//! (`c14n`) and the keys of XML signatures (`keys`). Kernoid's own, under the SAML rule of `CLAUDE.md`.

pub(crate) mod c14n;
pub mod dom;
pub mod keys;

/// Why a document or a key is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct XmlError(pub(crate) String);
