// SPDX-License-Identifier: MIT
//! Full-text search on the device (RFC 0017): over what only a device can read – spaces of streams, vaults on
//! spaces, end-to-end encrypted mail –, in the device's own database.
//!
//! - [`text`]: words cut at Unicode word boundaries, folded, stemmed ([`stem`]: German and English, kernoid's own,
//!   following Snowball's algorithms).
//! - [`query`]: kernoid's query language – terms, phrases, `-`, `OR`, groups, `field:`, `facet:`, `date:` ranges.
//! - [`Index`]: the index in the device's database (SQLite FTS5 stores and ranks), kept up to date in rounds from a
//!   [`Source`] through the program's [`Indexer`], searched with the program's permissions
//!   ([`Index::search_filtered`]).
//! - Sources and indexers of the kit: [`spaces::StreamSource`] (the streams a device follows), [`vault::Vault`]
//!   (kernoid's vaults on spaces, the feature `vault`), [`mail`] (decrypted mail, the feature `mail`).
//!
//! The index is a view: everything in it is made from the source and can be dropped. It lives in the database of the
//! data it is made from – a vault's sealed store, a program's own –, never beside it, and is removed with it.

pub mod index;
#[cfg(feature = "mail")]
pub mod mail;
pub mod query;
pub mod source;
#[cfg(feature = "spaces")]
pub mod spaces;
pub mod stem;
pub mod text;
#[cfg(feature = "vault")]
pub mod vault;

pub use index::{Hit, Index, Results, Round, SearchOptions, Snippet, Sort};
pub use query::{Query, QueryError};
pub use source::{Change, Changes, Document, Field, Indexer, Source, SourceError, Weight};
pub use stem::Language;

/// Why the index failed.
#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("the index's database: {0}")]
    Store(#[from] rusqlite::Error),
    #[error("the source: {0}")]
    Source(SourceError),
    #[error("the indexer: {0}")]
    Indexer(String),
    #[error("a cursor or field list that is not JSON: {0}")]
    Cursor(serde_json::Error),
    #[error(transparent)]
    Query(#[from] QueryError),
}
