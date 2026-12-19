// SPDX-License-Identifier: MIT
//! Documents, and where they come from (KPR-0017, 3 and 4): a [`Source`] says what changed, an [`Indexer`] – the
//! program's – makes the document of what changed.

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{IndexError, Language};

/// How much a field counts: fields map to one of three classes, so that the index's schema stays fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weight {
    /// Names and titles: 10.
    High,
    /// Paths, people, labels: 3.
    Normal,
    /// Bodies and contents: 1.
    Low,
}

impl Weight {
    pub const ALL: [Weight; 3] = [Weight::High, Weight::Normal, Weight::Low];

    /// What a match in it counts for (BM25's column weight).
    pub fn factor(self) -> f64 {
        match self {
            Weight::High => 10.0,
            Weight::Normal => 3.0,
            Weight::Low => 1.0,
        }
    }

    pub(crate) fn column(self) -> &'static str {
        match self {
            Weight::High => "high",
            Weight::Normal => "normal",
            Weight::Low => "low",
        }
    }
}

/// A named text of a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub text: String,
    pub weight: Weight,
    /// Its language, whose stems it is indexed with; `None`: the stems of every language of the index.
    pub language: Option<Language>,
}

impl Field {
    pub fn new(name: &str, text: impl Into<String>, weight: Weight, language: Option<Language>) -> Self {
        Field { name: name.to_owned(), text: text.into(), weight, language }
    }
}

/// What a hit names.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Document {
    /// The program's identity of it, unique in the index.
    pub id: String,
    /// Where it lives – a space, a vault, a mail account; queries name the scopes they search.
    pub scope: String,
    pub fields: Vec<Field>,
    /// Values to filter and count by, several per name; matched exactly after folding.
    pub facets: Vec<(String, String)>,
    /// One instant to filter and sort by, in seconds since 1970 (UTC).
    pub date: Option<i64>,
}

/// Something that changed: its id and its stamp – what it was made from (a hash, a modseq) –, `None` when it is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub id: String,
    pub stamp: Option<String>,
}

/// What a source says in one round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes<C> {
    pub changes: Vec<Change>,
    /// The cursor after them, kept by the index once every change is indexed.
    pub cursor: C,
    /// Whether more changes wait after this cursor.
    pub more: bool,
    /// Scopes whose every document is among `changes`: what else the index holds of them is gone.
    pub complete: Vec<String>,
}

/// Why a source failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SourceError(pub String);

/// Where documents come from.
pub trait Source {
    type Cursor: Serialize + DeserializeOwned;

    /// What changed after `cursor` – ids with their stamps, or removed – and the cursor after them; at most about
    /// `limit` changes (a source that lists whole scopes may give more: the index indexes at most `limit` of them and
    /// asks again).
    fn changes(&self, cursor: Option<&Self::Cursor>, limit: usize) -> Result<Changes<Self::Cursor>, SourceError>;
}

/// What makes documents: the program's.
pub trait Indexer {
    /// The document for `id`, or `None` when it is no longer to be found.
    fn document(&self, id: &str) -> Result<Option<Document>, IndexError>;
}
