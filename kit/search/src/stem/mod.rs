// SPDX-License-Identifier: MIT
//! Stemmers: kernoid's own, following Snowball's algorithms (snowballstem.org), each tested against Snowball's
//! vocabulary and its expected output. A further language comes with its own vocabulary test.

pub mod english;
pub mod german;

use serde::{Deserialize, Serialize};

/// A language whose words are stemmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "de")]
    German,
    #[serde(rename = "en")]
    English,
}

impl Language {
    /// Every language there is a stemmer for.
    pub const ALL: [Language; 2] = [Language::German, Language::English];

    /// Its code (BCP 47's primary language subtag).
    pub fn code(self) -> &'static str {
        match self {
            Language::German => "de",
            Language::English => "en",
        }
    }

    /// The language of a code such as `de`, `en-GB` (only the primary subtag counts).
    pub fn from_code(code: &str) -> Option<Language> {
        let primary = code.split(['-', '_']).next().unwrap_or_default().to_ascii_lowercase();
        match primary.as_str() {
            "de" => Some(Language::German),
            "en" => Some(Language::English),
            _ => None,
        }
    }

    /// The stem of a lowercase word.
    pub fn stem(self, word: &str) -> String {
        match self {
            Language::German => german::stem(word),
            Language::English => english::stem(word),
        }
    }
}
