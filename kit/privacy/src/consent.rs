// SPDX-License-Identifier: MIT
//! Consents (KPR 0020, 6): a versioned text, and who agreed or withdrew when. Withdrawing stops what the consent
//! covered; whether data must then be erased is the program's rule, expressed as retention.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// One version of a consent text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Text {
    /// The text's id, the same for all its versions.
    pub id: String,
    pub version: u32,
    /// The text in each language (`de`, `en` …).
    pub texts: BTreeMap<String, String>,
    /// What it covers: kinds of data and purposes, as the program names them.
    #[serde(default)]
    pub covers: Vec<String>,
}

/// A subject agreed to, or withdrew from, a version of a text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub subject: String,
    /// Who gave or withdrew it for the subject, when it was not the subject (e.g. a parent for a minor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    pub text: String,
    pub version: u32,
    pub given: bool,
    pub at: Timestamp,
}

/// The consent of `subject` to `text` at `at`: the version agreed to last, if the subject has not withdrawn since.
/// Decisions are taken in the order of their times (and of the slice for equal times).
pub fn in_force<'d>(decisions: &'d [Decision], subject: &str, text: &str, at: Timestamp) -> Option<&'d Decision> {
    let mut relevant: Vec<&Decision> = decisions
        .iter()
        .filter(|decision| decision.subject == subject && decision.text == text && decision.at <= at)
        .collect();
    relevant.sort_by_key(|decision| decision.at);
    relevant.last().copied().filter(|decision| decision.given)
}

/// Whether `subject` has agreed to at least version `minimum` of `text` at `at` – a newer version of a text with more
/// in it needs a new consent.
pub fn agreed(decisions: &[Decision], subject: &str, text: &str, minimum: u32, at: Timestamp) -> bool {
    in_force(decisions, subject, text, at).is_some_and(|decision| decision.version >= minimum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + second).unwrap()
    }

    fn decision(version: u32, given: bool, second: i64) -> Decision {
        Decision { subject: "s".into(), by: None, text: "photos".into(), version, given, at: at(second) }
    }

    #[test]
    fn the_last_decision_counts() {
        let decisions = [decision(1, true, 10), decision(1, false, 20), decision(2, true, 30)];
        assert!(in_force(&decisions, "s", "photos", at(5)).is_none());
        assert_eq!(in_force(&decisions, "s", "photos", at(15)).map(|d| d.version), Some(1));
        assert!(in_force(&decisions, "s", "photos", at(25)).is_none());
        assert!(agreed(&decisions, "s", "photos", 2, at(30)));
        assert!(!agreed(&decisions, "s", "photos", 3, at(30)));
        assert!(!agreed(&decisions, "t", "photos", 1, at(30)));
        assert!(!agreed(&decisions, "s", "other", 1, at(30)));
    }
}
