// SPDX-License-Identifier: MIT
//! Retention and holds (KPR 0020, 5): how long a kind of data is kept at least and at most, and holds that keep an
//! object, a kind or a subject from being erased until they end. [`retained`] decides for one item; [`erasure`] what
//! an erasure request does to it. Both are pure functions – a program enforces the same rules on devices as on a
//! server.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

const DAY: i64 = 24 * 60 * 60;

/// How long one kind of data is kept, in days.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// The kind of data, as the holder names it in its inventory (`mail.trash`, `files.trash`, `identity.account` …).
    pub kind: String,
    /// Kept at least this long after it was made: erasure waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_days: Option<u32>,
    /// Removed after this long, by a job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_days: Option<u32>,
}

/// What a hold covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Covers {
    /// One object, by the id its holder gives it.
    Object(String),
    /// Every item of a kind.
    Kind(String),
    /// Everything about one subject.
    Subject(String),
}

/// Something that must not be erased until `end` (or until it is lifted), with a reason in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub covers: Covers,
    pub reason: String,
    /// None: until it is lifted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
}

impl Hold {
    /// Whether the hold is in force at `now` and covers `item`.
    pub fn covers(&self, item: &Item, now: Timestamp) -> bool {
        if self.end.is_some_and(|end| end <= now) {
            return false;
        }
        match &self.covers {
            Covers::Object(id) => item.object.as_deref() == Some(id.as_str()),
            Covers::Kind(kind) => item.kind == *kind,
            Covers::Subject(subject) => item.subject.as_deref() == Some(subject.as_str()),
        }
    }
}

/// One item of data a holder keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub created: Timestamp,
}

/// What the rules decide for an item at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// Kept; looked at again at `until` (none: no rule removes it).
    Keep {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
    },
    /// Past its maximum and not held: remove it.
    Remove,
    /// Past its maximum, but held: keep it unused until the hold ends (none: until the hold is lifted).
    Restrict {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
        reason: String,
    },
}

/// What an erasure request does to an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "erasure", rename_all = "snake_case")]
pub enum Erasure {
    /// Erase it now.
    Now,
    /// Held: restrict it, and erase it when the hold ends (none: when it is lifted).
    Restrict {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
        reason: String,
    },
    /// Its minimum is not over: keep it, restricted, and erase it then.
    Wait { until: Timestamp },
}

fn days(count: u32) -> SignedDuration {
    SignedDuration::from_secs(i64::from(count) * DAY)
}

fn rule_of<'r>(item: &Item, rules: &'r [Rule]) -> Option<&'r Rule> {
    rules.iter().find(|rule| rule.kind == item.kind)
}

/// The hold that keeps `item` longest at `now`: one without an end before any with one, otherwise the latest end.
fn strongest_hold<'h>(item: &Item, holds: &'h [Hold], now: Timestamp) -> Option<&'h Hold> {
    holds.iter().filter(|hold| hold.covers(item, now)).max_by(|a, b| match (a.end, b.end) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(a), Some(b)) => a.cmp(&b),
    })
}

/// What the rules and holds decide for `item` at `now`: kept (until when), removed, or restricted while a hold keeps
/// it past its maximum.
pub fn retained(item: &Item, rules: &[Rule], holds: &[Hold], now: Timestamp) -> Decision {
    let Some(maximum) = rule_of(item, rules).and_then(|rule| rule.maximum_days) else {
        return Decision::Keep { until: None };
    };
    let end = item.created.saturating_add(days(maximum)).unwrap_or(Timestamp::MAX);
    if now < end {
        return Decision::Keep { until: Some(end) };
    }
    match strongest_hold(item, holds, now) {
        Some(hold) => Decision::Restrict { until: hold.end, reason: hold.reason.clone() },
        None => Decision::Remove,
    }
}

/// What an erasure request does to `item` at `now`: a hold restricts it until it ends; a minimum not yet over keeps
/// it until then; otherwise it is erased now. A hold wins over a minimum (it keeps at least as long, with a reason).
pub fn erasure(item: &Item, rules: &[Rule], holds: &[Hold], now: Timestamp) -> Erasure {
    if let Some(hold) = strongest_hold(item, holds, now) {
        return Erasure::Restrict { until: hold.end, reason: hold.reason.clone() };
    }
    if let Some(minimum) = rule_of(item, rules).and_then(|rule| rule.minimum_days) {
        let until = item.created.saturating_add(days(minimum)).unwrap_or(Timestamp::MAX);
        if now < until {
            return Erasure::Wait { until };
        }
    }
    Erasure::Now
}

/// Whether erasing `item` at `now` – by a person, a program or a retention maximum – is refused by a hold.
pub fn may_erase(item: &Item, holds: &[Hold], now: Timestamp) -> Result<(), String> {
    match strongest_hold(item, holds, now) {
        Some(hold) => Err(hold.reason.clone()),
        None => Ok(()),
    }
}

/// Checks a rule: a maximum shorter than the minimum could never be met.
pub fn check(rule: &Rule) -> Result<(), String> {
    match (rule.minimum_days, rule.maximum_days) {
        (Some(minimum), Some(maximum)) if maximum < minimum => {
            Err(format!("{}: the maximum ({maximum} days) is shorter than the minimum ({minimum} days)", rule.kind))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + day * DAY).unwrap()
    }

    fn item(kind: &str) -> Item {
        Item { kind: kind.into(), object: Some("o1".into()), subject: Some("s1".into()), created: at(0) }
    }

    fn rule(kind: &str, minimum: Option<u32>, maximum: Option<u32>) -> Rule {
        Rule { kind: kind.into(), minimum_days: minimum, maximum_days: maximum }
    }

    fn hold(covers: Covers, end: Option<i64>) -> Hold {
        Hold { covers, reason: "dispute".into(), end: end.map(at) }
    }

    #[test]
    fn retained_follows_the_table() {
        let rules = [rule("mail.trash", None, Some(30)), rule("ledger", Some(3650), None)];
        let cases: Vec<(Item, Vec<Hold>, i64, Decision)> = vec![
            // No rule: kept for good.
            (item("other"), vec![], 10_000, Decision::Keep { until: None }),
            // A minimum alone removes nothing.
            (item("ledger"), vec![], 10_000, Decision::Keep { until: None }),
            // Before the maximum: kept until it.
            (item("mail.trash"), vec![], 29, Decision::Keep { until: Some(at(30)) }),
            // At and after it: removed.
            (item("mail.trash"), vec![], 30, Decision::Remove),
            (item("mail.trash"), vec![], 400, Decision::Remove),
            // Held by object, kind or subject: restricted until the hold ends.
            (
                item("mail.trash"),
                vec![hold(Covers::Object("o1".into()), Some(60))],
                31,
                Decision::Restrict { until: Some(at(60)), reason: "dispute".into() },
            ),
            (
                item("mail.trash"),
                vec![hold(Covers::Kind("mail.trash".into()), None)],
                31,
                Decision::Restrict { until: None, reason: "dispute".into() },
            ),
            (
                item("mail.trash"),
                vec![hold(Covers::Subject("s1".into()), Some(40)), hold(Covers::Subject("s1".into()), Some(90))],
                31,
                Decision::Restrict { until: Some(at(90)), reason: "dispute".into() },
            ),
            // A hold that ended, or covers something else, keeps nothing.
            (item("mail.trash"), vec![hold(Covers::Object("o1".into()), Some(31))], 31, Decision::Remove),
            (item("mail.trash"), vec![hold(Covers::Object("o2".into()), None)], 31, Decision::Remove),
            (item("mail.trash"), vec![hold(Covers::Subject("s2".into()), None)], 31, Decision::Remove),
        ];
        for (number, (item, holds, day, expected)) in cases.into_iter().enumerate() {
            assert_eq!(retained(&item, &rules, &holds, at(day)), expected, "case {number}");
        }
    }

    #[test]
    fn a_hold_turns_erasure_into_restriction_and_erasure_follows_when_it_ends() {
        let rules = [rule("ledger", Some(100), None)];
        let held = [hold(Covers::Subject("s1".into()), Some(500))];
        assert_eq!(
            erasure(&item("ledger"), &rules, &held, at(10)),
            Erasure::Restrict { until: Some(at(500)), reason: "dispute".into() }
        );
        assert_eq!(may_erase(&item("ledger"), &held, at(10)), Err("dispute".into()));
        // The hold ended: the minimum is long over, so erase.
        assert_eq!(erasure(&item("ledger"), &rules, &held, at(500)), Erasure::Now);
        assert_eq!(may_erase(&item("ledger"), &held, at(500)), Ok(()));
        // Without a hold, the minimum makes it wait.
        assert_eq!(erasure(&item("ledger"), &rules, &[], at(10)), Erasure::Wait { until: at(100) });
        assert_eq!(erasure(&item("ledger"), &rules, &[], at(100)), Erasure::Now);
        assert_eq!(erasure(&item("other"), &rules, &[], at(0)), Erasure::Now);
    }

    #[test]
    fn rules_whose_maximum_is_below_their_minimum_are_refused() {
        assert!(check(&rule("a", Some(10), Some(5))).is_err());
        assert!(check(&rule("a", Some(5), Some(5))).is_ok());
        assert!(check(&rule("a", None, Some(5))).is_ok());
    }
}
