// SPDX-License-Identifier: AGPL-3.0-or-later
//! How much one request holds in memory (KPR 0002, 11.1): what its result references copy, the contents its methods load
//! and the answers it collects draw on one budget of bytes. What would go over it is refused before it is copied or
//! loaded – `requestTooLarge` for a method, `tooLarge` for one object of a `*/set`.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

use crate::{
    method::{Object, SetError},
    request::MethodError,
};

/// The least a request may hold. More where messages may be large: twice the largest message.
const MIN_HELD: usize = 64 * 1024 * 1024;
/// What a value takes itself, and an entry of an object besides its key and value.
const NODE: usize = size_of::<Value>();
const ENTRY: usize = size_of::<String>() + 16;

/// The request would hold more than it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exceeded;

const EXCEEDED: &str = "this is more than one request may hold: ask for less at once";

impl From<Exceeded> for MethodError {
    fn from(_: Exceeded) -> Self {
        Self::new("requestTooLarge", EXCEEDED)
    }
}

impl From<Exceeded> for SetError {
    fn from(_: Exceeded) -> Self {
        Self::new("tooLarge", EXCEEDED)
    }
}

/// The bytes a request holds, and may hold. One request runs its calls one after the other.
#[derive(Debug)]
pub(crate) struct Budget {
    held: AtomicUsize,
    limit: usize,
}

impl Budget {
    pub fn new(max_message_size: u64) -> Self {
        let limit = usize::try_from(max_message_size).unwrap_or(usize::MAX).saturating_mul(2).max(MIN_HELD);
        Self { held: AtomicUsize::new(0), limit }
    }

    /// Takes `bytes`, if they are left; otherwise nothing is taken.
    pub fn hold(&self, bytes: usize) -> Result<(), Exceeded> {
        let held = self.held().saturating_add(bytes);
        if held > self.limit {
            return Err(Exceeded);
        }
        self.held.store(held, Ordering::Relaxed);
        Ok(())
    }

    /// Takes what an answer takes.
    pub fn hold_value(&self, value: &Value) -> Result<(), Exceeded> {
        self.hold(cost(value))
    }

    pub fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// Gives back everything taken since it held `mark`: what was held for that time is dropped.
    pub fn back_to(&self, mark: usize) {
        self.held.store(mark, Ordering::Relaxed);
    }

    /// Counts answers that are there already, over the limit too: what comes after them is refused.
    pub fn count(&self, answers: &[(String, Value)]) {
        let bytes = answers.iter().fold(self.held(), |held, (_, value)| held.saturating_add(cost(value)));
        self.held.store(bytes, Ordering::Relaxed);
    }

    /// Whether anything is left.
    pub fn check(&self) -> Result<(), Exceeded> {
        self.hold(0)
    }
}

/// About how many bytes a value takes in memory.
pub(crate) fn cost(value: &Value) -> usize {
    NODE + match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(text) => text.len(),
        Value::Array(items) => items.iter().map(cost).sum(),
        Value::Object(entries) => cost_of_entries(entries),
    }
}

fn cost_of_entries(entries: &Object) -> usize {
    entries.iter().map(|(key, value)| ENTRY + key.len() + cost(value)).sum()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn what_goes_over_is_refused_and_not_counted() {
        let budget = Budget::new(0);
        assert_eq!(budget.limit, MIN_HELD);
        assert_eq!(Budget::new(50 * 1024 * 1024).limit, 100 * 1024 * 1024);
        assert_eq!(Budget::new(u64::MAX).limit, usize::MAX);
        budget.hold(MIN_HELD - 10).unwrap();
        assert_eq!(budget.hold(11), Err(Exceeded));
        assert_eq!(budget.hold(usize::MAX), Err(Exceeded));
        budget.hold(10).unwrap();
        budget.back_to(5);
        assert_eq!(budget.held(), 5);
        // Answers that are there count, whatever they take.
        budget.back_to(MIN_HELD);
        budget.check().unwrap();
        budget.count(&[("a".into(), json!("b"))]);
        assert_eq!(budget.check(), Err(Exceeded));
    }

    #[test]
    fn values_cost_what_they_take() {
        assert_eq!(cost(&json!(1)), NODE);
        assert_eq!(cost(&json!(["abc", null])), 3 * NODE + 3);
        assert_eq!(cost(&json!({ "key": "abc" })), 2 * NODE + ENTRY + 6);
    }
}
