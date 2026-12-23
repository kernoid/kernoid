// SPDX-License-Identifier: MIT
//! How simultaneous changes of one object come together (KPR 0004, 23.2): its state is a function of the set of its
//! changes, whatever order they arrived in. Each change names the ones its author had seen; of the writes to a place that
//! no other one followed the last counts, and the others are told as conflicts.

use std::collections::{BTreeMap, HashMap};

use kernoid_base::{Sha256Hash, log::DeviceId};
use kernoid_pim::jmap::{escape_part, pointer_parts};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A JSON object.
pub type Object = Map<String, Value>;

/// The most changes one names as seen.
pub(super) const MAX_SEEN: usize = 64;
/// The longest uid, in bytes.
pub(super) const MAX_UID: usize = 1024;

/// Something another device did at the same time that does not show in the object: it is told, not lost.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Conflict {
    /// The place it is about: `title`, `participants/p1`; none for a deletion that did not hold.
    pub place: Option<String>,
    /// What was written there; `null` for a removal.
    pub value: Value,
    /// The device that wrote it ([`crate::streams::Streams::device_name`]), and when, in milliseconds since 1970.
    pub device: DeviceId,
    pub time: u64,
}

/// A change of an object as an event has it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Written {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<Sha256Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<Object>,
    /// Values canonical JSON does not have – numbers with a fraction –, as JSON text.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub text: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gone: bool,
}

/// A place in an object: a property, or an entry of a property that is a map.
type Place = (String, Option<String>);

fn place_of(pointer: &str) -> Option<Place> {
    if pointer.starts_with('/') {
        return None;
    }
    let mut parts = pointer_parts(pointer).into_iter();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(property), entry, None) if !property.is_empty() => Some((property, entry)),
        _ => None,
    }
}

/// The key of a place in `set`.
pub(super) fn pointer(property: &str, entry: Option<&str>) -> String {
    match entry {
        Some(entry) => format!("{}/{}", escape_part(property), escape_part(entry)),
        None => escape_part(property),
    }
}

/// A change, read and in order.
#[derive(Debug, Clone)]
pub(super) struct Change {
    event: Sha256Hash,
    device: DeviceId,
    time: u64,
    seen: Vec<Sha256Hash>,
    writes: Vec<(Place, Value)>,
    new: bool,
    gone: bool,
}

impl Change {
    /// Reads a change; `None` for one that does not keep to the rules, which every device passes over alike.
    pub fn read(event: Sha256Hash, device: DeviceId, time: u64, written: Written) -> Option<Self> {
        let Written { seen, set, text, new, gone } = written;
        if seen.len() > MAX_SEEN || (gone && (new || set.is_some() || !text.is_empty())) {
            return None;
        }
        if !gone && set.is_none() && text.is_empty() {
            return None;
        }
        let mut writes = Vec::new();
        for (key, value) in set.unwrap_or_default() {
            writes.push((place_of(&key)?, value));
        }
        for (key, value) in text {
            let place = place_of(&key)?;
            if writes.iter().any(|(other, _)| *other == place) {
                return None;
            }
            writes.push((place, serde_json::from_str(&value).ok()?));
        }
        // Its uid is what it is found by, not something to change.
        if writes.iter().any(|((property, _), _)| property == "uid") {
            return None;
        }
        Some(Self { event, device, time, seen, writes, new, gone })
    }
}

/// What follows from the changes of an object.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Merged {
    /// None if it was deleted.
    pub object: Option<Object>,
    /// The changes that no other one had seen: what a change made now names.
    pub seen: Vec<Sha256Hash>,
    pub conflicts: Vec<Conflict>,
    /// When it was changed first and last, in milliseconds since 1970.
    pub first: u64,
    pub last: u64,
}

/// Which changes come before which, by what their authors had seen: every change is put on a chain, and knows how far on
/// each chain it had seen.
struct Causes {
    /// Of each change its chain and its place there.
    on: Vec<(usize, usize)>,
    /// Of each change the last place seen, by chain – its own included.
    known: Vec<BTreeMap<usize, usize>>,
    /// The changes, each after those it had seen.
    order: Vec<usize>,
    /// The changes nobody had seen.
    heads: Vec<usize>,
}

impl Causes {
    fn of(changes: &[Change]) -> Self {
        let index: HashMap<Sha256Hash, usize> = changes.iter().enumerate().map(|(n, c)| (c.event, n)).collect();
        // What is not here – withheld, or passed over – orders nothing.
        let before: Vec<Vec<usize>> = changes
            .iter()
            .map(|change| {
                let mut seen: Vec<usize> = change.seen.iter().filter_map(|hash| index.get(hash).copied()).collect();
                seen.sort_unstable();
                seen.dedup();
                seen
            })
            .collect();
        let mut after: Vec<Vec<usize>> = vec![Vec::new(); changes.len()];
        for (at, seen) in before.iter().enumerate() {
            seen.iter().for_each(|earlier| after[*earlier].push(at));
        }
        let heads = (0..changes.len()).filter(|at| after[*at].is_empty()).collect();
        let mut waiting: Vec<usize> = before.iter().map(Vec::len).collect();
        // A change names events by their hash, so there are no circles, and each one gets its turn.
        let mut order: Vec<usize> = (0..changes.len()).filter(|at| waiting[*at] == 0).collect();
        let mut on = vec![(0, 0); changes.len()];
        let mut known: Vec<BTreeMap<usize, usize>> = vec![BTreeMap::new(); changes.len()];
        // How long each chain is.
        let mut chains: Vec<usize> = Vec::new();
        let mut next = 0;
        while let Some(at) = order.get(next).copied() {
            next += 1;
            let mut mine: BTreeMap<usize, usize> = BTreeMap::new();
            for earlier in &before[at] {
                for (chain, place) in &known[*earlier] {
                    let far = mine.entry(*chain).or_default();
                    *far = (*far).max(*place);
                }
            }
            let end = before[at].iter().map(|earlier| on[*earlier]).find(|(chain, place)| chains[*chain] == place + 1);
            let (chain, place) = match end {
                Some((chain, place)) => (chain, place + 1),
                None => {
                    chains.push(0);
                    (chains.len() - 1, 0)
                }
            };
            chains[chain] = place + 1;
            on[at] = (chain, place);
            mine.insert(chain, place);
            known[at] = mine;
            for later in &after[at] {
                waiting[*later] -= 1;
                if waiting[*later] == 0 {
                    order.push(*later);
                }
            }
        }
        Self { on, known, order, heads }
    }

    /// Whether whoever made `later` had seen `earlier`.
    fn had_seen(&self, later: usize, earlier: usize) -> bool {
        let (chain, place) = self.on[earlier];
        later != earlier && self.known[later].get(&chain).is_some_and(|far| *far >= place)
    }
}

/// The writes to one property that nobody followed, by change.
#[derive(Default)]
struct Property<'a> {
    whole: Vec<(usize, &'a Value)>,
    entries: BTreeMap<&'a str, Vec<(usize, &'a Value)>>,
}

/// By property the writes no other change followed.
fn unfollowed<'a>(changes: &'a [Change], causes: &Causes) -> BTreeMap<&'a str, Property<'a>> {
    let mut properties: BTreeMap<&str, Property<'_>> = BTreeMap::new();
    for at in &causes.order {
        let (at, change) = (*at, &changes[*at]);
        let over = |property: &mut Property<'_>| {
            property.whole.retain(|(earlier, _)| !causes.had_seen(at, *earlier));
            property.entries.values_mut().for_each(|w| w.retain(|(earlier, _)| !causes.had_seen(at, *earlier)));
        };
        if change.new {
            // The whole object: what was seen of the one before is over.
            properties.values_mut().for_each(over);
        }
        for ((name, entry), value) in &change.writes {
            let property = properties.entry(name).or_default();
            if entry.is_none() {
                over(property);
            }
            let writes = match entry {
                Some(entry) => property.entries.entry(entry).or_default(),
                None => &mut property.whole,
            };
            writes.retain(|(earlier, _)| !causes.had_seen(at, *earlier));
            writes.push((at, value));
        }
    }
    properties
}

/// The state of an object from its changes, which are in the order of the log.
pub(super) fn merge(changes: &[Change]) -> Merged {
    let causes = Causes::of(changes);
    let properties = unfollowed(changes, &causes);
    let conflict = |at: usize, place: Option<String>, value: &Value| {
        let Change { device, time, .. } = &changes[at];
        Conflict { place, value: value.clone(), device: device.clone(), time: *time }
    };
    let mut found: Vec<(usize, Conflict)> = Vec::new();
    let mut object = Object::new();
    for (name, property) in &properties {
        let last = |writes: &[(usize, &Value)]| {
            writes.iter().max_by_key(|(at, _)| *at).map(|(at, value)| (*at, (*value).clone()))
        };
        let base = last(&property.whole);
        if let Some((_, winner)) = &base {
            let others = property.whole.iter().filter(|(_, value)| !alike(name, value, winner));
            found.extend(others.map(|(at, value)| (*at, conflict(*at, Some(pointer(name, None)), value))));
        }
        let entries = property.entries.iter().filter_map(|(entry, writes)| Some((*entry, writes, last(writes)?)));
        let mut value = base.as_ref().map(|(_, value)| value.clone()).unwrap_or(Value::Null);
        for (entry, writes, (winner_at, winner)) in entries {
            let place = || Some(pointer(name, Some(entry)));
            if !matches!(value, Value::Object(_) | Value::Null) {
                // The property is something without entries.
                found.extend(writes.iter().map(|(at, value)| (*at, conflict(*at, place(), value))));
                continue;
            }
            let others = writes.iter().filter(|(_, value)| **value != winner);
            found.extend(others.map(|(at, value)| (*at, conflict(*at, place(), value))));
            if let Some((whole_at, whole)) = &base
                && *whole_at != winner_at
                && !causes.had_seen(winner_at, *whole_at)
                && let Some(under) = whole.get(entry)
                && *under != winner
            {
                found.push((*whole_at, conflict(*whole_at, place(), under)));
            }
            match (&mut value, winner) {
                (Value::Object(map), Value::Null) => drop(map.remove(entry)),
                (Value::Object(map), winner) => drop(map.insert(entry.to_owned(), winner)),
                (_, Value::Null) => {}
                (value, winner) => *value = Value::Object(Object::from_iter([(entry.to_owned(), winner)])),
            }
        }
        if !value.is_null() {
            object.insert((*name).to_owned(), value);
        }
    }
    // Deleted if each of the last changes says so. A deletion that somebody's change goes on beside is told.
    let there = causes.heads.iter().any(|at| !changes[*at].gone);
    if there {
        let deletions = causes.heads.iter().filter(|at| changes[**at].gone);
        found.extend(deletions.map(|at| (*at, conflict(*at, None, &Value::Null))));
    } else {
        found.clear();
    }
    found.sort_by(|(a, one), (b, other)| (a, &one.place).cmp(&(b, &other.place)));
    let mut heads = causes.heads;
    heads.sort_unstable();
    // Of more than can be named the last ones; the others stay conflicts until the next change.
    let named = heads.len().saturating_sub(MAX_SEEN);
    Merged {
        object: there.then_some(object),
        seen: heads[named..].iter().map(|at| changes[*at].event).collect(),
        conflicts: found.into_iter().map(|(_, conflict)| conflict).collect(),
        first: changes.iter().map(|change| change.time).min().unwrap_or_default(),
        last: changes.iter().map(|change| change.time).max().unwrap_or_default(),
    }
}

/// Whether two values of a property say the same. That two people ticked a task off at different moments is no conflict.
fn alike(property: &str, one: &Value, other: &Value) -> bool {
    let without_time = |value: &Value| -> Option<Vec<Value>> {
        let mut kept = value.as_array().cloned().or_else(|| value.is_null().then(Vec::new))?;
        kept.retain(|line| !line.get(0).and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case("completed")));
        Some(kept)
    };
    one == other || (property == "iCalProps" && without_time(one).is_some() && without_time(one) == without_time(other))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A change by `device` at `time` that had seen `seen`.
    fn change(device: &str, time: u64, seen: &[&Change], written: Value) -> Change {
        let mut written: Written = serde_json::from_value(written).unwrap();
        written.seen = seen.iter().map(|change| change.event).collect();
        let event = Sha256Hash::of(format!("{device}{time}{written:?}").as_bytes());
        Change::read(event, device.parse().unwrap(), time, written).unwrap()
    }

    fn state(changes: &[&Change]) -> Merged {
        merge(&changes.iter().map(|change| (*change).clone()).collect::<Vec<_>>())
    }

    #[test]
    fn different_places_both_hold_and_one_place_holds_the_last() {
        let new = change("a", 1, &[], json!({ "new": true, "set": { "title": "Plan", "participants/p": 1 } }));
        let a = change("a", 2, &[&new], json!({ "set": { "title": "Plans", "participants/p": null } }));
        let b = change("b", 3, &[&new], json!({ "set": { "title": "The plan", "participants/q": 2 } }));
        let both = state(&[&new, &a, &b]);
        assert_eq!(Value::Object(both.object.unwrap()), json!({ "title": "The plan", "participants": { "q": 2 } }));
        assert_eq!(both.seen, [a.event, b.event]);
        let [lost] = &both.conflicts[..] else { panic!("{:?}", both.conflicts) };
        assert_eq!((lost.place.as_deref(), &lost.value, lost.device.as_str()), (Some("title"), &json!("Plans"), "a"));
        // Somebody who saw both decides.
        let c = change("a", 4, &[&a, &b], json!({ "set": { "title": "Plans" } }));
        let decided = state(&[&new, &a, &b, &c]);
        assert_eq!(decided.object.unwrap()["title"], "Plans");
        assert!(decided.conflicts.is_empty() && decided.seen == [c.event]);
    }

    #[test]
    fn what_was_seen_counts_before_what_a_clock_says() {
        // The first device's clock is far ahead: it does not have the last word for ever.
        let new = change("a", 9_000, &[], json!({ "new": true, "set": { "title": "From the future" } }));
        let later = change("b", 5, &[&new], json!({ "set": { "title": "Now" } }));
        let merged = state(&[&later, &new]);
        assert_eq!(merged.object.unwrap()["title"], "Now");
        assert!(merged.conflicts.is_empty());
    }

    #[test]
    fn a_change_beats_a_deletion_nobody_told_it_of() {
        let new = change("a", 1, &[], json!({ "new": true, "set": { "title": "x", "start": "s" } }));
        let gone = change("a", 5, &[&new], json!({ "gone": true }));
        assert_eq!(state(&[&new, &gone]).object, None);
        let kept = change("b", 3, &[&new], json!({ "set": { "title": "y" } }));
        let merged = state(&[&new, &kept, &gone]);
        assert_eq!(Value::Object(merged.object.unwrap()), json!({ "title": "y", "start": "s" }), "whole");
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!((&merged.conflicts[0].place, merged.conflicts[0].time), (&None, 5));
        // Deleted by someone who saw the change, it is gone; or kept, and nobody asks again.
        let again = change("a", 6, &[&gone, &kept], json!({ "gone": true }));
        assert_eq!(state(&[&new, &kept, &gone, &again]).object, None);
        let settled = change("a", 6, &[&gone, &kept], json!({ "set": {} }));
        let merged = state(&[&new, &kept, &gone, &settled]);
        assert!(merged.object.is_some() && merged.conflicts.is_empty());
    }

    #[test]
    fn made_again_it_has_nothing_of_the_one_before() {
        let new = change("a", 1, &[], json!({ "new": true, "set": { "title": "x", "color": "red" } }));
        let gone = change("a", 2, &[&new], json!({ "gone": true }));
        let again = change("b", 3, &[&gone], json!({ "new": true, "set": { "title": "z" } }));
        let merged = state(&[&new, &gone, &again]);
        assert_eq!(Value::Object(merged.object.unwrap()), json!({ "title": "z" }));
        // The same made on two devices is one, and only what differs is a conflict.
        let other = change("c", 4, &[], json!({ "new": true, "set": { "title": "z", "color": "blue" } }));
        let merged = state(&[&again, &other]);
        assert_eq!(Value::Object(merged.object.unwrap()), json!({ "title": "z", "color": "blue" }));
        assert!(merged.conflicts.is_empty());
    }

    #[test]
    fn a_property_as_a_whole_and_its_entries() {
        let whole = change("a", 1, &[], json!({ "new": true, "set": { "x": { "one": 1, "two": 2 } } }));
        let entry = change("b", 2, &[], json!({ "set": { "x/two": 3 } }));
        let merged = state(&[&whole, &entry]);
        assert_eq!(Value::Object(merged.object.unwrap()), json!({ "x": { "one": 1, "two": 3 } }));
        assert_eq!(merged.conflicts.len(), 1, "two was 2");
        let scalar = change("a", 3, &[&whole], json!({ "set": { "x": "text" } }));
        let merged = state(&[&whole, &entry, &scalar]);
        assert_eq!(Value::Object(merged.object.unwrap()), json!({ "x": "text" }));
        assert_eq!(merged.conflicts[0].place.as_deref(), Some("x/two"));
        let over = change("a", 4, &[&whole, &entry, &scalar], json!({ "set": { "x": null } }));
        assert_eq!(Value::Object(state(&[&whole, &entry, &scalar, &over]).object.unwrap()), json!({}));
    }

    #[test]
    fn a_task_ticked_off_twice_is_no_conflict() {
        let done =
            |at: &str| json!({ "set": { "progress": "completed", "iCalProps": [["completed", {}, "unknown", at]] } });
        let (a, b) = (change("a", 1, &[], done("20261105T090000Z")), change("b", 2, &[], done("20261105T100000Z")));
        assert!(state(&[&a, &b]).conflicts.is_empty());
        let open = change("c", 3, &[], json!({ "set": { "progress": "in-process", "iCalProps": null } }));
        assert_eq!(state(&[&a, &b, &open]).conflicts.len(), 2);
    }

    #[test]
    fn what_does_not_keep_to_the_rules_is_no_change() {
        let refused = |written: Value| {
            let written: Written = serde_json::from_value(written).unwrap();
            Change::read(Sha256Hash::of(b"x"), "a".parse().unwrap(), 1, written).is_none()
        };
        assert!(refused(json!({})));
        assert!(refused(json!({ "gone": true, "set": {} })));
        assert!(refused(json!({ "set": { "a/b/c": 1 } })));
        assert!(refused(json!({ "set": { "/a": 1 } })) && refused(json!({ "set": { "": 1 } })));
        assert!(refused(json!({ "set": { "uid": "other" } })));
        assert!(refused(json!({ "text": { "a": "not json" } })));
        assert!(refused(json!({ "set": { "a": 1 }, "text": { "a": "1.5" } })));
        assert!(refused(json!({ "seen": vec![Sha256Hash::of(b"y"); 65], "set": {} })));
        assert!(!refused(json!({ "text": { "a": "1.5" } })));
    }

    /// Random histories against the rules said plainly: a write holds unless a change that had seen it – itself or
    /// through others – wrote the place, the whole property, or the object anew.
    #[test]
    fn what_holds_is_what_nobody_followed() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut below = |most: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as usize % most
        };
        for _ in 0..500 {
            let count = 1 + below(14);
            let mut all: Vec<Change> = Vec::new();
            for n in 0..count {
                let seen: Vec<Change> = all.iter().filter(|_| below(3) == 0).cloned().collect();
                let place = ["t", "m", "m/a", "m/b"][below(4)];
                let written = match below(6) {
                    0 => json!({ "gone": true }),
                    1 => json!({ "new": true, "set": { place: { "a": n } } }),
                    _ => json!({ "set": { place: { "b": n } } }),
                };
                // Clocks that say anything.
                all.push(change("d", below(50) as u64, &seen.iter().collect::<Vec<_>>(), written));
            }
            all.sort_by_key(|change| (change.time, change.event));
            all.dedup_by_key(|change| change.event);
            let at = |event: &Sha256Hash| all.iter().position(|change| change.event == *event);
            let mut before: Vec<Vec<bool>> = vec![vec![false; all.len()]; all.len()];
            for _ in 0..all.len() {
                for (n, change) in all.iter().enumerate() {
                    for earlier in change.seen.iter().filter_map(at) {
                        let mut known = before[earlier].clone();
                        known[earlier] = true;
                        before[n].iter_mut().zip(known).for_each(|(seen, known)| *seen |= known);
                    }
                }
            }
            let mut expected: Vec<(usize, Place)> = Vec::new();
            for (n, change) in all.iter().enumerate() {
                for (place, _) in &change.writes {
                    let followed = (0..all.len()).any(|later| {
                        let again = |(other, _): &(Place, Value)| {
                            other.0 == place.0 && (other.1.is_none() || other.1 == place.1)
                        };
                        before[later][n] && (all[later].new || all[later].writes.iter().any(again))
                    });
                    if !followed {
                        expected.push((n, place.clone()));
                    }
                }
            }
            let causes = Causes::of(&all);
            let mut found: Vec<(usize, Place)> = Vec::new();
            for (name, property) in unfollowed(&all, &causes) {
                found.extend(property.whole.iter().map(|(at, _)| (*at, (name.to_owned(), None))));
                for (entry, writes) in property.entries {
                    found.extend(writes.iter().map(|(at, _)| (*at, (name.to_owned(), Some(entry.to_owned())))));
                }
            }
            found.sort();
            expected.sort();
            assert_eq!(found, expected);
            let heads: Vec<usize> = (0..all.len()).filter(|n| !before.iter().any(|seen| seen[*n])).collect();
            let merged = merge(&all);
            assert_eq!(merged.object.is_none(), heads.iter().all(|n| all[*n].gone));
            assert_eq!(merged.seen, heads.iter().map(|n| all[*n].event).collect::<Vec<_>>());
        }
    }

    #[test]
    fn long_histories_with_many_branches_are_read_quickly() {
        let mut all: Vec<Change> = Vec::new();
        for n in 0..20_000u64 {
            let seen: Vec<&Change> = match n % 5 {
                0 => all.iter().rev().take(5).collect(),
                _ => all.iter().rev().skip(1).take(1).collect(),
            };
            let made =
                change(["a", "b", "c"][(n % 3) as usize], n, &seen, json!({ "set": { "title": n.to_string() } }));
            all.push(made);
        }
        let started = std::time::Instant::now();
        let merged = merge(&all);
        assert_eq!(merged.object.unwrap()["title"], "19999");
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
