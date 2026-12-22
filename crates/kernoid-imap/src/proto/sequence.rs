// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sequence sets (RFC 9051, 9: `sequence-set`): numbers and ranges of message sequence numbers or UIDs, `*` for the
//! largest one in use and `$` for the result of the last `SEARCH … SAVE` (RFC 5182) – and the compact form of a list
//! of numbers that responses use.

use std::fmt::Write;

/// A set, kept so that looking a number up takes the logarithm of its length: a set of a command line's 64 KiB has
/// thousands of ranges, and every message of a mailbox is looked up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SequenceSet {
    /// The numbers and ranges without `*`: in order, none touching the next.
    ranges: Vec<(u32, u32)>,
    /// The smallest and the largest number in a range with `*` (`n:*`): all of them reach the last message, so together
    /// they are the range over both and it. `Some(None)` for `*` alone.
    last: Option<Option<(u32, u32)>>,
    /// `$`.
    saved: bool,
}

impl SequenceSet {
    /// Whether `value` is in the set; `last` is what `*` stands for, `saved` whether the message is in the saved
    /// result.
    pub fn contains(&self, value: u32, last: u32, saved: bool) -> bool {
        let to_last = self.last.is_some_and(|numbers| {
            let (from, to) = numbers.unwrap_or((last, last));
            (from.min(last)..=to.max(last)).contains(&value)
        });
        let next = self.ranges.partition_point(|&(_, to)| to < value);
        to_last || (self.saved && saved) || self.ranges.get(next).is_some_and(|&(from, _)| from <= value)
    }

    /// Parses `1,3:5,7:*,$`; `None` for anything else.
    pub fn parse(text: &[u8]) -> Option<Self> {
        /// A number, or None for `*`.
        fn bound(text: &[u8]) -> Option<Option<u32>> {
            if text == b"*" {
                return Some(None);
            }
            if text.is_empty() || text.len() > 10 || !text.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let number: u32 = std::str::from_utf8(text).ok()?.parse().ok()?;
            (number > 0).then_some(Some(number))
        }
        if text.is_empty() {
            return None;
        }
        let mut set = Self::default();
        for part in text.split(|&byte| byte == b',') {
            if part == b"$" {
                set.saved = true;
                continue;
            }
            let (from, to) = match part.iter().position(|&byte| byte == b':') {
                Some(colon) => (bound(&part[..colon])?, bound(&part[colon + 1..])?),
                None => {
                    let single = bound(part)?;
                    (single, single)
                }
            };
            match (from, to) {
                (Some(from), Some(to)) => set.ranges.push((from.min(to), from.max(to))),
                (Some(number), None) | (None, Some(number)) => {
                    let numbers =
                        set.last.flatten().map_or((number, number), |(low, high)| (low.min(number), high.max(number)));
                    set.last = Some(Some(numbers));
                }
                (None, None) => {
                    set.last.get_or_insert(None);
                }
            }
        }
        set.ranges.sort_unstable();
        set.ranges.dedup_by(|next, before| {
            let touches = next.0 <= before.1.saturating_add(1);
            if touches {
                before.1 = before.1.max(next.1);
            }
            touches
        });
        Some(set)
    }
}

/// Numbers in the order given, consecutive runs as ranges: `1:3,7,5` – for `COPYUID`, whose two lists pair up.
pub(crate) fn ordered(numbers: &[u32]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < numbers.len() {
        let start = numbers[index];
        let mut end = start;
        while index + 1 < numbers.len() && end.checked_add(1) == Some(numbers[index + 1]) {
            index += 1;
            end = numbers[index];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            let _ = write!(out, "{start}");
        } else {
            let _ = write!(out, "{start}:{end}");
        }
        index += 1;
    }
    out
}

/// Numbers sorted and without duplicates, as ranges.
pub(crate) fn compact(numbers: &[u32]) -> String {
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    ordered(&sorted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_parse_and_match() {
        let set = SequenceSet::parse(b"1,3:5,9:*").unwrap();
        assert!(set.contains(1, 12, false) && !set.contains(2, 12, false) && set.contains(4, 12, false));
        assert!(set.contains(12, 12, false) && !set.contains(13, 12, false));
        // `n:*` with `*` below `n` is the range from `*` to `n`.
        assert!(SequenceSet::parse(b"100:*").unwrap().contains(50, 50, false));
        assert!(SequenceSet::parse(b"5:2").unwrap().contains(3, 9, false));
        assert!(SequenceSet::parse(b"$").unwrap().contains(7, 9, true));
        assert!(!SequenceSet::parse(b"$,1").unwrap().contains(7, 9, false));
        for bad in [&b""[..], b"0", b"1,", b",1", b"1:", b"a", b"1::2", b"99999999999", b"4294967296", b"*:x"] {
            assert_eq!(SequenceSet::parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        assert!(SequenceSet::parse(b"4294967295").is_some());
    }

    #[test]
    fn ranges_merge() {
        for text in ["7,1:3,2:5,6,9,4294967294:4294967295,4294967295", "9:7,*,3,4:*,$,20:*", "*", "5:*,2:3", "$"] {
            let set = SequenceSet::parse(text.as_bytes()).unwrap();
            for last in [1, 8, 15, 30] {
                for value in (0..40).chain([u32::MAX - 2, u32::MAX - 1, u32::MAX]) {
                    let bound = |text: &str| if text == "*" { last } else { text.parse().unwrap() };
                    let expected = text.split(',').filter(|part| *part != "$").any(|part| {
                        let (from, to) = part.split_once(':').unwrap_or((part, part));
                        let (from, to) = (bound(from), bound(to));
                        (from.min(to)..=from.max(to)).contains(&value)
                    });
                    assert_eq!(set.contains(value, last, false), expected, "{value} in {text}, * = {last}");
                    assert_eq!(set.contains(value, last, true), expected || text.contains('$'));
                }
            }
        }
        // Many ranges over many messages.
        let many: Vec<String> = (1..12_000).map(|n| (n * 3).to_string()).collect();
        let set = SequenceSet::parse(many.join(",").as_bytes()).unwrap();
        let started = std::time::Instant::now();
        assert_eq!((1..=1_000_000).filter(|value| set.contains(*value, 1_000_000, false)).count(), 11_999);
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn numbers_compact() {
        assert_eq!(compact(&[6, 1, 2, 4, 2, 3]), "1:4,6");
        assert_eq!(ordered(&[3, 4, 1, 9, 10]), "3:4,1,9:10");
        assert_eq!(ordered(&[u32::MAX, 1]), "4294967295,1");
        assert_eq!(compact(&[]), "");
    }
}
