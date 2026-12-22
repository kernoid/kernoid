// SPDX-License-Identifier: AGPL-3.0-or-later
//! The arithmetic of limits (KPR 0021, 2): pure functions of the state kept, the amount and the instant.

use jiff::{SignedDuration, Timestamp};

/// What a counter held: how many since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    pub count: u64,
    pub started: Timestamp,
}

/// The start of the window of `length` seconds that `at` lies in: windows begin at multiples of their length from the
/// Unix epoch, so a day begins at midnight UTC.
pub fn window_of(at: Timestamp, length: u32) -> Timestamp {
    let length = i64::from(length.max(1));
    let second = at.as_microsecond().div_euclid(1_000_000);
    Timestamp::from_second(second.div_euclid(length) * length).unwrap_or(at)
}

/// The count of the window `at` lies in once `amount` is added, and whether `most` allows it. A window that ended counts
/// for nothing; a clock that went back stays in the window it was in.
pub fn count(before: Option<Counted>, amount: u64, most: Option<u64>, length: u32, at: Timestamp) -> (bool, Counted) {
    let started = window_of(at, length);
    let (held, started) = match before {
        Some(before) if before.started >= started => (before.count, before.started),
        _ => (0, started),
    };
    let count = held.saturating_add(amount);
    (most.is_none_or(|most| count <= most), Counted { count, started })
}

/// A token bucket: millionths of a token, and when it was refilled last. A rate of one token per second is one millionth
/// per microsecond, so refilling is exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket {
    pub microtokens: i64,
    pub at: Timestamp,
}

/// How a bucket is refilled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Tokens it holds at most.
    pub burst: u32,
    /// Tokens per second.
    pub per_second: u32,
}

impl Rate {
    fn full(self) -> i64 {
        i64::from(self.burst) * 1_000_000
    }

    /// How long until `microtokens` more are there, rounded up; `None` if they never come.
    fn wait(self, microtokens: i64) -> Option<SignedDuration> {
        let rate = i64::from(self.per_second);
        (rate > 0).then(|| SignedDuration::from_micros(microtokens / rate + i64::from(microtokens % rate > 0)))
    }
}

/// Takes `amount` tokens at `at`: the bucket after it, and if they are not there, how long until they are – `None` for
/// more than it ever holds. A new bucket is full; a clock that went back refills nothing.
pub fn take(
    before: Option<Bucket>,
    amount: u32,
    rate: Rate,
    at: Timestamp,
) -> (Result<(), Option<SignedDuration>>, Bucket) {
    let full = rate.full();
    let bucket = match before {
        None => Bucket { microtokens: full, at },
        Some(before) => {
            let passed = (at.as_microsecond() - before.at.as_microsecond()).max(0);
            let refilled = passed.saturating_mul(i64::from(rate.per_second));
            Bucket { microtokens: before.microtokens.saturating_add(refilled).min(full), at: at.max(before.at) }
        }
    };
    let wanted = i64::from(amount) * 1_000_000;
    if bucket.microtokens >= wanted {
        (Ok(()), Bucket { microtokens: bucket.microtokens - wanted, ..bucket })
    } else if wanted > full {
        (Err(None), bucket)
    } else {
        (Err(rate.wait(wanted - bucket.microtokens)), bucket)
    }
}

/// When a bucket is full again and says nothing any more; `None` if it is never refilled.
pub fn full_at(bucket: Bucket, rate: Rate) -> Option<Timestamp> {
    rate.wait((rate.full() - bucket.microtokens).max(0)).map(|wait| bucket.at + wait)
}

/// A cool-down that doubles each time, from `first` up to `most`; `strikes` counts from 1.
pub fn cool_down(first: SignedDuration, most: SignedDuration, strikes: u32) -> SignedDuration {
    let factor = 1i32.checked_shl(strikes.saturating_sub(1).min(30)).unwrap_or(i32::MAX);
    first.checked_mul(factor).unwrap_or(most).min(most)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(micros: i64) -> Timestamp {
        Timestamp::from_microsecond(1_790_000_000_000_000 + micros).unwrap()
    }

    #[test]
    fn windows_start_at_multiples_of_their_length() {
        let noon: Timestamp = "2026-12-22T12:34:56.7Z".parse().unwrap();
        assert_eq!(window_of(noon, 86_400), "2026-12-22T00:00:00Z".parse().unwrap());
        assert_eq!(window_of(noon, 3600), "2026-12-22T12:00:00Z".parse().unwrap());
        assert_eq!(window_of("1969-12-31T23:59:59.5Z".parse().unwrap(), 60), "1969-12-31T23:59:00Z".parse().unwrap());
    }

    #[test]
    fn a_counter_allows_up_to_its_bound_and_starts_again() {
        let noon: Timestamp = "2026-12-22T12:00:00Z".parse().unwrap();
        let (allowed, state) = count(None, 3, Some(3), 3600, noon);
        assert!(allowed);
        let (allowed, over) = count(Some(state), 1, Some(3), 3600, noon + SignedDuration::from_mins(59));
        assert_eq!((allowed, over.count), (false, 4));
        assert!(count(Some(state), 1, None, 3600, noon).0);
        let (allowed, next) = count(Some(state), 1, Some(3), 3600, noon + SignedDuration::from_mins(60));
        assert_eq!((allowed, next.count), (true, 1));
        // A clock that went back opens no new window.
        assert!(!count(Some(state), 1, Some(3), 3600, noon - SignedDuration::from_mins(1)).0);
        assert!(!count(Some(state), u64::MAX, Some(3), 3600, noon).0);
    }

    #[test]
    fn a_bucket_gives_its_burst_then_its_rate() {
        let rate = Rate { burst: 5, per_second: 2 };
        let mut bucket = None;
        for _ in 0..5 {
            let (taken, after) = take(bucket, 1, rate, at(0));
            assert_eq!(taken, Ok(()));
            bucket = Some(after);
        }
        let (refused, after) = take(bucket, 1, rate, at(0));
        assert_eq!(refused, Err(Some(SignedDuration::from_millis(500))));
        assert_eq!(full_at(after, rate), Some(at(2_500_000)));
        assert_eq!(take(Some(after), 1, rate, at(499_999)).0, Err(Some(SignedDuration::from_micros(1))));
        assert_eq!(take(Some(after), 1, rate, at(500_000)).0, Ok(()));
        assert_eq!(take(Some(after), 6, rate, at(0)).0, Err(None), "more than it ever holds");
        assert_eq!(take(Some(after), 1, rate, at(-9_000_000)).1.microtokens, 0, "a clock that went back");
    }

    /// Asked every few microseconds, a bucket gives exactly what its rate says – nothing is lost to rounding.
    #[test]
    fn small_refills_lose_nothing() {
        for (step, per_second) in [(7, 3), (333, 7), (1001, 1), (13, 999)] {
            let rate = Rate { burst: 10, per_second };
            let mut bucket = Bucket { microtokens: 0, at: at(0) };
            let mut taken = 0u64;
            let mut now = 0;
            while now < 10_000_000 {
                now += step;
                let (result, after) = take(Some(bucket), 1, rate, at(now));
                taken += u64::from(result.is_ok());
                bucket = after;
            }
            let due = 10 * u64::from(per_second);
            assert!((due - 1..=due).contains(&taken), "{taken} of {due}");
        }
    }

    #[test]
    fn cool_downs_double_up_to_a_day() {
        let (hour, day) = (SignedDuration::from_hours(1), SignedDuration::from_hours(24));
        let hours: Vec<i64> = [1, 2, 3, 5, 6, 40, u32::MAX].map(|n| cool_down(hour, day, n).as_hours()).into();
        assert_eq!(hours, [1, 2, 4, 16, 24, 24, 24]);
    }
}
