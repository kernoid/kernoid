// SPDX-License-Identifier: MIT
//! The pause before an attempt is tried again (KPR 0018, 2.3): exponential up to a cap, with jitter below it so that
//! retries of many jobs spread out.

use std::time::Duration;

/// `delay = min(max, base × factor^(attempt−1)) × (1 − jitter × random)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Backoff {
    pub base: Duration,
    pub factor: f64,
    pub max: Duration,
    /// The share of the delay that jitter may take away, in [0, 1].
    pub jitter: f64,
}

impl Default for Backoff {
    fn default() -> Backoff {
        Backoff { base: Duration::from_secs(10), factor: 2.0, max: Duration::from_secs(60 * 60), jitter: 0.5 }
    }
}

impl Backoff {
    /// The pause after the failed attempt `attempt` (counted from 1), `random` in [0, 1) – values outside are clamped.
    pub fn delay(&self, attempt: u32, random: f64) -> Duration {
        let exponent = attempt.saturating_sub(1).min(1024) as i32;
        let grown = self.base.as_secs_f64() * self.factor.max(1.0).powi(exponent);
        let capped = if grown.is_finite() { grown.min(self.max.as_secs_f64()) } else { self.max.as_secs_f64() };
        let random = if random.is_finite() { random.clamp(0.0, 1.0) } else { 0.0 };
        let jitter = self.jitter.clamp(0.0, 1.0);
        Duration::from_secs_f64((capped * (1.0 - jitter * random)).max(0.0))
    }
}

/// A number in [0, 1) spread evenly from some bytes – a job's id and its attempt – for the jitter of `Backoff`
/// where no source of randomness is at hand. FNV-1a, then SplitMix64's finaliser.
pub fn spread(bytes: &[u8]) -> f64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    (hash >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_stops_at_the_cap() {
        let backoff = Backoff { jitter: 0.0, ..Backoff::default() };
        assert_eq!(backoff.delay(1, 0.9), Duration::from_secs(10));
        assert_eq!(backoff.delay(2, 0.9), Duration::from_secs(20));
        assert_eq!(backoff.delay(5, 0.9), Duration::from_secs(160));
        assert_eq!(backoff.delay(10, 0.9), Duration::from_secs(3600));
        assert_eq!(backoff.delay(u32::MAX, 0.9), Duration::from_secs(3600));
        assert_eq!(backoff.delay(0, 0.9), Duration::from_secs(10));
    }

    #[test]
    fn jitter_stays_within_its_bounds() {
        let backoff = Backoff::default();
        assert_eq!(backoff.delay(3, 0.0), Duration::from_secs(40));
        for i in 0..1000 {
            let random = spread(&u32::to_be_bytes(i));
            assert!((0.0..1.0).contains(&random));
            let delay = backoff.delay(3, random);
            assert!(delay > Duration::from_secs(20) && delay <= Duration::from_secs(40), "{delay:?}");
        }
        assert_eq!(backoff.delay(3, f64::NAN), Duration::from_secs(40));
        assert_eq!(backoff.delay(3, 7.0), Duration::from_secs(20));
    }

    #[test]
    fn spread_spreads() {
        let mean = (0..10_000u32).map(|i| spread(&i.to_le_bytes())).sum::<f64>() / 10_000.0;
        assert!((mean - 0.5).abs() < 0.02, "{mean}");
    }
}
