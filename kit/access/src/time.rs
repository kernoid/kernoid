// SPDX-License-Identifier: MIT
//! Points in time: milliseconds since 1970-01-01 UTC, as a hybrid logical clock's wall time, written as RFC 3339 in
//! UTC (`2027-01-15T00:00:00Z`, with milliseconds when there are any).

use std::{fmt, str::FromStr};

use kernoid_base::ParseError;

/// A point in time, in milliseconds since 1970-01-01 UTC. Years 0000 to 9999.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

/// The first millisecond of year 0000 and the last of year 9999.
const MIN: i64 = -62_167_219_200_000;
const MAX: i64 = 253_402_300_799_999;

impl Timestamp {
    /// The point `ms` milliseconds after 1970-01-01 UTC, if it lies in the years 0000 to 9999.
    pub fn from_millis(ms: i64) -> Option<Self> {
        (MIN..=MAX).contains(&ms).then_some(Timestamp(ms))
    }

    /// Milliseconds since 1970-01-01 UTC.
    pub fn millis(self) -> i64 {
        self.0
    }

    /// This point plus `ms` milliseconds, if that is still a timestamp.
    pub fn plus_millis(self, ms: i64) -> Option<Self> {
        self.0.checked_add(ms).and_then(Self::from_millis)
    }

    /// The system's clock.
    pub fn now() -> Self {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(MAX));
        Timestamp(ms.clamp(MIN, MAX))
    }
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.0.div_euclid(86_400_000);
        let ms = self.0.rem_euclid(86_400_000);
        let (year, month, day) = civil_from_days(days);
        let (h, m, s, frac) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000);
        write!(f, "{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}")?;
        if frac != 0 {
            write!(f, ".{frac:03}")?;
        }
        f.write_str("Z")
    }
}

impl FromStr for Timestamp {
    type Err = ParseError;

    /// RFC 3339 in UTC only – `Z` or `+00:00` –, with up to three digits of a second's fraction.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = || ParseError::new("timestamp", text);
        let b = text.as_bytes();
        let digits = |range: std::ops::Range<usize>| -> Result<i64, ParseError> {
            let part = b.get(range).ok_or_else(error)?;
            if !part.iter().all(u8::is_ascii_digit) {
                return Err(error());
            }
            Ok(part.iter().fold(0, |n, d| n * 10 + i64::from(d - b'0')))
        };
        if b.len() < 20
            || b[4] != b'-'
            || b[7] != b'-'
            || !matches!(b[10], b'T' | b't')
            || b[13] != b':'
            || b[16] != b':'
        {
            return Err(error());
        }
        let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
        let (h, m, s) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
        let mut rest = &text[19..];
        let mut ms = 0;
        if let Some(fraction) = rest.strip_prefix('.') {
            let n = fraction.bytes().take_while(u8::is_ascii_digit).count();
            if n == 0 || n > 3 {
                return Err(error());
            }
            let value: i64 = fraction[..n].parse().map_err(|_| error())?;
            ms = value * 10_i64.pow(3 - n as u32);
            rest = &fraction[n..];
        }
        if !matches!(rest, "Z" | "z" | "+00:00") {
            return Err(error());
        }
        if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) || h > 23 || m > 59 || s > 59 {
            return Err(error());
        }
        let total = days_from_civil(year, month, day) * 86_400_000 + ((h * 60 + m) * 60 + s) * 1000 + ms;
        Timestamp::from_millis(total).ok_or_else(error)
    }
}

kernoid_base::as_text!(Timestamp);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_both_ways() {
        for (text, ms) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2027-01-15T00:00:00Z", 1_799_971_200_000),
            ("2000-02-29T23:59:59.999Z", 951_868_799_999),
            ("1969-12-31T23:59:59.500Z", -500),
            ("0000-01-01T00:00:00Z", MIN),
            ("9999-12-31T23:59:59.999Z", MAX),
        ] {
            let t: Timestamp = text.parse().unwrap();
            assert_eq!(t.millis(), ms, "{text}");
            assert_eq!(t.to_string(), text);
        }
        assert_eq!("2027-01-15T00:00:00.5+00:00".parse::<Timestamp>().unwrap().millis(), 1_799_971_200_500);
    }

    #[test]
    fn refuses_what_is_not_utc_rfc3339() {
        for text in [
            "",
            "2027-01-15",
            "2027-01-15T00:00:00",
            "2027-01-15T00:00:00+01:00",
            "2027-02-29T00:00:00Z",
            "2027-13-01T00:00:00Z",
            "2027-01-15T24:00:00Z",
            "2027-01-15T00:00:00.1234Z",
            "2027-01-15T00:00:00.Z",
            "+027-01-15T00:00:00Z",
            "2027-01-15T00:00:60Z",
        ] {
            assert!(text.parse::<Timestamp>().is_err(), "{text}");
        }
        assert!(Timestamp::from_millis(MAX + 1).is_none());
    }
}
