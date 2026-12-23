// SPDX-License-Identifier: MIT
//! Cron expressions (KPR 0018, 2.1): five fields as POSIX `crontab`, or six with seconds first, the macros `@yearly` …
//! `@hourly`, and `L`, `W` and `#` – kernoid's own parser, its meaning defined by the tests below.
//!
//! Runs are found in civil time in a time zone, with jiff's rules for daylight saving time: a run in a gap happens at
//! the first instant after the gap, a run in a fold once, at the earlier instant – unless the hours field is `*`
//! (`@hourly`, `*/15 * * * *`): such a schedule counts in absolute time and runs in both passes of a fold, so that it
//! neither skips nor doubles an hour.

use jiff::civil::{Date, DateTime, Time};
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{SignedDuration, Timestamp};

/// How many years `next` looks ahead at most. An expression that matches at all matches within 28 years (the
/// calendar repeats then, but for the years 2100, 2200 and 2300 – 29 February waits eight years over those).
const YEARS_AHEAD: i16 = 30;

/// A parsed cron expression.
#[derive(Debug, Clone)]
pub struct Cron {
    /// As written, for storing and showing.
    text: String,
    seconds: u64,
    minutes: u64,
    hours: u32,
    /// Days of the month, bit `d` for day `d`.
    days: u32,
    /// `L` in the days: the last day of the month.
    last_day: bool,
    /// `nW`: the weekday nearest to day `n`, bit `n`.
    nearest_weekdays: u32,
    months: u16,
    /// Weekdays, bit 0 Sunday … bit 6 Saturday.
    weekdays: u8,
    /// `x#n`: the `n`th weekday `x` of the month, as (weekday, n).
    nth_weekdays: Vec<(u8, u8)>,
    /// `xL`: the last weekday `x` of the month, bit as `weekdays`.
    last_weekdays: u8,
    /// The days field begins with `*` – all days, or a step over them: a day matches both fields, not either.
    any_day: bool,
    /// The same of the weekdays field.
    any_weekday: bool,
    /// The hours field begins with `*`: runs in both passes of a fold.
    absolute: bool,
}

/// Why an expression was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CronError {
    #[error("a cron expression has five or six fields, or is one of @yearly, @monthly, @weekly, @daily, @hourly")]
    Fields,
    #[error("the {field} field: {reason}")]
    Field { field: &'static str, reason: String },
    #[error("the expression never matches a day of any year")]
    Never,
}

#[derive(Clone, Copy)]
enum Kind {
    Seconds,
    Minutes,
    Hours,
    Days,
    Months,
    Weekdays,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Seconds => "seconds",
            Kind::Minutes => "minutes",
            Kind::Hours => "hours",
            Kind::Days => "days",
            Kind::Months => "months",
            Kind::Weekdays => "weekdays",
        }
    }

    fn bounds(self) -> (u32, u32) {
        match self {
            Kind::Seconds | Kind::Minutes => (0, 59),
            Kind::Hours => (0, 23),
            Kind::Days => (1, 31),
            Kind::Months => (1, 12),
            // 7 is Sunday as well as 0.
            Kind::Weekdays => (0, 7),
        }
    }

    fn name_value(self, text: &str) -> Option<u32> {
        const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
        const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let lower = text.to_ascii_lowercase();
        let names: &[&str] = match self {
            Kind::Months => &MONTHS,
            Kind::Weekdays => &DAYS,
            _ => return None,
        };
        let index = names.iter().position(|name| *name == lower)?;
        Some(index as u32 + if matches!(self, Kind::Months) { 1 } else { 0 })
    }
}

/// One field: the plain values, and the special items of days and weekdays.
#[derive(Default)]
struct Field {
    bits: u64,
    last: bool,
    nearest: u32,
    nth: Vec<(u8, u8)>,
    last_of: u8,
    star: bool,
}

fn error(kind: Kind, reason: impl Into<String>) -> CronError {
    CronError::Field { field: kind.name(), reason: reason.into() }
}

fn value(kind: Kind, text: &str) -> Result<u32, CronError> {
    let (low, high) = kind.bounds();
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let value = match text.parse::<u32>() {
        Ok(number) if digits => number,
        _ => kind.name_value(text).ok_or_else(|| error(kind, format!("`{text}` is not a value")))?,
    };
    if value < low || value > high {
        return Err(error(kind, format!("{value} is not between {low} and {high}")));
    }
    Ok(value)
}

fn field(kind: Kind, text: &str) -> Result<Field, CronError> {
    let mut field = Field { star: text.starts_with('*'), ..Field::default() };
    if text.is_empty() {
        return Err(error(kind, "empty"));
    }
    for item in text.split(',') {
        if item.is_empty() {
            return Err(error(kind, "an empty item in a list"));
        }
        match kind {
            Kind::Days if item == "L" || item == "l" => {
                field.last = true;
                continue;
            }
            Kind::Days if item.ends_with(['W', 'w']) => {
                let day = value(kind, &item[..item.len() - 1])?;
                field.nearest |= 1 << day;
                continue;
            }
            Kind::Weekdays if item.contains('#') => {
                let (day, nth) = item.split_once('#').expect("contains #");
                let day = value(kind, day)? % 7;
                let nth = match nth.as_bytes() {
                    [digit @ b'1'..=b'5'] => digit - b'0',
                    _ => return Err(error(kind, format!("`#{nth}` is not between #1 and #5"))),
                };
                field.nth.push((day as u8, nth));
                continue;
            }
            Kind::Weekdays if item.len() > 1 && item.ends_with(['L', 'l']) => {
                let day = value(kind, &item[..item.len() - 1])? % 7;
                field.last_of |= 1 << day;
                continue;
            }
            _ => {}
        }
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => {
                let step = Some(step)
                    .filter(|step| step.bytes().all(|byte| byte.is_ascii_digit()))
                    .and_then(|step| step.parse::<u32>().ok())
                    .filter(|step| *step > 0)
                    .ok_or_else(|| error(kind, format!("`/{step}` is not a step")))?;
                (range, Some(step))
            }
            None => (item, None),
        };
        let (low, high) = kind.bounds();
        let (from, to) = if range == "*" {
            (low, if matches!(kind, Kind::Weekdays) { 6 } else { high })
        } else if let Some((from, to)) = range.split_once('-') {
            let (from, to) = (value(kind, from)?, value(kind, to)?);
            if from > to {
                return Err(error(kind, format!("the range {from}-{to} goes backwards")));
            }
            (from, to)
        } else {
            let from = value(kind, range)?;
            // `5/15`: from 5 to the end, every 15.
            (from, if step.is_some() { high } else { from })
        };
        let mut at = from;
        while at <= to {
            field.bits |= 1 << at;
            // A step beyond the field leaves its first value.
            let Some(next) = at.checked_add(step.unwrap_or(1)) else { break };
            at = next;
        }
    }
    if matches!(kind, Kind::Weekdays) && field.bits & (1 << 7) != 0 {
        field.bits = (field.bits & 0x7f) | 1;
    }
    Ok(field)
}

impl Cron {
    /// Reads an expression; refuses one that never matches (`0 0 30 2 *`).
    pub fn parse(text: &str) -> Result<Cron, CronError> {
        let text = text.trim();
        let expanded = match text.to_ascii_lowercase().as_str() {
            "@yearly" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            other if other.starts_with('@') => return Err(CronError::Fields),
            _ => text,
        };
        let fields: Vec<&str> = expanded.split_ascii_whitespace().collect();
        let (seconds, rest) = match fields.len() {
            5 => (None, &fields[..]),
            6 => (Some(fields[0]), &fields[1..]),
            _ => return Err(CronError::Fields),
        };
        let seconds = match seconds {
            Some(text) => field(Kind::Seconds, text)?.bits,
            None => 1,
        };
        let minutes = field(Kind::Minutes, rest[0])?;
        let hours = field(Kind::Hours, rest[1])?;
        let days = field(Kind::Days, rest[2])?;
        let months = field(Kind::Months, rest[3])?;
        let weekdays = field(Kind::Weekdays, rest[4])?;
        let cron = Cron {
            text: text.to_owned(),
            seconds,
            minutes: minutes.bits,
            hours: hours.bits as u32,
            days: days.bits as u32,
            last_day: days.last,
            nearest_weekdays: days.nearest,
            months: months.bits as u16,
            weekdays: weekdays.bits as u8,
            nth_weekdays: weekdays.nth,
            last_weekdays: weekdays.last_of,
            any_day: days.star,
            any_weekday: weekdays.star,
            absolute: hours.star,
        };
        // Every kind of year – leap or not, beginning on any weekday – comes in 2000…2027.
        let mut date = Date::constant(2000, 1, 1);
        while date.year() < 2028 {
            if cron.month_matches(date) {
                if cron.day_matches(date) {
                    return Ok(cron);
                }
                date = date.tomorrow().expect("in range");
            } else {
                date = next_month(date);
            }
        }
        Err(CronError::Never)
    }

    /// The first run strictly after `after`, in `zone`; `None` only beyond jiff's range of dates.
    pub fn next(&self, after: Timestamp, zone: &TimeZone) -> Option<Timestamp> {
        // A run in the second pass of a fold may lie before `after` in civil time: start that much earlier.
        let span = self.fold_span(after, zone);
        let civil = zone.to_datetime(after).with().subsec_nanosecond(0).build().ok()?;
        let mut cursor = civil.checked_sub(span).ok()?;
        let mut best: Option<(Timestamp, DateTime)> = None;
        let limit = civil.year().checked_add(YEARS_AHEAD)?;
        loop {
            let candidate = self.next_civil(cursor, limit)?;
            if let Some((_, found)) = best
                && candidate > found.checked_add(span).ok()?
            {
                break;
            }
            for instant in self.instants(candidate, zone).into_iter().flatten() {
                if instant > after && best.is_none_or(|(best, _)| instant < best) {
                    best = Some((instant, candidate));
                }
            }
            cursor = candidate.checked_add(SignedDuration::from_secs(1)).ok()?;
        }
        best.map(|(instant, _)| instant)
    }

    /// The longest step back of the clocks near `at` – how far a fold reaches.
    fn fold_span(&self, at: Timestamp, zone: &TimeZone) -> SignedDuration {
        if !self.absolute {
            return SignedDuration::ZERO;
        }
        let day = SignedDuration::from_hours(24);
        let (Ok(from), Ok(to)) = (at.checked_sub(day), at.checked_add(day)) else {
            return SignedDuration::ZERO;
        };
        let mut span = SignedDuration::ZERO;
        for transition in zone.following(from) {
            if transition.timestamp() > to {
                break;
            }
            let Ok(before) = transition.timestamp().checked_sub(SignedDuration::from_secs(1)) else { continue };
            let back = zone.to_offset(before).duration_since(transition.offset());
            span = span.max(back);
        }
        span
    }

    /// The instants of a civil time in `zone`: one, or two in a fold when the schedule counts in absolute time.
    fn instants(&self, civil: DateTime, zone: &TimeZone) -> [Option<Timestamp>; 2] {
        match zone.to_ambiguous_timestamp(civil).offset() {
            AmbiguousOffset::Unambiguous { offset } => [offset.to_timestamp(civil).ok(), None],
            AmbiguousOffset::Gap { after, .. } => {
                // The first instant after the gap: the transition itself.
                let early = after.to_timestamp(civil).ok();
                [early.and_then(|early| zone.following(early).next()).map(|transition| transition.timestamp()), None]
            }
            AmbiguousOffset::Fold { before, after } => {
                let first = before.to_timestamp(civil).ok();
                [first, if self.absolute { after.to_timestamp(civil).ok() } else { None }]
            }
        }
    }

    /// The first civil time at or after `from` that matches, before the year `limit`.
    fn next_civil(&self, from: DateTime, limit: i16) -> Option<DateTime> {
        let mut date = from.date();
        let mut time = Some((from.hour() as u32, from.minute() as u32, from.second() as u32));
        while date.year() < limit {
            if !self.month_matches(date) {
                date = next_month(date);
                time = None;
                continue;
            }
            if self.day_matches(date)
                && let Some((hour, minute, second)) = self.first_time(time.unwrap_or((0, 0, 0)))
            {
                let time = Time::new(hour as i8, minute as i8, second as i8, 0).ok()?;
                return Some(DateTime::from_parts(date, time));
            }
            date = date.tomorrow().ok()?;
            time = None;
        }
        None
    }

    /// The first time of day at or after `(hour, minute, second)` that matches.
    fn first_time(&self, (hour, minute, second): (u32, u32, u32)) -> Option<(u32, u32, u32)> {
        for h in hour..24 {
            if self.hours & (1 << h) == 0 {
                continue;
            }
            let from_minute = if h == hour { minute } else { 0 };
            for m in from_minute..60 {
                if self.minutes & (1 << m) == 0 {
                    continue;
                }
                let from_second = if h == hour && m == minute { second } else { 0 };
                if let Some(s) = (from_second..60).find(|s| self.seconds & (1 << s) != 0) {
                    return Some((h, m, s));
                }
            }
        }
        None
    }

    fn month_matches(&self, date: Date) -> bool {
        self.months & (1 << date.month()) != 0
    }

    /// Days and weekdays: both named, either matches (POSIX). Where one begins with `*`, both must – `*` itself holds
    /// every day, `*/2` every other.
    fn day_matches(&self, date: Date) -> bool {
        if self.any_day || self.any_weekday {
            self.month_day_matches(date) && self.weekday_matches(date)
        } else {
            self.month_day_matches(date) || self.weekday_matches(date)
        }
    }

    fn month_day_matches(&self, date: Date) -> bool {
        let day = date.day() as u32;
        let last = date.days_in_month() as u32;
        if self.days & (1 << day) != 0 || (self.last_day && day == last) {
            return true;
        }
        (1..=31).filter(|n| self.nearest_weekdays & (1 << n) != 0).any(|n| nearest_weekday(n, date) == Some(day))
    }

    fn weekday_matches(&self, date: Date) -> bool {
        let weekday = date.weekday().to_sunday_zero_offset() as u8;
        let day = date.day() as u8;
        if self.weekdays & (1 << weekday) != 0 {
            return true;
        }
        if self.last_weekdays & (1 << weekday) != 0 && day + 7 > date.days_in_month() as u8 {
            return true;
        }
        self.nth_weekdays.iter().any(|(on, nth)| *on == weekday && (day - 1) / 7 + 1 == *nth)
    }
}

/// Two expressions are equal when they match the same times, whatever their spelling.
impl PartialEq for Cron {
    fn eq(&self, other: &Cron) -> bool {
        let fields = |cron: &Cron| {
            (
                cron.seconds,
                cron.minutes,
                cron.hours,
                cron.days,
                cron.last_day,
                cron.nearest_weekdays,
                cron.months,
                cron.weekdays,
                cron.last_weekdays,
                cron.any_day,
                cron.any_weekday,
                cron.absolute,
            )
        };
        let mut nth = (self.nth_weekdays.clone(), other.nth_weekdays.clone());
        nth.0.sort_unstable();
        nth.1.sort_unstable();
        fields(self) == fields(other) && nth.0 == nth.1
    }
}

impl Eq for Cron {}

impl std::fmt::Display for Cron {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::str::FromStr for Cron {
    type Err = CronError;

    fn from_str(text: &str) -> Result<Cron, CronError> {
        Cron::parse(text)
    }
}

/// The weekday nearest to day `n` of `date`'s month, never in another month; none when the month is shorter.
fn nearest_weekday(n: u32, date: Date) -> Option<u32> {
    let last = date.days_in_month() as u32;
    if n > last {
        return None;
    }
    let target = date.first_of_month().with().day(n as i8).build().ok()?;
    Some(match target.weekday().to_sunday_zero_offset() {
        // Saturday: the Friday before, or the Monday after when that leaves the month.
        6 if n == 1 => 3,
        6 => n - 1,
        // Sunday: the Monday after, or the Friday before when that leaves the month.
        0 if n == last => n - 2,
        0 => n + 1,
        _ => n,
    })
}

fn next_month(date: Date) -> Date {
    date.last_of_month().tomorrow().unwrap_or(Date::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str) -> TimeZone {
        TimeZone::get(name).expect("time zone")
    }

    fn at(text: &str) -> Timestamp {
        text.parse().expect("timestamp")
    }

    /// The next `n` runs after `from`, as RFC 3339 with offsets in `zone`.
    fn runs(expression: &str, from: &str, zone_name: &str, n: usize) -> Vec<String> {
        let cron = Cron::parse(expression).expect("parses");
        let tz = zone(zone_name);
        let mut after = at(from);
        let mut out = Vec::new();
        for _ in 0..n {
            after = cron.next(after, &tz).expect("a run");
            out.push(after.to_zoned_datetime(tz.clone()).strftime("%Y-%m-%dT%H:%M:%S%:z").to_string());
        }
        out
    }

    #[test]
    fn five_fields_every_minute_and_steps() {
        assert_eq!(
            runs("* * * * *", "2026-01-01T00:00:30Z", "UTC", 2),
            ["2026-01-01T00:01:00+00:00", "2026-01-01T00:02:00+00:00"]
        );
        assert_eq!(
            runs("*/20 * * * *", "2026-01-01T00:00:00Z", "UTC", 3),
            ["2026-01-01T00:20:00+00:00", "2026-01-01T00:40:00+00:00", "2026-01-01T01:00:00+00:00"]
        );
        assert_eq!(
            runs("5/20 9-10 * * *", "2026-01-01T09:30:00Z", "UTC", 4),
            [
                "2026-01-01T09:45:00+00:00",
                "2026-01-01T10:05:00+00:00",
                "2026-01-01T10:25:00+00:00",
                "2026-01-01T10:45:00+00:00"
            ]
        );
        assert_eq!(
            runs("1-3,7 0 1 1 *", "2026-01-01T00:02:00Z", "UTC", 2),
            ["2026-01-01T00:03:00+00:00", "2026-01-01T00:07:00+00:00"]
        );
    }

    #[test]
    fn six_fields_with_seconds() {
        assert_eq!(
            runs("*/15 * * * * *", "2026-01-01T00:00:50Z", "UTC", 2),
            ["2026-01-01T00:01:00+00:00", "2026-01-01T00:01:15+00:00"]
        );
    }

    #[test]
    fn names_and_macros() {
        assert_eq!(Cron::parse("0 0 1 JAN *"), Cron::parse("@yearly"));
        assert_eq!(Cron::parse("0 0 * * Sun"), Cron::parse("@weekly"));
        assert_eq!(Cron::parse("0 0 * * 7"), Cron::parse("0 0 * * 0"));
        assert_eq!(Cron::parse("0 0 * * mon-fri"), Cron::parse("0 0 * * 1-5"));
        assert_eq!(runs("@monthly", "2026-01-15T00:00:00Z", "UTC", 1), ["2026-02-01T00:00:00+00:00"]);
        assert_eq!(runs("@daily", "2026-01-15T00:00:00Z", "UTC", 1), ["2026-01-16T00:00:00+00:00"]);
        assert_eq!(runs("@hourly", "2026-01-15T00:00:00Z", "UTC", 1), ["2026-01-15T01:00:00+00:00"]);
        // 2026-01-15 is a Thursday.
        assert_eq!(runs("@weekly", "2026-01-15T00:00:00Z", "UTC", 1), ["2026-01-18T00:00:00+00:00"]);
    }

    #[test]
    fn days_and_weekdays_either_match_when_both_are_restricted() {
        // The 13th, or any Friday: Friday 2026-02-06, then Friday the 13th, then the 20th.
        assert_eq!(
            runs("0 0 13 * fri", "2026-02-01T00:00:00Z", "UTC", 4),
            [
                "2026-02-06T00:00:00+00:00",
                "2026-02-13T00:00:00+00:00",
                "2026-02-20T00:00:00+00:00",
                "2026-02-27T00:00:00+00:00"
            ]
        );
        // The same with ranges and lists: the 1st to 3rd, or a Monday.
        assert_eq!(
            runs("0 0 1-3 * mon", "2026-02-01T00:00:00Z", "UTC", 3),
            ["2026-02-02T00:00:00+00:00", "2026-02-03T00:00:00+00:00", "2026-02-09T00:00:00+00:00"]
        );
        assert_eq!(runs("0 0 * * fri", "2026-02-07T00:00:00Z", "UTC", 1), ["2026-02-13T00:00:00+00:00"]);
    }

    #[test]
    fn steps_over_all_days_restrict_them() {
        // Every other day of the month, whatever the weekday.
        assert_eq!(
            runs("0 0 */2 * *", "2026-02-01T00:00:00Z", "UTC", 3),
            ["2026-02-03T00:00:00+00:00", "2026-02-05T00:00:00+00:00", "2026-02-07T00:00:00+00:00"]
        );
        // Sundays, Tuesdays, Thursdays and Saturdays; 2026-02-01 is a Sunday.
        assert_eq!(
            runs("0 0 * * */2", "2026-02-01T00:00:00Z", "UTC", 4),
            [
                "2026-02-03T00:00:00+00:00",
                "2026-02-05T00:00:00+00:00",
                "2026-02-07T00:00:00+00:00",
                "2026-02-08T00:00:00+00:00"
            ]
        );
        // With a step over all days, both fields must match: Fridays that are odd days.
        assert_eq!(
            runs("0 0 */2 * fri", "2026-02-01T00:00:00Z", "UTC", 2),
            ["2026-02-13T00:00:00+00:00", "2026-02-27T00:00:00+00:00"]
        );
        assert_eq!(runs("0 0 13 * */5", "2026-02-01T00:00:00Z", "UTC", 1), ["2026-02-13T00:00:00+00:00"]);
    }

    #[test]
    fn a_step_beyond_the_field_takes_its_first_value() {
        assert_eq!(
            runs("5/4294967295 * * * *", "2026-01-01T00:00:00Z", "UTC", 2),
            ["2026-01-01T00:05:00+00:00", "2026-01-01T01:05:00+00:00"]
        );
        assert_eq!(runs("*/100 0 * * *", "2026-01-01T00:00:00Z", "UTC", 1), ["2026-01-02T00:00:00+00:00"]);
    }

    #[test]
    fn the_last_day_of_the_month() {
        assert_eq!(
            runs("0 12 L * *", "2028-01-31T13:00:00Z", "UTC", 3),
            ["2028-02-29T12:00:00+00:00", "2028-03-31T12:00:00+00:00", "2028-04-30T12:00:00+00:00"]
        );
    }

    #[test]
    fn the_nearest_weekday() {
        // 2026-08-15 is a Saturday: Friday the 14th. 2026-03-15 is a Sunday: Monday the 16th.
        assert_eq!(runs("0 0 15W * *", "2026-08-01T00:00:00Z", "UTC", 1), ["2026-08-14T00:00:00+00:00"]);
        assert_eq!(runs("0 0 15W * *", "2026-03-01T00:00:00Z", "UTC", 1), ["2026-03-16T00:00:00+00:00"]);
        // 2026-08-01 is a Saturday: not July 31st, but Monday the 3rd.
        assert_eq!(runs("0 0 1W * *", "2026-07-15T00:00:00Z", "UTC", 1), ["2026-08-03T00:00:00+00:00"]);
        // 2026-05-31 is a Sunday: Friday the 29th.
        assert_eq!(runs("0 0 31W * *", "2026-05-01T00:00:00Z", "UTC", 1), ["2026-05-29T00:00:00+00:00"]);
        // 31W does not fire in months without a 31st.
        assert_eq!(runs("0 0 31W * *", "2026-06-01T00:00:00Z", "UTC", 1), ["2026-07-31T00:00:00+00:00"]);
    }

    #[test]
    fn the_nth_and_the_last_weekday() {
        assert_eq!(
            runs("0 0 * * mon#2", "2026-01-01T00:00:00Z", "UTC", 2),
            ["2026-01-12T00:00:00+00:00", "2026-02-09T00:00:00+00:00"]
        );
        assert_eq!(
            runs("0 0 * * 5L", "2026-01-01T00:00:00Z", "UTC", 2),
            ["2026-01-30T00:00:00+00:00", "2026-02-27T00:00:00+00:00"]
        );
        // A fifth Monday: not every month has one.
        assert_eq!(
            runs("0 0 * * mon#5", "2026-01-01T00:00:00Z", "UTC", 2),
            ["2026-03-30T00:00:00+00:00", "2026-06-29T00:00:00+00:00"]
        );
    }

    #[test]
    fn leap_days_wait_for_their_year() {
        assert_eq!(runs("0 0 29 2 *", "2028-03-01T00:00:00Z", "UTC", 1), ["2032-02-29T00:00:00+00:00"]);
        // Over 2100, which is not a leap year: eight years.
        assert_eq!(runs("0 0 29 2 *", "2096-03-01T00:00:00Z", "UTC", 1), ["2104-02-29T00:00:00+00:00"]);
    }

    #[test]
    fn expressions_that_never_match_are_refused() {
        assert_eq!(Cron::parse("0 0 30 2 *"), Err(CronError::Never));
        assert_eq!(Cron::parse("0 0 31 4,6,9,11 *"), Err(CronError::Never));
        assert_eq!(Cron::parse("0 0 31W 2 *"), Err(CronError::Never));
        // Either field matching is enough.
        assert!(Cron::parse("0 0 30 2 mon").is_ok());
    }

    #[test]
    fn malformed_expressions_are_refused() {
        for text in [
            "",
            "* * * *",
            "* * * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-1 * * * *",
            "a * * * *",
            "* * * * mon#6",
            "* * * * mon#0",
            "1,,2 * * * *",
            "@reboot",
            "+5 * * * *",
        ] {
            assert!(Cron::parse(text).is_err(), "{text:?} should be refused");
        }
    }

    #[test]
    fn a_daily_run_in_the_spring_gap_happens_at_the_end_of_the_gap() {
        // Europe/Berlin: 2026-03-29 02:00 CET becomes 03:00 CEST.
        assert_eq!(
            runs("30 2 * * *", "2026-03-28T03:00:00+01:00", "Europe/Berlin", 3),
            ["2026-03-29T03:00:00+02:00", "2026-03-30T02:30:00+02:00", "2026-03-31T02:30:00+02:00"]
        );
        // America/New_York: 2026-03-08 02:00 EST becomes 03:00 EDT.
        assert_eq!(
            runs("30 2 * * *", "2026-03-07T12:00:00-05:00", "America/New_York", 2),
            ["2026-03-08T03:00:00-04:00", "2026-03-09T02:30:00-04:00"]
        );
    }

    #[test]
    fn a_daily_run_in_the_autumn_fold_happens_once_at_the_earlier_instant() {
        // Europe/Berlin: 2026-10-25 03:00 CEST becomes 02:00 CET.
        assert_eq!(
            runs("30 2 * * *", "2026-10-24T12:00:00+02:00", "Europe/Berlin", 2),
            ["2026-10-25T02:30:00+02:00", "2026-10-26T02:30:00+01:00"]
        );
        // America/New_York: 2026-11-01 02:00 EDT becomes 01:00 EST.
        assert_eq!(
            runs("30 1 * * *", "2026-10-31T12:00:00-04:00", "America/New_York", 2),
            ["2026-11-01T01:30:00-04:00", "2026-11-02T01:30:00-05:00"]
        );
        // Asked from inside the second pass, the run of the first pass is behind.
        assert_eq!(runs("30 2 * * *", "2026-10-25T02:10:00+01:00", "Europe/Berlin", 1), ["2026-10-26T02:30:00+01:00"]);
    }

    #[test]
    fn hourly_counts_in_absolute_time_across_both_transitions() {
        assert_eq!(
            runs("@hourly", "2026-10-25T00:30:00+02:00", "Europe/Berlin", 4),
            [
                "2026-10-25T01:00:00+02:00",
                "2026-10-25T02:00:00+02:00",
                "2026-10-25T02:00:00+01:00",
                "2026-10-25T03:00:00+01:00"
            ]
        );
        assert_eq!(
            runs("@hourly", "2026-03-29T00:30:00+01:00", "Europe/Berlin", 3),
            ["2026-03-29T01:00:00+01:00", "2026-03-29T03:00:00+02:00", "2026-03-29T04:00:00+02:00"]
        );
        assert_eq!(
            runs("*/30 * * * *", "2026-11-01T00:45:00-04:00", "America/New_York", 5),
            [
                "2026-11-01T01:00:00-04:00",
                "2026-11-01T01:30:00-04:00",
                "2026-11-01T01:00:00-05:00",
                "2026-11-01T01:30:00-05:00",
                "2026-11-01T02:00:00-05:00"
            ]
        );
    }

    #[test]
    fn every_run_is_strictly_after_the_last() {
        let cron = Cron::parse("*/7 * * * * *").expect("parses");
        let tz = zone("Europe/Berlin");
        let mut after = at("2026-10-25T00:00:00Z");
        for _ in 0..2000 {
            let next = cron.next(after, &tz).expect("a run");
            assert!(next > after);
            assert!(next.duration_since(after) <= SignedDuration::from_secs(7));
            after = next;
        }
    }
}
