// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sizes and times as people read them.

use jiff::{Timestamp, ZonedDateTime, civil, tz::TimeZone};

/// A size for people (powers of 1000).
pub fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Today here, in the system's time zone.
pub fn today() -> civil::Date {
    ZonedDateTime::now().date()
}

/// A time as it is here.
pub fn local(time: Timestamp) -> ZonedDateTime {
    time.to_zoned_datetime(TimeZone::system())
}

/// The day of a time in UTC – the day of an all-day event.
pub fn utc_date(time: Timestamp) -> civil::Date {
    jiff::tz::Offset::UTC.to_datetime(time).date()
}

/// A time on the clock here as a time: the earlier one where the clock goes back, none where it skips.
pub fn instant(time: civil::DateTime) -> Option<Timestamp> {
    let ambiguous = TimeZone::system().to_ambiguous_timestamp(time);
    if matches!(ambiguous.offset(), jiff::tz::AmbiguousOffset::Gap { .. }) { None } else { ambiguous.earlier().ok() }
}

/// A time of the protocol (RFC 3339) in local time: the time alone today, else date and time.
pub fn time_text(time: &str) -> String {
    let Ok(time) = time.parse::<Timestamp>() else { return time.to_owned() };
    let local = local(time);
    if local.date() == today() {
        local.strftime("%H:%M").to_string()
    } else if local.year() == today().year() {
        local.strftime("%d %b %H:%M").to_string()
    } else {
        local.strftime("%Y-%m-%d").to_string()
    }
}

/// A time of the protocol in local time for a file name: `2026-10-28 18-24-05`.
pub fn stamp_text(time: &str) -> String {
    match time.parse::<Timestamp>() {
        Ok(time) => local(time).strftime("%Y-%m-%d %H-%M-%S").to_string(),
        Err(_) => time.replace(':', "-"),
    }
}

/// A time of the protocol in local time, to the second.
pub fn exact_time_text(time: &str) -> String {
    match time.parse::<Timestamp>() {
        Ok(time) => local(time).strftime("%Y-%m-%d %H:%M:%S").to_string(),
        Err(_) => time.to_owned(),
    }
}
