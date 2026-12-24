// SPDX-License-Identifier: MIT
//! Time zones: what a `TZID` names (RFC 5545, 3.2.19) and `VTIMEZONE` components (3.6.5).
//!
//! A `TZID` is resolved, in this order, as an IANA name; as an IANA name behind a prefix (`/mozilla.org/…/Europe/Berlin`,
//! `/freeassociation.sourceforge.net/Tzfile/…`); as a Windows name (`W. Europe Standard Time`, as Outlook and Exchange
//! write, after the territory-neutral mappings of CLDR's `windowsZones`) or the name Windows shows, `(UTC+01:00) Amsterdam,
//! Berlin, …`; through `X-LIC-LOCATION`; as the IANA zone whose clocks change when those of the calendar's own
//! `VTIMEZONE` do, from the first start in the calendar on; and last from the rules of that `VTIMEZONE` – its current
//! standard and daylight observances as a POSIX rule, or its offset. Historic rules of such a zone are not kept (OPEN).
//!
//! [`vtimezone`] writes the `VTIMEZONE` of an IANA zone: its transitions over a span, yearly ones as `RRULE`s.

use std::collections::HashMap;

use jiff::{
    Timestamp,
    tz::{TimeZone, TimeZoneDatabase},
};

use crate::{
    content::Property,
    ical::Component,
    recur::{Frequency, Rule},
    time::{self, Time, format_offset, parse_offset},
};

/// The time zones a calendar's `VTIMEZONE`s define, by `TZID`.
#[derive(Debug, Clone, Default)]
pub struct Zones {
    zones: HashMap<String, TimeZone>,
}

impl Zones {
    /// The zones of a `VCALENDAR` (or of the components given).
    pub fn of(calendar: &Component) -> Zones {
        let mut zones = HashMap::new();
        let first = calendar
            .schedulable()
            .flat_map(|component| ["DTSTART", "DUE"].into_iter().filter_map(|name| component.property(name)))
            .filter_map(|property| property.time_value())
            .map(|time| time::to_timestamp(&TimeZone::UTC, time.civil()))
            .min();
        for component in calendar.components.iter().filter(|component| component.is("VTIMEZONE")) {
            let Some(tzid) = component.property("TZID").map(|tzid| tzid.as_text()) else { continue };
            let zone = iana(&tzid)
                .or_else(|| component.property("X-LIC-LOCATION").and_then(|location| iana(&location.as_text())))
                .or_else(|| changing_alike(component, first?))
                .or_else(|| from_rules(component));
            if let Some(zone) = zone {
                zones.insert(tzid, zone);
            }
        }
        Zones { zones }
    }

    /// The zone a `TZID` names: the calendar's own definition, or what the name says.
    pub fn get(&self, tzid: &str) -> Option<TimeZone> {
        self.zones.get(tzid).cloned().or_else(|| iana(tzid))
    }

    /// The IANA name of the zone a `TZID` names, if it has one.
    pub fn iana_name(&self, tzid: &str) -> Option<String> {
        match self.zones.get(tzid) {
            Some(zone) => name_of(zone),
            None => iana_name(tzid),
        }
    }
}

/// The zone of an IANA name. What the system does not know – Debian and Ubuntu keep former names, as `Asia/Calcutta`, in a
/// package of their own, and browsers still say them – is looked up in the database built in.
fn named(name: &str) -> Option<TimeZone> {
    TimeZone::get(name).or_else(|_| TimeZoneDatabase::bundled().get(name)).ok()
}

/// The IANA zone a name means – an IANA name, one behind a prefix, a Windows name; `None` for anything else.
pub fn iana(name: &str) -> Option<TimeZone> {
    let name = name.trim().trim_matches('"').trim();
    if name.is_empty() {
        return None;
    }
    if time::is_utc_name(name) {
        return Some(TimeZone::UTC);
    }
    if name.contains('/')
        && let Some(zone) = named(name)
    {
        return Some(zone);
    }
    // A prefix: try the last segments, longest first.
    let segments: Vec<&str> = name.split('/').filter(|segment| !segment.is_empty()).collect();
    for start in 1..segments.len().saturating_sub(1) {
        let candidate = segments[start..].join("/");
        if let Some(zone) = named(&candidate) {
            return Some(zone);
        }
    }
    if let Some(iana) = windows(name) {
        return named(iana);
    }
    if name.starts_with('(') {
        return displayed(name);
    }
    // Names without an area (`GB`, `Japan`, `EST5EDT`) last: they are less likely meant.
    named(name)
}

/// The IANA name of what a name means.
pub fn iana_name(name: &str) -> Option<String> {
    name_of(&iana(name)?)
}

fn name_of(zone: &TimeZone) -> Option<String> {
    if *zone == TimeZone::UTC {
        return Some("Etc/UTC".into());
    }
    zone.iana_name().map(str::to_owned)
}

/// The zone of a name as Windows shows it, `(UTC+01:00) Amsterdam, Berlin, Rome` (or `GMT`): that of a city the IANA
/// has a zone for, if it has that offset in winter or summer.
fn displayed(name: &str) -> Option<TimeZone> {
    let (offset, cities) = name.strip_prefix('(')?.split_once(')')?;
    let offset = offset.strip_prefix("UTC").or_else(|| offset.strip_prefix("GMT"))?;
    let offset = if offset.is_empty() { 0 } else { parse_offset(&offset.replace([':', '.'], ""))? };
    let fits = |zone: &TimeZone| {
        [1_767_225_600, 1_782_864_000]
            .into_iter()
            .filter_map(|at| Timestamp::from_second(at).ok())
            .any(|at| zone.to_offset(at).seconds() == offset)
    };
    let cities: Vec<String> =
        cities.split(',').map(|city| city.trim().replace(' ', "_").to_ascii_lowercase()).collect();
    let is_city = |zone: &str| {
        zone.rsplit_once('/').is_some_and(|(_, city)| cities.iter().any(|named| named.eq_ignore_ascii_case(city)))
    };
    // The zones Windows itself stands for first.
    let known = WINDOWS.iter().map(|(_, iana)| (*iana).to_owned());
    let all = jiff::tz::db().available().map(|name| name.as_str().to_owned());
    known.chain(all).filter(|zone| is_city(zone)).filter_map(|zone| named(&zone)).find(fits)
}

/// The IANA zone whose offset is, from `first` on, always that of a `VTIMEZONE`: over 20 years, or as long as the
/// `VTIMEZONE` lists its changes one by one.
fn changing_alike(component: &Component, first: Timestamp) -> Option<TimeZone> {
    let day = jiff::SignedDuration::from_hours(24);
    let from = first.checked_sub(day).ok()?;
    let years = from.checked_add(day * (366 * 20)).ok()?;
    // Every change up to then: when, and the offsets before and after it.
    let mut changes: Vec<(Timestamp, i32, i32)> = Vec::new();
    let mut open = false;
    for part in component.components.iter().filter(|part| part.is("STANDARD") || part.is("DAYLIGHT")) {
        let start = part.property("DTSTART")?.time_value()?.civil();
        let before = parse_offset(&part.property("TZOFFSETFROM")?.value)?;
        let after = parse_offset(&part.property("TZOFFSETTO")?.value)?;
        let zone = TimeZone::fixed(jiff::tz::Offset::from_seconds(before).ok()?);
        let mut onsets = vec![start];
        onsets.extend(part.properties("RDATE").flat_map(|dates| dates.time_values()).map(|time| time.civil()));
        for rule in part.properties("RRULE") {
            let rule: Rule = rule.value.parse().ok()?;
            // Once a year on the nth weekday, as every such zone has it.
            posix_date(&rule, start)
                .filter(|_| [&rule.by_hour, &rule.by_minute, &rule.by_second].iter().all(|by| by.is_empty()))?;
            open |= !rule.is_bounded();
            let until = rule.until.as_ref().map(|until| match until {
                Time::Utc(until) => zone.to_datetime(time::to_timestamp(&TimeZone::UTC, *until)),
                other => other.civil(),
            });
            // One change before the window is enough, if the rule goes back that far.
            let near = zone.to_datetime(from.checked_sub(day * 800).ok()?);
            let last = zone.to_datetime(years);
            onsets.extend(rule.occurrences(start, false, until).skip_to(near).take_while(|onset| *onset <= last));
        }
        changes.extend(onsets.into_iter().map(|onset| (time::to_timestamp(&zone, onset), before, after)));
    }
    changes.sort_unstable();
    changes.dedup();
    let to = match changes.last() {
        Some((last, _, _)) if !open && *last > from => (*last).min(years),
        _ => years,
    };
    let at_first =
        changes.iter().rev().find(|(at, _, _)| *at <= from).map_or(changes.first()?.1, |(_, _, after)| *after);
    let expected = steps(at_first, changes.iter().map(|(at, _, after)| (*at, *after)), from, to);
    // An offset that never changes has names of its own.
    if expected.len() == 1 && at_first % 3600 == 0 && to == years {
        return match at_first / 3600 {
            0 => Some(TimeZone::UTC),
            hours => named(&format!("Etc/GMT{:+}", -hours)),
        };
    }
    WINDOWS.iter().filter_map(|(_, iana)| named(iana)).find(|zone| {
        let start = zone.to_offset(from).seconds();
        start == at_first && {
            let following = zone.following(from).map(|change| (change.timestamp(), change.offset().seconds()));
            steps(start, following.take_while(|(at, _)| *at <= to), from, to) == expected
        }
    })
}

/// The offset at `from`, and each one that differs from the one before it until `to`.
fn steps(
    at_first: i32,
    changes: impl Iterator<Item = (Timestamp, i32)>,
    from: Timestamp,
    to: Timestamp,
) -> Vec<(Timestamp, i32)> {
    let mut out = vec![(from, at_first)];
    for (at, offset) in changes.filter(|(at, _)| *at > from && *at <= to) {
        if out.last().is_none_or(|(_, last)| *last != offset) {
            out.push((at, offset));
        }
    }
    out
}

/// A zone from a `VTIMEZONE`'s rules: the current standard and daylight observances, or the current offset.
fn from_rules(component: &Component) -> Option<TimeZone> {
    struct Observance {
        daylight: bool,
        start: jiff::civil::DateTime,
        offset: i32,
        rule: Option<Rule>,
    }
    let observances: Vec<Observance> = component
        .components
        .iter()
        .filter(|part| part.is("STANDARD") || part.is("DAYLIGHT"))
        .filter_map(|part| {
            Some(Observance {
                daylight: part.is("DAYLIGHT"),
                start: part.property("DTSTART")?.time_value()?.civil(),
                offset: parse_offset(&part.property("TZOFFSETTO")?.value)?,
                rule: part.property("RRULE").and_then(|rule| rule.value.parse().ok()),
            })
        })
        .collect();
    let latest = |daylight: bool| {
        observances
            .iter()
            .filter(|o| o.daylight == daylight)
            .max_by_key(|o| (o.rule.is_some() && o.rule.as_ref().is_some_and(|r| r.until.is_none()), o.start))
    };
    let standard = latest(false);
    let daylight = latest(true);
    if let (Some(standard), Some(daylight)) = (standard, daylight)
        && let (Some(std_rule), Some(dst_rule)) = (&standard.rule, &daylight.rule)
        && std_rule.until.is_none()
        && dst_rule.until.is_none()
        && let (Some(to_std), Some(to_dst)) =
            (posix_date(std_rule, standard.start), posix_date(dst_rule, daylight.start))
    {
        let posix =
            format!("<STD>{}<DST>{},{to_dst},{to_std}", posix_offset(standard.offset), posix_offset(daylight.offset));
        if let Ok(zone) = TimeZone::posix(&posix) {
            return Some(zone);
        }
    }
    let current = observances.iter().max_by_key(|o| o.start)?;
    let offset =
        standard.map_or(current.offset, |standard| if daylight.is_some() { standard.offset } else { current.offset });
    jiff::tz::Offset::from_seconds(offset).ok().map(TimeZone::fixed)
}

/// POSIX writes offsets west of Greenwich as positive.
fn posix_offset(seconds: i32) -> String {
    let west = -seconds;
    let sign = if west < 0 { "-" } else { "" };
    let abs = west.abs();
    format!("{sign}{}:{:02}:{:02}", abs / 3600, abs % 3600 / 60, abs % 60)
}

/// `Mm.n.d/time` of a yearly rule on the nth (or last) weekday of a month.
fn posix_date(rule: &Rule, start: jiff::civil::DateTime) -> Option<String> {
    if rule.frequency != Frequency::Yearly || rule.by_month.len() > 1 {
        return None;
    }
    let month = rule.by_month.first().copied().unwrap_or(start.month() as u8);
    let (nth, weekday) = match rule.by_day.as_slice() {
        [(Some(nth), weekday)] => (*nth, *weekday),
        // `BYDAY=SU;BYMONTHDAY=8,9,…,14`: the second Sunday.
        [(None, weekday)] if !rule.by_month_day.is_empty() => {
            let first = *rule.by_month_day.iter().min()?;
            if first < 0 { (-1, *weekday) } else { (i16::from((first - 1) / 7 + 1), *weekday) }
        }
        _ => return None,
    };
    let week = match nth {
        -1 => 5,
        1..=4 => nth,
        _ => return None,
    };
    Some(format!(
        "M{month}.{week}.{}/{}:{:02}:{:02}",
        weekday.to_sunday_zero_offset(),
        start.hour(),
        start.minute(),
        start.second()
    ))
}

/// The `VTIMEZONE` of an IANA zone over `from` to `to`: the observance in effect at `from` and each transition after,
/// those that repeat every year as one observance with an `RRULE` (open when it goes on to the end).
pub fn vtimezone(name: &str, from: Timestamp, to: Timestamp) -> Option<Component> {
    let zone = iana(name)?;
    let tzid = if zone == TimeZone::UTC { "Etc/UTC".to_owned() } else { zone.iana_name().unwrap_or(name).to_owned() };
    let to = to.max(from.checked_add(jiff::SignedDuration::from_hours(24 * 366 * 3)).unwrap_or(to));
    struct Transition {
        at: Timestamp,
        from: i32,
        to: i32,
        daylight: bool,
        abbreviation: String,
        onset: jiff::civil::DateTime,
    }
    let mut transitions = Vec::new();
    let previous = zone.preceding(from).next();
    let mut list: Vec<(Timestamp, i32, bool, String)> = Vec::new();
    if let Some(previous) = &previous {
        list.push((
            previous.timestamp(),
            previous.offset().seconds(),
            previous.dst().is_dst(),
            previous.abbreviation().to_owned(),
        ));
    }
    for transition in zone.following(from) {
        if transition.timestamp() > to {
            break;
        }
        list.push((
            transition.timestamp(),
            transition.offset().seconds(),
            transition.dst().is_dst(),
            transition.abbreviation().to_owned(),
        ));
    }
    for (at, offset, daylight, abbreviation) in list {
        let before = at.checked_sub(jiff::SignedDuration::from_secs(1)).unwrap_or(at);
        let from_offset = zone.to_offset(before).seconds();
        let onset = jiff::tz::Offset::from_seconds(from_offset).ok()?.to_datetime(at);
        transitions.push(Transition { at, from: from_offset, to: offset, daylight, abbreviation, onset });
    }
    let mut out = Component::new("VTIMEZONE");
    out.properties.push(Property::text("TZID", &tzid));
    if transitions.is_empty() {
        let offset = zone.to_offset(from).seconds();
        let mut standard = Component::new("STANDARD");
        standard.properties.push(Property::new("DTSTART", "19700101T000000"));
        standard.properties.push(Property::new("TZOFFSETFROM", format_offset(offset)));
        standard.properties.push(Property::new("TZOFFSETTO", format_offset(offset)));
        out.components.push(standard);
        return Some(out);
    }
    let last_year = jiff::tz::TimeZone::UTC.to_datetime(to).year();
    // The key of a yearly transition: the same change on the same weekday of the same week of the same month.
    let key = |t: &Transition| {
        let date = t.onset.date();
        let days = date.days_in_month();
        let nth: i16 = if date.day() > days - 7 { -1 } else { i16::from((date.day() - 1) / 7 + 1) };
        (t.daylight, t.from, t.to, t.abbreviation.clone(), date.month(), date.weekday(), nth, t.onset.time())
    };
    let mut used = vec![false; transitions.len()];
    for first in 0..transitions.len() {
        if used[first] {
            continue;
        }
        used[first] = true;
        let first_key = key(&transitions[first]);
        let mut run = vec![first];
        let mut year = transitions[first].onset.year();
        for next in first + 1..transitions.len() {
            if !used[next] && transitions[next].onset.year() == year + 1 && key(&transitions[next]) == first_key {
                used[next] = true;
                run.push(next);
                year += 1;
            }
        }
        let start = &transitions[first];
        let last = &transitions[*run.last().expect("one")];
        let mut observance = Component::new(if start.daylight { "DAYLIGHT" } else { "STANDARD" });
        observance.properties.push(Property::new("DTSTART", time::format_date_time(start.onset)));
        observance.properties.push(Property::new("TZOFFSETFROM", format_offset(start.from)));
        observance.properties.push(Property::new("TZOFFSETTO", format_offset(start.to)));
        if !start.abbreviation.is_empty() && !start.abbreviation.starts_with(['+', '-']) {
            observance.properties.push(Property::text("TZNAME", &start.abbreviation));
        }
        if run.len() > 1 {
            let (_, _, _, _, month, weekday, nth, _) = first_key;
            let mut rule = Rule::new(Frequency::Yearly);
            rule.by_month = vec![month as u8];
            rule.by_day = vec![(Some(nth), weekday)];
            if last.onset.year() < last_year - 1 {
                rule.until = Some(Time::Utc(TimeZone::UTC.to_datetime(last.at)));
            }
            observance.properties.push(Property::new("RRULE", rule.to_string()));
        }
        out.components.push(observance);
    }
    Some(out)
}

/// Windows time zone names and their IANA zones (CLDR `windowsZones`, territory 001).
const WINDOWS: &[(&str, &str)] = &[
    ("Dateline Standard Time", "Etc/GMT+12"),
    ("UTC-11", "Etc/GMT+11"),
    ("Aleutian Standard Time", "America/Adak"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("Marquesas Standard Time", "Pacific/Marquesas"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("UTC-09", "Etc/GMT+9"),
    ("Pacific Standard Time (Mexico)", "America/Tijuana"),
    ("UTC-08", "Etc/GMT+8"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Mountain Standard Time (Mexico)", "America/Mazatlan"),
    ("Mountain Standard Time", "America/Denver"),
    ("Yukon Standard Time", "America/Whitehorse"),
    ("Central America Standard Time", "America/Guatemala"),
    ("Central Standard Time", "America/Chicago"),
    ("Easter Island Standard Time", "Pacific/Easter"),
    ("Central Standard Time (Mexico)", "America/Mexico_City"),
    ("Canada Central Standard Time", "America/Regina"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("Eastern Standard Time (Mexico)", "America/Cancun"),
    ("Eastern Standard Time", "America/New_York"),
    ("Haiti Standard Time", "America/Port-au-Prince"),
    ("Cuba Standard Time", "America/Havana"),
    ("US Eastern Standard Time", "America/Indiana/Indianapolis"),
    ("Turks And Caicos Standard Time", "America/Grand_Turk"),
    ("Paraguay Standard Time", "America/Asuncion"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("Venezuela Standard Time", "America/Caracas"),
    ("Central Brazilian Standard Time", "America/Cuiaba"),
    ("SA Western Standard Time", "America/La_Paz"),
    ("Pacific SA Standard Time", "America/Santiago"),
    ("Newfoundland Standard Time", "America/St_Johns"),
    ("Tocantins Standard Time", "America/Araguaina"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("SA Eastern Standard Time", "America/Cayenne"),
    ("Argentina Standard Time", "America/Argentina/Buenos_Aires"),
    ("Greenland Standard Time", "America/Nuuk"),
    ("Montevideo Standard Time", "America/Montevideo"),
    ("Magallanes Standard Time", "America/Punta_Arenas"),
    ("Saint Pierre Standard Time", "America/Miquelon"),
    ("Bahia Standard Time", "America/Bahia"),
    ("UTC-02", "Etc/GMT+2"),
    ("Mid-Atlantic Standard Time", "Etc/GMT+2"),
    ("Azores Standard Time", "Atlantic/Azores"),
    ("Cape Verde Standard Time", "Atlantic/Cape_Verde"),
    ("UTC", "Etc/UTC"),
    ("Coordinated Universal Time", "Etc/UTC"),
    ("GMT Standard Time", "Europe/London"),
    ("Greenwich Standard Time", "Atlantic/Reykjavik"),
    ("Sao Tome Standard Time", "Africa/Sao_Tome"),
    ("Morocco Standard Time", "Africa/Casablanca"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central Europe Standard Time", "Europe/Budapest"),
    ("Romance Standard Time", "Europe/Paris"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("W. Central Africa Standard Time", "Africa/Lagos"),
    ("Jordan Standard Time", "Asia/Amman"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("Middle East Standard Time", "Asia/Beirut"),
    ("Egypt Standard Time", "Africa/Cairo"),
    ("E. Europe Standard Time", "Europe/Chisinau"),
    ("Syria Standard Time", "Asia/Damascus"),
    ("West Bank Standard Time", "Asia/Hebron"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
    ("FLE Standard Time", "Europe/Kyiv"),
    ("Israel Standard Time", "Asia/Jerusalem"),
    ("South Sudan Standard Time", "Africa/Juba"),
    ("Kaliningrad Standard Time", "Europe/Kaliningrad"),
    ("Sudan Standard Time", "Africa/Khartoum"),
    ("Libya Standard Time", "Africa/Tripoli"),
    ("Namibia Standard Time", "Africa/Windhoek"),
    ("Arabic Standard Time", "Asia/Baghdad"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("Arab Standard Time", "Asia/Riyadh"),
    ("Belarus Standard Time", "Europe/Minsk"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("E. Africa Standard Time", "Africa/Nairobi"),
    ("Volgograd Standard Time", "Europe/Volgograd"),
    ("Iran Standard Time", "Asia/Tehran"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("Astrakhan Standard Time", "Europe/Astrakhan"),
    ("Azerbaijan Standard Time", "Asia/Baku"),
    ("Russia Time Zone 3", "Europe/Samara"),
    ("Mauritius Standard Time", "Indian/Mauritius"),
    ("Saratov Standard Time", "Europe/Saratov"),
    ("Georgian Standard Time", "Asia/Tbilisi"),
    ("Caucasus Standard Time", "Asia/Yerevan"),
    ("Afghanistan Standard Time", "Asia/Kabul"),
    ("West Asia Standard Time", "Asia/Tashkent"),
    ("Qyzylorda Standard Time", "Asia/Qyzylorda"),
    ("Ekaterinburg Standard Time", "Asia/Yekaterinburg"),
    ("Pakistan Standard Time", "Asia/Karachi"),
    ("India Standard Time", "Asia/Kolkata"),
    ("Sri Lanka Standard Time", "Asia/Colombo"),
    ("Nepal Standard Time", "Asia/Kathmandu"),
    ("Central Asia Standard Time", "Asia/Bishkek"),
    ("Bangladesh Standard Time", "Asia/Dhaka"),
    ("Omsk Standard Time", "Asia/Omsk"),
    ("Myanmar Standard Time", "Asia/Yangon"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("Altai Standard Time", "Asia/Barnaul"),
    ("W. Mongolia Standard Time", "Asia/Hovd"),
    ("North Asia Standard Time", "Asia/Krasnoyarsk"),
    ("N. Central Asia Standard Time", "Asia/Novosibirsk"),
    ("Tomsk Standard Time", "Asia/Tomsk"),
    ("China Standard Time", "Asia/Shanghai"),
    ("North Asia East Standard Time", "Asia/Irkutsk"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Ulaanbaatar Standard Time", "Asia/Ulaanbaatar"),
    ("Aus Central W. Standard Time", "Australia/Eucla"),
    ("Transbaikal Standard Time", "Asia/Chita"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("North Korea Standard Time", "Asia/Pyongyang"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Yakutsk Standard Time", "Asia/Yakutsk"),
    ("Cen. Australia Standard Time", "Australia/Adelaide"),
    ("AUS Central Standard Time", "Australia/Darwin"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("West Pacific Standard Time", "Pacific/Port_Moresby"),
    ("Tasmania Standard Time", "Australia/Hobart"),
    ("Vladivostok Standard Time", "Asia/Vladivostok"),
    ("Lord Howe Standard Time", "Australia/Lord_Howe"),
    ("Bougainville Standard Time", "Pacific/Bougainville"),
    ("Russia Time Zone 10", "Asia/Srednekolymsk"),
    ("Magadan Standard Time", "Asia/Magadan"),
    ("Norfolk Standard Time", "Pacific/Norfolk"),
    ("Sakhalin Standard Time", "Asia/Sakhalin"),
    ("Central Pacific Standard Time", "Pacific/Guadalcanal"),
    ("Russia Time Zone 11", "Asia/Kamchatka"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("UTC+12", "Etc/GMT-12"),
    ("Fiji Standard Time", "Pacific/Fiji"),
    ("Chatham Islands Standard Time", "Pacific/Chatham"),
    ("UTC+13", "Etc/GMT-13"),
    ("Tonga Standard Time", "Pacific/Tongatapu"),
    ("Samoa Standard Time", "Pacific/Apia"),
    ("Line Islands Standard Time", "Pacific/Kiritimati"),
];

/// The IANA zone of a Windows time zone name.
fn windows(name: &str) -> Option<&'static str> {
    WINDOWS.iter().find(|(windows, _)| windows.eq_ignore_ascii_case(name)).map(|(_, iana)| *iana)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ical;

    fn utc(text: &str) -> Timestamp {
        time::parse_utc(text).unwrap()
    }

    #[test]
    fn names_resolve_to_iana_zones() {
        assert_eq!(iana_name("Europe/Berlin").as_deref(), Some("Europe/Berlin"));
        assert_eq!(iana_name("/mozilla.org/20050126_1/Europe/Berlin").as_deref(), Some("Europe/Berlin"));
        assert_eq!(
            iana_name("/freeassociation.sourceforge.net/Tzfile/America/New_York").as_deref(),
            Some("America/New_York")
        );
        assert_eq!(iana_name("W. Europe Standard Time").as_deref(), Some("Europe/Berlin"));
        assert_eq!(iana_name("\"Pacific Standard Time\"").as_deref(), Some("America/Los_Angeles"));
        assert_eq!(iana_name("UTC").as_deref(), Some("Etc/UTC"));
        assert!(iana("Mars/Base").is_none());
        assert!(iana("Customized Time Zone").is_none());
    }

    /// A calendar with an event and a time zone of its own.
    fn home(observances: &str, start: &str) -> Zones {
        let text = format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Home\r\n{observances}END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:1\r\n\
             DTSTART;TZID=Home:{start}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        Zones::of(&ical::parse(&text).unwrap())
    }

    fn observance(kind: &str, start: &str, from: &str, to: &str, more: &str) -> String {
        format!("BEGIN:{kind}\r\nDTSTART:{start}\r\nTZOFFSETFROM:{from}\r\nTZOFFSETTO:{to}\r\n{more}END:{kind}\r\n")
    }

    #[test]
    fn an_unknown_zone_is_the_one_whose_clocks_change_alike() {
        let rule = |month: u8, day: &str| format!("RRULE:FREQ=YEARLY;BYMONTH={month};BYDAY={day}\r\n");
        let zone = |summer: &str, winter: &str, dst: &str, std: &str, spring: &str, autumn: &str| {
            observance("DAYLIGHT", spring, std, dst, summer) + &observance("STANDARD", autumn, dst, std, winter)
        };
        let europe = zone(&rule(3, "-1SU"), &rule(10, "-1SU"), "+0200", "+0100", "19810329T020000", "19961027T030000");
        assert_eq!(home(&europe, "20261020T100000").iana_name("Home").as_deref(), Some("Europe/Berlin"));
        let america = zone(&rule(3, "2SU"), &rule(11, "1SU"), "-0400", "-0500", "20070311T020000", "20071104T020000");
        assert_eq!(home(&america, "20261020T100000").iana_name("Home").as_deref(), Some("America/New_York"));
        // Changes one by one.
        let listed = zone(
            "RDATE:20270328T020000\r\n",
            "RDATE:20271031T030000\r\n",
            "+0200",
            "+0100",
            "20260329T020000",
            "20261025T030000",
        );
        assert_eq!(home(&listed, "20261020T100000").iana_name("Home").as_deref(), Some("Europe/Berlin"));
        // One offset for ever.
        let fixed = |offset| home(&observance("STANDARD", "19700101T000000", offset, offset, ""), "20261020T100000");
        assert_eq!(fixed("+0530").iana_name("Home").as_deref(), Some("Asia/Kolkata"));
        assert_eq!(fixed("+0100").iana_name("Home").as_deref(), Some("Etc/GMT-1"));
        assert_eq!(fixed("+0000").iana_name("Home").as_deref(), Some("Etc/UTC"));
        assert_eq!(fixed("+0115").iana_name("Home"), None);
        // No zone changes its clocks like this one.
        let own = zone(&rule(2, "1MO"), &rule(12, "1MO"), "+0200", "+0100", "20000207T020000", "20001204T030000");
        let own = home(&own, "20261020T100000");
        assert_eq!(own.iana_name("Home"), None);
        assert_eq!(own.get("Home").unwrap().to_offset(utc("2026-11-20T00:00:00Z")).seconds(), 7200);
    }

    #[test]
    fn former_names_are_known_on_every_system() {
        for (_, name) in WINDOWS {
            assert!(TimeZoneDatabase::bundled().get(name).is_ok(), "{name}");
        }
        // The system may lack them.
        for (name, seconds) in [("Asia/Calcutta", 19_800), ("Asia/Saigon", 25_200), ("Asia/Katmandu", 20_700)] {
            assert!(TimeZoneDatabase::bundled().get(name).is_ok(), "{name}");
            assert_eq!(iana(name).unwrap().to_offset(utc("2026-01-01T00:00:00Z")).seconds(), seconds, "{name}");
        }
        assert_eq!(iana_name("India Standard Time").as_deref(), Some("Asia/Kolkata"));
    }

    #[test]
    fn names_as_windows_shows_them_are_the_zone_of_a_city() {
        let name = "(UTC+01:00) Amsterdam, Berlin, Bern, Rom, Stockholm, Wien";
        assert_eq!(iana_name(name).as_deref(), Some("Europe/Berlin"));
        assert_eq!(iana_name("(GMT+01.00) Paris").as_deref(), Some("Europe/Paris"));
        assert_eq!(iana_name("(UTC-05:00) New York").as_deref(), Some("America/New_York"));
        for unknown in ["(UTC+05:00) Berlin", "(UTC+01:00) Atlantis", "(Berlin", "()"] {
            assert_eq!(iana_name(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn an_unknown_zone_takes_its_rules_from_its_vtimezone() {
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\nBEGIN:STANDARD\r\n\
            DTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\n\
            END:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n\
            RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let calendar = ical::parse(text).unwrap();
        let zones = Zones::of(&calendar);
        let zone = zones.get("Customized Time Zone").unwrap();
        assert_eq!(zone.to_offset(utc("2026-07-01T00:00:00Z")).seconds(), 7200);
        assert_eq!(zone.to_offset(utc("2026-12-01T00:00:00Z")).seconds(), 3600);
        assert_eq!(zone.to_offset(utc("2026-03-29T00:59:59Z")).seconds(), 3600);
        assert_eq!(zone.to_offset(utc("2026-03-29T01:00:00Z")).seconds(), 7200);

        let fixed = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Somewhere\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n\
            TZOFFSETFROM:+0530\r\nTZOFFSETTO:+0530\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let zones = Zones::of(&ical::parse(fixed).unwrap());
        assert_eq!(zones.get("Somewhere").unwrap().to_offset(utc("2026-07-01T00:00:00Z")).seconds(), 19800);
    }

    #[test]
    fn vtimezones_are_written_with_yearly_rules() {
        let zone = vtimezone("Europe/Berlin", utc("2026-01-01T00:00:00Z"), utc("2030-01-01T00:00:00Z")).unwrap();
        let text = zone.to_string();
        assert!(text.contains("TZID:Europe/Berlin"), "{text}");
        assert!(text.contains("RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU"), "{text}");
        assert!(text.contains("RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU"), "{text}");
        assert!(text.contains("DTSTART:20260329T020000"), "{text}");
        assert!(!text.contains("UNTIL"), "{text}");
        // Read back as a zone of its own, it keeps the clocks.
        let calendar =
            ical::parse(&format!("BEGIN:VCALENDAR\r\n{}END:VCALENDAR\r\n", text.replace("Europe/Berlin", "Mine")))
                .unwrap();
        let mine = Zones::of(&calendar).get("Mine").unwrap();
        assert_eq!(mine.to_offset(utc("2035-07-01T00:00:00Z")).seconds(), 7200);
        assert_eq!(mine.to_offset(utc("2035-01-01T00:00:00Z")).seconds(), 3600);

        let tokyo =
            vtimezone("Asia/Tokyo", utc("2026-01-01T00:00:00Z"), utc("2027-01-01T00:00:00Z")).unwrap().to_string();
        assert!(tokyo.contains("TZOFFSETTO:+0900") && !tokyo.contains("RRULE"), "{tokyo}");
        assert!(vtimezone("Mars/Base", utc("2026-01-01T00:00:00Z"), utc("2027-01-01T00:00:00Z")).is_none());
    }
}
