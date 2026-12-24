// SPDX-License-Identifier: MIT
//! The instances of an event or a task that repeats, computed here – as JMAP shows them (KPR 0004, 8.2 and 13.4): for
//! what the server cannot read.

use std::collections::HashSet;

use jiff::{
    Timestamp,
    civil::{Date, DateTime},
    tz::TimeZone,
};
use kernoid_pim::{
    expand, jscalendar,
    recur::{Rule, parse_weekday, weekday_code},
    time::{self, Time},
};
use serde_json::{Value, json};

use crate::{Error, Result, e2e::Object};

/// How many instances of one object are told at most.
const MOST: usize = 3000;

/// An id taken apart: the object, and – for an instance – its key in `recurrenceOverrides`.
pub(crate) fn parts(id: &str) -> (&str, Option<String>) {
    jscalendar::instance_parts(id).map_or((id, None), |(series, key)| (series, Some(key)))
}

/// An entry as an object of its collection: with the id the server gave it, without what it says is not there.
pub(crate) fn object(id: &str, mut value: Object) -> Object {
    value.retain(|_, value| !value.is_null());
    value.insert("id".into(), json!(id));
    value.entry("uid").or_insert_with(|| json!(id));
    value
}

/// Adds to what a series' instance at `key` has of its own; without a patch, that instance is left out.
pub(crate) fn set_override(series: &mut Object, key: &str, patch: Option<&Object>) -> Result<()> {
    let all = series.entry("recurrenceOverrides").or_insert_with(|| json!({}));
    if all.is_null() {
        *all = json!({});
    }
    let all = all.as_object_mut().ok_or_else(|| Error::Protocol("the series cannot be read".into()))?;
    let Some(patch) = patch else {
        all.insert(key.to_owned(), json!({ "excluded": true }));
        return Ok(());
    };
    match all.get_mut(key).and_then(Value::as_object_mut) {
        Some(one) => one.extend(patch.clone()),
        None => drop(all.insert(key.to_owned(), Value::Object(patch.clone()))),
    }
    Ok(())
}

/// What becomes of a series that is saved with another start or rule.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Following {
    /// The rule, where the day it names goes along with the start.
    pub rule: Option<Value>,
    /// What single instances have of their own, by their new recurrence ids; null for nothing any more, none if it stays
    /// as it is.
    pub overrides: Option<Value>,
    /// How many single changes are lost.
    pub changes: usize,
    /// How many instances are to do again: ticked off when they had come, and moved to a time that has not.
    pub ticks: usize,
}

impl Following {
    /// Writes it into the series, or into a patch to it.
    pub(crate) fn write(self, to: &mut Object) {
        to.extend(self.rule.map(|rule| ("recurrenceRule".to_owned(), rule)));
        to.extend(self.overrides.map(|overrides| ("recurrenceOverrides".to_owned(), overrides)));
    }
}

/// What becomes of a series and of what its single instances have of their own once `before` became `after`. As the web app
/// decides it (`web/app/src/calendar/following.ts`): the server leaves both where they are.
///
/// A rule that names no day but the start's goes along with the start, and each single change with its instance. One that
/// names several days, or a position among them, stays: its instances keep their days and take the new time of day. What
/// then belongs to no instance is lost – kept, it would be one more date. A series that repeats otherwise, or not at all,
/// has other instances.
pub(crate) fn following(before: &Object, after: &Object, now: Timestamp) -> Following {
    let none = Object::new();
    let overrides = before.get("recurrenceOverrides").and_then(Value::as_object).unwrap_or(&none);
    let lost = || Following {
        overrides: (!overrides.is_empty()).then_some(Value::Null),
        changes: overrides.len(),
        ..Following::default()
    };
    let text = |object: &Object, name: &str| object.get(name).and_then(Value::as_str).map(str::to_owned);
    // What repeats, repeats from its start; a task may have only a due time.
    let first = |object: &Object| text(object, "start").or_else(|| text(object, "due"));
    if frequency(before) != frequency(after) || first(after).is_none() {
        return lost();
    }
    let parsed = |object: &Object| time::parse_local(&first(object)?);
    let (Some(from), Some(to)) = (parsed(before), parsed(after)) else { return Following::default() };
    let zone = |object: &Object| text(object, "timeZone").and_then(|name| kernoid_pim::tz::iana(&name));
    // Another program may move the series to the zone where one is: its instances' own times stay the moments they were.
    let zones = zone(before).zip(zone(after)).filter(|(was, is)| was != is);
    let rule = |object: &Object| object.get("recurrenceRule").and_then(Value::as_object).cloned();
    let (old, new) = (rule(before), rule(after));
    if from == to && zones.is_none() && old == new {
        return Following::default();
    }
    let along = old.as_ref().is_none_or(|rule| goes_along(rule, from.date(), to.date()));
    // A rule somebody just wrote says itself which day it means, and when it ends.
    let moved = old.as_ref().filter(|_| old == new).map(|rule| {
        let mut moved = if along { with_day(rule, from.date(), to.date()) } else { rule.clone() };
        if let Some(until) = new_until(rule, &moved, along, from, to) {
            moved.insert("until".into(), json!(time::format_local(until)));
        }
        moved
    });
    let moved = moved.filter(|rule| Some(rule) != old.as_ref());
    let new = moved.clone().or(new);
    let rule = moved.map(Value::Object);
    if overrides.is_empty() {
        return Following { rule, ..Following::default() };
    }

    let by_month = old
        .as_ref()
        .is_some_and(|rule| matches!(frequency_of(rule), Some("monthly" | "yearly")) && list(rule, "byDay").is_empty());
    let months = |day: Date| i32::from(day.year()) * 12 + i32::from(day.month()) - 1;
    // Where an instance of the rule goes, and where a date that was added goes.
    let instance = |at: DateTime| -> Option<DateTime> {
        let day = if !along {
            at.date()
        } else if by_month {
            let month = months(at.date()) + months(to.date()) - months(from.date());
            Date::new(i16::try_from(month.div_euclid(12)).ok()?, i8::try_from(month.rem_euclid(12) + 1).ok()?, to.day())
                .ok()?
        } else {
            at.date().checked_add(from.date().until(to.date()).ok()?).ok()?
        };
        Some(day.to_datetime(to.time()))
    };
    let added = |at: DateTime| -> Option<DateTime> {
        if along {
            at.checked_add(from.duration_until(to)).ok()
        } else {
            let by = from.time().duration_until(to.time());
            Some(at.date().to_datetime(at.time().wrapping_add(by)))
        }
    };
    let keys: Vec<DateTime> = overrides.keys().filter_map(|key| time::parse_local(key)).collect();
    let last = |of: &dyn Fn(DateTime) -> Option<DateTime>| keys.iter().filter_map(|at| of(*at)).max();
    let is = occurrences(old.as_ref(), from, last(&|at| Some(at)));
    let will = occurrences(new.as_ref(), to, last(&instance));
    let (Some(is), Some(will)) = (is, will) else { return Following { rule, ..lost() } };

    let name = if before.contains_key("start") { "start" } else { "due" };
    let moment = |object: &Object, at: DateTime| time::to_timestamp(&zone(object).unwrap_or_else(TimeZone::system), at);
    let mut found = Following { rule, ..Following::default() };
    let mut out = Object::new();
    // The rule's instances first: a date that was added does not take the place of one.
    for own in [true, false] {
        for (key, patch) in overrides {
            let Some(at) = time::parse_local(key) else {
                out.insert(key.clone(), patch.clone());
                continue;
            };
            if is.contains(&at) != own {
                continue;
            }
            let there = if own { instance(at).filter(|there| will.contains(there)) } else { added(at) };
            let Some(there) = there.filter(|there| !out.contains_key(&time::format_local(*there))) else {
                // A removed one whose instance is gone is as gone as before.
                found.changes += usize::from(patch.get("excluded") != Some(&Value::Bool(true)));
                continue;
            };
            let new_key = time::format_local(there);
            let mut patch = patch.clone();
            let own_time = patch.get(name).is_some_and(|own| own != key);
            let own_zone = patch.get("timeZone").is_some();
            for name in ["start", "due"] {
                let Some(own) = patch.get_mut(name) else { continue };
                if name == "start" && own == key {
                    *own = json!(new_key);
                } else if let (Some((was, is)), false) = (&zones, own_zone)
                    && let Some(there) = own.as_str().and_then(time::parse_local)
                {
                    *own = json!(time::format_local(is.to_datetime(time::to_timestamp(was, there))));
                }
            }
            // Done is what had come, not what comes again.
            if !own_time
                && moment(before, at) <= now
                && moment(after, there) > now
                && let Some(patch) = patch.as_object_mut()
            {
                let all = patch.len();
                patch.retain(|path, _| !is_progress(path));
                let ticked = patch.len() < all;
                found.ticks += usize::from(ticked);
                if ticked && patch.is_empty() && own {
                    continue;
                }
            }
            out.insert(new_key, patch);
        }
    }
    if out != *overrides {
        found.overrides = Some(if out.is_empty() { Value::Null } else { Value::Object(out) });
    }
    found
}

/// Whether a property of an override says how far the instance is – its own, or a participant's.
fn is_progress(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some("progress" | "progressUpdated" | "percentComplete"))
}

/// What a rule lists, none as nothing.
fn list<'a>(rule: &'a Object, name: &str) -> &'a [Value] {
    rule.get(name).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

/// A number, which some properties say as text (`byMonth`: `"5L"` is a month of another calendar).
fn number(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

/// Whether a rule goes along with the start to another day: it names none but the start's.
fn goes_along(rule: &Object, from: Date, to: Date) -> bool {
    let (days, month_days, months) = (list(rule, "byDay"), list(rule, "byMonthDay"), list(rule, "byMonth"));
    let named = match (days, month_days) {
        ([], []) => true,
        ([day], []) => {
            day.get("nthOfPeriod").is_none_or(Value::is_null)
                && day.get("day").and_then(Value::as_str).and_then(parse_weekday) == Some(from.weekday())
        }
        ([], [day]) => number(day) == Some(from.day().into()),
        _ => false,
    };
    let frequency = frequency_of(rule);
    let month = match frequency {
        Some("monthly" | "yearly") if !months.is_empty() && from.month() != to.month() => {
            frequency == Some("yearly") && months.len() == 1 && number(&months[0]) == Some(from.month().into())
        }
        _ => true,
    };
    named && month && list(rule, "bySetPosition").is_empty()
}

/// A rule that goes along, for a start on another day.
fn with_day(rule: &Object, from: Date, to: Date) -> Object {
    let yearly = frequency_of(rule) == Some("yearly");
    let mut rule = rule.clone();
    let mut set = |name: &str, change: &dyn Fn(&mut Value)| {
        if let Some([one]) = rule.get_mut(name).and_then(Value::as_array_mut).map(Vec::as_mut_slice) {
            change(one);
        }
    };
    if from.weekday() != to.weekday() {
        set("byDay", &|day| day["day"] = json!(weekday_code(to.weekday()).to_lowercase()));
    }
    set("byMonthDay", &|day| *day = json!(to.day()));
    if yearly && from.month() != to.month() {
        let named = to.month();
        set("byMonth", &|month| *month = if month.is_string() { json!(named.to_string()) } else { json!(named) });
    }
    rule
}

/// So many days a rule that stays is followed for its last instance.
const FOLLOWED: i32 = 20_000;

/// When a series ends once its start is at `to`. A rule that goes along keeps as many instances as it had – where not
/// every month has the day, the last one stays in its month –; of one that stays, the last instance stays the last.
/// `new` is the rule with its new day.
fn new_until(old: &Object, new: &Object, along: bool, from: DateTime, to: DateTime) -> Option<DateTime> {
    let until = time::parse_local(old.get("until")?.as_str()?)?;
    if from == to {
        return None;
    }
    let any = |names: &[&str]| names.iter().any(|name| !list(old, name).is_empty());
    let frequency = frequency_of(old)?;
    if !matches!(frequency, "daily" | "weekly" | "monthly" | "yearly") {
        return if along { until.checked_add(from.duration_until(to)).ok() } else { None };
    }
    let stays = !along || any(&["byWeekNo", "byYearDay"]);
    let by = if stays { jiff::Span::new() } else { from.date().until(to.date()).ok()? };
    let shifted = until.checked_add(by).ok()?;
    if any(&["byHour", "byMinute", "bySecond"]) {
        return Some(shifted);
    }
    // The last day an instance at that time of day may be on.
    let last_day = |until: DateTime, start: DateTime| {
        if until.time() < start.time() { until.date().yesterday().ok() } else { Some(until.date()) }
    };
    let last = last_day(until, from)?;
    if !stays && frequency != "daily" && frequency != "weekly" && !any(&["byDay"]) {
        let month = last_month(old, from, last)? + month_of(to.date()) - month_of(from.date());
        let shifted = in_month(month_of(until.date()) + month_of(to.date()) - month_of(from.date()), until.day())?;
        let (shifted, end) = (shifted.to_datetime(until.time()), in_month(month, to.day())?.to_datetime(to.time()));
        let told = |until: DateTime| last_month(new, to, last_day(until, to)?);
        // Until its last instance, it stays so.
        let exact = (until.day(), until.time()) == (from.day(), from.time());
        return Some(if !exact && told(shifted) == told(end) { shifted } else { end });
    }
    if stays && from.date() != to.date() && (last - from.date()).get_days() <= FOLLOWED {
        // From another day on, a rule for every other week may mean the other weeks.
        let mut rule = old.clone();
        rule.remove("until");
        let newest = |start: DateTime, until: DateTime| {
            occurrences(Some(&rule), start, Some(until.max(start))).and_then(|all| all.into_iter().max())
        };
        if let Some(was) = newest(from, until) {
            let end = was.date().to_datetime(to.time()).max(to);
            return Some(if newest(to, until) == newest(to, end) { until } else { end });
        }
    }
    let end = last.checked_add(by).ok()?;
    Some(if last_day(shifted, to) == Some(end) { shifted } else { end.to_datetime(to.time()) })
}

/// Months counted through the years.
fn month_of(day: Date) -> i32 {
    i32::from(day.year()) * 12 + i32::from(day.month()) - 1
}

/// The first of a month.
fn month_begins(month: i32) -> Option<Date> {
    Date::new(i16::try_from(month.div_euclid(12)).ok()?, i8::try_from(month.rem_euclid(12) + 1).ok()?, 1).ok()
}

/// A day of a month, or its last one if it has fewer.
fn in_month(month: i32, day: i8) -> Option<Date> {
    let first = month_begins(month)?;
    Date::new(first.year(), first.month(), day.min(first.days_in_month())).ok()
}

/// The month of the last instance up to a day, of a rule for the start's day every so many months or years.
fn last_month(rule: &Object, start: DateTime, last: Date) -> Option<i32> {
    let (begin, day) = (month_of(start.date()), start.day());
    let interval =
        rule.get("interval").and_then(Value::as_i64).and_then(|one| i32::try_from(one).ok()).unwrap_or(1).max(1);
    let yearly = frequency_of(rule) == Some("yearly");
    let months = list(rule, "byMonth");
    let gives = |month: i32| {
        let named = i64::from(month.rem_euclid(12) + 1);
        let turn = if yearly { month.div_euclid(12) - begin.div_euclid(12) } else { month - begin };
        let meant = if months.is_empty() {
            // Every year on "the 6th" is every month.
            !yearly || !list(rule, "byMonthDay").is_empty() || month.rem_euclid(12) == begin.rem_euclid(12)
        } else {
            months.iter().any(|one| number(one) == Some(named))
        };
        turn % interval == 0 && meant && month_begins(month).is_some_and(|first| first.days_in_month() >= day)
    };
    let mut month = month_of(last) - i32::from(last.day() < day);
    while month > begin && !gives(month) {
        month -= 1;
    }
    Some(month.max(begin))
}

/// The instances a rule gives from `start` to `last`; without one the start alone. None of a rule the web app does not
/// follow: both decide the same.
fn occurrences(rule: Option<&Object>, start: DateTime, last: Option<DateTime>) -> Option<HashSet<DateTime>> {
    let Some(rule) = rule else { return Some([start].into()) };
    let known = |(name, value): (&String, &Value)| match name.as_str() {
        "@type" | "frequency" | "interval" | "count" | "until" | "byDay" | "byMonthDay" | "byMonth" => true,
        "bySetPosition" | "firstDayOfWeek" => true,
        "skip" => value == "omit",
        "rscale" => value.as_str().is_some_and(|scale| scale.eq_ignore_ascii_case("gregorian")),
        _ => false,
    };
    if !matches!(frequency_of(rule), Some("daily" | "weekly" | "monthly" | "yearly"))
        || !rule.iter().all(|one| one.1.is_null() || known(one))
    {
        return None;
    }
    // Read as in an event without a time zone, where `until` is a local time too.
    let mut rule = rule.clone();
    rule.retain(|_, value| !value.is_null());
    let event = json!({ "@type": "Event", "uid": "r", "updated": "2026-01-01T00:00:00Z",
                        "start": time::format_local(start), "recurrenceRule": rule });
    let calendar = jscalendar::to_icalendar(&[event.as_object()?.clone()], "-//kernoid//EN").ok()?;
    let event = calendar.components.iter().find(|component| component.name == "VEVENT")?;
    let rule: Rule = event.properties.iter().find(|property| property.name == "RRULE")?.value.parse().ok()?;
    let until = match &rule.until {
        Some(Time::Floating(until)) => Some(*until),
        Some(_) => return None,
        None => None,
    };
    let last = last.unwrap_or(start);
    Some(rule.into_occurrences(start, false, until).take_while(|at| *at <= last).collect())
}

fn frequency_of(rule: &Object) -> Option<&str> {
    rule.get("frequency")?.as_str()
}

/// How often a series repeats, as the forms tell it.
pub(crate) fn frequency(object: &Object) -> Option<&str> {
    frequency_of(object.get("recurrenceRule")?.as_object()?)
}

/// The series as its instance at `key`: the override applied, the recurrence gone. None if it is left out.
pub(crate) fn instance(series: &Object, key: &str) -> Option<Object> {
    let patch = jscalendar::override_at(series, key);
    if patch.is_some_and(|patch| patch.get("excluded") == Some(&Value::Bool(true))) {
        return None;
    }
    let id = series.get("id").and_then(Value::as_str).unwrap_or_default();
    let mut series = series.clone();
    if series.get("@type").and_then(Value::as_str) == Some("Task") {
        // What the series says of itself does not count for its instances.
        series.remove("progress");
    }
    Some(jscalendar::instance_at(&series, id, key))
}

/// An event or a task between two moments – what repeats by its instances –, by start; times without a zone are read in
/// `zone`. Events have `utcStart` and `utcEnd`. None if it cannot be understood.
pub(crate) fn between(object: &Object, after: Timestamp, before: Timestamp, zone: &TimeZone) -> Option<Vec<Object>> {
    let mut whole = object.clone();
    whole.entry("updated").or_insert_with(|| json!(time::format_utc(Timestamp::UNIX_EPOCH)));
    let calendar = jscalendar::to_icalendar(&[whole], "-//kernoid//EN").ok()?;
    let expansion = expand::expand(&calendar, zone, Some((after, before)), MOST);
    let keys = jscalendar::recurrence_keys(&calendar, &expansion.instances);
    let task = object.get("@type").and_then(Value::as_str) == Some("Task");
    let repeats = object.contains_key("recurrenceRule") || object.contains_key("recurrenceOverrides");
    let mut found = Vec::new();
    for (at, key) in expansion.instances.iter().zip(keys) {
        let one = match &key {
            Some(key) if repeats => instance(object, key),
            _ => Some(object.clone()),
        };
        let Some(mut one) = one else { continue };
        if !task {
            one.insert("utcStart".into(), json!(time::format_utc(at.start)));
            one.insert("utcEnd".into(), json!(time::format_utc(at.end.max(at.start))));
        }
        found.push((at.start, one));
    }
    found.sort_by_key(|(start, _)| *start);
    Some(found.into_iter().map(|(_, object)| object).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: Value) -> Object {
        let Value::Object(object) = value else { panic!() };
        object
    }

    /// The web app reads the same file (`web/app/test/series.test.ts`).
    #[test]
    fn the_web_app_finds_the_same() {
        let known: Value = serde_json::from_str(include_str!("../tests/data/events-and-their-instances.json")).unwrap();
        let at = |value: &Value| value.as_str().unwrap().parse::<Timestamp>().unwrap();
        for zone in ["Europe/Berlin", "UTC", "America/Los_Angeles", "Pacific/Auckland"] {
            let zone = TimeZone::get(zone).unwrap();
            for event in known["events"].as_array().unwrap() {
                let entry = object("e", read(event["entry"].clone()));
                let found = between(&entry, at(&known["after"]), at(&known["before"]), &zone).unwrap();
                let expected = event["instances"].as_array().unwrap();
                assert_eq!(found.len(), expected.len(), "{}", event["about"]);
                for (one, expected) in found.iter().zip(expected) {
                    for key in ["recurrenceId", "title", "start", "utcStart"] {
                        if let Some(value) = expected.get(key) {
                            assert_eq!(one.get(key), Some(value), "{}: {key}", event["about"]);
                        }
                    }
                    if let Some(place) = expected.get("place") {
                        let locations = one["locations"].as_object().unwrap();
                        assert_eq!(&locations.values().next().unwrap()["name"], place);
                    }
                }
            }
        }
    }

    /// The web app reads the same file.
    #[test]
    fn single_changes_go_along_as_in_the_web_app() {
        let at = |value: &Value| value.as_str().unwrap().parse::<Timestamp>().unwrap();
        let known: Value = serde_json::from_str(include_str!("../tests/data/events-and-their-instances.json")).unwrap();
        for case in known["changes"].as_array().unwrap() {
            let before = read(case["entry"].clone());
            let mut after = before.clone();
            after.extend(read(case["change"].clone()));
            after.retain(|_, value| !value.is_null());
            let now = case.get("now").map_or(Timestamp::UNIX_EPOCH, at);
            let found = following(&before, &after, now);
            let count = |name: &str| case.get(name).and_then(Value::as_u64).unwrap_or_default() as usize;
            assert_eq!((found.changes, found.ticks), (count("lost"), count("ticks")), "{}", case["about"]);
            found.write(&mut after);
            let told = |name: &str| after.get(name).cloned().unwrap_or_default();
            assert_eq!(told("recurrenceOverrides"), case["overrides"], "{}", case["about"]);
            if let Some(rule) = case.get("rule") {
                assert_eq!(told("recurrenceRule"), *rule, "{}", case["about"]);
            }
        }
    }

    #[test]
    fn single_changes_stay_the_moments_they_were_in_another_zone() {
        let before = read(json!({
            "start": "2026-10-19T12:00:00", "timeZone": "Europe/Berlin", "recurrenceRule": { "frequency": "weekly" },
            "recurrenceOverrides": {
                "2026-10-26T12:00:00": { "start": "2026-10-26T15:00:00" }, "2026-11-02T12:00:00": { "excluded": true },
                "2026-11-09T12:00:00": { "start": "2026-11-09T08:00:00", "timeZone": "Asia/Tokyo" },
            },
        }));
        let mut after = before.clone();
        after.extend(read(json!({ "start": "2026-10-19T06:00:00", "timeZone": "America/New_York" })));
        // On 26 October summer time is over in Berlin, not in New York.
        let expected = json!({
            "2026-10-26T06:00:00": { "start": "2026-10-26T10:00:00" }, "2026-11-02T06:00:00": { "excluded": true },
            "2026-11-09T06:00:00": { "start": "2026-11-09T08:00:00", "timeZone": "Asia/Tokyo" },
        });
        let now = Timestamp::UNIX_EPOCH;
        let found = following(&before, &after, now);
        assert_eq!((found.overrides, found.changes), (Some(expected), 0));
        // Without single changes there is nothing to say, and what nobody can read stays.
        assert_eq!(following(&read(json!({ "start": "2026-10-19T12:00:00" })), &after, now), Following::default());
        let odd = read(json!({ "start": "2026-10-19T12:00:00", "recurrenceOverrides": { "soon": { "title": "x" } } }));
        let later = read(json!({ "start": "2026-10-20T12:00:00" }));
        assert_eq!(following(&odd, &later, now), Following::default());
    }

    #[test]
    fn what_repeats_is_told_by_its_instances() {
        let series = object(
            "s",
            read(json!({
                "@type": "Task", "title": "Water", "start": "2026-11-02T18:00:00", "due": "2026-11-02T19:00:00",
                "timeZone": "Europe/Berlin", "description": null,
                "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "weekly" },
                "recurrenceOverrides": { "2026-11-09T18:00:00": { "title": "Twice", "description": null },
                                         "2026-11-16T18:00:00": { "excluded": true } },
            })),
        );
        let (after, before) = ("2026-11-01T00:00:00Z".parse().unwrap(), "2026-11-24T00:00:00Z".parse().unwrap());
        let found = between(&series, after, before, &TimeZone::UTC).unwrap();
        let told: Vec<_> =
            found.iter().map(|one| (one["id"].as_str().unwrap(), one["title"].as_str().unwrap())).collect();
        assert_eq!(
            told,
            [("s_20261102T180000", "Water"), ("s_20261109T180000", "Twice"), ("s_20261123T180000", "Water")]
        );
        assert_eq!((&found[1]["due"], &found[1]["baseTaskId"]), (&json!("2026-11-09T19:00:00"), &json!("s")));
        assert!(!found[1].contains_key("recurrenceRule") && !found[1].contains_key("description"));
        assert!(instance(&series, "2026-11-16T18:00:00").is_none());
        // As the web app tells it: a series begun is not an instance begun.
        let mut begun = series.clone();
        begun.insert("progress".into(), json!("in-process"));
        assert!(!instance(&begun, "2026-11-23T18:00:00").unwrap().contains_key("progress"));
        assert_eq!(parts("s_20261109T180000"), ("s", Some("2026-11-09T18:00:00".into())));
        assert_eq!(parts("s"), ("s", None));
    }

    #[test]
    fn an_event_the_web_app_wrote_is_told() {
        // As `web/app/src/calendar/model.ts` writes it: no uid, what is not there as null.
        let event = object(
            "e",
            read(json!({
                "@type": "Event", "title": "Lunch", "start": "2026-11-02T12:00:00", "duration": "PT1H",
                "showWithoutTime": false, "timeZone": "Europe/Berlin", "description": null, "locations": null,
                "virtualLocations": null, "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily" },
            })),
        );
        let (after, before) = ("2026-11-03T00:00:00Z".parse().unwrap(), "2026-11-05T00:00:00Z".parse().unwrap());
        let found = between(&event, after, before, &TimeZone::UTC).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["utcStart"], "2026-11-03T11:00:00Z");
        assert_eq!(found[0]["utcEnd"], "2026-11-03T12:00:00Z");
    }
}
