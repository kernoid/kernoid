// SPDX-License-Identifier: MIT
//! When the alerts of a Task are due (KPR 0004, 15; draft-ietf-jmap-tasks, 5): its own or the default ones of its list,
//! per instance of a task that repeats, without those acknowledged and those of instances that are done. Whoever sets
//! alerts off – a server, or an app without a connection – looks from the last time it looked until now ([`look`]),
//! and again at [`Look::next`].

use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use serde_json::{Map, Value};

use crate::{
    expand,
    ical::Component,
    jmap, jscalendar, task,
    time::{Duration, format_local, parse_local, parse_utc, to_timestamp},
    tz,
};

type Object = Map<String, Value>;

/// How far ahead instances are looked for, step by step; after the last, one looks again.
const AHEAD: [i64; 3] = [2, 60, 500];
/// The most instances looked at in one step.
const MAX_INSTANCES: usize = 5000;
/// How far from its instance an alert of a series may be, in seconds: a year and a day.
const MAX_REACH: i64 = 366 * 86_400;
/// How long to wait at least when instances are too many to see the next alert among them.
const PAUSE: SignedDuration = SignedDuration::from_mins(15);

/// The default alerts of the list a task is in (the draft, 5.1), for tasks with `useDefaultAlerts`.
#[derive(Debug, Clone, Default)]
pub struct Defaults {
    pub with_time: Object,
    pub without_time: Object,
}

/// An alert that is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub at: Timestamp,
    /// Its id in `alerts` of the task, or in the default alerts of the list.
    pub alert: String,
    /// The instance it is for, of a task that repeats.
    pub recurrence_id: Option<String>,
    /// The action is `email`, not `display`.
    pub email: bool,
    /// When the task, or the instance, begins or is due, whichever the alert is relative to; else what there is.
    pub of: Option<Timestamp>,
}

/// What [`look`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Look {
    /// The alerts due, by time. Of an alert due for several instances of a series, the last one alone.
    pub due: Vec<Due>,
    /// When to look again: at the next alert, or before it if that is far off. None: there is nothing to come.
    pub next: Option<Timestamp>,
}

/// An alert as it counts for a task.
struct Alert<'a> {
    id: &'a str,
    alert: &'a Object,
    acknowledged: Option<Timestamp>,
}

fn object<'a>(value: &'a Object, key: &str) -> Option<&'a Object> {
    value.get(key).and_then(Value::as_object)
}

fn acknowledged(alert: &Object) -> Option<Timestamp> {
    alert.get("acknowledged").and_then(Value::as_str).and_then(parse_utc)
}

fn uses_defaults(task: &Object) -> bool {
    task.get("useDefaultAlerts") == Some(&Value::Bool(true))
}

/// Whether an alert is another one put off (the draft, 5.3), one of `known`.
fn snoozes(alert: &Object, known: &Object) -> bool {
    object(alert, "relatedTo").is_some_and(|related| {
        related
            .iter()
            .any(|(id, relation)| known.contains_key(id) && task::kinds_of(relation).iter().any(|k| k == "snooze"))
    })
}

/// The alerts that count for a task or an instance of one (the draft, 5.1).
fn alerts_of<'a>(task: &'a Object, defaults: &'a Defaults) -> Vec<Alert<'a>> {
    let own = object(task, "alerts").into_iter().flatten().filter_map(|(id, alert)| Some((id, alert.as_object()?)));
    let alert = |(id, alert): (&'a String, &'a Object)| Alert { id, alert, acknowledged: acknowledged(alert) };
    if !uses_defaults(task) {
        return own.map(alert).collect();
    }
    let without_time = task.get("showWithoutTime") == Some(&Value::Bool(true));
    let defaults = if without_time { &defaults.without_time } else { &defaults.with_time };
    // Of the task's own only what was acknowledged and what was put off count.
    let known = object(task, "alerts");
    let given = defaults.iter().filter_map(|(id, value)| Some((id, value.as_object()?))).map(|(id, alert)| {
        let own = known.and_then(|known| object(known, id)).and_then(acknowledged);
        Alert { id, alert, acknowledged: own.max(acknowledged(alert)) }
    });
    given.chain(own.filter(|(id, alert)| !defaults.contains_key(*id) && snoozes(alert, defaults)).map(alert)).collect()
}

/// The zone a task's times are in.
fn zone_of(task: &Object, zone: &TimeZone) -> TimeZone {
    task.get("timeZone").and_then(Value::as_str).and_then(tz::iana).unwrap_or_else(|| zone.clone())
}

/// When an alert relative to the task is due, and what it is relative to; none if the task does not have that.
fn relative(trigger: &Object, task: &Object, zone: &TimeZone) -> Option<(Timestamp, Timestamp)> {
    let offset = trigger.get("offset").and_then(Value::as_str).and_then(Duration::parse)?;
    let end = trigger.get("relativeTo").and_then(Value::as_str) == Some("end");
    let civil = task.get(if end { "due" } else { "start" }).and_then(Value::as_str).and_then(parse_local)?;
    let zone = zone_of(task, zone);
    Some((offset.end_of(&zone, civil), to_timestamp(&zone, civil)))
}

fn absolute(trigger: &Object) -> Option<Timestamp> {
    trigger.get("when").and_then(Value::as_str).and_then(parse_utc)
}

fn is_done(task: &Object) -> bool {
    matches!(task::progress(task).as_str(), "completed" | "failed" | "cancelled")
}

/// What is found on the way: alerts due from `since` until `now`, and the first after.
struct Finder {
    since: Timestamp,
    now: Timestamp,
    look: Look,
}

impl Finder {
    /// To be looked at again at `at`, if nothing is due before.
    fn again(&mut self, at: Timestamp) {
        self.look.next = Some(self.look.next.map_or(at, |next| next.min(at)));
    }

    fn found(&mut self, alert: &Alert, at: Timestamp, of: Option<Timestamp>, recurrence_id: Option<&str>) {
        if at < self.since || alert.acknowledged.is_some_and(|acknowledged| at <= acknowledged) {
            return;
        }
        if at > self.now {
            return self.again(at);
        }
        let due = Due {
            at,
            alert: alert.id.to_owned(),
            recurrence_id: recurrence_id.map(str::to_owned),
            email: alert.alert.get("action").and_then(Value::as_str) == Some("email"),
            of,
        };
        match self.look.due.iter_mut().find(|known| known.alert == due.alert) {
            Some(known) if known.at <= due.at => *known = due,
            Some(_) => {}
            None => self.look.due.push(due),
        }
    }

    /// The alerts of a task that does not repeat, or of one instance. Of an instance, not those at a fixed time that it
    /// has from its `series`: they are the series'.
    fn task(&mut self, task: &Object, series: Option<&Object>, context: &Context, key: Option<&str>) {
        if is_done(task) {
            return;
        }
        let of_series = series.and_then(|series| object(series, "alerts"));
        for alert in alerts_of(task, context.defaults) {
            let Some(trigger) = object(alert.alert, "trigger") else { continue };
            if let Some((at, of)) = relative(trigger, task, context.zone) {
                self.found(&alert, at, Some(of), key);
            } else if let Some(at) = absolute(trigger)
                && of_series.and_then(|alerts| object(alerts, alert.id)) != Some(alert.alert)
            {
                self.found(&alert, at, when(task, context.zone), key);
            }
        }
    }
}

/// What the alerts of a task depend on besides it.
struct Context<'a> {
    defaults: &'a Defaults,
    zone: &'a TimeZone,
}

/// When a task is due, or else begins.
fn when(task: &Object, zone: &TimeZone) -> Option<Timestamp> {
    let (start, due) = task::instants(task, zone);
    Timestamp::from_second(due.or(start)?).ok()
}

/// The alerts of a stored task – one object of `calendar`, as [`jscalendar::from_icalendar`] reads it – due from `since`
/// until `now`, both included, and when to look again. Times without a zone are in `zone`.
pub fn look(calendar: &Component, defaults: &Defaults, zone: &TimeZone, since: Timestamp, now: Timestamp) -> Look {
    let mut finder = Finder { since, now, look: Look::default() };
    let tasks: Vec<Object> = jscalendar::from_icalendar(calendar)
        .into_iter()
        .filter(|object| object.get("@type").is_some_and(|kind| kind == "Task"))
        .collect();
    let context = Context { defaults, zone };
    let repeats = |task: &Object| task.contains_key("recurrenceRule") || task.contains_key("recurrenceOverrides");
    match tasks.as_slice() {
        [task] if repeats(task) => series(&mut finder, calendar, task, &context),
        tasks => {
            for task in tasks {
                let key = task.get("recurrenceId").and_then(Value::as_str);
                finder.task(task, None, &context, key);
            }
        }
    }
    finder.look.due.sort_by(|one, other| (one.at, &one.alert).cmp(&(other.at, &other.alert)));
    finder.look
}

/// How long before and after its start an instance may have an alert: over all alerts of the series.
fn reach(series: &Object, patches: &[(&String, &Object)], defaults: &Defaults) -> Option<SignedDuration> {
    let mut found = false;
    let mut seconds = 0;
    let mut add = |alerts: &Object| {
        for alert in alerts.values().filter_map(Value::as_object) {
            let Some(trigger) = object(alert, "trigger") else { continue };
            found = true;
            if let Some(offset) = trigger.get("offset").and_then(Value::as_str).and_then(Duration::parse) {
                // A day of the calendar has up to 25 hours.
                let length = offset.days.saturating_abs().saturating_mul(90_000);
                seconds = seconds.max(length.saturating_add(offset.seconds.saturating_abs()));
            }
        }
    };
    let whole = |object: &Object| object.contains_key("alerts") || object.contains_key("useDefaultAlerts");
    for one in std::iter::once(series).chain(patches.iter().map(|(_, patch)| *patch)) {
        if let Some(alerts) = object(one, "alerts") {
            add(alerts);
        }
        if uses_defaults(one) {
            add(&defaults.with_time);
            add(&defaults.without_time);
        }
        // `alerts/<id>` and `alerts/<id>/…`: the alert as patched is read from the instance itself.
        if !whole(one) && one.keys().any(|key| key.starts_with("alerts/")) {
            let mut patched = series.clone();
            if jmap::patch(&mut patched, one).is_ok()
                && let Some(alerts) = object(&patched, "alerts")
            {
                add(alerts);
            }
        }
    }
    found.then(|| SignedDuration::from_secs(seconds.min(MAX_REACH)))
}

fn series(finder: &mut Finder, calendar: &Component, task: &Object, context: &Context) {
    let Context { defaults, zone } = *context;
    let patches: Vec<(&String, &Object)> = object(task, "recurrenceOverrides")
        .into_iter()
        .flatten()
        .filter_map(|(key, patch)| Some((key, patch.as_object()?)))
        .collect();
    let Some(reach) = reach(task, &patches, defaults) else { return };
    let mut plain = task.clone();
    plain.retain(|property, _| !property.starts_with("recurrence") && property != "excludedRecurrenceRules");
    let instance = |key: &str| {
        let mut object = plain.clone();
        task::move_to(&mut object, key);
        let patch = patches.iter().find(|(of, _)| *of == key).map(|(_, patch)| *patch);
        patch.is_none_or(|patch| jmap::patch(&mut object, patch).is_ok()).then_some(object)
    };
    // An alert relative to the due date is as much later as the task takes.
    let takes = |task: &Object| match task::instants(task, zone) {
        (Some(start), Some(due)) => (due - start).max(0),
        _ => 0,
    };
    let moved = patches.iter().filter(|(_, patch)| patch.contains_key("due")).filter_map(|(key, _)| instance(key));
    let takes = moved.map(|task| takes(&task)).fold(takes(&plain), i64::max);
    let from = earlier(finder.since, reach + SignedDuration::from_secs(takes) + SignedDuration::from_hours(1));

    // An alert at a fixed time, such as one put off, is for the series: of the last instance begun until then.
    let first = first_key(&plain);
    for alert in alerts_of(&plain, defaults) {
        let Some(at) = object(alert.alert, "trigger").and_then(absolute) else { continue };
        if at < finder.since {
            continue;
        }
        let key = last_until(calendar, zone, at).unwrap_or_else(|| first.clone());
        if let Some(shown) = instance(&key).filter(|instance| !is_done(instance)) {
            finder.found(&alert, at, when(&shown, zone), Some(&key));
        }
    }

    let fixed = finder.look.clone();
    let mut horizon = finder.now;
    for days in AHEAD {
        finder.look = fixed.clone();
        horizon = later(finder.now, SignedDuration::from_hours(24 * days));
        let found = expand::expand(calendar, zone, Some((from, later(horizon, reach))), MAX_INSTANCES);
        for key in jscalendar::recurrence_keys(calendar, &found.instances) {
            let key = key.unwrap_or_else(|| first.clone());
            if let Some(shown) = instance(&key) {
                finder.task(&shown, Some(&plain), context, Some(&key));
            }
        }
        if !found.complete {
            // An alert of what was not seen may come before the next one that was.
            let seen = found.instances.last().map_or(finder.now, |last| earlier(last.start, reach));
            finder.again(seen.max(later(finder.now, PAUSE)));
            return;
        }
        // Nothing not seen is due before the horizon.
        if finder.look.next.is_some_and(|next| next <= horizon) {
            return;
        }
    }
    let far = later(horizon, SignedDuration::from_hours(24 * 3660));
    let beyond = expand::expand(calendar, zone, Some((horizon, far)), 1);
    if !beyond.instances.is_empty() || !beyond.complete {
        finder.again(horizon);
    }
}

fn earlier(time: Timestamp, by: SignedDuration) -> Timestamp {
    time.checked_sub(by).unwrap_or(Timestamp::MIN)
}

fn later(time: Timestamp, by: SignedDuration) -> Timestamp {
    time.checked_add(by).unwrap_or(Timestamp::MAX)
}

fn first_key(series: &Object) -> String {
    let start = series.get("start").or_else(|| series.get("due")).and_then(Value::as_str);
    start.and_then(parse_local).map(format_local).unwrap_or_default()
}

/// The recurrence id of the last instance that begins until `at`.
fn last_until(calendar: &Component, zone: &TimeZone, at: Timestamp) -> Option<String> {
    for days in [2, 40, 800] {
        let range = (earlier(at, SignedDuration::from_hours(24 * days)), later(at, SignedDuration::from_secs(1)));
        let found = expand::expand(calendar, zone, Some(range), MAX_INSTANCES);
        if let Some(index) = found.instances.iter().rposition(|instance| instance.start <= at) {
            return jscalendar::recurrence_keys(calendar, &found.instances)[index].clone();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    /// The task as it is stored: what is said in JSON goes through iCalendar.
    fn stored(task: Value) -> Component {
        let mut object = json!({ "@type": "Task", "uid": "u", "title": "Paint", "timeZone": "Europe/Berlin" });
        object.as_object_mut().unwrap().extend(task.as_object().unwrap().clone());
        let calendar = jscalendar::to_icalendar(&[object.as_object().unwrap().clone()], "-//test//EN").unwrap();
        crate::ical::parse(&calendar.to_string()).unwrap()
    }

    fn due(look: &Look) -> Vec<(String, &str, Option<&str>)> {
        look.due.iter().map(|due| (due.at.to_string(), due.alert.as_str(), due.recurrence_id.as_deref())).collect()
    }

    fn see(task: Value, since: &str, now: &str) -> Look {
        look(&stored(task), &Defaults::default(), &TimeZone::UTC, at(since), at(now))
    }

    fn offset(offset: &str, to: &str) -> Value {
        json!({ "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": offset, "relativeTo": to } })
    }

    #[test]
    fn an_alert_is_due_once_and_the_next_is_known() {
        let task = json!({ "start": "2026-10-05T09:00:00", "due": "2026-10-07T09:00:00",
            "alerts": { "a": offset("-PT1H", "start"), "b": offset("-P1D", "end") } });
        // Berlin is two hours ahead of UTC.
        let before = see(task.clone(), "2026-10-05T05:00:00Z", "2026-10-05T05:59:59Z");
        assert_eq!((due(&before), before.next), (vec![], Some(at("2026-10-05T06:00:00Z"))));
        let then = see(task.clone(), "2026-10-05T06:00:00Z", "2026-10-05T06:00:00Z");
        assert_eq!(due(&then), [("2026-10-05T06:00:00Z".to_owned(), "a", None)]);
        assert_eq!((then.next, then.due[0].of), (Some(at("2026-10-06T07:00:00Z")), Some(at("2026-10-05T07:00:00Z"))));
        assert_eq!(see(task.clone(), "2026-10-06T07:00:01Z", "2026-10-08T07:00:00Z"), Look::default());
        // Done, or dismissed on another device before it came.
        let mut done = task.clone();
        done["progress"] = json!("completed");
        assert_eq!(see(done, "2026-10-05T05:00:00Z", "2026-10-05T06:00:00Z"), Look::default());
        let mut dismissed = task;
        dismissed["alerts"]["a"]["acknowledged"] = json!("2026-10-05T06:00:00Z");
        assert_eq!(due(&see(dismissed, "2026-10-05T05:00:00Z", "2026-10-05T06:00:00Z")), []);
    }

    #[test]
    fn default_alerts_replace_the_tasks_own_but_for_what_was_dismissed_or_put_off() {
        let with_time = json!({ "d": offset("-PT1H", "end"), "s": offset("PT0S", "start") });
        let defaults = Defaults { with_time: with_time.as_object().unwrap().clone(), without_time: Object::new() };
        let task = json!({ "due": "2026-10-05T09:00:00", "timeZone": null, "useDefaultAlerts": true,
            "alerts": {
                "d": { "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": "-PT1H", "relativeTo": "end" },
                    "acknowledged": "2026-10-05T07:00:30Z" },
                "later": { "@type": "Alert", "trigger": { "@type": "AbsoluteTrigger", "when": "2026-10-05T07:10:00Z" },
                    "relatedTo": { "d": { "@type": "Relation", "relation": { "snooze": true } } } },
                "own": offset("-PT1H", "end"),
            } });
        let zone = tz::iana("Europe/Berlin").unwrap();
        let (since, now) = (at("2026-10-05T05:00:00Z"), at("2026-10-05T08:00:00Z"));
        // Floating, in the zone of the list; `s` is relative to a start the task does not have.
        let found = look(&stored(task.clone()), &defaults, &zone, since, at("2026-10-05T07:00:00Z"));
        assert_eq!((due(&found), found.next), (vec![], Some(at("2026-10-05T07:10:00Z"))));
        assert_eq!(
            due(&look(&stored(task.clone()), &defaults, &zone, since, now)),
            [("2026-10-05T07:10:00Z".to_owned(), "later", None)]
        );
        let mut fresh = task.clone();
        fresh["alerts"] = json!({ "own": offset("-PT2H", "end") });
        assert_eq!(
            due(&look(&stored(fresh.clone()), &defaults, &zone, since, now)),
            [("2026-10-05T06:00:00Z".to_owned(), "d", None)]
        );
        fresh["showWithoutTime"] = json!(true);
        assert_eq!(look(&stored(fresh), &defaults, &zone, since, now), Look::default());
    }

    #[test]
    fn a_series_tells_which_instance_and_only_the_last_of_many_missed() {
        let task = json!({ "start": "2026-10-05T09:00:00", "due": "2026-10-05T10:00:00",
            "recurrenceRule": { "@type": "RecurrenceRule", "frequency": "daily" },
            "recurrenceOverrides": {
                "2026-10-07T09:00:00": { "progress": "completed" },
                "2026-10-08T09:00:00": { "alerts": { "a": offset("-PT2H", "end") } },
            },
            "alerts": { "a": offset("-PT15M", "end") } });
        let first = see(task.clone(), "2026-10-05T07:45:00Z", "2026-10-05T07:45:00Z");
        assert_eq!(due(&first), [("2026-10-05T07:45:00Z".to_owned(), "a", Some("2026-10-05T09:00:00"))]);
        assert_eq!(first.next, Some(at("2026-10-06T07:45:00Z")));
        // The third is done; the fourth has its own.
        let second = see(task.clone(), "2026-10-05T07:45:01Z", "2026-10-06T07:45:00Z");
        assert_eq!(due(&second), [("2026-10-06T07:45:00Z".to_owned(), "a", Some("2026-10-06T09:00:00"))]);
        assert_eq!(second.next, Some(at("2026-10-08T06:00:00Z")));
        let missed = see(task.clone(), "2026-10-05T00:00:00Z", "2026-10-11T00:00:00Z");
        assert_eq!(due(&missed), [("2026-10-10T07:45:00Z".to_owned(), "a", Some("2026-10-10T09:00:00"))]);
        // Put off once: of the last instance begun, not of each.
        let mut off = task;
        off["alerts"]["z"] = json!({ "@type": "Alert", "trigger": { "@type": "AbsoluteTrigger",
            "when": "2026-10-06T12:00:00Z" }, "relatedTo": { "a": { "@type": "Relation", "relation": { "snooze": true } } } });
        let found = see(off, "2026-10-06T08:00:00Z", "2026-10-08T06:00:00Z");
        assert_eq!(
            due(&found),
            [
                ("2026-10-06T12:00:00Z".to_owned(), "z", Some("2026-10-06T09:00:00")),
                ("2026-10-08T06:00:00Z".to_owned(), "a", Some("2026-10-08T09:00:00")),
            ]
        );
    }

    #[test]
    fn what_is_far_off_or_endless_is_looked_at_again() {
        let rule = |rule: Value| json!({ "start": "2026-10-05T09:00:00", "recurrenceRule": rule, "alerts": { "a": offset("PT0S", "start") } });
        let yearly = rule(json!({ "@type": "RecurrenceRule", "frequency": "yearly", "interval": 4 }));
        let found = see(yearly, "2026-10-05T07:00:01Z", "2026-10-05T08:00:00Z");
        assert_eq!((due(&found), found.next), (vec![], Some(at("2028-02-17T08:00:00Z"))));
        let over = rule(json!({ "@type": "RecurrenceRule", "frequency": "daily", "count": 2 }));
        assert_eq!(see(over, "2026-10-07T07:00:00Z", "2026-10-07T07:00:00Z"), Look::default());
        let secondly = rule(json!({ "@type": "RecurrenceRule", "frequency": "secondly" }));
        let found = see(secondly, "2026-10-05T09:00:00Z", "2026-10-05T09:01:00Z");
        assert_eq!(due(&found).len(), 1, "the last alone");
        assert!(found.next.unwrap() > at("2026-10-05T09:01:00Z"));
        // No alerts: nothing is looked for.
        assert_eq!(
            see(json!({ "start": "2026-10-05T09:00:00" }), "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            Look::default()
        );
    }
}
