// SPDX-License-Identifier: MIT
//! What a Task has that an Event has not (KPR 0004, 10, 19 and 20): relations in time, references, links of every kind
//! and a program's own data, and how they are written into a `VTODO`; what a Task may say ([`check`]); its progress and
//! the time it was completed.
//!
//! A Task goes into iCalendar and comes back as it was: ids of links, alerts and participants are kept in `JSID`, and
//! what has no property of its own in `JSPROP` (draft-ietf-calext-jscalendar-icalendar, 4.1.2 and 4.2.1).

use jiff::{Timestamp, civil::DateTime, tz::TimeZone};
use serde_json::{Map, Value, json};

use crate::{
    content::{Property, escape},
    ical::Component,
    jmap, jscalendar,
    time::{self, Duration, format_local, format_utc, parse_local, parse_utc},
    tz,
};

type Object = Map<String, Value>;

/// The version of JSCalendar a Task conforms to.
pub const VERSION: &str = "2.0";
/// The property that holds the names tasks have in common (`REFID`).
pub const REF_IDS: &str = "kernoid:refIds";
/// The property that holds what programs keep about a task (`X-KERNOID-EXTERNAL`).
pub const EXTERNAL: &str = "kernoid:external";
/// The iCalendar property of [`EXTERNAL`], and its parameter that names the program.
pub const EXTERNAL_PROPERTY: &str = "X-KERNOID-EXTERNAL";
pub const PROGRAM_PARAM: &str = "X-PROGRAM";

/// The largest `sortOrder`.
const MAX_SORT_ORDER: i64 = (1 << 31) - 1;
/// How many names a task may have in `kernoid:refIds`, and how long each may be.
const MAX_REF_IDS: usize = 32;
const MAX_TEXT: usize = 255;
/// How many programs may keep an entry with a task, and how large each may be as JSON.
const MAX_PROGRAMS: usize = 8;
const MAX_ENTRY: usize = 8 * 1024;

/// The types of a relation in time, the only ones with a `gap` (RFC 9253, 6.2).
const IN_TIME: [&str; 4] = ["finishtostart", "finishtofinish", "starttostart", "starttofinish"];

/// Properties of the object that `JSPROP` neither carries nor may set: they have a place of their own, or are the
/// server's.
const OWN_PLACE: [&str; 26] = [
    "@type",
    "uid",
    "version",
    "id",
    "baseTaskId",
    "taskListIds",
    "recurrenceRule",
    "recurrenceRules",
    "excludedRecurrenceRules",
    "recurrenceOverrides",
    "recurrenceId",
    "recurrenceIdTimeZone",
    "method",
    "prodId",
    "privacy",
    "start",
    "due",
    "created",
    "updated",
    "progress",
    "percentComplete",
    "showWithoutTime",
    "iCalProps",
    "iCalComponents",
    REF_IDS,
    EXTERNAL,
];

/// Properties of an iCalendar component that `iCalProps` cannot bring in: each is written from the Task itself.
pub(crate) const WRITTEN: [&str; 12] = [
    "UID",
    "DTSTAMP",
    "DTSTART",
    "DTEND",
    "DUE",
    "DURATION",
    "RECURRENCE-ID",
    "RDATE",
    "EXDATE",
    "CLASS",
    "STATUS",
    "RELATED-TO",
];

// ---------------------------------------------------------------------------------------------------------------
// Relations

/// A `RELATED-TO` line as far as a relation says it: its type in lower case and its gap.
struct Line {
    kind: String,
    gap: Option<Duration>,
    /// It says something a relation does not hold (`VALUE`, other parameters, a gap that is none).
    more: bool,
}

fn line_of(property: &Property) -> Line {
    let kind = property.param("RELTYPE").unwrap_or("PARENT").to_ascii_lowercase();
    let written = property.param("GAP");
    let gap = written.and_then(Duration::parse);
    let in_time = IN_TIME.contains(&kind.as_str());
    let known = |name: &str| ["RELTYPE", "GAP"].iter().any(|known| name.eq_ignore_ascii_case(known));
    let more = property.params.iter().any(|param| !known(&param.name))
        || written.is_some() && (gap.is_none() || !in_time)
        || property.param_values("RELTYPE").count() > 1;
    Line { kind, gap: gap.filter(|_| in_time), more }
}

/// The relation the lines of one target say, and whether it says all of them.
fn relation_of(lines: &[&Property]) -> (Value, bool) {
    let lines: Vec<Line> = lines.iter().map(|property| line_of(property)).collect();
    let mut gaps: Vec<Option<Duration>> =
        lines.iter().filter(|line| IN_TIME.contains(&line.kind.as_str())).map(|line| line.gap).collect();
    gaps.dedup();
    let mut relation = json!({ "@type": "Relation", "relation": {} });
    for line in &lines {
        relation["relation"][&line.kind] = json!(true);
    }
    if let [Some(gap)] = gaps.as_slice() {
        relation["gap"] = json!(gap.to_string());
    }
    (relation, gaps.len() <= 1 && !lines.iter().any(|line| line.more))
}

/// `RELATED-TO` lines as `relatedTo`; those a relation does not say entirely are given back to be kept as well.
pub(crate) fn relations<'a>(lines: &[&'a Property]) -> (Object, Vec<&'a Property>) {
    let mut out = Object::new();
    let mut kept = Vec::new();
    for line in lines {
        let target = line.as_text().trim().to_owned();
        if out.contains_key(&target) {
            continue;
        }
        let same: Vec<&'a Property> = lines.iter().filter(|other| other.as_text().trim() == target).copied().collect();
        let (relation, whole) = relation_of(&same);
        if !whole {
            kept.extend(same);
        }
        out.insert(target, relation);
    }
    (out, kept)
}

/// `relatedTo` as `RELATED-TO` lines; the `kept` lines of a target stand while its relation is what they say. A
/// relation without a type is a line of its own only if `bare` – iCalendar reads it as a parent.
pub(crate) fn relation_lines(related: &Object, kept: &[Property], bare: bool) -> Vec<Property> {
    let mut out = Vec::new();
    for (target, relation) in related {
        let same: Vec<&Property> = kept.iter().filter(|line| line.as_text().trim() == target).collect();
        if !same.is_empty() && says_the_same(&relation_of(&same).0, relation) {
            out.extend(same.into_iter().cloned());
            continue;
        }
        let kinds = kinds_of(relation);
        if kinds.is_empty() && bare {
            out.push(Property::text("RELATED-TO", target));
        }
        for kind in kinds {
            let mut line = Property::text("RELATED-TO", target).with_param("RELTYPE", kind.to_ascii_uppercase());
            if IN_TIME.contains(&kind.as_str())
                && let Some(gap) = relation.get("gap").and_then(Value::as_str).and_then(Duration::parse)
            {
                line.set_param("GAP", gap.to_string());
            }
            out.push(line);
        }
    }
    out
}

/// The types of a relation, in lower case.
pub fn kinds_of(relation: &Value) -> Vec<String> {
    let mut kinds: Vec<String> = relation
        .get("relation")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, on)| on.as_bool() == Some(true))
        .map(|(kind, _)| kind.to_ascii_lowercase())
        .collect();
    kinds.sort_unstable();
    kinds
}

fn says_the_same(a: &Value, b: &Value) -> bool {
    let gap = |relation: &Value| relation.get("gap").and_then(Value::as_str).and_then(Duration::parse);
    kinds_of(a) == kinds_of(b) && gap(a) == gap(b)
}

// ---------------------------------------------------------------------------------------------------------------
// Links

/// A `LINK` or `URL` as a Link; `None` for a `LINK` to something else than a URI.
pub(crate) fn link_of(property: &Property) -> Option<Object> {
    if property.param("VALUE").is_some_and(|value| !value.eq_ignore_ascii_case("URI")) {
        return None;
    }
    let mut link = Object::new();
    link.insert("@type".into(), json!("Link"));
    link.insert("href".into(), json!(property.value.trim()));
    if property.is("URL") {
        link.insert("rel".into(), json!("describedby"));
        return Some(link);
    }
    for (param, key) in [("LINKREL", "rel"), ("FMTTYPE", "contentType"), ("LABEL", "title")] {
        if let Some(value) = property.param(param) {
            link.insert(key.into(), json!(value));
        }
    }
    if let Some(size) = property.param("SIZE").and_then(|size| size.trim().parse::<u64>().ok()) {
        link.insert("size".into(), json!(size));
    }
    Some(link)
}

/// The URI of an `ATTACH`: its value, or a `data:` URI of a content that is in it (RFC 5545, 3.8.1.1).
pub(crate) fn uri_of(property: &Property) -> String {
    if !property.has_param_value("VALUE", "BINARY") && !property.has_param_value("ENCODING", "BASE64") {
        return property.value.trim().to_owned();
    }
    let data: String = property.value.chars().filter(|c| !c.is_whitespace()).collect();
    format!("data:{};base64,{data}", property.param("FMTTYPE").unwrap_or("application/octet-stream"))
}

/// Puts the content of a base64 `data:` URI into an `ATTACH` as RFC 5545 has it, which more programs read.
pub(crate) fn inline(property: &mut Property) {
    let Some((kind, data)) = property.value.strip_prefix("data:").and_then(|rest| rest.split_once(";base64,")) else {
        return;
    };
    let (kind, data) = (kind.to_owned(), data.to_owned());
    if property.param("FMTTYPE").is_none() && !kind.is_empty() {
        property.set_param("FMTTYPE", kind.as_str());
    }
    property.set_param("ENCODING", "BASE64");
    property.set_param("VALUE", "BINARY");
    property.value = data;
}

/// Links as `ATTACH` (`rel` is `enclosure`), `URL` (the first one that only says `describedby`) and `LINK`.
pub(crate) fn link_lines(links: &Object) -> Vec<Property> {
    let mut out: Vec<Property> = Vec::new();
    for (id, link) in links {
        let text = |key: &str| link.get(key).and_then(Value::as_str);
        let Some(href) = text("href") else { continue };
        let plain = text("title").is_none() && text("contentType").is_none();
        let mut property = match text("rel") {
            Some("enclosure") => {
                let mut property = Property::new("ATTACH", href);
                for (key, param) in [("contentType", "FMTTYPE"), ("title", "FILENAME")] {
                    if let Some(value) = text(key) {
                        property.set_param(param, value);
                    }
                }
                inline(&mut property);
                property
            }
            Some("describedby") if plain && !out.iter().any(|line| line.is("URL")) => Property::new("URL", href),
            rel => {
                let mut property = Property::new("LINK", href);
                for (value, param) in [(rel, "LINKREL"), (text("contentType"), "FMTTYPE"), (text("title"), "LABEL")] {
                    if let Some(value) = value {
                        property.set_param(param, value);
                    }
                }
                property.with_param("VALUE", "URI")
            }
        };
        if let Some(size) = link.get("size").and_then(Value::as_u64).filter(|_| !property.is("URL")) {
            property.set_param("SIZE", size.to_string().as_str());
        }
        property.set_param("JSID", id.as_str());
        out.push(property);
    }
    out
}

/// The key of an entry in a map of a Task: its `JSID` if it is one and free, else `prefix` and the next free number.
pub(crate) fn key_for(property: Option<&str>, prefix: &str, taken: &Object) -> String {
    if let Some(id) = property.filter(|id| is_id(id) && !taken.contains_key(*id)) {
        return id.to_owned();
    }
    (taken.len() + 1..).map(|n| format!("{prefix}{n}")).find(|key| !taken.contains_key(key)).expect("numbers go on")
}

/// An `Id` of JSCalendar (1.4.1).
fn is_id(id: &str) -> bool {
    (1..=MAX_TEXT).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// ---------------------------------------------------------------------------------------------------------------
// A program's own data

/// An `X-KERNOID-EXTERNAL` line as the program's id and its entry; `None` for one that is not valid.
pub(crate) fn external_of(property: &Property) -> Option<(String, Value)> {
    let program = property.param(PROGRAM_PARAM).map(str::trim).filter(|program| !program.is_empty())?;
    let entry: Value = serde_json::from_str(&property.as_text()).ok()?;
    check_entry(&entry).ok()?;
    Some((program.to_owned(), entry))
}

pub(crate) fn external_line(program: &str, entry: &Value) -> Property {
    let mut text = String::new();
    canonical(entry, &mut text);
    Property::text(EXTERNAL_PROPERTY, &text).with_param(PROGRAM_PARAM, program)
}

/// JSON in its canonical form (RFC 8785).
fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(members) => {
            let mut members: Vec<(&String, &Value)> = members.iter().collect();
            members.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (n, (name, value)) in members.into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(&json!(name).to_string());
                out.push(':');
                canonical(value, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        Value::Number(number) => match number.as_f64().filter(|_| number.is_f64()) {
            Some(float) => out.push_str(&number_text(float)),
            None => out.push_str(&number.to_string()),
        },
        // serde_json escapes what RFC 8785 does, and nothing else.
        other => out.push_str(&other.to_string()),
    }
}

/// A number as ECMAScript writes it (RFC 8785, 3.2.2.3).
fn number_text(number: f64) -> String {
    if number == 0.0 {
        return "0".into();
    }
    let sign = if number < 0.0 { "-" } else { "" };
    // The shortest digits that read back as the number, and its exponent: `d.ddde±x`.
    let scientific = format!("{:e}", number.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let point = exponent.parse::<i32>().unwrap_or(0) + 1;
    let count = digits.len() as i32;
    let text = if count <= point && point <= 21 {
        format!("{digits}{}", "0".repeat((point - count) as usize))
    } else if 0 < point && point <= 21 {
        format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
    } else if -6 < point && point <= 0 {
        format!("0.{}{digits}", "0".repeat(-point as usize))
    } else {
        let exponent = point - 1;
        let sign = if exponent < 0 { '-' } else { '+' };
        let rest = if count > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        format!("{}{rest}e{sign}{}", &digits[..1], exponent.abs())
    };
    format!("{sign}{text}")
}

// ---------------------------------------------------------------------------------------------------------------
// What has no property of its own

/// `JSPROP` lines for the properties of an Event or a Card that have no other line, those of vendors (RFC 8984, 3.3)
/// and unknown ones among them. What is in its maps goes with their entries.
pub(crate) fn lost_whole(object: &Object, read: &Object) -> Vec<Property> {
    let whole = object.iter().filter(|(key, _)| !read.contains_key(*key) && *key != "duration");
    lost(&whole.map(|(key, value)| (key.clone(), value.clone())).collect(), &Object::new())
}

/// `JSPROP` lines for what `object` says and `read` – the object read back from what was written – does not.
pub(crate) fn lost(object: &Object, read: &Object) -> Vec<Property> {
    let mut out = Vec::new();
    missing(object, read, &mut Vec::new(), &mut out);
    out
}

fn missing(object: &Object, read: &Object, path: &mut Vec<String>, out: &mut Vec<Property>) {
    for (key, value) in object {
        if value.is_null() || path.is_empty() && OWN_PLACE.contains(&key.as_str()) || is_default(key, value) {
            continue;
        }
        path.push(key.clone());
        match (value, read.get(key)) {
            (_, None) => {
                let pointer: Vec<String> = path.iter().map(|part| jmap::escape_part(part)).collect();
                // A parameter's value holds neither quotes nor line breaks; no pointer to a property needs them.
                if !pointer.iter().any(|part| part.contains(['"', '\r', '\n'])) {
                    out.push(Property::text("JSPROP", &value.to_string()).with_param("JSPTR", pointer.join("/")));
                }
            }
            (Value::Object(value), Some(Value::Object(read))) => missing(value, read, path, out),
            _ => {}
        }
        path.pop();
    }
}

/// A value JSCalendar gives a property that is absent; it need not be kept.
fn is_default(key: &str, value: &Value) -> bool {
    match key {
        "@type" | "iCalProps" => true,
        "relativeTo" => value == "start",
        "action" => value == "display",
        "expectReply" | "scheduleForceSend" | "useDefaultAlerts" => value == false,
        _ => value.as_object().is_some_and(Map::is_empty),
    }
}

/// Sets what `JSPROP` lines say, as far as it is not there yet.
pub(crate) fn restore(object: &mut Object, lines: &[&Property]) {
    for line in lines {
        let Some(pointer) = line.param("JSPTR").filter(|pointer| !pointer.starts_with('/')) else { continue };
        let Ok(value) = serde_json::from_str::<Value>(&line.as_text()) else { continue };
        let parts = jmap::pointer_parts(pointer);
        let Some((last, parents)) = parts.split_last() else { continue };
        let first = parts[0].as_str();
        // The time zone of a day (`DTSTART;VALUE=DATE`) has no other place.
        let of_a_day = first != "timeZone" || object.get("showWithoutTime") == Some(&json!(true));
        if value.is_null() || OWN_PLACE.contains(&first) || !of_a_day {
            continue;
        }
        let mut at = Some(&mut *object);
        for part in parents {
            at = at.and_then(|object| object.get_mut(part)).and_then(Value::as_object_mut);
        }
        if let Some(at) = at
            && !at.contains_key(last)
        {
            at.insert(last.clone(), value);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Dates

/// From one local time to another, as days and seconds of the clock.
fn apart(from: DateTime, to: DateTime) -> (i64, i64) {
    let seconds =
        |time: DateTime| i64::from(time.hour()) * 3600 + i64::from(time.minute()) * 60 + i64::from(time.second());
    (time::day_number(to.date()) - time::day_number(from.date()), seconds(to) - seconds(from))
}

/// The end of a task's window: `DURATION` after its start.
pub(crate) fn window_end(start: DateTime, duration: &str) -> Option<DateTime> {
    let duration = Duration::parse(duration).filter(|duration| !duration.is_negative())?;
    time::add_civil(start, duration.days, duration.seconds)
}

/// Makes an object the instance of itself at `key`, a `LocalDateTime`, before its override is applied: `start` is
/// `key`, and a task is due as long after it as the series is (KPR 0004, 13.4). A series that only has a `due`, as some
/// calendar programs write them, repeats that.
pub fn move_to(object: &mut Object, key: &str) {
    if value(object, "start").is_none() && value(object, "due").is_some() {
        object.insert("due".into(), json!(key));
        return;
    }
    let time = |name: &str| object.get(name).and_then(Value::as_str).and_then(parse_local);
    if let (Some(start), Some(due), Some(at)) = (time("start"), time("due"), parse_local(key)) {
        let (days, seconds) = apart(start, due);
        if let Some(due) = time::add_civil(at, days, seconds) {
            object.insert("due".into(), json!(format_local(due)));
        }
    }
    object.insert("start".into(), json!(key));
}

/// The start and due instants of a Task, seconds since 1970; without a time zone of its own it is read in `zone`.
pub fn instants(object: &Object, zone: &TimeZone) -> (Option<i64>, Option<i64>) {
    let own = object.get("timeZone").and_then(Value::as_str).and_then(tz::iana);
    let zone = own.as_ref().unwrap_or(zone);
    let at = |key: &str| {
        let time = object.get(key).and_then(Value::as_str).and_then(parse_local)?;
        Some(time::to_timestamp(zone, time).as_second())
    };
    (at("start"), at("due"))
}

// ---------------------------------------------------------------------------------------------------------------
// Progress

/// A Task's progress: what it says, or what follows from its participants' (jscalendarbis-23, 4.2.5).
pub fn progress(object: &Object) -> String {
    if let Some(progress) = object.get("progress").and_then(Value::as_str) {
        return progress.to_owned();
    }
    let of: Vec<&str> = object
        .get("participants")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|participants| participants.values())
        .filter_map(|participant| participant.get("progress").and_then(Value::as_str))
        .collect();
    let progress = if !of.is_empty() && of.iter().all(|progress| *progress == "completed") {
        "completed"
    } else if of.contains(&"failed") {
        "failed"
    } else if of.contains(&"in-process") {
        "in-process"
    } else {
        "needs-action"
    };
    progress.to_owned()
}

/// Whether anything is left to do: false exactly when the calendar's tasks do not recur and each is completed, failed or
/// cancelled.
pub fn is_open(calendar: &Component) -> bool {
    let tasks = jscalendar::from_icalendar(calendar);
    tasks.is_empty()
        || tasks.iter().any(|task| {
            task.contains_key("recurrenceRule")
                || task.contains_key("recurrenceOverrides")
                || !matches!(progress(task).as_str(), "completed" | "failed" | "cancelled")
        })
}

/// What a server changes with every change of a Task: `updated`, and the time it was completed (`COMPLETED`), which is
/// `now` when `before` was not completed and the client said nothing else, and goes when the task is open again.
pub fn touch(object: &mut Object, before: Option<&Object>, now: Timestamp) {
    let now = format_utc(now);
    let stamp: String = now.chars().filter(|c| !matches!(c, '-' | ':')).collect();
    object.insert("updated".into(), json!(now));
    let was = before.is_some_and(|before| progress(before) == "completed");
    let is = progress(object) == "completed";
    let kept = kept(before, "completed");
    let mut properties = object.get("iCalProps").and_then(Value::as_array).cloned().unwrap_or_default();
    for property in &mut properties {
        if name_of(property) == "last-modified"
            && let Some(value) = property.get_mut(3)
        {
            *value = json!(stamp);
        }
    }
    let said = properties.iter().find(|property| name_of(property) == "completed").cloned();
    if !is {
        properties.retain(|property| name_of(property) != "completed");
    } else if !was && said == kept {
        properties.retain(|property| name_of(property) != "completed");
        properties.push(json!(["completed", {}, "unknown", stamp]));
    }
    if properties.is_empty() {
        object.remove("iCalProps");
    } else {
        object.insert("iCalProps".into(), Value::Array(properties));
    }
}

fn kept(object: Option<&Object>, name: &str) -> Option<Value> {
    object?.get("iCalProps")?.as_array()?.iter().find(|property| name_of(property) == name).cloned()
}

/// The name of a property in `iCalProps`, in lower case.
fn name_of(property: &Value) -> String {
    property.get(0).and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase()
}

// ---------------------------------------------------------------------------------------------------------------
// What a Task may say

/// Why an object is not a valid Task: the property at fault, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    pub property: String,
    pub reason: String,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.property, self.reason)
    }
}

impl std::error::Error for Invalid {}

fn invalid<T>(property: &str, reason: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid { property: property.into(), reason: reason.into() })
}

/// Checks a Task and its overrides (jscalendarbis-23, draft-ietf-jmap-tasks 4 and 5, KPR 0004, 13.3, 19 and 20).
/// `null` counts as absent.
pub fn check(object: &Object) -> Result<(), Invalid> {
    check_one(object)?;
    if value(object, "recurrenceRule").is_some() && value(object, "start").is_none() {
        return invalid("start", "a task that recurs needs one");
    }
    let Some(overrides) = value(object, "recurrenceOverrides") else { return Ok(()) };
    let Some(overrides) = overrides.as_object() else {
        return invalid("recurrenceOverrides", "an object of patches by LocalDateTime");
    };
    if !overrides.is_empty() && value(object, "start").is_none() {
        return invalid("start", "a task that recurs needs one");
    }
    let mut base = object.clone();
    base.retain(|key, _| !key.starts_with("recurrence"));
    for (key, patch) in overrides {
        let at = format!("recurrenceOverrides/{key}");
        if parse_local(key).is_none() {
            return invalid(&at, "the key is a LocalDateTime");
        }
        let Some(patch) = patch.as_object() else { return invalid(&at, "an object") };
        if patch.get("excluded") == Some(&json!(true)) {
            if patch.len() > 1 {
                return invalid(&at, "an excluded instance has nothing else");
            }
            continue;
        }
        for pointer in patch.keys() {
            let first = jmap::pointer_parts(pointer).into_iter().next().unwrap_or_default();
            if is_of_the_series(&first) {
                return invalid(&at, format!("{first} belongs to the series"));
            }
        }
        let mut instance = base.clone();
        move_to(&mut instance, key);
        if let Err(error) = jmap::patch(&mut instance, patch) {
            return invalid(&at, error.to_string());
        }
        check_one(&instance).map_err(|error| Invalid { property: at, reason: error.to_string() })?;
    }
    Ok(())
}

/// Whether a property is one of the whole series, which no instance has for itself (jscalendarbis-23, 3.3.4; the draft
/// of JMAP for tasks, 4).
pub fn is_of_the_series(property: &str) -> bool {
    const SERIES: [&str; 13] = [
        "@type",
        "uid",
        "version",
        "method",
        "organizerCalendarAddress",
        "privacy",
        "prodId",
        "sentBy",
        "id",
        "baseTaskId",
        "taskListIds",
        "created",
        "excludedRecurrenceRules",
    ];
    SERIES.contains(&property) || property.starts_with("recurrence")
}

fn value<'a>(object: &'a Object, key: &str) -> Option<&'a Value> {
    object.get(key).filter(|value| !value.is_null())
}

fn check_one(object: &Object) -> Result<(), Invalid> {
    if value(object, "@type").is_some_and(|kind| kind != "Task") {
        return invalid("@type", "a Task");
    }
    if value(object, "version").is_some_and(|version| version != VERSION) {
        return invalid("version", format!("{VERSION} is the version tasks are kept in"));
    }
    if value(object, "method").is_some() {
        return invalid("method", "a stored task has none");
    }
    for key in ["uid", "title", "description", "color", "privacy", "locale"] {
        if value(object, key).is_some_and(|value| !value.is_string()) {
            return invalid(key, "a string");
        }
    }
    if value(object, "uid").and_then(Value::as_str).is_some_and(|uid| uid.trim().is_empty()) {
        return invalid("uid", "not empty");
    }
    for key in ["start", "due"] {
        if value(object, key).is_some_and(|time| time.as_str().and_then(parse_local).is_none()) {
            return invalid(key, "a LocalDateTime, e.g. 2026-11-02T00:00:00");
        }
    }
    let dated = ["start", "due"].iter().any(|key| value(object, key).is_some());
    if let Some(zone) = value(object, "timeZone") {
        if zone.as_str().and_then(tz::iana).is_none() {
            return invalid("timeZone", "a time zone of the IANA database");
        }
        if !dated {
            return invalid("timeZone", "a task with a time zone has a start or a due");
        }
    }
    match value(object, "showWithoutTime") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) if dated => {}
        Some(Value::Bool(true)) => return invalid("showWithoutTime", "a task without time has a start or a due"),
        Some(_) => return invalid("showWithoutTime", "true or false"),
    }
    if let Some(duration) = value(object, "estimatedDuration") {
        let duration = duration.as_str().and_then(Duration::parse);
        if duration.is_none_or(|duration| duration.is_negative() || duration.is_zero()) {
            return invalid("estimatedDuration", "a positive duration, e.g. PT2H");
        }
    }
    for (key, most) in [("percentComplete", 100), ("priority", 9), ("sortOrder", MAX_SORT_ORDER)] {
        if value(object, key).is_some_and(|number| number.as_i64().is_none_or(|n| !(0..=most).contains(&n))) {
            return invalid(key, format!("an integer from 0 to {most}"));
        }
    }
    const PROGRESS: [&str; 5] = ["needs-action", "in-process", "completed", "failed", "cancelled"];
    if value(object, "progress").is_some_and(|value| !value.as_str().is_some_and(|v| PROGRESS.contains(&v))) {
        return invalid("progress", format!("one of {}", PROGRESS.join(", ")));
    }
    for key in ["created", "updated"] {
        if value(object, key).is_some_and(|time| time.as_str().and_then(parse_utc).is_none()) {
            return invalid(key, "a UTCDateTime, e.g. 2026-11-02T00:00:00Z");
        }
    }
    for key in ["keywords", "categories", REF_IDS] {
        check_set(object, key)?;
    }
    if let Some(names) = value(object, REF_IDS).and_then(Value::as_object) {
        if names.len() > MAX_REF_IDS {
            return invalid(REF_IDS, format!("at most {MAX_REF_IDS}"));
        }
        if names.keys().any(|name| name.trim().is_empty() || name.chars().count() > MAX_TEXT) {
            return invalid(REF_IDS, format!("names of 1 to {MAX_TEXT} characters"));
        }
    }
    if let Some(uris) = value(object, "categories").and_then(Value::as_object)
        && let Some(wrong) = uris.keys().find(|uri| !is_uri(uri))
    {
        return invalid("categories", format!("{wrong} is not a URI"));
    }
    check_links(object)?;
    check_relations(object)?;
    check_alerts(object)?;
    check_external(object)
}

/// A set, as JSCalendar writes it: names with `true`.
fn check_set(object: &Object, key: &str) -> Result<(), Invalid> {
    match value(object, key) {
        None => Ok(()),
        Some(Value::Object(set)) if set.values().all(|on| on == true) => Ok(()),
        Some(_) => invalid(key, "an object whose values are true"),
    }
}

fn is_uri(text: &str) -> bool {
    text.split_once(':').is_some_and(|(scheme, rest)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            && !rest.is_empty()
    }) && !text.contains(|c: char| c.is_whitespace() || c.is_control())
}

fn objects<'a>(object: &'a Object, key: &str) -> Result<Vec<(&'a String, &'a Object)>, Invalid> {
    let Some(entries) = value(object, key) else { return Ok(Vec::new()) };
    let Some(entries) = entries.as_object() else { return invalid(key, "an object") };
    entries
        .iter()
        .map(|(id, entry)| match entry.as_object() {
            Some(entry) => Ok((id, entry)),
            None => invalid(&format!("{key}/{}", jmap::escape_part(id)), "an object"),
        })
        .collect()
}

fn check_links(object: &Object) -> Result<(), Invalid> {
    for (id, link) in objects(object, "links")? {
        let at = format!("links/{}", jmap::escape_part(id));
        if !is_id(id) {
            return invalid(&at, "the key is an Id");
        }
        if let Some(blob) = value(link, "blobId") {
            if value(link, "href").is_some() || blob.as_str().is_none_or(str::is_empty) {
                return invalid(&at, "a link has a href, or the id of a blob");
            }
            continue;
        }
        if !link.get("href").and_then(Value::as_str).is_some_and(is_uri) {
            return invalid(&at, "href: a URI");
        }
    }
    Ok(())
}

fn check_relations(object: &Object) -> Result<(), Invalid> {
    for (target, relation) in objects(object, "relatedTo")? {
        let at = format!("relatedTo/{}", jmap::escape_part(target));
        if target.trim().is_empty() {
            return invalid(&at, "the key is what the task is related to");
        }
        check_set(relation, "relation").map_err(|error| Invalid { property: at.clone(), reason: error.to_string() })?;
        let Some(gap) = value(relation, "gap") else { continue };
        if gap.as_str().and_then(Duration::parse).is_none() {
            return invalid(&at, "gap: a signed duration, e.g. P1D or -PT2H");
        }
        let kinds = kinds_of(&Value::Object(relation.clone()));
        if !kinds.iter().any(|kind| IN_TIME.contains(&kind.as_str())) {
            return invalid(&at, format!("gap: only with {}", IN_TIME.join(", ")));
        }
    }
    Ok(())
}

fn check_alerts(object: &Object) -> Result<(), Invalid> {
    for (id, alert) in objects(object, "alerts")? {
        let at = format!("alerts/{}", jmap::escape_part(id));
        if !is_id(id) {
            return invalid(&at, "the key is an Id");
        }
        check_alert(alert).map_err(|reason| Invalid { property: at.clone(), reason })?;
        let Some(trigger) = alert.get("trigger").and_then(Value::as_object) else { continue };
        if trigger.get("offset").is_some() {
            let needs = if trigger.get("relativeTo") == Some(&json!("end")) { "due" } else { "start" };
            if value(object, needs).is_none() {
                return invalid(&at, format!("it is relative to {needs}, which the task does not have"));
            }
        }
    }
    Ok(())
}

/// Whether an Alert is one (jscalendarbis-23, 3.5.1).
pub fn check_alert(alert: &Object) -> Result<(), String> {
    let Some(trigger) = alert.get("trigger").and_then(Value::as_object) else { return Err("trigger: needed".into()) };
    if value(alert, "action").is_some_and(|action| action != "display" && action != "email") {
        return Err("action: display or email".into());
    }
    if value(alert, "acknowledged").is_some_and(|time| time.as_str().and_then(parse_utc).is_none()) {
        return Err("acknowledged: a UTCDateTime".into());
    }
    if let Some(offset) = trigger.get("offset") {
        if offset.as_str().and_then(Duration::parse).is_none() {
            return Err("trigger/offset: a signed duration, e.g. -PT15M".into());
        }
        if value(trigger, "relativeTo").is_some_and(|to| to != "start" && to != "end") {
            return Err("trigger/relativeTo: start or end".into());
        }
        return Ok(());
    }
    match trigger.get("when") {
        Some(when) if when.as_str().and_then(parse_utc).is_some() => Ok(()),
        Some(_) => Err("trigger/when: a UTCDateTime".into()),
        None => Err("trigger: an offset or a time (when)".into()),
    }
}

fn check_external(object: &Object) -> Result<(), Invalid> {
    let entries = objects(object, EXTERNAL)?;
    if entries.len() > MAX_PROGRAMS {
        return invalid(EXTERNAL, format!("entries of at most {MAX_PROGRAMS} programs"));
    }
    for (program, entry) in entries {
        let at = format!("{EXTERNAL}/{}", jmap::escape_part(program));
        if program.is_empty() || program.len() > MAX_TEXT || program.contains(['"', '\r', '\n']) {
            return invalid(&at, "the key is a program's project id");
        }
        check_entry(&Value::Object(entry.clone())).map_err(|reason| Invalid { property: at, reason })?;
    }
    Ok(())
}

fn check_entry(entry: &Value) -> Result<(), String> {
    let Some(members) = entry.as_object() else { return Err("an object".into()) };
    if let Some(unknown) = members.keys().find(|key| !["id", "status", "url", "values"].contains(&key.as_str())) {
        return Err(format!("{unknown}: an entry has id, status, url and values"));
    }
    let text = |key: &str, most: usize| match members.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.chars().count() <= most => Ok(Some(text.as_str())),
        Some(_) => Err(format!("{key}: a text of at most {most} characters")),
    };
    if text("id", MAX_TEXT)?.is_none_or(str::is_empty) {
        return Err("id: needed".into());
    }
    text("status", 64)?;
    if text("url", 2048)?.is_some_and(|url| !url.starts_with("https://") || !is_uri(url)) {
        return Err("url: an https address".into());
    }
    match members.get("values") {
        None | Some(Value::Null) => {}
        Some(Value::Object(values)) => {
            if values.len() > 32 {
                return Err("values: at most 32".into());
            }
            for (name, value) in values {
                let named = (1..=64).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                if !named {
                    return Err(format!("values: {name} is not a name of 1 to 64 of a-z, 0-9 and _"));
                }
                match value {
                    Value::Number(_) | Value::Bool(_) => {}
                    Value::String(text) if text.chars().count() <= 1024 => {}
                    _ => {
                        return Err(format!("values/{name}: a text of at most 1024 characters, a number or a boolean"));
                    }
                }
            }
        }
        Some(_) => return Err("values: an object".into()),
    }
    let mut json = String::new();
    canonical(entry, &mut json);
    if json.len() > MAX_ENTRY { Err(format!("at most {MAX_ENTRY} bytes as JSON")) } else { Ok(()) }
}

/// A list of words as one property's value, each escaped.
pub(crate) fn words(set: &Object) -> Vec<String> {
    set.iter().filter(|(_, on)| on.as_bool() == Some(true)).map(|(word, _)| escape(word)).collect()
}
