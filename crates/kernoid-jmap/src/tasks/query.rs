// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Task/query` (the draft, 4.8; KPR 0004, 13.3, 13.4 and 21). The index narrows by list, uid, the span of the dates and
//! whether something is left to do; everything else is compared on the opened tasks.

use std::cmp::Ordering;

use jiff::{Timestamp, tz::TimeZone};
use kernoid_groupware::{TaskQuery, ical};
use kernoid_pim::{task, time};
use serde_json::Value;
use uuid::Uuid;

use super::{MAX_EXPANDED, Stored, zone_argument};
use crate::{
    instances,
    method::{Object, Page, comparators, filter, matches},
    request::{Context, MethodError, MethodResult},
};

const FILTERS: [&str; 10] =
    ["inTaskList", "after", "before", "progress", "text", "title", "description", "uid", "relatedTo", "external"];
const SORTS: [&str; 10] =
    ["id", "uid", "due", "start", "sortOrder", "priority", "progress", "percentComplete", "created", "updated"];
/// In the order they are sorted.
const PROGRESS: [&str; 5] = ["needs-action", "in-process", "completed", "failed", "cancelled"];
/// Local times without a zone lie up to this far from their place in UTC.
const FLOATING: i64 = 27 * 3600;
/// Instances looked at before all of a series are.
const FIRST: usize = 50;

/// One member of a filter, read.
enum Condition {
    InTaskList(Option<Uuid>),
    /// Seconds since 1970.
    After(i64),
    Before(i64),
    Progress(Vec<String>),
    /// The words, all of which are in one of the properties.
    Text(Vec<String>),
    Title(Vec<String>),
    Description(Vec<String>),
    Uid(String),
    RelatedTo {
        uid: String,
        relation: Option<String>,
    },
    External {
        program: String,
        id: Option<String>,
    },
}

impl Condition {
    fn new(key: &str, value: &Value, zone: &TimeZone, context: &Context<'_>) -> Result<Self, MethodError> {
        let wrong = |what: &str| MethodError::invalid(format!("{key} is {what}"));
        let text = || value.as_str().ok_or_else(|| wrong("a string"));
        let date = || {
            let local = value.as_str().and_then(time::parse_local);
            local.map(|local| time::to_timestamp(zone, local).as_second()).ok_or_else(|| wrong("a LocalDateTime"))
        };
        // An object with one member that must be there, and one that may.
        let pair = |needed: &str, optional: &str| {
            let object = value.as_object().filter(|object| object.keys().all(|key| key == needed || key == optional));
            let object = object.ok_or_else(|| wrong(&format!("an object of {needed} and {optional}")))?;
            let of = |key: &str| match object.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => value.as_str().map(|text| Some(text.to_owned())).ok_or_else(|| wrong("of strings")),
            };
            Ok::<_, MethodError>((
                of(needed)?.ok_or_else(|| wrong(&format!("nothing without {needed}")))?,
                of(optional)?,
            ))
        };
        Ok(match key {
            // A list that is none has no tasks.
            "inTaskList" => Self::InTaskList(context.id(text()?)),
            "after" => Self::After(date()?),
            "before" => Self::Before(date()?),
            "progress" => {
                let values = value.as_array().ok_or_else(|| wrong("a list"))?;
                let values: Option<Vec<String>> =
                    values.iter().map(|value| value.as_str().map(str::to_owned)).collect();
                Self::Progress(values.ok_or_else(|| wrong("a list of strings"))?)
            }
            "text" => Self::Text(words(text()?)),
            "title" => Self::Title(words(text()?)),
            "description" => Self::Description(words(text()?)),
            "uid" => Self::Uid(text()?.to_owned()),
            "relatedTo" => {
                let (uid, relation) = pair("uid", "relation")?;
                Self::RelatedTo { uid, relation: relation.map(|relation| relation.to_ascii_lowercase()) }
            }
            "external" => {
                let (program, id) = pair("program", "id")?;
                Self::External { program, id }
            }
            _ => return Err(crate::method::unsupported_filter(key)),
        })
    }

    /// Whether a task – or an instance of one – in `list` is meant.
    fn is_met(&self, object: &Object, list: Uuid, zone: &TimeZone) -> bool {
        let entry = |key: &str, name: &str| object.get(key).and_then(Value::as_object).and_then(|all| all.get(name));
        match self {
            Self::InTaskList(wanted) => *wanted == Some(list),
            Self::After(at) => {
                let (start, due) = task::instants(object, zone);
                due.or(start).is_some_and(|time| time >= *at)
            }
            Self::Before(at) => {
                let (start, due) = task::instants(object, zone);
                start.or(due).is_some_and(|time| time < *at)
            }
            Self::Progress(wanted) => wanted.contains(&task::progress(object)),
            Self::Text(words) => contain(words, &all_text(object)),
            Self::Title(words) => contain(words, &text_of(object, "title")),
            Self::Description(words) => contain(words, &text_of(object, "description")),
            Self::Uid(uid) => object.get("uid").and_then(Value::as_str) == Some(uid),
            Self::RelatedTo { uid, relation } => entry("relatedTo", uid).is_some_and(|related| {
                relation.as_ref().is_none_or(|relation| task::kinds_of(related).contains(relation))
            }),
            Self::External { program, id } => entry(task::EXTERNAL, program)
                .is_some_and(|entry| id.as_ref().is_none_or(|id| entry.get("id").and_then(Value::as_str) == Some(id))),
        }
    }
}

/// The words of a search text, in lower case; those in quotation marks are one (the draft, 4.8.1).
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\\', _) if chars.peek().is_some_and(|next| matches!(next, '"' | '\'' | '\\')) => {
                word.extend(chars.next());
            }
            (c, Some(open)) if c == open => {
                quote = None;
                out.push(std::mem::take(&mut word));
            }
            // An apostrophe inside a word opens nothing, nor does a mark that is never closed.
            ('"' | '\'', None) if word.is_empty() && chars.clone().any(|other| other == c) => quote = Some(c),
            (c, None) if c.is_whitespace() => out.push(std::mem::take(&mut word)),
            (c, _) => word.push(c),
        }
    }
    out.push(word);
    out.iter().map(|word| word.trim().to_lowercase()).filter(|word| !word.is_empty()).collect()
}

fn contain(words: &[String], text: &str) -> bool {
    words.iter().all(|word| text.contains(word.as_str()))
}

fn text_of(object: &Object, key: &str) -> String {
    object.get(key).and_then(Value::as_str).unwrap_or_default().to_lowercase()
}

/// What `text` looks in: title, description, keywords, and the names and addresses of places, people and links.
fn all_text(object: &Object) -> String {
    let mut out = format!("{}\n{}", text_of(object, "title"), text_of(object, "description"));
    for key in object.get("keywords").and_then(Value::as_object).into_iter().flat_map(|keywords| keywords.keys()) {
        out.push('\n');
        out.push_str(&key.to_lowercase());
    }
    for key in ["locations", "virtualLocations", "participants", "links"] {
        for entry in object.get(key).and_then(Value::as_object).into_iter().flat_map(|entries| entries.values()) {
            for member in ["name", "description", "email", "calendarAddress", "title"] {
                if let Some(text) = entry.get(member).and_then(Value::as_str) {
                    out.push('\n');
                    out.push_str(&text.to_lowercase());
                }
            }
        }
    }
    out
}

/// What the index can answer: the members that hold for every match – of a plain condition and of `AND`s.
fn narrow(filter: &Value, query: &mut TaskQuery, read: &dyn Fn(&str, &Value) -> Result<Condition, MethodError>) {
    let Some(filter) = filter.as_object() else { return };
    match filter.get("operator").and_then(Value::as_str) {
        Some("AND") => {
            let conditions = filter.get("conditions").and_then(Value::as_array);
            conditions.into_iter().flatten().for_each(|condition| narrow(condition, query, read));
        }
        Some(_) => {}
        None => {
            for (key, value) in filter {
                match read(key, value) {
                    Ok(Condition::InTaskList(list)) => query.lists.retain(|known| Some(*known) == list),
                    Ok(Condition::Uid(uid)) => query.uid = Some(uid),
                    Ok(Condition::After(at)) => query.from = Timestamp::from_second(at.saturating_sub(FLOATING)).ok(),
                    Ok(Condition::Before(at)) => query.to = Timestamp::from_second(at.saturating_add(FLOATING)).ok(),
                    Ok(Condition::Progress(wanted)) => {
                        query.open |= wanted.iter().all(|progress| PROGRESS[..2].contains(&progress.as_str()));
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Reads every condition once, so that a wrong one is refused whatever the store holds.
fn read_all(filter: &Value, read: &dyn Fn(&str, &Value) -> Result<Condition, MethodError>) -> Result<(), MethodError> {
    let Some(filter) = filter.as_object() else { return Ok(()) };
    if filter.contains_key("operator") {
        let conditions = filter.get("conditions").and_then(Value::as_array);
        return conditions.into_iter().flatten().try_for_each(|condition| read_all(condition, read));
    }
    filter.iter().try_for_each(|(key, value)| read(key, value).map(drop))
}

/// Whether a condition holds for a task, or for any instance of it (the draft, 4.8.1).
fn holds(stored: &Stored, condition: &Condition, zone: &TimeZone) -> bool {
    let list = stored.info.calendar;
    if !stored.repeats() {
        return condition.is_met(&stored.object, list, zone);
    }
    let window = match condition {
        Condition::After(at) => (Some(at.saturating_sub(FLOATING)), None),
        Condition::Before(at) => (None, Some(at.saturating_add(FLOATING))),
        // Only dates differ between instances without an override.
        _ => {
            return condition.is_met(&stored.object, list, zone)
                || stored
                    .overrides()
                    .filter(|(_, patch)| patch.get("excluded") != Some(&Value::Bool(true)))
                    .filter_map(|(key, _)| stored.overridden(key))
                    .any(|object| condition.is_met(&object, list, zone));
        }
    };
    for limit in [FIRST, ical::MAX_INSTANCES] {
        let (found, complete) = instances::expansion(&stored.calendar, zone, window.0, window.1, limit);
        let met = found
            .iter()
            .filter_map(|found| stored.overridden(found.recurrence_id.as_deref()?))
            .any(|object| condition.is_met(&object, list, zone));
        if met || complete {
            return met;
        }
    }
    false
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Number(i64),
    Text(String),
}

/// What a match is sorted by; `None` for what it does not have.
fn sort_key(property: &str, id: &str, object: &Object, zone: &TimeZone) -> Option<Key> {
    let number = |key: &str| object.get(key).and_then(Value::as_i64);
    let utc = |key: &str| object.get(key).and_then(Value::as_str).and_then(time::parse_utc).map(Timestamp::as_second);
    Some(match property {
        "id" => Key::Text(id.to_owned()),
        "uid" => Key::Text(object.get("uid")?.as_str()?.to_owned()),
        "start" => Key::Number(task::instants(object, zone).0?),
        "due" => Key::Number(task::instants(object, zone).1?),
        "sortOrder" => Key::Number(number("sortOrder").unwrap_or(0)),
        // 0 is no priority (RFC 5545, 3.8.1.9).
        "priority" => Key::Number(number("priority").filter(|priority| *priority != 0)?),
        "progress" => {
            let progress = task::progress(object);
            Key::Number(PROGRESS.iter().position(|known| *known == progress).unwrap_or(PROGRESS.len()) as i64)
        }
        "created" | "updated" => Key::Number(utc(property)?),
        _ => Key::Number(number(property)?),
    })
}

impl Context<'_> {
    pub async fn task_query(&self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(tasks.owner).await?;
        let filter = filter(&args, &FILTERS)?;
        let sort = comparators(&args, &SORTS)?;
        let page = Page::new(&args)?;
        let zone = zone_argument(&args)?;
        let read = |key: &str, value: &Value| Condition::new(key, value, &zone, self);
        read_all(&filter, &read)?;
        let window = match args.get("expandRecurrences").and_then(Value::as_bool).unwrap_or(false) {
            true => Some(expanded_window(&filter, &read)?),
            false => None,
        };
        let mut query = TaskQuery { lists: tasks.ids(), ..TaskQuery::default() };
        narrow(&filter, &mut query, &read);
        // Whether something is left to do is not told of somebody's private task, so nothing may follow from it.
        query.open &= tasks.owned();
        let mut hits: Vec<(Vec<Option<Key>>, String)> = Vec::new();
        let keys =
            |id: &str, object: &Object| sort.iter().map(|by| sort_key(&by.property, id, object, &zone)).collect();
        for stored in groupware.tasks(tasks.viewer(), &query).await?.into_iter().filter_map(Stored::new) {
            let id = stored.info.id.to_string();
            let list = stored.info.calendar;
            match window {
                Some((after, before)) if stored.repeats() => {
                    let (from, to) = (after.saturating_sub(FLOATING), before.saturating_add(FLOATING));
                    let (found, complete) =
                        instances::expansion(&stored.calendar, &zone, Some(from), Some(to), ical::MAX_INSTANCES);
                    if !complete {
                        return Err(MethodError::new(
                            "cannotCalculateOccurrences",
                            format!("task {id} has too many instances"),
                        ));
                    }
                    for key in found.into_iter().filter_map(|found| found.recurrence_id) {
                        let Some(object) = stored.overridden(&key) else { continue };
                        if matches(&filter, &mut |key, value| Ok(read(key, value)?.is_met(&object, list, &zone)))? {
                            let id = instances::id(stored.info.id, &key);
                            hits.push((keys(&id, &object), id));
                        }
                    }
                }
                _ => {
                    if matches(&filter, &mut |key, value| Ok(holds(&stored, &read(key, value)?, &zone)))? {
                        hits.push((keys(&id, &stored.object), id));
                    }
                }
            }
        }
        hits.sort_by(|(a, a_id), (b, b_id)| {
            for ((a, b), by) in a.iter().zip(b).zip(&sort) {
                let order = match (a, b) {
                    (Some(a), Some(b)) if by.ascending => a.cmp(b),
                    (Some(a), Some(b)) => b.cmp(a),
                    // What has none comes last either way.
                    (a, b) => b.is_some().cmp(&a.is_some()),
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
            a_id.cmp(b_id)
        });
        let ids: Vec<String> = hits.into_iter().map(|(_, id)| id).collect();
        page.answer("Task/query", tasks.owner, state, &ids)
    }
}

/// The window a query expands, which its filter must have, and not too long – checked before anything is expanded.
fn expanded_window(
    filter: &Value,
    read: &dyn Fn(&str, &Value) -> Result<Condition, MethodError>,
) -> Result<(i64, i64), MethodError> {
    let at = |key: &str| match filter.get(key).map(|value| read(key, value)) {
        Some(Ok(Condition::After(at) | Condition::Before(at))) => Some(at),
        _ => None,
    };
    let (Some(after), Some(before)) = (at("after"), at("before")) else {
        return Err(MethodError::invalid("expandRecurrences needs one condition with after and before"));
    };
    if before.saturating_sub(after) > MAX_EXPANDED {
        return Err(MethodError::new("expandDurationTooLarge", "at most P400D between after and before"));
    }
    Ok((after, before))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_is_words_and_phrases() {
        assert_eq!(words("Blue  paint"), ["blue", "paint"]);
        assert_eq!(words("\"blue Paint\" wall"), ["blue paint", "wall"]);
        assert_eq!(words("'blue paint'wall"), ["blue paint", "wall"]);
        assert_eq!(words("carol's wall 5\""), ["carol's", "wall", "5\""]);
        assert_eq!(words(r#""say \"hi\"""#), ["say \"hi\""]);
        assert!(words("  ").is_empty());
    }
}
