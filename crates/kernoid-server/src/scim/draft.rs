// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a body asks for: the resource as POST and PUT give it, or as it is after the operations of a PATCH (RFC 7644,
//! 3.5.2) – worked out here on a copy, so that all of a request holds or nothing. `users` and `groups` then make the
//! change in one command, with every safeguard: no path or filter reaches an account or a group any other way.

use serde_json::{Map, Value, json};

use super::{
    Fault, boolean,
    filter::{Filter, Literal, Operator, parse_path},
    matching::Condition,
    schema::{Attribute, Kind, Mutability, Name, Target, Type, schema},
};

const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// Most operations in one PATCH.
const MAX_OPERATIONS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    Add,
    Replace,
    Remove,
}

#[derive(Debug, Clone)]
pub(super) struct Operation {
    op: Op,
    path: Option<String>,
    value: Value,
}

/// The operations of a PATCH request.
pub(super) fn operations(body: &Value) -> Result<Vec<Operation>, Fault> {
    if !body["schemas"].as_array().is_some_and(|schemas| schemas.iter().any(|schema| schema == PATCH)) {
        return Err(Fault::syntax("a PatchOp is expected"));
    }
    let list = body["Operations"].as_array().filter(|list| !list.is_empty());
    let list = list.ok_or_else(|| Fault::syntax("Operations are missing"))?;
    if list.len() > MAX_OPERATIONS {
        return Err(Fault::value("a PATCH has at most 1000 operations"));
    }
    list.iter()
        .map(|operation| {
            // Entra ID capitalises them.
            let op = match operation["op"].as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("add") => Op::Add,
                Some("replace") => Op::Replace,
                Some("remove") => Op::Remove,
                _ => return Err(Fault::syntax("op is add, replace or remove")),
            };
            let path = match &operation["path"] {
                Value::Null => None,
                Value::String(path) => Some(path.clone()),
                _ => return Err(Fault::path("a path is a string")),
            };
            if op != Op::Remove && operation.get("value").is_none() {
                return Err(Fault::value("a value is missing"));
            }
            Ok(Operation { op, path, value: operation["value"].clone() })
        })
        .collect()
}

/// Whether attributes only the server sets are an error, or left alone as POST and PUT want it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    Resource,
    Patch,
}

/// A resource being worked out.
#[derive(Debug)]
pub(super) struct Draft {
    kind: Kind,
    manner: Manner,
    resource: Map<String, Value>,
    /// The attributes the request says something about, with the part if it names one.
    said: Vec<(&'static str, Option<&'static str>)>,
}

impl Draft {
    /// The resource in the body of a POST or PUT.
    pub fn of_body(kind: Kind, body: &Value) -> Result<Self, Fault> {
        let base = kind.schemas()[0].id;
        let names_it = |schemas: &Vec<Value>| {
            schemas.iter().any(|schema| schema.as_str().is_some_and(|schema| schema.eq_ignore_ascii_case(base)))
        };
        match &body["schemas"] {
            Value::Null => {}
            Value::Array(schemas) if names_it(schemas) => {}
            _ => return Err(Fault::syntax(format!("schemas names {base}"))),
        }
        let mut draft = Self { kind, manner: Manner::Resource, resource: Map::new(), said: Vec::new() };
        draft.each(Op::Replace, body)?;
        Ok(draft)
    }

    /// `current`, the resource as SCIM shows it, after the operations.
    pub fn patched(kind: Kind, current: Value, operations: &[Operation]) -> Result<Self, Fault> {
        let Value::Object(resource) = current else { return Err(Fault::syntax("a resource is an object")) };
        let mut draft = Self { kind, manner: Manner::Patch, resource, said: Vec::new() };
        for operation in operations {
            draft.apply(operation)?;
        }
        Ok(draft)
    }

    pub fn said(&self, attribute: &str) -> bool {
        self.said.iter().any(|(said, _)| *said == attribute)
    }

    fn said_part(&self, attribute: &str, part: &str) -> bool {
        self.said.iter().any(|(said, sub)| *said == attribute && *sub == Some(part))
    }

    /// The value of an attribute, where the request says something about it.
    pub fn value(&self, attribute: &str) -> Option<&Value> {
        self.resource.get(attribute).filter(|value| !value.is_null() && self.said(attribute))
    }

    pub fn text(&self, attribute: &str) -> Option<&str> {
        self.value(attribute)?.as_str()
    }

    /// The `value` of each value of a list.
    pub fn values(&self, attribute: &str) -> impl Iterator<Item = &str> {
        self.value(attribute)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|value| value["value"].as_str())
    }

    /// The display name a user is to have: `displayName`, else the formatted name, else one made of its parts – in
    /// a PATCH only of a whole `name` with both of them.
    pub fn person_name(&self) -> Option<String> {
        let name = self.resource.get("name").unwrap_or(&Value::Null);
        let whole = self.manner == Manner::Resource || self.said.contains(&("name", None));
        let made = || match (name["givenName"].as_str(), name["familyName"].as_str()) {
            _ if !whole => None,
            (Some(given), Some(family)) => Some(format!("{given} {family}")),
            (Some(one), None) | (None, Some(one)) if self.manner == Manner::Resource => Some(one.to_owned()),
            _ => None,
        };
        let formatted = name["formatted"].as_str().filter(|_| self.said_part("name", "formatted"));
        self.text("displayName")
            .map(str::to_owned)
            .or_else(|| formatted.map(str::to_owned))
            .or_else(made)
            .filter(|name| !name.trim().is_empty())
    }

    fn apply(&mut self, operation: &Operation) -> Result<(), Fault> {
        let Operation { op, path, value } = operation;
        let Some(path) = path else {
            if *op == Op::Remove {
                return Err(Fault { kind: "noTarget", detail: "remove needs a path".into() });
            }
            return self.each(*op, value);
        };
        if let Some(schema) = schema(path.trim()) {
            let Some(at) = self.kind.schemas().iter().position(|theirs| theirs.id == schema.id) else {
                return Err(Fault::path(format!("{} is no schema of a {}", schema.id, self.kind.name())));
            };
            return match (at, op) {
                (0, Op::Remove) => Err(Fault::path("the base schema cannot be removed")),
                (0, _) => self.each(*op, value),
                // Nothing of the extensions is kept.
                _ => Ok(()),
            };
        }
        let path = parse_path(path)?;
        let target = Target::find(path.name, &[self.kind])
            .ok_or_else(|| Fault::path(format!("a {} has no such attribute", self.kind.name())))?;
        self.set(*op, &target, path.filter.as_ref(), value)
    }

    /// An object of attributes: each of them. Their names may be paths, as Entra ID writes them. What is no attribute is
    /// left out, as in the body of a POST.
    fn each(&mut self, op: Op, value: &Value) -> Result<(), Fault> {
        let fields = value.as_object().ok_or_else(|| match self.manner {
            Manner::Resource => Fault::syntax("the body is an object"),
            Manner::Patch => Fault::value("an operation without a path needs an object as its value"),
        })?;
        for (name, value) in fields {
            if let Some(schema) = schema(name) {
                if schema.id == self.kind.schemas()[0].id {
                    // Its attributes, not another base schema within: the grammar has no such thing.
                    if value
                        .as_object()
                        .is_some_and(|fields| fields.keys().any(|name| super::schema::schema(name).is_some()))
                    {
                        return Err(Fault::syntax("a schema is not within another"));
                    }
                    self.each(op, value)?;
                }
                continue;
            }
            let path = match parse_path(name) {
                Ok(path) => path,
                Err(fault) if fault.kind == "invalidPath" => continue,
                Err(fault) => return Err(fault),
            };
            let Some(target) = Target::find(path.name, &[self.kind]) else { continue };
            let now = self.resource.get(target.attribute.name);
            if target.leaf().mutability == Mutability::ReadOnly
                && (self.manner == Manner::Resource || target.attribute.name == "meta" || now == Some(value))
            {
                continue;
            }
            if self.manner == Manner::Resource && value.is_null() {
                continue;
            }
            self.set(op, &target, path.filter.as_ref(), value)?;
        }
        Ok(())
    }

    fn set(&mut self, op: Op, target: &Target, filter: Option<&Filter<'_>>, value: &Value) -> Result<(), Fault> {
        let attribute = target.attribute;
        let name = attribute.name;
        let condition = match filter {
            Some(_) if !attribute.multi || attribute.kind != Type::Complex => {
                return Err(Fault::path(format!("{name} has no several values to choose from")));
            }
            Some(filter) => Some(Condition::within(filter, attribute)?),
            None => None,
        };
        if attribute.mutability == Mutability::ReadOnly || target.leaf().mutability == Mutability::ReadOnly {
            return Err(Fault::mutability(format!("{} is set by kernoid alone", target.leaf().name)));
        }
        // `schemas` follows from what a resource has.
        if !attribute.kept || name == "schemas" {
            return Ok(());
        }
        // Nothing instead of something is as good as removing it (RFC 7643, 2.5).
        let op = if value.is_null() && filter.is_none() { Op::Remove } else { op };
        if op == Op::Remove && filter.is_none() && target.sub.is_none() && (attribute.required || attribute.secret()) {
            return Err(Fault::mutability(format!("{name} cannot be removed")));
        }
        self.said.push((name, target.sub.map(|sub| sub.name)));
        if attribute.multi {
            let list = self.resource.entry(name).or_insert_with(|| json!([]));
            if !list.is_array() {
                *list = json!([]);
            }
            let Some(list) = list.as_array_mut() else { return Ok(()) };
            return match (condition, filter) {
                (Some(condition), Some(filter)) => of_some(list, op, target, &condition, filter, value),
                _ => of_all(list, op, target, value),
            };
        }
        match (op, target.sub) {
            (Op::Remove, None) => {
                self.resource.remove(name);
            }
            (Op::Remove, Some(sub)) => {
                self.resource.get_mut(name).and_then(Value::as_object_mut).and_then(|parts| parts.remove(sub.name));
            }
            (_, None) if attribute.kind != Type::Complex => {
                self.resource.insert(name.to_owned(), typed(attribute, value)?);
            }
            (_, sub) => {
                let given = match sub {
                    Some(sub) => Map::from_iter([(sub.name.to_owned(), typed(sub, value)?)]),
                    None => element(attribute, value)?,
                };
                self.said.extend(given.keys().filter_map(|part| Some((name, Some(attribute.find_sub(part)?.name)))));
                let parts = self.resource.entry(name).or_insert_with(|| json!({}));
                if let Some(parts) = parts.as_object_mut() {
                    parts.extend(given);
                }
            }
        }
        Ok(())
    }
}

/// A value as the attribute has it.
fn typed(attribute: &Attribute, value: &Value) -> Result<Value, Fault> {
    match attribute.kind {
        Type::Boolean => {
            boolean(value).map(Value::Bool).ok_or_else(|| Fault::value(format!("{} is true or false", attribute.name)))
        }
        _ if value.is_string() => Ok(value.clone()),
        _ => Err(Fault::value(format!("{} is a string", attribute.name))),
    }
}

/// The parts of a complex value; what is no part, or only the server's, is left out.
fn element(attribute: &Attribute, value: &Value) -> Result<Map<String, Value>, Fault> {
    let fields = value.as_object().ok_or_else(|| Fault::value(format!("{} has parts: an object", attribute.name)))?;
    let mut parts = Map::new();
    for (name, value) in fields {
        if let Some(sub) = attribute.find_sub(name)
            && sub.mutability != Mutability::ReadOnly
            && !value.is_null()
        {
            parts.insert(sub.name.to_owned(), typed(sub, value)?);
        }
    }
    Ok(parts)
}

/// One value or a list of them.
fn elements(attribute: &Attribute, value: &Value) -> Result<Vec<Value>, Fault> {
    let list = value.as_array().map_or(std::slice::from_ref(value), Vec::as_slice);
    list.iter()
        .map(|value| {
            let parts = element(attribute, value)?;
            if !parts.contains_key("value") {
                return Err(Fault::value(format!("a value of {} is missing", attribute.name)));
            }
            Ok(Value::Object(parts))
        })
        .collect()
}

fn fixed(sub: &Attribute) -> Fault {
    Fault::mutability(format!("{} of a value that is there cannot be changed", sub.name))
}

/// An operation on a list as a whole, or on one part of all its values.
fn of_all(list: &mut Vec<Value>, op: Op, target: &Target, value: &Value) -> Result<(), Fault> {
    let attribute = target.attribute;
    match (op, target.sub) {
        // Entra ID names the values to remove here, not in the path.
        (Op::Remove, None) if !value.is_null() => {
            let gone = elements(attribute, value)?;
            let gone: std::collections::HashSet<&str> =
                gone.iter().filter_map(|value| value["value"].as_str()).collect();
            list.retain(|value| value["value"].as_str().is_none_or(|value| !gone.contains(value)));
        }
        (Op::Remove, None) => list.clear(),
        (Op::Replace, None) => *list = elements(attribute, value)?,
        (Op::Add, None) => list.extend(elements(attribute, value)?),
        (Op::Add, Some(sub)) if sub.name == "value" => list.push(json!({ "value": typed(sub, value)? })),
        (Op::Replace, Some(sub)) if sub.name == "value" && list.is_empty() => {
            list.push(json!({ "value": typed(sub, value)? }));
        }
        (_, Some(sub)) => {
            for item in list {
                change(item, op, sub, value)?;
            }
        }
    }
    Ok(())
}

/// An operation on the values a filter chooses.
fn of_some(
    list: &mut Vec<Value>,
    op: Op,
    target: &Target,
    condition: &Condition,
    filter: &Filter<'_>,
    value: &Value,
) -> Result<(), Fault> {
    let attribute = target.attribute;
    if op == Op::Remove && target.sub.is_none() {
        // Nobody there to remove is no error (RFC 7644, 3.5.2.2).
        list.retain(|item| !condition.holds(item));
        return Ok(());
    }
    // The value of what is chosen as a whole.
    let given = if target.sub.is_none() { element(attribute, value)? } else { Map::new() };
    let mut found = false;
    for item in list.iter_mut().filter(|item| condition.holds(item)) {
        found = true;
        match target.sub {
            Some(sub) => change(item, op, sub, value)?,
            None if op == Op::Replace => {
                if !given.contains_key("value") {
                    return Err(Fault::value(format!("a value of {} is missing", attribute.name)));
                }
                *item = Value::Object(given.clone());
            }
            None => {
                for (name, value) in &given {
                    if let Some(sub) = attribute.find_sub(name) {
                        change(item, op, sub, value)?;
                    }
                }
            }
        }
    }
    if found || op == Op::Remove {
        return Ok(());
    }
    // Added is a value as the filter describes it, where it says which: `emails[type eq "work"].value`.
    let mut new = Map::new();
    if op == Op::Replace || !described(filter, attribute, &mut new) {
        return Err(Fault { kind: "noTarget", detail: format!("no value of {} is as the path says", attribute.name) });
    }
    new.extend(given);
    if let Some(sub) = target.sub {
        new.insert(sub.name.to_owned(), typed(sub, value)?);
    }
    if !new.contains_key("value") {
        return Err(Fault::value(format!("a value of {} is missing", attribute.name)));
    }
    list.push(Value::Object(new));
    Ok(())
}

/// One part of a value in a list.
fn change(item: &mut Value, op: Op, sub: &Attribute, value: &Value) -> Result<(), Fault> {
    let new = if op == Op::Remove { Value::Null } else { typed(sub, value)? };
    if item[sub.name] == new {
        return Ok(());
    }
    if sub.mutability == Mutability::Immutable && !item[sub.name].is_null() {
        return Err(fixed(sub));
    }
    if let Some(parts) = item.as_object_mut() {
        parts.insert(sub.name.to_owned(), new);
    }
    Ok(())
}

/// The parts a filter gives a value: only comparisons with `eq`, all of which hold.
fn described(filter: &Filter<'_>, attribute: &Attribute, parts: &mut Map<String, Value>) -> bool {
    match filter {
        Filter::All(each) => each.iter().all(|part| described(part, attribute, parts)),
        Filter::Compare(Name { attribute: name, .. }, Operator::Equal, literal) => {
            let Some(sub) = attribute.find_sub(name) else { return false };
            let value = match literal {
                Literal::Text(text) => Value::from(text.as_str()),
                Literal::Boolean(flag) => Value::from(*flag),
                Literal::Null | Literal::Number => return false,
            };
            parts.insert(sub.name.to_owned(), value).is_none()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(operations: Value) -> Result<Vec<String>, Fault> {
        let current = json!({ "id": "g", "displayName": "Team", "members": [{ "value": "a", "type": "User" }, { "value": "b", "type": "User" }] });
        let body = json!({ "schemas": [PATCH], "Operations": operations });
        let draft = Draft::patched(Kind::Group, current, &super::operations(&body)?)?;
        Ok(draft.values("members").map(str::to_owned).collect())
    }

    #[test]
    fn values_chosen_by_a_filter() {
        let on = |op: &str, path: &str, value: Value| group(json!([{ "op": op, "path": path, "value": value }]));
        let kind = |result: Result<Vec<String>, Fault>| result.unwrap_err().kind;
        assert_eq!(on("remove", r#"members[value eq "a"]"#, Value::Null).unwrap(), ["b"]);
        assert_eq!(on("remove", r#"members[value eq "x"]"#, Value::Null).unwrap(), ["a", "b"]);
        assert_eq!(on("remove", r#"members[not (value eq "a")]"#, Value::Null).unwrap(), ["a"]);
        assert_eq!(on("replace", r#"members[value eq "a"]"#, json!({ "value": "c" })).unwrap(), ["c", "b"]);
        assert_eq!(on("add", r#"members[value eq "c"]"#, json!({})).unwrap(), ["a", "b", "c"]);
        assert_eq!(kind(on("add", r#"members[value sw "c"]"#, json!({}))), "noTarget");
        assert_eq!(kind(on("replace", r#"members[value eq "c"]"#, json!({ "value": "d" }))), "noTarget");
        assert_eq!(kind(on("replace", r#"members[value eq "a"].value"#, json!("d"))), "mutability");
        assert_eq!(kind(on("replace", r#"members[value eq "a"].display"#, json!("d"))), "mutability");
        assert_eq!(kind(on("replace", "members.value", json!("d"))), "mutability");
        assert_eq!(kind(on("add", "members", json!(["a"]))), "invalidValue");
        assert_eq!(kind(on("add", "userName", json!("a"))), "invalidPath");
        assert_eq!(kind(on("remove", "displayName", Value::Null)), "mutability");
        assert_eq!(kind(on("replace", "id", json!("h"))), "mutability");
        assert_eq!(kind(on("replace", r#"displayName[value eq "x"]"#, json!("h"))), "invalidPath");
        assert_eq!(kind(on("remove", "members[value eq]", Value::Null)), "invalidFilter");
    }

    /// Each operation finds what the one before it left.
    #[test]
    fn one_after_the_other() {
        let after = group(json!([
            { "op": "remove", "path": "members" },
            { "op": "add", "path": "members", "value": [{ "value": "c" }, { "value": "d" }] },
            { "op": "remove", "path": r#"members[value eq "c"]"# },
            { "op": "Replace", "value": { "id": "g", "meta": { "version": "1" }, "displayName": "New" } },
        ]));
        assert_eq!(after.unwrap(), ["d"]);
        assert_eq!(group(json!([{ "op": "replace", "value": { "id": "other" } }])).unwrap_err().kind, "mutability");
        assert_eq!(group(json!([{ "op": "remove" }])).unwrap_err().kind, "noTarget");
        assert_eq!(group(json!([{ "op": "add", "path": "members" }])).unwrap_err().kind, "invalidValue");
        assert_eq!(group(json!([{ "op": "move", "path": "members" }])).unwrap_err().kind, "invalidSyntax");
        assert_eq!(group(json!([])).unwrap_err().kind, "invalidSyntax");
    }

    #[test]
    fn names_of_people() {
        let named = |operations: Value| {
            let current = json!({ "userName": "a", "displayName": "Ann", "name": { "formatted": "Ann" } });
            let body = json!({ "schemas": [PATCH], "Operations": operations });
            Draft::patched(Kind::User, current, &super::operations(&body).unwrap()).unwrap().person_name()
        };
        assert_eq!(named(json!([{ "op": "replace", "path": "name.familyName", "value": "Lee" }])), None);
        assert_eq!(
            named(json!([{ "op": "replace", "path": "name", "value": { "givenName": "Ann", "familyName": "Lee" } }])),
            Some("Ann Lee".into())
        );
        assert_eq!(
            named(json!([{ "op": "add", "value": { "name.formatted": "A. Lee", "name.givenName": "Ann" } }])),
            Some("A. Lee".into())
        );
        assert_eq!(
            named(json!([{ "op": "replace", "value": { "name": { "formatted": "x" }, "displayName": "Ann L." } }])),
            Some("Ann L.".into())
        );
        assert_eq!(named(json!([{ "op": "replace", "path": "title", "value": "Dr" }])), None);
    }
}
