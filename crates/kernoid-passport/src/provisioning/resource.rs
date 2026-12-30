// SPDX-License-Identifier: AGPL-3.0-or-later
//! What is said of people and groups to a SCIM service (RFC 7643), how what is there is changed into it (RFC 7644, 3.5),
//! and what is read of its answers (RFC 7644, 3.4.2). No requests, no database.
//!
//! Names of attributes and schemas are compared without regard to case (RFC 7643, 2.1); everything a service answers is
//! somebody else's text and taken as such.

use std::collections::{BTreeMap, BTreeSet};

use kernoid_accounts::attributes::{Person, Source};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// Members added or removed in one request.
pub(super) const STEP: usize = 100;
/// The longest id of a service's kernoid keeps.
const MAX_ID: usize = 500;
/// The longest name of an attribute.
const MAX_ATTRIBUTE: usize = 255;
/// Most attributes of a mapping.
pub const MAX_MAPPING: usize = 50;

/// One attribute of a person at the service, and where its value comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mapping {
    /// `displayName`, `name.givenName`, `emails` …, or an attribute of an extension by its URN.
    pub attribute: String,
    pub source: Source,
}

/// What a service is told unless it is set up otherwise.
pub fn default_mapping() -> Vec<Mapping> {
    [
        ("displayName", Source::DisplayName),
        ("name.givenName", Source::GivenName),
        ("name.familyName", Source::FamilyName),
        ("emails", Source::Email),
    ]
    .map(|(attribute, source)| Mapping { attribute: attribute.to_owned(), source })
    .into()
}

/// Attributes of the core schema (RFC 7643, 4.1) with one text as their value.
const TEXTS: [&str; 14] = [
    "displayName",
    "nickName",
    "profileUrl",
    "title",
    "userType",
    "preferredLanguage",
    "locale",
    "timezone",
    "name.formatted",
    "name.familyName",
    "name.givenName",
    "name.middleName",
    "name.honorificPrefix",
    "name.honorificSuffix",
];
/// Those with a list of values. A work address is the account's one; entitlements and roles have no such types.
const TYPED_LISTS: [&str; 4] = ["emails", "phoneNumbers", "ims", "photos"];
const LISTS: [&str; 2] = ["entitlements", "roles"];
/// The extension whose attributes all have one value (RFC 7643, 4.3).
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

/// Where a value stands in a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attribute {
    /// The URN of an extension; the core schema without.
    schema: Option<String>,
    name: String,
    sub: Option<String>,
}

impl Attribute {
    fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_ATTRIBUTE {
            return Err(format!("the name of an attribute has at most {MAX_ATTRIBUTE} bytes"));
        }
        let of_extension = text.get(..4).is_some_and(|start| start.eq_ignore_ascii_case("urn:"));
        let (schema, path) = match text.rsplit_once(':') {
            Some((schema, path)) if of_extension => (Some(schema.to_owned()), path),
            _ => (None, text),
        };
        let (name, sub) = match path.split_once('.') {
            Some((name, sub)) => (name, Some(sub)),
            None => (path, None),
        };
        // `ATTRNAME` of RFC 7643, 2.1.
        let named = |name: &str| {
            name.starts_with(|c: char| c.is_ascii_alphabetic())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        if !named(name) || !sub.is_none_or(named) {
            return Err(format!("{text:?} is not the name of a SCIM attribute"));
        }
        if [Some(name), sub].into_iter().flatten().any(|name| name.eq_ignore_ascii_case("password")) {
            return Err("a password is never sent".into());
        }
        if let Some(schema) = &schema {
            let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'-' | b'_' | b'+' | b'/');
            if schema.split(':').count() < 3 || schema.split(':').any(str::is_empty) || !schema.bytes().all(plain) {
                return Err(format!("{schema:?} is not the URN of a schema"));
            }
            if schema.get(..USER.len()).is_some_and(|start| start.eq_ignore_ascii_case(USER)) {
                return Err("an attribute of the core schema is named without its URN".into());
            }
        }
        Ok(Self { schema, name: name.to_owned(), sub: sub.map(str::to_owned) })
    }

    /// As a path of PATCH (RFC 7644, 3.10).
    fn path(&self) -> String {
        let mut path = self.schema.as_ref().map(|schema| format!("{schema}:")).unwrap_or_default();
        path.push_str(&self.name);
        if let Some(sub) = &self.sub {
            path.push('.');
            path.push_str(sub);
        }
        path
    }

    fn of<'v>(&self, resource: &'v Value) -> Option<&'v Value> {
        let holder = match &self.schema {
            Some(schema) => member(resource, schema)?,
            None => resource,
        };
        let value = member(holder, &self.name)?;
        match &self.sub {
            Some(sub) => member(value, sub),
            None => Some(value),
        }
    }

    fn put(&self, resource: &mut Map<String, Value>, value: Value) {
        let holder = match &self.schema {
            Some(schema) => object_in(resource, schema),
            None => resource,
        };
        match &self.sub {
            Some(sub) => set(object_in(holder, &self.name), sub, value),
            None => set(holder, &self.name, value),
        }
    }

    fn take(&self, resource: &mut Map<String, Value>) {
        let mut holder = resource;
        for step in [self.schema.as_ref(), self.sub.as_ref().map(|_| &self.name)].into_iter().flatten() {
            let Some(key) = key_of(holder, step) else { return };
            let Some(Value::Object(inner)) = holder.get_mut(&key) else { return };
            holder = inner;
        }
        if let Some(key) = key_of(holder, self.sub.as_ref().unwrap_or(&self.name)) {
            holder.remove(&key);
        }
    }

    fn is_typed_list(&self) -> bool {
        self.schema.is_none() && TYPED_LISTS.contains(&self.name.as_str())
    }

    fn is_list(&self) -> bool {
        self.schema.is_none() && LISTS.contains(&self.name.as_str())
    }

    /// Whether several values have a place here. What another extension's attribute takes is not known: it is let through.
    fn takes_several(&self) -> bool {
        match &self.schema {
            Some(schema) => self.sub.is_none() && !schema.eq_ignore_ascii_case(ENTERPRISE),
            None => self.is_list(),
        }
    }

    /// The values as this attribute has them; `None`: there is none.
    fn value(&self, source: &Source, values: Vec<String>) -> Option<Value> {
        if values.is_empty() {
            return None;
        }
        Some(if self.is_typed_list() {
            let first = |n| if n == 0 { json!(true) } else { json!(false) };
            values
                .into_iter()
                .enumerate()
                .map(|(n, value)| json!({ "value": value, "type": "work", "primary": first(n) }))
                .collect()
        } else if self.is_list() {
            values.into_iter().map(|value| json!({ "value": value })).collect()
        } else if source.is_list() {
            values.into()
        } else {
            values.into_iter().next()?.into()
        })
    }
}

fn key_of(object: &Map<String, Value>, name: &str) -> Option<String> {
    object.keys().find(|key| key.eq_ignore_ascii_case(name)).cloned()
}

fn set(object: &mut Map<String, Value>, name: &str, value: Value) {
    let key = key_of(object, name).unwrap_or_else(|| name.to_owned());
    object.insert(key, value);
}

fn object_in<'o>(object: &'o mut Map<String, Value>, name: &str) -> &'o mut Map<String, Value> {
    let key = key_of(object, name).unwrap_or_else(|| name.to_owned());
    let inner = object.entry(key).or_insert_with(|| Value::Object(Map::new()));
    if !inner.is_object() {
        *inner = Value::Object(Map::new());
    }
    inner.as_object_mut().expect("made one just now")
}

/// A member of an object by its name, whatever its case.
pub(super) fn member<'v>(value: &'v Value, name: &str) -> Option<&'v Value> {
    let object = value.as_object()?;
    object.get(name).or_else(|| object.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value))
}

/// Refuses a mapping no service could be sent; the position says which of its attributes is at fault.
pub(super) fn check_mapping(mapping: &[Mapping]) -> Result<(), (usize, String)> {
    if mapping.len() > MAX_MAPPING {
        return Err((MAX_MAPPING, format!("at most {MAX_MAPPING} attributes are mapped")));
    }
    let mut seen: BTreeMap<String, BTreeSet<Option<String>>> = BTreeMap::new();
    for (position, Mapping { attribute, source }) in mapping.iter().enumerate() {
        let refused = |reason: String| Err((position, reason));
        let parsed = Attribute::parse(attribute).map_err(|reason| (position, reason))?;
        if let Source::Roles = source {
            return refused("roles belong to projects: a connected service has none".into());
        }
        if parsed.schema.is_none() {
            let path = parsed.path();
            let always = ["userName", "active", "externalId", "id", "schemas", "meta"];
            if always.iter().any(|name| name.eq_ignore_ascii_case(&path)) {
                return refused(format!("{path} is always sent as kernoid has it"));
            }
            let list = parsed.sub.is_none() && (parsed.is_typed_list() || parsed.is_list());
            if !TEXTS.contains(&path.as_str()) && !list {
                let extension = "an attribute of an extension is named by its URN";
                return refused(format!("{path} is no attribute of the core schema kernoid sends; {extension}"));
            }
        }
        if source.is_list() && !parsed.takes_several() {
            return refused(format!("{attribute} has one value, {} are several", source.as_str()));
        }
        let place = format!("{}:{}", parsed.schema.as_deref().unwrap_or_default(), parsed.name).to_ascii_lowercase();
        let subs = seen.entry(place).or_default();
        let whole = parsed.sub.is_none() || subs.contains(&None);
        if !subs.is_empty() && whole || !subs.insert(parsed.sub.as_ref().map(|sub| sub.to_ascii_lowercase())) {
            return refused(format!("{attribute} is mapped twice"));
        }
    }
    Ok(())
}

fn hash(resource: &Value) -> [u8; 32] {
    Sha256::digest(resource.to_string()).into()
}

/// Why a person cannot be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NoUserName;

/// A person as the service is to have them.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct User {
    pub user_name: String,
    pub external_id: String,
    pub active: bool,
    values: Vec<(Attribute, Option<Value>)>,
}

impl User {
    pub fn new(person: &Person, mapping: &[Mapping], active: bool) -> Result<Self, NoUserName> {
        let user_name = person.login.clone().filter(|name| !name.is_empty()).ok_or(NoUserName)?;
        let values = mapping
            .iter()
            .filter_map(|Mapping { attribute, source }| Some((Attribute::parse(attribute).ok()?, source)))
            .map(|(attribute, source)| {
                let value = attribute.value(source, person.values(source, &[]));
                (attribute, value)
            })
            .collect();
        Ok(Self { user_name, external_id: person.id.to_string(), active, values })
    }

    /// The resource to create it with.
    pub fn json(&self) -> Value {
        let mut resource = Map::new();
        self.write(&mut resource);
        Value::Object(resource)
    }

    fn write(&self, resource: &mut Map<String, Value>) {
        set(resource, "userName", json!(self.user_name));
        set(resource, "externalId", json!(self.external_id));
        set(resource, "active", json!(self.active));
        for (attribute, value) in &self.values {
            match value {
                Some(value) => attribute.put(resource, value.clone()),
                None => attribute.take(resource),
            }
        }
        // The core schema first, and an extension where the resource has something of it (RFC 7643, 3).
        let mut schemas = vec![json!(USER)];
        let known = member(&json!({ "s": resource.get("schemas") }), "s").and_then(Value::as_array).cloned();
        let ours = self.values.iter().filter(|(_, value)| value.is_some()).filter_map(|(a, _)| a.schema.as_deref());
        for schema in known.iter().flatten().filter_map(Value::as_str).chain(ours) {
            if !schemas.iter().any(|known| known.as_str().is_some_and(|known| known.eq_ignore_ascii_case(schema))) {
                schemas.push(json!(schema));
            }
        }
        set(resource, "schemas", schemas.into());
    }

    pub fn hash(&self) -> [u8; 32] {
        hash(&self.json())
    }

    /// The operations that make what is `there` this one; none where it is already.
    fn operations(&self, there: &Value) -> Vec<Value> {
        let replace = |path: String, value: Value| json!({ "op": "replace", "path": path, "value": value });
        let mut operations = Vec::new();
        if !text(there, "userName").is_some_and(|name| same_name(name, &self.user_name)) {
            operations.push(replace("userName".into(), json!(self.user_name)));
        }
        if text(there, "externalId") != Some(&self.external_id) {
            operations.push(replace("externalId".into(), json!(self.external_id)));
        }
        if active(there).unwrap_or(true) != self.active {
            operations.push(replace("active".into(), json!(self.active)));
        }
        for (attribute, wanted) in &self.values {
            let found = attribute.of(there).filter(|value| !is_empty(value));
            match (wanted, found) {
                (None, Some(_)) => operations.push(json!({ "op": "remove", "path": attribute.path() })),
                (Some(wanted), found) if !found.is_some_and(|found| same(attribute, wanted, found)) => {
                    operations.push(replace(attribute.path(), wanted.clone()));
                }
                _ => {}
            }
        }
        operations
    }

    /// Whether the service has it as it is to be.
    pub fn is(&self, there: &Value) -> bool {
        self.operations(there).is_empty()
    }

    /// The PATCH that changes what is `there`, if anything differs.
    pub fn patch(&self, there: &Value) -> Option<Value> {
        let operations = self.operations(there);
        (!operations.is_empty()).then(|| patch(operations))
    }

    /// The whole resource for PUT: what is `there`, changed – so that what the service knows besides stays.
    pub fn put(&self, there: &Value) -> Value {
        let mut resource = kept(there);
        self.write(&mut resource);
        Value::Object(resource)
    }
}

/// What is `there` without what only the service sets.
fn kept(there: &Value) -> Map<String, Value> {
    let mut resource = there.as_object().cloned().unwrap_or_default();
    resource.retain(|key, _| !["meta", "groups", "password"].iter().any(|own| key.eq_ignore_ascii_case(own)));
    resource
}

/// That somebody is no longer active, as PATCH and as PUT.
pub(super) fn deactivation() -> Value {
    patch(vec![json!({ "op": "replace", "path": "active", "value": false })])
}

pub(super) fn deactivated(there: &Value) -> Value {
    let mut resource = kept(there);
    set(&mut resource, "active", json!(false));
    Value::Object(resource)
}

fn patch(operations: Vec<Value>) -> Value {
    json!({ "schemas": [PATCH], "Operations": operations })
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(list) => list.is_empty(),
        Value::String(text) => text.is_empty(),
        _ => false,
    }
}

fn same_name(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}

/// Whether a value there says the same: services add members of their own to the values of lists, and may change the
/// case of addresses.
fn same(attribute: &Attribute, wanted: &Value, found: &Value) -> bool {
    if !attribute.is_typed_list() && !attribute.is_list() {
        return match (wanted.as_array(), found.as_array()) {
            (Some(wanted), Some(found)) => wanted.len() == found.len() && wanted.iter().all(|one| found.contains(one)),
            _ => wanted == found,
        };
    }
    let values = |value: &Value| -> Vec<String> {
        let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
        let mut values: Vec<String> = list
            .iter()
            .filter_map(|one| text(one, "value").or(one.as_str()))
            .map(|value| if attribute.name == "emails" { value.to_lowercase() } else { value.to_owned() })
            .collect();
        values.sort();
        values.dedup();
        values
    };
    values(wanted) == values(found)
}

pub(super) fn text<'v>(resource: &'v Value, name: &str) -> Option<&'v str> {
    member(resource, name)?.as_str()
}

/// `active`, also as the text some services answer with.
pub(super) fn active(resource: &Value) -> Option<bool> {
    match member(resource, "active")? {
        Value::Bool(active) => Some(*active),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// The id a service gives something, if kernoid can use it: it is kept, and becomes one segment of a path – which `.` and
/// `..` cannot be, however they are written.
pub(super) fn id(resource: &Value) -> Option<&str> {
    text(resource, "id").filter(|id| usable_id(id))
}

fn usable_id(id: &str) -> bool {
    (1..=MAX_ID).contains(&id.len()) && !id.chars().any(char::is_control) && id != "." && id != ".."
}

/// Whose object it says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Whose {
    Ours,
    /// It carries another identifier.
    Others,
    Nobodys,
}

pub(super) fn whose(resource: &Value, object: Uuid) -> Whose {
    match text(resource, "externalId").filter(|id| !id.is_empty()) {
        None => Whose::Nobodys,
        Some(id) if id.eq_ignore_ascii_case(&object.to_string()) => Whose::Ours,
        Some(_) => Whose::Others,
    }
}

/// `attribute eq "value"` (RFC 7644, 3.4.2.2), the value a JSON string.
pub(super) fn filter(attribute: &str, value: &str) -> String {
    format!("{attribute} eq {}", json!(value))
}

/// Those of an answer to such a filter that do fit: a service may not know the filter and answer with everyone.
pub(super) fn fitting<'v>(page: &'v Page, attribute: &str, value: &str) -> Vec<&'v Value> {
    let fits = |found: &str| match attribute {
        "externalId" => found.eq_ignore_ascii_case(value),
        _ => same_name(found, value),
    };
    let mut ids = BTreeSet::new();
    page.resources
        .iter()
        .filter(|resource| text(resource, attribute).is_some_and(fits))
        .filter(|resource| id(resource).is_some_and(|id| ids.insert(id.to_owned())))
        .collect()
}

/// A page of a list (RFC 7644, 3.4.2).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Page {
    /// How many there are, as the service says.
    pub total: Option<u64>,
    pub resources: Vec<Value>,
}

/// Reads a ListResponse; `None`: it is none.
pub(super) fn page(answer: Value) -> Option<Page> {
    let total = member(&answer, "totalResults").and_then(Value::as_u64);
    let resources = match member(&answer, "Resources") {
        Some(Value::Array(_)) => {
            let Value::Object(answer) = answer else { return None };
            let (_, list) = answer.into_iter().find(|(key, _)| key.eq_ignore_ascii_case("Resources"))?;
            let Value::Array(list) = list else { return None };
            list
        }
        // Left out where there are none.
        None | Some(Value::Null) if total.is_some() => Vec::new(),
        _ => return None,
    };
    Some(Page { total, resources })
}

/// Whether a ServiceProviderConfig (RFC 7643, 5) says that the service takes PATCH.
pub(super) fn can_patch(config: &Value) -> bool {
    let supported = member(config, "patch").and_then(|patch| member(patch, "supported"));
    supported
        .is_some_and(|value| value == &json!(true) || value.as_str().is_some_and(|v| v.eq_ignore_ascii_case("true")))
}

/// A group as the service is to have it: its members by the ids they have there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Group {
    pub name: String,
    pub external_id: String,
    pub members: BTreeSet<String>,
}

fn members_value<'m>(members: impl IntoIterator<Item = &'m String>) -> Value {
    members.into_iter().map(|id| json!({ "value": id })).collect()
}

impl Group {
    /// The resource with at most `most` of its members.
    pub fn json(&self, most: usize) -> Value {
        json!({
            "schemas": [GROUP],
            "displayName": self.name,
            "externalId": self.external_id,
            "members": members_value(self.members.iter().take(most)),
        })
    }

    pub fn hash(&self) -> [u8; 32] {
        hash(&self.json(usize::MAX))
    }

    /// The PATCHes that add its members from the `from`th on.
    pub fn adding(&self, from: usize) -> Vec<Value> {
        let rest: Vec<_> = self.members.iter().skip(from).collect();
        rest.chunks(STEP).map(|step| patch(vec![add(step.iter().copied())])).collect()
    }

    /// The PATCHes that make what is `there` this one, in steps.
    pub fn patches(&self, there: &Value) -> Vec<Value> {
        let mut first = Vec::new();
        let replace = |path: &str, value: Value| json!({ "op": "replace", "path": path, "value": value });
        if text(there, "displayName") != Some(&self.name) {
            first.push(replace("displayName", json!(self.name)));
        }
        if text(there, "externalId") != Some(&self.external_id) {
            first.push(replace("externalId", json!(self.external_id)));
        }
        let mut patches = Vec::new();
        match members(there) {
            Some(found) => {
                let gone: Vec<_> = found.difference(&self.members).collect();
                let new: Vec<_> = self.members.difference(&found).collect();
                // Who is new first: a group is never emptier in between than before and after.
                patches.extend(new.chunks(STEP).map(|step| vec![add(step.iter().copied())]));
                patches.extend(gone.chunks(STEP).map(|step| {
                    step.iter()
                        .map(|id| json!({ "op": "remove", "path": format!("members[value eq {}]", json!(id)) }))
                        .collect()
                }));
            }
            // None, or the service does not say: the first are put in place of whoever is there.
            None if !self.members.is_empty() => {
                patches.push(vec![replace("members", members_value(self.members.iter().take(STEP)))]);
                let rest: Vec<_> = self.members.iter().skip(STEP).collect();
                patches.extend(rest.chunks(STEP).map(|step| vec![add(step.iter().copied())]));
            }
            None => {}
        }
        match patches.first_mut() {
            Some(operations) => {
                first.append(operations);
                *operations = first;
            }
            None if !first.is_empty() => patches.push(first),
            None => {}
        }
        patches.into_iter().map(patch).collect()
    }

    /// The whole resource for PUT; `None` where it is as it is to be.
    pub fn put(&self, there: &Value) -> Option<Value> {
        if self.patches(there).is_empty() {
            return None;
        }
        let mut resource = kept(there);
        for (name, value) in self.json(usize::MAX).as_object().into_iter().flatten() {
            set(&mut resource, name, value.clone());
        }
        Some(Value::Object(resource))
    }
}

fn add<'m>(members: impl IntoIterator<Item = &'m String>) -> Value {
    json!({ "op": "add", "path": "members", "value": members_value(members) })
}

/// The members a group has there; `None` where the answer names none.
fn members(there: &Value) -> Option<BTreeSet<String>> {
    let list = member(there, "members")?.as_array()?;
    let ids: BTreeSet<_> =
        list.iter().filter_map(|one| text(one, "value").or(one.as_str())).map(str::to_owned).collect();
    (!ids.is_empty()).then_some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ada() -> Person {
        Person {
            id: Uuid::from_u128(7),
            tenant: Uuid::nil(),
            active: true,
            login: Some("ada@example.org".into()),
            username: None,
            email: Some("ada@example.org".into()),
            display_name: "Ada Lovelace".into(),
            language: None,
            external_id: None,
            groups: vec!["Maths".into(), "Engines".into()],
        }
    }

    fn map(list: &[(&str, Source)]) -> Vec<Mapping> {
        list.iter().map(|(name, source)| Mapping { attribute: (*name).into(), source: source.clone() }).collect()
    }

    #[test]
    fn a_person_is_said_as_the_mapping_has_it() {
        let mut mapping = default_mapping();
        mapping.extend(map(&[
            ("preferredLanguage", Source::Language),
            ("roles", Source::Groups),
            (&format!("{ENTERPRISE}:department"), Source::Fixed("R&D".into())),
            (&format!("{ENTERPRISE}:manager.value"), Source::Fixed("1".into())),
            ("urn:example:service:User:teams", Source::Groups),
        ]));
        check_mapping(&mapping).unwrap();
        let user = User::new(&ada(), &mapping, true).unwrap();
        let expected = json!({
            "schemas": [USER, ENTERPRISE, "urn:example:service:User"],
            "userName": "ada@example.org",
            "externalId": "00000000-0000-0000-0000-000000000007",
            "active": true,
            "displayName": "Ada Lovelace",
            "name": { "givenName": "Ada", "familyName": "Lovelace" },
            "emails": [{ "value": "ada@example.org", "type": "work", "primary": true }],
            "roles": [{ "value": "Maths" }, { "value": "Engines" }],
            ENTERPRISE: { "department": "R&D", "manager": { "value": "1" } },
            "urn:example:service:User": { "teams": ["Maths", "Engines"] },
        });
        assert_eq!(user.json(), expected);
        assert!(user.is(&expected), "{:?}", user.operations(&expected));
        assert_eq!(user.hash(), User::new(&ada(), &mapping, true).unwrap().hash());
        assert_ne!(user.hash(), User::new(&ada(), &mapping, false).unwrap().hash());
        assert_eq!(User::new(&Person { login: None, ..ada() }, &mapping, true), Err(NoUserName));
    }

    #[test]
    fn a_mapping_names_attributes_there_are_once() {
        let position = |list: &[(&str, Source)]| check_mapping(&map(list)).unwrap_err().0;
        let name = || Source::DisplayName;
        for wrong in [
            "",
            "userName",
            "username",
            "active",
            "id",
            "meta",
            "schemas",
            "password",
            "groups",
            "addresses",
            "nick name",
            "name",
            "name.given.name",
            "emails.value",
            "1st",
            "urn:x",
            "urn::x:y",
            "urn:a:b:",
            "urn:a:b:password",
            "URN:a:b:Password",
            "urn:a:b:x.password",
            "urn:a b:c:d",
            "urn:ietf:params:scim:schemas:core:2.0:User:title",
        ] {
            let refused = check_mapping(&map(&[("title", name()), (wrong, name())]));
            assert_eq!(refused.map_err(|(position, _)| position), Err(1), "{wrong}");
        }
        assert_eq!(position(&[("title", Source::Groups)]), 0);
        assert_eq!(position(&[("emails", Source::Groups)]), 0);
        assert_eq!(position(&[("roles", Source::Roles)]), 0);
        assert_eq!(position(&[(&format!("{ENTERPRISE}:department"), Source::Groups)]), 0);
        assert_eq!(position(&[("title", name()), ("title", name())]), 1);
        let manager = format!("{ENTERPRISE}:manager");
        let value = format!("{ENTERPRISE}:Manager.value");
        assert_eq!(position(&[(&manager, name()), (&value, name())]), 1);
        assert_eq!(position(&[(&value, name()), (&manager, name())]), 1);
        let many: Vec<_> = (0..=MAX_MAPPING).map(|n| (format!("urn:a:b:x{n}"), name())).collect();
        let many: Vec<_> = many.iter().map(|(attribute, source)| (attribute.as_str(), source.clone())).collect();
        assert_eq!(position(&many), MAX_MAPPING);
        check_mapping(&map(&many[1..])).unwrap();
    }

    #[test]
    fn only_what_differs_is_changed() {
        let mapping = [default_mapping(), map(&[("title", Source::Username), ("locale", Source::Language)])].concat();
        let user = User::new(&ada(), &mapping, true).unwrap();
        // As a service answers: names in another case, members of its own, addresses in lower case.
        let mut there = json!({
            "id": "1", "UserName": "Ada@Example.org", "externalid": user.external_id, "Active": "True",
            "displayName": "Ada Lovelace", "name": { "formatted": "?", "givenName": "Ada", "familyName": "Lovelace" },
            "emails": [{ "value": "ADA@example.org", "display": "x" }], "locale": "", "meta": { "version": "3" },
        });
        assert_eq!(user.patch(&there), None);
        there["title"] = json!("Countess");
        there["name"]["familyName"] = json!("Byron");
        there["emails"][0]["value"] = json!("other@example.org");
        there["Active"] = json!(false);
        assert_eq!(
            user.patch(&there).unwrap()["Operations"],
            json!([
                { "op": "replace", "path": "active", "value": true },
                { "op": "replace", "path": "name.familyName", "value": "Lovelace" },
                { "op": "replace", "path": "emails",
                  "value": [{ "value": "ada@example.org", "type": "work", "primary": true }] },
                { "op": "remove", "path": "title" },
            ])
        );
        // PUT keeps what the service knows besides, and leaves out what is its own.
        there["nickName"] = json!("Enchantress");
        there["groups"] = json!([{ "value": "9" }]);
        let put = user.put(&there);
        assert_eq!((&put["nickName"], &put["Active"], &put["id"]), (&json!("Enchantress"), &json!(true), &json!("1")));
        assert_eq!(put["name"], json!({ "formatted": "?", "givenName": "Ada", "familyName": "Lovelace" }));
        assert!(["meta", "groups", "title", "active"].iter().all(|name| put.get(name).is_none()), "{put}");
        assert!(user.is(&put));
        assert_eq!(deactivated(&there)["Active"], json!(false));
    }

    #[test]
    fn nonsense_from_a_service_is_not_taken() {
        let user = User::new(&ada(), &default_mapping(), true).unwrap();
        for nonsense in [json!(null), json!([]), json!("x"), json!({ "name": 3, "emails": "x", "active": [] })] {
            assert!(!user.is(&nonsense));
            assert!(user.is(&user.put(&nonsense)), "{nonsense}");
            assert_eq!(id(&nonsense), None);
        }
        for bad in ["", ".", "..", "a\nb", "\u{0}", &"x".repeat(MAX_ID + 1)] {
            assert_eq!(id(&json!({ "id": bad })), None, "{bad:?}");
        }
        assert_eq!(id(&json!({ "id": 7 })), None);
        assert_eq!(id(&json!({ "id": "../Users/1" })), Some("../Users/1"));
    }

    #[test]
    fn lists_are_read_as_they_come() {
        let read = |value: Value| page(value).map(|page| (page.total, page.resources.len()));
        assert_eq!(read(json!({ "totalResults": 2, "Resources": [{}, {}] })), Some((Some(2), 2)));
        assert_eq!(read(json!({ "totalresults": 0 })), Some((Some(0), 0)));
        assert_eq!(read(json!({ "resources": [{}] })), Some((None, 1)));
        for none in [json!({}), json!([]), json!({ "Resources": {}, "totalResults": 1 }), json!({ "totalResults": -1 })]
        {
            assert_eq!(read(none.clone()), None, "{none}");
        }
    }

    #[test]
    fn a_filter_the_service_ignores_finds_nobody_else() {
        let list = page(json!({ "totalResults": 9, "Resources": [
            { "id": "1", "userName": "bob@example.org" }, { "id": "2", "userName": "ADA@example.org" },
            { "id": "2", "userName": "ada@example.org" }, { "id": "..", "userName": "ada@example.org" }, { "id": "3" },
        ] }))
        .unwrap();
        let found = fitting(&list, "userName", "ada@example.org");
        assert_eq!(found.iter().map(|user| id(user).unwrap()).collect::<Vec<_>>(), ["2"]);
        assert_eq!(filter("userName", "a\"b\\c"), r#"userName eq "a\"b\\c""#);
    }

    #[test]
    fn whose_an_object_is() {
        let object = Uuid::from_u128(7);
        let of = |external: Value| whose(&json!({ "externalId": external }), object);
        assert_eq!(of(json!(object.to_string().to_uppercase())), Whose::Ours);
        assert_eq!(of(json!("8")), Whose::Others);
        assert_eq!([of(json!("")), of(json!(null))], [Whose::Nobodys; 2]);
    }

    fn group(members: std::ops::Range<usize>) -> Group {
        let members = members.map(|n| format!("m{n:04}")).collect();
        Group { name: "Maths".into(), external_id: Uuid::nil().to_string(), members }
    }

    /// What a service does with these PATCHes.
    fn applied(patches: &[Value], start: &[String]) -> BTreeSet<String> {
        let mut members: BTreeSet<String> = start.iter().cloned().collect();
        for operation in patches.iter().flat_map(|patch| patch["Operations"].as_array().unwrap()) {
            let ids = || operation["value"].as_array().unwrap().iter().map(|m| m["value"].as_str().unwrap().to_owned());
            match (operation["op"].as_str().unwrap(), operation["path"].as_str().unwrap()) {
                ("add", "members") => members.extend(ids()),
                ("replace", "members") => members = ids().collect(),
                ("remove", path) => {
                    let id = path.strip_prefix("members[value eq ").unwrap().strip_suffix(']').unwrap();
                    assert!(members.remove(&serde_json::from_str::<String>(id).unwrap()));
                }
                ("replace", _) => {}
                other => panic!("{other:?}"),
            }
        }
        members
    }

    #[test]
    fn members_change_in_steps() {
        let wanted = group(50..350);
        let old: Vec<_> = group(0..260).members.into_iter().collect();
        let there = |members: &[String]| {
            let members: Vec<_> = members.iter().map(|id| json!({ "value": id, "display": "x" })).collect();
            json!({ "displayName": "Math", "externalId": wanted.external_id, "members": members })
        };
        let patches = wanted.patches(&there(&old));
        assert_eq!(patches.len(), 2);
        assert_eq!(patches[0]["Operations"][0], json!({ "op": "replace", "path": "displayName", "value": "Maths" }));
        assert_eq!(applied(&patches, &old), wanted.members);
        // Nobody there, or a service that does not say.
        let patches = wanted.patches(&json!({ "displayName": "Maths" }));
        assert_eq!(patches.len(), 3);
        assert_eq!(applied(&patches, &old), wanted.members);
        assert!(patches.iter().all(|patch| patch.to_string().matches("\"value\":\"m").count() <= STEP));
        // Created with the first, the rest added.
        let created: Vec<_> = wanted.members.iter().take(STEP).cloned().collect();
        assert_eq!(wanted.json(STEP)["members"].as_array().unwrap().len(), STEP);
        assert_eq!(applied(&wanted.adding(STEP), &created), wanted.members);
        let all: Vec<_> = wanted.members.iter().cloned().collect();
        let same = json!({ "displayName": "Maths", "externalId": wanted.external_id,
                           "members": all.iter().map(|id| json!({ "value": id })).collect::<Vec<_>>() });
        assert_eq!((wanted.patches(&same).len(), wanted.put(&same)), (0, None));
        assert_eq!(wanted.put(&there(&old)).unwrap()["members"].as_array().unwrap().len(), 300);
    }

    #[test]
    fn what_a_service_can_do() {
        assert!(can_patch(&json!({ "patch": { "supported": true } })));
        assert!(can_patch(&json!({ "Patch": { "Supported": "True" } })));
        for not in [json!({}), json!({ "patch": true }), json!({ "patch": { "supported": false } }), json!(null)] {
            assert!(!can_patch(&not), "{not}");
        }
    }
}
