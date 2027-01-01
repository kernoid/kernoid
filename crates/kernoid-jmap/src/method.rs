// SPDX-License-Identifier: AGPL-3.0-or-later
//! The standard methods (RFC 8620, 5), once for every data type: what `*/get`, `*/changes`, `*/query` and `*/set`
//! read from their arguments, check and answer. A data type's own file says what its objects are, who may touch them
//! and what a change does; nothing else.
//!
//! # A new data type
//!
//! 1. **Store:** the type keeps its changes in a journal of its store and answers `kernoid_store::journal::Changes`.
//! 2. **Names:** a line per method in [`Jmap::call`](crate::Jmap), the capability in `CAPABILITIES` and what
//!    the session says of it (`Jmap::capability`, `lib.rs`), the type's name among those pushed (`states.rs`).
//! 3. **Access:** one function on [`Context`] that takes the arguments and answers whose data it is and what the caller
//!    may do with it (as `groupware_access` does); every method begins with it.
//! 4. **`*/get`:** [`Context::get`] reads `ids` and `properties`; [`Get::choose`] picks from what the store gave, or the
//!    method fills [`Found`] itself; [`Found::answer`].
//! 5. **`*/changes`:** [`Since::new`], the store's journal, [`changes`].
//! 6. **`*/query`:** [`filter`] reads the filter and refuses conditions the type does not know, [`matches`] walks it –
//!    the type only answers for one condition –, [`comparators`] reads the sort, [`Page`] cuts and answers.
//! 7. **`*/set`:** [`Set::of_mail`] and its siblings, which give the store to make every change through – with
//!    `ifInState`, it refuses the first one if somebody else was faster –, or [`Set::new`] with the state before;
//!    [`Set::creates`], [`Set::updates`] and [`Set::destroys`] hand out what is asked for, each answered with
//!    [`Set::created`], [`Set::updated`] or [`Set::destroyed`] from a
//!    `Result<_, SetError>` – store errors become a [`SetError`] with `?` –; [`Set::finish`] with the state after. Without
//!    one of the three, [`Set::refuse_creates`] and its siblings. How many objects a call may name is checked before
//!    any method runs (`request.rs`).
//! 8. **Sharing:** `shareWith` through `sharing.rs`.

use kernoid_core::policy::Level;
use std::collections::{HashMap, HashSet};

use jiff::tz::TimeZone;
use kernoid_files::Files;
use kernoid_groupware::Groupware;
use kernoid_mail::Mail;
use kernoid_pim::{time, tz};
use kernoid_store::{expected::Expected, journal::Changes};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    MAX_OBJECTS_IN_GET,
    budget::{Budget, Exceeded},
    request::{Context, MethodError, MethodResult},
};

/// A JSON object.
pub(crate) type Object = Map<String, Value>;

/// Why one object of a `*/set` was refused (RFC 8620, 5.3).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SetError(Object);

impl SetError {
    /// An error of `kind` without words.
    pub fn of(kind: &str) -> Self {
        Self(Map::from_iter([("type".to_owned(), json!(kind))]))
    }

    pub fn new(kind: &str, description: impl Into<String>) -> Self {
        Self::of(kind).with("description", json!(description.into()))
    }

    /// The error with one more member, such as `properties` or `existingId`.
    pub fn with(mut self, member: &str, value: Value) -> Self {
        self.0.insert(member.to_owned(), value);
        self
    }

    pub fn not_found() -> Self {
        Self::of("notFound")
    }

    /// The object is no longer the version this change was worked out from (KPR 0004, 8.2). Whoever changes objects
    /// tries again with `Attempts` before a client sees it.
    pub fn changed() -> Self {
        Self::new(Self::CHANGED, "others keep changing the object: try again")
    }

    const CHANGED: &str = "stateMismatch";

    pub fn is_changed(&self) -> bool {
        self.0.get("type").is_some_and(|kind| kind == Self::CHANGED)
    }

    pub fn forbidden(description: impl Into<String>) -> Self {
        Self::new("forbidden", description)
    }

    /// A policy of the administration does not allow it (KPR 0027, 4): which, and whose.
    pub fn policy(policy: &str, origin: Option<Level>, description: &str) -> Self {
        Self::forbidden(description).with("policy", json!(policy)).with("origin", json!(origin))
    }

    pub fn invalid(description: impl Into<String>) -> Self {
        Self::new("invalidProperties", description)
    }

    /// `invalidProperties`, naming them, if `object` has others than `known`: a property the server does not know is
    /// not left out silently (RFC 8620, 5.3).
    pub fn only(object: &Object, known: &[&str]) -> Result<(), Self> {
        let unknown: Vec<&String> = object.keys().filter(|key| !known.contains(&key.as_str())).collect();
        if unknown.is_empty() {
            return Ok(());
        }
        let names = unknown.iter().map(|key| key.as_str()).collect::<Vec<_>>().join(", ");
        Err(Self::invalid(format!("cannot be set: {names}")).with("properties", json!(unknown)))
    }

    /// A failure of the database or the object storage: logged, never shown to the client.
    pub fn internal(error: &dyn std::fmt::Display) -> Self {
        tracing::warn!(%error, "a JMAP change failed");
        Self::forbidden("the server could not make the change")
    }
}

/// A property that cannot be as it was given: `at` is its name, or the path to a part of it.
pub(crate) fn bad(at: &str, why: impl std::fmt::Display) -> SetError {
    let property = if at.starts_with("header:") { at } else { at.split('/').next().unwrap_or(at) };
    SetError::invalid(format!("{at} {why}")).with("properties", json!([property]))
}

/// The members of the object that `property` is, none but `known`.
pub(crate) fn members<'v>(property: &str, value: &'v Value, known: &[&str]) -> Result<&'v Object, SetError> {
    let object = value.as_object().ok_or_else(|| bad(property, "is an object or null"))?;
    match object.keys().find(|key| !known.contains(&key.as_str())) {
        Some(other) => Err(bad(&format!("{property}/{other}"), "is not known")),
        None => Ok(object),
    }
}

/// The argument `timeZone`, UTC without one.
pub(crate) fn zone_argument(args: &Object) -> Result<TimeZone, MethodError> {
    match args.get("timeZone") {
        None | Some(Value::Null) => Ok(TimeZone::UTC),
        Some(zone) => zone
            .as_str()
            .and_then(tz::iana)
            .ok_or_else(|| MethodError::invalid("timeZone is a time zone of the IANA database")),
    }
}

/// A date in a filter, seconds since 1970: a `LocalDateTime` in the argument `timeZone`, or an instant in UTC.
pub(crate) fn date_in(zone: &TimeZone, value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    let instant = time::parse_local(text).map(|local| time::to_timestamp(zone, local));
    Some(instant.or_else(|| time::parse_utc(text))?.as_second())
}

/// Properties as a client gives them, each of its type: `None` for one it does not give.
pub(crate) struct Given<'o>(pub &'o Object);

impl Given<'_> {
    /// A text, or `null` for none.
    pub fn text(&self, key: &str) -> Result<Option<Option<String>>, SetError> {
        match self.0.get(key) {
            None => Ok(None),
            Some(Value::Null) => Ok(Some(None)),
            Some(Value::String(text)) => Ok(Some(Some(text.clone()))),
            Some(_) => Err(bad(key, "is a string or null")),
        }
    }

    /// The name of something, which is never `null`.
    pub fn name(&self) -> Result<Option<String>, SetError> {
        self.text("name")?.map(|name| name.ok_or_else(|| bad("name", "is a string"))).transpose()
    }

    /// A place in an order; `null` is the default, 0.
    pub fn sort_order(&self) -> Result<Option<i64>, SetError> {
        match self.0.get("sortOrder") {
            None => Ok(None),
            Some(Value::Null) => Ok(Some(0)),
            Some(value) => match value.as_u64().and_then(|order| u32::try_from(order).ok()) {
                Some(order) => Ok(Some(order.into())),
                None => Err(bad("sortOrder", "is a number from 0 to 4294967295")),
            },
        }
    }

    /// A switch; `null` is its default.
    pub fn flag(&self, key: &str, default: bool) -> Result<Option<bool>, SetError> {
        match self.0.get(key) {
            None => Ok(None),
            Some(Value::Null) => Ok(Some(default)),
            Some(Value::Bool(set)) => Ok(Some(*set)),
            Some(_) => Err(bad(key, "is true or false")),
        }
    }
}

impl From<sqlx::Error> for SetError {
    fn from(error: sqlx::Error) -> Self {
        Self::internal(&error)
    }
}

impl From<SetError> for Value {
    fn from(error: SetError) -> Self {
        Value::Object(error.0)
    }
}

/// `accountId`, which every method but `Core/*` and `PushSubscription/*` has.
pub(crate) fn account_id(args: &Object) -> Result<Uuid, MethodError> {
    let id =
        args.get("accountId").and_then(Value::as_str).ok_or_else(|| MethodError::invalid("accountId is required"))?;
    Uuid::parse_str(id).map_err(|_| account_not_found())
}

/// The state is not the one a call wants (`ifInState`, `ifFromInState`).
pub(crate) fn state_mismatch() -> MethodError {
    MethodError::new("stateMismatch", "the state moved on")
}

pub(crate) fn account_not_found() -> MethodError {
    MethodError::new("accountNotFound", "no such account")
}

/// A required argument that is a list of strings.
pub(crate) fn strings(args: &Object, key: &str) -> Result<Vec<String>, MethodError> {
    match args.get(key) {
        Some(Value::Array(list)) => list
            .iter()
            .map(|value| value.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| MethodError::invalid(format!("{key} is a list of strings"))),
        _ => Err(MethodError::invalid(format!("{key} is a list"))),
    }
}

/// The most properties one call may name: each is worked out for every object.
const MAX_PROPERTIES: usize = 500;

/// A required list of ids, each once, as many as a `*/get` takes.
pub(crate) fn ids(args: &Object, key: &str) -> Result<Vec<String>, MethodError> {
    let mut ids = strings(args, key)?;
    if ids.len() > MAX_OBJECTS_IN_GET {
        return Err(MethodError::new("requestTooLarge", format!("at most {MAX_OBJECTS_IN_GET} at once")));
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    Ok(ids)
}

/// The names of properties an argument lists, if it does.
pub(crate) fn properties(args: &Object, key: &str) -> Result<Option<Vec<String>>, MethodError> {
    if matches!(args.get(key), None | Some(Value::Null)) {
        return Ok(None);
    }
    let names = strings(args, key)?;
    if names.len() > MAX_PROPERTIES {
        return Err(MethodError::new("requestTooLarge", format!("at most {MAX_PROPERTIES} {key}")));
    }
    Ok(Some(names))
}

/// Such a list that has a default.
pub(crate) fn properties_or(args: &Object, key: &str, default: &[&str]) -> Result<Vec<String>, MethodError> {
    Ok(properties(args, key)?.unwrap_or_else(|| default.iter().map(|value| (*value).to_owned()).collect()))
}

/// One response of a method.
pub(crate) fn respond(name: &str, response: Value) -> MethodResult {
    Ok(vec![(name.to_owned(), response)])
}

/// An empty object is `null` in an answer (RFC 8620, 5.3).
pub(crate) fn or_null(map: Object) -> Value {
    if map.is_empty() { Value::Null } else { Value::Object(map) }
}

// ---------------------------------------------------------------------------------------------------------------- get

/// What a `*/get` asks for (RFC 8620, 5.1).
pub(crate) struct Get {
    /// The ids, each once; `None` for all.
    pub ids: Option<Vec<String>>,
    /// The properties; `None` for the type's default.
    pub properties: Option<Vec<String>>,
}

impl Context<'_> {
    /// The arguments of a `*/get`, `#creationId`s of this request replaced by the ids they became.
    pub fn get(&self, args: &Object) -> Result<Get, MethodError> {
        let mut get = Get::new(args)?;
        for id in get.ids.iter_mut().flatten() {
            *id = self.created_or(id);
        }
        Ok(get)
    }

    /// The id a `#creationId` of this request became; anything else as it is.
    pub fn created_or(&self, id: &str) -> String {
        let made = id.strip_prefix('#').and_then(|creation| self.created.get(creation));
        made.map_or_else(|| id.to_owned(), Clone::clone)
    }
}

impl Get {
    pub fn new(args: &Object) -> Result<Self, MethodError> {
        let ids = match args.get("ids") {
            None | Some(Value::Null) => None,
            Some(_) => Some(ids(args, "ids")?),
        };
        Ok(Self { ids, properties: properties(args, "properties")? })
    }

    /// The ids, where a type cannot give all of its objects at once.
    pub fn required(self) -> Result<Vec<String>, MethodError> {
        self.ids.ok_or_else(|| MethodError::invalid("ids is required"))
    }

    pub fn properties_or(&self, default: &[&str]) -> Vec<String> {
        self.properties.clone().unwrap_or_else(|| default.iter().map(|property| (*property).to_owned()).collect())
    }

    /// The objects asked for out of `all` the caller may see, in the order of the ids.
    pub fn choose<T>(
        &self,
        all: impl IntoIterator<Item = T>,
        id: impl Fn(&T) -> String,
        object: impl Fn(&T) -> Value,
    ) -> Found {
        let mut found = Found::default();
        match &self.ids {
            None => found.list.extend(all.into_iter().map(|item| object(&item))),
            Some(ids) => {
                let all: HashMap<String, T> = all.into_iter().map(|item| (id(&item), item)).collect();
                for id in ids {
                    match all.get(id) {
                        Some(item) => found.list.push(object(item)),
                        None => found.not_found.push(id.clone()),
                    }
                }
            }
        }
        found
    }

    /// The one object of a type that has only one, `singleton`.
    pub fn singleton(&self, object: Value) -> Found {
        self.choose([object], |_| SINGLETON.to_owned(), Value::clone)
    }
}

/// Every object of a type, asked for without `ids`: as many as one `*/get` answers, or an error (RFC 8620, 5.1).
pub(crate) fn all_ids(ids: impl IntoIterator<Item = Uuid>) -> Result<Vec<String>, MethodError> {
    let ids: Vec<String> = ids.into_iter().take(MAX_OBJECTS_IN_GET + 1).map(|id| id.to_string()).collect();
    if ids.len() > MAX_OBJECTS_IN_GET {
        return Err(MethodError::new("requestTooLarge", format!("more than {MAX_OBJECTS_IN_GET}: name the ids")));
    }
    Ok(ids)
}

/// The id of the only object of its type.
pub(crate) const SINGLETON: &str = "singleton";

/// The objects of a `*/get` and the ids that are none.
#[derive(Default)]
pub(crate) struct Found {
    pub list: Vec<Value>,
    pub not_found: Vec<String>,
}

impl Found {
    /// Adds an object, if the request may hold it.
    pub fn hold(&mut self, budget: &Budget, object: Value) -> Result<(), Exceeded> {
        budget.hold_value(&object)?;
        self.list.push(object);
        Ok(())
    }

    pub fn answer(self, name: &str, account: impl ToString, state: impl ToString) -> MethodResult {
        respond(
            name,
            json!({
                "accountId": account.to_string(),
                "state": state.to_string(),
                "list": self.list,
                "notFound": self.not_found,
            }),
        )
    }

    /// The answer of kernoid's own types that have no state.
    pub fn stateless(self, name: &str, account: impl ToString) -> MethodResult {
        respond(name, json!({ "accountId": account.to_string(), "list": self.list, "notFound": self.not_found }))
    }
}

// ------------------------------------------------------------------------------------------------------------ changes

/// What a `*/changes` asks for (RFC 8620, 5.2).
pub(crate) struct Since {
    pub state: u64,
    pub max: Option<usize>,
}

impl Since {
    pub fn new(args: &Object) -> Result<Self, MethodError> {
        let state = match args.get("sinceState") {
            Some(Value::String(state)) => state
                .parse::<u64>()
                .ok()
                .filter(|state| i64::try_from(*state).is_ok())
                .ok_or_else(|| MethodError::new("cannotCalculateChanges", "unknown state"))?,
            _ => return Err(MethodError::invalid("sinceState is required")),
        };
        let max = match args.get("maxChanges") {
            None | Some(Value::Null) => None,
            Some(max) => Some(
                max.as_u64()
                    .filter(|max| *max > 0)
                    .ok_or_else(|| MethodError::invalid("maxChanges is a positive number"))? as usize,
            ),
        };
        Ok(Self { state, max })
    }
}

/// The answer of a `*/changes`.
pub(crate) fn changes(name: &str, account: impl ToString, changes: Changes) -> MethodResult {
    let ids = |ids: Vec<Uuid>| ids.into_iter().map(|id| id.to_string()).collect::<Vec<_>>();
    respond(
        name,
        json!({
            "accountId": account.to_string(),
            "oldState": changes.old_state.to_string(),
            "newState": changes.new_state.to_string(),
            "hasMoreChanges": changes.has_more_changes,
            "created": ids(changes.created),
            "updated": ids(changes.updated),
            "destroyed": ids(changes.destroyed),
        }),
    )
}

/// The same for types whose counts change by themselves (`updatedProperties`, RFC 8621, 2.2): any property may have.
pub(crate) fn container_changes(name: &str, account: impl ToString, of: Changes) -> MethodResult {
    let mut responses = changes(name, account, of)?;
    responses[0].1["updatedProperties"] = Value::Null;
    Ok(responses)
}

// -------------------------------------------------------------------------------------------------------------- query

/// The `filter` of a query (`Null` for none), its operators and the names of its conditions checked – whatever the
/// store holds: a condition that is not `known` is refused, never left out.
pub(crate) fn filter(args: &Object, known: &[&str]) -> Result<Value, MethodError> {
    fn check(filter: &Value, known: &[&str]) -> Result<(), MethodError> {
        let filter = filter.as_object().ok_or_else(|| MethodError::invalid("a filter is an object"))?;
        let Some(operator) = filter.get("operator") else {
            return match filter.keys().find(|key| !known.contains(&key.as_str())) {
                Some(key) => Err(unsupported_filter(key)),
                None => Ok(()),
            };
        };
        if !matches!(operator.as_str(), Some("AND" | "OR" | "NOT")) {
            return Err(MethodError::invalid("operator is AND, OR or NOT"));
        }
        let conditions = filter.get("conditions").and_then(Value::as_array);
        conditions
            .ok_or_else(|| MethodError::invalid("an operator needs conditions"))?
            .iter()
            .try_for_each(|condition| check(condition, known))
    }
    match args.get("filter") {
        None | Some(Value::Null) => Ok(Value::Null),
        Some(filter) => check(filter, known).map(|()| filter.clone()),
    }
}

/// Whether an object matches a [`filter`] (RFC 8620, 5.5): `condition` answers for one member of a `FilterCondition`,
/// the operators are read here. No filter matches everything.
pub(crate) fn matches(
    filter: &Value,
    condition: &mut dyn FnMut(&str, &Value) -> Result<bool, MethodError>,
) -> Result<bool, MethodError> {
    Ok(decide(filter, &mut |key, value| condition(key, value).map(Some))?.unwrap_or(false))
}

/// What a type answers for one member of a `FilterCondition`: its name and value, `None` if it cannot say yet.
type Condition<'a> = dyn FnMut(&str, &Value) -> Result<Option<bool>, MethodError> + 'a;

/// The same where a condition may be costly to answer: `None` while it is not known, and in the end if the answer
/// depends on it.
pub(crate) fn decide(filter: &Value, condition: &mut Condition<'_>) -> Result<Option<bool>, MethodError> {
    let Some(filter) = filter.as_object() else { return Ok(Some(true)) };
    // All of them, or any of them: the first that decides ends it, then what is not known counts.
    let mut known = true;
    let Some(operator) = filter.get("operator").and_then(Value::as_str) else {
        for (key, value) in filter {
            match condition(key, value)? {
                Some(false) => return Ok(Some(false)),
                answer => known &= answer.is_some(),
            }
        }
        return Ok(known.then_some(true));
    };
    let all = operator == "AND";
    for of in filter.get("conditions").and_then(Value::as_array).into_iter().flatten() {
        match decide(of, condition)? {
            Some(answer) if answer != all => return Ok(Some(operator == "OR")),
            answer => known &= answer.is_some(),
        }
    }
    Ok(known.then_some(operator != "OR"))
}

/// The values the members `keys` have anywhere in a filter – what is looked up once, before the objects are compared.
pub(crate) fn filter_texts(filter: &Value, keys: &[&str], out: &mut Vec<String>) {
    for condition in filter.get("conditions").and_then(Value::as_array).into_iter().flatten() {
        filter_texts(condition, keys, out);
    }
    out.extend(keys.iter().filter_map(|key| filter.get(*key).and_then(Value::as_str)).map(str::to_owned));
}

pub(crate) fn unsupported_filter(key: &str) -> MethodError {
    MethodError::new("unsupportedFilter", format!("no filter {key}"))
}

/// One comparator of a `sort` (RFC 8620, 5.5).
pub(crate) struct Comparator {
    pub property: String,
    pub ascending: bool,
    /// `keyword` of the sorts of emails (RFC 8621, 4.4.2), lower case.
    pub keyword: Option<String>,
}

/// The `sort` of a query; a property that is not `known` is refused.
pub(crate) fn comparators(args: &Object, known: &[&str]) -> Result<Vec<Comparator>, MethodError> {
    let sort = match args.get("sort") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(sort)) => sort,
        Some(_) => return Err(MethodError::invalid("sort is a list")),
    };
    sort.iter()
        .map(|comparator| {
            let property = comparator.get("property").and_then(Value::as_str).unwrap_or_default();
            if !known.contains(&property) {
                return Err(MethodError::new("unsupportedSort", format!("cannot sort by {property:?}")));
            }
            Ok(Comparator {
                property: property.to_owned(),
                ascending: comparator.get("isAscending").and_then(Value::as_bool).unwrap_or(true),
                keyword: comparator.get("keyword").and_then(Value::as_str).map(str::to_lowercase),
            })
        })
        .collect()
}

/// The part of the results a `*/query` asks for: from a position (from the end if negative) or an anchor.
pub(crate) struct Page {
    position: i64,
    pub anchor: Option<String>,
    offset: i64,
    limit: usize,
    total: bool,
}

impl Page {
    pub fn new(args: &Object) -> Result<Self, MethodError> {
        let number = |key: &str| match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value.as_i64().map(Some).ok_or_else(|| MethodError::invalid(format!("{key} is a number"))),
        };
        let limit = match number("limit")? {
            None => usize::MAX,
            Some(limit) => usize::try_from(limit).map_err(|_| MethodError::invalid("limit is not negative"))?,
        };
        Ok(Self {
            position: number("position")?.unwrap_or(0),
            anchor: args.get("anchor").and_then(Value::as_str).map(str::to_owned),
            offset: number("anchorOffset")?.unwrap_or(0),
            limit,
            total: args.get("calculateTotal").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    /// `total` whether asked for or not, where answers always had it.
    pub fn with_total(mut self) -> Self {
        self.total = true;
        self
    }

    /// Where the page starts in `ids`, and what is on it.
    fn cut<'a>(&self, ids: &'a [String]) -> Result<(usize, &'a [String]), MethodError> {
        let start = match &self.anchor {
            Some(anchor) => {
                let at = ids
                    .iter()
                    .position(|id| id == anchor)
                    .ok_or_else(|| MethodError::new("anchorNotFound", "the anchor is not in the results"))?;
                (at as i64).saturating_add(self.offset).max(0) as usize
            }
            None if self.position < 0 => ids.len().saturating_sub(self.position.unsigned_abs() as usize),
            None => self.position as usize,
        };
        let start = start.min(ids.len());
        Ok((start, &ids[start..start.saturating_add(self.limit).min(ids.len())]))
    }

    /// The answer, `ids` being all that match in order. kernoid does not calculate changes of queries.
    pub fn answer(self, name: &str, account: impl ToString, state: impl ToString, ids: &[String]) -> MethodResult {
        let (position, page) = self.cut(ids)?;
        let mut response = json!({
            "accountId": account.to_string(),
            "queryState": state.to_string(),
            "canCalculateChanges": false,
            "position": position,
            "ids": page,
        });
        if self.total {
            response["total"] = json!(ids.len());
        }
        respond(name, response)
    }
}

// ---------------------------------------------------------------------------------------------------------------- set

/// A `*/set` (RFC 8620, 5.3): what it asks for, and what became of it.
#[derive(Default)]
pub(crate) struct Set {
    account: String,
    old_state: Option<String>,
    /// `ifInState`, checked again in the transaction of the first change.
    expected: Option<Expected>,
    create: Vec<(String, Value)>,
    update: Vec<(String, Value)>,
    destroy: Vec<String>,
    created: Object,
    updated: Object,
    destroyed: Vec<String>,
    /// The same, to look an id up: a directory takes thousands of nodes with it.
    gone: HashSet<String>,
    not_created: Object,
    not_updated: Object,
    not_destroyed: Object,
}

impl Set {
    /// The arguments, `state` being the state before; `ifInState` is checked.
    pub fn new(args: &Object, account: impl ToString, state: impl ToString) -> Result<Self, MethodError> {
        let state = state.to_string();
        match args.get("ifInState") {
            None | Some(Value::Null) => {}
            Some(Value::String(expected)) if *expected == state => {}
            Some(_) => return Err(state_mismatch()),
        }
        Ok(Self { old_state: Some(state), ..Self::stateless(args, account)? })
    }

    /// The same for a type whose state is the store's of `account`; what the store has to check with the first change.
    fn of_store(args: &Object, account: Uuid, state: i64) -> Result<(Self, Option<Expected>), MethodError> {
        let mut set = Self::new(args, account, state)?;
        set.expected = args.get("ifInState").filter(|state| !state.is_null()).map(|_| Expected::new(account, state));
        let expected = set.expected.clone();
        Ok((set, expected))
    }

    /// A set in the mail store of `account`, and the store to make its changes through.
    pub async fn of_mail(args: &Object, account: Uuid, mail: &Mail) -> Result<(Self, Mail), MethodError> {
        let (set, expected) = Self::of_store(args, account, mail.state(account).await? as i64)?;
        Ok((set, expected.map_or_else(|| mail.clone(), |expected| mail.expecting(expected))))
    }

    /// The same in the calendars, task lists and address books of `account`.
    pub async fn of_groupware(
        args: &Object,
        account: Uuid,
        groupware: &Groupware,
    ) -> Result<(Self, Groupware), MethodError> {
        let (set, expected) = Self::of_store(args, account, groupware.state(account).await?)?;
        Ok((set, expected.map_or_else(|| groupware.clone(), |expected| groupware.expecting(expected))))
    }

    /// The same in the file store of `account`.
    pub async fn of_files(args: &Object, account: Uuid, files: &Files) -> Result<(Self, Files), MethodError> {
        let (set, expected) = Self::of_store(args, account, files.state(account).await?)?;
        Ok((set, expected.map_or_else(|| files.clone(), |expected| files.expecting(expected))))
    }

    /// The same for kernoid's own types that have no state.
    pub fn stateless(args: &Object, account: impl ToString) -> Result<Self, MethodError> {
        let objects = |key: &str| match args.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Object(objects)) => {
                Ok(objects.iter().map(|(id, object)| (id.clone(), object.clone())).collect())
            }
            Some(_) => Err(MethodError::invalid(format!("{key} is an object or null"))),
        };
        Ok(Self {
            account: account.to_string(),
            create: objects("create")?,
            update: objects("update")?,
            destroy: match args.get("destroy") {
                None | Some(Value::Null) => Vec::new(),
                Some(_) => strings(args, "destroy")?,
            },
            ..Self::default()
        })
    }

    /// What is to be created, by creation id. What is no object is refused here.
    pub fn creates(&mut self) -> Vec<(String, Object)> {
        let mut objects = Vec::with_capacity(self.create.len());
        for (creation, value) in std::mem::take(&mut self.create) {
            match value {
                Value::Object(object) => objects.push((creation, object)),
                _ => drop(self.not_created.insert(creation, SetError::invalid("an object").into())),
            }
        }
        objects
    }

    /// The patches, by id (or `#creationId`). What is no object is refused here.
    pub fn updates(&mut self) -> Vec<(String, Object)> {
        let mut patches = Vec::with_capacity(self.update.len());
        for (id, value) in std::mem::take(&mut self.update) {
            match value {
                Value::Object(patch) => patches.push((id, patch)),
                _ => drop(self.not_updated.insert(id, SetError::new("invalidPatch", "a patch is an object").into())),
            }
        }
        patches
    }

    /// The ids to destroy (or `#creationId`), each once.
    pub fn destroys(&mut self) -> Vec<String> {
        let mut seen = HashSet::new();
        std::mem::take(&mut self.destroy).into_iter().filter(|id| seen.insert(id.clone())).collect()
    }

    /// What became of a creation: the object's properties the client does not know, its `id` among them, which `made`
    /// (`Context::created`) keeps for `#creationId`s to come.
    pub fn created(&mut self, made: &mut HashMap<String, String>, creation: String, result: Result<Value, SetError>) {
        match result {
            Ok(object) => {
                if let Some(id) = object.get("id").and_then(Value::as_str) {
                    made.insert(creation.clone(), id.to_owned());
                }
                self.created.insert(creation, object);
            }
            Err(error) => drop(self.not_created.insert(creation, error.into())),
        }
    }

    pub fn updated(&mut self, id: String, result: Result<(), SetError>) {
        self.updated_with(id, result.map(|()| Value::Null));
    }

    /// The same with the properties the server changed besides.
    pub fn updated_with(&mut self, id: String, result: Result<Value, SetError>) {
        match result {
            Ok(changed) => drop(self.updated.insert(id, changed)),
            Err(error) => drop(self.not_updated.insert(id, error.into())),
        }
    }

    pub fn destroyed(&mut self, id: String, result: Result<(), SetError>) {
        match result {
            Ok(()) => self.also_destroyed([id]),
            Err(error) => drop(self.not_destroyed.insert(id, error.into())),
        }
    }

    /// Objects that went with another one.
    pub fn also_destroyed(&mut self, ids: impl IntoIterator<Item = String>) {
        for id in ids {
            if self.gone.insert(id.clone()) {
                self.destroyed.push(id);
            }
        }
    }

    pub fn is_destroyed(&self, id: &str) -> bool {
        self.gone.contains(id)
    }

    /// For types nobody creates.
    pub fn refuse_creates(&mut self, error: &SetError) {
        let refused =
            std::mem::take(&mut self.create).into_iter().map(|(creation, _)| (creation, error.clone().into()));
        self.not_created.extend(refused);
    }

    /// For types nobody changes.
    pub fn refuse_updates(&mut self, error: &SetError) {
        let refused = std::mem::take(&mut self.update).into_iter().map(|(id, _)| (id, error.clone().into()));
        self.not_updated.extend(refused);
    }

    /// For types nobody destroys.
    pub fn refuse_destroys(&mut self, error: &SetError) {
        let refused = std::mem::take(&mut self.destroy).into_iter().map(|id| (id, error.clone().into()));
        self.not_destroyed.extend(refused);
    }

    /// Whether nothing was refused.
    pub fn all_worked(&self) -> bool {
        self.not_created.is_empty() && self.not_updated.is_empty() && self.not_destroyed.is_empty()
    }

    /// A property the server changed besides, of an object made here or of any other.
    pub fn also_changed(&mut self, id: &str, property: &str, value: Value) {
        let made = self.created.values_mut().find(|object| object.get("id").and_then(Value::as_str) == Some(id));
        let object = match made {
            Some(object) => object,
            None => self.updated.entry(id.to_owned()).or_insert(Value::Null),
        };
        if object.is_null() {
            *object = json!({});
        }
        object[property] = value;
    }

    /// The answer, `state` being the state after.
    pub fn finish(self, name: &str, state: impl ToString) -> MethodResult {
        self.response(name, Some(state.to_string()))
    }

    pub fn finish_stateless(self, name: &str) -> MethodResult {
        self.response(name, None)
    }

    fn response(self, name: &str, new_state: Option<String>) -> MethodResult {
        // Then nothing was changed, whatever the objects were answered.
        if self.expected.as_ref().is_some_and(Expected::is_missed) {
            return Err(state_mismatch());
        }
        debug_assert!(
            self.create.is_empty() && self.update.is_empty() && self.destroy.is_empty(),
            "{name} left something unanswered"
        );
        let mut response = json!({
            "accountId": self.account,
            "created": or_null(self.created),
            "updated": or_null(self.updated),
            "destroyed": if self.destroyed.is_empty() { Value::Null } else { json!(self.destroyed) },
            "notCreated": or_null(self.not_created),
            "notUpdated": or_null(self.not_updated),
            "notDestroyed": or_null(self.not_destroyed),
        });
        if let Some(new_state) = new_state {
            response["oldState"] = json!(self.old_state);
            response["newState"] = json!(new_state);
        }
        respond(name, response)
    }
}

/// What is to be created, parents before what names them as their `parentId` (`#creationId`): JSON objects keep no
/// order. What is left in a circle comes last and fails on its unknown parent.
pub(crate) fn parents_first(mut pending: Vec<(String, Object)>) -> Vec<(String, Object)> {
    let mut ordered = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let waits_for: HashSet<String> = pending.iter().map(|(creation, _)| creation.clone()).collect();
        let (waiting, ready): (Vec<_>, Vec<_>) = pending.into_iter().partition(|(_, object)| {
            let parent = object.get("parentId").and_then(Value::as_str).and_then(|id| id.strip_prefix('#'));
            parent.is_some_and(|parent| waits_for.contains(parent))
        });
        let circle = ready.is_empty();
        ordered.extend(ready);
        pending = waiting;
        if circle {
            ordered.append(&mut pending);
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(value: Value) -> Object {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn a_get_names_each_id_once_and_not_too_many() {
        let get = Get::new(&args(json!({ "ids": ["b", "x", "b", "a"] }))).unwrap();
        let found = get.choose(["a", "b", "c"], |id| (*id).to_owned(), |id| json!({ "id": id }));
        assert_eq!(found.list, [json!({ "id": "b" }), json!({ "id": "a" })]);
        assert_eq!(found.not_found, ["x"]);
        let all = Get::new(&args(json!({ "ids": null }))).unwrap();
        assert_eq!(all.choose(["a", "b"], |id| (*id).to_owned(), |id| json!(id)).list.len(), 2);
        let many: Vec<String> = (0..=MAX_OBJECTS_IN_GET).map(|n| n.to_string()).collect();
        assert_eq!(Get::new(&args(json!({ "ids": many }))).err().unwrap().kind, "requestTooLarge");
        assert_eq!(Get::new(&args(json!({ "ids": [1] }))).err().unwrap().kind, "invalidArguments");
        assert_eq!(Get::new(&args(json!({ "properties": "id" }))).err().unwrap().kind, "invalidArguments");
    }

    #[test]
    fn changes_need_a_state_and_room() {
        let kind = |value| Since::new(&args(value)).err().map(|error| error.kind);
        assert_eq!(kind(json!({ "sinceState": "5", "maxChanges": 3 })), None);
        assert_eq!(kind(json!({ "sinceState": "abc" })), Some("cannotCalculateChanges"));
        assert_eq!(kind(json!({ "sinceState": "18446744073709551615" })), Some("cannotCalculateChanges"));
        assert_eq!(kind(json!({})), Some("invalidArguments"));
        assert_eq!(kind(json!({ "sinceState": "5", "maxChanges": 0 })), Some("invalidArguments"));
        assert_eq!(kind(json!({ "sinceState": "5", "maxChanges": -1 })), Some("invalidArguments"));
    }

    #[test]
    fn filters_combine_and_unknown_members_are_refused() {
        let check = |value: Value| {
            let filter = filter(&args(json!({ "filter": value })), &["is"])?;
            matches(&filter, &mut |_, value| Ok(value.as_bool().unwrap()))
        };
        assert_eq!(check(Value::Null), Ok(true));
        assert_eq!(check(json!({})), Ok(true));
        assert_eq!(check(json!({ "is": true })), Ok(true));
        let (yes, no) = (json!({ "is": true }), json!({ "is": false }));
        for (operator, conditions, result) in [
            ("AND", json!([yes, no]), false),
            ("AND", json!([yes, yes]), true),
            ("OR", json!([no, yes]), true),
            ("OR", json!([no, no]), false),
            ("NOT", json!([no, no]), true),
            ("NOT", json!([no, yes]), false),
        ] {
            assert_eq!(check(json!({ "operator": operator, "conditions": conditions })), Ok(result), "{operator}");
        }
        let kind = |value| check(value).unwrap_err().kind;
        assert_eq!(kind(json!({ "is": false, "other": 1 })), "unsupportedFilter");
        assert_eq!(kind(json!({ "operator": "OR", "conditions": [yes, { "other": 1 }] })), "unsupportedFilter");
        assert_eq!(kind(json!({ "operator": "XOR", "conditions": [] })), "invalidArguments");
        assert_eq!(kind(json!({ "operator": "AND" })), "invalidArguments");
        assert_eq!(kind(json!("x")), "invalidArguments");
    }

    #[test]
    fn what_is_not_known_counts_only_where_it_decides() {
        let (yes, no, maybe) = (json!({ "is": true }), json!({ "is": false }), json!({ "is": null }));
        let decide = |operator: &str, conditions: [&Value; 2]| {
            let filter = json!({ "operator": operator, "conditions": conditions });
            decide(&filter, &mut |_, value| Ok(value.as_bool())).unwrap()
        };
        assert_eq!(decide("AND", [&maybe, &no]), Some(false));
        assert_eq!(decide("AND", [&maybe, &yes]), None);
        assert_eq!(decide("OR", [&maybe, &yes]), Some(true));
        assert_eq!(decide("OR", [&maybe, &no]), None);
        assert_eq!(decide("NOT", [&maybe, &yes]), Some(false));
        assert_eq!(decide("NOT", [&maybe, &no]), None);
    }

    #[test]
    fn pages_start_at_a_position_or_an_anchor() {
        let ids: Vec<String> = ["a", "b", "c", "d"].map(str::to_owned).to_vec();
        let page = |value| Page::new(&args(value)).unwrap().cut(&ids).map(|(start, page)| (start, page.join("")));
        assert_eq!(page(json!({})), Ok((0, "abcd".into())));
        assert_eq!(page(json!({ "position": 1, "limit": 2 })), Ok((1, "bc".into())));
        assert_eq!(page(json!({ "position": -1 })), Ok((3, "d".into())));
        assert_eq!(page(json!({ "position": 9 })), Ok((4, String::new())));
        assert_eq!(page(json!({ "anchor": "c", "anchorOffset": -1, "limit": 1 })), Ok((1, "b".into())));
        assert_eq!(page(json!({ "anchor": "a", "anchorOffset": -5 })), Ok((0, "abcd".into())));
        assert_eq!(page(json!({ "anchor": "x" })).unwrap_err().kind, "anchorNotFound");
        assert_eq!(Page::new(&args(json!({ "limit": -1 }))).err().unwrap().kind, "invalidArguments");
    }

    #[test]
    fn parents_come_first_and_circles_last() {
        let child = |of: &str| args(json!({ "parentId": of }));
        let order = parents_first(vec![
            ("x".into(), child("#y")),
            ("c".into(), child("#b")),
            ("b".into(), child("#a")),
            ("y".into(), child("#x")),
            ("a".into(), child("an-id")),
        ]);
        let order: Vec<&str> = order.iter().map(|(creation, _)| creation.as_str()).collect();
        assert_eq!(order, ["a", "b", "c", "x", "y"]);
    }

    #[test]
    fn a_set_answers_for_everything_it_was_asked() {
        let asked = args(json!({
            "ifInState": "7",
            "create": { "c": {}, "wrong": 1 },
            "update": { "u": {}, "wrong": [] },
            "destroy": ["d", "d", "e"],
        }));
        assert_eq!(Set::new(&asked, "a", 8).err().unwrap().kind, "stateMismatch");
        let mut set = Set::new(&asked, "a", 7).unwrap();
        let mut made = HashMap::new();
        for (creation, _) in set.creates() {
            set.created(&mut made, creation, Ok(json!({ "id": "new" })));
        }
        for (id, _) in set.updates() {
            set.updated(id, Ok(()));
        }
        for id in set.destroys() {
            let result = if id == "d" { Ok(()) } else { Err(SetError::not_found()) };
            set.destroyed(id, result);
        }
        assert_eq!(made["c"], "new");
        let (name, response) = set.finish("X/set", 9).unwrap().remove(0);
        assert_eq!(name, "X/set");
        assert_eq!(
            response,
            json!({
                "accountId": "a", "oldState": "7", "newState": "9",
                "created": { "c": { "id": "new" } },
                "notCreated": { "wrong": { "type": "invalidProperties", "description": "an object" } },
                "updated": { "u": null },
                "notUpdated": { "wrong": { "type": "invalidPatch", "description": "a patch is an object" } },
                "destroyed": ["d"],
                "notDestroyed": { "e": { "type": "notFound" } },
            })
        );
        assert_eq!(Set::stateless(&args(json!({ "create": [] })), "a").err().unwrap().kind, "invalidArguments");
    }
}
