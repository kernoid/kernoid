// SPDX-License-Identifier: MIT
//! The operations (KPR 0025, 3), as values: what is asked of a collection, checked against its declaration before any
//! adapter sees it. An adapter runs [`Op`]s and answers with a [`Reply`]; it needs to know nothing else.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::model::{Collection, Index, Only, Order};
use crate::value::{Kind, Value, to_micros};
use crate::{Error, Result};

/// A value, or a moment counted from the clock of the database ([`now`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Value(Value),
    /// The clock's now, moved by this many microseconds.
    Now(i64),
}

impl<T: Into<Value>> From<T> for Operand {
    fn from(value: T) -> Operand {
        Operand::Value(value.into())
    }
}

/// The clock's now: inside a transaction it may be the moment the transaction began.
pub fn now() -> Operand {
    Operand::Now(0)
}

fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

/// `duration` after the clock's now.
pub fn from_now(duration: Duration) -> Operand {
    // A century is as good as forever, and stays within every database's range.
    Operand::Now(micros(duration).min(100 * 366 * 24 * 60 * 60 * 1_000_000))
}

/// `duration` before the clock's now.
pub fn ago(duration: Duration) -> Operand {
    let Operand::Now(micros) = from_now(duration) else { unreachable!("a moment") };
    Operand::Now(-micros)
}

impl Operand {
    fn resolve(&mut self, at: Timestamp) {
        if let Operand::Now(micros) = self {
            let moved = at.saturating_add(SignedDuration::from_micros(*micros)).unwrap_or(at);
            *self = Operand::Value(Value::Time(to_micros(moved)));
        }
    }

    fn check(&self, collection: &Collection, name: &str, may_be_empty: bool) -> Result<()> {
        let field = collection.declared(name)?;
        match self {
            Operand::Now(_) if field.kind == Kind::Time => Ok(()),
            Operand::Value(Value::Empty) if may_be_empty => Ok(()),
            Operand::Value(value) if value.kind() == Some(field.kind) => value.check(name),
            _ => Err(Error::Invalid(format!("`{}.{name}` does not take {self:?}", collection.name))),
        }
    }

    /// As [`Operand::check`], for a value that is written.
    fn check_written(&self, collection: &Collection, name: &str) -> Result<()> {
        let field = collection.declared(name)?;
        self.check(collection, name, field.optional)?;
        match (self, field.max) {
            (Operand::Value(value), Some(max)) if value.size() > max => {
                Err(Error::Invalid(format!("`{name}` takes at most {max} bytes, not {}", value.size())))
            }
            _ => Ok(()),
        }
    }
}

/// What must hold for an object. A comparison with a field that is empty does not hold.
#[derive(Debug, Clone, PartialEq)]
pub enum Cond {
    /// The field has this value; with [`Value::Empty`]: it is empty.
    Is(&'static str, Operand),
    /// The field has another value, or none.
    IsNot(&'static str, Operand),
    Below(&'static str, Operand),
    AtMost(&'static str, Operand),
    Above(&'static str, Operand),
    AtLeast(&'static str, Operand),
    OneOf(&'static str, Vec<Value>),
    /// Every text of a field of [`Kind::Texts`] is among these.
    Within(&'static str, Vec<String>),
    /// This is among the texts of a field of [`Kind::Texts`].
    Holds(&'static str, String),
    Any(Vec<Cond>),
    All(Vec<Cond>),
}

pub fn is(field: &'static str, value: impl Into<Operand>) -> Cond {
    Cond::Is(field, value.into())
}

pub fn is_not(field: &'static str, value: impl Into<Operand>) -> Cond {
    Cond::IsNot(field, value.into())
}

pub fn empty(field: &'static str) -> Cond {
    Cond::Is(field, Operand::Value(Value::Empty))
}

pub fn present(field: &'static str) -> Cond {
    Cond::IsNot(field, Operand::Value(Value::Empty))
}

pub fn below(field: &'static str, value: impl Into<Operand>) -> Cond {
    Cond::Below(field, value.into())
}

pub fn at_most(field: &'static str, value: impl Into<Operand>) -> Cond {
    Cond::AtMost(field, value.into())
}

pub fn above(field: &'static str, value: impl Into<Operand>) -> Cond {
    Cond::Above(field, value.into())
}

pub fn at_least(field: &'static str, value: impl Into<Operand>) -> Cond {
    Cond::AtLeast(field, value.into())
}

pub fn one_of<V: Into<Value>>(field: &'static str, values: impl IntoIterator<Item = V>) -> Cond {
    Cond::OneOf(field, values.into_iter().map(Into::into).collect())
}

pub fn within(field: &'static str, texts: &[String]) -> Cond {
    Cond::Within(field, texts.to_vec())
}

pub fn holds(field: &'static str, text: impl Into<String>) -> Cond {
    Cond::Holds(field, text.into())
}

pub fn any(conds: impl IntoIterator<Item = Cond>) -> Cond {
    Cond::Any(conds.into_iter().collect())
}

pub fn all(conds: impl IntoIterator<Item = Cond>) -> Cond {
    Cond::All(conds.into_iter().collect())
}

impl Cond {
    fn check(&self, collection: &Collection) -> Result<()> {
        let ordered = |name: &'static str| -> Result<()> {
            if collection.declared(name)?.kind.is_ordered() {
                Ok(())
            } else {
                Err(Error::Invalid(format!("`{name}` cannot be compared")))
            }
        };
        match self {
            Cond::Is(name, operand) | Cond::IsNot(name, operand) => {
                if *operand != Operand::Value(Value::Empty) {
                    ordered(name)?;
                }
                operand.check(collection, name, true)
            }
            Cond::Below(name, operand)
            | Cond::AtMost(name, operand)
            | Cond::Above(name, operand)
            | Cond::AtLeast(name, operand) => {
                ordered(name)?;
                operand.check(collection, name, false)
            }
            Cond::OneOf(name, values) => {
                ordered(name)?;
                check_many(values.len())?;
                let kind = collection.declared(name)?.kind;
                for value in values {
                    value.check(name)?;
                    if value.kind() != Some(kind) {
                        return Err(Error::Invalid(format!("`{name}` does not take {value:?}")));
                    }
                }
                Ok(())
            }
            Cond::Within(name, texts) => {
                if collection.declared(name)?.kind != Kind::Texts {
                    return Err(Error::Invalid(format!("`{name}` is not a list of texts")));
                }
                Value::Texts(texts.clone()).check(name)
            }
            Cond::Holds(name, text) => {
                if collection.declared(name)?.kind != Kind::Texts {
                    return Err(Error::Invalid(format!("`{name}` is not a list of texts")));
                }
                Value::Text(text.clone()).check(name)
            }
            Cond::Any(conds) | Cond::All(conds) => conds.iter().try_for_each(|cond| cond.check(collection)),
        }
    }

    fn resolve(&mut self, at: Timestamp) {
        match self {
            Cond::Is(_, operand)
            | Cond::IsNot(_, operand)
            | Cond::Below(_, operand)
            | Cond::AtMost(_, operand)
            | Cond::Above(_, operand)
            | Cond::AtLeast(_, operand) => operand.resolve(at),
            Cond::OneOf(..) | Cond::Within(..) | Cond::Holds(..) => {}
            Cond::Any(conds) | Cond::All(conds) => conds.iter_mut().for_each(|cond| cond.resolve(at)),
        }
    }

    /// Whether the condition rules out that `name` is empty.
    fn excludes_empty(&self, name: &str) -> bool {
        match self {
            Cond::Below(field, _) | Cond::AtMost(field, _) | Cond::Above(field, _) | Cond::AtLeast(field, _) => {
                *field == name
            }
            Cond::IsNot(field, operand) => *field == name && *operand == Operand::Value(Value::Empty),
            Cond::Is(field, operand) => *field == name && *operand != Operand::Value(Value::Empty),
            Cond::OneOf(field, _) | Cond::Within(field, _) => *field == name,
            Cond::Holds(field, _) => *field == name,
            Cond::Any(conds) => !conds.is_empty() && conds.iter().all(|cond| cond.excludes_empty(name)),
            Cond::All(conds) => conds.iter().any(|cond| cond.excludes_empty(name)),
        }
    }
}

/// A new object: what its fields hold; what is set last counts. A field not named holds its default, or is empty.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Object(Vec<(&'static str, Operand)>);

impl Object {
    pub fn new() -> Object {
        Object::default()
    }

    pub fn set(mut self, field: &'static str, value: impl Into<Operand>) -> Object {
        self.0.push((field, value.into()));
        self
    }

    /// The object as a whole: one operand per declared field, in the declaration's order.
    fn complete(self, collection: &Collection) -> Result<Vec<Operand>> {
        let mut whole: Vec<Option<Operand>> = vec![None; collection.fields.len()];
        for (name, operand) in self.0 {
            operand.check_written(collection, name)?;
            let place = collection.fields.iter().position(|field| field.name == name).unwrap_or_default();
            whole[place] = Some(operand);
        }
        collection
            .fields
            .iter()
            .zip(whole)
            .map(|(field, operand)| match (operand, field.default) {
                (Some(operand), _) => Ok(operand),
                (None, Some(default)) => Ok(default.value().into()),
                (None, None) if field.optional => Ok(Value::Empty.into()),
                (None, None) => Err(Error::Invalid(format!("`{}.{}` is not given", collection.name, field.name))),
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Set(Operand),
    /// Adds to an integer.
    Add(i64),
}

/// Changes to an object's fields.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Changes(pub(crate) Vec<(&'static str, Change)>);

impl Changes {
    pub fn new() -> Changes {
        Changes::default()
    }

    pub fn set(mut self, field: &'static str, value: impl Into<Operand>) -> Changes {
        self.0.push((field, Change::Set(value.into())));
        self
    }

    pub fn clear(self, field: &'static str) -> Changes {
        self.set(field, Value::Empty)
    }

    pub fn add(mut self, field: &'static str, by: i64) -> Changes {
        self.0.push((field, Change::Add(by)));
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = &(&'static str, Change)> {
        self.0.iter()
    }

    fn check(&self, collection: &Collection) -> Result<()> {
        if collection.append_only {
            return Err(Error::Invalid(format!("objects of `{}` are never changed", collection.name)));
        }
        if self.0.is_empty() {
            return Err(Error::Invalid("no changes".into()));
        }
        for (place, (name, change)) in self.0.iter().enumerate() {
            let field = collection.declared(name)?;
            if collection.key.contains(name) {
                return Err(Error::Invalid(format!("`{name}` is part of the key and never changes")));
            }
            if self.0[..place].iter().any(|(other, _)| other == name) {
                return Err(Error::Invalid(format!("`{name}` is changed twice")));
            }
            match change {
                Change::Set(operand) => operand.check_written(collection, name)?,
                Change::Add(_) if field.kind == Kind::Int => {}
                Change::Add(_) => return Err(Error::Invalid(format!("`{name}` is not a number"))),
            }
        }
        Ok(())
    }

    fn resolve(&mut self, at: Timestamp) {
        for (_, change) in &mut self.0 {
            if let Change::Set(operand) = change {
                operand.resolve(at);
            }
        }
    }
}

/// Objects along one index: those the conditions hold for, in the index's order.
///
/// Naming the index is what keeps a statement from reading a whole table unnoticed: its leading fields should be fixed
/// by equality, or its order bounded by a range or a limit. Conditions on other fields are looked at object by object.
#[derive(Debug, Clone, PartialEq)]
pub struct Find {
    pub of: Arc<Collection>,
    /// The name of the index; `None` is the primary key.
    pub index: Option<&'static str>,
    pub conds: Vec<Cond>,
    /// Many beginnings of the index at once: the objects whose fields have the values of any of the tuples.
    pub each: Option<(Vec<&'static str>, Vec<Vec<Value>>)>,
    pub after: Option<Vec<Value>>,
    pub backwards: bool,
    pub limit: Option<u32>,
    /// The fields to read; `None` is all.
    pub fields: Option<Vec<&'static str>>,
}

impl Collection {
    /// Its objects by an index.
    pub fn by(self: &Arc<Self>, index: &'static str) -> Find {
        Find { index: Some(index), ..self.all() }
    }

    /// Its objects by their primary key.
    pub fn all(self: &Arc<Self>) -> Find {
        Find {
            of: self.clone(),
            index: None,
            conds: Vec::new(),
            each: None,
            after: None,
            backwards: false,
            limit: None,
            fields: None,
        }
    }
}

impl Find {
    pub fn when(mut self, cond: Cond) -> Find {
        self.conds.push(cond);
        self
    }

    /// Those whose `fields` – the first of the index – have the values of any of `tuples`: one question instead of one
    /// per tuple. The answer is in no order.
    pub fn each<V: Into<Value>>(mut self, fields: &[&'static str], tuples: Vec<Vec<V>>) -> Find {
        let tuples = tuples.into_iter().map(|tuple| tuple.into_iter().map(Into::into).collect()).collect();
        self.each = Some((fields.to_vec(), tuples));
        self
    }

    /// Only what comes after these values of the index's fields (without those a condition fixes) – the next page. With
    /// fewer values than fields, everything that begins with them is passed over.
    pub fn after<V: Into<Value>>(mut self, values: impl IntoIterator<Item = V>) -> Find {
        self.after = Some(values.into_iter().map(Into::into).collect());
        self
    }

    /// Against the index's order.
    pub fn backwards(mut self) -> Find {
        self.backwards = true;
        self
    }

    pub fn limit(mut self, limit: u32) -> Find {
        self.limit = Some(limit);
        self
    }

    /// Reads only these fields.
    pub fn read(mut self, fields: &[&'static str]) -> Find {
        self.fields = Some(fields.to_vec());
        self
    }

    /// The index, if it is not the primary key.
    pub fn found_index(&self) -> Result<Option<&Index>> {
        let Some(name) = self.index else { return Ok(None) };
        let index = self.of.find_index(name);
        index.map(Some).ok_or_else(|| Error::Invalid(format!("`{}` has no index `{name}`", self.of.name)))
    }

    /// The order the objects come in: the index's fields without those that have one value anyway. Objects equal in
    /// them come in no promised order.
    pub fn order(&self) -> Result<Vec<(&'static str, Order)>> {
        if self.each.is_some() {
            return Ok(Vec::new());
        }
        let index = self.found_index()?;
        let by: Vec<_> = match index {
            Some(index) => index.by.clone(),
            None => self.of.key.iter().map(|name| (*name, Order::Up)).collect(),
        };
        let fixed = |name: &str| {
            self.conds.iter().any(|cond| matches!(cond, Cond::Is(field, _) if *field == name))
                || index.is_some_and(|index| {
                    index.only.iter().any(|only| matches!(only, Only::Is(field, _) if *field == name))
                })
        };
        Ok(by
            .into_iter()
            .filter(|(name, _)| !fixed(name))
            .map(|(name, order)| match (order, self.backwards) {
                (Order::Up, false) | (Order::Down, true) => (name, Order::Up),
                _ => (name, Order::Down),
            })
            .collect())
    }

    fn check(&self) -> Result<()> {
        let collection = &*self.of;
        let index = self.found_index()?;
        self.conds.iter().try_for_each(|cond| cond.check(collection))?;
        let order = self.order()?;
        for (name, _) in &order {
            let present = !collection.declared(name)?.optional
                || self.conds.iter().any(|cond| cond.excludes_empty(name))
                || index.is_some_and(|index| index.only.iter().any(|only| only.field() == *name));
            // Databases disagree on where empty values stand in an order.
            if !present {
                return Err(Error::Invalid(format!("an order by `{name}` needs a condition that it is not empty")));
            }
        }
        if let Some((fields, tuples)) = &self.each {
            let begins: Vec<&str> = match index {
                Some(index) => index.by.iter().map(|(name, _)| *name).collect(),
                None => collection.key.clone(),
            };
            if fields.is_empty() || !begins.starts_with(fields) || self.after.is_some() {
                return Err(Error::Invalid("`each` takes the first fields of the index, and no `after`".into()));
            }
            check_many(tuples.len() * fields.len())?;
            for tuple in tuples {
                if tuple.len() != fields.len() {
                    return Err(Error::Invalid("a tuple of `each` has a value for each field".into()));
                }
                for (name, value) in fields.iter().zip(tuple) {
                    Operand::Value(value.clone()).check(collection, name, false)?;
                }
            }
        }
        if let Some(after) = &self.after {
            if after.is_empty() || after.len() > order.len() {
                return Err(Error::Invalid("`after` takes values of the index's fields, in their order".into()));
            }
            for ((name, _), value) in order.iter().zip(after) {
                Operand::Value(value.clone()).check(collection, name, false)?;
            }
            let whole = |name: &&'static str| {
                order.iter().any(|(field, _)| field == name)
                    || self.conds.iter().any(|cond| matches!(cond, Cond::Is(field, _) if field == name))
            };
            let unique = index.is_none_or(|index| index.unique) || collection.key.iter().all(whole);
            if after.len() == order.len() && !unique {
                return Err(Error::Invalid(format!(
                    "pages along `{}` would lose objects: the index does not end with the key",
                    self.index.unwrap_or("the key")
                )));
            }
        }
        check_fields(collection, self.fields.as_deref())
    }

    fn resolve(&mut self, at: Timestamp) {
        self.conds.iter_mut().for_each(|cond| cond.resolve(at));
    }
}

/// The most values one statement takes in lists; SQLite binds at most 32 766.
const MOST_VALUES: usize = 10_000;

fn check_many(values: usize) -> Result<()> {
    if values > MOST_VALUES {
        return Err(Error::Invalid(format!("{values} values at once; ask for at most {MOST_VALUES}")));
    }
    Ok(())
}

fn check_fields(collection: &Collection, fields: Option<&[&'static str]>) -> Result<()> {
    match fields {
        Some([]) => Err(Error::Invalid("no fields to read".into())),
        Some(fields) => fields.iter().try_for_each(|name| collection.declared(name).map(|_| ())),
        None => Ok(()),
    }
}

/// One object by its key, and what must hold for it.
#[derive(Debug, Clone, PartialEq)]
pub struct One {
    pub of: Arc<Collection>,
    pub key: Vec<Value>,
    pub conds: Vec<Cond>,
    pub fields: Option<Vec<&'static str>>,
}

impl Collection {
    /// The object with this key.
    pub fn at<V: Into<Value>>(self: &Arc<Self>, key: impl IntoIterator<Item = V>) -> One {
        One { of: self.clone(), key: key.into_iter().map(Into::into).collect(), conds: Vec::new(), fields: None }
    }
}

impl One {
    /// Only if this holds.
    pub fn when(mut self, cond: Cond) -> One {
        self.conds.push(cond);
        self
    }

    /// Reads only these fields.
    pub fn read(mut self, fields: &[&'static str]) -> One {
        self.fields = Some(fields.to_vec());
        self
    }

    fn check(&self) -> Result<()> {
        if self.key.len() != self.of.key.len() {
            return Err(Error::Invalid(format!("the key of `{}` has {} values", self.of.name, self.of.key.len())));
        }
        for (name, value) in self.of.key.iter().zip(&self.key) {
            Operand::Value(value.clone()).check(&self.of, name, false)?;
        }
        self.conds.iter().try_for_each(|cond| cond.check(&self.of))?;
        check_fields(&self.of, self.fields.as_deref())
    }

    fn resolve(&mut self, at: Timestamp) {
        self.conds.iter_mut().for_each(|cond| cond.resolve(at));
    }
}

/// One operation, checked. Adapters take it as it is.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// An object, or none → [`Reply::Row`]. With `lock`, no other transaction changes it until this one ends; objects
    /// that belong to it may be added meanwhile.
    Get { one: One, lock: bool },
    /// → [`Reply::Rows`].
    Find(Find),
    /// How many there are, at most the limit; with `size_of` the bytes that field of them has in all → [`Reply::Count`].
    Count { find: Find, size_of: Option<&'static str> },
    /// What an integer field of them adds up to → [`Reply::Sum`].
    Sum { find: Find, field: &'static str },
    /// Adds an object unless one with its key or the values of a unique index is there → [`Reply::Done`].
    Insert { of: Arc<Collection>, object: Vec<Operand> },
    /// Adds an object or replaces the one with its key, that only if the conditions hold for it → [`Reply::Done`].
    Put { of: Arc<Collection>, object: Vec<Operand>, conds: Vec<Cond> },
    /// Changes an object if the conditions hold; as it is then → [`Reply::Row`].
    Change { one: One, changes: Changes },
    /// Changes every object found → [`Reply::Many`].
    ChangeAll { find: Find, changes: Changes },
    /// Removes an object if the conditions hold, with those that belong to it → [`Reply::Done`].
    Remove(One),
    /// → [`Reply::Many`].
    RemoveAll(Find),
    /// Changes the first object found that no other transaction holds and whose change no unique index forbids; as it is
    /// then → [`Reply::Row`]. Two takers never get the same object, and none waits for the other.
    Take { find: Find, changes: Changes },
    /// Tells programs waiting for the collection → [`Reply::Done`]. In a transaction: once it is committed.
    Wake { of: Arc<Collection>, note: String },
}

/// What an operation gives.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    Row(Option<Row>),
    Rows(Vec<Row>),
    Count { objects: u64, bytes: u64 },
    Sum(i64),
    Done(bool),
    Many(u64),
}

impl Op {
    pub fn insert(of: &Arc<Collection>, object: Object) -> Result<Op> {
        Ok(Op::Insert { object: object.complete(of)?, of: of.clone() })
    }

    pub fn put(of: &Arc<Collection>, object: Object, conds: Vec<Cond>) -> Result<Op> {
        Ok(Op::Put { object: object.complete(of)?, of: of.clone(), conds })
    }

    pub fn of(&self) -> &Arc<Collection> {
        match self {
            Op::Get { one, .. } | Op::Change { one, .. } | Op::Remove(one) => &one.of,
            Op::Find(find)
            | Op::Count { find, .. }
            | Op::Sum { find, .. }
            | Op::ChangeAll { find, .. }
            | Op::RemoveAll(find)
            | Op::Take { find, .. } => &find.of,
            Op::Insert { of, .. } | Op::Put { of, .. } | Op::Wake { of, .. } => of,
        }
    }

    /// Refuses what the declaration does not allow.
    pub(crate) fn check(&self) -> Result<()> {
        let removable = |of: &Collection| {
            if of.append_only {
                return Err(Error::Invalid(format!("objects of `{}` go only with their owner", of.name)));
            }
            Ok(())
        };
        match self {
            Op::Get { one, .. } => one.check(),
            Op::Find(find) => find.check(),
            Op::Count { find, size_of } => {
                find.check()?;
                let Some(name) = size_of else { return Ok(()) };
                match find.of.declared(name)?.kind {
                    Kind::Text | Kind::Bytes => Ok(()),
                    _ => Err(Error::Invalid(format!("`{name}` has no size"))),
                }
            }
            Op::Sum { find, field } => {
                find.check()?;
                match find.of.declared(field)?.kind {
                    Kind::Int => Ok(()),
                    _ => Err(Error::Invalid(format!("`{field}` is not a number"))),
                }
            }
            Op::Insert { of, object } | Op::Put { of, object, .. } if object.len() != of.fields.len() => {
                Err(Error::Invalid(format!("not a whole object of `{}`", of.name)))
            }
            Op::Insert { .. } => Ok(()),
            Op::Put { of, conds, .. } => {
                if of.append_only {
                    return Err(Error::Invalid(format!("objects of `{}` are never changed", of.name)));
                }
                conds.iter().try_for_each(|cond| cond.check(of))
            }
            Op::Change { one, changes } => {
                one.check()?;
                changes.check(&one.of)
            }
            Op::ChangeAll { find, changes } => {
                find.check()?;
                changes.check(&find.of)
            }
            Op::Remove(one) => {
                removable(&one.of)?;
                one.check()
            }
            Op::RemoveAll(find) => {
                removable(&find.of)?;
                find.check()
            }
            Op::Take { find, changes } => {
                find.check()?;
                changes.check(&find.of)?;
                if find.each.is_some() {
                    return Err(Error::Invalid("one object is taken in an order, not by `each`".into()));
                }
                blocking(&find.of, changes).map(|_| ())
            }
            Op::Wake { of, note } => {
                if of.channel.is_none() {
                    return Err(Error::Invalid(format!("nobody is told of changes to `{}`", of.name)));
                }
                // PostgreSQL's NOTIFY takes less than 8000 bytes.
                if note.len() > 4000 || note.contains('\0') {
                    return Err(Error::Invalid("a note is at most 4000 bytes without NUL".into()));
                }
                Ok(())
            }
        }
    }

    /// The operation with every [`Operand::Now`] counted from `at` – for adapters of databases without a clock.
    pub(crate) fn resolve(&mut self, at: Timestamp) {
        match self {
            Op::Get { one, .. } | Op::Remove(one) => one.resolve(at),
            Op::Find(find) | Op::Count { find, .. } | Op::Sum { find, .. } | Op::RemoveAll(find) => find.resolve(at),
            Op::Insert { object, .. } => object.iter_mut().for_each(|operand| operand.resolve(at)),
            Op::Put { object, conds, .. } => {
                object.iter_mut().for_each(|operand| operand.resolve(at));
                conds.iter_mut().for_each(|cond| cond.resolve(at));
            }
            Op::Change { one, changes } => {
                one.resolve(at);
                changes.resolve(at);
            }
            Op::ChangeAll { find, changes } | Op::Take { find, changes } => {
                find.resolve(at);
                changes.resolve(at);
            }
            Op::Wake { .. } => {}
        }
    }
}

/// A unique index that may forbid a change: an object is passed over by [`Op::Take`] when it meets `when` and another
/// object of the index has the same values.
#[derive(Debug)]
pub struct Blocking<'a> {
    pub index: &'a Index,
    /// The index's conditions that the change does not decide: what the object itself must hold.
    pub when: Vec<&'a Only>,
    /// The index's fields, with the new value of those the change sets.
    pub by: Vec<(&'static str, Option<&'a Operand>)>,
}

/// The unique indexes `changes` may run into.
pub fn blocking<'a>(collection: &'a Collection, changes: &'a Changes) -> Result<Vec<Blocking<'a>>> {
    let changed = |name: &str| changes.iter().find(|(field, _)| *field == name).map(|(_, change)| change);
    let mut found = Vec::new();
    'indexes: for index in collection.indexes.iter().filter(|index| index.unique) {
        let mut touched = false;
        let mut when = Vec::new();
        for only in &index.only {
            match changed(only.field()) {
                None => when.push(only),
                Some(Change::Set(Operand::Value(value))) => {
                    touched = true;
                    if !only.holds(value) {
                        continue 'indexes;
                    }
                }
                Some(_) => return Err(unknown(only.field())),
            }
        }
        let mut by = Vec::new();
        for (name, _) in &index.by {
            match changed(name) {
                None => by.push((*name, None)),
                Some(Change::Set(operand)) => {
                    touched = true;
                    by.push((*name, Some(operand)));
                }
                Some(Change::Add(_)) => return Err(unknown(name)),
            }
        }
        if touched {
            found.push(Blocking { index, when, by });
        }
    }
    Ok(found)
}

fn unknown(field: &str) -> Error {
    Error::Invalid(format!("what `{field}` becomes decides a unique index: set it to a value"))
}

/// An object as it was read.
#[derive(Clone, PartialEq)]
pub struct Row {
    of: Arc<Collection>,
    /// By the declaration's order; `None` for a field that was not read.
    values: Vec<Option<Value>>,
}

impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct(self.of.name);
        for (field, value) in self.of.fields.iter().zip(&self.values) {
            if let Some(value) = value {
                shown.field(field.name, value);
            }
        }
        shown.finish()
    }
}

impl Row {
    /// A row of `fields` (all of the collection's for `None`), for adapters.
    pub fn new(of: &Arc<Collection>, fields: Option<&[&'static str]>, values: Vec<Value>) -> Row {
        let Some(fields) = fields else {
            return Row { of: of.clone(), values: values.into_iter().map(Some).collect() };
        };
        let mut whole = vec![None; of.fields.len()];
        for (name, value) in fields.iter().zip(values) {
            if let Some(place) = of.fields.iter().position(|field| field.name == *name) {
                whole[place] = Some(value);
            }
        }
        Row { of: of.clone(), values: whole }
    }

    pub fn of(&self) -> &Arc<Collection> {
        &self.of
    }

    pub fn value(&self, name: &str) -> Result<&Value> {
        let place = self.of.fields.iter().position(|field| field.name == name);
        place
            .and_then(|place| self.values.get(place)?.as_ref())
            .ok_or_else(|| Error::Invalid(format!("`{}.{name}` was not read", self.of.name)))
    }

    /// What a field holds: a type of its kind, `Option` for one that may be empty.
    pub fn get<T: FromValue>(&self, name: &str) -> Result<T> {
        T::from_value(self.value(name)?.clone())
            .ok_or_else(|| Error::Schema(format!("`{}.{name}` holds {:?}", self.of.name, self.value(name))))
    }

    /// As [`Row::get`], moving the value out.
    pub fn take<T: FromValue>(&mut self, name: &str) -> Result<T> {
        let place = self.of.fields.iter().position(|field| field.name == name);
        let value = place.and_then(|place| self.values.get_mut(place)?.take());
        let value = value.ok_or_else(|| Error::Invalid(format!("`{}.{name}` was not read", self.of.name)))?;
        T::from_value(value).ok_or_else(|| Error::Schema(format!("`{}.{name}` holds another kind", self.of.name)))
    }

    /// The object's primary key, if it was read.
    pub fn key(&self) -> Result<Vec<Value>> {
        self.of.key.iter().map(|name| self.value(name).cloned()).collect()
    }
}

/// Types a field's value can be read as.
pub trait FromValue: Sized {
    fn from_value(value: Value) -> Option<Self>;
}

macro_rules! from_value {
    ($($kind:ident($value:ident) => $type:ty = $to:expr;)*) => {
        $(impl FromValue for $type {
            fn from_value(value: Value) -> Option<$type> {
                match value {
                    Value::$kind($value) => $to,
                    _ => None,
                }
            }
        })*
    };
}

from_value! {
    Text(value) => String = Some(value);
    Int(value) => i64 = Some(value);
    Int(value) => i32 = value.try_into().ok();
    Int(value) => i16 = value.try_into().ok();
    Int(value) => u32 = value.try_into().ok();
    Int(value) => u64 = value.try_into().ok();
    Bool(value) => bool = Some(value);
    Time(value) => Timestamp = Some(value);
    Id(value) => Uuid = Some(value);
    Bytes(value) => Vec<u8> = Some(value);
    Json(value) => serde_json::Value = Some(value);
    Texts(value) => Vec<String> = Some(value);
}

impl<T: FromValue> FromValue for Option<T> {
    fn from_value(value: Value) -> Option<Option<T>> {
        match value {
            Value::Empty => Some(None),
            value => T::from_value(value).map(Some),
        }
    }
}
