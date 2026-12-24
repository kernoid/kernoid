// SPDX-License-Identifier: MIT
//! What a part declares (KPR 0025, 3): its collections – typed fields, a primary key, the indexes it reads by – and how
//! they came to be, version by version. An adapter makes tables of them; nothing else ever names one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::op::{Changes, Row};
use crate::value::{Kind, Value};
use crate::{BoxFuture, Error, Result, Tx};

/// A constant of a declaration – never anything a user gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Literal {
    Text(&'static str),
    Int(i64),
    Bool(bool),
}

impl Literal {
    pub fn value(self) -> Value {
        match self {
            Literal::Text(text) => text.into(),
            Literal::Int(int) => int.into(),
            Literal::Bool(bool) => bool.into(),
        }
    }
}

impl From<&'static str> for Literal {
    fn from(text: &'static str) -> Literal {
        Literal::Text(text)
    }
}

impl From<i64> for Literal {
    fn from(int: i64) -> Literal {
        Literal::Int(int)
    }
}

impl From<bool> for Literal {
    fn from(bool: bool) -> Literal {
        Literal::Bool(bool)
    }
}

/// A field of a collection's objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
    /// Whether it may be empty.
    pub optional: bool,
    pub default: Option<Literal>,
    /// The most bytes it takes; checked before the database sees the value.
    pub max: Option<usize>,
}

macro_rules! kinds {
    ($($name:ident => $kind:ident;)*) => {
        $(pub fn $name(name: &'static str) -> Field {
            Field { name, kind: Kind::$kind, optional: false, default: None, max: None }
        })*
    };
}

impl Field {
    kinds! {
        text => Text;
        int => Int;
        bool => Bool;
        time => Time;
        id => Id;
        bytes => Bytes;
        json => Json;
        texts => Texts;
    }

    /// It may be empty.
    pub fn optional(mut self) -> Field {
        self.optional = true;
        self
    }

    /// What it holds when nothing is given – and in the objects that were there before the field.
    pub fn default(mut self, value: impl Into<Literal>) -> Field {
        self.default = Some(value.into());
        self
    }

    pub fn max(mut self, bytes: usize) -> Field {
        self.max = Some(bytes);
        self
    }
}

/// Which objects an index holds; without any, all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Only {
    Is(&'static str, Literal),
    OneOf(&'static str, Vec<Literal>),
    Present(&'static str),
}

impl Only {
    pub fn is(field: &'static str, value: impl Into<Literal>) -> Only {
        Only::Is(field, value.into())
    }

    pub fn one_of<L: Into<Literal>>(field: &'static str, values: impl IntoIterator<Item = L>) -> Only {
        Only::OneOf(field, values.into_iter().map(Into::into).collect())
    }

    pub fn present(field: &'static str) -> Only {
        Only::Present(field)
    }

    pub fn field(&self) -> &'static str {
        match self {
            Only::Is(field, _) | Only::OneOf(field, _) | Only::Present(field) => field,
        }
    }

    /// Whether a value of the field is of the index's objects.
    pub fn holds(&self, value: &Value) -> bool {
        match self {
            Only::Is(_, literal) => *value == literal.value(),
            Only::OneOf(_, literals) => literals.iter().any(|literal| *value == literal.value()),
            Only::Present(_) => !value.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Up,
    Down,
}

/// An index: the fields it is ordered by, and which objects it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    pub name: &'static str,
    pub by: Vec<(&'static str, Order)>,
    pub unique: bool,
    pub only: Vec<Only>,
    /// Whether the index itself says that texts are ordered by their bytes, as one that was added ([`Step::AddIndex`])
    /// always does. Otherwise one made with its table has the order of the columns – in a table a migration in SQL made,
    /// whatever the database was made with: such an index is good for equality, not for ranges of texts.
    pub bytewise: bool,
}

impl Index {
    pub fn new(name: &'static str) -> Index {
        Index { name, by: Vec::new(), unique: false, only: Vec::new(), bytewise: false }
    }

    /// At most one object of the index with the same values; objects with an empty one do not count.
    pub fn unique(name: &'static str) -> Index {
        Index { unique: true, ..Index::new(name) }
    }

    pub fn up(mut self, field: &'static str) -> Index {
        self.by.push((field, Order::Up));
        self
    }

    pub fn down(mut self, field: &'static str) -> Index {
        self.by.push((field, Order::Down));
        self
    }

    pub fn only(mut self, only: Only) -> Index {
        self.only.push(only);
        self
    }

    /// Orders its texts by their bytes also where the columns do not; see [`Index::bytewise`].
    pub fn bytewise(self) -> Index {
        Index { bytewise: true, ..self }
    }
}

/// The collection whose objects those of another belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub collection: &'static str,
    /// The fields that hold the owner's primary key.
    pub fields: Vec<&'static str>,
}

/// A kind of objects.
#[derive(Clone, PartialEq, Eq)]
pub struct Collection {
    pub name: &'static str,
    pub fields: Vec<Field>,
    pub key: Vec<&'static str>,
    pub indexes: Vec<Index>,
    pub owner: Option<Owner>,
    /// Its objects are never changed, and go only with their owner.
    pub append_only: bool,
    /// The name under which waiting programs are told of its changes ([`crate::Tx::wake`]).
    pub channel: Option<&'static str>,
}

impl fmt::Debug for Collection {
    /// By its name: it stands in every operation.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Collection({})", self.name)
    }
}

impl Collection {
    pub fn new(name: &'static str) -> Collection {
        Collection {
            name,
            fields: Vec::new(),
            key: Vec::new(),
            indexes: Vec::new(),
            owner: None,
            append_only: false,
            channel: None,
        }
    }

    pub fn field(mut self, field: Field) -> Collection {
        self.fields.push(field);
        self
    }

    pub fn key(mut self, fields: &[&'static str]) -> Collection {
        self.key = fields.to_vec();
        self
    }

    pub fn index(mut self, index: Index) -> Collection {
        self.indexes.push(index);
        self
    }

    /// Its objects belong to one of `collection` and are removed with it.
    pub fn belongs_to(mut self, collection: &'static str, fields: &[&'static str]) -> Collection {
        self.owner = Some(Owner { collection, fields: fields.to_vec() });
        self
    }

    pub fn append_only(mut self) -> Collection {
        self.append_only = true;
        self
    }

    pub fn wakes(mut self, channel: &'static str) -> Collection {
        self.channel = Some(channel);
        self
    }

    pub fn find_field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// A field of the declaration – what a statement may name.
    pub(crate) fn declared(&self, name: &str) -> Result<&Field> {
        self.find_field(name).ok_or_else(|| Error::Invalid(format!("`{}` has no field `{name}`", self.name)))
    }

    pub fn find_index(&self, name: &str) -> Option<&Index> {
        self.indexes.iter().find(|index| index.name == name)
    }

    /// An index's name in a database.
    pub fn index_name(&self, index: &Index) -> String {
        format!("{}_{}", self.name, index.name)
    }

    fn check(&self, others: &Collections) -> Result<(), String> {
        let place = self.name;
        check_name(self.name)?;
        let mut seen = BTreeSet::new();
        for field in &self.fields {
            check_name(field.name)?;
            check_field(field).map_err(|error| format!("{place}.{}: {error}", field.name))?;
            if !seen.insert(field.name) {
                return Err(format!("{place}: two fields named {}", field.name));
            }
        }
        if self.key.is_empty() {
            return Err(format!("{place} has no primary key"));
        }
        for name in &self.key {
            match self.find_field(name) {
                Some(field) if !field.optional && field.kind.is_ordered() => {}
                _ => return Err(format!("{place}: {name} cannot be in the primary key")),
            }
        }
        let mut names = BTreeSet::new();
        for index in &self.indexes {
            self.check_index(index)?;
            if !names.insert(index.name) {
                return Err(format!("{place}: two indexes named {}", index.name));
            }
        }
        if let Some(channel) = self.channel {
            check_name(channel)?;
        }
        if let Some(owner) = &self.owner {
            let Some(other) = others.find(owner.collection) else {
                return Err(format!("{place} belongs to {}, which is not declared before it", owner.collection));
            };
            let kinds = |collection: &Collection, names: &[&str]| -> Vec<_> {
                names.iter().map(|name| collection.find_field(name).map(|field| field.kind)).collect()
            };
            if owner.fields.is_empty() || kinds(self, &owner.fields) != kinds(other, &other.key) {
                return Err(format!("{place}: the fields that name its owner are not the key of {}", other.name));
            }
        }
        Ok(())
    }

    fn check_index(&self, index: &Index) -> Result<(), String> {
        let place = format!("{}.{}", self.name, index.name);
        check_name(index.name)?;
        if self.index_name(index).len() > MAX_NAME {
            return Err(format!("{place}: the index's name is too long"));
        }
        if index.by.is_empty() {
            return Err(format!("{place} has no fields"));
        }
        for (name, _) in &index.by {
            if !self.find_field(name).is_some_and(|field| field.kind.is_ordered()) {
                return Err(format!("{place}: {name} cannot be in an index"));
            }
        }
        for only in &index.only {
            let kind = self.find_field(only.field()).map(|field| field.kind);
            let fits = match only {
                Only::Is(_, literal) => kind == literal.value().kind(),
                Only::OneOf(_, literals) => {
                    !literals.is_empty() && literals.iter().all(|literal| kind == literal.value().kind())
                }
                Only::Present(_) => kind.is_some(),
            };
            if !fits {
                return Err(format!("{place}: its condition does not fit the field {}", only.field()));
            }
        }
        Ok(())
    }
}

/// PostgreSQL's longest name.
const MAX_NAME: usize = 63;

/// Names are lower-case ASCII letters, digits and `_`: the same in every database, whatever it makes of case.
fn check_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let fine = name.len() <= MAX_NAME
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if fine { Ok(()) } else { Err(format!("not a name: {name:?}")) }
}

fn check_field(field: &Field) -> Result<(), String> {
    let Some(default) = field.default else { return Ok(()) };
    if default.value().kind() != Some(field.kind) {
        return Err("its default is of another kind".into());
    }
    if matches!(default, Literal::Text(text) if text.contains('\0')) {
        return Err("its default holds a NUL character".into());
    }
    Ok(())
}

/// The collections of a part as they stand after a version.
#[derive(Debug, Clone, Default)]
pub struct Collections(BTreeMap<&'static str, Arc<Collection>>);

impl Collections {
    pub fn find(&self, name: &str) -> Option<&Arc<Collection>> {
        self.0.get(name)
    }

    /// A declared collection.
    ///
    /// # Panics
    /// If there is none of the name: a declaration and what uses it are written together.
    pub fn of(&self, name: &str) -> &Arc<Collection> {
        self.find(name).unwrap_or_else(|| panic!("no collection named {name} is declared"))
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Collection>> {
        self.0.values()
    }

    /// What a step makes of them.
    pub(crate) fn apply(&mut self, step: &Step) -> Result<(), String> {
        let missing = |name: &str| format!("no collection {name} at this version");
        match step {
            Step::Create(collection) => {
                collection.check(self)?;
                if self.0.insert(collection.name, Arc::new(collection.clone())).is_some() {
                    return Err(format!("{} is created twice", collection.name));
                }
            }
            Step::Remove(name) => {
                if self.iter().any(|other| other.owner.as_ref().is_some_and(|owner| owner.collection == *name)) {
                    return Err(format!("{name} still owns objects"));
                }
                self.0.remove(name).ok_or_else(|| missing(name))?;
            }
            Step::Fill { of, .. } => {
                self.find(of).ok_or_else(|| missing(of))?;
            }
            Step::AddField { to: name, .. }
            | Step::RemoveField { of: name, .. }
            | Step::AddIndex { to: name, .. }
            | Step::RemoveIndex { of: name, .. } => {
                let mut collection = Collection::clone(self.find(name).ok_or_else(|| missing(name))?);
                match step {
                    Step::AddField { field, .. } => {
                        if !field.optional && field.default.is_none() {
                            return Err(format!("{name}.{}: a new field is optional or has a default", field.name));
                        }
                        collection.fields.push(field.clone());
                    }
                    Step::RemoveField { field, .. } => {
                        let before = collection.fields.len();
                        collection.fields.retain(|known| known.name != *field);
                        if collection.fields.len() == before {
                            return Err(format!("{name} has no field {field}"));
                        }
                    }
                    Step::AddIndex { index, .. } => {
                        collection.indexes.push(Index { bytewise: true, ..index.clone() });
                    }
                    Step::RemoveIndex { index, .. } => {
                        let before = collection.indexes.len();
                        collection.indexes.retain(|known| known.name != *index);
                        if collection.indexes.len() == before {
                            return Err(format!("{name} has no index {index}"));
                        }
                    }
                    _ => {}
                }
                collection.check(self)?;
                self.0.insert(collection.name, Arc::new(collection));
            }
        }
        Ok(())
    }
}

/// What a [`Step::Fill`] does with one object: the changes to make to it, if any. It gets the collections as they are at
/// that version – fields a later version adds are not there yet.
pub type Fill = for<'a> fn(
    tx: &'a mut Tx<'static>,
    collections: &'a Collections,
    row: &'a Row,
) -> BoxFuture<'a, Result<Option<Changes>>>;

/// One thing a version does. Each is safe to do again, so a migration that was cut off goes on where it was.
#[derive(Clone)]
pub enum Step {
    /// A new collection – or one that is there already, made by a migration in SQL: then it has to fit.
    Create(Collection),
    /// A new field, optional or with a default: programs of the version before go on writing without it.
    AddField {
        to: &'static str,
        field: Field,
    },
    /// A new index, made while programs read and write.
    AddIndex {
        to: &'static str,
        index: Index,
    },
    /// Goes through every object, a few hundred per transaction, and changes them – what a new field holds for old ones.
    Fill {
        of: &'static str,
        fill: Fill,
    },
    RemoveIndex {
        of: &'static str,
        index: &'static str,
    },
    /// Only once no program that still runs uses it: a release after the last that did.
    RemoveField {
        of: &'static str,
        field: &'static str,
    },
    Remove(&'static str),
}

impl Step {
    /// The collection it is about.
    pub fn of(&self) -> &'static str {
        match self {
            Step::Create(collection) => collection.name,
            Step::AddField { to: name, .. }
            | Step::AddIndex { to: name, .. }
            | Step::Fill { of: name, .. }
            | Step::RemoveIndex { of: name, .. }
            | Step::RemoveField { of: name, .. }
            | Step::Remove(name) => name,
        }
    }
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Create(collection) => write!(f, "create {}", collection.name),
            Step::AddField { to, field } => write!(f, "add the field {} to {to}", field.name),
            Step::AddIndex { to, index } => write!(f, "add the index {} to {to}", index.name),
            Step::Fill { of, .. } => write!(f, "fill {of}"),
            Step::RemoveIndex { of, index } => write!(f, "remove the index {index} of {of}"),
            Step::RemoveField { of, field } => write!(f, "remove the field {field} of {of}"),
            Step::Remove(name) => write!(f, "remove {name}"),
        }
    }
}

/// A part's collections and their history. A released version is never changed; a new one is added.
#[derive(Debug, Clone)]
pub struct Part {
    pub(crate) name: &'static str,
    pub(crate) versions: Vec<Vec<Step>>,
    collections: Collections,
}

impl Part {
    /// Declares a part by its versions, the first is number 1. Refused if a version does not follow from the ones
    /// before it.
    pub fn declare(name: &'static str, versions: Vec<Vec<Step>>) -> Result<Part> {
        let mut collections = Collections::default();
        check_name(name).map_err(Error::Invalid)?;
        for (number, steps) in versions.iter().enumerate() {
            for step in steps {
                collections
                    .apply(step)
                    .map_err(|error| Error::Invalid(format!("{name}, version {}: {error}", number + 1)))?;
            }
        }
        Ok(Part { name, versions, collections })
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The newest version.
    pub fn version(&self) -> i64 {
        self.versions.len() as i64
    }

    /// The collections as the newest version has them.
    pub fn collections(&self) -> &Collections {
        &self.collections
    }

    /// A declared collection; see [`Collections::of`].
    pub fn of(&self, name: &str) -> &Arc<Collection> {
        self.collections.of(name)
    }
}
