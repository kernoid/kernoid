// SPDX-License-Identifier: MIT
//! Objects, subjects, tuples and the point of a question (KPR 0016, 2).

use std::{fmt, str::FromStr};

use kernoid_base::log::{EventHash, Hlc};
use kernoid_base::{ParseError, as_text};
use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// Whether `text` is a name of a type, relation, permission or assertion: `[a-z][a-z0-9_]{0,63}`.
pub fn is_name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Whether `text` is an object's id: 1 to 256 bytes of `[A-Za-z0-9._~@|+=/-]`. The model never reads into it.
pub fn is_id(text: &str) -> bool {
    (1..=256).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~@|+=/-".contains(&b))
}

/// A name of a type, relation or permission, checked by [`is_name`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Name {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_name(text) { Ok(Name(text.to_owned())) } else { Err(ParseError::new("name", text)) }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for Name {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Name {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

as_text!(Name);

/// A type's name.
pub type TypeName = Name;
/// A relation's or permission's name.
pub type RelationName = Name;

/// An object of a program: `type:id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Object {
    /// Its type.
    pub ty: TypeName,
    /// Its id, opaque to the model ([`is_id`]).
    pub id: String,
}

impl Object {
    /// An object, if the type is a name and the id an id.
    pub fn new(ty: &str, id: &str) -> Result<Self, ParseError> {
        if !is_id(id) {
            return Err(ParseError::new("object id", id));
        }
        Ok(Object { ty: ty.parse()?, id: id.to_owned() })
    }
}

impl FromStr for Object {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (ty, id) = text.split_once(':').ok_or_else(|| ParseError::new("object", text))?;
        Object::new(ty, id).map_err(|_| ParseError::new("object", text))
    }
}

impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ty, self.id)
    }
}

as_text!(Object);

/// Who has a relation (KPR 0016, 2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// An object: `user:01a1…`.
    Object(Object),
    /// Every subject that has a relation or permission on an object: `team:core#member`.
    Set(Object, RelationName),
    /// Any object of a type: `user:*`.
    Everyone(TypeName),
}

impl Subject {
    /// The type of the subject's object, or of everyone.
    pub fn ty(&self) -> &TypeName {
        match self {
            Subject::Object(object) | Subject::Set(object, _) => &object.ty,
            Subject::Everyone(ty) => ty,
        }
    }

    /// The subject's object, if it is one.
    pub fn object(&self) -> Option<&Object> {
        match self {
            Subject::Object(object) => Some(object),
            _ => None,
        }
    }
}

impl From<Object> for Subject {
    fn from(object: Object) -> Self {
        Subject::Object(object)
    }
}

impl FromStr for Subject {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = || ParseError::new("subject", text);
        if let Some(ty) = text.strip_suffix(":*") {
            return Ok(Subject::Everyone(ty.parse().map_err(|_| error())?));
        }
        match text.split_once('#') {
            Some((object, relation)) => {
                Ok(Subject::Set(object.parse().map_err(|_| error())?, relation.parse().map_err(|_| error())?))
            }
            None => Ok(Subject::Object(text.parse().map_err(|_| error())?)),
        }
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Object(object) => write!(f, "{object}"),
            Subject::Set(object, relation) => write!(f, "{object}#{relation}"),
            Subject::Everyone(ty) => write!(f, "{ty}:*"),
        }
    }
}

as_text!(Subject);

/// That a subject has a relation to an object, with the time it is valid in (KPR 0016, 2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tuple {
    /// The object.
    pub object: Object,
    /// The relation.
    pub relation: RelationName,
    /// The subject.
    pub subject: Subject,
    /// From when it counts (inclusive); always if none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Timestamp>,
    /// Until when it counts (exclusive); for good if none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
}

impl Tuple {
    /// A tuple without limits of time.
    pub fn new(object: Object, relation: RelationName, subject: Subject) -> Self {
        Tuple { object, relation, subject, from: None, until: None }
    }

    /// Reads `object#relation@subject`.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let error = || ParseError::new("tuple", text);
        let (left, subject) = text.split_once('@').ok_or_else(error)?;
        let (object, relation) = left.split_once('#').ok_or_else(error)?;
        Ok(Tuple::new(
            object.parse().map_err(|_| error())?,
            relation.parse().map_err(|_| error())?,
            subject.parse().map_err(|_| error())?,
        ))
    }

    /// The same tuple, valid from `from` until `until`.
    pub fn valid(mut self, from: Option<Timestamp>, until: Option<Timestamp>) -> Self {
        self.from = from;
        self.until = until;
        self
    }

    /// Whether it counts at `time`: `from <= time < until`.
    pub fn valid_at(&self, time: Timestamp) -> bool {
        self.from.is_none_or(|from| from <= time) && self.until.is_none_or(|until| time < until)
    }

    /// Whether this and `other` name the same object, relation and subject, whatever their validity.
    pub fn same(&self, other: &Tuple) -> bool {
        self.object == other.object && self.relation == other.relation && self.subject == other.subject
    }
}

impl fmt::Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

/// The place of a change in a log: the event's timestamp, then its identity – the log's order (KPR 0012).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogPosition {
    /// The event's hybrid logical timestamp.
    pub time: Hlc,
    /// The event's identity.
    pub event: EventHash,
}

/// Where a change was written: a revision of a server's grants, a place in a log, or a place in a relay's order of
/// records (which nobody can backdate, KPR 0016, 8.2). Positions of different kinds are not to be mixed in one store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Position {
    /// A revision of `kernoid_platform::access`.
    Revision(u64),
    /// A place in a log.
    Log(LogPosition),
}

/// The point of a question: a time, for validity, and optionally a position – what was written by then. Without a
/// position, everything known that was not taken away.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct At {
    /// The time tuples must be valid at.
    pub time: Timestamp,
    /// What was written by then: changes at this position or before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<Position>,
    /// On a server: the answer must reflect at least this revision ("read your writes", KPR 0016, 8.1). The kit does
    /// not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<u64>,
}

impl At {
    /// Of everything known, at `time`.
    pub fn time(time: Timestamp) -> Self {
        At { time, position: None, at_least: None }
    }

    /// Of everything known, now.
    pub fn now() -> Self {
        Self::time(Timestamp::now())
    }

    /// At `time`, of what was written up to `position`.
    pub fn as_of(time: Timestamp, position: Position) -> Self {
        At { time, position: Some(position), at_least: None }
    }

    /// Now, reflecting at least revision `revision` of a server.
    pub fn at_least(revision: u64) -> Self {
        At { time: Timestamp::now(), position: None, at_least: Some(revision) }
    }
}

/// Who writes a change: the program itself, or a subject in whose name it writes (KPR 0016, 7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Actor {
    /// The program – the only one that writes relations without `granted by`.
    System,
    /// A subject, who must have the relation's `granted by`.
    Subject(Subject),
}

impl FromStr for Actor {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "system" { Ok(Actor::System) } else { Ok(Actor::Subject(text.parse()?)) }
    }
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Actor::System => f.write_str("system"),
            Actor::Subject(subject) => write!(f, "{subject}"),
        }
    }
}

as_text!(Actor);

/// Where a tuple given only for one question came from (KPR 0016, 11): a verified token's issuer and its time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    /// The issuer of the token or session the tuple was made from.
    pub issuer: String,
    /// When that token was issued.
    pub issued: Timestamp,
}

/// A tuple as a store keeps it: where it was written and by whom, and where it was taken away.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stored {
    /// The tuple.
    pub tuple: Tuple,
    /// Where it was written; none for tuples a store does not place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<Position>,
    /// Where it was taken away, if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Position>,
    /// Who wrote it.
    pub granted_by: Actor,
    /// The signed event it came from (`kernoid_crypt::signed`, canonical), where it came from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<String>,
    /// For a tuple given for one question only: where it came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
}

impl Stored {
    /// A tuple the program wrote, without a position.
    pub fn system(tuple: Tuple) -> Self {
        Stored { tuple, added: None, removed: None, granted_by: Actor::System, signed: None, context: None }
    }

    /// Whether it counts at `at`: written by its position (if both have one), not taken away by it – or not at all
    /// for a question without a position – and valid at its time.
    pub fn visible(&self, at: &At) -> bool {
        self.tuple.valid_at(at.time) && self.written(at)
    }

    /// Whether it is there at a point's position, whatever its validity.
    pub fn written(&self, at: &At) -> bool {
        match &at.position {
            None => self.removed.is_none(),
            Some(position) => {
                self.added.as_ref().is_none_or(|added| added <= position)
                    && self.removed.as_ref().is_none_or(|removed| removed > position)
            }
        }
    }
}

/// Adding or taking away a tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Writes the tuple.
    Add,
    /// Takes away every tuple of the same object, relation and subject.
    Remove,
}

/// A change a program wants to write (KPR 0016, 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Change {
    /// Add or remove.
    pub op: Op,
    /// The tuple; for a removal, its validity is not read.
    pub tuple: Tuple,
    /// In whose name.
    pub actor: Actor,
    /// That the program accepts a change whose reach is too large to check its assertions at once (KPR 0016, 10);
    /// it then checks the type later.
    pub accept_unchecked: bool,
}

impl Change {
    /// Adds `tuple` in the name of `actor`.
    pub fn add(actor: Actor, tuple: Tuple) -> Self {
        Change { op: Op::Add, tuple, actor, accept_unchecked: false }
    }

    /// Takes `tuple` away in the name of `actor`.
    pub fn remove(actor: Actor, tuple: Tuple) -> Self {
        Change { op: Op::Remove, tuple, actor, accept_unchecked: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_of_objects_subjects_and_tuples() {
        let tuple = Tuple::parse("repo:kernoid/kernoid#writer@team:core#member").unwrap();
        assert_eq!(tuple.object.id, "kernoid/kernoid");
        assert_eq!(tuple.subject, Subject::Set(Object::new("team", "core").unwrap(), "member".parse().unwrap()));
        assert_eq!(tuple.to_string(), "repo:kernoid/kernoid#writer@team:core#member");
        assert_eq!("user:*".parse::<Subject>().unwrap(), Subject::Everyone("user".parse().unwrap()));
        assert_eq!("system".parse::<Actor>().unwrap(), Actor::System);
        for bad in [
            "user",
            "User:1",
            "user:",
            "user:a b",
            "user:*#member",
            "user:1#",
            "team:core#Member",
            &format!("user:{}", "x".repeat(257)),
            &format!("{}:1", "x".repeat(65)),
        ] {
            assert!(bad.parse::<Subject>().is_err(), "{bad}");
        }
        assert!(Object::new("user", &"x".repeat(256)).is_ok());
        assert!(Tuple::parse("repo:x#writer").is_err());
    }

    #[test]
    fn visibility_by_time_and_position() {
        let t = |ms| Timestamp::from_millis(ms).unwrap();
        let mut stored = Stored::system(Tuple::parse("doc:1#viewer@user:a").unwrap().valid(Some(t(100)), Some(t(200))));
        stored.added = Some(Position::Revision(5));
        assert!(stored.visible(&At::time(t(100))));
        assert!(!stored.visible(&At::time(t(200))));
        assert!(!stored.visible(&At::time(t(99))));
        assert!(!stored.visible(&At::as_of(t(150), Position::Revision(4))));
        assert!(stored.visible(&At::as_of(t(150), Position::Revision(5))));
        stored.removed = Some(Position::Revision(7));
        assert!(stored.visible(&At::as_of(t(150), Position::Revision(6))));
        assert!(!stored.visible(&At::as_of(t(150), Position::Revision(7))));
        assert!(!stored.visible(&At::time(t(150))));
    }
}
