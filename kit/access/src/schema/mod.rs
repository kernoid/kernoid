// SPDX-License-Identifier: MIT
//! The schema language (KPR-0016, 3): types with relations, permissions and assertions, parsed and checked.

use std::{collections::BTreeMap, fmt};

use kernoid_base::Sha256Hash;

use crate::model::{Name, RelationName, Subject, Tuple, TypeName};

mod check;
mod parse;

/// Where in a schema's text: line and column, both from 1 (columns count characters).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pos {
    /// The line.
    pub line: u32,
    /// The column.
    pub column: u32,
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// Why a schema is refused, and where.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{pos}: {message}")]
pub struct SchemaError {
    /// Where.
    pub pos: Pos,
    /// What.
    pub message: String,
}

impl SchemaError {
    pub(crate) fn new(pos: Pos, message: impl Into<String>) -> Self {
        SchemaError { pos, message: message.into() }
    }
}

/// What a relation allows as its subjects.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Allowed {
    /// An object of the type: `user`.
    Object(TypeName),
    /// A subject set: `team#member`.
    Set(TypeName, RelationName),
    /// Everyone of the type: `user:*`.
    Everyone(TypeName),
}

impl Allowed {
    /// The type it names.
    pub fn ty(&self) -> &TypeName {
        match self {
            Allowed::Object(ty) | Allowed::Set(ty, _) | Allowed::Everyone(ty) => ty,
        }
    }

    /// Whether `subject` is of this form.
    pub fn admits(&self, subject: &Subject) -> bool {
        match (self, subject) {
            (Allowed::Object(ty), Subject::Object(object)) => object.ty == *ty,
            (Allowed::Set(ty, relation), Subject::Set(object, r)) => object.ty == *ty && r == relation,
            (Allowed::Everyone(ty), Subject::Everyone(t)) => t == ty,
            _ => false,
        }
    }
}

impl fmt::Display for Allowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Allowed::Object(ty) => write!(f, "{ty}"),
            Allowed::Set(ty, relation) => write!(f, "{ty}#{relation}"),
            Allowed::Everyone(ty) => write!(f, "{ty}:*"),
        }
    }
}

/// An expression of relations and permissions of one type (KPR-0016, 3.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Expr {
    /// A relation or permission of the same type.
    Name(Name),
    /// Follows the relation, then asks the other type for the name: `a->b`.
    Follow(RelationName, Name),
    /// Any of them.
    Union(Vec<Expr>),
    /// All of them.
    Intersection(Vec<Expr>),
    /// The first, and not the second.
    Exclusion(Box<Expr>, Box<Expr>),
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn operand(f: &mut fmt::Formatter<'_>, e: &Expr) -> fmt::Result {
            match e {
                Expr::Name(_) | Expr::Follow(..) => write!(f, "{e}"),
                _ => write!(f, "({e})"),
            }
        }
        let join = |f: &mut fmt::Formatter<'_>, list: &[Expr], op: &str| {
            for (i, e) in list.iter().enumerate() {
                if i > 0 {
                    f.write_str(op)?;
                }
                operand(f, e)?;
            }
            Ok(())
        };
        match self {
            Expr::Name(name) => write!(f, "{name}"),
            Expr::Follow(relation, name) => write!(f, "{relation}->{name}"),
            Expr::Union(list) => join(f, list, " | "),
            Expr::Intersection(list) => join(f, list, " & "),
            Expr::Exclusion(left, right) => {
                operand(f, left)?;
                f.write_str(" - ")?;
                operand(f, right)
            }
        }
    }
}

/// A relation: the subjects it allows and who may write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relation {
    /// What its tuples may name.
    pub allowed: Vec<Allowed>,
    /// The permission on the same object one needs to write or remove its tuples; only the program if none.
    pub granted_by: Option<Expr>,
    /// Tuples must carry `until`, at most this many milliseconds after their `from` (or the write).
    pub valid_at_most: Option<i64>,
    /// Tuples may not begin before the write.
    pub valid_from_now: bool,
}

/// A member of a type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    /// A relation, which tuples are written for.
    Relation(Relation),
    /// A permission, derived from others.
    Permission(Expr),
}

/// What an assertion states (KPR-0016, 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// No such subject ever has the permission.
    Never(Allowed, Name),
    /// Every subject of the first has the second.
    Within(Expr, Expr),
    /// No subject has both.
    Apart(Expr, Expr),
}

/// A statement about every object of its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// Its name.
    pub name: Name,
    /// What it states.
    pub claim: Claim,
    /// Whether the schema alone proves it (only `never` can be).
    pub proven: bool,
}

/// One type of a schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeDef {
    /// Its relations and permissions, by name.
    pub members: BTreeMap<Name, Member>,
    /// Its assertions, by name.
    pub assertions: BTreeMap<Name, Assertion>,
}

/// How an assertion is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kept {
    /// The schema alone proves it.
    Proven,
    /// It is checked at every write.
    AtRunTime,
}

/// An assertion and how it is kept – as the parser reports it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AssertionReport {
    /// Its type.
    pub ty: TypeName,
    /// Its name.
    pub name: Name,
    /// Proven or kept at run time.
    pub kept: Kept,
}

/// A parsed and checked schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    types: BTreeMap<TypeName, TypeDef>,
    reports: Vec<AssertionReport>,
    hash: Sha256Hash,
}

/// Why a tuple does not fit a schema.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfit {
    /// Its object's type is not in the schema.
    #[error("no type {0}")]
    Type(TypeName),
    /// Its relation is not one of the type's.
    #[error("{0} has no relation {1}")]
    Relation(TypeName, RelationName),
    /// It names a permission, which has no tuples.
    #[error("{0} is a permission of {1}, not a relation")]
    Permission(RelationName, TypeName),
    /// Its subject is not of a form the relation allows.
    #[error("the relation {0} does not allow the subject {1}")]
    Subject(RelationName, Subject),
}

impl Schema {
    /// Parses and checks a schema's text; refused with line and column.
    pub fn parse(text: &str) -> Result<Schema, SchemaError> {
        let parsed = parse::parse(text)?;
        let types = check::check(parsed)?;
        let reports = types
            .iter()
            .flat_map(|(ty, def)| {
                def.assertions.values().map(|a| AssertionReport {
                    ty: ty.clone(),
                    name: a.name.clone(),
                    kept: if a.proven { Kept::Proven } else { Kept::AtRunTime },
                })
            })
            .collect();
        let mut schema = Schema { types, reports, hash: Sha256Hash([0; 32]) };
        schema.hash = Sha256Hash::of(schema.to_string().as_bytes());
        Ok(schema)
    }

    /// The hash of the schema's canonical text ([`fmt::Display`]): equal for schemas that differ only in layout,
    /// comments and the order of types and members.
    pub fn hash(&self) -> Sha256Hash {
        self.hash
    }

    /// Every assertion, proven or kept at run time.
    pub fn assertions(&self) -> &[AssertionReport] {
        &self.reports
    }

    /// The types.
    pub fn types(&self) -> &BTreeMap<TypeName, TypeDef> {
        &self.types
    }

    /// A type.
    pub fn ty(&self, ty: &str) -> Option<&TypeDef> {
        self.types.iter().find(|(name, _)| name.as_str() == ty).map(|(_, def)| def)
    }

    /// A member of a type.
    pub fn member(&self, ty: &str, name: &str) -> Option<&Member> {
        self.ty(ty)?.members.iter().find(|(n, _)| n.as_str() == name).map(|(_, m)| m)
    }

    /// A relation of a type.
    pub fn relation(&self, ty: &str, name: &str) -> Option<&Relation> {
        match self.member(ty, name)? {
            Member::Relation(relation) => Some(relation),
            Member::Permission(_) => None,
        }
    }

    /// Whether a tuple fits: its type and relation exist and its subject is of an allowed form. A stored tuple that
    /// does not is not counted (KPR-0016, 3).
    pub fn fits(&self, tuple: &Tuple) -> Result<(), Unfit> {
        let ty = &tuple.object.ty;
        let def = self.types.get(ty).ok_or_else(|| Unfit::Type(ty.clone()))?;
        match def.members.get(&tuple.relation) {
            None => Err(Unfit::Relation(ty.clone(), tuple.relation.clone())),
            Some(Member::Permission(_)) => Err(Unfit::Permission(tuple.relation.clone(), ty.clone())),
            Some(Member::Relation(relation)) => {
                if relation.allowed.iter().any(|allowed| allowed.admits(&tuple.subject)) {
                    Ok(())
                } else {
                    Err(Unfit::Subject(tuple.relation.clone(), tuple.subject.clone()))
                }
            }
        }
    }

    /// The relations of a type that are followed (`a` in `a->b`) somewhere in its expressions – what makes an object
    /// "below" another (KPR-0016, 10).
    pub fn followed(&self, ty: &str) -> Vec<RelationName> {
        self.follows(ty, false)
    }

    /// The relations of a type followed in its expressions or its assertions: what a change must look through for
    /// the assertions it may break.
    pub(crate) fn followed_or_asserted(&self, ty: &str) -> Vec<RelationName> {
        self.follows(ty, true)
    }

    fn follows(&self, ty: &str, with_assertions: bool) -> Vec<RelationName> {
        let mut out = Vec::new();
        fn walk(e: &Expr, out: &mut Vec<RelationName>) {
            match e {
                Expr::Name(_) => {}
                Expr::Follow(relation, _) => {
                    if !out.contains(relation) {
                        out.push(relation.clone());
                    }
                }
                Expr::Union(list) | Expr::Intersection(list) => list.iter().for_each(|e| walk(e, out)),
                Expr::Exclusion(l, r) => {
                    walk(l, out);
                    walk(r, out);
                }
            }
        }
        if let Some(def) = self.ty(ty) {
            for member in def.members.values() {
                match member {
                    Member::Permission(e) => walk(e, &mut out),
                    Member::Relation(r) => {
                        if let Some(e) = &r.granted_by {
                            walk(e, &mut out);
                        }
                    }
                }
            }
            if with_assertions {
                for assertion in def.assertions.values() {
                    if let Claim::Within(a, b) | Claim::Apart(a, b) = &assertion.claim {
                        walk(a, &mut out);
                        walk(b, &mut out);
                    }
                }
            }
        }
        out
    }
}

fn span(ms: i64) -> String {
    if ms % 86_400_000 == 0 {
        format!("{}d", ms / 86_400_000)
    } else if ms % 3_600_000 == 0 {
        format!("{}h", ms / 3_600_000)
    } else {
        format!("{}m", ms / 60_000)
    }
}

impl fmt::Display for Schema {
    /// The canonical text: types and members in the order of their names, one per line, without comments.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (ty, def) in &self.types {
            if def.members.is_empty() && def.assertions.is_empty() {
                writeln!(f, "type {ty} {{}}")?;
                continue;
            }
            writeln!(f, "type {ty} {{")?;
            for (name, member) in &def.members {
                match member {
                    Member::Relation(r) => {
                        write!(f, "  relation {name}: ")?;
                        for (i, allowed) in r.allowed.iter().enumerate() {
                            if i > 0 {
                                f.write_str(" | ")?;
                            }
                            write!(f, "{allowed}")?;
                        }
                        if let Some(e) = &r.granted_by {
                            write!(f, " granted by {e}")?;
                        }
                        if let Some(ms) = r.valid_at_most {
                            write!(f, " valid at most {}", span(ms))?;
                        }
                        if r.valid_from_now {
                            f.write_str(" valid from now")?;
                        }
                        writeln!(f)?;
                    }
                    Member::Permission(e) => writeln!(f, "  permission {name} = {e}")?,
                }
            }
            for (name, a) in &def.assertions {
                match &a.claim {
                    Claim::Never(allowed, p) => writeln!(f, "  assert {name}: never {allowed} {p}")?,
                    Claim::Within(l, r) => writeln!(f, "  assert {name}: {} within {}", Wrap(l), Wrap(r))?,
                    Claim::Apart(l, r) => writeln!(f, "  assert {name}: {} apart {}", Wrap(l), Wrap(r))?,
                }
            }
            writeln!(f, "}}")?;
        }
        Ok(())
    }
}

/// An expression in parentheses unless it is a single term – as an assertion's sides are written.
struct Wrap<'a>(&'a Expr);

impl fmt::Display for Wrap<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Expr::Name(_) | Expr::Follow(..) => write!(f, "{}", self.0),
            e => write!(f, "({e})"),
        }
    }
}
