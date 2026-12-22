// SPDX-License-Identifier: MIT
//! Access by relationships (kernoid's KPR 0016): who may do what to which object.
//!
//! Subjects are related to objects by **tuples** (`repo:kernoid/kernoid#writer@team:core#member`), and a program's
//! **schema** derives permissions from them – unions, intersections, exclusions, relations followed from object to
//! object, subject sets. This crate holds the schema language, its checks and the evaluation, as pure functions over
//! a store the caller answers ([`Tuples`]); the same on a server (`kernoid_platform::access`, PostgreSQL) and on a device
//! (tuples from a space's log, [`log`]). Besides the evaluation:
//!
//! - **time**: every tuple may count only from or until a time, and every question is asked [`At`] a point;
//! - **who may give a right**: `granted by` in the schema, checked by [`Access::admit`];
//! - **proofs** of a decision ([`proof`]), verifiable by anyone with the schema;
//! - **capabilities** ([`capability`]): links that carry a right, attenuable offline, revoked with their tuple;
//! - **assertions** in the schema, proven from it or kept at every write.
//!
//! The model's core follows Pang et al., *Zanzibar: Google's Consistent, Global Authorization System* (USENIX ATC
//! 2019); everything else, and all of the code, is kernoid's own.
//!
//! ```
//! use kernoid_access::{Access, At, Memory, Schema, Subject, Tuple};
//!
//! let schema = Schema::parse("
//!     type user {}
//!     type doc {
//!       relation owner: user
//!       relation viewer: user | user:*
//!       permission view = viewer | owner
//!     }
//! ").unwrap();
//! let tuples = Memory::of_tuples([Tuple::parse("doc:1#owner@user:ada").unwrap()]);
//! let access = Access::new(&schema);
//! let ada: Subject = "user:ada".parse().unwrap();
//! assert!(access.check(&tuples, &ada, "view", &"doc:1".parse().unwrap(), &At::now()).unwrap());
//! ```

mod admit;
pub mod capability;
mod eval;
pub mod log;
mod model;
pub mod principal;
pub mod proof;
pub mod sansio;
mod schema;
mod store;
mod time;

use kernoid_base::Sha256Hash;

pub use admit::{GrantError, Report, Unlawful};
pub use model::{
    Actor, At, Change, Context, LogPosition, Name, Object, Op, Position, RelationName, Stored, Subject, Tuple,
    TypeName, is_id, is_name,
};
pub use proof::{Keys, Proof, ProofError, Verdict, verify};
pub use schema::{
    Allowed, Assertion, AssertionReport, Claim, Expr, Kept, Member, Pos, Relation, Schema, SchemaError, TypeDef, Unfit,
};
pub use store::{Memory, Overlay, StoreError, Tuples, WithContext};
pub use time::Timestamp;

use eval::{Candidates, Engine};

/// How much one question may cost (KPR 0016, 6). A question that reaches a limit fails with
/// [`AccessError::TooComplex`] – it is never answered "no".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// Steps of subject sets and follows on one path.
    pub depth: u32,
    /// Tuples read for one question.
    pub tuples: u32,
    /// Candidates confirmed by `check` for one page of a list, and objects an assertion is checked on at a write.
    pub confirmations: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { depth: 32, tuples: 20_000, confirmations: 1_000 }
    }
}

impl Limits {
    /// Whether any limit is above the default – which a program may set, and should log (KPR 0016, 6).
    pub fn raised(&self) -> bool {
        let d = Limits::default();
        self.depth > d.depth || self.tuples > d.tuples || self.confirmations > d.confirmations
    }
}

/// Why a question has no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccessError {
    /// A limit was reached. Never to be taken as "no": programs deny.
    #[error("the question reached a limit")]
    TooComplex,
    /// The store could not answer.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The question names what the schema does not define.
    #[error("{0}")]
    Unknown(String),
    /// A page's cursor that is not one of this list.
    #[error("not a cursor of this list")]
    Cursor,
}

/// Which page of a list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PageRequest {
    /// The cursor of the page before ([`Page::next`]); the first page if none.
    pub after: Option<String>,
    /// At most this many items, from 1 to 1000.
    pub limit: u32,
}

impl PageRequest {
    /// The first page of at most `limit` items.
    pub fn first(limit: u32) -> Self {
        PageRequest { after: None, limit }
    }
}

/// A page of a list: complete, in order, with the cursor of the next one if there may be one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    /// The items.
    pub items: Vec<T>,
    /// The cursor of the next page.
    pub next: Option<String>,
}

/// Questions of one schema, with limits.
#[derive(Debug, Clone, Copy)]
pub struct Access<'a> {
    pub(crate) schema: &'a Schema,
    pub(crate) limits: Limits,
}

impl<'a> Access<'a> {
    /// Questions of `schema` with the default limits.
    pub fn new(schema: &'a Schema) -> Self {
        Access { schema, limits: Limits::default() }
    }

    /// The same with other limits.
    pub fn with_limits(self, limits: Limits) -> Self {
        Access { limits, ..self }
    }

    /// The schema.
    pub fn schema(&self) -> &'a Schema {
        self.schema
    }

    /// The limits.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    fn name(&self, ty: &TypeName, name: &str) -> Result<Name, AccessError> {
        match self.schema.member(ty.as_str(), name) {
            Some(_) => Ok(name.parse().expect("a member's name is a name")),
            None => Err(AccessError::Unknown(format!("{ty} has no {name}"))),
        }
    }

    /// Whether `subject` has `permission` – a relation or permission – on `object` at `at` (KPR 0016, 5).
    pub fn check(
        &self,
        tuples: &dyn Tuples,
        subject: &Subject,
        permission: &str,
        object: &Object,
        at: &At,
    ) -> Result<bool, AccessError> {
        let name = self.name(&object.ty, permission)?;
        Ok(Engine::new(self.schema, self.limits, tuples, at).has(object, &name, subject, 0)?)
    }

    /// As [`Access::check`], keeping the derivation: a proof (KPR 0016, 12), or none when the answer is no.
    pub fn explain(
        &self,
        tuples: &dyn Tuples,
        subject: &Subject,
        permission: &str,
        object: &Object,
        at: &At,
    ) -> Result<Option<Proof>, AccessError> {
        let name = self.name(&object.ty, permission)?;
        let mut engine = Engine::new(self.schema, self.limits, tuples, at);
        engine.proofs = Some(Vec::new());
        let Some(root) = engine.prove(object, &name, subject)? else { return Ok(None) };
        let arena = engine.proofs.take().unwrap_or_default();
        Ok(Some(Proof::assemble(self.schema, subject, &name, object, at, &arena, root)))
    }

    /// Objects of type `ty` the subject has `permission` on, in the order of their ids (KPR 0016, 5).
    pub fn list_objects(
        &self,
        tuples: &dyn Tuples,
        subject: &Subject,
        permission: &str,
        ty: &str,
        at: &At,
        page: &PageRequest,
    ) -> Result<Page<Object>, AccessError> {
        let ty: TypeName = ty.parse().map_err(|_| AccessError::Unknown(format!("no type {ty}")))?;
        let name = self.name(&ty, permission)?;
        let after = match &page.after {
            Some(cursor) => Some(cursor.parse::<Object>().map_err(|_| AccessError::Cursor)?),
            None => None,
        };
        let mut engine = Engine::new(self.schema, self.limits, tuples, at);
        let candidates = engine.object_candidates(subject, &ty, &name)?;
        self.page(candidates, after, page.limit, |engine, object| engine.has(object, &name, subject, 0), engine)
    }

    /// Subjects that have `permission` on `object`: objects and everyone of a type, never subject sets – those are
    /// expanded to their members (KPR 0016, 5). In the order of subjects. `user:*` is listed as such when everyone of
    /// the type has the permission, and an object that has it only because everyone of its type has it is not listed
    /// besides – which does not mean that every user has it: an exclusion may take it from one, so ask `check` of a
    /// user.
    pub fn list_subjects(
        &self,
        tuples: &dyn Tuples,
        object: &Object,
        permission: &str,
        at: &At,
        page: &PageRequest,
    ) -> Result<Page<Subject>, AccessError> {
        let name = self.name(&object.ty, permission)?;
        let after = match &page.after {
            Some(cursor) => Some(cursor.parse::<Subject>().map_err(|_| AccessError::Cursor)?),
            None => None,
        };
        let mut engine = Engine::new(self.schema, self.limits, tuples, at);
        let candidates = engine.subject_candidates(object, &name)?;
        self.page(candidates, after, page.limit, |engine, subject| engine.has(object, &name, subject, 0), engine)
    }

    fn page<T: Ord + Clone + ToString>(
        &self,
        candidates: Candidates<T>,
        after: Option<T>,
        limit: u32,
        mut confirm: impl FnMut(&mut Engine<'_>, &T) -> Result<bool, eval::Fail>,
        mut engine: Engine<'_>,
    ) -> Result<Page<T>, AccessError> {
        let limit = limit.clamp(1, 1000) as usize;
        let mut items = Vec::new();
        let mut confirmed = 0;
        let mut rest = candidates.0.into_iter().filter(|(item, _)| after.as_ref().is_none_or(|a| item > a)).peekable();
        while let Some((item, exact)) = rest.next() {
            let holds = exact || {
                confirmed += 1;
                if confirmed > self.limits.confirmations {
                    return Err(AccessError::TooComplex);
                }
                confirm(&mut engine, &item)?
            };
            if holds {
                items.push(item);
                if items.len() == limit {
                    let next = rest.peek().is_some().then(|| items.last().expect("one at least").to_string());
                    return Ok(Page { items, next });
                }
            }
        }
        Ok(Page { items, next: None })
    }

    /// The hash of the schema – what proofs and capabilities name.
    pub fn schema_hash(&self) -> Sha256Hash {
        self.schema.hash()
    }
}
