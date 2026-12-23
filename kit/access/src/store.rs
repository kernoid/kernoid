// SPDX-License-Identifier: MIT
//! Where the evaluation reads tuples from (KPR 0016, 13.1): a trait the caller answers, the store in memory, and the
//! views the engine builds on a store – a change not yet written, tuples given for one question.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Actor, At, Object, Position, RelationName, Stored, Subject, Tuple};

/// Why a store could not answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the store could not answer: {0}")]
pub struct StoreError(pub String);

/// A store the evaluation reads from. Both functions append what they find to `out`; they may append tuples that do
/// not count at `at` (the engine checks again), but must not leave out one that does. A store that answers
/// [`crate::Access::admit`] also gives those that are there at `at`'s position and count only later: the assertions
/// are kept for the time ahead as well.
pub trait Tuples {
    /// The tuples of `object#relation` that count at `at`.
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError>;
    /// The tuples that name `subject` exactly – an object, a subject set or everyone of a type – and count at `at`.
    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError>;
}

impl<T: Tuples + ?Sized> Tuples for &T {
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        (**self).of(object, relation, at, out)
    }

    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        (**self).naming(subject, at, out)
    }
}

/// Tuples in memory, with their history: what was taken away stays, marked, so that questions at an earlier position
/// see it. The tests' store, a device's state replayed from a log ([`crate::log`]), a snapshot from a server.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    tuples: Vec<Stored>,
    by_object: BTreeMap<(Object, RelationName), Vec<usize>>,
    by_subject: BTreeMap<Subject, Vec<usize>>,
}

impl Memory {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store of these tuples, as the program wrote them.
    pub fn of_tuples(tuples: impl IntoIterator<Item = Tuple>) -> Self {
        let mut memory = Memory::new();
        for tuple in tuples {
            memory.insert(Stored::system(tuple));
        }
        memory
    }

    /// Keeps a stored tuple as it is.
    pub fn insert(&mut self, stored: Stored) {
        let index = self.tuples.len();
        self.by_object.entry((stored.tuple.object.clone(), stored.tuple.relation.clone())).or_default().push(index);
        self.by_subject.entry(stored.tuple.subject.clone()).or_default().push(index);
        self.tuples.push(stored);
    }

    /// Adds a tuple at `position`; false if the very same tuple, with the same validity, is already there and not
    /// taken away.
    pub fn add(&mut self, tuple: Tuple, actor: Actor, position: Option<Position>, signed: Option<String>) -> bool {
        let exists = self.active(&tuple.object, &tuple.relation).any(|stored| stored.tuple == tuple);
        if exists {
            return false;
        }
        self.insert(Stored { tuple, added: position, removed: None, granted_by: actor, signed, context: None });
        true
    }

    /// Takes away, at `position`, every tuple of the same object, relation and subject; how many.
    pub fn remove(&mut self, tuple: &Tuple, position: Position) -> usize {
        let indexes = self.by_object.get(&(tuple.object.clone(), tuple.relation.clone())).cloned().unwrap_or_default();
        let mut count = 0;
        for index in indexes {
            let stored = &mut self.tuples[index];
            if stored.removed.is_none() && stored.tuple.same(tuple) {
                stored.removed = Some(position.clone());
                count += 1;
            }
        }
        count
    }

    fn active<'a>(&'a self, object: &Object, relation: &RelationName) -> impl Iterator<Item = &'a Stored> + 'a {
        let indexes = self.by_object.get(&(object.clone(), relation.clone())).map(Vec::as_slice).unwrap_or(&[]);
        indexes.iter().map(|&i| &self.tuples[i]).filter(|stored| stored.removed.is_none())
    }

    /// Forgets what happened at `position` or after: tuples added there go, removals there are undone. A log's state
    /// goes back so to take in an event that arrived late (KPR 0016, 8.2).
    pub fn rewind(&mut self, position: &Position) {
        let tuples = std::mem::take(&mut self.tuples);
        self.by_object.clear();
        self.by_subject.clear();
        for mut stored in tuples {
            if stored.added.as_ref().is_some_and(|added| added >= position) {
                continue;
            }
            if stored.removed.as_ref().is_some_and(|removed| removed >= position) {
                stored.removed = None;
            }
            self.insert(stored);
        }
    }

    /// Every tuple kept, taken away or not.
    pub fn all(&self) -> &[Stored] {
        &self.tuples
    }

    /// The relations of objects changed after `position` – what a cache must forget (KPR 0016, 5).
    pub fn changed_since(&self, position: &Position) -> Vec<(Object, RelationName)> {
        let changed: BTreeSet<(Object, RelationName)> = self
            .tuples
            .iter()
            .filter(|s| {
                s.added.as_ref().is_some_and(|a| a > position) || s.removed.as_ref().is_some_and(|r| r > position)
            })
            .map(|s| (s.tuple.object.clone(), s.tuple.relation.clone()))
            .collect();
        changed.into_iter().collect()
    }
}

impl Tuples for Memory {
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        if let Some(indexes) = self.by_object.get(&(object.clone(), relation.clone())) {
            out.extend(indexes.iter().map(|&i| &self.tuples[i]).filter(|s| s.written(at)).cloned());
        }
        Ok(())
    }

    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        if let Some(indexes) = self.by_subject.get(subject) {
            out.extend(indexes.iter().map(|&i| &self.tuples[i]).filter(|s| s.written(at)).cloned());
        }
        Ok(())
    }
}

/// A store with a change applied on top, not yet written: what the world would be after it – for the assertions of
/// [`crate::Access::admit`].
#[derive(Debug)]
pub struct Overlay<'a, T: ?Sized> {
    base: &'a T,
    added: Option<Stored>,
    removed: Option<Tuple>,
}

impl<'a, T: Tuples + ?Sized> Overlay<'a, T> {
    /// `base` with `stored` added.
    pub fn adding(base: &'a T, stored: Stored) -> Self {
        Overlay { base, added: Some(stored), removed: None }
    }

    /// `base` without the tuples of the same object, relation and subject as `tuple`.
    pub fn removing(base: &'a T, tuple: Tuple) -> Self {
        Overlay { base, added: None, removed: Some(tuple) }
    }

    fn keep(&self, from: usize, out: &mut Vec<Stored>) {
        if let Some(removed) = &self.removed {
            let mut i = from;
            while i < out.len() {
                if out[i].tuple.same(removed) {
                    out.remove(i);
                } else {
                    i += 1;
                }
            }
        }
    }
}

impl<T: Tuples + ?Sized> Tuples for Overlay<'_, T> {
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        let from = out.len();
        self.base.of(object, relation, at, out)?;
        self.keep(from, out);
        if let Some(added) = &self.added
            && added.tuple.object == *object
            && added.tuple.relation == *relation
        {
            out.push(added.clone());
        }
        Ok(())
    }

    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        let from = out.len();
        self.base.naming(subject, at, out)?;
        self.keep(from, out);
        if let Some(added) = &self.added
            && added.tuple.subject == *subject
        {
            out.push(added.clone());
        }
        Ok(())
    }
}

/// A store with tuples given for one question only – contextual tuples ([`crate::principal`], KPR 0016, 11).
#[derive(Debug)]
pub struct WithContext<'a, T: ?Sized> {
    base: &'a T,
    context: Memory,
}

impl<'a, T: Tuples + ?Sized> WithContext<'a, T> {
    /// `base` and these tuples besides.
    pub fn new(base: &'a T, context: impl IntoIterator<Item = Stored>) -> Self {
        let mut memory = Memory::new();
        for stored in context {
            memory.insert(stored);
        }
        WithContext { base, context: memory }
    }
}

impl<T: Tuples + ?Sized> Tuples for WithContext<'_, T> {
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        self.base.of(object, relation, at, out)?;
        self.context.of(object, relation, &At { position: None, ..at.clone() }, out)
    }

    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        self.base.naming(subject, at, out)?;
        self.context.naming(subject, &At { position: None, ..at.clone() }, out)
    }
}
