// SPDX-License-Identifier: MIT
//! The evaluation (KPR 0016, 3.3 and 5): `has` top-down with a visited set for the least fixpoint, exclusion as a
//! question of its own, the lists bottom-up (objects) and top-down (subjects) to a fixpoint, every candidate that came
//! through `&` or `-` confirmed by `has`. Synchronous over a [`Tuples`]; `crate::sansio` makes it a state machine.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

use crate::{
    AccessError, Limits,
    model::{At, Name, Object, Stored, Subject},
    proof::Step,
    schema::{Allowed, Expr, Member, Schema},
    store::{StoreError, Tuples},
};

/// Why an evaluation stopped without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fail {
    /// A limit was reached.
    TooComplex,
    /// The store failed.
    Store(StoreError),
}

impl From<Fail> for AccessError {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::TooComplex => AccessError::TooComplex,
            Fail::Store(e) => AccessError::Store(e),
        }
    }
}

type Key = (Object, Name, Subject);

/// What `has` found: whether it holds, its proof's index when proofs are built, and the lowest place on the stack a
/// visit was cut at (`usize::MAX` for none) – a "no" that depends on a cut above is not remembered.
#[derive(Debug, Clone, Copy)]
struct Found {
    yes: bool,
    proof: Option<u32>,
    cut: usize,
}

const NO: Found = Found { yes: false, proof: None, cut: usize::MAX };

/// The evaluation of the questions of one point, over one store.
pub(crate) struct Engine<'a> {
    pub schema: &'a Schema,
    limits: Limits,
    source: &'a dyn Tuples,
    pub at: &'a At,
    read: u64,
    steps: u64,
    of: HashMap<(Object, Name), Rc<Vec<Stored>>>,
    naming: HashMap<Subject, Rc<Vec<Stored>>>,
    yes: HashMap<Key, Option<u32>>,
    no: HashSet<Key>,
    stack: Vec<Key>,
    on_stack: HashMap<Key, usize>,
    /// The proof being built – none while proofs are not wanted.
    pub proofs: Option<Vec<Step>>,
}

impl<'a> Engine<'a> {
    pub fn new(schema: &'a Schema, limits: Limits, source: &'a dyn Tuples, at: &'a At) -> Self {
        Engine {
            schema,
            limits,
            source,
            at,
            read: 0,
            steps: 0,
            of: HashMap::new(),
            naming: HashMap::new(),
            yes: HashMap::new(),
            no: HashSet::new(),
            stack: Vec::new(),
            on_stack: HashMap::new(),
            proofs: None,
        }
    }

    /// Tuples read and steps taken so far.
    pub fn spent(&self) -> u64 {
        self.read + self.steps
    }

    fn count(&mut self, n: usize) -> Result<(), Fail> {
        self.read += n as u64;
        if self.read > u64::from(self.limits.tuples) { Err(Fail::TooComplex) } else { Ok(()) }
    }

    fn step(&mut self) -> Result<(), Fail> {
        self.steps += 1;
        // Every visit of a node reads tuples or follows a rule; 64 per tuple read is far beyond what any question
        // needs and stops an evaluation that circles without reading.
        if self.steps > u64::from(self.limits.tuples).saturating_mul(64).max(1024) {
            Err(Fail::TooComplex)
        } else {
            Ok(())
        }
    }

    /// The tuples of `object#relation` that count: valid at the point and fitting the schema, in a fixed order.
    pub fn tuples_of(&mut self, object: &Object, relation: &Name) -> Result<Rc<Vec<Stored>>, Fail> {
        let key = (object.clone(), relation.clone());
        if let Some(found) = self.of.get(&key) {
            return Ok(found.clone());
        }
        let mut out = Vec::new();
        self.source.of(object, relation, self.at, &mut out).map_err(Fail::Store)?;
        let at = self.at;
        let schema = self.schema;
        out.retain(|s| {
            s.tuple.object == *object && s.tuple.relation == *relation && s.visible(at) && schema.fits(&s.tuple).is_ok()
        });
        out.sort();
        out.dedup();
        self.count(out.len())?;
        let out = Rc::new(out);
        self.of.insert(key, out.clone());
        Ok(out)
    }

    /// The tuples that name `subject` and count.
    pub fn tuples_naming(&mut self, subject: &Subject) -> Result<Rc<Vec<Stored>>, Fail> {
        if let Some(found) = self.naming.get(subject) {
            return Ok(found.clone());
        }
        let mut out = Vec::new();
        self.source.naming(subject, self.at, &mut out).map_err(Fail::Store)?;
        let at = self.at;
        let schema = self.schema;
        out.retain(|s| s.tuple.subject == *subject && s.visible(at) && schema.fits(&s.tuple).is_ok());
        out.sort();
        out.dedup();
        self.count(out.len())?;
        let out = Rc::new(out);
        self.naming.insert(subject.clone(), out.clone());
        Ok(out)
    }

    fn proof(&mut self, step: impl FnOnce() -> Step) -> Option<u32> {
        let proofs = self.proofs.as_mut()?;
        proofs.push(step());
        Some(proofs.len() as u32 - 1)
    }

    /// Whether `subject` has `name` on `object` (KPR 0016, 3.3).
    pub fn has(&mut self, object: &Object, name: &Name, subject: &Subject, depth: u32) -> Result<bool, Fail> {
        Ok(self.node(object, name, subject, depth)?.yes)
    }

    /// As [`Engine::has`], with the index of its proof.
    pub fn prove(&mut self, object: &Object, name: &Name, subject: &Subject) -> Result<Option<u32>, Fail> {
        let found = self.node(object, name, subject, 0)?;
        Ok(if found.yes { found.proof } else { None })
    }

    fn node(&mut self, object: &Object, name: &Name, subject: &Subject, depth: u32) -> Result<Found, Fail> {
        self.step()?;
        let key = (object.clone(), name.clone(), subject.clone());
        let building = self.proofs.is_some();
        if let Some(proof) = self.yes.get(&key)
            && (!building || proof.is_some())
        {
            return Ok(Found { yes: true, proof: *proof, cut: usize::MAX });
        }
        if self.no.contains(&key) {
            return Ok(NO);
        }
        if let Some(&place) = self.on_stack.get(&key) {
            return Ok(Found { cut: place, ..NO });
        }
        let schema = self.schema;
        let Some(member) = schema.member(object.ty.as_str(), name.as_str()) else { return Ok(NO) };
        let place = self.stack.len();
        self.stack.push(key.clone());
        self.on_stack.insert(key.clone(), place);
        let found = match member {
            Member::Relation(_) => self.relation(object, name, subject, depth),
            Member::Permission(e) => self.expr(object, e, subject, depth),
        };
        self.stack.pop();
        self.on_stack.remove(&key);
        let found = found?;
        if found.yes {
            self.yes.insert(key, found.proof);
            return Ok(Found { cut: usize::MAX, ..found });
        }
        if found.cut >= place {
            self.no.insert(key);
            return Ok(NO);
        }
        Ok(found)
    }

    fn deeper(&self, depth: u32) -> Result<u32, Fail> {
        if depth + 1 > self.limits.depth { Err(Fail::TooComplex) } else { Ok(depth + 1) }
    }

    fn relation(&mut self, object: &Object, relation: &Name, subject: &Subject, depth: u32) -> Result<Found, Fail> {
        let tuples = self.tuples_of(object, relation)?;
        for stored in tuples.iter() {
            let direct = stored.tuple.subject == *subject
                || matches!((&stored.tuple.subject, subject), (Subject::Everyone(t), Subject::Object(o)) if o.ty == *t);
            if direct {
                let proof = self.proof(|| Step::Relation { tuple: stored.clone(), below: None });
                return Ok(Found { yes: true, proof, cut: usize::MAX });
            }
        }
        let mut cut = usize::MAX;
        for stored in tuples.iter() {
            if let Subject::Set(q, r) = &stored.tuple.subject {
                let below = self.node(q, r, subject, self.deeper(depth)?)?;
                if below.yes {
                    let proof = self.proof(|| Step::Relation { tuple: stored.clone(), below: below.proof });
                    return Ok(Found { yes: true, proof, cut: usize::MAX });
                }
                cut = cut.min(below.cut);
            }
        }
        Ok(Found { cut, ..NO })
    }

    fn expr(&mut self, object: &Object, e: &Expr, subject: &Subject, depth: u32) -> Result<Found, Fail> {
        self.step()?;
        match e {
            Expr::Name(name) => {
                let below = self.node(object, name, subject, depth)?;
                if !below.yes {
                    return Ok(below);
                }
                let proof = match below.proof {
                    Some(below) => self.proof(|| Step::Name { below }),
                    None => None,
                };
                Ok(Found { proof, ..below })
            }
            Expr::Follow(relation, name) => {
                let tuples = self.tuples_of(object, relation)?;
                let mut cut = usize::MAX;
                for stored in tuples.iter() {
                    if let Subject::Object(q) = &stored.tuple.subject {
                        let below = self.node(q, name, subject, self.deeper(depth)?)?;
                        if below.yes {
                            let proof = match below.proof {
                                Some(below) => self.proof(|| Step::Follow { tuple: stored.clone(), below }),
                                None => None,
                            };
                            return Ok(Found { yes: true, proof, cut: usize::MAX });
                        }
                        cut = cut.min(below.cut);
                    }
                }
                Ok(Found { cut, ..NO })
            }
            Expr::Union(list) => {
                let mut cut = usize::MAX;
                for (branch, e) in list.iter().enumerate() {
                    let below = self.expr(object, e, subject, depth)?;
                    if below.yes {
                        let proof = match below.proof {
                            Some(below) => self.proof(|| Step::Union { branch: branch as u32, below }),
                            None => None,
                        };
                        return Ok(Found { yes: true, proof, cut: usize::MAX });
                    }
                    cut = cut.min(below.cut);
                }
                Ok(Found { cut, ..NO })
            }
            Expr::Intersection(list) => {
                let mut proofs = Vec::new();
                for e in list {
                    let below = self.expr(object, e, subject, depth)?;
                    if !below.yes {
                        return Ok(Found { cut: below.cut, ..NO });
                    }
                    proofs.push(below.proof);
                }
                let proof = if proofs.iter().all(Option::is_some) {
                    let below: Vec<u32> = proofs.into_iter().flatten().collect();
                    self.proof(|| Step::Intersection { below })
                } else {
                    None
                };
                Ok(Found { yes: true, proof, cut: usize::MAX })
            }
            Expr::Exclusion(left, right) => {
                let left = self.expr(object, left, subject, depth)?;
                if !left.yes {
                    return Ok(left);
                }
                if self.excluded(object, right, subject, depth)? {
                    return Ok(NO);
                }
                let proof = match left.proof {
                    Some(left) => self.proof(|| Step::Exclusion { left }),
                    None => None,
                };
                Ok(Found { yes: true, proof, cut: usize::MAX })
            }
        }
    }

    /// The right side of an exclusion: a question of its own, complete – its own visited set, no proof – counted in
    /// the whole question's limits.
    pub fn excluded(&mut self, object: &Object, e: &Expr, subject: &Subject, depth: u32) -> Result<bool, Fail> {
        let stack = std::mem::take(&mut self.stack);
        let on_stack = std::mem::take(&mut self.on_stack);
        let proofs = self.proofs.take();
        let found = self.expr(object, e, subject, depth);
        self.stack = stack;
        self.on_stack = on_stack;
        self.proofs = proofs;
        Ok(found?.yes)
    }

    /// Whether an expression holds for a subject on an object, as a question of its own (assertions, proofs).
    pub fn holds(&mut self, object: &Object, e: &Expr, subject: &Subject) -> Result<bool, Fail> {
        self.excluded(object, e, subject, 0)
    }

    /// Objects of type `ty` the subject may have `name` on, each with whether a derivation is certain (`true`) or
    /// came through `&` or `-` and must be confirmed. A fixpoint over the schema's graph, bottom-up from the subject.
    pub fn object_candidates(&mut self, subject: &Subject, ty: &Name, name: &Name) -> Result<Candidates<Object>, Fail> {
        let mut known: HashMap<(Name, Name), Candidates<Object>> = HashMap::new();
        loop {
            let mut round = Round { done: HashMap::new(), path: HashSet::new() };
            let found = self.objects(subject, ty, name, &known, &mut round)?;
            let changed = round.done.iter().any(|(k, v)| known.get(k) != Some(v));
            known = round.done;
            if !changed {
                return Ok(found);
            }
        }
    }

    fn objects(
        &mut self,
        subject: &Subject,
        ty: &Name,
        name: &Name,
        known: &HashMap<(Name, Name), Candidates<Object>>,
        round: &mut Round<(Name, Name), Object>,
    ) -> Result<Candidates<Object>, Fail> {
        self.step()?;
        let key = (ty.clone(), name.clone());
        if let Some(done) = round.done.get(&key) {
            return Ok(done.clone());
        }
        if round.path.contains(&key) {
            return Ok(known.get(&key).cloned().unwrap_or_default());
        }
        let schema = self.schema;
        let Some(member) = schema.member(ty.as_str(), name.as_str()) else { return Ok(Candidates::new()) };
        round.path.insert(key.clone());
        let found = match member {
            Member::Relation(relation) => {
                let mut found = Candidates::new();
                let mut names = vec![subject.clone()];
                if let Subject::Object(o) = subject {
                    names.push(Subject::Everyone(o.ty.clone()));
                }
                for named in names {
                    for stored in self.tuples_naming(&named)?.iter() {
                        if stored.tuple.object.ty == *ty && stored.tuple.relation == *name {
                            found.add(stored.tuple.object.clone(), true);
                        }
                    }
                }
                for allowed in &relation.allowed {
                    if let Allowed::Set(u, r) = allowed {
                        let sets = self.objects(subject, u, r, known, round)?;
                        for (q, exact) in sets.0 {
                            for stored in self.tuples_naming(&Subject::Set(q, r.clone()))?.iter() {
                                if stored.tuple.object.ty == *ty && stored.tuple.relation == *name {
                                    found.add(stored.tuple.object.clone(), exact);
                                }
                            }
                        }
                    }
                }
                Ok(found)
            }
            Member::Permission(e) => self.objects_expr(subject, ty, e, known, round),
        };
        round.path.remove(&key);
        let found = found?;
        round.done.insert(key, found.clone());
        Ok(found)
    }

    fn objects_expr(
        &mut self,
        subject: &Subject,
        ty: &Name,
        e: &Expr,
        known: &HashMap<(Name, Name), Candidates<Object>>,
        round: &mut Round<(Name, Name), Object>,
    ) -> Result<Candidates<Object>, Fail> {
        Ok(match e {
            Expr::Name(name) => self.objects(subject, ty, name, known, round)?,
            Expr::Follow(relation, name) => {
                let mut found = Candidates::new();
                let schema = self.schema;
                let Some(r) = schema.relation(ty.as_str(), relation.as_str()) else { return Ok(found) };
                for allowed in &r.allowed {
                    if let Allowed::Object(u) = allowed {
                        let targets = self.objects(subject, u, name, known, round)?;
                        for (q, exact) in targets.0 {
                            for stored in self.tuples_naming(&Subject::Object(q))?.iter() {
                                if stored.tuple.object.ty == *ty && stored.tuple.relation == *relation {
                                    found.add(stored.tuple.object.clone(), exact);
                                }
                            }
                        }
                    }
                }
                found
            }
            Expr::Union(list) => {
                let mut found = Candidates::new();
                for e in list {
                    found.merge(self.objects_expr(subject, ty, e, known, round)?);
                }
                found
            }
            Expr::Intersection(list) => {
                // Every operand is computed – each may be a stratum of the fixpoint – and the first gives the
                // candidates, to be confirmed.
                let mut first = None;
                for e in list {
                    let found = self.objects_expr(subject, ty, e, known, round)?;
                    first.get_or_insert(found);
                }
                first.unwrap_or_default().uncertain()
            }
            Expr::Exclusion(left, _) => self.objects_expr(subject, ty, left, known, round)?.uncertain(),
        })
    }

    /// Subjects – objects and everyone of a type, never sets – that may have `name` on `object`, each with whether
    /// it is certain. Top-down to a fixpoint. An object may have a permission through `t:*` while `t:*` itself does
    /// not – when the right side of an exclusion holds for everyone of its type but not for that object, because a
    /// still deeper exclusion names it. So the right side of an exclusion is searched too, both sides of every
    /// exclusion within it (`mention`), for objects to confirm.
    pub fn subject_candidates(&mut self, object: &Object, name: &Name) -> Result<Candidates<Subject>, Fail> {
        let mut known: HashMap<(Object, Name, bool), Candidates<Subject>> = HashMap::new();
        loop {
            let mut round = Round { done: HashMap::new(), path: HashSet::new() };
            let found = self.subjects(object, name, 0, false, &known, &mut round)?;
            let changed = round.done.iter().any(|(k, v)| known.get(k) != Some(v));
            known = round.done;
            if !changed {
                return Ok(found);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn subjects(
        &mut self,
        object: &Object,
        name: &Name,
        depth: u32,
        mention: bool,
        known: &HashMap<(Object, Name, bool), Candidates<Subject>>,
        round: &mut Round<(Object, Name, bool), Subject>,
    ) -> Result<Candidates<Subject>, Fail> {
        self.step()?;
        let key = (object.clone(), name.clone(), mention);
        if let Some(done) = round.done.get(&key) {
            return Ok(done.clone());
        }
        if round.path.contains(&key) {
            return Ok(known.get(&key).cloned().unwrap_or_default());
        }
        let schema = self.schema;
        let Some(member) = schema.member(object.ty.as_str(), name.as_str()) else { return Ok(Candidates::new()) };
        round.path.insert(key.clone());
        let found = match member {
            Member::Relation(_) => (|| {
                let mut found = Candidates::new();
                for stored in self.tuples_of(object, name)?.iter() {
                    match &stored.tuple.subject {
                        Subject::Set(q, r) => {
                            let depth = self.deeper(depth)?;
                            found.merge(self.subjects(q, r, depth, mention, known, round)?);
                        }
                        subject => found.add(subject.clone(), !mention),
                    }
                }
                Ok(found)
            })(),
            Member::Permission(e) => self.subjects_expr(object, e, depth, mention, known, round),
        };
        round.path.remove(&key);
        let found = found?;
        round.done.insert(key, found.clone());
        Ok(found)
    }

    #[allow(clippy::too_many_arguments)]
    fn subjects_expr(
        &mut self,
        object: &Object,
        e: &Expr,
        depth: u32,
        mention: bool,
        known: &HashMap<(Object, Name, bool), Candidates<Subject>>,
        round: &mut Round<(Object, Name, bool), Subject>,
    ) -> Result<Candidates<Subject>, Fail> {
        Ok(match e {
            Expr::Name(name) => self.subjects(object, name, depth, mention, known, round)?,
            Expr::Follow(relation, name) => {
                let mut found = Candidates::new();
                for stored in self.tuples_of(object, relation)?.iter() {
                    if let Subject::Object(q) = &stored.tuple.subject {
                        let depth = self.deeper(depth)?;
                        found.merge(self.subjects(q, name, depth, mention, known, round)?);
                    }
                }
                found
            }
            Expr::Union(list) | Expr::Intersection(list) => {
                // An intersection's candidates are any operand's: a subject that has every operand only through
                // `t:*` in some of them is named in another, or is covered by `t:*`.
                let mut found = Candidates::new();
                for e in list {
                    found.merge(self.subjects_expr(object, e, depth, mention, known, round)?);
                }
                if matches!(e, Expr::Intersection(_)) { found.uncertain() } else { found }
            }
            Expr::Exclusion(left, right) => {
                let mut found = self.subjects_expr(object, left, depth, mention, known, round)?;
                let named = self.subjects_expr(object, right, depth, true, known, round)?;
                found.merge(Candidates(
                    named
                        .0
                        .into_iter()
                        .filter(|(s, _)| matches!(s, Subject::Object(_)))
                        .map(|(s, _)| (s, false))
                        .collect(),
                ));
                found.uncertain()
            }
        })
    }

    /// Whether `object` is `ancestor` or below it: reached from it by tuples of relations its type follows
    /// (KPR 0016, 9).
    pub fn below(&mut self, object: &Object, ancestor: &Object) -> Result<bool, Fail> {
        let mut seen = BTreeSet::new();
        let mut level = vec![object.clone()];
        for _ in 0..=self.limits.depth {
            let mut next = Vec::new();
            for o in level {
                if o == *ancestor {
                    return Ok(true);
                }
                if !seen.insert(o.clone()) {
                    continue;
                }
                for relation in self.schema.followed(o.ty.as_str()) {
                    for stored in self.tuples_of(&o, &relation)?.iter() {
                        if let Subject::Object(q) = &stored.tuple.subject {
                            next.push(q.clone());
                        }
                    }
                }
            }
            if next.is_empty() {
                return Ok(false);
            }
            level = next;
        }
        Err(Fail::TooComplex)
    }
}

/// One round of a list's fixpoint: what was computed, and what is being computed.
struct Round<K, T: Ord> {
    done: HashMap<K, Candidates<T>>,
    path: HashSet<K>,
}

/// Candidates of a list, each with whether it is certain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidates<T: Ord>(pub BTreeMap<T, bool>);

impl<T: Ord> Default for Candidates<T> {
    fn default() -> Self {
        Candidates(BTreeMap::new())
    }
}

impl<T: Ord> Candidates<T> {
    fn new() -> Self {
        Self::default()
    }

    fn add(&mut self, item: T, exact: bool) {
        let entry = self.0.entry(item).or_insert(exact);
        *entry |= exact;
    }

    fn merge(&mut self, other: Candidates<T>) {
        for (item, exact) in other.0 {
            self.add(item, exact);
        }
    }

    fn uncertain(mut self) -> Self {
        self.0.values_mut().for_each(|exact| *exact = false);
        self
    }
}
