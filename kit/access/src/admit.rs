// SPDX-License-Identifier: MIT
//! Who may give a right (KPR 0016, 7) and the assertions kept at every write (10): [`Access::admit`] checks a change
//! before it is written; [`Access::audit`] finds stored tuples a schema no longer allows.

use std::collections::BTreeSet;

use crate::{
    Access, AccessError,
    eval::{Engine, Fail},
    model::{Actor, At, Change, Object, Op, Stored, Subject},
    schema::{Allowed, Claim, Member, Unfit},
    store::{Overlay, Tuples},
};

/// Why a change is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// The tuple does not fit the schema.
    #[error(transparent)]
    Unfit(#[from] Unfit),
    /// The relation has no `granted by`: only the program writes it.
    #[error("only the program writes {0}")]
    OnlySystem(String),
    /// The actor does not have the relation's `granted by` on the object.
    #[error("{actor} may not write {relation} of {object}")]
    NotGranted { actor: String, relation: String, object: String },
    /// The validity does not satisfy the relation's options, or ends before it begins.
    #[error("{0}")]
    Validity(String),
    /// After the change, the assertion would not hold.
    #[error("the change breaks the assertion {0}")]
    Assertion(String),
    /// What the change reaches is beyond the limits: its assertions cannot be checked at once.
    #[error("what the change reaches is too large to check the assertions")]
    AssertionUnchecked,
    /// A question of the check failed.
    #[error(transparent)]
    Access(#[from] AccessError),
}

impl From<Fail> for GrantError {
    fn from(fail: Fail) -> Self {
        GrantError::Access(fail.into())
    }
}

/// Why a stored tuple is not counted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlawful {
    /// The schema does not allow it (any more).
    #[error(transparent)]
    Unfit(Unfit),
    /// With it, an assertion does not hold.
    #[error("it breaks the assertion {0}")]
    Assertion(String),
}

/// What a schema took away: stored tuples it does not count (KPR 0016, 10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// Each with why.
    pub unlawful: Vec<(Stored, Unlawful)>,
}

impl Access<'_> {
    /// Checks a change before it is written, at the point it will take (`at`: what is written before it, the time of
    /// the write): the tuple fits the schema, the actor has the relation's `granted by` – or is the program, or removes
    /// a tuple that names itself –, the validity satisfies the relation's options, and every assertion still holds
    /// for the subjects the change touches on the objects it reaches (KPR 0016, 7 and 10).
    pub fn admit(&self, tuples: &dyn Tuples, change: &Change, at: &At) -> Result<(), GrantError> {
        let tuple = &change.tuple;
        self.schema.fits(tuple)?;
        let Some(Member::Relation(relation)) = self.schema.member(tuple.object.ty.as_str(), tuple.relation.as_str())
        else {
            unreachable!("a tuple that fits names a relation");
        };
        let mut engine = Engine::new(self.schema, self.limits, tuples, at);
        match &change.actor {
            Actor::System => {}
            Actor::Subject(actor) => {
                let leaving = change.op == Op::Remove && tuple.subject == *actor;
                if !leaving {
                    let Some(guard) = &relation.granted_by else {
                        return Err(GrantError::OnlySystem(format!("{}#{}", tuple.object, tuple.relation)));
                    };
                    if !engine.holds(&tuple.object, guard, actor)? {
                        return Err(GrantError::NotGranted {
                            actor: actor.to_string(),
                            relation: tuple.relation.to_string(),
                            object: tuple.object.to_string(),
                        });
                    }
                }
            }
        }
        if change.op == Op::Add {
            if let (Some(from), Some(until)) = (tuple.from, tuple.until)
                && until <= from
            {
                return Err(GrantError::Validity(format!("{tuple} ends before it begins")));
            }
            if relation.valid_from_now && tuple.from.is_some_and(|from| from < at.time) {
                return Err(GrantError::Validity(format!("{} counts only from the write on", tuple.relation)));
            }
            if let Some(span) = relation.valid_at_most {
                let start = tuple.from.unwrap_or(at.time);
                let latest = start.plus_millis(span);
                match (tuple.until, latest) {
                    (Some(until), Some(latest)) if until <= latest => {}
                    _ => {
                        return Err(GrantError::Validity(format!(
                            "{} must end at most {} minutes after it begins",
                            tuple.relation,
                            span / 60_000
                        )));
                    }
                }
            }
        }
        self.assertions(tuples, change, at)
    }

    /// The assertions at a write: on every object the change reaches, for every subject it touches, after the change.
    fn assertions(&self, tuples: &dyn Tuples, change: &Change, at: &At) -> Result<(), GrantError> {
        let checked = self.schema.types().values().any(|t| t.assertions.values().any(|a| !a.proven));
        if !checked {
            return Ok(());
        }
        let tuple = &change.tuple;
        let unchecked = || if change.accept_unchecked { Ok(()) } else { Err(GrantError::AssertionUnchecked) };
        let mut engine = Engine::new(self.schema, self.limits, tuples, at);
        // The subjects it touches: the tuple's, and the members of a subject set.
        let mut subjects = BTreeSet::from([tuple.subject.clone()]);
        if let Subject::Set(q, r) = &tuple.subject {
            match engine.subject_candidates(q, r) {
                Ok(found) if found.0.len() <= self.limits.confirmations as usize => {
                    subjects.extend(found.0.into_keys())
                }
                Ok(_) | Err(Fail::TooComplex) => return unchecked(),
                Err(fail) => return Err(fail.into()),
            }
        }
        // The objects it reaches: its own, and whatever reaches it as a subject set or by a followed relation.
        let reached = match self.reached(&mut engine, &tuple.object) {
            Ok(Some(reached)) => reached,
            Ok(None) | Err(Fail::TooComplex) => return unchecked(),
            Err(fail) => return Err(fail.into()),
        };
        let after: Box<dyn Tuples + '_> = match change.op {
            Op::Add => Box::new(Overlay::adding(
                tuples,
                Stored {
                    tuple: tuple.clone(),
                    added: at.position.clone(),
                    removed: None,
                    granted_by: change.actor.clone(),
                    signed: None,
                    context: None,
                },
            )),
            Op::Remove => Box::new(Overlay::removing(tuples, tuple.clone())),
        };
        let mut engine = Engine::new(self.schema, self.limits, &*after, at);
        for object in &reached {
            for subject in &subjects {
                if let Some(name) = self.broken(&mut engine, object, subject)? {
                    return Err(GrantError::Assertion(name));
                }
            }
        }
        Ok(())
    }

    /// Objects whose permissions may depend on `object`; none if more than the limits allow.
    fn reached(&self, engine: &mut Engine<'_>, object: &Object) -> Result<Option<Vec<Object>>, Fail> {
        let mut seen = BTreeSet::from([object.clone()]);
        let mut level = vec![object.clone()];
        let mut depth = 0;
        while !level.is_empty() {
            depth += 1;
            if depth > self.limits.depth {
                return Ok(None);
            }
            let mut next = Vec::new();
            for o in level {
                let mut named = vec![Subject::Object(o.clone())];
                if let Some(def) = self.schema.ty(o.ty.as_str()) {
                    named.extend(def.members.keys().map(|n| Subject::Set(o.clone(), n.clone())));
                }
                for subject in named {
                    for stored in engine.tuples_naming(&subject)?.iter() {
                        let by_object = matches!(subject, Subject::Object(_));
                        let followed = !by_object
                            || self
                                .schema
                                .followed_or_asserted(stored.tuple.object.ty.as_str())
                                .contains(&stored.tuple.relation);
                        if followed && seen.insert(stored.tuple.object.clone()) {
                            if seen.len() > self.limits.confirmations as usize {
                                return Ok(None);
                            }
                            next.push(stored.tuple.object.clone());
                        }
                    }
                }
            }
            level = next;
        }
        Ok(Some(seen.into_iter().collect()))
    }

    /// The first assertion of the object's type that does not hold for the subject, if any.
    fn broken(&self, engine: &mut Engine<'_>, object: &Object, subject: &Subject) -> Result<Option<String>, Fail> {
        let Some(def) = self.schema.ty(object.ty.as_str()) else { return Ok(None) };
        for (name, assertion) in &def.assertions {
            if assertion.proven {
                continue;
            }
            let broken = match &assertion.claim {
                Claim::Never(form, permission) => {
                    let of_form = match (form, subject) {
                        (Allowed::Object(t), Subject::Object(o)) => o.ty == *t,
                        (Allowed::Everyone(t), Subject::Everyone(u)) => t == u,
                        (Allowed::Set(t, r), Subject::Set(o, s)) => o.ty == *t && r == s,
                        _ => false,
                    };
                    of_form && engine.has(object, permission, subject, 0)?
                }
                Claim::Within(inner, outer) => {
                    engine.holds(object, inner, subject)? && !engine.holds(object, outer, subject)?
                }
                Claim::Apart(left, right) => {
                    engine.holds(object, left, subject)? && engine.holds(object, right, subject)?
                }
            };
            if broken {
                return Ok(Some(name.to_string()));
            }
        }
        Ok(None)
    }

    /// Stored tuples the schema does not count: those it does not allow, and those with which an assertion of their
    /// object does not hold for their subject (KPR 0016, 10). A program runs it after a change of its schema – for a
    /// store's tuples, page by page.
    pub fn audit(&self, tuples: &dyn Tuples, stored: &[Stored], at: &At) -> Result<Report, AccessError> {
        let mut report = Report::default();
        let mut engine = Engine::new(self.schema, self.limits, tuples, at);
        for s in stored {
            if let Err(unfit) = self.schema.fits(&s.tuple) {
                report.unlawful.push((s.clone(), Unlawful::Unfit(unfit)));
                continue;
            }
            if let Some(name) = self.broken(&mut engine, &s.tuple.object, &s.tuple.subject)? {
                report.unlawful.push((s.clone(), Unlawful::Assertion(name)));
            }
        }
        Ok(report)
    }
}
