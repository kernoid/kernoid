// SPDX-License-Identifier: MIT
//! The questions without input and output (KPR 0016, 5): an [`Evaluation`] answers "need these tuples" until it has
//! what it needs, and its caller – async on a server, reading a store at once on a device – feeds it. The same
//! evaluation as the synchronous functions of [`Access`]: it runs them over what it was fed, and where a tuple was
//! missing, it asks for every one that was, all at once, and runs again.

use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
};

use crate::{
    Access, AccessError, GrantError, Page, PageRequest, Proof,
    model::{At, Change, Object, RelationName, Stored, Subject},
    store::{StoreError, Tuples},
};

/// Tuples an evaluation needs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Request {
    /// The tuples of `object#relation` that count at the evaluation's point, or later (as [`Tuples::of`]).
    Of(Object, RelationName),
    /// The tuples that name the subject and count, or will (as [`Tuples::naming`]).
    Naming(Subject),
}

/// A question of [`Access`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// [`Access::check`].
    Check { subject: Subject, permission: String, object: Object },
    /// [`Access::explain`].
    Explain { subject: Subject, permission: String, object: Object },
    /// [`Access::list_objects`].
    ListObjects { subject: Subject, permission: String, ty: String, page: PageRequest },
    /// [`Access::list_subjects`].
    ListSubjects { object: Object, permission: String, page: PageRequest },
    /// [`Access::admit`].
    Admit(Change),
}

/// The answer to a [`Question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Of `Check`.
    Check(bool),
    /// Of `Explain`.
    Explain(Option<Box<Proof>>),
    /// Of `ListObjects`.
    Objects(Page<Object>),
    /// Of `ListSubjects`.
    Subjects(Page<Subject>),
    /// Of `Admit`: the change may be written.
    Admitted,
}

/// What an evaluation wants next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// These tuples, each to be given with [`Evaluation::feed`] before resuming.
    Need(Vec<Request>),
    /// The answer, or why there is none – an error of the question is a [`GrantError::Access`].
    Done(Result<Answer, GrantError>),
}

/// The tuples fed so far, and what was missing in the last run.
#[derive(Debug, Default)]
struct Fed {
    of: HashMap<(Object, RelationName), Vec<Stored>>,
    naming: HashMap<Subject, Vec<Stored>>,
    missing: RefCell<BTreeSet<Request>>,
}

impl Tuples for Fed {
    fn of(&self, object: &Object, relation: &RelationName, _: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        match self.of.get(&(object.clone(), relation.clone())) {
            Some(found) => out.extend(found.iter().cloned()),
            None => {
                self.missing.borrow_mut().insert(Request::Of(object.clone(), relation.clone()));
            }
        }
        Ok(())
    }

    fn naming(&self, subject: &Subject, _: &At, out: &mut Vec<Stored>) -> Result<(), StoreError> {
        match self.naming.get(subject) {
            Some(found) => out.extend(found.iter().cloned()),
            None => {
                self.missing.borrow_mut().insert(Request::Naming(subject.clone()));
            }
        }
        Ok(())
    }
}

/// A question being answered, sans-IO.
#[derive(Debug)]
pub struct Evaluation<'a> {
    access: Access<'a>,
    question: Question,
    at: At,
    fed: Fed,
    runs: u32,
}

impl<'a> Access<'a> {
    /// Starts a question at `at`, to be fed by the caller.
    pub fn start(&self, question: Question, at: At) -> Evaluation<'a> {
        Evaluation { access: *self, question, at, fed: Fed::default(), runs: 0 }
    }
}

impl Evaluation<'_> {
    /// The point of the question – what the tuples asked for must count at.
    pub fn at(&self) -> &At {
        &self.at
    }

    /// Gives the tuples of a request.
    pub fn feed(&mut self, request: Request, tuples: Vec<Stored>) {
        match request {
            Request::Of(object, relation) => {
                self.fed.of.insert((object, relation), tuples);
            }
            Request::Naming(subject) => {
                self.fed.naming.insert(subject, tuples);
            }
        }
    }

    /// Runs the question over what was fed: the answer, or the tuples it still needs.
    pub fn resume(&mut self) -> Next {
        self.runs += 1;
        // Every run but the last asks for at least one request more than the run before; more runs than the limit of
        // tuples allows is a question that cannot end.
        if self.runs > self.access.limits.tuples.max(16) {
            return Next::Done(Err(GrantError::Access(AccessError::TooComplex)));
        }
        self.fed.missing.borrow_mut().clear();
        let access = self.access;
        let at = &self.at;
        let fed = &self.fed;
        let result: Result<Answer, GrantError> = match &self.question {
            Question::Check { subject, permission, object } => {
                access.check(fed, subject, permission, object, at).map(Answer::Check).map_err(Into::into)
            }
            Question::Explain { subject, permission, object } => access
                .explain(fed, subject, permission, object, at)
                .map(|p| Answer::Explain(p.map(Box::new)))
                .map_err(Into::into),
            Question::ListObjects { subject, permission, ty, page } => {
                access.list_objects(fed, subject, permission, ty, at, page).map(Answer::Objects).map_err(Into::into)
            }
            Question::ListSubjects { object, permission, page } => {
                access.list_subjects(fed, object, permission, at, page).map(Answer::Subjects).map_err(Into::into)
            }
            Question::Admit(change) => access.admit(fed, change, at).map(|()| Answer::Admitted),
        };
        let missing = std::mem::take(&mut *self.fed.missing.borrow_mut());
        if missing.is_empty() { Next::Done(result) } else { Next::Need(missing.into_iter().collect()) }
    }

    /// Answers the question from a synchronous store – what an async caller does with its own reads.
    pub fn run(mut self, tuples: &dyn Tuples) -> Result<Answer, GrantError> {
        loop {
            match self.resume() {
                Next::Done(result) => return result,
                Next::Need(requests) => {
                    for request in requests {
                        let mut out = Vec::new();
                        match &request {
                            Request::Of(object, relation) => tuples.of(object, relation, &self.at, &mut out),
                            Request::Naming(subject) => tuples.naming(subject, &self.at, &mut out),
                        }
                        .map_err(|e| GrantError::Access(AccessError::Store(e)))?;
                        self.feed(request, out);
                    }
                }
            }
        }
    }
}
