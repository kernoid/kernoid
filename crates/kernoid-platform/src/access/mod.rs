// SPDX-License-Identifier: AGPL-3.0-or-later
//! A program's tuples of access on a server (KPR 0016, 13.2), in PostgreSQL or, with the feature `sqlite`, SQLite: the
//! schema in force, the tuples with their history, every change at its revision – asked through [`kernoid_access`],
//! whose sans-IO evaluation this module feeds with batched queries.
//!
//! Revisions are gapless and follow the order of commits: a writer locks the one object of `access_state` first. Tuples
//! are never changed but taken away (`removed_rev`), so every question can be asked as of an earlier revision – down
//! to the horizon a program pruned (`Grants::prune`). Every write wakes those who [`Grants::listen`] when it commits.
//!
//! The tables need neither kernoid's server nor its events. They live in the program's own database, behind kernoid-db
//! (KPR 0025, 3): [`migrate`] makes them and brings them up to date in either database. In PostgreSQL a program may go on
//! running [`MIGRATOR`] first and granting its runtime role what it needs, field by field, with
//! `SELECT access_grant_runtime('role')`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kernoid_access::sansio::{Answer, Next, Question, Request};
use kernoid_access::{
    Access, AccessError, Actor, At, Change, GrantError, Limits, Name, Object, Op, Page, PageRequest, Position, Proof,
    RelationName, Schema, SchemaError, Stored, Subject, Timestamp, Tuple,
};
use kernoid_db::op::{above, any, at_most, empty, is, now};
use kernoid_db::{Changes, Cond, Db, Find, Isolation, Object as Kept, Row, Tx};

pub use kernoid_access;
pub use kernoid_db;

mod tables;

use tables::{changes, schemas, state, tuples};
pub use tables::{migrate, part};

/// The grants' migrations for a program's own schema in PostgreSQL, with their own history
/// (`_kernoid_access_migrations`).
pub static MIGRATOR: std::sync::LazyLock<sqlx::migrate::Migrator> = std::sync::LazyLock::new(|| {
    let mut migrator = sqlx::migrate!("./migrations/access");
    migrator.dangerous_set_table_name("_kernoid_access_migrations");
    migrator
});

/// What a write wakes, with the revision as its note ([`Grants::listen`]): in PostgreSQL a `NOTIFY` on
/// `kernoid_access_<schema>`.
pub const CHANNEL: &str = "kernoid_access";

/// Why a question or a write of the grants failed.
#[derive(Debug, thiserror::Error)]
pub enum GrantsError {
    /// A change refused: who may not grant it, a tuple the schema does not allow, an assertion it breaks.
    #[error(transparent)]
    Refused(GrantError),
    /// The question has no answer: too complex, an unknown name, a cursor of another question.
    #[error(transparent)]
    Access(AccessError),
    /// No schema is installed.
    #[error("no schema is installed")]
    NoSchema,
    /// The schema's text does not parse or check.
    #[error("the schema: {0}")]
    Schema(SchemaError),
    /// The revision asked for is not written yet – after waiting for it.
    #[error("revision {wanted} is not written yet (the latest is {latest})")]
    Behind {
        /// What was asked for.
        wanted: u64,
        /// What there is.
        latest: u64,
    },
    /// The revision asked for lies before the horizon removed tuples were pruned to.
    #[error("revision {wanted} lies before the pruned horizon {pruned_before}")]
    Pruned {
        /// What was asked for.
        wanted: u64,
        /// The horizon.
        pruned_before: u64,
    },
    /// A position that is not a revision of this store.
    #[error("the grants are asked by revision, not by a log's position")]
    Position,
    /// A row that does not read as a tuple – written past this module.
    #[error("a stored tuple does not read: {0}")]
    Corrupt(String),
    /// The database.
    #[error(transparent)]
    Database(#[from] kernoid_db::Error),
}

impl From<sqlx::Error> for GrantsError {
    fn from(error: sqlx::Error) -> Self {
        GrantsError::Database(kernoid_db::Error::database(error))
    }
}

impl kernoid_db::Retry for GrantsError {
    fn is_again(&self) -> bool {
        matches!(self, GrantsError::Database(kernoid_db::Error::Again))
    }
}

impl From<GrantError> for GrantsError {
    fn from(error: GrantError) -> Self {
        match error {
            GrantError::Access(access) => GrantsError::Access(access),
            refused => GrantsError::Refused(refused),
        }
    }
}

/// What a change in the history did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// A tuple was added.
    Add,
    /// A tuple was taken away.
    Remove,
    /// Removed tuples before the revision were pruned.
    Prune,
}

/// One change of the history, as [`Grants::changed_since`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// Its revision.
    pub revision: u64,
    /// When it was written.
    pub at: Timestamp,
    /// In whose name.
    pub actor: Actor,
    /// What it did.
    pub kind: ChangeKind,
    /// The tuple; none for a prune.
    pub tuple: Option<Tuple>,
}

/// A program's grants: the schema in force over the tuples in its database.
#[derive(Debug, Clone)]
pub struct Grants {
    db: Db,
    schema: Arc<Schema>,
    version: i32,
    limits: Limits,
    wait: Duration,
}

fn timestamp(value: jiff::Timestamp) -> Result<Timestamp, GrantsError> {
    let ms = value.as_millisecond();
    Timestamp::from_millis(ms).ok_or_else(|| GrantsError::Corrupt(format!("time out of range: {ms}")))
}

fn kept_time(value: Timestamp) -> jiff::Timestamp {
    jiff::Timestamp::from_millisecond(value.millis()).expect("kernoid-access's times are in jiff's range")
}

fn read_time(row: &Row, field: &str) -> Result<Option<Timestamp>, GrantsError> {
    row.get::<Option<jiff::Timestamp>>(field)?.map(timestamp).transpose()
}

fn read_actor(row: &Row, field: &str) -> Result<Actor, GrantsError> {
    let text: String = row.get(field)?;
    text.parse().map_err(|_| GrantsError::Corrupt(format!("not an actor: {text}")))
}

fn revision(value: i64) -> Result<u64, GrantsError> {
    u64::try_from(value).map_err(|_| GrantsError::Corrupt(format!("not a revision: {value}")))
}

fn kept_revision(value: u64) -> Result<i64, GrantsError> {
    i64::try_from(value).map_err(|_| GrantsError::Behind { wanted: value, latest: i64::MAX as u64 })
}

/// The subject's columns: type, id ('*' for everyone) and relation (empty for an object or everyone).
fn subject_columns(subject: &Subject) -> (String, String, String) {
    match subject {
        Subject::Object(object) => (object.ty.to_string(), object.id.clone(), String::new()),
        Subject::Set(object, relation) => (object.ty.to_string(), object.id.clone(), relation.to_string()),
        Subject::Everyone(ty) => (ty.to_string(), "*".into(), String::new()),
    }
}

/// Tuples asked for in one query: three values each, below what kernoid-db takes at once.
const BATCH: usize = 3000;

fn name(text: &str) -> Result<Name, GrantsError> {
    text.parse().map_err(|_| GrantsError::Corrupt(format!("not a name: {text}")))
}

fn object(ty: &str, id: &str) -> Result<Object, GrantsError> {
    Object::new(ty, id).map_err(|_| GrantsError::Corrupt(format!("not an object: {ty}:{id}")))
}

fn read_subject(row: &Row) -> Result<Subject, GrantsError> {
    let text = |field| row.get::<String>(field);
    let (ty, id, relation) = (text("subject_type")?, text("subject_id")?, text("subject_relation")?);
    Ok(match (id.as_str(), relation.as_str()) {
        ("*", "") => Subject::Everyone(name(&ty)?),
        (id, "") => Subject::Object(object(&ty, id)?),
        (id, relation) => Subject::Set(object(&ty, id)?, name(relation)?),
    })
}

fn read_stored(row: &Row) -> Result<Stored, GrantsError> {
    let text = |field| row.get::<String>(field);
    let object = object(&text("object_type")?, &text("object_id")?)?;
    let tuple = Tuple::new(object, name(&text("relation")?)?, read_subject(row)?)
        .valid(read_time(row, "valid_from")?, read_time(row, "valid_until")?);
    let removed = row.get::<Option<i64>>("removed_rev")?.map(revision).transpose()?;
    Ok(Stored {
        tuple,
        added: Some(Position::Revision(revision(row.get("added_rev")?)?)),
        removed: removed.map(Position::Revision),
        granted_by: read_actor(row, "added_by")?,
        signed: None,
        context: None,
    })
}

/// Where a question reads: the database, or the transaction of a write.
enum Reader<'r, 't> {
    Db(&'r Db),
    Tx(&'r mut Tx<'t>),
}

impl Reader<'_, '_> {
    async fn find(&mut self, find: Find) -> Result<Vec<Row>, kernoid_db::Error> {
        match self {
            Reader::Db(db) => db.find(find).await,
            Reader::Tx(tx) => tx.find(find).await,
        }
    }

    /// The tuples there were at a revision whose `fields` – the first of `index` – have the values of any of `keys`.
    async fn tuples(
        &mut self,
        index: &'static str,
        fields: &[&'static str; 3],
        keys: &[Vec<String>],
        at_rev: i64,
    ) -> Result<Vec<Stored>, GrantsError> {
        let mut found = Vec::new();
        for keys in keys.chunks(BATCH) {
            let find = tuples()
                .by(index)
                .each(fields, keys.to_vec())
                .when(at_most("added_rev", at_rev))
                .when(any([empty("removed_rev"), above("removed_rev", at_rev)]));
            for row in self.find(find).await? {
                found.push(read_stored(&row)?);
            }
        }
        Ok(found)
    }
}

/// The state, locked until the transaction ends: one writer at a time, so that revisions follow the order of commits.
async fn lock_state(tx: &mut Tx<'_>) -> Result<(i64, i64), GrantsError> {
    let row = tx.lock(state().at([true])).await?.ok_or_else(no_state)?;
    Ok((row.get("revision")?, row.get("pruned_before")?))
}

fn no_state() -> GrantsError {
    GrantsError::Database(kernoid_db::Error::Schema("access_state is empty; run access::migrate".into()))
}

/// What identifies a tuple that is there now, along the index `object`.
fn there(tuple: &Tuple) -> Find {
    let (ty, id, relation) = subject_columns(&tuple.subject);
    let conds: [Cond; 7] = [
        is("object_type", tuple.object.ty.as_str()),
        is("object_id", &tuple.object.id),
        is("relation", tuple.relation.as_str()),
        is("subject_type", ty),
        is("subject_id", id),
        is("subject_relation", relation),
        empty("removed_rev"),
    ];
    conds.into_iter().fold(tuples().by("object"), Find::when)
}

impl Grants {
    /// Installs `text` as the schema in force – a new version if it differs from the latest (by its hash) – and
    /// opens the grants with it. A program runs [`kernoid_access::Access::audit`] over its tuples after a change of
    /// its schema (KPR 0016, 10).
    pub async fn install(db: impl Into<Db>, text: &str) -> Result<Grants, GrantsError> {
        let db = db.into();
        let schema = Schema::parse(text).map_err(GrantsError::Schema)?;
        let hash = schema.hash().0.to_vec();
        let version = kernoid_db::transaction!(db, Isolation::Locked, |tx| {
            // One installer at a time: the state orders them as it orders writers.
            lock_state(tx).await?;
            let latest = tx.first(schemas().all().backwards().read(&["version", "hash"])).await?;
            let version = match latest {
                Some(latest) if latest.get::<Vec<u8>>("hash")? == hash => return Ok(latest.get::<i32>("version")?),
                Some(latest) => latest.get::<i32>("version")? + 1,
                None => 1,
            };
            let new = Kept::new()
                .set("version", version)
                .set("text", text)
                .set("hash", hash.clone())
                .set("created_at", now());
            tx.insert(schemas(), new).await?;
            Ok::<_, GrantsError>(version)
        })?;
        Ok(Grants::with(db, schema, version))
    }

    /// Opens the grants with the latest schema installed.
    pub async fn open(db: impl Into<Db>) -> Result<Grants, GrantsError> {
        let db = db.into();
        let latest = db.first(schemas().all().backwards()).await?.ok_or(GrantsError::NoSchema)?;
        let schema = Schema::parse(&latest.get::<String>("text")?).map_err(GrantsError::Schema)?;
        let version = latest.get("version")?;
        Ok(Grants::with(db, schema, version))
    }

    fn with(db: Db, schema: Schema, version: i32) -> Grants {
        Grants { db, schema: Arc::new(schema), version, limits: Limits::default(), wait: Duration::from_secs(2) }
    }

    /// The database the grants are in.
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Hears of writes once they are committed. Whoever waits looks again after the wait – at
    /// [`Grants::changed_since`] –, woken or not (KPR 0025, 3).
    pub async fn listen(&self) -> Result<kernoid_db::Listener, GrantsError> {
        Ok(self.db.listen(state()).await?)
    }

    /// The same grants with other limits (KPR 0016, 6) – a program that raises one should log it.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The same grants, waiting at most `wait` for a revision a question asks for with `At::at_least`.
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// The schema in force.
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Its version in `access_schema`.
    pub fn version(&self) -> i32 {
        self.version
    }

    /// The questions of the schema in force.
    pub fn access(&self) -> Access<'_> {
        Access::new(&self.schema).with_limits(self.limits)
    }

    async fn state(&self) -> Result<(u64, u64), GrantsError> {
        let row = self.db.get(state().at([true])).await?.ok_or_else(no_state)?;
        Ok((revision(row.get("revision")?)?, revision(row.get("pruned_before")?)?))
    }

    /// The revision of the last change committed.
    pub async fn revision(&self) -> Result<u64, GrantsError> {
        Ok(self.state().await?.0)
    }

    /// The point a question is asked at, at a revision of this store: the latest unless it names one, waiting for
    /// `at_least`.
    async fn resolve(&self, at: &At) -> Result<At, GrantsError> {
        let started = tokio::time::Instant::now();
        loop {
            let (latest, pruned_before) = self.state().await?;
            let wanted = match &at.position {
                None => at.at_least.map_or(latest, |least| least.max(latest)),
                Some(Position::Revision(r)) => *r,
                Some(Position::Log(_)) => return Err(GrantsError::Position),
            };
            if wanted > latest {
                if started.elapsed() < self.wait {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
                return Err(GrantsError::Behind { wanted, latest });
            }
            if wanted < pruned_before {
                return Err(GrantsError::Pruned { wanted, pruned_before });
            }
            return Ok(At { time: at.time, position: Some(Position::Revision(wanted)), at_least: None });
        }
    }

    /// Answers a question at `at` – the latest revision unless it names one. One whose revision was pruned while it was
    /// answered is refused as if it had been before.
    pub async fn ask(&self, question: Question, at: &At) -> Result<Answer, GrantsError> {
        loop {
            let resolved = self.resolve(at).await?;
            let Some(Position::Revision(wanted)) = resolved.position else { return Err(GrantsError::Position) };
            let answer = self.drive(Reader::Db(&self.db), question.clone(), resolved).await;
            // The tuples were read one after the other: those a prune took in between were missing for a part of them.
            let (_, pruned_before) = self.state().await?;
            if wanted >= pruned_before {
                return answer;
            }
            // The latest revision is another one by now; one the question named is gone.
            if at.position.is_some() {
                return Err(GrantsError::Pruned { wanted, pruned_before });
            }
        }
    }

    /// Whether `subject` has `permission` on `object` (KPR 0016, 5).
    pub async fn check(
        &self,
        subject: &Subject,
        permission: &str,
        object: &Object,
        at: &At,
    ) -> Result<bool, GrantsError> {
        let question =
            Question::Check { subject: subject.clone(), permission: permission.into(), object: object.clone() };
        match self.ask(question, at).await? {
            Answer::Check(yes) => Ok(yes),
            other => unreachable!("a check answers yes or no, not {other:?}"),
        }
    }

    /// As [`Grants::check`], with the proof (KPR 0016, 12) – which the program signs with its key
    /// ([`Proof::sign`]) before handing it out.
    pub async fn explain(
        &self,
        subject: &Subject,
        permission: &str,
        object: &Object,
        at: &At,
    ) -> Result<Option<Proof>, GrantsError> {
        let question =
            Question::Explain { subject: subject.clone(), permission: permission.into(), object: object.clone() };
        match self.ask(question, at).await? {
            Answer::Explain(proof) => Ok(proof.map(|p| *p)),
            other => unreachable!("explain answers with a proof, not {other:?}"),
        }
    }

    /// Objects of type `ty` the subject has `permission` on, a page at a time.
    pub async fn list_objects(
        &self,
        subject: &Subject,
        permission: &str,
        ty: &str,
        at: &At,
        page: &PageRequest,
    ) -> Result<Page<Object>, GrantsError> {
        let question = Question::ListObjects {
            subject: subject.clone(),
            permission: permission.into(),
            ty: ty.into(),
            page: page.clone(),
        };
        match self.ask(question, at).await? {
            Answer::Objects(found) => Ok(found),
            other => unreachable!("list_objects answers with objects, not {other:?}"),
        }
    }

    /// Subjects that have `permission` on `object`, a page at a time.
    pub async fn list_subjects(
        &self,
        object: &Object,
        permission: &str,
        at: &At,
        page: &PageRequest,
    ) -> Result<Page<Subject>, GrantsError> {
        let question =
            Question::ListSubjects { object: object.clone(), permission: permission.into(), page: page.clone() };
        match self.ask(question, at).await? {
            Answer::Subjects(found) => Ok(found),
            other => unreachable!("list_subjects answers with subjects, not {other:?}"),
        }
    }

    /// Runs a question over the tuples at its revision, reading what it asks for in one query per round
    /// and direction.
    async fn drive(&self, mut from: Reader<'_, '_>, question: Question, at: At) -> Result<Answer, GrantsError> {
        let Some(Position::Revision(at_rev)) = at.position else { return Err(GrantsError::Position) };
        let at_rev = kept_revision(at_rev)?;
        let access = self.access();
        let mut evaluation = access.start(question, at);
        loop {
            let requests = match evaluation.resume() {
                Next::Done(answer) => return answer.map_err(GrantsError::from),
                Next::Need(requests) => requests,
            };
            let mut of: BTreeMap<(Object, RelationName), Vec<Stored>> = BTreeMap::new();
            let mut naming: BTreeMap<Subject, Vec<Stored>> = BTreeMap::new();
            let (mut objects, mut subjects) = (Vec::new(), Vec::new());
            for request in &requests {
                match request {
                    Request::Of(object, relation) => {
                        objects.push(vec![object.ty.to_string(), object.id.clone(), relation.to_string()]);
                        of.insert((object.clone(), relation.clone()), Vec::new());
                    }
                    Request::Naming(subject) => {
                        let (ty, id, relation) = subject_columns(subject);
                        subjects.push(vec![ty, id, relation]);
                        naming.insert(subject.clone(), Vec::new());
                    }
                }
            }
            let nobody_asked = || GrantsError::Corrupt("a tuple nobody asked for".into());
            for stored in from.tuples("object", &["object_type", "object_id", "relation"], &objects, at_rev).await? {
                let key = (stored.tuple.object.clone(), stored.tuple.relation.clone());
                of.get_mut(&key).ok_or_else(nobody_asked)?.push(stored);
            }
            let fields = ["subject_type", "subject_id", "subject_relation"];
            for stored in from.tuples("subject", &fields, &subjects, at_rev).await? {
                naming.get_mut(&stored.tuple.subject).ok_or_else(nobody_asked)?.push(stored);
            }
            for ((object, relation), found) in of {
                evaluation.feed(Request::Of(object, relation), found);
            }
            for (subject, found) in naming {
                evaluation.feed(Request::Naming(subject), found);
            }
        }
    }

    /// Writes changes in the caller's transaction – sqlx's, or a [`Tx`] – (KPR 0016, 7), each admitted first – `granted
    /// by`, the validity options, the assertions – against the tuples as the changes before it left them; the first
    /// refused fails the call, and the caller rolls back. Each change that changes something takes the next revision;
    /// adding a tuple that is there with the same validity, or taking away one that is not, changes nothing. The latest
    /// revision, which the program may hand out for `At::at_least`.
    pub async fn write<'a>(&self, transaction: impl Into<Tx<'a>>, batch: &[Change]) -> Result<u64, GrantsError> {
        let mut tx = self.db.lend(transaction)?;
        let (first, _) = lock_state(&mut tx).await?;
        let written_at = timestamp(tx.now().await?)?;
        let mut latest = first;
        for change in batch {
            let next = latest + 1;
            let at = At::as_of(written_at, Position::Revision(revision(next)?));
            self.drive(Reader::Tx(&mut tx), Question::Admit(change.clone()), at).await?;
            let tuple = &change.tuple;
            let (from, until) = (tuple.from.map(kept_time), tuple.until.map(kept_time));
            let actor = change.actor.to_string();
            let (op, changed) = match change.op {
                Op::Add => {
                    // The same validity: an empty end equals an empty end.
                    let same = there(tuple).when(is("valid_from", from)).when(is("valid_until", until));
                    let new = tx.first(same.read(&["id"])).await?.is_none();
                    if new {
                        let (ty, id, relation) = subject_columns(&tuple.subject);
                        let object = Kept::new()
                            .set("id", next)
                            .set("object_type", tuple.object.ty.as_str())
                            .set("object_id", &tuple.object.id)
                            .set("relation", tuple.relation.as_str())
                            .set("subject_type", ty)
                            .set("subject_id", id)
                            .set("subject_relation", relation)
                            .set("valid_from", from)
                            .set("valid_until", until)
                            .set("added_rev", next)
                            .set("added_by", &actor);
                        added(tx.insert(tuples(), object).await?)?;
                    }
                    ("add", new)
                }
                Op::Remove => {
                    let removal = Changes::new().set("removed_rev", next).set("removed_by", &actor);
                    ("remove", tx.change_all(there(tuple), removal).await? > 0)
                }
            };
            if changed {
                let entry = Kept::new()
                    .set("rev", next)
                    .set("at", now())
                    .set("actor", actor)
                    .set("op", op)
                    .set("tuple", tuple.to_string())
                    .set("valid_from", from)
                    .set("valid_until", until);
                added(tx.insert(changes(), entry).await?)?;
                latest = next;
            }
        }
        if latest != first {
            advance(&mut tx, latest, Changes::new()).await?;
        }
        revision(latest)
    }

    /// Writes changes in a transaction of their own.
    pub async fn write_now(&self, changes: &[Change]) -> Result<u64, GrantsError> {
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| self.write(tx, changes).await)
    }

    /// The changes after `revision`, oldest first, at most `limit` – what a cache or a copy of the tuples follows.
    pub async fn changed_since(&self, revision_after: u64, limit: u32) -> Result<Vec<Changed>, GrantsError> {
        let after = changes().all().when(above("rev", kept_revision(revision_after)?)).limit(limit);
        self.db
            .find(after)
            .await?
            .iter()
            .map(|row| {
                let kind = match row.get::<String>("op")?.as_str() {
                    "add" => ChangeKind::Add,
                    "remove" => ChangeKind::Remove,
                    "prune" => ChangeKind::Prune,
                    other => return Err(GrantsError::Corrupt(format!("not a change: {other}"))),
                };
                let tuple = match kind {
                    ChangeKind::Prune => None,
                    _ => {
                        let text: String = row.get("tuple")?;
                        let tuple =
                            Tuple::parse(&text).map_err(|_| GrantsError::Corrupt(format!("not a tuple: {text}")))?;
                        Some(tuple.valid(read_time(row, "valid_from")?, read_time(row, "valid_until")?))
                    }
                };
                Ok(Changed {
                    revision: revision(row.get("rev")?)?,
                    at: timestamp(row.get("at")?)?,
                    actor: read_actor(row, "actor")?,
                    kind,
                    tuple,
                })
            })
            .collect()
    }

    /// Deletes tuples taken away at or before `before` – questions as of an earlier revision are refused from then
    /// on ([`GrantsError::Pruned`]). Recorded as a change in the program's name; the changes themselves are kept.
    /// How many tuples went.
    pub async fn prune(&self, before: u64) -> Result<u64, GrantsError> {
        let before = kept_revision(before)?;
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let (latest, pruned_before) = lock_state(tx).await?;
            if before > latest {
                return Err(GrantsError::Behind { wanted: revision(before)?, latest: revision(latest)? });
            }
            if before <= pruned_before {
                return Ok(0);
            }
            let gone = tx.remove_all(tuples().by("removed").when(at_most("removed_rev", before))).await?;
            let next = latest + 1;
            let entry = Kept::new()
                .set("rev", next)
                .set("at", now())
                .set("actor", "system")
                .set("op", "prune")
                .set("tuple", "");
            added(tx.insert(changes(), entry).await?)?;
            advance(tx, next, Changes::new().set("pruned_before", before)).await?;
            Ok(gone)
        })
    }
}

/// Moves the locked state on and tells those who listen.
async fn advance(tx: &mut Tx<'_>, latest: i64, changes: Changes) -> Result<(), GrantsError> {
    tx.change(state().at([true]), changes.set("revision", latest)).await?;
    Ok(tx.wake(state(), &latest.to_string()).await?)
}

/// Under the lock nothing else has written a revision; that it is there says that somebody wrote past this module.
fn added(new: bool) -> Result<(), GrantsError> {
    if new { Ok(()) } else { Err(GrantsError::Corrupt("the revision is there already".into())) }
}
