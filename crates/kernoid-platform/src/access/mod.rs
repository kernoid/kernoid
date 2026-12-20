// SPDX-License-Identifier: AGPL-3.0-or-later
//! A program's tuples of access in PostgreSQL (KPR 0016, 13.2): the schema in force, the tuples with their history,
//! every change at its revision – asked through [`kernoid_access`], whose sans-IO evaluation this module feeds with
//! batched queries.
//!
//! Revisions are gapless and follow the order of commits: a writer takes the one row of `access_state` first. Tuples
//! are never changed but taken away (`removed_rev`), so every question can be asked as of an earlier revision – down
//! to the horizon a program pruned (`Grants::prune`). Every write notifies the channel [`CHANNEL`] with its revision
//! when it commits.
//!
//! The tables need neither kernoid's server nor its events: a program runs [`MIGRATOR`] in its own database and grants
//! its runtime role what it needs with `SELECT access_grant_runtime('role')`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jiff_sqlx::ToSqlx;
use kernoid_access::sansio::{Answer, Next, Question, Request};
use kernoid_access::{
    Access, AccessError, Actor, At, Change, GrantError, Limits, Name, Object, Op, Page, PageRequest, Position, Proof,
    RelationName, Schema, SchemaError, Stored, Subject, Timestamp, Tuple,
};
use sqlx::{PgConnection, PgPool};

/// The migrations of the grants, with their own history (`_kernoid_access_migrations`).
pub static MIGRATOR: std::sync::LazyLock<sqlx::migrate::Migrator> = std::sync::LazyLock::new(|| {
    let mut migrator = sqlx::migrate!("./migrations/access");
    migrator.dangerous_set_table_name("_kernoid_access_migrations");
    migrator
});

/// The channel `NOTIFY` names on every write, with the revision as its payload.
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
    Database(#[from] sqlx::Error),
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

/// A program's grants: the schema in force over the tuples in PostgreSQL.
#[derive(Debug, Clone)]
pub struct Grants {
    pool: PgPool,
    schema: Arc<Schema>,
    version: i32,
    limits: Limits,
    wait: Duration,
}

fn timestamp(value: jiff_sqlx::Timestamp) -> Result<Timestamp, GrantsError> {
    let ms = value.to_jiff().as_millisecond();
    Timestamp::from_millis(ms).ok_or_else(|| GrantsError::Corrupt(format!("time out of range: {ms}")))
}

fn sql_time(value: Timestamp) -> jiff_sqlx::Timestamp {
    jiff::Timestamp::from_millisecond(value.millis()).expect("kernoid-access's times are in jiff's range").to_sqlx()
}

fn revision(value: i64) -> u64 {
    u64::try_from(value).expect("revisions are positive (a check of the table)")
}

fn sql_revision(value: u64) -> Result<i64, GrantsError> {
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

/// The columns of a stored tuple, as both queries of the evaluation read them.
struct Row {
    object_type: String,
    object_id: String,
    relation: String,
    subject_type: String,
    subject_id: String,
    subject_relation: String,
    valid_from: Option<jiff_sqlx::Timestamp>,
    valid_until: Option<jiff_sqlx::Timestamp>,
    added_rev: i64,
    added_by: String,
    removed_rev: Option<i64>,
}

fn name(text: &str) -> Result<Name, GrantsError> {
    text.parse().map_err(|_| GrantsError::Corrupt(format!("not a name: {text}")))
}

fn object(ty: &str, id: &str) -> Result<Object, GrantsError> {
    Object::new(ty, id).map_err(|_| GrantsError::Corrupt(format!("not an object: {ty}:{id}")))
}

impl Row {
    fn subject(&self) -> Result<Subject, GrantsError> {
        Ok(match (self.subject_id.as_str(), self.subject_relation.as_str()) {
            ("*", "") => Subject::Everyone(name(&self.subject_type)?),
            (id, "") => Subject::Object(object(&self.subject_type, id)?),
            (id, relation) => Subject::Set(object(&self.subject_type, id)?, name(relation)?),
        })
    }

    fn stored(self) -> Result<Stored, GrantsError> {
        let tuple = Tuple::new(object(&self.object_type, &self.object_id)?, name(&self.relation)?, self.subject()?)
            .valid(self.valid_from.map(timestamp).transpose()?, self.valid_until.map(timestamp).transpose()?);
        Ok(Stored {
            tuple,
            added: Some(Position::Revision(revision(self.added_rev))),
            removed: self.removed_rev.map(|r| Position::Revision(revision(r))),
            granted_by: self
                .added_by
                .parse()
                .map_err(|_| GrantsError::Corrupt(format!("not an actor: {}", self.added_by)))?,
            signed: None,
            context: None,
        })
    }
}

impl Grants {
    /// Installs `text` as the schema in force – a new version if it differs from the latest (by its hash) – and
    /// opens the grants with it. A program runs [`kernoid_access::Access::audit`] over its tuples after a change of
    /// its schema (KPR 0016, 10).
    pub async fn install(pool: PgPool, text: &str) -> Result<Grants, GrantsError> {
        let schema = Schema::parse(text).map_err(GrantsError::Schema)?;
        let hash = schema.hash().0.to_vec();
        let mut tx = pool.begin().await?;
        // One installer at a time: the state row orders them as it orders writers.
        sqlx::query_scalar!("SELECT revision FROM access_state FOR UPDATE").fetch_one(&mut *tx).await?;
        let latest = sqlx::query!("SELECT version, hash FROM access_schema ORDER BY version DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?;
        let version = match latest {
            Some(latest) if latest.hash == hash => latest.version,
            latest => {
                let version = latest.map_or(1, |l| l.version + 1);
                sqlx::query!(
                    "INSERT INTO access_schema (version, text, hash) VALUES ($1, $2, $3)",
                    version,
                    text,
                    hash
                )
                .execute(&mut *tx)
                .await?;
                version
            }
        };
        tx.commit().await?;
        Ok(Grants { pool, schema: Arc::new(schema), version, limits: Limits::default(), wait: Duration::from_secs(2) })
    }

    /// Opens the grants with the latest schema installed.
    pub async fn open(pool: PgPool) -> Result<Grants, GrantsError> {
        let latest = sqlx::query!("SELECT version, text FROM access_schema ORDER BY version DESC LIMIT 1")
            .fetch_optional(&pool)
            .await?
            .ok_or(GrantsError::NoSchema)?;
        let schema = Schema::parse(&latest.text).map_err(GrantsError::Schema)?;
        Ok(Grants {
            pool,
            schema: Arc::new(schema),
            version: latest.version,
            limits: Limits::default(),
            wait: Duration::from_secs(2),
        })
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

    /// The revision of the last change committed.
    pub async fn revision(&self) -> Result<u64, GrantsError> {
        let latest = sqlx::query_scalar!("SELECT revision FROM access_state").fetch_one(&self.pool).await?;
        Ok(revision(latest))
    }

    /// The point a question is asked at, at a revision of this store: the latest unless it names one, waiting for
    /// `at_least`.
    async fn resolve(&self, at: &At) -> Result<At, GrantsError> {
        let started = tokio::time::Instant::now();
        loop {
            let state = sqlx::query!("SELECT revision, pruned_before FROM access_state").fetch_one(&self.pool).await?;
            let (latest, pruned_before) = (revision(state.revision), revision(state.pruned_before));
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

    /// Answers a question at `at` – the latest revision unless it names one.
    pub async fn ask(&self, question: Question, at: &At) -> Result<Answer, GrantsError> {
        let at = self.resolve(at).await?;
        let mut conn = self.pool.acquire().await?;
        self.drive(&mut conn, question, at).await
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

    /// Runs a question over the tuples at its revision, reading what it asks for in one query per round.
    async fn drive(&self, conn: &mut PgConnection, question: Question, at: At) -> Result<Answer, GrantsError> {
        let Some(Position::Revision(at_rev)) = at.position else { return Err(GrantsError::Position) };
        let at_rev = sql_revision(at_rev)?;
        let access = self.access();
        let mut evaluation = access.start(question, at);
        loop {
            let requests = match evaluation.resume() {
                Next::Done(answer) => return answer.map_err(GrantsError::from),
                Next::Need(requests) => requests,
            };
            let mut of: BTreeMap<(Object, RelationName), Vec<Stored>> = BTreeMap::new();
            let mut naming: BTreeMap<Subject, Vec<Stored>> = BTreeMap::new();
            let (mut ot, mut oi, mut orel) = (Vec::new(), Vec::new(), Vec::new());
            let (mut st, mut si, mut srel) = (Vec::new(), Vec::new(), Vec::new());
            for request in &requests {
                match request {
                    Request::Of(object, relation) => {
                        ot.push(object.ty.to_string());
                        oi.push(object.id.clone());
                        orel.push(relation.to_string());
                        of.insert((object.clone(), relation.clone()), Vec::new());
                    }
                    Request::Naming(subject) => {
                        let (t, i, r) = subject_columns(subject);
                        st.push(t);
                        si.push(i);
                        srel.push(r);
                        naming.insert(subject.clone(), Vec::new());
                    }
                }
            }
            if !ot.is_empty() {
                let rows = sqlx::query_as!(
                    Row,
                    r#"SELECT t.object_type, t.object_id, t.relation, t.subject_type, t.subject_id, t.subject_relation,
                              t.valid_from, t.valid_until, t.added_rev, t.added_by, t.removed_rev
                       FROM access_tuples t
                       JOIN unnest($1::text[], $2::text[], $3::text[]) AS q (object_type, object_id, relation)
                         ON t.object_type = q.object_type AND t.object_id = q.object_id AND t.relation = q.relation
                       WHERE t.added_rev <= $4 AND (t.removed_rev IS NULL OR t.removed_rev > $4)"#,
                    &ot,
                    &oi,
                    &orel,
                    at_rev
                )
                .fetch_all(&mut *conn)
                .await?;
                for row in rows {
                    let stored = row.stored()?;
                    let key = (stored.tuple.object.clone(), stored.tuple.relation.clone());
                    of.get_mut(&key).ok_or_else(|| GrantsError::Corrupt("a row nobody asked for".into()))?.push(stored);
                }
            }
            if !st.is_empty() {
                let rows = sqlx::query_as!(
                    Row,
                    r#"SELECT t.object_type, t.object_id, t.relation, t.subject_type, t.subject_id, t.subject_relation,
                              t.valid_from, t.valid_until, t.added_rev, t.added_by, t.removed_rev
                       FROM access_tuples t
                       JOIN unnest($1::text[], $2::text[], $3::text[]) AS q (subject_type, subject_id, subject_relation)
                         ON t.subject_type = q.subject_type AND t.subject_id = q.subject_id
                        AND t.subject_relation = q.subject_relation
                       WHERE t.added_rev <= $4 AND (t.removed_rev IS NULL OR t.removed_rev > $4)"#,
                    &st,
                    &si,
                    &srel,
                    at_rev
                )
                .fetch_all(&mut *conn)
                .await?;
                for row in rows {
                    let stored = row.stored()?;
                    naming
                        .get_mut(&stored.tuple.subject)
                        .ok_or_else(|| GrantsError::Corrupt("a row nobody asked for".into()))?
                        .push(stored);
                }
            }
            for ((object, relation), found) in of {
                evaluation.feed(Request::Of(object, relation), found);
            }
            for (subject, found) in naming {
                evaluation.feed(Request::Naming(subject), found);
            }
        }
    }

    /// Writes changes in the caller's transaction (KPR 0016, 7), each admitted first – `granted by`, the validity
    /// options, the assertions – against the tuples as the changes before it left them; the first refused fails the
    /// call, and the caller rolls back. Each change that changes something takes the next revision; adding a tuple
    /// that is there with the same validity, or taking away one that is not, changes nothing. The latest revision,
    /// which the program may hand out for `At::at_least`.
    pub async fn write(&self, conn: &mut PgConnection, changes: &[Change]) -> Result<u64, GrantsError> {
        // The state row first: one writer at a time, so that revisions follow the order of commits.
        let first = sqlx::query_scalar!("SELECT revision FROM access_state FOR UPDATE").fetch_one(&mut *conn).await?;
        let now = sqlx::query_scalar!(r#"SELECT now() AS "now!""#).fetch_one(&mut *conn).await?;
        let now = timestamp(now)?;
        let mut latest = first;
        for change in changes {
            let next = latest + 1;
            let at = At::as_of(now, Position::Revision(revision(next)));
            self.drive(conn, Question::Admit(change.clone()), at).await?;
            let tuple = &change.tuple;
            let (st, si, sr) = subject_columns(&tuple.subject);
            let (from, until) = (tuple.from.map(sql_time), tuple.until.map(sql_time));
            let actor = change.actor.to_string();
            let changed = match change.op {
                Op::Add => {
                    let there = sqlx::query_scalar!(
                        r#"SELECT EXISTS (
                             SELECT FROM access_tuples
                             WHERE object_type = $1 AND object_id = $2 AND relation = $3
                               AND subject_type = $4 AND subject_id = $5 AND subject_relation = $6
                               AND valid_from IS NOT DISTINCT FROM $7 AND valid_until IS NOT DISTINCT FROM $8
                               AND removed_rev IS NULL) AS "there!""#,
                        tuple.object.ty.as_str(),
                        tuple.object.id,
                        tuple.relation.as_str(),
                        st,
                        si,
                        sr,
                        from as Option<jiff_sqlx::Timestamp>,
                        until as Option<jiff_sqlx::Timestamp>
                    )
                    .fetch_one(&mut *conn)
                    .await?;
                    if !there {
                        sqlx::query!(
                            "INSERT INTO access_tuples (object_type, object_id, relation, subject_type, subject_id,
                                                        subject_relation, valid_from, valid_until, added_rev, added_by)
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                            tuple.object.ty.as_str(),
                            tuple.object.id,
                            tuple.relation.as_str(),
                            st,
                            si,
                            sr,
                            from as Option<jiff_sqlx::Timestamp>,
                            until as Option<jiff_sqlx::Timestamp>,
                            next,
                            actor
                        )
                        .execute(&mut *conn)
                        .await?;
                    }
                    !there
                }
                Op::Remove => {
                    let removed = sqlx::query!(
                        "UPDATE access_tuples SET removed_rev = $7, removed_by = $8
                         WHERE object_type = $1 AND object_id = $2 AND relation = $3
                           AND subject_type = $4 AND subject_id = $5 AND subject_relation = $6
                           AND removed_rev IS NULL",
                        tuple.object.ty.as_str(),
                        tuple.object.id,
                        tuple.relation.as_str(),
                        st,
                        si,
                        sr,
                        next,
                        actor
                    )
                    .execute(&mut *conn)
                    .await?;
                    removed.rows_affected() > 0
                }
            };
            if changed {
                let op = match change.op {
                    Op::Add => "add",
                    Op::Remove => "remove",
                };
                sqlx::query!(
                    "INSERT INTO access_changes (rev, actor, op, tuple, valid_from, valid_until)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    next,
                    actor,
                    op,
                    tuple.to_string(),
                    from as Option<jiff_sqlx::Timestamp>,
                    until as Option<jiff_sqlx::Timestamp>
                )
                .execute(&mut *conn)
                .await?;
                latest = next;
            }
        }
        if latest != first {
            Self::advance(conn, latest).await?;
        }
        Ok(revision(latest))
    }

    async fn advance(conn: &mut PgConnection, latest: i64) -> Result<(), GrantsError> {
        sqlx::query!("UPDATE access_state SET revision = $1", latest).execute(&mut *conn).await?;
        sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL, latest.to_string()).execute(&mut *conn).await?;
        Ok(())
    }

    /// The changes after `revision`, oldest first, at most `limit` – what a cache or a copy of the tuples follows.
    pub async fn changed_since(&self, revision_after: u64, limit: u32) -> Result<Vec<Changed>, GrantsError> {
        let rows = sqlx::query!(
            "SELECT rev, at, actor, op, tuple, valid_from, valid_until FROM access_changes
             WHERE rev > $1 ORDER BY rev LIMIT $2",
            sql_revision(revision_after)?,
            i64::from(limit)
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                let kind = match row.op.as_str() {
                    "add" => ChangeKind::Add,
                    "remove" => ChangeKind::Remove,
                    "prune" => ChangeKind::Prune,
                    other => return Err(GrantsError::Corrupt(format!("not a change: {other}"))),
                };
                let tuple = match kind {
                    ChangeKind::Prune => None,
                    _ => Some(
                        Tuple::parse(&row.tuple)
                            .map_err(|_| GrantsError::Corrupt(format!("not a tuple: {}", row.tuple)))?
                            .valid(
                                row.valid_from.map(timestamp).transpose()?,
                                row.valid_until.map(timestamp).transpose()?,
                            ),
                    ),
                };
                Ok(Changed {
                    revision: revision(row.rev),
                    at: timestamp(row.at)?,
                    actor: row
                        .actor
                        .parse()
                        .map_err(|_| GrantsError::Corrupt(format!("not an actor: {}", row.actor)))?,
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
        let mut tx = self.pool.begin().await?;
        let state =
            sqlx::query!("SELECT revision, pruned_before FROM access_state FOR UPDATE").fetch_one(&mut *tx).await?;
        let before = sql_revision(before)?;
        if before > state.revision {
            return Err(GrantsError::Behind { wanted: revision(before), latest: revision(state.revision) });
        }
        if before <= state.pruned_before {
            return Ok(0);
        }
        let deleted =
            sqlx::query!("DELETE FROM access_tuples WHERE removed_rev <= $1", before).execute(&mut *tx).await?;
        let next = state.revision + 1;
        sqlx::query!("INSERT INTO access_changes (rev, actor, op, tuple) VALUES ($1, 'system', 'prune', '')", next)
            .execute(&mut *tx)
            .await?;
        sqlx::query!("UPDATE access_state SET pruned_before = $1", before).execute(&mut *tx).await?;
        Self::advance(&mut tx, next).await?;
        tx.commit().await?;
        Ok(deleted.rows_affected())
    }
}
