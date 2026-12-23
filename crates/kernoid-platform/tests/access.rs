// SPDX-License-Identifier: AGPL-3.0-or-later
//! The grants, every test in PostgreSQL and in SQLite (set `DATABASE_URL` as for kernoid's other crates): writes admitted
//! in the caller's transaction, revisions without gaps in the order of commits, questions as of a revision, the history,
//! pruning, waking – and, in PostgreSQL, tables of a version before and the runtime role's grants.

mod common;

use std::time::Duration;

use common::on_both;
use kernoid_access::{
    Access, Actor, At, Change, GrantError, Keys, Object, PageRequest, Position, Subject, Timestamp, Tuple, verify,
};
use kernoid_platform::access::kernoid_db;
use kernoid_platform::access::kernoid_db::op::{above, any, at_most, empty};
use kernoid_platform::access::kernoid_db::{Db, Isolation};
use kernoid_platform::access::{ChangeKind, Grants, GrantsError, MIGRATOR, migrate, part};
use sqlx::PgPool;

const SCHEMA: &str = "
type user {}

type org {
  relation owner: user granted by owner
  relation member: user | team#member granted by admin
  permission admin = owner
  permission read = member | admin
}

type team {
  relation org: org
  relation member: user granted by org->admin
}

type repo {
  relation org: org
  relation banned: user granted by org->admin
  relation reader: user | team#member | user:* granted by org->admin valid at most 30d
  permission read = (reader | org->read) - banned
  assert owners_read: org->admin within read
}
";

fn s(text: &str) -> Subject {
    text.parse().unwrap()
}

fn o(text: &str) -> Object {
    text.parse().unwrap()
}

fn add(actor: &str, tuple: &str) -> Change {
    let actor = if actor == "system" { Actor::System } else { Actor::Subject(s(actor)) };
    Change::add(actor, Tuple::parse(tuple).unwrap())
}

fn remove(actor: &str, tuple: &str) -> Change {
    let actor = if actor == "system" { Actor::System } else { Actor::Subject(s(actor)) };
    Change::remove(actor, Tuple::parse(tuple).unwrap())
}

async fn organisation(db: &Db) -> Grants {
    let grants = Grants::install(db.clone(), SCHEMA).await.unwrap();
    grants
        .write_now(&[
            add("system", "org:o#owner@user:ada"),
            add("system", "team:core#org@org:o"),
            add("system", "repo:o/r#org@org:o"),
            add("user:ada", "team:core#member@user:bob"),
            add("user:ada", "org:o#member@team:core#member"),
        ])
        .await
        .unwrap();
    grants
}

on_both!(access: writes_are_admitted_and_counted);
async fn writes_are_admitted_and_counted(db: Db) {
    let grants = organisation(&db).await;
    assert_eq!(grants.revision().await.unwrap(), 5);
    let now = At::now();
    assert!(grants.check(&s("user:bob"), "read", &o("repo:o/r"), &now).await.unwrap());
    assert!(!grants.check(&s("user:cy"), "read", &o("repo:o/r"), &now).await.unwrap());
    // Bob is no admin: refused, and the transaction he wrote in rolls back with nothing counted.
    let mut tx = db.begin(Isolation::Locked).await.unwrap();
    let refused = grants.write(&mut tx, &[add("user:bob", "team:core#member@user:cy")]).await;
    assert!(matches!(refused, Err(GrantsError::Refused(GrantError::NotGranted { .. }))), "{refused:?}");
    tx.rollback().await.unwrap();
    assert_eq!(grants.revision().await.unwrap(), 5);
    // A batch: the second change sees the first.
    let revision = grants
        .write_now(&[add("system", "org:o#owner@user:cy"), add("user:cy", "team:core#member@user:dee")])
        .await
        .unwrap();
    assert_eq!(revision, 7);
    // The same tuple again, and taking away what is not there, change nothing.
    assert_eq!(grants.write_now(&[add("user:cy", "team:core#member@user:dee")]).await.unwrap(), 7);
    assert_eq!(grants.write_now(&[remove("system", "team:core#member@user:eve")]).await.unwrap(), 7);
    // The schema's options and assertions hold at a write.
    let reader = add("user:ada", "repo:o/r#reader@user:eve");
    assert!(matches!(
        grants.write_now(std::slice::from_ref(&reader)).await,
        Err(GrantsError::Refused(GrantError::Validity(_)))
    ));
    let ban = add("user:ada", "repo:o/r#banned@user:cy");
    assert_eq!(
        grants.write_now(&[ban]).await.unwrap_err().to_string(),
        GrantError::Assertion("owners_read".into()).to_string()
    );
    // A tuple the schema does not allow.
    assert!(matches!(
        grants.write_now(&[add("system", "repo:o/r#reader@org:o")]).await,
        Err(GrantsError::Refused(GrantError::Unfit(_)))
    ));
}

on_both!(access: questions_as_of_a_revision);
async fn questions_as_of_a_revision(db: Db) {
    let grants = organisation(&db).await;
    let removed = grants.write_now(&[remove("user:ada", "team:core#member@user:bob")]).await.unwrap();
    let as_of = |revision| At::as_of(Timestamp::now(), Position::Revision(revision));
    assert!(grants.check(&s("user:bob"), "read", &o("org:o"), &as_of(removed - 1)).await.unwrap());
    assert!(!grants.check(&s("user:bob"), "read", &o("org:o"), &as_of(removed)).await.unwrap());
    assert!(!grants.check(&s("user:bob"), "read", &o("org:o"), &At::now()).await.unwrap());
    assert!(!grants.check(&s("user:bob"), "read", &o("org:o"), &as_of(2)).await.unwrap(), "not added yet");
    // Not written yet: waited for, then refused.
    let grants = grants.with_wait(Duration::from_millis(50));
    assert!(matches!(
        grants.check(&s("user:bob"), "read", &o("org:o"), &as_of(removed + 1)).await,
        Err(GrantsError::Behind { .. })
    ));
    assert!(matches!(
        grants.check(&s("user:bob"), "read", &o("org:o"), &At::at_least(removed + 1)).await,
        Err(GrantsError::Behind { .. })
    ));
    assert!(!grants.check(&s("user:bob"), "read", &o("org:o"), &At::at_least(removed)).await.unwrap());
    // The history.
    let changes = grants.changed_since(4, 10).await.unwrap();
    assert_eq!(changes.iter().map(|c| c.revision).collect::<Vec<_>>(), [5, 6]);
    assert_eq!(changes[1].kind, ChangeKind::Remove);
    assert_eq!(changes[1].tuple, Some(Tuple::parse("team:core#member@user:bob").unwrap()));
    assert_eq!(changes[1].actor, Actor::Subject(s("user:ada")));
    // Pruned: earlier questions are refused, later ones answered as before.
    let pruned = grants.prune(removed).await.unwrap();
    assert_eq!(pruned, 1);
    assert!(matches!(
        grants.check(&s("user:bob"), "read", &o("org:o"), &as_of(removed - 1)).await,
        Err(GrantsError::Pruned { .. })
    ));
    assert!(!grants.check(&s("user:bob"), "read", &o("org:o"), &as_of(removed)).await.unwrap());
    assert_eq!(grants.revision().await.unwrap(), removed + 1);
    assert_eq!(grants.changed_since(removed, 10).await.unwrap()[0].kind, ChangeKind::Prune);
    assert_eq!(grants.prune(removed).await.unwrap(), 0);
}

/// Between two readings of one question, tuples it needs are pruned: it is refused, not answered as if they had not been.
#[sqlx::test(migrator = "MIGRATOR")]
async fn pruning_during_a_question_refuses_it(pool: PgPool) {
    let db = Db::from(pool.clone());
    migrate(&db).await.unwrap();
    let grants = organisation(&db).await;
    let until = Timestamp::from_millis(Timestamp::now().millis() + 86_400_000).unwrap();
    let mut reader = add("user:ada", "repo:o/r#reader@user:cy");
    reader.tuple.until = Some(until);
    let banned = grants.write_now(&[reader, add("user:ada", "repo:o/r#banned@user:cy")]).await.unwrap();
    grants.write_now(&[remove("user:ada", "repo:o/r#banned@user:cy")]).await.unwrap();
    let as_of = At::as_of(Timestamp::now(), Position::Revision(banned));
    assert!(!grants.check(&s("user:cy"), "read", &o("repo:o/r"), &as_of).await.unwrap());

    // The question reads the state, then who may read, then who is banned.
    for between in 1..=2 {
        let (user, repo) = (s("user:cy"), o("repo:o/r"));
        let (started, pruning) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), grants.clone());
        let asking = started.clone();
        let first = std::sync::atomic::AtomicUsize::new(0);
        let before: common::Before = std::sync::Arc::new(move |_| {
            let order = std::sync::atomic::Ordering::SeqCst;
            let now = asking.load(order) && first.fetch_add(1, order) == between;
            let grants = pruning.clone();
            Box::pin(async move {
                if now {
                    let latest = grants.revision().await.unwrap();
                    grants.prune(latest).await.unwrap();
                }
            })
        });
        let observed =
            common::Observed(kernoid_db::postgres::PostgresDb::new(pool.clone()), before, Default::default());
        let asked = Grants::install(Db::new(std::sync::Arc::new(observed)), SCHEMA).await.unwrap();
        started.store(true, std::sync::atomic::Ordering::SeqCst);
        let latest = At::as_of(Timestamp::now(), Position::Revision(grants.revision().await.unwrap()));
        let answer = asked.check(&user, "read", &repo, if between == 1 { &as_of } else { &latest }).await;
        started.store(false, std::sync::atomic::Ordering::SeqCst);
        match between {
            1 => assert!(matches!(answer, Err(GrantsError::Pruned { .. })), "{answer:?}"),
            // Of a revision that is kept, the same question is answered.
            _ => assert!(answer.unwrap()),
        }
    }
}

on_both!(access: lists_and_proofs);
async fn lists_and_proofs(db: Db) {
    let grants = organisation(&db).await;
    let until = Timestamp::from_millis(Timestamp::now().millis() + 86_400_000).unwrap();
    for change in [
        add("system", "repo:o/s#org@org:o"),
        add("system", "repo:x/y#org@org:x"),
        Change::add(
            Actor::Subject(s("user:ada")),
            Tuple::parse("repo:o/s#reader@user:*").unwrap().valid(None, Some(until)),
        ),
        add("user:ada", "repo:o/s#banned@user:bob"),
    ] {
        grants.write_now(&[change]).await.unwrap();
    }
    let now = At::now();
    let page = PageRequest::first(10);
    let objects = grants.list_objects(&s("user:bob"), "read", "repo", &now, &page).await.unwrap();
    assert_eq!(objects.items, [o("repo:o/r")]);
    let objects = grants.list_objects(&s("user:zed"), "read", "repo", &now, &page).await.unwrap();
    assert_eq!(objects.items, [o("repo:o/s")]);
    let subjects = grants.list_subjects(&o("org:o"), "read", &now, &page).await.unwrap();
    assert_eq!(subjects.items, [s("user:ada"), s("user:bob")]);
    // A proof, signed by the program, verifies; its exclusion is asked again.
    let proof = grants.explain(&s("user:bob"), "read", &o("repo:o/r"), &now).await.unwrap().unwrap();
    let verdict = verify(grants.schema(), &proof, &NoKeys).unwrap();
    assert_eq!(verdict.exclusions.len(), 1);
    assert!(grants.explain(&s("user:bob"), "read", &o("repo:o/s"), &now).await.unwrap().is_none());
    // Unknown names fail, never answer no.
    assert!(matches!(grants.check(&s("user:bob"), "nothing", &o("repo:o/r"), &now).await, Err(GrantsError::Access(_))));
}

struct NoKeys;

impl Keys for NoKeys {
    fn domain(&self) -> kernoid_crypt::Domain {
        kernoid_crypt::Domain::KERNOID
    }

    fn key(&self, _: &kernoid_base::Sha256Hash) -> Option<kernoid_crypt::pq::HybridVerifyingKey> {
        None
    }
}

on_both!(access: schemas_have_versions);
async fn schemas_have_versions(db: Db) {
    assert!(matches!(Grants::open(db.clone()).await, Err(GrantsError::NoSchema)));
    let first = Grants::install(db.clone(), SCHEMA).await.unwrap();
    assert_eq!(first.version(), 1);
    // The same schema in another layout is the same version.
    let again = Grants::install(db.clone(), &SCHEMA.replace("  ", "    ")).await.unwrap();
    assert_eq!(again.version(), 1);
    let other = Grants::install(db.clone(), &format!("{SCHEMA}\ntype extra {{}}")).await.unwrap();
    assert_eq!(other.version(), 2);
    let opened = Grants::open(db.clone()).await.unwrap();
    assert_eq!((opened.version(), opened.schema().hash()), (2, other.schema().hash()));
    assert!(matches!(Grants::install(db, "type a { relation r: b }").await, Err(GrantsError::Schema(_))));
}

on_both!(access: concurrent_writers_count_without_gaps);
async fn concurrent_writers_count_without_gaps(db: Db) {
    let grants = organisation(&db).await;
    let mut tasks = Vec::new();
    for i in 0..16 {
        let grants = grants.clone();
        tasks.push(tokio::spawn(async move {
            let change = add("user:ada", &format!("team:core#member@user:u{i}"));
            grants.write_now(&[change]).await.unwrap()
        }));
    }
    let mut revisions = Vec::new();
    for task in tasks {
        revisions.push(task.await.unwrap());
    }
    revisions.sort();
    assert_eq!(revisions, (6..22).collect::<Vec<_>>());
    let changes = grants.changed_since(0, 100).await.unwrap();
    assert_eq!(changes.iter().map(|c| c.revision).collect::<Vec<_>>(), (1..22).collect::<Vec<_>>());
}

on_both!(access: a_write_wakes_when_it_commits);
async fn a_write_wakes_when_it_commits(db: Db) {
    let grants = organisation(&db).await;
    let mut listener = grants.listen().await.unwrap();
    while listener.wait(Duration::from_millis(600)).await.unwrap() {}
    let revision = grants.write_now(&[add("user:ada", "team:core#member@user:cy")]).await.unwrap();
    assert!(listener.wait(Duration::from_secs(5)).await.unwrap());
    assert_eq!(grants.changed_since(revision - 1, 10).await.unwrap().len(), 1);
}

on_both!(access: writers_pruning_and_questions_beside_each_other);
async fn writers_pruning_and_questions_beside_each_other(db: Db) {
    let grants = organisation(&db).await;
    let mut tasks = tokio::task::JoinSet::new();
    for writer in 0..6 {
        let grants = grants.clone();
        tasks.spawn(async move {
            for _ in 0..8 {
                let tuple = format!("team:core#member@user:w{writer}");
                let there = grants.write_now(&[add("user:ada", &tuple)]).await.unwrap();
                let user = s(&format!("user:w{writer}"));
                assert!(grants.check(&user, "read", &o("org:o"), &At::at_least(there)).await.unwrap());
                let gone = grants.write_now(&[remove("user:ada", &tuple)]).await.unwrap();
                assert!(!grants.check(&user, "read", &o("org:o"), &At::at_least(gone)).await.unwrap());
                if writer == 0 {
                    grants.prune(gone).await.unwrap();
                }
            }
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    let latest = grants.revision().await.unwrap();
    let changes = grants.changed_since(0, 1000).await.unwrap();
    assert_eq!(changes.iter().map(|c| c.revision).collect::<Vec<_>>(), (1..=latest).collect::<Vec<_>>());
    assert!(grants.check(&s("user:bob"), "read", &o("org:o"), &At::now()).await.unwrap());
}

on_both!(access: a_question_with_many_branches);
async fn a_question_with_many_branches(db: Db) {
    let schema = "type user {} type group { relation member: user | group#member }";
    let grants = Grants::install(db, schema)
        .await
        .unwrap()
        .with_limits(kernoid_access::Limits { tuples: 100_000, ..kernoid_access::Limits::default() });
    // More groups below one than one query takes: asked for in several.
    let below = |n: usize| add("system", &format!("group:all#member@group:g{n}#member"));
    grants.write_now(&(0..3100).map(below).collect::<Vec<_>>()).await.unwrap();
    grants.write_now(&[add("system", "group:g3099#member@user:last")]).await.unwrap();
    assert!(grants.check(&s("user:last"), "member", &o("group:all"), &At::now()).await.unwrap());
    assert!(!grants.check(&s("user:none"), "member", &o("group:all"), &At::now()).await.unwrap());
}

/// A program's own transaction of sqlx carries a write in either database.
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_programs_transaction_carries_a_write(pool: PgPool) {
    let grants = organisation(&pool.clone().into()).await;
    let change = [add("user:ada", "team:core#member@user:cy")];
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(grants.write(&mut tx, &change).await.unwrap(), 6);
    tx.rollback().await.unwrap();
    assert_eq!(grants.revision().await.unwrap(), 5);
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(grants.write(&mut *tx, &change).await.unwrap(), 6);
    tx.commit().await.unwrap();
    assert_eq!(grants.revision().await.unwrap(), 6);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_programs_transaction_carries_a_write_in_sqlite() {
    let db = common::file().await;
    migrate(&db.clone().into()).await.unwrap();
    let grants = organisation(&db.clone().into()).await;
    let change = [add("user:ada", "team:core#member@user:cy")];
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(grants.write(&mut tx, &change).await.unwrap(), 6);
    tx.rollback().await.unwrap();
    assert_eq!(grants.revision().await.unwrap(), 5);
    let mut tx = db.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(grants.write(&mut *tx, &change).await.unwrap(), 6);
    tx.commit().await.unwrap();
    assert_eq!(grants.revision().await.unwrap(), 6);
}

/// A write holds one connection and asks for no other: a pool of one is enough, also for a question beside it.
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_pool_of_one_is_enough(options: sqlx::postgres::PgPoolOptions, connect: sqlx::postgres::PgConnectOptions) {
    let pool = options.max_connections(1).acquire_timeout(Duration::from_secs(5)).connect_with(connect).await.unwrap();
    let grants = organisation(&pool.into()).await;
    assert!(grants.check(&s("user:bob"), "read", &o("org:o"), &At::now()).await.unwrap());
    assert_eq!(grants.prune(5).await.unwrap(), 0);
}

/// The grants of the version before – its schema, its tuples with the ids of a sequence – are taken over as they stand,
/// and a program of that version goes on writing beside this one.
#[sqlx::test(migrator = "MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "what the version before wrote; it is not in this build's queries")]
async fn grants_that_are_there_are_taken_over(pool: PgPool) {
    let hash = kernoid_access::Schema::parse(SCHEMA).unwrap().hash().0.to_vec();
    sqlx::query("INSERT INTO access_schema (version, text, hash) VALUES (1, $1, $2)")
        .bind(SCHEMA)
        .bind(hash)
        .execute(&pool)
        .await
        .unwrap();
    let before = async |revision: i64, subject: &str| {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT revision FROM access_state FOR UPDATE").execute(&mut *tx).await.unwrap();
        sqlx::query(
            "INSERT INTO access_tuples (object_type, object_id, relation, subject_type, subject_id, subject_relation,
                                        added_rev, added_by)
             VALUES ('org', 'o', 'owner', 'user', $1, '', $2, 'system')",
        )
        .bind(subject)
        .bind(revision)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("INSERT INTO access_changes (rev, actor, op, tuple) VALUES ($1, 'system', 'add', $2)")
            .bind(revision)
            .bind(format!("org:o#owner@user:{subject}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE access_state SET revision = $1").bind(revision).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    };
    before(1, "ada").await;
    let db = Db::from(pool.clone());
    assert_eq!(migrate(&db).await.unwrap().versions, [1]);
    assert_eq!(migrate(&db).await.unwrap().versions, [] as [i64; 0]);
    db.ready(part()).await.unwrap();
    let grants = Grants::open(pool.clone()).await.unwrap();
    assert_eq!((grants.version(), grants.revision().await.unwrap()), (1, 1));
    assert_eq!(grants.write_now(&[add("system", "org:o#owner@user:ada")]).await.unwrap(), 1, "there already");
    assert_eq!(grants.write_now(&[add("user:ada", "org:o#member@user:bob")]).await.unwrap(), 2);
    before(3, "cy").await;
    assert_eq!(grants.write_now(&[add("user:cy", "org:o#member@user:dee")]).await.unwrap(), 4);
    assert_eq!(grants.write_now(&[remove("system", "org:o#owner@user:ada")]).await.unwrap(), 5);
    for (subject, expected) in [("ada", false), ("bob", true), ("cy", true), ("dee", true)] {
        let subject = s(&format!("user:{subject}"));
        assert_eq!(grants.check(&subject, "read", &o("org:o"), &At::now()).await.unwrap(), expected, "{subject}");
    }
    assert_eq!(Grants::install(pool.clone(), SCHEMA).await.unwrap().version(), 1);
}

/// A program that never ran the migration in SQL has the same grants from their declaration alone.
#[sqlx::test(migrations = false)]
async fn the_declaration_makes_the_tables(pool: PgPool) {
    let db = Db::from(pool);
    migrate(&db).await.unwrap();
    db.ready(part()).await.unwrap();
    assert_eq!(organisation(&db).await.revision().await.unwrap(), 5);
}

/// The questions of an evaluation are looked up in an index in both databases.
#[sqlx::test(migrator = "MIGRATOR")]
async fn questions_read_by_an_index(pool: PgPool) {
    use kernoid_platform::access::kernoid_db::op::Op;
    let keys = vec![vec!["org".to_owned(), "o".to_owned(), "owner".to_owned()]];
    let find = |index, fields: [&'static str; 3]| {
        let find = part().of("access_tuples").by(index).each(&fields, keys.clone()).when(at_most("added_rev", 5i64));
        Op::Find(find.when(any([empty("removed_rev"), above("removed_rev", 5i64)])))
    };
    let object = find("object", ["object_type", "object_id", "relation"]);
    let subject = find("subject", ["subject_type", "subject_id", "subject_relation"]);
    let postgres = kernoid_db::postgres::PostgresDb::new(pool.clone());
    let db = Db::from(pool);
    let grants = organisation(&db).await;
    let many = |n: usize| add("system", &format!("org:x{n}#member@user:u{n}"));
    grants.write_now(&(0..2000).map(many).collect::<Vec<_>>()).await.unwrap();
    for (op, index) in [(&object, "access_tuples_object"), (&subject, "access_tuples_subject")] {
        let plan = postgres.explain(op).await.unwrap();
        assert!(plan.contains(index) && !plan.contains("Seq Scan"), "{plan}");
    }
    #[cfg(feature = "sqlite")]
    {
        let sqlite = common::file().await;
        migrate(&sqlite.clone().into()).await.unwrap();
        for op in [&object, &subject] {
            let plan = sqlite.explain(op).await.unwrap();
            assert!(plan.contains("SEARCH access_tuples"), "{plan}");
        }
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "roles and grants of the test, named at run time")]
async fn the_runtime_role_does_its_work_and_no_more(pool: PgPool) {
    let grants = organisation(&pool.clone().into()).await;
    macro_rules! role {
        () => {
            "kernoid_access_test_runtime"
        };
    }
    let role = role!();
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query(concat!("DROP ROLE IF EXISTS ", role!())).execute(&mut *conn).await.ok();
    sqlx::query(concat!("CREATE ROLE ", role!())).execute(&mut *conn).await.unwrap();
    sqlx::query("SELECT access_grant_runtime($1)").bind(role).execute(&mut *conn).await.unwrap();
    // As the runtime role: writing, asking and pruning go.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(concat!("SET LOCAL ROLE ", role!())).execute(&mut *tx).await.unwrap();
    grants.write(&mut tx, &[add("user:ada", "team:core#member@user:cy")]).await.unwrap();
    grants.write(&mut tx, &[remove("user:ada", "team:core#member@user:cy")]).await.unwrap();
    tx.commit().await.unwrap();
    let as_role = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move { sqlx::query(concat!("SET ROLE ", role!())).execute(conn).await.map(|_| ()) })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let runtime = Grants::install(as_role.clone(), &format!("{SCHEMA}\n")).await.unwrap();
    let latest = runtime.revision().await.unwrap();
    assert!(runtime.check(&s("user:bob"), "read", &o("org:o"), &At::now()).await.unwrap());
    assert_eq!(runtime.prune(latest).await.unwrap(), 1);
    as_role.close().await;
    // What it may not do.
    for statement in [
        "DELETE FROM access_changes",
        "UPDATE access_tuples SET object_id = 'x'",
        "UPDATE access_changes SET actor = 'system'",
        "DELETE FROM access_schema",
        "UPDATE access_schema SET text = ''",
        "TRUNCATE access_tuples",
    ] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(concat!("SET LOCAL ROLE ", role!())).execute(&mut *tx).await.unwrap();
        let refused = sqlx::query(statement).execute(&mut *tx).await;
        assert!(refused.is_err(), "{statement}");
        tx.rollback().await.unwrap();
    }
    drop(conn);
    sqlx::query(concat!("DROP OWNED BY ", role!())).execute(&pool).await.unwrap();
    sqlx::query(concat!("DROP ROLE ", role!())).execute(&pool).await.unwrap();
}

#[test]
fn the_kit_answers_as_the_store_does() {
    // The same question asked of the kit's memory, to keep the two in step on the schema of these tests.
    let schema = kernoid_access::Schema::parse(SCHEMA).unwrap();
    let memory = kernoid_access::Memory::of_tuples(
        ["org:o#owner@user:ada", "repo:o/r#org@org:o"].map(|t| Tuple::parse(t).unwrap()),
    );
    assert!(Access::new(&schema).check(&memory, &s("user:ada"), "read", &o("repo:o/r"), &At::now()).unwrap());
}
