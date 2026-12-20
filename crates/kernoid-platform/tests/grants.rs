// SPDX-License-Identifier: AGPL-3.0-or-later
//! The grants in PostgreSQL (set `DATABASE_URL` as for kernoid's other crates): writes admitted in the caller's
//! transaction, revisions without gaps in the order of commits, questions as of a revision, the history, pruning, the
//! runtime role's grants and the notification of a write.

use std::time::Duration;

use kernoid_access::{
    Access, Actor, At, Change, GrantError, Keys, Object, PageRequest, Position, Subject, Timestamp, Tuple, verify,
};
use kernoid_platform::grants::{ChangeKind, Grants, GrantsError, MIGRATOR};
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

async fn write(grants: &Grants, pool: &PgPool, changes: &[Change]) -> Result<u64, GrantsError> {
    let mut tx = pool.begin().await.unwrap();
    let revision = grants.write(&mut tx, changes).await?;
    tx.commit().await.unwrap();
    Ok(revision)
}

async fn organisation(pool: &PgPool) -> Grants {
    let grants = Grants::install(pool.clone(), SCHEMA).await.unwrap();
    write(
        &grants,
        pool,
        &[
            add("system", "org:o#owner@user:ada"),
            add("system", "team:core#org@org:o"),
            add("system", "repo:o/r#org@org:o"),
            add("user:ada", "team:core#member@user:bob"),
            add("user:ada", "org:o#member@team:core#member"),
        ],
    )
    .await
    .unwrap();
    grants
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn writes_are_admitted_and_counted(pool: PgPool) {
    let grants = organisation(&pool).await;
    assert_eq!(grants.revision().await.unwrap(), 5);
    let now = At::now();
    assert!(grants.check(&s("user:bob"), "read", &o("repo:o/r"), &now).await.unwrap());
    assert!(!grants.check(&s("user:cy"), "read", &o("repo:o/r"), &now).await.unwrap());
    // Bob is no admin: refused, and the transaction he wrote in rolls back with nothing counted.
    let mut tx = pool.begin().await.unwrap();
    let refused = grants.write(&mut tx, &[add("user:bob", "team:core#member@user:cy")]).await;
    assert!(matches!(refused, Err(GrantsError::Refused(GrantError::NotGranted { .. }))), "{refused:?}");
    tx.rollback().await.unwrap();
    assert_eq!(grants.revision().await.unwrap(), 5);
    // A batch: the second change sees the first.
    let revision =
        write(&grants, &pool, &[add("system", "org:o#owner@user:cy"), add("user:cy", "team:core#member@user:dee")])
            .await
            .unwrap();
    assert_eq!(revision, 7);
    // The same tuple again, and taking away what is not there, change nothing.
    assert_eq!(write(&grants, &pool, &[add("user:cy", "team:core#member@user:dee")]).await.unwrap(), 7);
    assert_eq!(write(&grants, &pool, &[remove("system", "team:core#member@user:eve")]).await.unwrap(), 7);
    // The schema's options and assertions hold at a write.
    let reader = add("user:ada", "repo:o/r#reader@user:eve");
    assert!(matches!(
        write(&grants, &pool, std::slice::from_ref(&reader)).await,
        Err(GrantsError::Refused(GrantError::Validity(_)))
    ));
    let ban = add("user:ada", "repo:o/r#banned@user:cy");
    assert_eq!(
        write(&grants, &pool, &[ban]).await.unwrap_err().to_string(),
        GrantError::Assertion("owners_read".into()).to_string()
    );
    // A tuple the schema does not allow.
    assert!(matches!(
        write(&grants, &pool, &[add("system", "repo:o/r#reader@org:o")]).await,
        Err(GrantsError::Refused(GrantError::Unfit(_)))
    ));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn questions_as_of_a_revision(pool: PgPool) {
    let grants = organisation(&pool).await;
    let removed = write(&grants, &pool, &[remove("user:ada", "team:core#member@user:bob")]).await.unwrap();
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

#[sqlx::test(migrator = "MIGRATOR")]
async fn lists_and_proofs(pool: PgPool) {
    let grants = organisation(&pool).await;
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
        write(&grants, &pool, &[change]).await.unwrap();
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

#[sqlx::test(migrator = "MIGRATOR")]
async fn schemas_have_versions(pool: PgPool) {
    assert!(matches!(Grants::open(pool.clone()).await, Err(GrantsError::NoSchema)));
    let first = Grants::install(pool.clone(), SCHEMA).await.unwrap();
    assert_eq!(first.version(), 1);
    // The same schema in another layout is the same version.
    let again = Grants::install(pool.clone(), &SCHEMA.replace("  ", "    ")).await.unwrap();
    assert_eq!(again.version(), 1);
    let other = Grants::install(pool.clone(), &format!("{SCHEMA}\ntype extra {{}}")).await.unwrap();
    assert_eq!(other.version(), 2);
    let opened = Grants::open(pool.clone()).await.unwrap();
    assert_eq!((opened.version(), opened.schema().hash()), (2, other.schema().hash()));
    assert!(matches!(Grants::install(pool, "type a { relation r: b }").await, Err(GrantsError::Schema(_))));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn concurrent_writers_count_without_gaps(pool: PgPool) {
    let grants = organisation(&pool).await;
    let mut tasks = Vec::new();
    for i in 0..16 {
        let (grants, pool) = (grants.clone(), pool.clone());
        tasks.push(tokio::spawn(async move {
            let change = add("user:ada", &format!("team:core#member@user:u{i}"));
            write(&grants, &pool, &[change]).await.unwrap()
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

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_write_notifies_when_it_commits(pool: PgPool) {
    let grants = organisation(&pool).await;
    let mut listener = sqlx::postgres::PgListener::connect_with(&pool).await.unwrap();
    listener.listen(kernoid_platform::grants::CHANNEL).await.unwrap();
    let revision = write(&grants, &pool, &[add("user:ada", "team:core#member@user:cy")]).await.unwrap();
    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv()).await.unwrap().unwrap();
    assert_eq!(notification.payload(), revision.to_string());
}

#[sqlx::test(migrator = "MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "roles and grants of the test, named at run time")]
async fn the_runtime_role_does_its_work_and_no_more(pool: PgPool) {
    let grants = organisation(&pool).await;
    macro_rules! role {
        () => {
            "kernoid_grants_test_runtime"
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
