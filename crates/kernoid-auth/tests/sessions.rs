// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sessions in PostgreSQL (set `DATABASE_URL` as for kernoid's other crates), in SQLite and in the process, the same tests
//! for all: gone when expired, ended by a back-channel logout of their provider's login or of their subject. In a
//! database they are kept by the hash of their id and over a restart, and the table of the version before is taken over.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use kernoid_auth::{
    relying::Principal,
    sessions::{DbSessions, MIGRATOR, MemorySessions, Session, Sessions, kernoid_db::Db, migrate, part},
};
use sqlx::PgPool;

const HOUR: SignedDuration = SignedDuration::from_hours(1);
#[cfg(feature = "sqlite")]
const SECRET: &str = "session-id-that-only-the-cookie-holds";

fn session(subject: &str, sid: &str, lifetime: SignedDuration) -> Session {
    Session {
        principal: Principal {
            subject: subject.into(),
            tenant: Some("t1".into()),
            roles: ["librarian".to_owned()].into(),
            name: Some("Ada".into()),
            email: None,
            session: Some(sid.into()),
        },
        id_token: "token".into(),
        expires_at: Timestamp::now() + lifetime,
    }
}

async fn sessions_come_and_go(sessions: &dyn Sessions) {
    let kept = session("ada", "login-1", HOUR);
    sessions.put("cookie-a", kept.clone()).await.unwrap();
    sessions.put("cookie-b", session("ada", "login-2", HOUR)).await.unwrap();
    sessions.put("cookie-c", session("bob", "login-0", HOUR)).await.unwrap();
    // Stored again: replaced.
    sessions.put("cookie-c", session("bob", "login-3", HOUR)).await.unwrap();
    sessions.put("old", session("bob", "login-4", -HOUR)).await.unwrap();
    let found = sessions.get("cookie-a").await.unwrap();
    assert_eq!((found.principal, found.id_token), (kept.principal, kept.id_token));
    assert_eq!(found.expires_at.as_millisecond(), kept.expires_at.as_millisecond());
    assert!(sessions.get("old").await.is_none() && sessions.get("nobody").await.is_none());
    assert_eq!(sessions.remove_logins(None, None).await.unwrap(), 0);
    assert_eq!(sessions.remove_logins(None, Some("login-0")).await.unwrap(), 0);
    assert_eq!(sessions.remove_logins(None, Some("login-1")).await.unwrap(), 1);
    assert!(sessions.get("cookie-a").await.is_none() && sessions.get("cookie-b").await.is_some());
    assert_eq!(sessions.remove_logins(Some("ada"), None).await.unwrap(), 1);
    sessions.remove("cookie-c").await.unwrap();
    assert!(sessions.get("cookie-c").await.is_none());
}

/// Many requests at once: every session is there once, and a logout ends them all.
async fn many_at_once(sessions: Arc<dyn Sessions>) {
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..40 {
        let sessions = sessions.clone();
        tasks.spawn(async move {
            // Two of each id beside each other.
            let id = format!("many-{}", n / 2);
            sessions.put(&id, session("eve", &format!("many-{n}"), HOUR)).await.unwrap();
            assert_eq!(sessions.get(&id).await.unwrap().principal.subject, "eve");
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    assert_eq!(sessions.remove_logins(Some("eve"), None).await.unwrap(), 20);
}

async fn a_database_keeps_them(db: Db) {
    migrate(&db).await.unwrap();
    db.ready(part()).await.unwrap();
    let sessions = DbSessions::new(db);
    sessions_come_and_go(&sessions).await;
    assert_eq!(sessions.clean_up().await.unwrap(), 1, "the expired one");
    many_at_once(Arc::new(sessions)).await;
}

#[tokio::test]
async fn in_the_process() {
    sessions_come_and_go(&MemorySessions::new()).await;
    many_at_once(Arc::new(MemorySessions::new())).await;
}

#[sqlx::test(migrations = false)]
async fn in_postgresql(pool: PgPool) {
    a_database_keeps_them(pool.into()).await;
}

/// The table and the sessions of the version before go on: nobody has to log in again.
#[sqlx::test(migrator = "MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "what the version before wrote; the crate has no queries of its own")]
async fn sessions_that_are_there_are_taken_over(pool: PgPool) {
    let before = session("ada", "login-1", HOUR);
    sqlx::query(
        "INSERT INTO kernoid_auth_sessions (id_hash, principal, id_token, subject, provider_session, expires_at)
         VALUES (sha256('cookie-before'), $1::jsonb, 'token', 'ada', 'login-1', now() + interval '1 hour')",
    )
    .bind(serde_json::to_string(&before.principal).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let db = Db::from(pool);
    assert_eq!(migrate(&db).await.unwrap().versions, [1]);
    let sessions = DbSessions::new(db.clone());
    assert_eq!(sessions.get("cookie-before").await.unwrap().principal, before.principal);
    assert_eq!(sessions.remove_logins(None, Some("login-1")).await.unwrap(), 1);
    a_database_keeps_them(db).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn in_sqlite() {
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("auth-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("program.db");
    let open = || async {
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&file).create_if_missing(true);
        let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
        migrate(&pool.clone().into()).await.unwrap();
        pool
    };
    let pool = open().await;
    a_database_keeps_them(pool.clone().into()).await;
    DbSessions::new(pool.clone()).put(SECRET, session("ada", "login-5", HOUR)).await.unwrap();
    pool.close().await;
    // Opened again as after a restart.
    let pool = open().await;
    assert_eq!(DbSessions::new(pool.clone()).get(SECRET).await.unwrap().principal.subject, "ada");
    pool.close().await;
    // The id itself is nowhere in the file.
    let bytes = std::fs::read(&file).unwrap();
    assert!(!bytes.windows(SECRET.len()).any(|window| window == SECRET.as_bytes()));
    std::fs::remove_dir_all(&folder).unwrap();
}
