// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sessions in SQLite, in a file: kept over a restart and by the hash of their id, gone when expired, ended by a
//! back-channel logout of their provider's login or of their subject – beside the program's own tables and migrations.

use jiff::{SignedDuration, Timestamp};
use kernoid_auth::{
    relying::Principal,
    sessions::{Session, Sessions, SqliteSessions},
};
use sqlx::{SqlitePool, sqlite::SqliteConnectOptions};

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

const SECRET: &str = "session-id-that-only-the-cookie-holds";

#[tokio::test]
#[allow(clippy::disallowed_methods, reason = "SQLite's own table of tables")]
async fn sessions_live_in_sqlite() {
    let folder = std::env::temp_dir().join(format!("kernoid-auth-sqlite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("program.db");
    // Opened again as after a restart: the migrations run once.
    let open = || async {
        let options = SqliteConnectOptions::new().filename(&file).create_if_missing(true);
        let pool = SqlitePool::connect_with(options).await.unwrap();
        SqliteSessions::migrate(&pool).await.unwrap();
        pool
    };
    let hour = SignedDuration::from_hours(1);
    let kept = session("ada", "login-1", hour);
    {
        let pool = open().await;
        let sessions = SqliteSessions::new(pool.clone());
        sessions.put("cookie-a", kept.clone()).await;
        sessions.put(SECRET, session("ada", "login-2", hour)).await;
        sessions.put("cookie-c", session("bob", "login-0", hour)).await;
        // Stored again: replaced.
        sessions.put("cookie-c", session("bob", "login-3", hour)).await;
        sessions.put("old", session("bob", "login-4", -hour)).await;
        assert!(sessions.get("old").await.is_none());
        assert_eq!(sessions.clean_up().await.unwrap(), 1);
        pool.close().await;
    }
    let pool = open().await;
    let sessions = SqliteSessions::new(pool.clone());
    let found = sessions.get("cookie-a").await.unwrap();
    assert_eq!((found.principal, found.id_token), (kept.principal, kept.id_token));
    assert_eq!(found.expires_at.as_millisecond(), kept.expires_at.as_millisecond());
    assert!(sessions.get("nobody").await.is_none());
    assert_eq!(sessions.remove_logins(None, None).await, 0);
    assert_eq!(sessions.remove_logins(None, Some("login-0")).await, 0);
    assert_eq!(sessions.remove_logins(None, Some("login-1")).await, 1);
    assert!(sessions.get("cookie-a").await.is_none() && sessions.get(SECRET).await.is_some());
    assert_eq!(sessions.remove_logins(Some("ada"), None).await, 1);
    sessions.remove("cookie-c").await;
    assert!(sessions.get("cookie-c").await.is_none());
    // A history of its own, so that the program's migrations are not mixed up with it.
    let histories: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM sqlite_schema WHERE type = 'table' AND name LIKE '%migrations'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(histories, [("_kernoid_auth_migrations".to_owned(),)]);
    // The id itself is nowhere in the file.
    sessions.put(SECRET, session("ada", "login-5", hour)).await;
    pool.close().await;
    let bytes = std::fs::read(&file).unwrap();
    assert!(!bytes.windows(SECRET.len()).any(|window| window == SECRET.as_bytes()));
    std::fs::remove_dir_all(&folder).unwrap();
}
