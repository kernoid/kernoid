// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the relay's tests share: the databases they run on.

#![allow(dead_code, reason = "each test uses its own")]

use kernoid_db::Db;
use kernoid_relay::kernoid_db;

/// The relay's own tables in an empty database.
pub async fn made(db: Db) -> Db {
    kernoid_relay::migrate(&db).await.unwrap();
    db
}

/// A new file of SQLite with the relay's tables.
#[cfg(feature = "sqlite")]
pub async fn file() -> Db {
    let name = format!("relay-{}.db", uuid::Uuid::now_v7());
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    made(kernoid_db::sqlite::SqliteDb::open(path).await.unwrap().into()).await
}

/// `on_each!(name)` runs `name(setup)` with the relay of an installation of kernoid (`setup(&pool)` of the test) and with
/// relays alone (`alone(db)`): in PostgreSQL, and in SQLite.
#[macro_export]
macro_rules! on_each {
    ($name:ident) => {
        mod $name {
            #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
            async fn in_kernoid(pool: sqlx::PgPool) {
                super::$name(super::setup(&pool).await).await;
            }

            #[sqlx::test(migrations = false)]
            async fn alone_in_postgresql(pool: sqlx::PgPool) {
                super::$name(super::alone(super::common::made(pool.into()).await)).await;
            }

            #[cfg(feature = "sqlite")]
            #[tokio::test(flavor = "multi_thread")]
            async fn alone_in_sqlite() {
                super::$name(super::alone(super::common::file().await)).await;
            }
        }
    };
}
