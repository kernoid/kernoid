// SPDX-License-Identifier: AGPL-3.0-or-later
//! The same test in PostgreSQL and in SQLite.

/// `on_both!(name)` runs the function `name(db: Db)` as a test in PostgreSQL – on the tables the program's migrations
/// made, taken over by `jobs::migrate` – and, with the feature `sqlite`, on a new file.
macro_rules! on_both {
    ($name:ident) => {
        mod $name {
            #[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
            async fn postgres(pool: sqlx::PgPool) {
                let db = kernoid_platform::jobs::kernoid_db::Db::from(pool);
                kernoid_platform::jobs::migrate(&db).await.unwrap();
                super::$name(db).await;
            }

            #[cfg(feature = "sqlite")]
            #[tokio::test]
            async fn sqlite() {
                let db = kernoid_platform::jobs::kernoid_db::Db::from(crate::common::file().await);
                kernoid_platform::jobs::migrate(&db).await.unwrap();
                super::$name(db).await;
            }
        }
    };
}
pub(crate) use on_both;

#[cfg(feature = "sqlite")]
pub async fn file() -> kernoid_platform::jobs::kernoid_db::sqlite::SqliteDb {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("queue-{}.db", uuid::Uuid::now_v7()));
    kernoid_platform::jobs::kernoid_db::sqlite::SqliteDb::open(path).await.unwrap()
}
