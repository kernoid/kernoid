// SPDX-License-Identifier: AGPL-3.0-or-later
//! The same test in PostgreSQL and in SQLite.
#![allow(unused_macros, unused_imports, dead_code, reason = "not every test file uses all of it")]

/// `on_both!(name)` runs the function `name(db: Db)` as a test in PostgreSQL – on the tables the program's migrations
/// made, taken over by `jobs::migrate` – and, with the feature `sqlite`, on a new file. `on_both!(access: name)` does it
/// with the tables of another part, `on_both!(notify: name after kernoid_store::MIGRATOR)` after those migrations.
macro_rules! on_both {
    ($name:ident) => {
        crate::common::on_both!(jobs: $name);
    };
    ($part:ident: $name:ident) => {
        crate::common::on_both!($part: $name after kernoid_platform::$part::MIGRATOR);
    };
    ($part:ident: $name:ident after $migrator:path) => {
        mod $name {
            use $migrator;

            #[sqlx::test(migrator = "MIGRATOR")]
            async fn postgres(pool: sqlx::PgPool) {
                let db = kernoid_platform::$part::kernoid_db::Db::from(pool);
                kernoid_platform::$part::migrate(&db).await.unwrap();
                super::$name(db).await;
            }

            #[cfg(feature = "sqlite")]
            #[tokio::test]
            async fn sqlite() {
                let db = kernoid_platform::$part::kernoid_db::Db::from(crate::common::file().await);
                kernoid_platform::$part::migrate(&db).await.unwrap();
                super::$name(db).await;
            }
        }
    };
}
pub(crate) use on_both;

#[cfg(feature = "sqlite")]
pub async fn file() -> kernoid_db::sqlite::SqliteDb {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("part-{}.db", uuid::Uuid::now_v7()));
    kernoid_db::sqlite::SqliteDb::open(path).await.unwrap()
}
