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

/// Called before every operation outside of transactions, with how many there were.
pub type Before = std::sync::Arc<dyn Fn(usize) -> kernoid_db::BoxFuture<'static, ()> + Send + Sync>;

/// A database that lets a test in between.
pub struct Observed(pub kernoid_db::postgres::PostgresDb, pub Before, pub std::sync::atomic::AtomicUsize);

impl std::fmt::Debug for Observed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Observed")
    }
}

impl kernoid_db::Adapter for Observed {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn capabilities(&self) -> kernoid_db::Capabilities {
        self.0.capabilities()
    }
    fn run<'a>(
        &'a self,
        op: &'a kernoid_db::op::Op,
    ) -> kernoid_db::BoxFuture<'a, kernoid_db::Result<kernoid_db::Reply>> {
        let count = self.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            (self.1)(count).await;
            self.0.run(op).await
        })
    }
    fn begin(
        &self,
        isolation: kernoid_db::Isolation,
    ) -> kernoid_db::BoxFuture<'_, kernoid_db::Result<Box<dyn kernoid_db::Transaction>>> {
        self.0.begin(isolation)
    }
    fn now(&self) -> kernoid_db::BoxFuture<'_, kernoid_db::Result<jiff::Timestamp>> {
        self.0.now()
    }
    fn listen(
        &self,
        channel: &'static str,
    ) -> kernoid_db::BoxFuture<'_, kernoid_db::Result<Box<dyn kernoid_db::Listen>>> {
        self.0.listen(channel)
    }
    fn pause(&self, for_: std::time::Duration) -> kernoid_db::BoxFuture<'_, ()> {
        self.0.pause(for_)
    }
    fn apply<'a>(
        &'a self,
        collections: &'a kernoid_db::Collections,
        step: &'a kernoid_db::Step,
    ) -> kernoid_db::BoxFuture<'a, kernoid_db::Result<bool>> {
        self.0.apply(collections, step)
    }
    fn differences<'a>(
        &'a self,
        collection: &'a kernoid_db::Collection,
    ) -> kernoid_db::BoxFuture<'a, kernoid_db::Result<Option<Vec<String>>>> {
        self.0.differences(collection)
    }
}
