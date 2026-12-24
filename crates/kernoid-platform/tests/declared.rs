// SPDX-License-Identifier: AGPL-3.0-or-later
//! The migrations in SQL and the declarations (KPR 0025, 3) make the same tables: the same columns and the same indexes,
//! so that `migrate` finds nothing to make after them. Limits and webhooks have no migration in SQL.

use kernoid_db::{Db, Part};
use kernoid_platform::{access, jobs, notify, privacy};
use sqlx::PgPool;

/// What only SQL has: the view `privacy_holds_in_force` and the stores look for the holds of a tenant.
const BESIDES: &str = "index privacy_holds_by_tenant";

/// The columns and indexes of the part's tables in the pool's schema.
#[expect(clippy::disallowed_methods, reason = "a constant statement about PostgreSQL's own tables")]
async fn catalog(pool: &PgPool, part: &Part) -> Vec<String> {
    let tables: Vec<String> = part.collections().iter().map(|collection| collection.name.to_owned()).collect();
    let mut lines = sqlx::query_scalar::<_, String>(
        "SELECT format('%s.%s %s%s', table_name, column_name, data_type,
                         CASE is_nullable WHEN 'NO' THEN ' not null' ELSE '' END)
           FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ANY($1)
           UNION ALL
           SELECT format('index %s %s', indexname, substr(indexdef, strpos(indexdef, ' USING ')))
               || CASE WHEN indexdef LIKE 'CREATE UNIQUE%' THEN ' unique' ELSE '' END
           FROM pg_indexes WHERE schemaname = current_schema() AND tablename = ANY($1)",
    )
    .bind(tables)
    .fetch_all(pool)
    .await
    .unwrap();
    lines.sort();
    lines
}

/// `pool` has the tables of the migrations; the declaration alone makes them in a schema beside.
async fn the_same(pool: &PgPool, part: &Part) {
    let sql = catalog(pool, part).await;
    assert!(!sql.is_empty(), "{}", part.name());
    let db = Db::from(pool.clone());
    db.migrate(part).await.unwrap();
    db.ready(part).await.unwrap();
    assert_eq!(catalog(pool, part).await, sql, "{}: nothing was left to make", part.name());

    let beside = PgPool::connect_with(pool.connect_options().as_ref().clone().options([("search_path", "beside")]));
    let beside = beside.await.unwrap();
    Db::from(beside.clone()).migrate(part).await.unwrap();
    // The columns made here are ordered by their bytes, so an index need not say it, and whole numbers have one width.
    let plain = |lines: Vec<String>| -> Vec<String> {
        let same = [(" COLLATE \"C\"", ""), (" integer", " bigint"), (" smallint", " bigint")];
        let plain = lines.into_iter().map(|line| same.iter().fold(line, |line, (one, other)| line.replace(one, other)));
        plain.filter(|line| !line.starts_with(BESIDES)).collect()
    };
    assert_eq!(plain(sql), plain(catalog(&beside, part).await), "{}", part.name());
    beside.close().await;
}

#[expect(clippy::disallowed_methods, reason = "a constant statement")]
async fn beside(pool: &PgPool) {
    sqlx::query("CREATE SCHEMA beside").execute(pool).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn in_kernoid(pool: PgPool) {
    beside(&pool).await;
    for part in [jobs::part(), notify::part(), privacy::part()] {
        the_same(&pool, part).await;
    }
}

#[sqlx::test(migrator = "access::MIGRATOR")]
async fn of_the_grants(pool: PgPool) {
    beside(&pool).await;
    the_same(&pool, access::part()).await;
}

#[sqlx::test(migrator = "jobs::MIGRATOR")]
async fn of_the_queue(pool: PgPool) {
    beside(&pool).await;
    the_same(&pool, jobs::part()).await;
}
