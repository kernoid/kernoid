// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `kernoid_grant_runtime` gives is enough for every statement in the server crates' code: each is planned as the
//! runtime role, which checks its rights without running it. The statements are those sqlx's macros keep in the crates'
//! `.sqlx` (`scripts/sqlx-crates.sh`); what kernoid-db makes is run as the role by the tests of the crates that use it.
#![allow(clippy::disallowed_methods, reason = "the statements of all crates, read from their .sqlx")]

use std::{collections::BTreeSet, fs, path::Path};

use sqlx::{AssertSqlSafe, PgPool};

const ROLE: &str = "kernoid_test_grants";

/// The beginnings of what only the owner of the schema runs: migrations, the event store's maintenance and sealing
/// everything again with another main key.
const OWNERS: [&str; 7] = [
    "SELECT 1 AS \"granted!\" FROM kernoid_grant_runtime(",
    "SELECT 1 AS \"granted!\" FROM kernoid_grant_schema(",
    "UPDATE events e SET transaction_id = ",
    "UPDATE events SET revision = ",
    "UPDATE tenant_keys SET wrapped = ",
    "UPDATE dkim_keys SET private_sealed = ",
    "UPDATE web_push_keys SET private_sealed = ",
];

/// Every statement of the crates, with the crate it is in.
fn statements() -> BTreeSet<(String, String)> {
    let mut found = BTreeSet::new();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for package in fs::read_dir(crates).unwrap() {
        let package = package.unwrap();
        let Ok(queries) = fs::read_dir(package.path().join(".sqlx")) else { continue };
        for query in queries {
            let kept: serde_json::Value = serde_json::from_slice(&fs::read(query.unwrap().path()).unwrap()).unwrap();
            let text = kept["query"].as_str().unwrap().trim_start().to_owned();
            found.insert((text, package.file_name().into_string().unwrap()));
        }
    }
    found
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_runtime_role_may_run_every_statement(pool: PgPool) {
    // Tests run in parallel, and roles are the cluster's: it may be there.
    let _ = sqlx::query("CREATE ROLE kernoid_test_grants NOLOGIN").execute(&pool).await;
    sqlx::query("SELECT kernoid_grant_runtime($1::name)").bind(ROLE).execute(&pool).await.unwrap();

    let mut owners: BTreeSet<&str> = OWNERS.into();
    let mut problems = Vec::new();
    let all = statements();
    assert!(all.len() > 500, "the crates' statements are there: {}", all.len());
    for (text, package) in all {
        // Only these can be planned; the rest needs no right to a table, or is the owner's.
        let verb = text.split_whitespace().next().unwrap_or_default().to_uppercase();
        if !matches!(verb.as_str(), "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "WITH") {
            continue;
        }
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE kernoid_test_grants").execute(&mut *tx).await.unwrap();
        let planned = sqlx::raw_sql(AssertSqlSafe(format!("EXPLAIN (GENERIC_PLAN) {text}"))).execute(&mut *tx).await;
        tx.rollback().await.unwrap();
        let Err(error) = planned else { continue };
        let code = error.as_database_error().and_then(|error| error.code()).unwrap_or_default().into_owned();
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        // 42501: insufficient privilege.
        match OWNERS.iter().find(|owners| text.starts_with(**owners)) {
            Some(owner) if code == "42501" => _ = owners.remove(owner),
            _ => problems.push(format!("{package}: {error}: {text}")),
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(owners.is_empty(), "no longer in the code, or allowed: {owners:?}");
}
