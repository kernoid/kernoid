// SPDX-License-Identifier: AGPL-3.0-or-later
//! The storage layer: PostgreSQL for structure, metadata and events, object storage for content.
//!
//! SQL is written only with sqlx's checked macros (`query!`, `query_as!`, `query_scalar!`): every statement is a
//! literal checked against the schema at build time, and every value is a bound parameter. The unchecked functions
//! are forbidden by `clippy.toml`.
//!
//! Two PostgreSQL roles: the **owner** of the schema runs migrations (`migrate`), the **runtime** role serves and has
//! only the rights `kernoid_grant_runtime` gives it – it can add events but not change or remove them.

mod blob;
pub mod crypto;
pub mod events;
pub mod expected;
pub mod feed;
pub mod garbage;
pub mod holds;
pub mod journal;
mod keys;
pub mod lock;
pub mod parts;
pub mod policies;
pub mod rewrap;
pub mod scan;
pub mod subject;

pub use blob::{BlobError, BlobStore, DATABASE_OBJECT_LIMIT, MemoryObjects, ObjectError, Objects, objects, s3_config};
pub use keys::{KeyError, MainKeys, TenantKeys, under_main_key};
pub use rewrap::Purpose;
pub use sqlx::PgPool;

use std::str::FromStr;

use kernoid_config::Database;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// Schema migrations of the whole installation, in one history.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error(transparent)]
    Owner(#[from] OwnerError),
}

/// Opens the connection pool of the runtime role, with the statement and idle-transaction limits of `config`.
pub async fn connect(config: &Database) -> Result<PgPool, sqlx::Error> {
    let options = PgConnectOptions::from_str(config.url.expose())?.application_name("kernoid").options([
        ("statement_timeout", config.statement_timeout_ms.to_string()),
        ("idle_in_transaction_session_timeout", config.idle_in_transaction_timeout_ms.to_string()),
    ]);
    PgPoolOptions::new().max_connections(config.max_connections).connect_with(in_schema(options, config)).await
}

/// In kernoid's own schema, where a program that builds kernoid in gives it one (`database.schema`, KPR 0008, 10).
fn in_schema(options: PgConnectOptions, config: &Database) -> PgConnectOptions {
    match &config.schema {
        Some(schema) => options.options([("search_path", schema.as_str())]),
        None => options,
    }
}

/// Brings the schema up to date as the owner (`migrate_url`, else `url`) and grants the runtime role (the user of
/// `url`) what it needs. Run once per upgrade, before the new version serves – not by every process. Returns false
/// if both URLs name the same role, so that nothing is separated.
pub async fn migrate(config: &Database) -> Result<bool, MigrateError> {
    let runtime = PgConnectOptions::from_str(config.url.expose())?;
    let owner = connect_owner(config).await?;
    MIGRATOR.run(&owner).await?;
    let owner_role = sqlx::query_scalar!(r#"SELECT current_user AS "role!""#).fetch_one(&owner).await?;
    let separated = owner_role != runtime.get_username();
    if separated {
        sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime($1)"#, runtime.get_username() as &str)
            .fetch_one(&owner)
            .await?;
        // The runtime role may use kernoid's schema – the public one, or a program's own (`database.schema`).
        sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_schema($1)"#, runtime.get_username() as &str)
            .fetch_one(&owner)
            .await?;
    }
    owner.close().await;
    Ok(separated)
}

/// The role kernoid's processes work as: the user of `url`.
pub fn runtime_role(config: &Database) -> Result<String, sqlx::Error> {
    Ok(PgConnectOptions::from_str(config.url.expose())?.get_username().to_owned())
}

/// Why nothing can be done as the owner of the schema.
#[derive(Debug, thiserror::Error)]
pub enum OwnerError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(
        "this needs the owner of kernoid's tables, and {role:?} does not own them: set database.migrate_url \
         (KERNOID_DATABASE__MIGRATE_URL) to the URL of the role that ran `kernoid migrate`"
    )]
    NotTheOwner { role: String },
}

/// One connection as the owner of the schema (`migrate_url`, else `url`), for migrations and key maintenance; refused
/// if the role does not own kernoid's tables.
pub async fn connect_owner(config: &Database) -> Result<PgPool, OwnerError> {
    let owner_url = config.migrate_url.as_ref().unwrap_or(&config.url);
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(in_schema(
            PgConnectOptions::from_str(owner_url.expose())?.application_name("kernoid-owner"),
            config,
        ))
        .await?;
    // Without tables yet, whoever makes them will own them.
    let stranger = sqlx::query_scalar!(
        r#"SELECT current_user::text AS "role!" FROM pg_class
           WHERE oid = to_regclass('events') AND NOT pg_has_role(relowner, 'USAGE')"#
    )
    .fetch_optional(&owner)
    .await?;
    match stranger {
        Some(role) => Err(OwnerError::NotTheOwner { role }),
        None => Ok(owner),
    }
}

/// Checks that PostgreSQL answers.
pub async fn ping(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query_scalar!(r#"SELECT 1 AS "one!""#).fetch_one(pool).await.map(drop)
}
