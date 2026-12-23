// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid migrate`: the schema, and what the data needs after it.

use std::sync::Arc;

use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_server::stores::Stores;

/// Brings the schema up to date, then the data (KPR 0020, 2.3 and 4.4): account events written before their members
/// were erasable are sealed, and subjects erased since the database's backup was taken are erased again.
pub(crate) async fn run(config: &Arc<Config>) -> error::Result<()> {
    let separated = kernoid_store::migrate(&config.database).await.context("migrating the database")?;
    if !separated {
        tracing::warn!("database.url and database.migrate_url use the same role: kernoid can change events");
    }
    tracing::info!("database schema is up to date");
    let stores = Stores::open(config.clone()).await?;
    let owner = kernoid_store::connect_owner(&config.database).await.context("connecting as the owner")?;
    kernoid_server::stores::migrate_parts(&owner, config, separated).await.context("migrating the building blocks")?;
    let erasure = kernoid_platform::privacy::erasure(stores.db.clone(), stores.main_keys.clone());
    let rewritten =
        kernoid_accounts::erasable::migrate(&owner, erasure.as_ref()).await.context("sealing account events")?;
    if rewritten.rewritten > 0 {
        tracing::info!(read = rewritten.read, sealed = rewritten.rewritten, "account events sealed");
    }
    let again = kernoid_server::removal::after_restore(&stores, &stores.privacy()?)
        .await
        .context("the list of erased subjects")?;
    if again > 0 {
        tracing::warn!(subjects = again, "subjects erased after the backup was taken were erased again");
    }
    Ok(())
}
