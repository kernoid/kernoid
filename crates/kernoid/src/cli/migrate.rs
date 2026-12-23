// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid migrate`: the schema, and what the data needs after it.

use std::{sync::Arc, time::Duration};

use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_server::stores::Stores;

/// How long the object storage may take to start: it often does so together with this command.
const PATIENCE: Duration = Duration::from_secs(120);
const BETWEEN: Duration = Duration::from_secs(2);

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
    // The lists of who was erased lie there.
    available(PATIENCE, || stores.blobs.ping()).await.context("the object storage")?;
    let again = kernoid_server::removal::after_restore(&stores, &stores.privacy()?)
        .await
        .context("the list of erased subjects")?;
    if again > 0 {
        tracing::warn!(subjects = again, "subjects erased after the backup was taken were erased again");
    }
    Ok(())
}

/// Asks until there is an answer, or `patience` is over; then the last error.
async fn available<E: std::fmt::Display>(patience: Duration, ask: impl AsyncFn() -> Result<(), E>) -> Result<(), E> {
    let end = tokio::time::Instant::now() + patience;
    let mut told = false;
    loop {
        match ask().await {
            Ok(()) => return Ok(()),
            Err(error) if tokio::time::Instant::now() + BETWEEN > end => return Err(error),
            Err(error) if !told => {
                tracing::warn!(%error, "the object storage does not answer yet; waiting for it");
                told = true;
            }
            Err(_) => {}
        }
        tokio::time::sleep(BETWEEN).await;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[tokio::test]
    async fn the_object_storage_may_start_later() {
        let asked = Cell::new(0);
        let answer = available(Duration::from_secs(10), async || {
            asked.set(asked.get() + 1);
            if asked.get() < 3 { Err("refused") } else { Ok(()) }
        });
        assert_eq!((answer.await, asked.get()), (Ok(()), 3));
        assert_eq!(available(Duration::ZERO, async || Err("refused")).await, Err("refused"));
    }
}
