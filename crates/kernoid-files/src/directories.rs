// SPDX-License-Identifier: AGPL-3.0-or-later
//! The directories of a drive as its tenant's administrators see and make them, to share them (KPR 0005, 12): names and
//! places alone – no files, nothing of a vault, nothing in the trash.

use kernoid_store::events::{Error, InlineFuture};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    FileAccess, Files, FilesError, Result,
    changes::{Change, record},
    check_name,
    node::{check_parent, placed_in_vault, sibling},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryInfo {
    pub id: Uuid,
    pub parent: Option<Uuid>,
    pub name: String,
}

/// Directories reached from the top without entering a vault or a directory with a role: at most `rows` of them after
/// `after`, by id, or only the one called `only`.
async fn reachable(
    connection: &mut PgConnection,
    store: Uuid,
    only: Option<Uuid>,
    after: Option<Uuid>,
    rows: i64,
) -> Result<Vec<DirectoryInfo>> {
    Ok(sqlx::query_as!(
        DirectoryInfo,
        r#"WITH RECURSIVE tree AS (
               SELECT id, parent_id, name FROM file_nodes
               WHERE account_id = $1 AND parent_id IS NULL AND node_type = 'directory'
                 AND role IS NULL AND vault_id IS NULL
               UNION ALL
               SELECT n.id, n.parent_id, n.name FROM file_nodes n JOIN tree ON n.parent_id = tree.id
               WHERE n.account_id = $1 AND n.node_type = 'directory' AND n.role IS NULL AND n.vault_id IS NULL)
           SELECT id AS "id!", parent_id AS parent, name AS "name!" FROM tree
           WHERE ($2::uuid IS NULL OR id = $2) AND ($3::uuid IS NULL OR id > $3) ORDER BY id LIMIT $4"#,
        store,
        only,
        after,
        rows,
    )
    .fetch_all(connection)
    .await?)
}

impl Files {
    /// The directories of a store by id, at most `rows` after `after`.
    pub async fn directories(&self, store: Uuid, after: Option<Uuid>, rows: i64) -> Result<Vec<DirectoryInfo>> {
        reachable(&mut *self.pool.acquire().await?, store, None, after, rows).await
    }

    pub async fn directory(&self, store: Uuid, id: Uuid) -> Result<DirectoryInfo> {
        let found = reachable(&mut *self.pool.acquire().await?, store, Some(id), None, 1).await?.pop();
        found.ok_or(FilesError::NotFound("the directory"))
    }

    /// Makes the directory `id` in the transaction of `connection`, which records who made it.
    pub async fn add_directory(
        &self,
        connection: &mut PgConnection,
        store: Uuid,
        id: Uuid,
        parent: Option<Uuid>,
        name: &str,
    ) -> Result<()> {
        check_name(name)?;
        let mut locked = self.lock_store(&mut *connection, store).await?;
        if let Some(parent) = parent
            && reachable(&mut *connection, store, Some(parent), None, 1).await?.is_empty()
        {
            return Err(FilesError::NotFound("the parent"));
        }
        check_parent(&mut *connection, &FileAccess::own(store), parent, 0).await?;
        if let Some(existing) = sibling(&mut *connection, store, parent, name, None, false).await? {
            return Err(FilesError::AlreadyExists(existing));
        }
        placed_in_vault(&mut *connection, store, id, parent, None, false).await?;
        let modseq = locked.next_modseq(&mut *connection).await?;
        sqlx::query!(
            "INSERT INTO file_nodes (id, account_id, parent_id, node_type, name, created, modified, accessed)
             VALUES ($1, $2, $3, 'directory', $4, now(), now(), now())",
            id,
            store,
            parent,
            name,
        )
        .execute(&mut *connection)
        .await?;
        record(connection, store, modseq, id, Change::Created).await
    }

    /// The same as what an inline projection runs in the transaction of the event it records.
    pub fn making(
        &self,
        store: Uuid,
        id: Uuid,
        parent: Option<Uuid>,
        name: &str,
    ) -> impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static {
        let (files, name) = (self.clone(), name.to_owned());
        inline(move |connection| {
            let (files, name) = (files.clone(), name.clone());
            Box::pin(async move {
                let made = files.add_directory(connection, store, id, parent, &name).await;
                made.map_err(|error| Error::Refused(Box::new(error)))
            })
        })
    }
}

/// Gives a closure the signature of what runs in a transaction.
pub(crate) fn inline<F>(make: F) -> F
where
    F: for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c>,
{
    make
}
