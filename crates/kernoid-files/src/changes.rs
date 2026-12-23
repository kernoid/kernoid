// SPDX-License-Identifier: AGPL-3.0-or-later
//! The journal of the file store (KPR 0005, 7): one row per changed node and modification sequence, read by JMAP's
//! `FileNode/changes`.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
pub(crate) use kernoid_store::journal::Change;
pub use kernoid_store::journal::Changes;
use kernoid_store::{
    PgPool,
    journal::{Page, Row},
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Files, FilesError, Result};

/// Writes that a node changed at `modseq`. A node changed twice in one modification sequence keeps its first entry.
pub(crate) async fn record(
    connection: &mut PgConnection,
    account: Uuid,
    modseq: i64,
    node: Uuid,
    change: Change,
) -> Result<()> {
    sqlx::query!(
        "INSERT INTO file_changes (account_id, modseq, node_id, change) VALUES ($1, $2, $3, $4)
         ON CONFLICT (account_id, modseq, node_id) DO NOTHING",
        account,
        modseq,
        node,
        change.as_str(),
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// The same for many nodes at once.
pub(crate) async fn record_all(
    connection: &mut PgConnection,
    account: Uuid,
    modseq: i64,
    nodes: &[Uuid],
    change: Change,
) -> Result<()> {
    sqlx::query!(
        "INSERT INTO file_changes (account_id, modseq, node_id, change)
         SELECT $1, $2, id, $4 FROM unnest($3::uuid[]) AS id
         ON CONFLICT (account_id, modseq, node_id) DO NOTHING",
        account,
        modseq,
        nodes,
        change.as_str(),
    )
    .execute(connection)
    .await?;
    Ok(())
}

impl Files {
    /// The nodes that changed after `since`, at most `max` of them (RFC 8620, 5.2): a change of more nodes at once is
    /// [`FilesError::CannotCalculateChanges`].
    pub async fn changes(&self, account: Uuid, since: i64, max: Option<usize>) -> Result<Changes> {
        let mut tx = self.pool.begin().await?;
        let locked = self.open(&mut tx, account).await?;
        let state = locked.modseq;
        let floor = async |tx: &mut PgConnection| {
            sqlx::query_scalar!("SELECT changes_floor FROM file_accounts WHERE account_id = $1", account)
                .fetch_one(tx)
                .await
        };
        let page = Page::new(since, floor(&mut tx).await?, state, max).ok_or(FilesError::CannotCalculateChanges)?;
        let rows = sqlx::query!(
            "SELECT modseq, node_id, change FROM file_changes
             WHERE account_id = $1 AND modseq > $2 AND modseq <= $3
             ORDER BY modseq, node_id LIMIT $4",
            account,
            since,
            state,
            page.rows(),
        )
        .fetch_all(&mut *tx)
        .await?;
        // Each statement sees what was committed before it: if the journal was cut meanwhile, rows are missing.
        if floor(&mut tx).await? > since {
            return Err(FilesError::CannotCalculateChanges);
        }
        tx.commit().await?;
        let rows = rows
            .into_iter()
            .filter_map(|row| Some(Row { modseq: row.modseq, id: row.node_id, change: Change::parse(&row.change)? }))
            .collect();
        page.fold(rows).ok_or(FilesError::CannotCalculateChanges)
    }
}

/// Removes up to `limit` journal rows written before `before` and raises each account's floor past them; returns how
/// many went. For the worker, beside the mail journal's pruning.
pub async fn prune_changes(pool: &PgPool, before: Timestamp, limit: i64) -> Result<u64> {
    let pruned = sqlx::query_scalar!(
        r#"WITH gone AS (
               DELETE FROM file_changes WHERE (account_id, modseq, node_id) IN (
                   SELECT account_id, modseq, node_id FROM file_changes
                   WHERE changed_at < $1 ORDER BY changed_at LIMIT $2)
               RETURNING account_id, modseq),
           floors AS (
               UPDATE file_accounts f SET changes_floor = greatest(f.changes_floor, g.modseq)
               FROM (SELECT account_id, max(modseq) AS modseq FROM gone GROUP BY account_id) g
               WHERE f.account_id = g.account_id
               RETURNING 1)
           SELECT count(*) AS "count!" FROM gone"#,
        before.to_sqlx(),
        limit,
    )
    .fetch_one(pool)
    .await?;
    Ok(pruned as u64)
}
