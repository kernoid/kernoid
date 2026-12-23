// SPDX-License-Identifier: AGPL-3.0-or-later
//! Events brought into another PostgreSQL cluster by a logical restore (`pg_dump`). Readers go by the transaction that
//! wrote an event, and those numbers belong to the cluster that gave them: a new one starts small, so what it writes would
//! come before every cursor and never be read. `kernoid migrate` gives the restored events numbers below all of this
//! cluster's.

use sqlx::PgPool;

use super::Error;

/// Renumbers the events another cluster wrote, and moves the cursors with them; returns how many events were renumbered,
/// none where nothing was restored. Run with the owner's connection.
///
/// Whoever reads this cluster's events sees none of a transaction it has not given a number yet: one that has such a
/// number was written elsewhere, and so was all before the last of these. What each reader had read stays read and what it
/// had not comes next, in the order it was written; what was written since the restore keeps its number and follows –
/// a reader that had gone on after the restore gets that again.
pub async fn renumber_restored(owner: &PgPool) -> Result<u64, Error> {
    let mut tx = owner.begin().await?;
    // Nobody writes events, or moves a cursor, until this is done.
    sqlx::query!("LOCK TABLE projection_cursors, events IN SHARE ROW EXCLUSIVE MODE").execute(&mut *tx).await?;
    let last = sqlx::query_scalar!(
        "SELECT max(position) FROM events WHERE transaction_id >= pg_snapshot_xmax(pg_current_snapshot())"
    )
    .fetch_one(&mut *tx)
    .await?;
    let Some(last) = last else { return Ok(0) };
    sqlx::query!("ALTER TABLE events DISABLE TRIGGER events_no_update_or_delete").execute(&mut *tx).await?;
    // The number of an event is how many cursors stand before it, so that every cursor still lies between the same two:
    // a handful, and PostgreSQL's own numbers start in the hundreds.
    let renumbered = sqlx::query!(
        "UPDATE events e SET transaction_id = (
             SELECT count(DISTINCT (c.transaction_id, c.position)) FROM projection_cursors c
             WHERE (c.transaction_id::text::xid8, c.position) < (e.transaction_id, e.position))::text::xid8
         WHERE e.position <= $1",
        last,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query!("ALTER TABLE events ENABLE TRIGGER events_no_update_or_delete").execute(&mut *tx).await?;
    sqlx::query!(
        "UPDATE projection_cursors c SET transaction_id = r.number, position = $1
         FROM (SELECT name, dense_rank() OVER (ORDER BY transaction_id, position) - 1 AS number
               FROM projection_cursors) r
         WHERE c.name = r.name",
        last,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(renumbered)
}
