// SPDX-License-Identifier: AGPL-3.0-or-later
//! The journal of changes (KPR 0002, 6): one row per changed object and modification sequence, read by JMAP's
//! `*/changes` and pruned by the worker after `mail.changes_kept_days`.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
pub(crate) use kernoid_store::journal::Change;
pub use kernoid_store::journal::Changes;
use kernoid_store::journal::{Page, Row};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Mail, MailError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectType {
    Mailbox,
    Email,
    Thread,
}

impl ObjectType {
    const ALL: [Self; 3] = [Self::Mailbox, Self::Email, Self::Thread];

    fn as_str(self) -> &'static str {
        match self {
            Self::Mailbox => "mailbox",
            Self::Email => "email",
            Self::Thread => "thread",
        }
    }
}

/// Writes that `id` changed at `modseq`. An object changed twice in one modification sequence keeps its first entry
/// – unless it is gone by the end.
pub(crate) async fn record(
    connection: &mut PgConnection,
    account: Uuid,
    modseq: i64,
    object_type: ObjectType,
    id: Uuid,
    change: Change,
) -> Result<()> {
    if change == Change::Destroyed {
        sqlx::query!(
            "DELETE FROM mail_changes WHERE account_id = $1 AND object_type = $2 AND modseq = $3 AND object_id = $4",
            account,
            object_type.as_str(),
            modseq,
            id,
        )
        .execute(&mut *connection)
        .await?;
    }
    sqlx::query!(
        "INSERT INTO mail_changes (account_id, modseq, object_type, object_id, change) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (account_id, object_type, modseq, object_id) DO NOTHING",
        account,
        modseq,
        object_type.as_str(),
        id,
        change.as_str(),
    )
    .execute(connection)
    .await?;
    Ok(())
}

impl Mail {
    /// The objects of `object_type` that changed after `since`, at most `max` of them (RFC 8620, 5.2): a
    /// change of more objects at once is [`MailError::CannotCalculateChanges`].
    pub async fn changes(
        &self,
        account: Uuid,
        object_type: ObjectType,
        since: u64,
        max: Option<usize>,
    ) -> Result<Changes> {
        let since = i64::try_from(since).map_err(|_| MailError::CannotCalculateChanges)?;
        let mut tx = self.pool.begin().await?;
        let locked = self.open(&mut tx, account).await?;
        let floor = async |tx: &mut PgConnection| {
            sqlx::query_scalar!("SELECT changes_floor FROM mail_accounts WHERE account_id = $1", account)
                .fetch_one(tx)
                .await
        };
        let page =
            Page::new(since, floor(&mut tx).await?, locked.modseq, max).ok_or(MailError::CannotCalculateChanges)?;
        let rows = sqlx::query!(
            "SELECT modseq, object_id, change FROM mail_changes
             WHERE account_id = $1 AND object_type = $2 AND modseq > $3 AND modseq <= $4
             ORDER BY modseq, object_id LIMIT $5",
            account,
            object_type.as_str(),
            since,
            locked.modseq,
            page.rows(),
        )
        .fetch_all(&mut *tx)
        .await?;
        // Each statement sees what was committed before it: if the journal was cut meanwhile, rows are missing.
        if floor(&mut tx).await? > since {
            return Err(MailError::CannotCalculateChanges);
        }
        tx.commit().await?;
        let rows = rows
            .into_iter()
            .filter_map(|row| Some(Row { modseq: row.modseq, id: row.object_id, change: Change::parse(&row.change)? }))
            .collect();
        page.fold(rows).ok_or(MailError::CannotCalculateChanges)
    }

    /// The types of which something changed after `since`; `None` if the journal does not reach back that far.
    pub async fn changed_types(&self, account: Uuid, since: i64) -> Result<Option<Vec<ObjectType>>> {
        let kinds: Vec<String> = ObjectType::ALL.iter().map(|kind| kind.as_str().to_owned()).collect();
        let changed = sqlx::query_scalar!(
            r#"SELECT kind AS "kind!" FROM unnest($3::text[]) AS kind
               WHERE EXISTS (SELECT 1 FROM mail_changes WHERE account_id = $1 AND object_type = kind AND modseq > $2)"#,
            account,
            since,
            &kinds,
        )
        .fetch_all(&self.pool)
        .await?;
        // Read after the journal: had it been cut before, rows would be missing.
        let floor = sqlx::query_scalar!("SELECT changes_floor FROM mail_accounts WHERE account_id = $1", account)
            .fetch_optional(&self.pool)
            .await?;
        let reaches = floor.is_none_or(|floor| floor <= since);
        let changed = |kind: &ObjectType| changed.iter().any(|name| name == kind.as_str());
        Ok(reaches.then(|| ObjectType::ALL.into_iter().filter(changed).collect()))
    }

    /// Removes up to `limit` journal rows written before `before` and raises each account's floor past them;
    /// returns how many went. For the worker.
    pub async fn prune_changes(&self, before: Timestamp, limit: i64) -> Result<u64> {
        let pruned = sqlx::query_scalar!(
            r#"WITH gone AS (
                   DELETE FROM mail_changes WHERE (account_id, object_type, modseq, object_id) IN (
                       SELECT account_id, object_type, modseq, object_id FROM mail_changes
                       WHERE changed_at < $1 ORDER BY changed_at LIMIT $2)
                   RETURNING account_id, modseq),
               floors AS (
                   UPDATE mail_accounts m SET changes_floor = greatest(m.changes_floor, g.modseq)
                   FROM (SELECT account_id, max(modseq) AS modseq FROM gone GROUP BY account_id) g
                   WHERE m.account_id = g.account_id
                   RETURNING 1)
               SELECT count(*) AS "count!" FROM gone"#,
            before.to_sqlx(),
            limit,
        )
        .fetch_one(&self.pool)
        .await?;
        // Expunged UIDs go with the journal: a client away longer than that starts over anyway.
        sqlx::query!("DELETE FROM mailbox_expunged WHERE expunged_at < $1", before.to_sqlx())
            .execute(&self.pool)
            .await?;
        Ok(pruned as u64)
    }
}
