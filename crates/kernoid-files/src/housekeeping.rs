// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the worker does for files (KPR 0005, 4 and 8): emptying trashes after the days their tenant keeps them, and
//! indexing the text of textual contents for searching inside files – PostgreSQL's full-text search with the
//! `simple` configuration, as for mail (KPR 0002, 13.1).

use std::collections::HashSet;

use sqlx::PgConnection;
use uuid::Uuid;

use crate::{FileAccess, Files, FilesError, Result, node};

/// Contents larger than this are not indexed: their text would not fit PostgreSQL's limit of a `tsvector`.
pub const MAX_INDEXED: u64 = 1024 * 1024;

/// How often a content that cannot be read for indexing is tried again.
const INDEX_ATTEMPTS: i16 = 9;

/// Whether a content of this media type is text to index.
pub fn textual(media_type: &str) -> bool {
    let media_type = media_type.to_ascii_lowercase();
    media_type.starts_with("text/")
        || [
            "application/json",
            "application/xml",
            "application/javascript",
            "application/x-sh",
            "application/x-yaml",
            "application/yaml",
            "application/toml",
            "application/sql",
            "application/ld+json",
            "message/rfc822",
        ]
        .contains(&media_type.as_str())
}

/// Whether a node of a locked store lies at the top of its trash for longer than the tenant keeps what is there.
async fn still_due(connection: &mut PgConnection, account: Uuid, id: Uuid) -> Result<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM file_nodes n
               JOIN file_nodes trash ON trash.id = n.parent_id AND trash.role = 'trash'
               JOIN accounts a ON a.id = n.account_id
               JOIN tenants t ON t.id = a.tenant_id
               WHERE n.id = $1 AND n.account_id = $2
                 AND n.changed < now() - make_interval(days => t.files_trash_retention_days)) AS "due!""#,
        id,
        account,
    )
    .fetch_one(connection)
    .await?)
}

impl Files {
    /// Destroys what has been at the top of a trash longer than its tenant keeps it – each with all it holds –, up
    /// to `limit` nodes; returns how many. A node's last change is when it went into the trash. What a hold
    /// covers stays, and with a node the folders it lies in (KPR 0020, 5.3). For one worker at a time.
    pub async fn apply_trash_retention(&self, limit: i64) -> Result<u64> {
        let due = sqlx::query!(
            r#"WITH RECURSIVE held AS (
                 SELECT h.owner, h.covers_type, h.covers_id,
                        CASE WHEN h.covers_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN h.covers_id::uuid END AS id
                 FROM privacy_holds_in_force h
             ),
             kept AS (
                 (SELECT n.id, n.parent_id, n.account_id FROM held JOIN file_nodes n ON n.id = held.id
                    JOIN accounts a ON a.id = n.account_id AND a.tenant_id = held.owner
                  WHERE held.covers_type = 'object'
                  UNION
                  SELECT n.id, n.parent_id, n.account_id FROM held JOIN file_nodes n ON n.space_id = held.covers_id
                    JOIN accounts a ON a.id = n.account_id AND a.tenant_id = held.owner
                  WHERE held.covers_type = 'object')
                 UNION
                 SELECT n.id, n.parent_id, n.account_id FROM kept JOIN file_nodes n ON n.id = kept.parent_id
             )
             SELECT n.id, n.account_id FROM file_nodes n
             JOIN file_nodes trash ON trash.id = n.parent_id AND trash.role = 'trash'
             JOIN accounts a ON a.id = n.account_id
             JOIN tenants t ON t.id = a.tenant_id
             WHERE n.changed < now() - make_interval(days => t.files_trash_retention_days)
               AND NOT EXISTS (SELECT 1 FROM held
                               WHERE held.owner = a.tenant_id
                                 AND ((held.covers_type = 'kind' AND held.covers_id = 'files')
                                   OR (held.covers_type = 'subject' AND held.covers_id = n.account_id::text)))
               AND NOT EXISTS (SELECT 1 FROM kept WHERE kept.id = n.id)
             ORDER BY n.changed LIMIT $1"#,
            limit,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut destroyed = 0;
        for node in due {
            match self.empty_out(node.account_id, node.id).await {
                Ok(emptied) => destroyed += u64::from(emptied),
                // Gone meanwhile, or held since.
                Err(FilesError::NotFound(_) | FilesError::Held) => {}
                // Too large to go at once: from the bottom, a part each time.
                Err(FilesError::TooMany(_)) => match self.remove_leaves(node.account_id, Some(node.id)).await {
                    Ok(removed) => destroyed += removed,
                    Err(error) => tracing::warn!(%error, node = %node.id, "emptying a trash in parts"),
                },
                Err(error) => tracing::warn!(%error, node = %node.id, "emptying a trash"),
            }
        }
        Ok(destroyed)
    }

    /// Destroys a node the trash retention found, unless it is no longer due: where it lies is read under the store's lock,
    /// so that one that has just been taken out of the trash is not destroyed.
    async fn empty_out(&self, account: Uuid, id: Uuid) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, account).await?;
        if !still_due(&mut tx, account, id).await? {
            return Ok(false);
        }
        let modseq = locked.next_modseq(&mut tx).await?;
        node::destroy_in(&mut tx, &mut locked, &FileAccess::own(account), modseq, id, true).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Destroys what drives held that were removed (KPR 0005, 12), up to `limit` nodes; returns how many. Contents go
    /// the way of all contents, through the garbage of the object storage. A drive with anything a hold covers stays as it
    /// is until that ends.
    pub async fn clear_removed(&self, limit: i64) -> Result<u64> {
        let mut destroyed = 0;
        while destroyed < limit as u64 {
            let due = sqlx::query_scalar!(
                r#"WITH RECURSIVE held AS (
                     SELECT h.owner, h.covers_type, h.covers_id,
                            CASE WHEN h.covers_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN h.covers_id::uuid END AS id
                     FROM privacy_holds_in_force h
                 ),
                 kept AS (
                     (SELECT n.id, n.parent_id, n.account_id FROM held JOIN file_nodes n ON n.id = held.id
                        JOIN accounts a ON a.id = n.account_id AND a.tenant_id = held.owner
                      WHERE held.covers_type = 'object'
                      UNION
                      SELECT n.id, n.parent_id, n.account_id FROM held JOIN file_nodes n ON n.space_id = held.covers_id
                        JOIN accounts a ON a.id = n.account_id AND a.tenant_id = held.owner
                      WHERE held.covers_type = 'object')
                     UNION
                     SELECT n.id, n.parent_id, n.account_id FROM kept JOIN file_nodes n ON n.id = kept.parent_id
                 )
                 SELECT n.account_id FROM file_nodes n JOIN accounts a ON a.id = n.account_id
                 WHERE a.kind = 'drive' AND a.removed_at IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM held
                                   WHERE held.owner = a.tenant_id
                                     AND ((held.covers_type = 'kind' AND held.covers_id = 'files')
                                       OR (held.covers_type = 'subject' AND held.covers_id = a.id::text)))
                   AND NOT EXISTS (SELECT 1 FROM kept WHERE kept.account_id = a.id)
                 LIMIT 1"#,
            )
            .fetch_optional(&self.pool)
            .await?;
            let Some(drive) = due else { break };
            let removed = self.remove_leaves(drive, None).await?;
            if removed == 0 {
                break;
            }
            destroyed += removed;
        }
        Ok(destroyed)
    }

    /// Destroys, in one transaction, nodes of `account`'s store – or of `below` and what lies in it – that hold nothing:
    /// from the bottom, round after round, everything goes; returns how many went. `below` is one the trash retention
    /// found: nothing goes once it is no longer due, or a hold keeps something of it.
    pub(crate) async fn remove_leaves(&self, account: Uuid, below: Option<Uuid>) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_any(&mut tx, account).await?;
        if let Some(below) = below
            && (!still_due(&mut tx, account, below).await? || node::kept_below(&mut tx, &locked, below).await?)
        {
            return Ok(0);
        }
        let leaves = sqlx::query_scalar!(
            r#"WITH RECURSIVE tree AS (
                   SELECT id FROM file_nodes WHERE account_id = $1 AND (id = $2 OR ($2::uuid IS NULL AND parent_id IS NULL))
                   UNION ALL
                   SELECT n.id FROM file_nodes n JOIN tree ON n.parent_id = tree.id)
               SELECT t.id AS "id!" FROM tree t
               WHERE NOT EXISTS (SELECT 1 FROM file_nodes c WHERE c.parent_id = t.id)
               LIMIT 500"#,
            account,
            below,
        )
        .fetch_all(&mut *tx)
        .await?;
        if leaves.is_empty() {
            return Ok(0);
        }
        let modseq = locked.next_modseq(&mut tx).await?;
        node::remove_nodes(&mut tx, &mut locked, modseq, &leaves).await?;
        tx.commit().await?;
        Ok(leaves.len() as u64)
    }

    /// Indexes up to `limit` contents not looked at yet; returns how many it looked at. Contents that are not text,
    /// too large or in a vault (encrypted, KPR 0006, 6) get an empty index. One that cannot be read is tried again later,
    /// up to [`INDEX_ATTEMPTS`] times over a day and a half.
    pub async fn index_pending(&self, limit: i64) -> Result<u64> {
        let pending = sqlx::query!(
            r#"SELECT c.id, c.media_type, c.size, n.vault_id IS NOT NULL AS "sealed!"
               FROM file_contents c JOIN file_nodes n ON n.id = c.node_id
               WHERE c.body_search IS NULL AND (c.index_after IS NULL OR c.index_after < now())
               ORDER BY c.id LIMIT $1"#,
            limit,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut done = 0;
        for content in pending {
            let mut text = String::new();
            if !content.sealed && textual(&content.media_type) && (content.size as u64) <= MAX_INDEXED {
                let read = match self.existing(content.id).await {
                    Ok(stored) => self.read_all(&stored, MAX_INDEXED).await,
                    Err(error) => Err(error),
                };
                match read {
                    Ok(bytes) => text = String::from_utf8_lossy(&bytes).replace('\0', " "),
                    // Malware is not looked into; a later scan may find the file clean, its text stays unindexed.
                    Err(FilesError::Refused(_) | FilesError::NotFound(_)) => {}
                    Err(error) => {
                        tracing::warn!(%error, content = %content.id, "indexing a file");
                        let again = sqlx::query!(
                            "UPDATE file_contents SET index_attempts = index_attempts + 1,
                                    index_after = now() + make_interval(mins => (1 << index_attempts) * 5)
                             WHERE id = $1 AND index_attempts < $2",
                            content.id,
                            INDEX_ATTEMPTS,
                        )
                        .execute(&self.pool)
                        .await?;
                        if again.rows_affected() > 0 {
                            done += 1;
                            continue;
                        }
                    }
                }
            }
            let indexed = sqlx::query!(
                "UPDATE file_contents SET body_search = to_tsvector('simple', $2) WHERE id = $1 AND body_search IS NULL",
                content.id,
                text,
            )
            .execute(&self.pool)
            .await;
            if let Err(error) = indexed {
                // Text PostgreSQL cannot index (too many words): nothing to search.
                tracing::warn!(%error, content = %content.id, "indexing a file");
                sqlx::query!("UPDATE file_contents SET body_search = ''::tsvector WHERE id = $1", content.id)
                    .execute(&self.pool)
                    .await?;
            }
            done += 1;
        }
        Ok(done)
    }

    /// The files of `owner`'s store whose current content holds `text` (as words, in the `simple` configuration).
    pub async fn body_matches(&self, owner: Uuid, text: &str) -> Result<HashSet<Uuid>> {
        let rows = sqlx::query_scalar!(
            "SELECT n.id FROM file_nodes n JOIN file_contents c ON c.id = n.content_id
             WHERE n.account_id = $1 AND c.body_search @@ websearch_to_tsquery('simple', $2)",
            owner,
            text,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().collect())
    }
}
