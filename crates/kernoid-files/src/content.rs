// SPDX-License-Identifier: AGPL-3.0-or-later
//! The contents of files (KPR 0005, 5 and 6): stored in parts in object storage before the change that needs them,
//! given to a file in that change, kept as versions when the file gets new content, and handed to the garbage with
//! the last content that names their parts.

use bytes::Bytes;
use futures_util::Stream;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_store::{
    BlobError, garbage,
    parts::{self, PartsError, Stored},
    policies::Policies,
};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::{Files, FilesError, Locked, Result, policy};

/// Content stored in object storage, not yet given to a file: below `prefix` in `tenant`'s space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub tenant: Uuid,
    pub prefix: String,
    pub stored: Stored,
}

/// A content of a file – the current one or a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentInfo {
    pub id: Uuid,
    pub node: Uuid,
    pub size: u64,
    pub media_type: String,
    pub sha256: Vec<u8>,
    /// The file's modification time while this was its content.
    pub modified: Timestamp,
    pub created_at: Timestamp,
    pub current: bool,
}

/// Where a content is, for reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readable {
    pub info: ContentInfo,
    pub content: Content,
}

impl From<PartsError> for FilesError {
    fn from(error: PartsError) -> Self {
        match error {
            PartsError::TooLarge { limit } => Self::TooLarge { limit },
            PartsError::Source(detail) => Self::Invalid(format!("the content could not be read: {detail}")),
            PartsError::Blob(error) => Self::Blob(error),
            PartsError::Database(error) => Self::Store(error),
            PartsError::Refused(refused) => Self::Refused(refused),
        }
    }
}

impl Files {
    /// Stores content for a file of `owner`'s store, before the change that gives it to the file.
    pub async fn store<S, E>(&self, owner: Uuid, content: S) -> Result<Content>
    where
        S: Stream<Item = std::result::Result<Bytes, E>>,
        E: std::fmt::Display,
    {
        let tenant = self.tenant_of(owner).await?;
        let prefix = format!("files/{owner}/{}", Uuid::now_v7());
        let due = Timestamp::now() + garbage::PENDING;
        // No more is read than the store takes.
        let policies = Policies::of_store(&self.pool, owner).await?;
        let allowed = policy::largest(&policies).filter(|allowed| *allowed < self.limits.max_file_size);
        let limit = allowed.unwrap_or(self.limits.max_file_size);
        let stored = parts::put(&self.blobs, &self.pool, tenant, &prefix, content, limit, due).await;
        let stored = stored.map_err(FilesError::from).map_err(|error| match (error, allowed) {
            (FilesError::TooLarge { .. }, Some(allowed)) => policy::too_large(&policies, allowed),
            (error, _) => error,
        })?;
        Ok(Content { tenant, prefix, stored })
    }

    /// Stores content that is in memory already.
    pub async fn store_bytes(&self, owner: Uuid, content: Bytes) -> Result<Content> {
        self.store(owner, futures_util::stream::iter([Ok::<_, std::convert::Infallible>(content)])).await
    }

    /// An existing content of the tenant – of any file – as content for another file (a copy shares the parts), or to
    /// read it. A content the scanner found malware in is refused (`scan`).
    pub async fn existing(&self, content: Uuid) -> Result<Content> {
        let row = sqlx::query!(
            "SELECT f.tenant_id, c.prefix, c.parts, c.size, c.sha256, c.malware
             FROM file_contents c JOIN file_accounts f ON f.account_id = c.account_id WHERE c.id = $1",
            content,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or(FilesError::NotFound("the content"))?;
        if let Some(malware) = row.malware {
            return Err(FilesError::Refused(kernoid_store::scan::Refused::Infected(malware)));
        }
        Ok(Content {
            tenant: row.tenant_id,
            prefix: row.prefix,
            stored: Stored { parts: row.parts as u32, size: row.size as u64, sha256: sha(&row.sha256) },
        })
    }

    /// Reads a content from byte `start` to `end` (exclusive).
    pub fn read(
        &self,
        content: &Content,
        start: u64,
        end: u64,
    ) -> impl Stream<Item = std::result::Result<Bytes, BlobError>> + Send + 'static {
        parts::read(
            &self.blobs,
            content.tenant,
            &content.prefix,
            content.stored.parts,
            start,
            end.min(content.stored.size),
        )
    }

    /// The whole of a content in memory, if it is at most `limit` bytes.
    pub async fn read_all(&self, content: &Content, limit: u64) -> Result<Bytes> {
        if content.stored.size > limit {
            return Err(FilesError::TooLarge { limit });
        }
        Ok(parts::read_all(&self.blobs, content.tenant, &content.prefix, content.stored.parts, content.stored.size)
            .await?)
    }
}

fn sha(value: &[u8]) -> [u8; 32] {
    value.try_into().unwrap_or([0; 32])
}

/// Holds, until the transaction ends, what decides whether parts are still named by a content. The contents of several
/// stores may share parts (a copy does), and each store is changed under its own row alone: without this, one store
/// could hand parts to the garbage while another – somebody else's – is just taking them, and two giving them up at
/// once would each take the other for one that still needs them. Locked in order, and by a bounded number of keys.
pub(crate) async fn lock_prefixes(connection: &mut PgConnection, prefixes: &[&str]) -> Result<()> {
    /// Tells these locks from other advisory locks of two numbers.
    const CLASS: i32 = 0x6b66_7078;
    if prefixes.is_empty() {
        return Ok(());
    }
    let prefixes: Vec<String> = prefixes.iter().map(|prefix| (*prefix).to_owned()).collect();
    sqlx::query!(
        r#"SELECT 1 AS "locked!" FROM (SELECT DISTINCT hashtext(p) & 1023 AS key FROM unnest($2::text[]) p
                                       ORDER BY key OFFSET 0) k, LATERAL pg_advisory_xact_lock($1::int, k.key)"#,
        CLASS,
        &prefixes,
    )
    .fetch_all(connection)
    .await?;
    Ok(())
}

/// The prefixes of all contents of a node and what lies below it.
pub(crate) async fn prefixes_below(connection: &mut PgConnection, node: Uuid) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar!(
        "WITH RECURSIVE tree AS (
             SELECT id FROM file_nodes WHERE id = $1
             UNION ALL
             SELECT n.id FROM file_nodes n JOIN tree ON n.parent_id = tree.id)
         SELECT DISTINCT prefix FROM file_contents WHERE node_id IN (SELECT id FROM tree)",
        node,
    )
    .fetch_all(connection)
    .await?)
}

/// Gives stored content to a file of the locked store, as a new content row; counts it against the quota.
pub(crate) async fn attach(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    max_size: u64,
    node: Uuid,
    content: &Content,
    media_type: &str,
    modified: Timestamp,
) -> Result<Uuid> {
    if content.tenant != locked.tenant {
        return Err(FilesError::Invalid("the content belongs to another tenant".into()));
    }
    if content.stored.size > max_size {
        return Err(FilesError::TooLarge { limit: max_size });
    }
    locked.charge(tx, content.stored.size as i64).await?;
    // Parts another content names already are kept; new ones are taken back from the garbage.
    lock_prefixes(tx, &[content.prefix.as_str()]).await?;
    let shared = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM file_contents WHERE prefix = $1) AS "shared!""#,
        content.prefix
    )
    .fetch_one(&mut **tx)
    .await?;
    if !shared && !parts::keep(tx, locked.tenant, &content.prefix, content.stored.parts).await? {
        return Err(FilesError::Invalid("storing the content took too long".into()));
    }
    let id = Uuid::now_v7();
    sqlx::query!(
        "INSERT INTO file_contents (id, account_id, node_id, prefix, parts, size, sha256, media_type, modified)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        id,
        locked.account,
        node,
        content.prefix,
        content.stored.parts as i32,
        content.stored.size as i64,
        &content.stored.sha256[..],
        media_type,
        modified.to_sqlx(),
    )
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

/// Refuses a file whose content the scanner found malware in.
pub(crate) async fn clean(connection: &mut PgConnection, node: Uuid) -> Result<()> {
    let malware = sqlx::query_scalar!(
        "SELECT c.malware FROM file_nodes n JOIN file_contents c ON c.id = n.content_id WHERE n.id = $1",
        node,
    )
    .fetch_optional(connection)
    .await?
    .flatten();
    malware.map_or(Ok(()), |malware| Err(FilesError::Refused(kernoid_store::scan::Refused::Infected(malware))))
}

/// Makes a file's content that of another file of the same store, as of now; what it is counts the same.
pub(crate) async fn hand_over(connection: &mut PgConnection, content: Uuid, to: Uuid, media_type: &str) -> Result<()> {
    sqlx::query!(
        "UPDATE file_contents SET node_id = $2, media_type = $3, created_at = now() WHERE id = $1",
        content,
        to,
        media_type,
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Gives a file of the locked store a copy of an existing content, whose parts the caller holds
/// ([`lock_prefixes`]); counts it against the quota.
pub(crate) async fn copy_to(
    tx: &mut PgConnection,
    locked: &mut Locked,
    content: Uuid,
    to: Uuid,
    media_type: &str,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    let size = sqlx::query_scalar!(
        "INSERT INTO file_contents (id, account_id, node_id, prefix, parts, size, sha256, media_type, modified)
         SELECT $1, $2, $3, prefix, parts, size, sha256, $4, modified FROM file_contents WHERE id = $5
         RETURNING size",
        id,
        locked.account,
        to,
        media_type,
        content,
    )
    .fetch_one(&mut *tx)
    .await?;
    locked.charge(tx, size).await?;
    Ok(id)
}

/// A content row that goes.
pub(crate) struct Released {
    pub prefix: String,
    pub parts: i32,
    pub size: i64,
}

/// After contents went: frees their space and hands parts no content names any more to the garbage.
pub(crate) async fn released(tx: &mut PgConnection, locked: &mut Locked, gone: Vec<Released>) -> Result<()> {
    let freed: i64 = gone.iter().map(|content| content.size).sum();
    locked.charge(tx, -freed).await?;
    let prefixes: Vec<&str> = gone.iter().map(|content| content.prefix.as_str()).collect();
    lock_prefixes(tx, &prefixes).await?;
    let prefixes: Vec<String> = gone.iter().map(|content| content.prefix.clone()).collect();
    let parts: Vec<i32> = gone.iter().map(|content| content.parts).collect();
    let unnamed = sqlx::query!(
        r#"SELECT DISTINCT g.prefix AS "prefix!", g.parts AS "parts!"
           FROM unnest($1::text[], $2::int[]) AS g (prefix, parts)
           WHERE NOT EXISTS (SELECT 1 FROM file_contents c WHERE c.prefix = g.prefix)"#,
        &prefixes,
        &parts,
    )
    .fetch_all(&mut *tx)
    .await?;
    for content in unnamed {
        parts::mark_now(tx, locked.tenant, &content.prefix, content.parts as u32).await?;
    }
    Ok(())
}

/// Removes the versions of a file beyond the newest `kept` (the current content is no version).
pub(crate) async fn prune_versions(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    node: Uuid,
    kept: u32,
) -> Result<()> {
    let gone = sqlx::query_as!(
        Released,
        "DELETE FROM file_contents WHERE id IN (
             SELECT c.id FROM file_contents c JOIN file_nodes n ON n.id = c.node_id
             WHERE c.node_id = $1 AND c.id <> n.content_id
             ORDER BY c.created_at DESC OFFSET $2)
         RETURNING prefix, parts, size",
        node,
        i64::from(kept),
    )
    .fetch_all(&mut **tx)
    .await?;
    released(tx, locked, gone).await
}

/// The contents of a node: the current one first, then the versions, newest first.
pub(crate) async fn contents(connection: &mut PgConnection, node: Uuid) -> Result<Vec<ContentInfo>> {
    let rows = sqlx::query!(
        r#"SELECT c.id, c.node_id, c.size, c.media_type, c.sha256, c.modified, c.created_at,
                  c.id = n.content_id AS "current!"
           FROM file_contents c JOIN file_nodes n ON n.id = c.node_id
           WHERE c.node_id = $1 ORDER BY c.id = n.content_id DESC, c.created_at DESC"#,
        node,
    )
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| ContentInfo {
            id: row.id,
            node: row.node_id,
            size: row.size as u64,
            media_type: row.media_type,
            sha256: row.sha256,
            modified: row.modified.to_jiff(),
            created_at: row.created_at.to_jiff(),
            current: row.current,
        })
        .collect())
}
