// SPDX-License-Identifier: AGPL-3.0-or-later
//! Blobs uploaded for an account (JMAP, KPR 0002, 11.1), kept a day: streamed into parts below
//! `upload/<account>/<id>` (KPR 0005, 5), each part marked as garbage due when the upload expires, so nothing has
//! to remember to remove them. They belong to an account, not to its mail store: files take them as well, without
//! copying – a file that takes an upload takes its parts back from the garbage. Uploads from before parts are one
//! object at the prefix itself.

use bytes::Bytes;
use futures_util::Stream;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_store::{BlobError, garbage, parts};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Mail, MailError, Result};

/// How long an upload is kept.
pub const UPLOAD_LIFETIME: SignedDuration = SignedDuration::from_hours(24);

/// The room for what a person uploads to an account: four times the largest upload – a file in pieces, the file they make,
/// and as much again –, and at least this. Beyond it their oldest go (RFC 8620, 6.1).
pub const UPLOAD_ROOM: u64 = 1 << 30;

pub(crate) fn upload_room(max_size: u64) -> u64 {
    max_size.saturating_mul(4).max(UPLOAD_ROOM)
}

pub(crate) fn key(account: Uuid, id: Uuid) -> String {
    format!("upload/{account}/{id}")
}

/// Where an upload lies, for reading it or handing it to a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    pub id: Uuid,
    pub account: Uuid,
    pub tenant: Uuid,
    pub content_type: String,
    pub size: u64,
    /// The prefix of its parts and their number, and the SHA-256 of the whole; `None` for an upload of one object.
    pub parts: Option<(String, parts::Stored)>,
}

impl From<parts::PartsError> for MailError {
    fn from(error: parts::PartsError) -> Self {
        match error {
            parts::PartsError::TooLarge { limit } => Self::TooLarge { limit },
            parts::PartsError::Source(detail) => Self::Invalid(format!("the upload could not be read: {detail}")),
            parts::PartsError::Blob(error) => Self::Blob(error),
            parts::PartsError::Database(error) => Self::Store(error),
            parts::PartsError::Refused(refused) => Self::Refused(refused),
        }
    }
}

/// Makes the oldest of what `uploader` uploaded to the account go until the rest fits in `room` beside their open upload
/// sessions, whose room is taken whole (KPR 0005, 5.1); `kept`, the newest, stays in any case.
pub(crate) async fn make_room(
    tx: &mut PgConnection,
    tenant: Uuid,
    account: Uuid,
    uploader: Uuid,
    room: u64,
    kept: Uuid,
) -> Result<()> {
    let oldest = sqlx::query_scalar!(
        "DELETE FROM jmap_uploads WHERE id <> $1 AND id IN (
             SELECT id FROM (SELECT id, (sum(size) OVER (ORDER BY expires_at DESC, id DESC))::float8 AS together
                             FROM jmap_uploads WHERE account_id = $2 AND uploader_id = $4) AS uploads
             WHERE together > $3 - (SELECT coalesce(sum(size), 0)::float8 FROM upload_sessions
                                    WHERE account_id = $2 AND uploader_id = $4))
         RETURNING id",
        kept,
        account,
        room as f64,
        uploader,
    )
    .fetch_all(&mut *tx)
    .await?;
    for upload in oldest {
        garbage::sooner(tx, tenant, &format!("{}/", key(account, upload))).await?;
    }
    Ok(())
}

impl Mail {
    /// Stores what `uploader` uploads to `account` as it arrives, at most `max_size` bytes; returns its id and size. The
    /// oldest of what they uploaded there make room for it; what a file took of them stays.
    pub async fn put_upload<S, E>(
        &self,
        account: Uuid,
        uploader: Uuid,
        content_type: &str,
        content: S,
        max_size: u64,
    ) -> Result<(Uuid, u64)>
    where
        S: Stream<Item = std::result::Result<Bytes, E>>,
        E: std::fmt::Display,
    {
        let tenant = sqlx::query_scalar!("SELECT tenant_id FROM accounts WHERE id = $1", account)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(MailError::NotFound("the account"))?;
        let id = Uuid::now_v7();
        // Garbage soon, should the client go away in the middle.
        let pending = Timestamp::now() + garbage::PENDING;
        let stored = parts::put(&self.blobs, &self.pool, tenant, &key(account, id), content, max_size, pending).await?;
        let expires = Timestamp::now() + UPLOAD_LIFETIME;
        let mut tx = self.pool.begin().await?;
        garbage::later(&mut tx, tenant, &format!("{}/", key(account, id)), expires).await?;
        sqlx::query!(
            "INSERT INTO jmap_uploads (id, account_id, tenant_id, content_type, size, expires_at, parts, sha256, uploader_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            id,
            account,
            tenant,
            content_type,
            stored.size as i64,
            expires.to_sqlx(),
            stored.parts as i32,
            &stored.sha256[..],
            uploader,
        )
        .execute(&mut *tx)
        .await?;
        make_room(&mut tx, tenant, account, uploader, upload_room(max_size), id).await?;
        tx.commit().await?;
        Ok((id, stored.size))
    }

    /// What `uploader` uploaded to the account, unless it has expired: nobody else is told of it (RFC 8620, 6.1).
    pub async fn upload_info(&self, account: Uuid, uploader: Uuid, id: Uuid) -> Result<Upload> {
        let row = sqlx::query!(
            "SELECT tenant_id, content_type, size, parts, sha256 FROM jmap_uploads
             WHERE id = $1 AND account_id = $2 AND uploader_id = $3 AND expires_at > now()",
            id,
            account,
            uploader,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or(MailError::NotFound("the upload"))?;
        let parts = match (row.parts, row.sha256) {
            (Some(count), Some(sha256)) => Some((
                key(account, id),
                parts::Stored {
                    parts: count as u32,
                    size: row.size as u64,
                    sha256: sha256.as_slice().try_into().unwrap_or([0; 32]),
                },
            )),
            _ => None,
        };
        Ok(Upload { id, account, tenant: row.tenant_id, content_type: row.content_type, size: row.size as u64, parts })
    }

    /// An upload's content in memory, and its type – for uploads no larger than a message may be.
    pub async fn upload(&self, account: Uuid, uploader: Uuid, id: Uuid) -> Result<(Bytes, String)> {
        let upload = self.upload_info(account, uploader, id).await?;
        if upload.size > self.limits.max_message_size {
            return Err(MailError::TooLarge { limit: self.limits.max_message_size });
        }
        let content = match &upload.parts {
            Some((prefix, stored)) => {
                parts::read_all(&self.blobs, upload.tenant, prefix, stored.parts, stored.size).await?
            }
            None => self.blobs.get(upload.tenant, &key(account, id)).await?,
        };
        Ok((content, upload.content_type))
    }

    /// An upload's content from byte `start` to `end` (exclusive), as it is read.
    pub fn read_upload(
        &self,
        upload: &Upload,
        start: u64,
        end: u64,
    ) -> std::pin::Pin<Box<dyn Stream<Item = std::result::Result<Bytes, BlobError>> + Send>> {
        match &upload.parts {
            Some((prefix, stored)) => {
                Box::pin(parts::read(&self.blobs, upload.tenant, prefix, stored.parts, start, end.min(stored.size)))
            }
            None => {
                let blobs = self.blobs.clone();
                let (tenant, key) = (upload.tenant, key(upload.account, upload.id));
                Box::pin(futures_util::stream::once(async move {
                    let content = blobs.get(tenant, &key).await?;
                    let end = (end as usize).min(content.len());
                    Ok(content.slice((start as usize).min(end)..end))
                }))
            }
        }
    }

    /// Removes the rows of expired uploads (their objects are garbage already) and upload sessions; for the worker.
    pub async fn prune_uploads(&self) -> Result<u64> {
        let sessions = self.prune_upload_sessions().await?;
        Ok(sessions
            + sqlx::query!("DELETE FROM jmap_uploads WHERE expires_at < now()")
                .execute(&self.pool)
                .await?
                .rows_affected())
    }

    /// The ids of all emails of the account, newest first.
    pub async fn email_ids(&self, account: Uuid) -> Result<Vec<Uuid>> {
        Ok(sqlx::query_scalar!(
            "SELECT id FROM emails WHERE account_id = $1 ORDER BY received_at DESC, id DESC",
            account
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// The account's display name and addresses, its login name first.
    pub async fn account_addresses(&self, account: Uuid) -> Result<(String, Vec<String>)> {
        let display_name = sqlx::query_scalar!("SELECT display_name FROM accounts WHERE id = $1", account)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(MailError::NotFound("the account"))?;
        let addresses = sqlx::query_scalar!(
            "SELECT address FROM addresses WHERE account_id = $1 ORDER BY is_primary DESC, address",
            account,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok((display_name, addresses))
    }

    /// The addresses of groups whose members may send as the group (KPR 0002, 10.1) and that have `account` as a
    /// member: the group's name and an address of it.
    pub async fn group_sender_addresses(&self, account: Uuid) -> Result<Vec<(String, String)>> {
        let rows = sqlx::query!(
            "SELECT g.name, ad.address FROM group_members m
             JOIN groups g ON g.id = m.group_id JOIN addresses ad ON ad.group_id = g.id
             WHERE m.account_id = $1 AND g.members_send_as ORDER BY ad.address",
            account,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|row| (row.name, row.address)).collect())
    }

    /// Whether `account` may send from the addresses of `group`: it is a member, and the group lets its members.
    pub async fn may_send_as_group(&self, account: Uuid, group: Uuid) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
                              WHERE m.group_id = $1 AND m.account_id = $2 AND g.members_send_as) AS "may!""#,
            group,
            account,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// The tenant of the account's mail store.
    pub async fn account_tenant(&self, account: Uuid) -> Result<Uuid> {
        let mut tx = self.pool.begin().await?;
        let locked = self.open(&mut tx, account).await?;
        tx.commit().await?;
        Ok(locked.tenant)
    }
}
