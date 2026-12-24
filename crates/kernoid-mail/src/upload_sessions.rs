// SPDX-License-Identifier: AGPL-3.0-or-later
//! Upload sessions (KPR 0005, 5.1): one large upload in parts that belong together. Its room is taken from the start, its
//! parts lie where those of the finished upload do, and finishing reads them once instead of storing them again.
//!
//! What a part's object is written with never changes: the SHA-256 of a part is recorded before it is written, and other
//! content for the same number refused. So a request that arrives late, or twice, writes what is there already, and what
//! was checked at the end is what a file takes over. Parts are named as garbage only while the session is open, under a
//! lock on its row; once it is finished, nothing names them any more but the upload.

use std::time::Duration;

use bytes::Bytes;
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_store::{garbage, parts, scan::Refused};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Mail, MailError, UPLOAD_LIFETIME,
    uploads::{key, make_room, upload_room},
};

/// How long a session is kept after its last activity.
pub const SESSION_LIFETIME: SignedDuration = SignedDuration::from_hours(24);
/// The open sessions one person may have in an account.
pub const MAX_UPLOAD_SESSIONS: usize = 32;
/// After this long without activity a session goes for a new one that needs its room.
const IDLE: SignedDuration = SignedDuration::from_hours(1);
/// How long storing one part may take: less than [`garbage::PENDING`], after which the parts of a session that is gone are
/// collected.
const STORING: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("no such upload session")]
    NotFound,
    #[error("larger than {limit} bytes, the largest upload")]
    TooLarge { limit: u64 },
    #[error("the uploads under way leave no room for it")]
    NoRoom,
    #[error("at most {MAX_UPLOAD_SESSIONS} upload sessions at once")]
    TooMany,
    #[error("the session has no part {0}")]
    NoPart(u32),
    #[error("the part has {expected} bytes, not {found}")]
    WrongSize { expected: u64, found: u64 },
    #[error("another content was sent for this part")]
    OtherContent,
    #[error("{missing} parts are missing")]
    Incomplete { missing: u32 },
    #[error("storing the part took too long")]
    TooSlow,
    #[error(transparent)]
    Refused(Refused),
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<sqlx::Error> for SessionError {
    fn from(error: sqlx::Error) -> Self {
        Self::Mail(error.into())
    }
}

/// An upload under way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadSession {
    pub id: Uuid,
    pub content_type: String,
    /// The bytes of the whole.
    pub size: u64,
    /// The numbers of the parts that are stored, ascending.
    pub received: Vec<u32>,
    pub expires: Timestamp,
}

/// Lets a session go; its parts are garbage once no request can be writing one of them any more.
async fn drop_parts(tx: &mut PgConnection, tenant: Uuid, account: Uuid, id: Uuid) -> Result<(), sqlx::Error> {
    let due = Timestamp::now() + garbage::PENDING;
    garbage::reschedule(tx, tenant, &format!("{}/", key(account, id)), due).await
}

/// Lets all sessions of a person and in their account go, when they are erased. What is stored of them is garbage at once;
/// only a part that may be on its way still has to wait.
pub(crate) async fn forget(tx: &mut PgConnection, account: Uuid) -> Result<(), sqlx::Error> {
    let on_the_way = sqlx::query!(
        "SELECT s.tenant_id, s.account_id, s.id, p.number FROM upload_sessions s
         JOIN upload_session_parts p ON p.session_id = s.id AND NOT p.stored
         WHERE s.account_id = $1 OR s.uploader_id = $1 FOR UPDATE OF s",
        account,
    )
    .fetch_all(&mut *tx)
    .await?;
    let gone = sqlx::query!(
        "DELETE FROM upload_sessions WHERE account_id = $1 OR uploader_id = $1 RETURNING id, account_id, tenant_id",
        account,
    )
    .fetch_all(&mut *tx)
    .await?;
    for session in gone {
        let prefix = format!("{}/", key(session.account_id, session.id));
        garbage::sooner(tx, session.tenant_id, &prefix).await?;
    }
    for part in on_the_way {
        sqlx::query!(
            "UPDATE blob_garbage SET due_at = $3 WHERE tenant_id = $1 AND key = $2",
            part.tenant_id,
            parts::part_key(&key(part.account_id, part.id), part.number as u32),
            (Timestamp::now() + garbage::PENDING).to_sqlx(),
        )
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

impl Mail {
    /// Opens a session for `size` bytes that `uploader` will upload to `account`, where the largest upload has `max_size`.
    /// Uploads of theirs, and sessions of theirs without activity, make room for it.
    pub async fn open_upload_session(
        &self,
        account: Uuid,
        uploader: Uuid,
        content_type: &str,
        size: u64,
        max_size: u64,
    ) -> Result<UploadSession, SessionError> {
        if size > max_size {
            return Err(SessionError::TooLarge { limit: max_size });
        }
        let room = upload_room(max_size);
        let mut tx = self.pool.begin().await?;
        // One after another, so that two do not take the same room.
        sqlx::query!(
            r#"SELECT 1 AS "locked!" FROM pg_advisory_xact_lock(hashtextextended($1, 0))"#,
            format!("kernoid.upload_sessions.{account}.{uploader}"),
        )
        .fetch_one(&mut *tx)
        .await?;
        let tenant = sqlx::query_scalar!("SELECT tenant_id FROM accounts WHERE id = $1", account)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(MailError::NotFound("the account"))?;
        let mut open = sqlx::query!(
            "SELECT id, size, expires_at < now() + make_interval(secs => $3) AS \"idle!\" FROM upload_sessions
             WHERE account_id = $1 AND uploader_id = $2 ORDER BY expires_at DESC, id DESC",
            account,
            uploader,
            (SESSION_LIFETIME - IDLE).as_secs() as f64,
        )
        .fetch_all(&mut *tx)
        .await?;
        // The largest upload always fits beside them.
        let most = room / 4 * 3;
        let full = |open: &[_], taken: u64| open.len() >= MAX_UPLOAD_SESSIONS || size > most.saturating_sub(taken);
        let mut taken: u64 = open.iter().map(|session| session.size as u64).sum();
        while full(&open, taken) {
            match open.pop() {
                Some(oldest) if oldest.idle => {
                    taken -= oldest.size as u64;
                    sqlx::query!("DELETE FROM upload_sessions WHERE id = $1", oldest.id).execute(&mut *tx).await?;
                    drop_parts(&mut tx, tenant, account, oldest.id).await?;
                }
                Some(_) if open.len() + 1 >= MAX_UPLOAD_SESSIONS => return Err(SessionError::TooMany),
                _ => return Err(SessionError::NoRoom),
            }
        }
        let id = Uuid::now_v7();
        let expires = Timestamp::now() + SESSION_LIFETIME;
        sqlx::query!(
            "INSERT INTO upload_sessions (id, account_id, uploader_id, tenant_id, content_type, size, expires_at, garbage_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            id,
            account,
            uploader,
            tenant,
            content_type,
            size as i64,
            expires.to_sqlx(),
            (expires + SESSION_LIFETIME).to_sqlx(),
        )
        .execute(&mut *tx)
        .await?;
        make_room(&mut tx, tenant, account, uploader, room, id).await?;
        tx.commit().await?;
        Ok(UploadSession { id, content_type: content_type.to_owned(), size, received: Vec::new(), expires })
    }

    /// The open sessions of `uploader` in the account, the newest first.
    pub async fn upload_sessions(&self, account: Uuid, uploader: Uuid) -> Result<Vec<UploadSession>, SessionError> {
        let rows = sqlx::query!(
            r#"SELECT id, content_type, size, expires_at,
                      ARRAY(SELECT number FROM upload_session_parts WHERE session_id = s.id AND stored ORDER BY number)
                          AS "received!"
               FROM upload_sessions s WHERE account_id = $1 AND uploader_id = $2 AND expires_at > now()
               ORDER BY id DESC"#,
            account,
            uploader,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| UploadSession {
                id: row.id,
                content_type: row.content_type,
                size: row.size as u64,
                received: row.received.into_iter().map(|number| number as u32).collect(),
                expires: row.expires_at.to_jiff(),
            })
            .collect())
    }

    /// How many bytes part `number` of a session has – asked before they are read.
    pub async fn upload_session_part(
        &self,
        account: Uuid,
        uploader: Uuid,
        id: Uuid,
        number: u32,
    ) -> Result<u64, SessionError> {
        let size = sqlx::query_scalar!(
            "SELECT size FROM upload_sessions
             WHERE id = $1 AND account_id = $2 AND uploader_id = $3 AND expires_at > now()",
            id,
            account,
            uploader,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or(SessionError::NotFound)?;
        parts::part_size(size as u64, number).ok_or(SessionError::NoPart(number))
    }

    /// Stores part `number` of a session. One that is stored is not written again.
    pub async fn put_upload_session_part(
        &self,
        account: Uuid,
        uploader: Uuid,
        id: Uuid,
        number: u32,
        content: Bytes,
    ) -> Result<(), SessionError> {
        let expected = self.upload_session_part(account, uploader, id, number).await?;
        if content.len() as u64 != expected {
            return Err(SessionError::WrongSize { expected, found: content.len() as u64 });
        }
        let sha256 = Sha256::digest(&content);
        let object = parts::part_key(&key(account, id), number);
        let mut tx = self.pool.begin().await?;
        let session = touch(&mut tx, account, uploader, id).await?;
        sqlx::query!(
            "INSERT INTO upload_session_parts (session_id, number, sha256) VALUES ($1, $2, $3)
             ON CONFLICT (session_id, number) DO NOTHING",
            id,
            number as i32,
            &sha256[..],
        )
        .execute(&mut *tx)
        .await?;
        let part = sqlx::query!(
            "SELECT sha256, stored FROM upload_session_parts WHERE session_id = $1 AND number = $2",
            id,
            number as i32,
        )
        .fetch_one(&mut *tx)
        .await?;
        if part.sha256 != sha256[..] {
            return Err(SessionError::OtherContent);
        }
        if !part.stored {
            garbage::mark(&mut tx, session.tenant, &object, session.garbage_at).await?;
        }
        tx.commit().await?;
        if part.stored {
            return Ok(());
        }
        match tokio::time::timeout(STORING, self.blobs.put(session.tenant, &object, content)).await {
            Ok(stored) => stored.map_err(MailError::from)?,
            Err(_) => return Err(SessionError::TooSlow),
        }
        let stored = sqlx::query!(
            "UPDATE upload_session_parts SET stored = true WHERE session_id = $1 AND number = $2",
            id,
            number as i32,
        )
        .execute(&self.pool)
        .await?;
        // Gone meanwhile: the part is garbage with the others.
        if stored.rows_affected() == 0 { Err(SessionError::NotFound) } else { Ok(()) }
    }

    /// Makes an upload of a session that has all its parts; the upload's id – the session's – with its type and size. A
    /// session that is finished answers the same again. Malware ends the session.
    pub async fn finish_upload_session(
        &self,
        account: Uuid,
        uploader: Uuid,
        id: Uuid,
        max_size: u64,
    ) -> Result<(Uuid, String, u64), SessionError> {
        let finished = async || match self.upload_info(account, uploader, id).await {
            Ok(upload) => Ok((id, upload.content_type, upload.stored.size)),
            Err(MailError::NotFound(_)) => Err(SessionError::NotFound),
            Err(error) => Err(error.into()),
        };
        let mut tx = self.pool.begin().await?;
        let session = match touch(&mut tx, account, uploader, id).await {
            Err(SessionError::NotFound) => {
                drop(tx);
                return finished().await;
            }
            session => session?,
        };
        let stored =
            sqlx::query_scalar!("SELECT count(*) FROM upload_session_parts WHERE session_id = $1 AND stored", id)
                .fetch_one(&mut *tx)
                .await?
                .unwrap_or_default();
        tx.commit().await?;
        let missing = parts::count(session.size).saturating_sub(stored as u32);
        if missing > 0 {
            return Err(SessionError::Incomplete { missing });
        }
        let stored = match parts::check(&self.blobs, &self.pool, session.tenant, &key(account, id), session.size).await
        {
            Ok(stored) => stored,
            Err(parts::PartsError::Refused(refused)) => {
                if matches!(refused, Refused::Infected(_)) {
                    self.close_upload_session(account, uploader, id).await?;
                }
                return Err(SessionError::Refused(refused));
            }
            Err(error) => return Err(MailError::from(error).into()),
        };
        let mut tx = self.pool.begin().await?;
        let gone = sqlx::query!("DELETE FROM upload_sessions WHERE id = $1", id).execute(&mut *tx).await?;
        if gone.rows_affected() == 0 {
            // Finished by another request while this one read, or gone.
            drop(tx);
            return finished().await;
        }
        let expires = Timestamp::now() + UPLOAD_LIFETIME;
        garbage::reschedule(&mut tx, session.tenant, &format!("{}/", key(account, id)), expires).await?;
        sqlx::query!(
            "INSERT INTO jmap_uploads (id, account_id, tenant_id, content_type, size, expires_at, parts, sha256, uploader_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            id,
            account,
            session.tenant,
            session.content_type,
            stored.size as i64,
            expires.to_sqlx(),
            stored.parts as i32,
            &stored.sha256[..],
            uploader,
        )
        .execute(&mut *tx)
        .await?;
        make_room(&mut tx, session.tenant, account, uploader, upload_room(max_size), id).await?;
        tx.commit().await?;
        Ok((id, session.content_type, stored.size))
    }

    /// Ends a session; whether there was one.
    pub async fn close_upload_session(&self, account: Uuid, uploader: Uuid, id: Uuid) -> Result<bool, SessionError> {
        let mut tx = self.pool.begin().await?;
        let tenant = sqlx::query_scalar!(
            "DELETE FROM upload_sessions WHERE id = $1 AND account_id = $2 AND uploader_id = $3 RETURNING tenant_id",
            id,
            account,
            uploader,
        )
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(tenant) = tenant {
            drop_parts(&mut tx, tenant, account, id).await?;
        }
        tx.commit().await?;
        Ok(tenant.is_some())
    }

    /// Removes expired sessions; for the worker.
    pub(crate) async fn prune_upload_sessions(&self) -> Result<u64, MailError> {
        let mut tx = self.pool.begin().await?;
        let gone =
            sqlx::query!("DELETE FROM upload_sessions WHERE expires_at < now() RETURNING id, account_id, tenant_id")
                .fetch_all(&mut *tx)
                .await?;
        for session in &gone {
            drop_parts(&mut tx, session.tenant_id, session.account_id, session.id).await?;
        }
        tx.commit().await?;
        Ok(gone.len() as u64)
    }
}

struct Touched {
    tenant: Uuid,
    content_type: String,
    size: u64,
    garbage_at: Timestamp,
}

/// Locks an open session until the transaction ends and puts its deadline off; and that of its parts, where they would be
/// garbage before it.
async fn touch(tx: &mut PgConnection, account: Uuid, uploader: Uuid, id: Uuid) -> Result<Touched, SessionError> {
    let now = Timestamp::now();
    let expires = now + SESSION_LIFETIME;
    let session = sqlx::query!(
        "UPDATE upload_sessions SET expires_at = $4
         WHERE id = $1 AND account_id = $2 AND uploader_id = $3 AND expires_at > now()
         RETURNING tenant_id, content_type, size, garbage_at",
        id,
        account,
        uploader,
        expires.to_sqlx(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(SessionError::NotFound)?;
    let mut garbage_at = session.garbage_at.to_jiff();
    if garbage_at < expires + garbage::PENDING {
        garbage_at = expires + SESSION_LIFETIME;
        garbage::reschedule(tx, session.tenant_id, &format!("{}/", key(account, id)), garbage_at).await?;
        sqlx::query!("UPDATE upload_sessions SET garbage_at = $2 WHERE id = $1", id, garbage_at.to_sqlx())
            .execute(&mut *tx)
            .await?;
    }
    Ok(Touched { tenant: session.tenant_id, content_type: session.content_type, size: session.size as u64, garbage_at })
}
