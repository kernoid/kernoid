// SPDX-License-Identifier: AGPL-3.0-or-later
//! Content of any size in object storage (KPR 0005, 5): a stream is stored in parts of [`PART_SIZE`] below a prefix
//! – `<prefix>/0`, `<prefix>/1`, … – each sealed on its own like every object (bound to its own path, so parts cannot
//! be swapped). The number of parts, the size and a SHA-256 of the whole are kept by the caller in PostgreSQL; a part
//! missing or cut off fails to open. Only one part is in memory at a time.
//!
//! Each part is marked as garbage before it is written (`garbage`): the transaction that gives the content a home
//! takes the marks back with [`keep`].

use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{BlobError, BlobStore, garbage, scan};

/// Size of every part but the last.
pub const PART_SIZE: usize = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PartsError {
    #[error("the content is larger than {limit} bytes")]
    TooLarge { limit: u64 },
    /// Reading what was to be stored failed (the client went away).
    #[error("the content could not be read: {0}")]
    Source(String),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The malware scanner refused it (`crate::scan`); what was stored of it is garbage at once.
    #[error(transparent)]
    Refused(#[from] scan::Refused),
}

/// What was stored: the number of parts, the size and the SHA-256 of the whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    pub parts: u32,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// The key of part `n` below `prefix`.
pub fn part_key(prefix: &str, n: u32) -> String {
    format!("{prefix}/{n}")
}

/// Stores `content` in parts below `prefix`, refusing more than `limit` bytes; every part is garbage at `due` unless
/// [`keep`] takes it back. However long the content takes to arrive, at its end at least half of the time until `due` is
/// left to take it back: `due` moves on while it is stored.
pub async fn put<S, E>(
    blobs: &BlobStore,
    pool: &PgPool,
    tenant: Uuid,
    prefix: &str,
    content: S,
    limit: u64,
    due: Timestamp,
) -> Result<Stored, PartsError>
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
{
    let scan = scan::for_tenants(blobs, pool, &[tenant]).await?.map(|scanner| scan::Scan::start(&scanner));
    store(blobs, pool, tenant, prefix, content, limit, due, scan).await
}

/// Like [`put`], without looking for malware – for what kernoid itself writes out of content it stored before, such as
/// the archive of an export, which must not fail for one infected file.
pub async fn put_unscanned<S, E>(
    blobs: &BlobStore,
    pool: &PgPool,
    tenant: Uuid,
    prefix: &str,
    content: S,
    due: Timestamp,
) -> Result<Stored, PartsError>
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
{
    store(blobs, pool, tenant, prefix, content, u64::MAX, due, None).await
}

/// Stores the parts; what was stored of content that fails is garbage at once.
#[allow(clippy::too_many_arguments, reason = "what `put` takes, and the scan")]
async fn store<S, E>(
    blobs: &BlobStore,
    pool: &PgPool,
    tenant: Uuid,
    prefix: &str,
    content: S,
    limit: u64,
    due: Timestamp,
    scan: Option<scan::Scan>,
) -> Result<Stored, PartsError>
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
{
    // Boxed, so that the futures of all who store stay small.
    let stored = Box::pin(store_parts(blobs, pool, tenant, prefix, content, limit, due, scan)).await;
    // Without the database the parts wait until `due`.
    if stored.is_err()
        && let Ok(mut connection) = pool.acquire().await
    {
        let _ = garbage::sooner(&mut connection, tenant, &format!("{prefix}/")).await;
    }
    stored
}

#[allow(clippy::too_many_arguments, reason = "what `put` takes, and the scan")]
async fn store_parts<S, E>(
    blobs: &BlobStore,
    pool: &PgPool,
    tenant: Uuid,
    prefix: &str,
    content: S,
    limit: u64,
    due: Timestamp,
    mut scan: Option<scan::Scan>,
) -> Result<Stored, PartsError>
where
    S: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
{
    let mut content = std::pin::pin!(content);
    let mut buffer = BytesMut::new();
    let mut hash = Sha256::new();
    let mut size: u64 = 0;
    let mut parts: u32 = 0;
    let wait = due.duration_since(Timestamp::now());
    let mut due = due;
    let store = async |part: Bytes, parts: &mut u32, due: Timestamp| -> Result<(), PartsError> {
        let key = part_key(prefix, *parts);
        let mut connection = pool.acquire().await?;
        garbage::mark(&mut connection, tenant, &key, due).await?;
        drop(connection);
        blobs.put(tenant, &key, part).await?;
        *parts += 1;
        Ok(())
    };
    while let Some(chunk) = content.next().await {
        let chunk = chunk.map_err(|error| PartsError::Source(error.to_string()))?;
        let now = Timestamp::now();
        if due.duration_since(now) < wait / 2 {
            due = now + wait;
            garbage::later(&mut *pool.acquire().await?, tenant, &format!("{prefix}/"), due).await?;
        }
        size += chunk.len() as u64;
        if size > limit {
            return Err(PartsError::TooLarge { limit });
        }
        hash.update(&chunk);
        if let Some(scan) = &mut scan {
            scan.feed(&chunk).await;
        }
        buffer.extend_from_slice(&chunk);
        while buffer.len() >= PART_SIZE {
            let part = buffer.split_to(PART_SIZE).freeze();
            store(part, &mut parts, due).await?;
        }
    }
    if !buffer.is_empty() {
        store(buffer.freeze(), &mut parts, due).await?;
    }
    if let Some(scan) = scan
        && let Err(refused) = scan.finish().await
    {
        return Err(refused.into());
    }
    Ok(Stored { parts, size, sha256: hash.finalize().into() })
}

/// How many bytes part `n` of `size` bytes has; `None` beyond the last.
pub fn part_size(size: u64, n: u32) -> Option<u64> {
    let start = u64::from(n) * PART_SIZE as u64;
    (start < size).then(|| (size - start).min(PART_SIZE as u64))
}

/// The number of parts `size` bytes have.
pub fn count(size: u64) -> u32 {
    u32::try_from(size.div_ceil(PART_SIZE as u64)).unwrap_or(u32::MAX)
}

/// Reads content that was stored part by part (an upload session, KPR 0005, 5.1) as [`put`] sees it when it stores a whole:
/// that each part is there with its bytes, the SHA-256 of all, and the malware scanner's word where the tenant asks for it.
pub async fn check(
    blobs: &BlobStore,
    pool: &PgPool,
    tenant: Uuid,
    prefix: &str,
    size: u64,
) -> Result<Stored, PartsError> {
    let mut scan = scan::for_tenants(blobs, pool, &[tenant]).await?.map(|scanner| scan::Scan::start(&scanner));
    let parts = count(size);
    let mut hash = Sha256::new();
    for n in 0..parts {
        let part = blobs.get(tenant, &part_key(prefix, n)).await?;
        if Some(part.len() as u64) != part_size(size, n) {
            return Err(BlobError::NotFound.into());
        }
        hash.update(&part);
        if let Some(scan) = &mut scan {
            scan.feed(&part).await;
        }
    }
    if let Some(scan) = scan {
        scan.finish().await?;
    }
    Ok(Stored { parts, size, sha256: hash.finalize().into() })
}

/// Stores content that is in memory already.
pub async fn put_bytes(
    blobs: &BlobStore,
    pool: &PgPool,
    tenant: Uuid,
    prefix: &str,
    content: Bytes,
    limit: u64,
    due: Timestamp,
) -> Result<Stored, PartsError> {
    put(blobs, pool, tenant, prefix, stream::iter([Ok::<_, std::convert::Infallible>(content)]), limit, due).await
}

/// Takes the parts back from the garbage, in the transaction that now needs them; `false` if it is too late for any.
pub async fn keep(connection: &mut PgConnection, tenant: Uuid, prefix: &str, parts: u32) -> Result<bool, sqlx::Error> {
    for n in 0..parts {
        if !garbage::keep(connection, tenant, &part_key(prefix, n)).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Marks the parts as garbage now, by the database's clock (`garbage::mark_now`).
pub async fn mark_now(
    connection: &mut PgConnection,
    tenant: Uuid,
    prefix: &str,
    parts: u32,
) -> Result<(), sqlx::Error> {
    for n in 0..parts {
        garbage::mark_now(connection, tenant, &part_key(prefix, n)).await?;
    }
    Ok(())
}

/// Marks the parts as garbage at `due`, in the transaction that removes what needed them.
pub async fn mark(
    connection: &mut PgConnection,
    tenant: Uuid,
    prefix: &str,
    parts: u32,
    due: Timestamp,
) -> Result<(), sqlx::Error> {
    for n in 0..parts {
        garbage::mark(connection, tenant, &part_key(prefix, n), due).await?;
    }
    Ok(())
}

/// The content from byte `start` to `end` (exclusive), part by part.
pub fn read(
    blobs: &BlobStore,
    tenant: Uuid,
    prefix: &str,
    parts: u32,
    start: u64,
    end: u64,
) -> impl Stream<Item = Result<Bytes, BlobError>> + Send + use<> {
    let blobs = blobs.clone();
    let prefix = prefix.to_owned();
    let part_size = PART_SIZE as u64;
    let first = (start / part_size) as u32;
    let last = if end == 0 { 0 } else { ((end - 1) / part_size) as u32 + 1 };
    stream::iter(first..last.min(parts)).then(move |n| {
        let blobs = blobs.clone();
        let key = part_key(&prefix, n);
        async move {
            let part = blobs.get(tenant, &key).await?;
            let offset = u64::from(n) * part_size;
            let from = start.saturating_sub(offset).min(part.len() as u64) as usize;
            let to = end.saturating_sub(offset).min(part.len() as u64) as usize;
            Ok(part.slice(from..to.max(from)))
        }
    })
}

/// The whole content in memory – for content known to be small.
pub async fn read_all(
    blobs: &BlobStore,
    tenant: Uuid,
    prefix: &str,
    parts: u32,
    size: u64,
) -> Result<Bytes, BlobError> {
    let mut out = BytesMut::with_capacity(size as usize);
    let mut content = std::pin::pin!(read(blobs, tenant, prefix, parts, 0, size));
    while let Some(part) = content.next().await {
        out.extend_from_slice(&part?);
    }
    if out.len() as u64 != size {
        return Err(BlobError::NotFound);
    }
    Ok(out.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_keys_count_from_zero() {
        assert_eq!(part_key("upload/a/b", 0), "upload/a/b/0");
        assert_eq!(part_key("upload/a/b", 12), "upload/a/b/12");
    }

    #[test]
    fn the_last_part_has_the_rest() {
        let whole = PART_SIZE as u64;
        assert_eq!((count(0), part_size(0, 0)), (0, None));
        assert_eq!((count(1), part_size(1, 0), part_size(1, 1)), (1, Some(1), None));
        assert_eq!((count(whole), part_size(whole, 0), part_size(whole, 1)), (1, Some(whole), None));
        assert_eq!((count(whole + 1), part_size(whole + 1, 0), part_size(whole + 1, 1)), (2, Some(whole), Some(1)));
        assert_eq!(part_size(u64::MAX, u32::MAX), Some(whole));
    }
}
