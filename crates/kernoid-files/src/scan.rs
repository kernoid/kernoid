// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files already stored, scanned for malware by the worker (module `clamav`, `kernoid_store::scan`): contents of
//! tenants that switched the scanning module on, those never scanned first – stored before the module was on, or
//! while the scanner could not be asked –, then again every `Scanner::rescan_days` with the signatures of then. Each
//! content is claimed with `FOR UPDATE SKIP LOCKED`, so that several workers share the work. A content with malware is
//! not handed out ([`Files::readable`] refuses it) until a later scan finds it clean; nothing is removed.
//! Content larger than the scanner takes stays unscanned.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use futures_util::StreamExt;
use kernoid_store::{
    parts::Stored,
    scan::{Scanner, Verdict},
};
use uuid::Uuid;

use crate::{Files, Result, content::Content};

/// What one round did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanRound {
    /// Contents claimed.
    pub claimed: usize,
    /// Scanned and clean.
    pub clean: usize,
    /// Scanned and found with malware.
    pub infected: usize,
    /// Larger than the scanner takes.
    pub too_large: usize,
    /// Not scanned: the scanner or the storage could not be asked; the round stopped, they wait for the next.
    pub unscanned: usize,
}

impl Files {
    /// Scans up to `limit` stored contents that are due; none without a scanner.
    pub async fn scan_stored(&self, limit: i64) -> Result<ScanRound> {
        let Some(scanner) = self.blobs.scanner().cloned() else { return Ok(ScanRound::default()) };
        let rescan_days = i32::try_from(scanner.rescan_days()).unwrap_or(i32::MAX);
        let due = sqlx::query!(
            r#"WITH due AS (
                   SELECT c.id, c.scanned_at AS before FROM file_contents c
                   JOIN file_accounts f ON f.account_id = c.account_id
                   WHERE EXISTS (SELECT 1 FROM tenant_modules m WHERE m.tenant_id = f.tenant_id AND m.module = $1)
                     AND (c.scanned_at IS NULL
                          OR ($2 > 0 AND c.scanned_at < now() - make_interval(days => $2)))
                   ORDER BY c.scanned_at NULLS FIRST, c.created_at
                   LIMIT $3
                   FOR UPDATE OF c SKIP LOCKED)
               UPDATE file_contents c SET scanned_at = now()
               FROM due, file_accounts f
               WHERE c.id = due.id AND f.account_id = c.account_id
               RETURNING c.id, f.tenant_id, c.prefix, c.parts, c.size, c.sha256, due.before"#,
            scanner.module(),
            rescan_days,
            limit,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut round = ScanRound { claimed: due.len(), ..ScanRound::default() };
        let mut rows = due.into_iter();
        for row in rows.by_ref() {
            let size = row.size as u64;
            if size > scanner.max_size() {
                round.too_large += 1;
                continue;
            }
            let content = Content {
                tenant: row.tenant_id,
                prefix: row.prefix,
                stored: Stored {
                    parts: row.parts as u32,
                    size,
                    sha256: row.sha256.as_slice().try_into().unwrap_or([0; 32]),
                },
            };
            match self.scan_one(&scanner, &content).await {
                Some(Verdict::Clean) => {
                    sqlx::query!("UPDATE file_contents SET malware = NULL WHERE id = $1", row.id)
                        .execute(&self.pool)
                        .await?;
                    round.clean += 1;
                }
                Some(Verdict::Infected(name)) => {
                    tracing::warn!(content = %row.id, malware = %name, "a stored file contains malware");
                    sqlx::query!("UPDATE file_contents SET malware = $2 WHERE id = $1", row.id, name)
                        .execute(&self.pool)
                        .await?;
                    round.infected += 1;
                }
                None => {
                    self.unclaim(row.id, row.before).await?;
                    round.unscanned += 1;
                    break;
                }
            }
        }
        // What the round did not get to after the scanner failed waits for the next.
        for row in rows {
            self.unclaim(row.id, row.before).await?;
            round.unscanned += 1;
        }
        Ok(round)
    }

    async fn unclaim(&self, id: Uuid, before: Option<jiff_sqlx::Timestamp>) -> Result<()> {
        sqlx::query!("UPDATE file_contents SET scanned_at = $2 WHERE id = $1", id, before).execute(&self.pool).await?;
        Ok(())
    }

    /// The scanner's verdict on a content read whole; none when it or the storage could not be asked.
    async fn scan_one(&self, scanner: &Arc<dyn Scanner>, content: &Content) -> Option<Verdict> {
        let broken = Arc::new(AtomicBool::new(false));
        let flag = broken.clone();
        let chunks = self
            .read(content, 0, content.stored.size)
            .take_while(move |chunk| {
                let ok = chunk.is_ok();
                if !ok {
                    flag.store(true, Ordering::Relaxed);
                }
                futures_util::future::ready(ok)
            })
            .filter_map(|chunk| futures_util::future::ready(chunk.ok()))
            .boxed();
        let verdict = scanner.scan(chunks).await;
        if broken.load(Ordering::Relaxed) {
            tracing::warn!(prefix = %content.prefix, "a stored file could not be read for scanning");
            return None;
        }
        match verdict {
            Ok(verdict) => Some(verdict),
            Err(error) => {
                tracing::warn!(%error, "the malware scanner could not be asked about stored files");
                None
            }
        }
    }
}
