// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files already stored, scanned for malware by the worker (module `clamav`, `kernoid_store::scan`): contents of
//! tenants that switched the scanning module on, those never scanned first – stored before the module was on, or
//! while the scanner could not be asked –, then again every `Scanner::rescan_days` with the signatures of then. Each
//! content is claimed with `FOR UPDATE SKIP LOCKED`, so that several workers share the work. A content with malware is
//! not handed out ([`Files::readable`] refuses it) until a later scan finds it clean; nothing is removed.
//! Content larger than the scanner takes stays unscanned. Content that cannot be read is noted with the reason
//! (`scan_error`) and tried again after an hour; it holds up nothing behind it.

use std::sync::{Arc, Mutex, PoisonError};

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
    /// Could not be read; noted, and tried again after an hour.
    pub unreadable: usize,
    /// Not scanned: the scanner could not be asked, or nothing could be read; the round stopped, they wait for the next.
    pub unscanned: usize,
}

/// After so many contents in a row that could not be read, it is the storage: the round stops.
const UNREADABLE_IN_A_ROW: usize = 5;

/// Why a content has no verdict.
enum Unscanned {
    /// The scanner could not be asked.
    Scanner,
    /// The content could not be read.
    Content(String),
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
                          OR (c.scan_error IS NOT NULL AND c.scanned_at < now() - interval '1 hour')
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
        let mut in_a_row = 0;
        for row in rows.by_ref() {
            if in_a_row == UNREADABLE_IN_A_ROW {
                self.unclaim(row.id, row.before).await?;
                round.unscanned += 1;
                break;
            }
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
                Ok(Verdict::Clean) => {
                    in_a_row = 0;
                    sqlx::query!("UPDATE file_contents SET malware = NULL, scan_error = NULL WHERE id = $1", row.id)
                        .execute(&self.pool)
                        .await?;
                    round.clean += 1;
                }
                Ok(Verdict::Infected(name)) => {
                    in_a_row = 0;
                    tracing::warn!(content = %row.id, malware = %name, "a stored file contains malware");
                    sqlx::query!(
                        "UPDATE file_contents SET malware = $2, scan_error = NULL WHERE id = $1",
                        row.id,
                        name
                    )
                    .execute(&self.pool)
                    .await?;
                    round.infected += 1;
                }
                Err(Unscanned::Content(error)) => {
                    in_a_row += 1;
                    tracing::warn!(content = %row.id, %error, "a stored file could not be read for scanning");
                    sqlx::query!("UPDATE file_contents SET scan_error = $2 WHERE id = $1", row.id, error)
                        .execute(&self.pool)
                        .await?;
                    round.unreadable += 1;
                }
                Err(Unscanned::Scanner) => {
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

    /// The scanner's verdict on a content read whole.
    async fn scan_one(&self, scanner: &Arc<dyn Scanner>, content: &Content) -> std::result::Result<Verdict, Unscanned> {
        let broken = Arc::new(Mutex::new(None));
        let flag = broken.clone();
        let chunks = self
            .read(content, 0, content.stored.size)
            .take_while(move |chunk| {
                if let Err(error) = chunk {
                    *flag.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.to_string());
                }
                futures_util::future::ready(chunk.is_ok())
            })
            .filter_map(|chunk| futures_util::future::ready(chunk.ok()))
            .boxed();
        let verdict = scanner.scan(chunks).await;
        if let Some(error) = broken.lock().unwrap_or_else(PoisonError::into_inner).take() {
            return Err(Unscanned::Content(error));
        }
        verdict.map_err(|error| {
            tracing::warn!(%error, "the malware scanner could not be asked about stored files");
            Unscanned::Scanner
        })
    }
}
