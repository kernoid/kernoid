// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exports (KPR 0020, 4.2): the archive is written while it is stored, in parts of 8 MiB (`kernoid_store::parts`), so
//! that a mailbox or a file store larger than memory can be handed over. Its parts are garbage from the start, due
//! when its link expires – nobody has to remember to remove it.

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::{Stream, stream};
use jiff::Timestamp;
use kernoid_privacy::{
    archive::{ExportWriter, Manifest},
    holder::{ArchiveWriter, BoxFuture, Subject},
};
use kernoid_store::{BlobError, parts};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{Privacy, PrivacyError, RequestView, Result, events, events::RequestEvent, refused};

/// The archive of an export, ready to be handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFile {
    pub request: Uuid,
    pub owner: Uuid,
    pub subject: String,
    pub size: u64,
    pub manifest: String,
    pub expires: Timestamp,
    object: String,
}

/// What the archive writes, until it goes on its way.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }
}

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The archive on its way into object storage.
struct Outgoing {
    archive: ExportWriter<Buffer>,
    buffer: Buffer,
    out: mpsc::Sender<Result<Bytes, String>>,
}

impl Outgoing {
    async fn send(&self) {
        let bytes = self.buffer.take();
        if !bytes.is_empty() {
            // Nobody takes it any more when storing failed: that error is the one told.
            let _ = self.out.send(Ok(Bytes::from(bytes))).await;
        }
    }
}

impl ArchiveWriter for Outgoing {
    fn entry(&mut self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.archive.entry(path, bytes)
    }

    fn entry_from(&mut self, path: &str, reader: &mut dyn io::Read) -> io::Result<()> {
        self.archive.entry_from(path, reader)
    }

    fn start(&mut self, path: &str) -> io::Result<()> {
        self.archive.start(path)
    }

    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.archive.push(bytes)
    }

    fn end(&mut self) -> io::Result<()> {
        self.archive.end()
    }

    fn ready(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(self.send())
    }
}

impl Privacy {
    /// Writes the archive of an export into object storage; the event names it and the hash of its manifest.
    pub(super) async fn export(
        &self,
        instance: Uuid,
        request: &RequestView,
        subject: &Subject,
        now: Timestamp,
    ) -> Result<()> {
        let blobs = self.blobs.as_ref().ok_or(PrivacyError::NoObjectStorage)?;
        let object = format!("privacy/exports/{}", request.id);
        let expires = self.periods(instance, request.owner).await?.link_expires(now);
        let (out, taken) = mpsc::channel(2);
        let content = stream::unfold(taken, async |mut taken: mpsc::Receiver<_>| {
            taken.recv().await.map(|piece: Result<Bytes, String>| (piece, taken))
        });
        let store = parts::put_unscanned(blobs, self.pool(), request.owner, &object, content, expires);
        let (manifest, stored) = tokio::join!(self.write_archive(subject, now, out), store);
        let (manifest, stored) = (manifest?, stored?);
        let event = RequestEvent::Exported {
            object,
            manifest: kernoid_privacy::erasable::hash_hex(&manifest.to_canonical()),
            expires,
            size: stored.size,
        };
        self.events()
            .execute_with::<events::Request, String>(
                instance,
                request.owner,
                &request.id.to_string(),
                "system",
                |_| Ok(vec![event.clone()]),
                events::project_requests,
            )
            .await?;
        Ok(())
    }

    async fn write_archive(
        &self,
        subject: &Subject,
        now: Timestamp,
        out: mpsc::Sender<Result<Bytes, String>>,
    ) -> Result<Manifest> {
        let buffer = Buffer::default();
        let archive = ExportWriter::new(buffer.clone(), subject.to_string(), now);
        let mut archive = Outgoing { archive, buffer, out };
        for holder in &self.holders {
            archive.archive.begin(holder.name(), holder.inventory());
            if let Err(error) = holder.export(subject, &mut archive).await {
                tracing::warn!(holder = holder.name(), %error, "an export lacks a holder's entries");
                archive.archive.failed(error.to_string());
            }
            archive.send().await;
        }
        let Outgoing { archive, buffer, out } = archive;
        match archive.finish() {
            Ok((_, manifest)) => {
                let _ = out.send(Ok(Bytes::from(buffer.take()))).await;
                Ok(manifest)
            }
            Err(error) => {
                // The parts stored so far are not an archive.
                let _ = out.send(Err(error.to_string())).await;
                Err(refused(format!("writing the archive: {error}")))
            }
        }
    }

    /// The archive of a finished export, while its link has not expired. The caller checks that whoever asks is the
    /// subject after a fresh login, or may manage privacy.
    pub async fn export_file(&self, id: Uuid, now: Timestamp) -> Result<ExportFile> {
        let row = sqlx::query!(
            "SELECT owner, subject, export_object, export_expires_at, export_size, export_manifest
             FROM privacy_requests WHERE id = $1 AND kind = 'export' AND state = 'done'",
            id
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(PrivacyError::NotFound)?;
        let (Some(object), Some(expires), Some(size), Some(manifest)) =
            (row.export_object, row.export_expires_at, row.export_size, row.export_manifest)
        else {
            return Err(PrivacyError::NotFound);
        };
        let expires = expires.to_jiff();
        if expires <= now {
            return Err(refused("the link has expired"));
        }
        Ok(ExportFile {
            request: id,
            owner: row.owner,
            subject: row.subject,
            size: size as u64,
            manifest,
            expires,
            object,
        })
    }

    /// The archive's bytes, part by part.
    pub fn read_export(
        &self,
        file: &ExportFile,
    ) -> Result<impl Stream<Item = Result<Bytes, BlobError>> + Send + use<>> {
        let blobs = self.blobs.as_ref().ok_or(PrivacyError::NoObjectStorage)?;
        let parts = file.size.div_ceil(parts::PART_SIZE as u64) as u32;
        Ok(parts::read(blobs, file.owner, &file.object, parts, 0, file.size))
    }

    /// The archive whole – for one known to be small.
    pub async fn export_archive(&self, id: Uuid, now: Timestamp) -> Result<Bytes> {
        let file = self.export_file(id, now).await?;
        let blobs = self.blobs.as_ref().ok_or(PrivacyError::NoObjectStorage)?;
        let parts = file.size.div_ceil(parts::PART_SIZE as u64) as u32;
        Ok(parts::read_all(blobs, file.owner, &file.object, parts, file.size).await?)
    }

    /// The archives of `subject` are garbage at once, and their links lead nowhere.
    pub(super) async fn forget_exports(&self, instance: Uuid, tenant: Uuid, subject: &str) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        let exports = sqlx::query!(
            "UPDATE privacy_requests SET export_expires_at = least(export_expires_at, now())
             WHERE instance_id = $1 AND owner = $2 AND subject = $3 AND export_object IS NOT NULL
             RETURNING export_object, export_size",
            instance,
            tenant,
            subject,
        )
        .fetch_all(&mut *tx)
        .await?;
        for export in exports {
            let (Some(object), Some(size)) = (export.export_object, export.export_size) else { continue };
            let parts = (size as u64).div_ceil(parts::PART_SIZE as u64) as u32;
            parts::mark_now(&mut tx, tenant, &object, parts).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
