// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exports (KPR 0020, 4.2): the archive is written while it is stored, in parts of 8 MiB (`kernoid_store::parts`), so
//! that a mailbox or a file store larger than memory can be handed over. In kernoid its parts are garbage from the start,
//! due when its link expires; a program without kernoid has [`Privacy::run_due`] remove them then.

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt, stream};
use jiff::Timestamp;
use kernoid_db::{
    Changes,
    op::{at_most, is, present},
};
use kernoid_privacy::{
    archive::{ExportWriter, Manifest},
    holder::{ArchiveWriter, BoxFuture, Subject},
};
use kernoid_store::parts;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{
    Privacy, PrivacyError, RequestView, Result, events,
    events::RequestEvent,
    log::Log,
    objects::Outside,
    refused,
    tables::{of_owner, requests},
};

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
        if matches!(self.outside, Outside::Nothing) {
            return Err(PrivacyError::NoObjectStorage);
        }
        let object = format!("privacy/exports/{}", request.id);
        let expires = self.periods(instance, request.owner).await?.link_expires(now);
        let (out, taken) = mpsc::channel(2);
        let content = stream::unfold(taken, async |mut taken: mpsc::Receiver<_>| {
            taken.recv().await.map(|piece: Result<Bytes, String>| (piece, taken))
        });
        let store = async {
            match (&self.outside, &self.log) {
                (Outside::Kernoid(blobs), Log::Kernoid(events)) => {
                    let owner = request.owner;
                    let stored = parts::put_unscanned(blobs, events.pool(), owner, &object, content, expires).await?;
                    Ok(stored.size)
                }
                (Outside::Alone(sealed), _) => sealed.put_parts(&object, content).await,
                _ => Err(PrivacyError::NoObjectStorage),
            }
        };
        let (manifest, size) = tokio::join!(self.write_archive(subject, now, out), store);
        let (manifest, size) = (manifest?, size?);
        let event = RequestEvent::Exported {
            object,
            manifest: kernoid_privacy::erasable::hash_hex(&manifest.to_canonical()),
            expires,
            size,
        };
        let (owned, id) = ((instance, request.owner), request.id.to_string());
        let exported = |_: &events::Request| Ok(vec![event.clone()]);
        self.command(owned, &id, "system", exported, events::project_requests).await?;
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
        let done = requests().at([id]).when(is("kind", "export")).when(is("state", "done"));
        let mut row = self.db.get(done).await?.ok_or(PrivacyError::NotFound)?;
        let expires: Timestamp = row.get::<Option<_>>("export_expires_at")?.ok_or(PrivacyError::NotFound)?;
        if expires <= now {
            return Err(refused("the link has expired"));
        }
        let (Some(object), Some(size), Some(manifest)) = (
            row.take::<Option<String>>("export_object")?,
            row.get::<Option<u64>>("export_size")?,
            row.take::<Option<String>>("export_manifest")?,
        ) else {
            return Err(PrivacyError::NotFound);
        };
        Ok(ExportFile {
            request: id,
            owner: row.get("owner")?,
            subject: row.take("subject")?,
            size,
            manifest,
            expires,
            object,
        })
    }

    /// The archive's bytes, part by part.
    pub fn read_export(&self, file: &ExportFile) -> Result<impl Stream<Item = Result<Bytes>> + Send + use<>> {
        Ok(match &self.outside {
            Outside::Nothing => return Err(PrivacyError::NoObjectStorage),
            Outside::Kernoid(blobs) => {
                let parts = file.size.div_ceil(parts::PART_SIZE as u64) as u32;
                let content = parts::read(blobs, file.owner, &file.object, parts, 0, file.size);
                content.map_err(PrivacyError::from).boxed()
            }
            Outside::Alone(sealed) => sealed.read_parts(&file.object, file.size).boxed(),
        })
    }

    /// The archive whole – for one known to be small.
    pub async fn export_archive(&self, id: Uuid, now: Timestamp) -> Result<Bytes> {
        let file = self.export_file(id, now).await?;
        let content: Vec<Bytes> = self.read_export(&file)?.try_collect().await?;
        Ok(content.concat().into())
    }

    /// The archives of `subject` go, and their links lead nowhere.
    pub(super) async fn forget_exports(
        &self,
        instance: Uuid,
        tenant: Uuid,
        subject: &str,
        now: Timestamp,
    ) -> Result<()> {
        let theirs = of_owner(requests().by("by_subject"), instance, tenant).when(is("subject", subject));
        let theirs = theirs.when(present("export_object"));
        // Over for whoever asks from now on, however far ahead the flows are run.
        let now = now.min(Timestamp::now());
        let ended = Changes::new().set("export_expires_at", now);
        let Log::Kernoid(events) = &self.log else {
            self.db.change_all(theirs.clone().when(kernoid_db::op::above("export_expires_at", now)), ended).await?;
            return self.remove_archives(theirs).await;
        };
        // Garbage in the same transaction, collected right after.
        let mut both = events.pool().begin().await?;
        let mut tx = self.db.lend(&mut both)?;
        let exports = tx.find(theirs).await?;
        for export in &exports {
            let still = requests().at(export.key()?).when(kernoid_db::op::above("export_expires_at", now));
            tx.change(still, ended.clone()).await?;
        }
        drop(tx);
        for export in &exports {
            let object: String = export.get("export_object")?;
            let size = export.get::<Option<u64>>("export_size")?.unwrap_or(0);
            let parts = size.div_ceil(parts::PART_SIZE as u64) as u32;
            parts::mark_now(&mut both, tenant, &object, parts).await?;
        }
        both.commit().await?;
        Ok(())
    }

    /// In a program without kernoid: removes the archives whose links have expired.
    pub(super) async fn remove_expired(&self, now: Timestamp) -> Result<()> {
        if !matches!(self.outside, Outside::Alone(_)) {
            return Ok(());
        }
        self.remove_archives(
            requests().by("expiring").when(present("export_object")).when(at_most("export_expires_at", now)),
        )
        .await
    }

    async fn remove_archives(&self, of: kernoid_db::Find) -> Result<()> {
        let Outside::Alone(sealed) = &self.outside else { return Ok(()) };
        for export in self.db.find(of).await? {
            sealed.remove(&export.get::<String>("export_object")?).await?;
            // Only now: what was interrupted is found again.
            self.db.change(requests().at(export.key()?), Changes::new().clear("export_object")).await?;
        }
        Ok(())
    }
}
