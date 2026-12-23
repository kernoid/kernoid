// SPDX-License-Identifier: AGPL-3.0-or-later
//! What privacy keeps outside the database – archives of exports and the list of erased subjects. In kernoid that is its
//! object storage, with parts and garbage of its own. A program without kernoid gives any object storage of the kit;
//! everything in it is sealed under the main key, bound to its place, and an archive goes once its link has expired.

use std::{pin::pin, sync::Arc};

use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream};
use kernoid_store::{BlobStore, MainKeys, Purpose, objects::Objects, parts};
use uuid::Uuid;

use super::{PrivacyError, Result};

/// The list of erased subjects of an instance, below the instance's own prefix.
pub const ERASED_LIST: &str = "privacy/erased-subjects.json";

const PART: usize = parts::PART_SIZE;

#[derive(Clone)]
pub(super) enum Outside {
    Nothing,
    Kernoid(BlobStore),
    Alone(Sealed),
}

impl Outside {
    /// The list of erased subjects of `instance`, if it was ever stored, and whether a previous main key sealed
    /// it. The outer `None`: there is no object storage.
    pub(super) async fn read_list(&self, instance: Uuid) -> Result<Option<Option<(Bytes, bool)>>> {
        Ok(match self {
            Outside::Nothing => None,
            Outside::Kernoid(blobs) => Some(blobs.get_under_main_key(instance, ERASED_LIST).await?),
            Outside::Alone(sealed) => Some(sealed.get(&list_path(instance)).await?),
        })
    }

    pub(super) async fn write_list(&self, instance: Uuid, list: Bytes) -> Result<()> {
        match self {
            Outside::Nothing => Err(PrivacyError::NoObjectStorage),
            Outside::Kernoid(blobs) => Ok(blobs.put_under_main_key(instance, ERASED_LIST, list).await?),
            Outside::Alone(sealed) => sealed.put(&list_path(instance), &list).await,
        }
    }
}

fn list_path(instance: Uuid) -> String {
    format!("privacy/{instance}/erased-subjects.json")
}

/// Object storage of a program without kernoid.
#[derive(Clone)]
pub(super) struct Sealed {
    pub(super) objects: Arc<dyn Objects>,
    pub(super) main: MainKeys,
}

/// What an object is sealed for: its place, so that none can stand for another.
fn context(path: &str) -> Vec<u8> {
    [b"kernoid privacy object v1\0", path.as_bytes()].concat()
}

fn part_path(object: &str, part: u64) -> String {
    format!("{object}/{part:08}")
}

impl Sealed {
    async fn put(&self, path: &str, content: &[u8]) -> Result<()> {
        let sealed = self.main.seal_secret(Purpose::PrivacyObject, &context(path), content)?;
        Ok(self.objects.put(path, sealed.into()).await?)
    }

    async fn get(&self, path: &str) -> Result<Option<(Bytes, bool)>> {
        match self.objects.read(path).await {
            Ok(sealed) => {
                let (content, previous) = self.main.open_secret(&context(path), &sealed)?;
                Ok(Some((Bytes::from(content.to_vec()), previous)))
            }
            Err(kernoid_store::objects::ObjectError::NotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Stores `content` as `object` in parts; returns its size. What an earlier try left goes first.
    pub(super) async fn put_parts(
        &self,
        object: &str,
        content: impl Stream<Item = Result<Bytes, String>>,
    ) -> Result<u64> {
        self.remove(object).await?;
        let mut content = pin!(content);
        let (mut held, mut part, mut size) = (BytesMut::new(), 0, 0);
        while let Some(piece) = content.next().await {
            held.extend_from_slice(&piece.map_err(PrivacyError::Refused)?);
            while held.len() >= PART {
                self.put(&part_path(object, part), &held.split_to(PART)).await?;
                (part, size) = (part + 1, size + PART as u64);
            }
        }
        if !held.is_empty() {
            self.put(&part_path(object, part), &held).await?;
        }
        Ok(size + held.len() as u64)
    }

    /// The `size` bytes stored as `object`, part by part.
    pub(super) fn read_parts(&self, object: &str, size: u64) -> impl Stream<Item = Result<Bytes>> + Send + use<> {
        let (sealed, object) = (self.clone(), object.to_owned());
        stream::iter(0..size.div_ceil(PART as u64)).then(move |part| {
            let (sealed, path) = (sealed.clone(), part_path(&object, part));
            let expected = (size - part * PART as u64).min(PART as u64);
            async move {
                match sealed.get(&path).await? {
                    Some((bytes, _)) if bytes.len() as u64 == expected => Ok(bytes),
                    _ => Err(PrivacyError::Corrupt("a part of an archive is missing")),
                }
            }
        })
    }

    /// Removes every part of `object`.
    pub(super) async fn remove(&self, object: &str) -> Result<()> {
        for key in self.objects.list(&format!("{object}/")).await? {
            self.objects.delete(&key).await?;
        }
        Ok(())
    }
}
