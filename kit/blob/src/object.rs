// SPDX-License-Identifier: MIT
//! Originals in object storage – in memory, or S3 with the feature `s3` ([`crate::objects`]):
//! `sha256/<two digits>/<64 digits>` below a prefix of the caller's choice.
//!
//! [`Blobs`] is synchronous; the object store is not. Every call runs on a runtime the store has – a small one of its
//! own, or one the program hands over ([`ObjectBlobs::with_handle`]) – on a helper thread, so that it works from plain
//! threads as well as from within another async runtime. Stores below other prefixes share it ([`ObjectBlobs::with_prefix`]).
//! An async program may also call the async methods ([`ObjectBlobs::get_async`], [`ObjectBlobs::stream`] …): they
//! run on the same runtime and are awaited from any other.
//!
//! Long originals are written in parts (a multipart upload below `incoming/`, copied to their place once their hash is
//! known – in parts with `UploadPartCopy` above 5 GiB, which S3 does not copy in one request) and read as a stream of
//! parts, never as a whole.
//!
//! In S3, others may read and write originals without the store's credentials – a download or an upload straight from
//! and to the storage, the program only handing out URLs: [`ObjectBlobs::presign_get`], [`ObjectBlobs::presign_put`].

use std::{
    io::{self, Read},
    ops::Range,
    pin::Pin,
    sync::{Arc, mpsc},
    time::Duration,
};

use crate::objects::{ObjectError, Objects, PresignedPut};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use tokio::runtime::{Handle, Runtime};

use crate::{BlobError, Blobs, Checked, Sha256Hash, checked, in_parts};

/// The size of a part of an upload, and of what a reader asks for at a time: 8 MiB (S3 asks at least 5 MiB a part).
const PART: usize = 8 << 20;

/// A stream of the bytes of an original, in parts.
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, BlobError>> + Send>>;

/// Where others reach a bucket – an endpoint as they see it (`https://s3.example.org`), and how the bucket is addressed
/// there. HTTPS, or HTTP with [`S3Config::allow_http`]; no query, no credentials.
///
/// A presigned URL is signed for its host and path: a reverse proxy before the storage must hand on both unchanged
/// (`Host` as well), and the storage must know the way of addressing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicEndpoint {
    /// By path: `<endpoint>/<bucket>/<key>`.
    Path(String),
    /// By the bucket's own host: `https://<bucket>.<host of the endpoint>/<key>` – which needs a DNS name and a
    /// certificate that cover it, and a bucket whose name can stand in a host.
    VirtualHost(String),
}

/// Where an S3 bucket is and how to reach it: [`S3Config::new`], then the fields that differ.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct S3Config {
    /// The bucket.
    pub bucket: String,
    /// The region, e.g. `eu-central-1`.
    pub region: String,
    /// The endpoint of self-hosted object storage (MinIO, Garage, Ceph); none for AWS.
    pub endpoint: Option<String>,
    /// Where presigned URLs lead, if those who use them reach the storage elsewhere than the program does; none for the
    /// same address. The program's own requests never go there.
    pub public_endpoint: Option<PublicEndpoint>,
    /// The access key.
    pub access_key_id: String,
    /// The secret key.
    pub secret_access_key: String,
    /// Whether plain HTTP is allowed – for a store on the same machine only.
    pub allow_http: bool,
}

impl S3Config {
    /// A bucket at AWS, over HTTPS; set [`S3Config::endpoint`] for storage of one's own.
    pub fn new(
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        S3Config {
            bucket: bucket.into(),
            region: region.into(),
            endpoint: None,
            public_endpoint: None,
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            allow_http: false,
        }
    }
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field("public_endpoint", &self.public_endpoint)
            .field("allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

/// A runtime of the store's own, shut down without waiting when the last store using it is dropped – also from
/// within an async context, where dropping a runtime the usual way is not allowed.
struct Own(Option<Runtime>);

impl Drop for Own {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// Originals in an object store.
#[derive(Clone)]
pub struct ObjectBlobs {
    inner: Arc<dyn Objects>,
    prefix: String,
    handle: Handle,
    _own: Option<Arc<Own>>,
}

impl std::fmt::Debug for ObjectBlobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectBlobs").field("inner", &self.inner).field("prefix", &self.prefix).finish()
    }
}

fn store_error(error: ObjectError) -> BlobError {
    match error {
        ObjectError::NotFound => BlobError::NotFound,
        error => BlobError::Object(error.to_string()),
    }
}

fn not_found(error: &ObjectError) -> bool {
    matches!(error, ObjectError::NotFound)
}

fn prefix_of(prefix: &str) -> String {
    prefix.trim_matches('/').to_owned()
}

impl ObjectBlobs {
    /// Originals in any object store, below `prefix` (empty for the top), on a small runtime of their own.
    pub fn new(inner: Arc<dyn Objects>, prefix: &str) -> Result<Self, BlobError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("kernoid-blob")
            .enable_all()
            .build()?;
        let handle = runtime.handle().clone();
        Ok(ObjectBlobs { inner, prefix: prefix_of(prefix), handle, _own: Some(Arc::new(Own(Some(runtime)))) })
    }

    /// Originals in any object store, below `prefix`, on the program's runtime – no runtime of their own. The
    /// synchronous calls still run on a helper thread; call them from async code in `spawn_blocking`, or use the async
    /// methods.
    pub fn with_handle(inner: Arc<dyn Objects>, prefix: &str, handle: Handle) -> Self {
        ObjectBlobs { inner, prefix: prefix_of(prefix), handle, _own: None }
    }

    /// The same object store below another prefix – one per organisation, say – sharing its connections and runtime.
    pub fn with_prefix(&self, prefix: &str) -> Self {
        ObjectBlobs { prefix: prefix_of(prefix), ..self.clone() }
    }

    /// The prefix the originals are below.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Originals in an S3 bucket, below `prefix`.
    #[cfg(feature = "s3")]
    pub fn s3(config: &S3Config, prefix: &str) -> Result<Self, BlobError> {
        let inner = crate::objects::s3::S3Objects::new(config).map_err(store_error)?;
        Self::new(Arc::new(inner), prefix)
    }

    /// A URL from which whoever has it may `GET` the original stored under `hash` – straight from S3, without the
    /// store's credentials – until `expires` (at most seven days) have passed; none if the store cannot make one (only
    /// S3 can). It leads to [`S3Config::public_endpoint`], if there is one. Made without a request: it does not ask whether the original is there ([`ObjectBlobs::size_async`]
    /// does), and what a client downloads is not checked against the hash – a client that must be sure checks it.
    pub fn presign_get(&self, hash: &Sha256Hash, expires: Duration) -> Result<Option<String>, BlobError> {
        self.inner.presign_get(&self.path(hash), expires).map_err(store_error)
    }

    /// A URL to which whoever has it may `PUT` the original whose hash is `hash` – straight to its place in S3,
    /// without the store's credentials – until `expires` (at most seven days) have passed, with the headers
    /// [`PresignedPut::headers`] names; none if the store cannot make one (only S3 can). The signature fixes the
    /// checksum `x-amz-checksum-sha256` to `hash`, so S3 refuses any other bytes: once the upload succeeded, the
    /// original is in place. Storage that ignores the header (some S3-compatible services) stores whatever is sent –
    /// reads still check the hash and report [`BlobError::Damaged`].
    pub fn presign_put(&self, hash: &Sha256Hash, expires: Duration) -> Result<Option<PresignedPut>, BlobError> {
        self.inner.presign_put(&self.path(hash), &hash.0, expires).map_err(store_error)
    }

    fn root(&self) -> String {
        if self.prefix.is_empty() { "sha256".to_owned() } else { format!("{}/sha256", self.prefix) }
    }

    fn path(&self, hash: &Sha256Hash) -> String {
        let hex = hash.hex();
        format!("{}/{}/{hex}", self.root(), &hex[..2])
    }

    fn incoming(&self) -> String {
        let name = format!("incoming/{}", crate::hex_suffix());
        if self.prefix.is_empty() { name } else { format!("{}/{name}", self.prefix) }
    }

    /// Runs `work` on the store's runtime, on a helper thread, and waits for it.
    fn run<T: Send>(&self, work: impl Future<Output = T> + Send) -> T {
        std::thread::scope(|scope| scope.spawn(|| self.handle.block_on(work)).join().expect("object store call"))
    }

    /// Runs `work` on the store's runtime and awaits it from whichever runtime the caller is on.
    async fn spawn<T: Send + 'static>(&self, work: impl Future<Output = T> + Send + 'static) -> T {
        self.handle.spawn(work).await.expect("object store task")
    }

    /// The bytes stored under `hash`, checked against it; none if there are none.
    pub async fn get_async(&self, hash: &Sha256Hash) -> Result<Option<Bytes>, BlobError> {
        let (inner, path, hash) = (self.inner.clone(), self.path(hash), *hash);
        self.spawn(async move {
            let bytes = match inner.read(&path).await {
                Ok(bytes) => bytes,
                Err(error) if not_found(&error) => return Ok(None),
                Err(error) => return Err(store_error(error)),
            };
            if Sha256Hash::of(&bytes) == hash { Ok(Some(bytes)) } else { Err(BlobError::Damaged(hash)) }
        })
        .await
    }

    /// Stores bytes under their hash, without copying them, and returns it.
    pub async fn put_async(&self, bytes: Bytes) -> Result<Sha256Hash, BlobError> {
        let hash = Sha256Hash::of(&bytes);
        let (inner, path) = (self.inner.clone(), self.path(&hash));
        self.spawn(async move {
            match inner.head(&path).await {
                // One of another size is damaged: storing the original again mends it.
                Ok(size) if size == bytes.len() as u64 => return Ok(hash),
                Ok(_) => {}
                Err(error) if not_found(&error) => {}
                Err(error) => return Err(store_error(error)),
            }
            inner.put(&path, bytes).await.map_err(store_error)?;
            Ok(hash)
        })
        .await
    }

    /// The length of the bytes stored under `hash`; none if there are none.
    pub async fn size_async(&self, hash: &Sha256Hash) -> Result<Option<u64>, BlobError> {
        let (inner, path) = (self.inner.clone(), self.path(hash));
        self.spawn(async move {
            match inner.head(&path).await {
                Ok(size) => Ok(Some(size)),
                Err(error) if not_found(&error) => Ok(None),
                Err(error) => Err(store_error(error)),
            }
        })
        .await
    }

    /// Removes the bytes stored under `hash`; whether there were any.
    pub async fn remove_async(&self, hash: &Sha256Hash) -> Result<bool, BlobError> {
        let (inner, path) = (self.inner.clone(), self.path(hash));
        self.spawn(async move {
            match inner.head(&path).await {
                Ok(_) => {}
                Err(error) if not_found(&error) => return Ok(false),
                Err(error) => return Err(store_error(error)),
            }
            inner.delete(&path).await.map_err(store_error)?;
            Ok(true)
        })
        .await
    }

    /// The bytes stored under `hash` – or those in `range`, cut to the end – as a stream of parts, with the length of
    /// the whole; none if there are none. Made for an HTTP answer, with `Range` too: the stream is read on the store's
    /// runtime and handed over part by part. The whole is checked against the hash and its stream ends with
    /// [`BlobError::Damaged`] if it differs; a range cannot be checked.
    pub async fn stream(
        &self,
        hash: &Sha256Hash,
        range: Option<Range<u64>>,
    ) -> Result<Option<(u64, ByteStream)>, BlobError> {
        let (inner, path, hash) = (self.inner.clone(), self.path(hash), *hash);
        let opened = self
            .spawn(async move {
                let size = match inner.head(&path).await {
                    Ok(size) => size,
                    Err(error) if not_found(&error) => return Ok(None),
                    Err(error) => return Err(store_error(error)),
                };
                let range = range.map(|r| {
                    let start = r.start.min(size);
                    start..r.end.clamp(start, size)
                });
                if range.as_ref().is_some_and(|r| r.is_empty()) || size == 0 {
                    return Ok(Some((size, None)));
                }
                let body = inner.get(&path, range.clone()).await.map_err(store_error)?;
                Ok(Some((size, Some((body, range.is_none())))))
            })
            .await?;
        let Some((size, stream)) = opened else { return Ok(None) };
        let Some((stream, whole)) = stream else {
            // Nothing to read – but an empty original is still checked against its hash.
            let check = (size == 0 && Sha256Hash::of(b"") != hash).then_some(Err(BlobError::Damaged(hash)));
            return Ok(Some((size, Box::pin(futures_util::stream::iter(check)) as ByteStream)));
        };
        // Polled on the store's runtime; the parts come over a channel of a few.
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, BlobError>>(4);
        self.handle.spawn(async move {
            let mut stream = stream;
            let mut hasher = whole.then(<sha2::Sha256 as sha2::Digest>::new);
            while let Some(part) = stream.next().await {
                let part = part.map_err(store_error);
                if let (Ok(bytes), Some(hasher)) = (&part, &mut hasher) {
                    sha2::Digest::update(hasher, bytes);
                }
                let failed = part.is_err();
                if sender.send(part).await.is_err() || failed {
                    return;
                }
            }
            if let Some(hasher) = hasher
                && Sha256Hash(sha2::Digest::finalize(hasher).into()) != hash
            {
                let _ = sender.send(Err(BlobError::Damaged(hash))).await;
            }
        });
        let parts = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|part| (part, receiver))
        });
        Ok(Some((size, Box::pin(parts) as ByteStream)))
    }
}

/// Stores what `body` gives – a request's body, say – in any store, a folder too, only if it is what was announced:
/// [`Blobs::put_verified`] for async programs. `body` is read no faster than the store takes it. If it fails, that is
/// [`BlobError::Io`]; if this future is dropped before its end, nothing is kept either.
///
/// Runs the store on a blocking thread of the runtime it is called on, which must be tokio's.
pub async fn put_stream_verified<S, E>(
    store: Arc<dyn Blobs>,
    hash: &Sha256Hash,
    size: u64,
    mut body: S,
) -> Result<(), BlobError>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let hash = *hash;
    let stored = tokio::task::spawn_blocking(move || {
        store.put_verified(&hash, size, &mut Incoming { receiver, current: Bytes::new(), ended: false })
    });
    let send = async move {
        while let Some(part) = body.next().await {
            let part = part.map_err(|error| io::Error::other(error.to_string()));
            let failed = part.is_err();
            // Nobody reads on: the store failed, and says why.
            if sender.send(Some(part)).await.is_err() || failed {
                return;
            }
        }
        let _ = sender.send(None).await;
    };
    let (stored, ()) = tokio::join!(stored, send);
    stored.map_err(|error| BlobError::Io(io::Error::other(error)))?
}

/// A reader of a body received on another thread: its parts, then none. Without that last word it broke off.
struct Incoming {
    receiver: tokio::sync::mpsc::Receiver<Option<io::Result<Bytes>>>,
    current: Bytes,
    ended: bool,
}

impl Read for Incoming {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() && !self.ended {
            match self.receiver.blocking_recv() {
                Some(Some(part)) => self.current = part?,
                Some(None) => self.ended = true,
                None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the body broke off")),
            }
        }
        let n = buffer.len().min(self.current.len());
        buffer[..n].copy_from_slice(&self.current.split_to(n));
        Ok(n)
    }
}

/// A reader of a stream of parts that is polled on another runtime.
struct Parts {
    receiver: mpsc::Receiver<Result<Bytes, BlobError>>,
    current: Bytes,
}

impl Read for Parts {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            match self.receiver.recv() {
                Ok(Ok(bytes)) => self.current = bytes,
                Ok(Err(BlobError::Io(error))) => return Err(error),
                Ok(Err(error)) => return Err(io::Error::other(error)),
                Err(_) => return Ok(0),
            }
        }
        let n = buffer.len().min(self.current.len());
        buffer[..n].copy_from_slice(&self.current.split_to(n));
        Ok(n)
    }
}

impl ObjectBlobs {
    /// A reader of `range` of the object at `path` (all of it if none), fed from the store's runtime.
    fn reader(&self, path: String, range: Option<Range<u64>>) -> Result<Parts, BlobError> {
        let (sender, receiver) = mpsc::sync_channel::<Result<Bytes, BlobError>>(4);
        let inner = self.inner.clone();
        let (ready, opened) = mpsc::sync_channel::<Result<(), BlobError>>(1);
        self.handle.spawn(async move {
            let mut stream = match inner.get(&path, range).await {
                Ok(body) => {
                    let _ = ready.send(Ok(()));
                    body
                }
                Err(error) => {
                    let _ = ready.send(Err(store_error(error)));
                    return;
                }
            };
            while let Some(part) = stream.next().await {
                let failed = part.is_err();
                // A full channel waits on a thread of its own, not on the runtime's.
                let sender = sender.clone();
                let sent = tokio::task::spawn_blocking(move || sender.send(part.map_err(store_error)).is_ok()).await;
                if failed || !matches!(sent, Ok(true)) {
                    return;
                }
            }
        });
        opened.recv().map_err(|_| BlobError::Object("the object store's runtime stopped".into()))??;
        Ok(Parts { receiver, current: Bytes::new() })
    }
}

impl Blobs for ObjectBlobs {
    fn put(&self, bytes: &[u8]) -> Result<Sha256Hash, BlobError> {
        let hash = Sha256Hash::of(bytes);
        if self.size(&hash)? != Some(bytes.len() as u64) {
            let path = self.path(&hash);
            let payload = Bytes::copy_from_slice(bytes);
            self.run(async { self.inner.put(&path, payload).await }).map_err(store_error)?;
        }
        Ok(hash)
    }

    fn get(&self, hash: &Sha256Hash) -> Result<Option<Vec<u8>>, BlobError> {
        let path = self.path(hash);
        let bytes = self.run(async {
            match self.inner.read(&path).await {
                Ok(bytes) => Ok(Some(bytes)),
                Err(ObjectError::NotFound) => Ok(None),
                Err(error) => Err(error),
            }
        });
        bytes.map_err(store_error)?.map(|bytes| checked(hash, bytes.to_vec())).transpose()
    }

    fn contains(&self, hash: &Sha256Hash) -> Result<bool, BlobError> {
        let path = self.path(hash);
        match self.run(async { self.inner.head(&path).await }) {
            Ok(_) => Ok(true),
            Err(ObjectError::NotFound) => Ok(false),
            Err(error) => Err(store_error(error)),
        }
    }

    fn list(&self) -> Result<Vec<Sha256Hash>, BlobError> {
        let root = format!("{}/", self.root());
        let found = self.run(async { self.inner.list(&root).await }).map_err(store_error)?;
        let mut hashes = Vec::new();
        for key in found {
            let name = key.rsplit('/').next().unwrap_or("");
            if let Ok(hash) = format!("sha256:{name}").parse() {
                hashes.push(hash);
            }
        }
        hashes.sort();
        Ok(hashes)
    }

    fn remove(&self, hash: &Sha256Hash) -> Result<bool, BlobError> {
        if !self.contains(hash)? {
            return Ok(false);
        }
        let path = self.path(hash);
        self.run(async { self.inner.delete(&path).await }).map_err(store_error)?;
        Ok(true)
    }

    fn size(&self, hash: &Sha256Hash) -> Result<Option<u64>, BlobError> {
        let path = self.path(hash);
        match self.run(async { self.inner.head(&path).await }) {
            Ok(size) => Ok(Some(size)),
            Err(ObjectError::NotFound) => Ok(None),
            Err(error) => Err(store_error(error)),
        }
    }

    fn get_range(&self, hash: &Sha256Hash, range: Range<u64>) -> Result<Option<Vec<u8>>, BlobError> {
        let Some(mut reader) = self.open_range(hash, range)? else { return Ok(None) };
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    fn put_reader(&self, reader: &mut dyn Read) -> Result<Sha256Hash, BlobError> {
        // What fits into one part is stored in one request, once all of it is there: an upload in parts needs at least
        // one, and a copy afterwards.
        let mut first = Vec::new();
        Read::take(&mut *reader, PART as u64).read_to_end(&mut first)?;
        if first.len() < PART {
            return self.put(&first);
        }
        let incoming = self.incoming();
        let mut upload = self.run(async { self.inner.upload(&incoming).await }).map_err(store_error)?;
        let mut size = 0;
        let sent = in_parts(&mut first.as_slice().chain(reader), PART, |part| {
            size += part.len() as u64;
            self.run(upload.part(Bytes::from(part))).map_err(store_error)
        });
        let hash = match sent {
            Ok(hash) => hash,
            Err(error) => {
                let _ = self.run(upload.abort());
                return Err(error);
            }
        };
        let path = self.path(&hash);
        let kept = self.run(async {
            upload.complete().await?;
            match self.inner.head(&path).await {
                Ok(there) if there == size => Ok(()),
                Ok(_) => self.inner.copy(&incoming, &path).await,
                Err(error) if not_found(&error) => self.inner.copy(&incoming, &path).await,
                Err(error) => Err(error),
            }
        });
        // Below incoming/ nothing stays, whether it worked or not.
        let removed = self.run(self.inner.delete(&incoming));
        kept.and(removed).map_err(store_error)?;
        Ok(hash)
    }

    fn open(&self, hash: &Sha256Hash) -> Result<Option<Box<dyn Read + Send>>, BlobError> {
        if !self.contains(hash)? {
            return Ok(None);
        }
        Ok(Some(Box::new(Checked::new(self.reader(self.path(hash), None)?, *hash))))
    }

    fn open_range(&self, hash: &Sha256Hash, range: Range<u64>) -> Result<Option<Box<dyn Read + Send>>, BlobError> {
        let Some(len) = self.size(hash)? else { return Ok(None) };
        let start = range.start.min(len);
        let end = range.end.clamp(start, len);
        if start == end {
            return Ok(Some(Box::new(io::empty())));
        }
        Ok(Some(Box::new(self.reader(self.path(hash), Some(start..end))?)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::{
        FolderBlobs, MemoryBlobs,
        objects::{BoxFuture, MemoryObjects, Upload},
    };

    /// Objects in memory that count uploads in parts and can fail to join or copy them.
    #[derive(Debug, Clone, Default)]
    struct Watched {
        inner: MemoryObjects,
        started: Arc<AtomicUsize>,
        parts: Arc<AtomicUsize>,
        aborted: Arc<AtomicUsize>,
        no_copy: Arc<AtomicBool>,
    }

    struct WatchedUpload {
        store: Watched,
        inner: Box<dyn Upload>,
    }

    impl Upload for WatchedUpload {
        fn part(&mut self, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
            self.store.parts.fetch_add(1, Ordering::SeqCst);
            self.inner.part(bytes)
        }

        fn complete(self: Box<Self>) -> BoxFuture<'static, Result<(), ObjectError>> {
            self.inner.complete()
        }

        fn abort(self: Box<Self>) -> BoxFuture<'static, Result<(), ObjectError>> {
            self.store.aborted.fetch_add(1, Ordering::SeqCst);
            self.inner.abort()
        }
    }

    impl Objects for Watched {
        fn put(&self, key: &str, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
            self.inner.put(key, bytes)
        }

        fn get(
            &self,
            key: &str,
            range: Option<Range<u64>>,
        ) -> BoxFuture<'_, Result<crate::objects::Body, ObjectError>> {
            self.inner.get(key, range)
        }

        fn head(&self, key: &str) -> BoxFuture<'_, Result<u64, ObjectError>> {
            self.inner.head(key)
        }

        fn delete(&self, key: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
            self.inner.delete(key)
        }

        fn list(&self, prefix: &str) -> BoxFuture<'_, Result<Vec<String>, ObjectError>> {
            self.inner.list(prefix)
        }

        fn copy(&self, from: &str, to: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
            if self.no_copy.load(Ordering::SeqCst) {
                return Box::pin(async { Err(ObjectError::Transport("cut".into())) });
            }
            self.inner.copy(from, to)
        }

        fn upload(&self, key: &str) -> BoxFuture<'_, Result<Box<dyn Upload>, ObjectError>> {
            let key = key.to_owned();
            Box::pin(async move {
                self.started.fetch_add(1, Ordering::SeqCst);
                let inner = self.inner.upload(&key).await?;
                Ok(Box::new(WatchedUpload { store: self.clone(), inner }) as Box<dyn Upload>)
            })
        }
    }

    /// Bytes without end, counted.
    struct Endless(u64);

    impl Read for Endless {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            buffer.fill(7);
            self.0 += buffer.len() as u64;
            Ok(buffer.len())
        }
    }

    #[test]
    fn what_is_not_as_announced_leaves_nothing_in_an_object_store() {
        let watched = Watched::default();
        let store = ObjectBlobs::new(Arc::new(watched.clone()), "").unwrap();
        let everything = || store.run(watched.inner.list("")).unwrap();
        let long: Vec<u8> = (0..(PART as u32 * 2 + 5)).map(|i| (i % 241) as u8).collect();
        let (hash, size) = (Sha256Hash::of(&long), long.len() as u64);

        let other = Sha256Hash::of(b"other");
        assert!(matches!(store.put_verified(&other, size, &mut &long[..]), Err(BlobError::Mismatch { .. })));
        assert!(matches!(store.put_verified(&hash, size + 1, &mut &long[..]), Err(BlobError::Mismatch { .. })));
        let limit = PART as u64 + 10;
        let mut endless = Endless(0);
        assert!(matches!(store.put_verified(&hash, limit, &mut endless), Err(BlobError::TooLarge(l)) if l == limit));
        assert_eq!(endless.0, limit + 1, "read no further than it takes to know");
        assert_eq!((watched.started.load(Ordering::SeqCst), watched.aborted.load(Ordering::SeqCst)), (3, 3));
        assert!(everything().is_empty());

        // What fits into one part is not even begun before it is known.
        assert!(matches!(store.put_verified(&hash, 3, &mut &b"abc"[..]), Err(BlobError::Mismatch { .. })));
        store.put_verified(&Sha256Hash::of(b""), 0, &mut io::empty()).unwrap();
        assert!(store.remove(&Sha256Hash::of(b"")).unwrap());
        assert_eq!(watched.started.load(Ordering::SeqCst), 3);

        // Nor does anything stay below incoming/ if the storage fails at the end.
        watched.no_copy.store(true, Ordering::SeqCst);
        assert!(matches!(store.put_verified(&hash, size, &mut &long[..]), Err(BlobError::Object(_))));
        assert!(everything().is_empty());
        watched.no_copy.store(false, Ordering::SeqCst);
        watched.parts.store(0, Ordering::SeqCst);
        store.put_verified(&hash, size, &mut &long[..]).unwrap();
        assert_eq!(watched.parts.load(Ordering::SeqCst), 3);
        assert_eq!(everything(), [store.path(&hash)]);
    }

    #[tokio::test]
    async fn bodies_are_stored_as_announced_or_not_at_all() {
        let folder = std::env::temp_dir().join(format!("kernoid-blob-bodies-{}", crate::hex_suffix()));
        let data: &'static [u8] = b"a model, say";
        let hash = Sha256Hash::of(data);
        let size = data.len() as u64;
        type Part = Result<Bytes, String>;
        let parts = || data.chunks(5).map(|part| Ok(Bytes::from_static(part))).collect::<Vec<Part>>();
        let stores: [Arc<dyn Blobs>; 3] = [
            Arc::new(MemoryBlobs::new()),
            Arc::new(FolderBlobs::open(&folder).unwrap()),
            Arc::new(ObjectBlobs::with_handle(Arc::new(MemoryObjects::new()), "lfs", Handle::current())),
        ];
        for store in stores {
            let put = |hash, size, parts: Vec<Part>| {
                let store = store.clone();
                async move { put_stream_verified(store, &hash, size, futures_util::stream::iter(parts)).await }
            };
            let other = Sha256Hash::of(b"other");
            assert!(matches!(put(other, size, parts()).await, Err(BlobError::Mismatch { found, .. }) if found == hash));
            assert!(matches!(put(hash, 100, parts()).await, Err(BlobError::Mismatch { found_size: 12, .. })));
            assert!(matches!(put(hash, 5, parts()).await, Err(BlobError::TooLarge(5))));
            // A body that breaks off is no shorter original, even if all of it was there.
            let mut broken = parts();
            broken.push(Err("connection reset".into()));
            let error = put(hash, size, broken).await.unwrap_err();
            assert!(matches!(&error, BlobError::Io(io) if io.to_string() == "connection reset"), "{error}");
            // Given up in the middle: the store sees that it broke off.
            let endless = parts().into_iter().chain([]).map(Some);
            let body = futures_util::stream::iter(endless).chain(futures_util::stream::pending());
            let mut body = Box::pin(body.filter_map(std::future::ready));
            let given_up = put_stream_verified(store.clone(), &hash, size, &mut body);
            assert!(tokio::time::timeout(Duration::from_millis(100), given_up).await.is_err());
            tokio::time::sleep(Duration::from_millis(100)).await;
            let list = |store: &Arc<dyn Blobs>| {
                let store = store.clone();
                async move { tokio::task::spawn_blocking(move || store.list().unwrap()).await.unwrap() }
            };
            assert!(list(&store).await.is_empty());

            put(hash, size, parts()).await.unwrap();
            put(hash, size, parts()).await.unwrap();
            assert_eq!(list(&store).await, [hash]);
        }
        let left: Vec<_> = std::fs::read_dir(folder.join("sha256")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, [&hash.hex()[..2]], "nothing half-written stays");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn in_an_object_store() {
        let inner = Arc::new(MemoryObjects::new());
        let store = ObjectBlobs::new(inner.clone(), "/archive/").unwrap();
        crate::tests::behaves(&store);
        let hash = Sha256Hash::of(b"<Invoice/>");
        let at = format!("archive/sha256/{}/{}", &hash.hex()[..2], hash.hex());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(inner.put(&at, Bytes::from_static(b"changed"))).unwrap();
        assert!(matches!(store.get(&hash), Err(BlobError::Damaged(_))));
    }

    #[test]
    fn works_from_within_another_runtime() {
        let store = ObjectBlobs::new(Arc::new(MemoryObjects::new()), "").unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let hash = runtime.block_on(async { store.put(b"inside").unwrap() });
        assert_eq!(store.get(&hash).unwrap().as_deref(), Some(&b"inside"[..]));
    }

    #[test]
    fn prefixes_share_one_store_and_runtime() {
        let one = ObjectBlobs::new(Arc::new(MemoryObjects::new()), "org-1").unwrap();
        let two = one.with_prefix("/org-2/");
        assert_eq!(two.prefix(), "org-2");
        let hash = one.put(b"score").unwrap();
        assert!(one.contains(&hash).unwrap() && !two.contains(&hash).unwrap());
        drop(one);
        two.put(b"part").unwrap();
        assert_eq!(two.list().unwrap().len(), 1, "the runtime lives as long as a store uses it");
    }

    #[test]
    fn storing_again_mends_an_original_that_was_cut_off() {
        let inner = Arc::new(MemoryObjects::new());
        let store = ObjectBlobs::new(inner.clone(), "a").unwrap();
        let long = vec![7u8; PART + 1];
        for original in [&b"score"[..], &long] {
            let hash = store.put_reader(&mut &original[..]).unwrap();
            let runtime = tokio::runtime::Runtime::new().unwrap();
            for way in 0..3 {
                runtime.block_on(inner.put(&store.path(&hash), Bytes::from_static(b"sco"))).unwrap();
                match way {
                    0 => store.put(original),
                    1 => store.put_reader(&mut &original[..]),
                    _ => runtime.block_on(store.put_async(Bytes::copy_from_slice(original))),
                }
                .unwrap();
                assert!(store.get(&hash).unwrap().unwrap() == original);
            }
        }
    }

    #[test]
    fn async_calls_and_streams_from_another_runtime() {
        let inner: Arc<dyn Objects> = Arc::new(MemoryObjects::new());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        // The program's runtime only; and a store with a runtime of its own, both awaited from the program's.
        for store in [
            ObjectBlobs::with_handle(inner.clone(), "a", runtime.handle().clone()),
            ObjectBlobs::new(inner.clone(), "b").unwrap(),
        ] {
            runtime.block_on(async {
                let long = Bytes::from((0..20_000_000u32).map(|i| (i % 253) as u8).collect::<Vec<u8>>());
                let hash = store.put_async(long.clone()).await.unwrap();
                assert_eq!(store.put_async(long.clone()).await.unwrap(), hash);
                assert_eq!(store.size_async(&hash).await.unwrap(), Some(20_000_000));
                assert!(store.get_async(&hash).await.unwrap().unwrap() == long);

                let (size, stream) = store.stream(&hash, None).await.unwrap().unwrap();
                let parts: Vec<Bytes> = stream.map(Result::unwrap).collect().await;
                assert_eq!(size, 20_000_000);
                assert!(parts.concat() == long[..]);
                let (_, stream) = store.stream(&hash, Some(19_999_990..30_000_000)).await.unwrap().unwrap();
                let parts: Vec<Bytes> = stream.map(Result::unwrap).collect().await;
                assert_eq!(parts.concat(), long[19_999_990..]);
                let (_, stream) = store.stream(&hash, Some(30_000_000..30_000_001)).await.unwrap().unwrap();
                assert_eq!(stream.count().await, 0);
                assert!(store.stream(&Sha256Hash::of(b"none"), None).await.unwrap().is_none());

                assert!(store.remove_async(&hash).await.unwrap());
                assert!(!store.remove_async(&hash).await.unwrap());
                assert_eq!(store.get_async(&hash).await.unwrap(), None);
            });
        }
        // Dropped within an async context: no panic.
        runtime.block_on(async { drop(ObjectBlobs::new(inner.clone(), "c").unwrap()) });
    }

    #[test]
    fn long_originals_go_up_in_parts_and_damage_is_reported_by_streams() {
        let inner = Arc::new(MemoryObjects::new());
        let store = ObjectBlobs::new(inner.clone(), "").unwrap();
        let long: Vec<u8> = (0..(PART as u32 * 2 + 5)).map(|i| (i % 241) as u8).collect();
        let hash = store.put_reader(&mut &long[..]).unwrap();
        assert_eq!(hash, Sha256Hash::of(&long));
        let mut back = Vec::new();
        store.open(&hash).unwrap().unwrap().read_to_end(&mut back).unwrap();
        assert!(back == long);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let leftovers = runtime.block_on(inner.list("incoming/")).unwrap().len();
        assert_eq!(leftovers, 0, "nothing left below incoming/");

        let at = store.path(&hash);
        runtime.block_on(inner.put(&at, Bytes::from_static(b"changed"))).unwrap();
        let mut read = Vec::new();
        assert_eq!(
            store.open(&hash).unwrap().unwrap().read_to_end(&mut read).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let ends = runtime.block_on(async {
            let (_, stream) = store.stream(&hash, None).await.unwrap().unwrap();
            stream.collect::<Vec<_>>().await
        });
        assert!(matches!(ends.last(), Some(Err(BlobError::Damaged(_)))));
    }

    #[test]
    fn presigned_urls_only_from_s3() {
        let store = ObjectBlobs::new(Arc::new(MemoryObjects::new()), "").unwrap();
        let hash = Sha256Hash::of(b"x");
        assert!(store.presign_get(&hash, Duration::from_secs(60)).unwrap().is_none());
        assert!(store.presign_put(&hash, Duration::from_secs(60)).unwrap().is_none());
    }

    #[cfg(feature = "s3")]
    #[test]
    fn presigned_urls_name_the_original() {
        let mut config = S3Config::new("lfs", "eu-central-1", "key", "secret");
        let store = ObjectBlobs::s3(&config, "/org/").unwrap();
        let hash = Sha256Hash::of(b"model");
        let hex = hash.hex();
        let get = store.presign_get(&hash, Duration::from_secs(3600)).unwrap().unwrap();
        let at = format!("https://lfs.s3.eu-central-1.amazonaws.com/org/sha256/{}/{hex}?", &hex[..2]);
        assert!(get.starts_with(&at), "{get}");
        let put = store.presign_put(&hash, Duration::from_secs(3600)).unwrap().unwrap();
        assert!(put.url.starts_with(&at) && put.url.contains("x-amz-checksum-sha256"), "{}", put.url);
        assert!(store.presign_get(&hash, Duration::from_secs(8 * 24 * 3600)).is_err());

        config.public_endpoint = Some(PublicEndpoint::Path("https://files.example.org".into()));
        let store = ObjectBlobs::s3(&config, "/org/").unwrap();
        let get = store.presign_get(&hash, Duration::from_secs(3600)).unwrap().unwrap();
        assert!(get.starts_with(&format!("https://files.example.org/lfs/org/sha256/{}/{hex}?", &hex[..2])), "{get}");
    }

    #[test]
    fn s3_secrets_are_not_shown() {
        let config = S3Config::new("archive", "eu-central-1", "key", "secret");
        let shown = format!("{config:?}");
        assert!(!shown.contains("\"secret\"") && !shown.contains("\"key\""), "{shown}");
    }
}
