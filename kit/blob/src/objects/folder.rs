// SPDX-License-Identifier: MIT
//! Objects as files below one directory, for programs on a single machine ([`FolderObjects`]).
//!
//! An object `a/b/c` is the file `a/b/c.object`. In every part of a key what is not `a`–`z`, `0`–`9`, `-`, `_` or `=` is
//! written as `%` and two hexadecimal digits a byte – capitals, too, as some file systems do not tell them from small
//! letters. So no key can name something outside the directory, and no two keys the same file.
//!
//! An object is written beside its place (`.unfinished`), brought to the disk and renamed, so that what is there is
//! whole, also after a power cut. On Unix only the program's user may look into the directories and files it makes.

use std::{
    fs, io,
    ops::Range,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use bytes::Bytes;

use super::{Body, BoxFuture, ObjectError, Objects, Upload, within};

/// The directory of what is being written, below the store's own.
const UNFINISHED: &str = ".unfinished";
/// What is still unfinished after so long was left behind by a program that ended.
const LEFT_BEHIND: Duration = Duration::from_secs(24 * 60 * 60);
const SUFFIX: &str = ".object";
/// How much of an object is read at once.
const PART: usize = 256 * 1024;
/// The longest name of a file on common file systems.
const MAX_NAME: usize = 255;

/// Objects as files below one directory. Several programs on one machine may share it; machines may not: nothing here
/// holds on a network file system. It makes no presigned URLs, keeps no copies and does not encrypt.
#[derive(Debug, Clone)]
pub struct FolderObjects {
    root: PathBuf,
}

impl FolderObjects {
    /// The store in `folder`, made if it is not there. Removes what programs that ended left unfinished a day ago or
    /// earlier.
    pub fn open(folder: &Path) -> Result<Self, ObjectError> {
        let root = std::path::absolute(folder).map_err(failed)?;
        make_directories(&root.join(UNFINISHED)).map_err(failed)?;
        for entry in fs::read_dir(root.join(UNFINISHED)).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let written = entry.metadata().and_then(|meta| meta.modified());
            let age = written.ok().and_then(|at| SystemTime::now().duration_since(at).ok());
            if age.is_some_and(|age| age > LEFT_BEHIND) {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(Self { root })
    }

    /// The file of an object.
    fn file(&self, key: &str) -> Result<PathBuf, ObjectError> {
        let mut path = self.root.clone();
        let mut parts = key.split('/').peekable();
        while let Some(part) = parts.next() {
            let mut name = encoded(part);
            if parts.peek().is_none() {
                name.push_str(SUFFIX);
            }
            if part.is_empty() || name.len() > MAX_NAME {
                return Err(ObjectError::Invalid(format!("{key:?} is no key for a file: a part is empty or too long")));
            }
            path.push(name);
        }
        Ok(path)
    }

    fn unfinished(&self) -> io::Result<Unfinished> {
        let path = self.root.join(UNFINISHED).join(crate::hex_suffix());
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        Ok(Unfinished { file: Some(options.open(&path)?), path })
    }
}

/// An object being written; its file goes with it unless it was finished.
struct Unfinished {
    file: Option<fs::File>,
    path: PathBuf,
}

impl Unfinished {
    fn file(&mut self) -> &mut fs::File {
        self.file.as_mut().expect("open until it is finished")
    }

    /// Brings it to the disk and gives it its name.
    fn finish(mut self, to: &Path) -> io::Result<()> {
        self.file().sync_all()?;
        self.file = None;
        let directory = to.parent().expect("a file in a directory");
        let mut tries = 0;
        loop {
            match make_directories(directory).and_then(|()| fs::rename(&self.path, to)) {
                // A directory went meanwhile, with the last object that was in it.
                Err(error) if went(&error) && tries < 100 => tries += 1,
                renamed => {
                    renamed?;
                    return sync_directory(directory);
                }
            }
        }
    }
}

/// Whether an error may be that of a directory removed meanwhile, which macOS tells as an invalid argument.
fn went(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidInput)
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        self.file = None;
        // Renamed, it is not here any more.
        let _ = fs::remove_file(&self.path);
    }
}

/// Makes a directory and those above it, each for this user alone and on the disk; those that are there stay as they
/// are.
fn make_directories(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let above = path.parent();
    if let Some(above) = above {
        make_directories(above)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        made => made.and_then(|()| above.map_or(Ok(()), sync_directory)),
    }
}

/// Brings the names in a directory to the disk.
fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    match fs::File::open(path).and_then(|directory| directory.sync_all()) {
        // Gone again, being empty; or a file system that knows no such thing.
        Err(error) if went(&error) => {}
        synced => synced?,
    }
    let _ = path;
    Ok(())
}

fn encoded(part: &str) -> String {
    let mut name = String::with_capacity(part.len());
    for byte in part.bytes() {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'=' => name.push(char::from(byte)),
            _ => name.push_str(&format!("%{byte:02x}")),
        }
    }
    name
}

/// The part of a key a name stands for; none if this store did not write it.
fn decoded(name: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(name.len());
    let mut rest = name.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte == b'%' {
            let digits = std::str::from_utf8(rest.get(..2)?).ok()?;
            bytes.push(u8::from_str_radix(digits, 16).ok()?);
            rest = &rest[2..];
        } else {
            bytes.push(byte);
        }
    }
    let part = String::from_utf8(bytes).ok()?;
    (encoded(&part) == name).then_some(part)
}

/// Every key below `directory`, whose own is `above` (empty or ending in `/`).
fn keys(directory: &Path, above: &str, found: &mut Vec<String>) -> io::Result<()> {
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if let Some(part) = decoded(name) {
                keys(&entry.path(), &format!("{above}{part}/"), found)?;
            }
        } else if kind.is_file()
            && let Some(part) = name.strip_suffix(SUFFIX).and_then(decoded)
        {
            found.push(format!("{above}{part}"));
        }
    }
    Ok(())
}

fn failed(error: io::Error) -> ObjectError {
    match error.kind() {
        io::ErrorKind::NotFound => ObjectError::NotFound,
        _ => ObjectError::Transport(format!("file system: {error}")),
    }
}

/// Runs what waits for the disk where it holds up nothing else.
async fn on_disk<T: Send + 'static>(
    run: impl FnOnce() -> Result<T, ObjectError> + Send + 'static,
) -> Result<T, ObjectError> {
    let done = tokio::task::spawn_blocking(run).await;
    done.unwrap_or_else(|error| Err(ObjectError::Transport(format!("file system: {error}"))))
}

impl Objects for FolderObjects {
    fn put(&self, key: &str, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
        let (store, file) = (self.clone(), self.file(key));
        Box::pin(async move {
            let file = file?;
            on_disk(move || {
                let mut unfinished = store.unfinished().map_err(failed)?;
                io::Write::write_all(unfinished.file(), &bytes).map_err(failed)?;
                unfinished.finish(&file).map_err(failed)
            })
            .await
        })
    }

    fn get(&self, key: &str, range: Option<Range<u64>>) -> BoxFuture<'_, Result<Body, ObjectError>> {
        let file = self.file(key);
        Box::pin(async move {
            let file = file?;
            let opened = on_disk(move || {
                let mut file = fs::File::open(file).map_err(failed)?;
                let size = file.metadata().map_err(failed)?.len();
                let range = match range {
                    Some(range) => within(&range, size).map(|()| range)?,
                    None => 0..size,
                };
                io::Seek::seek(&mut file, io::SeekFrom::Start(range.start)).map_err(failed)?;
                Ok((file, range.end - range.start))
            })
            .await?;
            let parts = futures_util::stream::unfold(Some(opened), |state| async move {
                let (mut file, left) = state?;
                if left == 0 {
                    return None;
                }
                let read = on_disk(move || {
                    let mut part = vec![0; left.min(PART as u64) as usize];
                    // An object that ends too early is an error, never a shorter object.
                    io::Read::read_exact(&mut file, &mut part).map_err(|e| ObjectError::Transport(e.to_string()))?;
                    Ok((Bytes::from(part), file))
                });
                Some(match read.await {
                    Ok((part, file)) => {
                        let left = left - part.len() as u64;
                        (Ok(part), Some((file, left)))
                    }
                    Err(error) => (Err(error), None),
                })
            });
            Ok(Box::pin(parts) as Body)
        })
    }

    fn head(&self, key: &str) -> BoxFuture<'_, Result<u64, ObjectError>> {
        let file = self.file(key);
        Box::pin(async move {
            let file = file?;
            on_disk(move || Ok(fs::metadata(file).map_err(failed)?.len())).await
        })
    }

    fn delete(&self, key: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
        let (root, file) = (self.root.clone(), self.file(key));
        Box::pin(async move {
            let file = file?;
            on_disk(move || {
                match fs::remove_file(&file) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                    removed => removed.map_err(failed)?,
                }
                // The directories nothing is left in go, too; one that is not empty stays, and those above it.
                let mut directory = file.parent();
                while let Some(empty) = directory.filter(|directory| *directory != root) {
                    if fs::remove_dir(empty).is_err() {
                        break;
                    }
                    directory = empty.parent();
                }
                directory.map_or(Ok(()), sync_directory).map_err(failed)
            })
            .await
        })
    }

    fn list(&self, prefix: &str) -> BoxFuture<'_, Result<Vec<String>, ObjectError>> {
        // Only the directory the prefix names is read.
        let above = prefix.rfind('/').map_or("", |end| &prefix[..=end]).to_owned();
        let mut directory = self.root.clone();
        directory.extend(above.split_terminator('/').map(encoded));
        // As in every other store, no key has an empty part.
        let none = above.starts_with('/') || above.contains("//");
        let prefix = prefix.to_owned();
        Box::pin(on_disk(move || {
            let mut found = Vec::new();
            if !none {
                keys(&directory, &above, &mut found).map_err(failed)?;
            }
            found.retain(|key| key.starts_with(&prefix));
            found.sort();
            Ok(found)
        }))
    }

    fn copy(&self, from: &str, to: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
        let (store, from, to) = (self.clone(), self.file(from), self.file(to));
        Box::pin(async move {
            let (from, to) = (from?, to?);
            on_disk(move || {
                let mut source = fs::File::open(from).map_err(failed)?;
                let mut unfinished = store.unfinished().map_err(failed)?;
                io::copy(&mut source, unfinished.file()).map_err(failed)?;
                unfinished.finish(&to).map_err(failed)
            })
            .await
        })
    }

    fn upload(&self, key: &str) -> BoxFuture<'_, Result<Box<dyn Upload>, ObjectError>> {
        let (store, file) = (self.clone(), self.file(key));
        Box::pin(async move {
            let file = file?;
            let unfinished = on_disk(move || store.unfinished().map_err(failed)).await?;
            Ok(Box::new(FolderUpload { unfinished: Some(unfinished), file }) as Box<dyn Upload>)
        })
    }
}

struct FolderUpload {
    /// None once a part could not be written: the object must not be finished without it.
    unfinished: Option<Unfinished>,
    file: PathBuf,
}

impl FolderUpload {
    fn begun(&mut self) -> Result<Unfinished, ObjectError> {
        self.unfinished.take().ok_or_else(|| ObjectError::Invalid("a part of the upload could not be written".into()))
    }
}

impl Upload for FolderUpload {
    fn part(&mut self, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
        Box::pin(async move {
            let mut unfinished = self.begun()?;
            let written = on_disk(move || {
                io::Write::write_all(unfinished.file(), &bytes).map_err(failed)?;
                Ok(unfinished)
            });
            self.unfinished = Some(written.await?);
            Ok(())
        })
    }

    fn complete(mut self: Box<Self>) -> BoxFuture<'static, Result<(), ObjectError>> {
        Box::pin(async move {
            let unfinished = self.begun()?;
            let file = std::mem::take(&mut self.file);
            on_disk(move || unfinished.finish(&file).map_err(failed)).await
        })
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, Result<(), ObjectError>> {
        Box::pin(on_disk(move || {
            drop(self);
            Ok(())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Scratch;

    fn files(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, found);
            }
            found.push(path);
        }
    }

    #[tokio::test]
    async fn in_a_folder() {
        let scratch = Scratch::new("objects");
        let store = FolderObjects::open(&scratch.0).unwrap();
        super::super::tests::behaves(&store, "test").await;
        assert_eq!(store.presign_get("a", Duration::from_secs(60)), Ok(None));
        // Nothing is left of what was removed or given up, not even directories.
        let mut left = Vec::new();
        files(&scratch.0, &mut left);
        assert_eq!(left, [scratch.0.join(UNFINISHED)]);
    }

    /// Every key is a file inside the directory, and no two keys are the same file.
    #[tokio::test]
    async fn no_key_leaves_the_directory_or_meets_another() {
        let scratch = Scratch::new("keys");
        let inside = scratch.0.join("inside");
        let store = FolderObjects::open(&inside).unwrap();
        let odd = [
            "..",
            "../up",
            "a/../../up",
            "a/./b",
            ".",
            ".unfinished",
            ".unfinished/x",
            "a",
            "A",
            "a/b",
            "a.object",
            "a.object/b",
            "%61",
            "a\\..\\b",
            "c:",
            "nul\0byte",
            "line\nbreak",
            "ü",
            "u\u{308}",
        ];
        for key in odd {
            store.put(key, Bytes::from(key)).await.unwrap();
        }
        for key in odd {
            assert_eq!(store.read(key).await.unwrap(), key.as_bytes(), "{key:?}");
        }
        let mut sorted = odd.map(str::to_owned);
        sorted.sort();
        assert_eq!(store.list("").await.unwrap(), sorted);
        assert_eq!(store.list("a/").await.unwrap(), ["a/../../up", "a/./b", "a/b"]);
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1, "something is beside the directory");

        let long = "x".repeat(250);
        for key in ["", "/", "/etc/passwd", "a//b", "a/", long.as_str()] {
            let refused = store.put(key, Bytes::new()).await;
            assert!(matches!(refused, Err(ObjectError::Invalid(_))), "{key:?}: {refused:?}");
            assert!(store.get(key, None).await.is_err() && store.delete(key).await.is_err(), "{key:?}");
        }
        assert!(store.list("/").await.unwrap().is_empty() && store.list("a//").await.unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_its_user_may_look() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("private");
        let store = FolderObjects::open(&scratch.0).unwrap();
        store.put("a/b", Bytes::from_static(b"x")).await.unwrap();
        let mut upload = store.upload("a/c").await.unwrap();
        upload.part(Bytes::from_static(b"y")).await.unwrap();
        let mut all = vec![scratch.0.clone()];
        files(&scratch.0, &mut all);
        assert_eq!(all.len(), 5);
        for path in all {
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{}", path.display());
        }
    }

    /// What is not finished is no object, and goes: with the upload, or a day after its program ended.
    #[tokio::test]
    async fn what_is_not_finished_is_no_object() {
        let scratch = Scratch::new("left-behind");
        let store = FolderObjects::open(&scratch.0).unwrap();
        let unfinished = || fs::read_dir(scratch.0.join(UNFINISHED)).unwrap().count();
        let mut upload = store.upload("a").await.unwrap();
        upload.part(Bytes::from_static(b"half")).await.unwrap();
        assert_eq!((unfinished(), store.head("a").await), (1, Err(ObjectError::NotFound)));
        assert!(store.list("").await.unwrap().is_empty());
        drop(upload);
        assert_eq!(unfinished(), 0);

        for (name, age) in [("old", LEFT_BEHIND + Duration::from_secs(60)), ("new", Duration::ZERO)] {
            let file = fs::File::create(scratch.0.join(UNFINISHED).join(name)).unwrap();
            file.set_modified(SystemTime::now() - age).unwrap();
        }
        FolderObjects::open(&scratch.0).unwrap();
        assert_eq!(unfinished(), 1);
    }

    /// Objects come and go in one directory at once: none is lost because the directory went with another.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_directory_that_goes_takes_no_object_with_it() {
        let scratch = Scratch::new("coming-and-going");
        let store = FolderObjects::open(&scratch.0).unwrap();
        let run = |name: usize| {
            let store = store.clone();
            async move {
                for _ in 0..50 {
                    let key = format!("a/b/{name}");
                    store.put(&key, Bytes::from_static(b"x")).await.unwrap();
                    assert_eq!(store.head(&key).await, Ok(1));
                    store.delete(&key).await.unwrap();
                }
            }
        };
        let running: Vec<_> = (0..4).map(|name| tokio::spawn(run(name))).collect();
        for one in running {
            one.await.unwrap();
        }
    }
}
