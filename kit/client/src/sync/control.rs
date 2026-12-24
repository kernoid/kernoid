// SPDX-License-Identifier: MIT
//! Where other processes of the same user ask the one at work with a device: a socket in the device's directory, which
//! only they can enter. A socket's path is short on every system – 104 bytes on macOS, 108 on Linux –, so for a directory
//! further down it lies in a new directory of its own where the system keeps such things, made for its user alone, and a
//! file beside the device's says where.

use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// The longest path a socket gets here, in bytes.
const LONGEST: usize = 100;
const SOCKET: &str = "control";
/// The file that says where the socket is, if it is not in the device's directory.
const ELSEWHERE: &str = "control.at";

/// The socket of the process at work, gone with it.
#[derive(Debug)]
pub(super) struct Control {
    pub(super) listener: UnixListener,
    dir: PathBuf,
}

impl Control {
    /// Listens for a device's directory, whose lock the caller has.
    pub(super) fn open(dir: &Path) -> io::Result<Control> {
        // Left behind by a process that was killed: this one has the lock.
        remove(dir);
        let near = dir.join(SOCKET);
        let path = if fits(&near) { near } else { elsewhere(dir)? };
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        Ok(Control { listener, dir: dir.to_owned() })
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        remove(&self.dir);
    }
}

/// Reaches the process at work with a device; `NotFound` if there is none, or none yet.
pub(super) fn connect(dir: &Path) -> io::Result<UnixStream> {
    let path = match noted(dir) {
        // Only what this user made: what was there may be gone, and something else in its place.
        Some(path) if is_ours(dir, &path) => path,
        Some(_) => return Err(io::ErrorKind::NotFound.into()),
        None => dir.join(SOCKET),
    };
    if !fits(&path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    UnixStream::connect(path)
}

fn fits(path: &Path) -> bool {
    path.as_os_str().len() <= LONGEST
}

fn noted(dir: &Path) -> Option<PathBuf> {
    std::fs::read_to_string(dir.join(ELSEWHERE)).ok().map(PathBuf::from)
}

/// Whether the directory of a socket elsewhere is one of the user the device's directory belongs to, and only theirs.
fn is_ours(dir: &Path, socket: &Path) -> bool {
    let (Some(parent), Ok(device)) = (socket.parent(), std::fs::metadata(dir)) else { return false };
    std::fs::symlink_metadata(parent)
        .is_ok_and(|found| found.is_dir() && found.uid() == device.uid() && found.mode() & 0o077 == 0)
}

/// A path for the socket in a new directory, noted beside the device.
fn elsewhere(dir: &Path) -> io::Result<PathBuf> {
    let name = kernoid_crypt::secret::random::<8>().map_err(io::Error::other)?;
    let name = format!("kernoid-{:016x}", u64::from_be_bytes(name));
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let places = runtime.into_iter().chain([std::env::temp_dir(), PathBuf::from("/tmp")]);
    let mut problem = io::Error::new(io::ErrorKind::InvalidInput, "no directory with a short enough path");
    for place in places {
        let own = place.join(&name);
        let socket = own.join(SOCKET);
        let Some(text) = socket.to_str().filter(|_| place.is_absolute() && fits(&socket)) else { continue };
        // Fails if anything is there already: whatever it holds is of this user, and only this user enters it.
        match std::fs::DirBuilder::new().mode(0o700).create(&own) {
            Ok(()) => {
                if let Err(error) = std::fs::write(dir.join(ELSEWHERE), text) {
                    let _ = std::fs::remove_dir(&own);
                    return Err(error);
                }
                return Ok(socket);
            }
            Err(error) => problem = error,
        }
    }
    Err(problem)
}

/// Removes the socket of a device, wherever it is, and what was made for it.
fn remove(dir: &Path) {
    if let Some(socket) = noted(dir) {
        if is_ours(dir, &socket) {
            let _ = std::fs::remove_file(&socket);
            // Only if nothing else is in it.
            let _ = socket.parent().map(std::fs::remove_dir);
        }
        let _ = std::fs::remove_file(dir.join(ELSEWHERE));
    }
    let _ = std::fs::remove_file(dir.join(SOCKET));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_is_reached_however_deep_the_directory_is() {
        let base = std::env::temp_dir().join(format!("kernoid-control-{}", std::process::id()));
        let deep = base.join("a folder with a long name/".repeat(8)).join("device");
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(connect(&deep).unwrap_err().kind(), io::ErrorKind::NotFound);

        let control = Control::open(&deep).unwrap();
        let socket = noted(&deep).unwrap();
        assert!(!socket.starts_with(&base) && fits(&socket));
        connect(&deep).unwrap();
        // Someone else could have made this one.
        let parent = socket.parent().unwrap().to_owned();
        std::fs::set_permissions(&parent, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert_eq!(connect(&deep).unwrap_err().kind(), io::ErrorKind::NotFound);
        std::fs::set_permissions(&parent, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        // A process that was killed leaves its own; the next one takes it away.
        std::mem::forget(control);
        let control = Control::open(&deep).unwrap();
        assert!(!parent.exists());
        let parent = noted(&deep).unwrap().parent().unwrap().to_owned();
        connect(&deep).unwrap();
        drop(control);
        assert!(!parent.exists() && noted(&deep).is_none());

        // With room in the device's directory it is there.
        let near = std::path::Path::new("/tmp").join(format!("kernoid-near-{}", std::process::id()));
        std::fs::create_dir_all(&near).unwrap();
        let control = Control::open(&near).unwrap();
        assert!(near.join(SOCKET).exists() && noted(&near).is_none());
        connect(&near).unwrap();
        drop(control);
        assert!(!near.join(SOCKET).exists());
        std::fs::remove_dir_all(&near).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
