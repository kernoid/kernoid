// SPDX-License-Identifier: MIT
//! A device's vaults kept sealed (KPR 0006, 10): the store – keys of streams and persons, what was read – lives in
//! memory and goes to its file as a whole, sealed with kernoid-crypt's `seal` (XChaCha20-Poly1305) under a key the
//! program keeps in the system's key store (the apps' secure storage, the terminal app's keyring). Without the key the
//! file says nothing but its size. The file is `KVS1`, a nonce of 24 bytes and the sealed database; the magic is bound
//! in as associated data. It is written to a file beside it first and then renamed over, so that a crash leaves the old one.
//! It is written after each change, and before a request that needs what was just kept ([`Store::written_with`]).

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::store::Store;
use crate::{SyncError, streams::Streams, transport::Transport};
use kernoid_crypt::seal::{self as sealing, Key, NONCE_LEN, TAG_LEN};

use super::Result;

const MAGIC: &[u8; 4] = b"KVS1";

fn failed(message: impl Into<String>) -> SyncError {
    SyncError::State(message.into())
}

/// Where a device's sealed vaults are kept, and with which key.
#[derive(Clone)]
pub struct Sealed {
    path: PathBuf,
    key: [u8; 32],
    /// The store's count of changes when it was last written.
    written: u64,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed").field("path", &self.path).finish_non_exhaustive()
    }
}

/// Seals a database's bytes.
pub fn seal(key: &[u8; 32], bytes: &[u8]) -> Vec<u8> {
    let sealed = sealing::seal(&Key::from_bytes(*key), MAGIC, bytes).expect("sealing in memory");
    [&MAGIC[..], &sealed].concat()
}

/// Opens what [`seal`] sealed.
pub fn open(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < MAGIC.len() + NONCE_LEN + TAG_LEN || &sealed[..4] != MAGIC {
        return Err(failed("not a sealed store of vaults"));
    }
    sealing::open(&Key::from_bytes(*key), MAGIC, &sealed[4..])
        .map(|mut opened| std::mem::take(&mut *opened))
        .map_err(|_| failed("the store of vaults does not open with this key"))
}

impl Sealed {
    /// The vaults sealed in `path` under `key` (none yet: an empty store), this device named after `name`.
    pub fn open(
        path: &Path,
        key: [u8; 32],
        name: &str,
        transport: Option<Arc<dyn Transport>>,
    ) -> Result<(Streams, Sealed)> {
        let store = match std::fs::read(path) {
            Ok(sealed) => Store::from_bytes(&open(&key, &sealed)?)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Store::in_memory()?,
            Err(error) => return Err(failed(format!("{}: {error}", path.display()))),
        };
        let mut streams = super::open(store, name, transport)?;
        let file = path.to_owned();
        streams.store_mut().written_with(move |bytes| write(&file, &key, bytes));
        let written = changes(&streams);
        let sealed = Sealed { path: path.to_owned(), key, written };
        Ok((streams, sealed))
    }

    /// Writes the store if it changed since it was last written.
    pub fn save(&mut self, streams: &mut Streams) -> Result<()> {
        let now = changes(streams);
        if now == self.written && self.path.exists() {
            return Ok(());
        }
        let bytes = streams.store_mut().to_bytes()?;
        write(&self.path, &self.key, &bytes).map_err(failed)?;
        self.written = now;
        Ok(())
    }
}

/// Seals a database into the file at `path`: written beside it and to the disk before it takes the file's place, so that
/// also after a loss of power there is the old one or the new one.
fn write(path: &Path, key: &[u8; 32], bytes: &[u8]) -> std::result::Result<(), String> {
    let partial = path.with_extension("sealing");
    let written = std::fs::File::create(&partial).and_then(|mut file| {
        file.write_all(&seal(key, bytes))?;
        file.sync_all()
    });
    written.map_err(|e| format!("{}: {e}", partial.display()))?;
    std::fs::rename(&partial, path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The new name is on the disk once the folder is. Where a folder cannot be opened, the system sees to it.
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        let folder = if folder.as_os_str().is_empty() { Path::new(".") } else { folder };
        let synced = std::fs::File::open(folder).and_then(|folder| folder.sync_all());
        synced.map_err(|e| format!("{}: {e}", folder.display()))?;
    }
    Ok(())
}

/// How many rows the store's connection changed so far: what tells that it needs writing.
fn changes(streams: &Streams) -> u64 {
    streams.store().connection().total_changes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_opens_only_with_its_key() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"database");
        assert_eq!(open(&key, &sealed).unwrap(), b"database");
        assert!(open(&[8u8; 32], &sealed).is_err());
        let mut forged = sealed.clone();
        forged[30] ^= 1;
        assert!(open(&key, &forged).is_err());
    }

    /// A store sealed before the sealing moved into kernoid-crypt (by kernoid-spaces 0.8.6): it keeps opening.
    #[test]
    fn stores_sealed_before_keep_opening() {
        let key: [u8; 32] = std::array::from_fn(|i| (i * 3) as u8);
        let sealed = kernoid_codec::hex::decode(concat!(
            "4b56533114efcaf8867274e876e010cf3863e349dc808ea558f76e718f21b0c73c9e9da1b371f6a14638078a0d6eee1ff12b",
            "4bb486f53a8bec400fd6282ed98210e457acd59655",
        ))
        .unwrap();
        assert_eq!(open(&key, &sealed).unwrap(), b"SQLite format 3\0 a database");
        assert!(open(&key, &sealed[..sealed.len() - 1]).is_err());
        assert!(open(&key, &[b"KVS2", &sealed[4..]].concat()).is_err());
        assert_eq!(seal(&key, b"SQLite format 3\0 a database").len(), sealed.len());
    }

    #[test]
    fn a_store_comes_back_from_its_file() {
        let dir = std::env::temp_dir().join(format!("kernoid-vault-sealed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vaults.sealed");
        let key = [3u8; 32];
        let (mut streams, mut sealed) = Sealed::open(&path, key, "laptop", None).unwrap();
        let device =
            streams.store().connection().query_row("SELECT value FROM settings", [], |r| r.get::<_, String>(0));
        sealed.save(&mut streams).unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"laptop"), "nothing readable in the file");
        // Before a request that needs it, the engine has the store written itself.
        let kept = "UPDATE settings SET value = 'kept' WHERE key = 'x'";
        streams.store().connection().execute("INSERT INTO settings VALUES ('', 'x', '')", []).unwrap();
        streams.store().connection().execute(kept, []).unwrap();
        streams.store_mut().write_out().unwrap();
        let (again, _) = Sealed::open(&path, key, "other", None).unwrap();
        let x = again.store().connection().query_row("SELECT value FROM settings WHERE key = 'x'", [], |r| r.get(0));
        assert_eq!(x, Ok("kept".to_owned()));
        streams.store().connection().execute("DELETE FROM settings WHERE key = 'x'", []).unwrap();
        sealed.save(&mut streams).unwrap();
        let (again, _) = Sealed::open(&path, key, "other", None).unwrap();
        let back = again.store().connection().query_row("SELECT value FROM settings", [], |r| r.get::<_, String>(0));
        assert_eq!(device.unwrap(), back.unwrap(), "the device keeps its name");
        assert!(Sealed::open(&path, [4u8; 32], "x", None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
