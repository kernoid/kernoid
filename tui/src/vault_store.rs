// SPDX-License-Identifier: AGPL-3.0-or-later
//! The store of vaults on spaces on this computer: one file for each account on each server, sealed under a key of the
//! system's key store (Keychain, Credential Manager, Secret Service). It holds this device's identity and what it has
//! not sent yet, so it is never deleted here: a file that cannot be read stays where it is, and one the key does not
//! open is set aside.

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use kernoid_client::{e2e::Vaults, keystore};
use kernoid_spaces::vault::sealed;

/// The key store's service of the stores' keys.
const SERVICE: &str = "kernoid-tui vaults";
/// What this device is called among the devices of a space.
const DEVICE: &str = "terminal";

/// Where the keys are kept, by account.
pub trait Keys {
    fn get(&self, account: &str) -> Result<Option<Vec<u8>>, String>;
    fn set(&self, account: &str, key: &[u8]) -> Result<(), String>;
}

/// The system's key store.
#[derive(Debug, Clone, Copy)]
pub struct SystemKeys;

impl Keys for SystemKeys {
    fn get(&self, account: &str) -> Result<Option<Vec<u8>>, String> {
        keystore::get(SERVICE, account)
    }

    fn set(&self, account: &str, key: &[u8]) -> Result<(), String> {
        keystore::set(SERVICE, account, key)
    }
}

/// Opens the store of `username` at the server `origin` in `directory` – a new one if there is none –, and says what the
/// person should know about it, if anything.
pub fn open(
    directory: &Path,
    origin: &str,
    username: &str,
    keys: &dyn Keys,
) -> Result<(Vaults, Option<String>), String> {
    let account = format!("{} {username}", origin.to_ascii_lowercase());
    let path = directory.join(file_name(&account));
    if !exists(&path)? {
        take_over(&directory.join(old_file_name(username)), username, &path, &account, keys)?;
    }
    let key = match keys.get(&account)? {
        Some(kept) => from_hex(&kept)?,
        None => {
            let mut key = [0; 32];
            getrandom::fill(&mut key).map_err(|error| error.to_string())?;
            keys.set(&account, to_hex(&key).as_bytes())?;
            key
        }
    };
    let mut note = None;
    if let Some(bytes) = read(&path)?
        && !opens(&path, &key, &bytes)?
    {
        let aside = set_aside(&path)?;
        note = Some(format!(
            "the key store has another key than the vaults here were sealed with: they come again from the server; the \
             old file is kept as {}",
            aside.display()
        ));
    }
    let vaults = Vaults::open_sealed(&path, key, DEVICE).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok((vaults, note))
}

/// The file of an account: named by a hash, so that no two accounts share one and the name says nothing.
fn file_name(account: &str) -> String {
    format!("vaults-{}.sealed", &to_hex(&kernoid_crypt::secret::lookup_hash(account))[..32])
}

/// What the file was called up to 0.10.0: by the username alone, everything but letters and digits as `_`. Its key was
/// kept under the username.
fn old_file_name(username: &str) -> String {
    let name: String = username.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
    format!("vaults-{name}.sealed")
}

/// Moves a store of the old name to its new one, its key first – so that a crash in between is made good at the next
/// start. A file this username's key does not open is another account's of the same old name: it stays for that one.
fn take_over(old: &Path, username: &str, path: &Path, account: &str, keys: &dyn Keys) -> Result<(), String> {
    let Some(bytes) = read(old)? else { return Ok(()) };
    let Some(kept) = keys.get(username)? else { return Ok(()) };
    if !opens(old, &from_hex(&kept)?, &bytes)? {
        return Ok(());
    }
    keys.set(account, &kept)?;
    std::fs::rename(old, path).map_err(|error| format!("{}: {error}", old.display()))
}

/// Whether `key` opens the store in `bytes`; an error if a later version wrote it.
fn opens(path: &Path, key: &[u8; 32], bytes: &[u8]) -> Result<bool, String> {
    if bytes.starts_with(b"KVS") && !bytes.starts_with(b"KVS1") {
        return Err(format!("{}: written by a later version of this app", path.display()));
    }
    Ok(sealed::open(key, bytes).is_ok())
}

/// Renames a file so that it is out of the way, never over another.
fn set_aside(path: &Path) -> Result<PathBuf, String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    for n in 0.. {
        let aside = path.with_extension(if n == 0 { format!("aside-{now}") } else { format!("aside-{now}-{n}") });
        if !exists(&aside)? {
            std::fs::rename(path, &aside).map_err(|error| format!("{}: {error}", path.display()))?;
            return Ok(aside);
        }
    }
    unreachable!("a free name is found")
}

fn exists(path: &Path) -> Result<bool, String> {
    path.try_exists().map_err(|error| format!("{}: {error}", path.display()))
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &[u8]) -> Result<[u8; 32], String> {
    let digit = |c: u8| char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let bytes: Option<Vec<u8>> =
        text.chunks(2).map(|pair| Some(digit(pair[0])? << 4 | digit(*pair.get(1)?)?)).collect();
    bytes.and_then(|bytes| bytes.try_into().ok()).ok_or_else(|| "a key that is not one in the key store".to_owned())
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::BTreeMap};

    use super::*;

    const SERVER: &str = "https://login.x.example";

    #[derive(Default)]
    struct Memory(RefCell<BTreeMap<String, Vec<u8>>>);

    impl Keys for Memory {
        fn get(&self, account: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.borrow().get(account).cloned())
        }

        fn set(&self, account: &str, key: &[u8]) -> Result<(), String> {
            self.0.borrow_mut().insert(account.to_owned(), key.to_vec());
            Ok(())
        }
    }

    fn directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("kernoid-tui-vaults-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// A store as 0.10.0 left it.
    fn old_store(directory: &Path, username: &str, key: [u8; 32], keys: &Memory) -> (PathBuf, Vec<u8>) {
        let path = directory.join(old_file_name(username));
        let (mut streams, mut sealed) = sealed::Sealed::open(&path, key, DEVICE, None).unwrap();
        sealed.save(&mut streams).unwrap();
        keys.set(username, to_hex(&key).as_bytes()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    }

    fn files(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn new_path(directory: &Path, origin: &str, username: &str) -> PathBuf {
        directory.join(file_name(&format!("{origin} {username}")))
    }

    #[test]
    fn a_store_of_the_old_name_moves_with_its_key() {
        let directory = directory("moves");
        let keys = Memory::default();
        let (old, bytes) = old_store(&directory, "a.b@x.example", [7; 32], &keys);
        let (_, note) = open(&directory, SERVER, "a.b@x.example", &keys).unwrap();
        assert_eq!(note, None);
        assert!(!old.exists());
        assert_eq!(std::fs::read(new_path(&directory, SERVER, "a.b@x.example")).unwrap(), bytes, "the same store");
        // And stays the store from then on.
        assert_eq!(open(&directory, SERVER, "a.b@x.example", &keys).unwrap().1, None);
        assert_eq!(files(&directory).len(), 1);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn accounts_of_one_old_name_do_not_take_each_others_store() {
        let directory = directory("apart");
        let keys = Memory::default();
        keys.set("a-b@x.example", to_hex(&[8; 32]).as_bytes()).unwrap();
        let (old, bytes) = old_store(&directory, "a.b@x.example", [7; 32], &keys);
        assert_eq!(old, directory.join(old_file_name("a-b@x.example")));
        assert_eq!(open(&directory, SERVER, "a-b@x.example", &keys).unwrap().1, None);
        assert_eq!(std::fs::read(&old).unwrap(), bytes, "it is the other's, and untouched");
        open(&directory, SERVER, "a.b@x.example", &keys).unwrap();
        assert_eq!(std::fs::read(new_path(&directory, SERVER, "a.b@x.example")).unwrap(), bytes);
        // The same address at another server has a file and a key of its own.
        open(&directory, "https://other.example", "a.b@x.example", &keys).unwrap();
        assert_ne!(
            new_path(&directory, SERVER, "a.b@x.example"),
            new_path(&directory, "https://other.example", "a.b@x.example")
        );
        let kept = |origin: &str| keys.get(&format!("{origin} a.b@x.example")).unwrap().unwrap();
        assert_ne!(kept(SERVER), kept("https://other.example"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_store_the_key_does_not_open_is_set_aside() {
        let directory = directory("aside");
        let keys = Memory::default();
        let path = new_path(&directory, SERVER, "a@x.example");
        let sealed = sealed::seal(&[1; 32], b"a store under a lost key");
        std::fs::write(&path, &sealed).unwrap();
        let (_, note) = open(&directory, SERVER, "a@x.example", &keys).unwrap();
        assert!(note.unwrap().contains("aside-"));
        let aside = files(&directory).into_iter().find(|name| name.contains("aside-")).unwrap();
        assert_eq!(std::fs::read(directory.join(aside)).unwrap(), sealed, "nothing is lost");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_store_that_cannot_be_read_stays_where_it_is() {
        let directory = directory("stays");
        let keys = Memory::default();
        keys.set(&format!("{SERVER} a@x.example"), to_hex(&[1; 32]).as_bytes()).unwrap();
        let path = new_path(&directory, SERVER, "a@x.example");
        // The key fits, but the database is none this version reads; a format of a later version.
        for bytes in [sealed::seal(&[1; 32], b"not a database at all"), b"KVS2 of a later version".to_vec()] {
            std::fs::write(&path, &bytes).unwrap();
            assert!(open(&directory, SERVER, "a@x.example", &keys).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(files(&directory).len(), 1);
        }
        // Not readable at all (a directory in its place), under the new name and under the old one.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(open(&directory, SERVER, "a@x.example", &keys).is_err());
        assert!(path.is_dir());
        std::fs::rename(&path, directory.join(old_file_name("a@x.example"))).unwrap();
        assert!(open(&directory, SERVER, "a@x.example", &keys).is_err(), "no new store beside an unread old one");
        assert_eq!(files(&directory).len(), 1);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn keys_are_64_hexadecimal_digits() {
        assert_eq!(from_hex(to_hex(&[0xa5; 32]).as_bytes()), Ok([0xa5; 32]));
        for wrong in ["", "a5", &"a5".repeat(33), &"g5".repeat(32), &"a".repeat(63)] {
            assert!(from_hex(wrong.as_bytes()).is_err(), "{wrong}");
        }
    }
}
