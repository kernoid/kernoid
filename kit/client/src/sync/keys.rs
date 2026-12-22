// SPDX-License-Identifier: MIT
//! Where a device keeps the key its store of keys is sealed with (KPR 0012, 22): in the system's key store, in a file
//! beside it, or nowhere – sealed itself with a passphrase that is asked for.
//!
//! `space.db` is sealed with a random key ([`Store::open_sealed`](kernoid_spaces::store::Store::open_sealed)). Which of
//! the three holds that key is noted in `device.db`, always **after** the key was saved and read back, and always
//! **before** anything is sealed with it: a break at any point leaves a store that opens.

use std::path::Path;
use std::sync::Arc;

use kernoid_codec::base64::STANDARD;
use kernoid_crypt::password::{Cost, derive};
use kernoid_crypt::seal::{self, Key};
use serde::{Deserialize, Serialize};

use super::state::State;
use super::{Error, Result};

/// The file with the key, and the one with the key sealed with a passphrase.
const FILE: &str = "key";
const WRAPPED: &str = "key.sealed";
/// What is noted in `device.db`: where the key is, and its name in the key store.
const NOTED: &str = "key";
const NAME: &str = "key-name";
/// What a key sealed with a passphrase is bound to.
const CONTEXT: &[u8] = b"kernoid folder key v1";
/// The service the keys belong to in the system's key store.
#[cfg(feature = "keystore")]
const SERVICE: &str = "kernoid-folder";

/// Where the key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Keep {
    /// In the system's key store.
    System,
    /// In a file only the user can read: whoever can read the device's directory can read the space.
    File,
    /// Sealed with a passphrase, asked for whenever the device is opened.
    Passphrase,
}

impl Keep {
    fn name(self) -> &'static str {
        match self {
            Keep::System => "system",
            Keep::File => "file",
            Keep::Passphrase => "passphrase",
        }
    }
}

impl std::str::FromStr for Keep {
    type Err = Error;

    fn from_str(name: &str) -> Result<Keep> {
        [Keep::System, Keep::File, Keep::Passphrase]
            .into_iter()
            .find(|keep| keep.name() == name)
            .ok_or_else(|| Error::State(format!("a key is kept in: system, file or passphrase, not {name}")))
    }
}

/// A key store, by the name of what is kept in it.
pub trait KeyStore: Send + Sync {
    fn get(&self, name: &str) -> std::result::Result<Option<Vec<u8>>, String>;
    fn set(&self, name: &str, secret: &[u8]) -> std::result::Result<(), String>;
    fn delete(&self, name: &str) -> std::result::Result<(), String>;
}

#[cfg(feature = "keystore")]
struct System;

#[cfg(feature = "keystore")]
impl KeyStore for System {
    fn get(&self, name: &str) -> std::result::Result<Option<Vec<u8>>, String> {
        crate::keystore::get(SERVICE, name)
    }

    fn set(&self, name: &str, secret: &[u8]) -> std::result::Result<(), String> {
        crate::keystore::set(SERVICE, name, secret)
    }

    fn delete(&self, name: &str) -> std::result::Result<(), String> {
        crate::keystore::delete(SERVICE, name)
    }
}

type Asked = dyn Fn(bool) -> std::result::Result<String, String> + Send + Sync;

/// How a program reaches a device's key, and where it wants it kept.
#[derive(Clone)]
pub struct Keys {
    keep: Option<Keep>,
    system: Option<Arc<dyn KeyStore>>,
    passphrase: Option<Arc<Asked>>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys").field("keep", &self.keep).finish_non_exhaustive()
    }
}

impl Default for Keys {
    /// The system's key store (with the feature `keystore`), for a new device or one whose keys were not sealed yet: if
    /// there is none to be had, a file. Wherever a key is already, it stays.
    fn default() -> Self {
        #[cfg(feature = "keystore")]
        let system: Option<Arc<dyn KeyStore>> = Some(Arc::new(System));
        #[cfg(not(feature = "keystore"))]
        let system = None;
        Keys { keep: None, system, passphrase: None }
    }
}

impl Keys {
    /// Keeps the key there and nowhere else: moved, if it is in another place.
    pub fn keep(mut self, keep: Keep) -> Self {
        self.keep = Some(keep);
        self
    }

    /// Another key store than the system's.
    pub fn store(mut self, store: Arc<dyn KeyStore>) -> Self {
        self.system = Some(store);
        self
    }

    /// How the passphrase is asked for, once it is needed; with `true`, for a new one.
    pub fn passphrase(
        mut self,
        ask: impl Fn(bool) -> std::result::Result<String, String> + Send + Sync + 'static,
    ) -> Self {
        self.passphrase = Some(Arc::new(ask));
        self
    }

    /// The key of the device whose settings these are, and where it is: made at first, moved if it is to be elsewhere.
    pub(super) fn unlock(&self, dir: &Path, settings: &State) -> Result<(Key, Keep)> {
        let Some(noted) = settings.meta(NOTED)? else {
            let key = Key::random().map_err(failed)?;
            let keep = match self.keep {
                Some(keep) => self.save(dir, settings, &key, keep).map(|()| keep)?,
                None if self.save(dir, settings, &key, Keep::System).is_ok() => Keep::System,
                None => self.save(dir, settings, &key, Keep::File).map(|()| Keep::File)?,
            };
            return Ok((key, keep));
        };
        let noted: Keep = noted.parse()?;
        let key = self.read(dir, settings, noted)?;
        match self.keep.filter(|keep| *keep != noted) {
            None => Ok((key, noted)),
            Some(keep) => {
                self.save(dir, settings, &key, keep)?;
                // It is there, was read back, and is noted: the other place is left.
                match noted {
                    Keep::System => self.system()?.delete(&self.name(settings)?).map_err(failed)?,
                    Keep::File => std::fs::remove_file(dir.join(FILE))?,
                    Keep::Passphrase => std::fs::remove_file(dir.join(WRAPPED))?,
                }
                Ok((key, keep))
            }
        }
    }

    fn system(&self) -> Result<&dyn KeyStore> {
        self.system.as_deref().ok_or_else(|| failed("this program knows no key store of the system"))
    }

    fn asked(&self, new: bool) -> Result<String> {
        let ask = self.passphrase.as_ref().ok_or_else(|| failed("a passphrase is needed, and nobody can be asked"))?;
        let given = ask(new).map_err(Error::State)?;
        if given.is_empty() {
            return Err(failed("an empty passphrase protects nothing"));
        }
        Ok(given)
    }

    /// The device's name in the key store: random, so that nothing is told by it and nobody else's is taken.
    fn name(&self, settings: &State) -> Result<String> {
        if let Some(name) = settings.meta(NAME)? {
            return Ok(name);
        }
        let name = kernoid_codec::hex::encode(kernoid_base::random::<16>());
        settings.set_meta(NAME, &name)?;
        Ok(name)
    }

    /// Saves the key, reads it back and only then notes where it is.
    fn save(&self, dir: &Path, settings: &State, key: &Key, keep: Keep) -> Result<()> {
        match keep {
            Keep::System => {
                let store = self.system()?;
                let name = self.name(settings)?;
                store.set(&name, kernoid_codec::hex::encode(key.as_bytes()).as_bytes()).map_err(failed)?;
            }
            Keep::File => write(&dir.join(FILE), &format!("{}\n", kernoid_codec::hex::encode(key.as_bytes())))?,
            Keep::Passphrase => {
                let passphrase = self.asked(true)?;
                let salt: [u8; 16] = kernoid_base::random();
                let cost = Cost::PROTECTED_KEY;
                let outer = Key::from_bytes(*derive(passphrase.as_bytes(), &salt, cost).map_err(failed)?);
                let wrapped = Wrapped {
                    salt: STANDARD.encode(salt),
                    memory_kib: cost.memory_kib,
                    passes: cost.passes,
                    lanes: cost.lanes,
                    key: STANDARD.encode(&seal::seal(&outer, CONTEXT, key.as_bytes()).map_err(failed)?),
                };
                write(&dir.join(WRAPPED), &format!("{}\n", serde_json::to_string(&wrapped).map_err(failed)?))?;
                if unwrap(dir, &passphrase)?.as_bytes() != key.as_bytes() {
                    return Err(failed("the key did not come back as it was saved"));
                }
            }
        }
        if keep != Keep::Passphrase && self.read(dir, settings, keep)?.as_bytes() != key.as_bytes() {
            return Err(failed("the key did not come back as it was saved"));
        }
        settings.set_meta(NOTED, keep.name())
    }

    fn read(&self, dir: &Path, settings: &State, keep: Keep) -> Result<Key> {
        let lost = "without it this device's keys cannot be read. The folder is as it was: remove the device on another \
                    one and invite it anew";
        match keep {
            Keep::System => {
                let found = self.system()?.get(&self.name(settings)?).map_err(|why| {
                    failed(format!("the device's key is in the system's key store, which does not give it out: {why}"))
                })?;
                let found = found.ok_or_else(|| {
                    failed(format!("the device's key is no longer in the system's key store; {lost}"))
                })?;
                let text = String::from_utf8(found).map_err(|_| failed("the key in the key store is not one"))?;
                Key::from_hex(&text).map_err(failed)
            }
            Keep::File => {
                let path = dir.join(FILE);
                private(&path)?;
                let text = std::fs::read_to_string(&path)
                    .map_err(|error| failed(format!("the device's key in {}: {error}; {lost}", path.display())))?;
                Key::from_hex(&text).map_err(failed)
            }
            Keep::Passphrase => unwrap(dir, &self.asked(false)?),
        }
    }
}

/// A key sealed with a passphrase, as its file says.
#[derive(Serialize, Deserialize)]
struct Wrapped {
    salt: String,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    key: String,
}

fn unwrap(dir: &Path, passphrase: &str) -> Result<Key> {
    let path = dir.join(WRAPPED);
    let text = std::fs::read_to_string(&path)
        .map_err(|error| failed(format!("the device's sealed key in {}: {error}", path.display())))?;
    let wrapped: Wrapped = serde_json::from_str(&text).map_err(failed)?;
    let bytes = |text: &str| STANDARD.decode(text).map_err(|_| failed("the device's sealed key is damaged"));
    let cost = Cost { memory_kib: wrapped.memory_kib, passes: wrapped.passes, lanes: wrapped.lanes };
    let outer = Key::from_bytes(*derive(passphrase.as_bytes(), &bytes(&wrapped.salt)?, cost).map_err(failed)?);
    let key = seal::open(&outer, CONTEXT, &bytes(&wrapped.key)?).map_err(|_| failed("that is not the passphrase"))?;
    Key::from_slice(&key).ok_or_else(|| failed("the device's sealed key is damaged"))
}

/// Writes a file only the user can read, whole or not at all.
fn write(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let making = path.with_extension("new");
    let _ = std::fs::remove_file(&making);
    let mut options = std::fs::File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&making)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&making, path)?;
    // What is sealed with it comes after it on the disk, also if the power goes.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Fails if others than the user can read or change a file.
fn private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path)
        && std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0
    {
        let path = path.display();
        return Err(failed(format!("others can read the device's key: chmod 600 {path}, if nobody has")));
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::State(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use kernoid_spaces::store::Store;

    use super::super::device::{Answer, Device, Question, Setup, ask};
    use super::*;

    /// A key store in memory, which can be out of reach.
    #[derive(Default)]
    struct Kept(Mutex<BTreeMap<String, Vec<u8>>>, AtomicBool);

    impl KeyStore for Kept {
        fn get(&self, name: &str) -> std::result::Result<Option<Vec<u8>>, String> {
            if self.1.load(Ordering::SeqCst) {
                return Err("no key store here".into());
            }
            Ok(self.0.lock().unwrap().get(name).cloned())
        }

        fn set(&self, name: &str, secret: &[u8]) -> std::result::Result<(), String> {
            self.get(name)?;
            self.0.lock().unwrap().insert(name.to_owned(), secret.to_vec());
            Ok(())
        }

        fn delete(&self, name: &str) -> std::result::Result<(), String> {
            self.get(name)?;
            self.0.lock().unwrap().remove(name);
            Ok(())
        }
    }

    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Place {
            let path = std::env::temp_dir().join(format!("kernoid-keys-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Place(path)
        }

        fn device(&self) -> PathBuf {
            self.0.join("device")
        }

        fn setup(&self, keys: &Keys) -> Setup {
            Setup { folder: self.0.join("folder"), device: "one".into(), keys: keys.clone(), ..Setup::default() }
        }

        fn sealed(&self) -> bool {
            matches!(Store::open(&self.device().join("space.db")), Err(kernoid_spaces::store::StoreError::Sealed))
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn kept(place: &Place, keys: &Keys) -> Result<Keep> {
        let Answer::Status(status) = ask(&place.device(), &Question::Status, keys)? else { panic!() };
        assert!(status.member);
        Ok(status.key.unwrap())
    }

    #[test]
    fn the_key_is_in_the_key_store_and_moves_when_told() {
        let place = Place::new("moves");
        let store = Arc::new(Kept::default());
        let keys = Keys::default().store(store.clone());
        drop(Device::found(&place.device(), &place.setup(&keys), "Shared").unwrap());
        assert_eq!(kept(&place, &keys).unwrap(), Keep::System);
        assert!(place.sealed() && !place.device().join(FILE).exists());
        assert_eq!(store.0.lock().unwrap().len(), 1);

        // Out of reach: said, and nothing is made anew.
        store.1.store(true, Ordering::SeqCst);
        assert!(kept(&place, &keys).unwrap_err().to_string().contains("no key store here"));
        assert!(kept(&place, &keys.clone().keep(Keep::File)).is_err());
        assert!(!place.device().join(FILE).exists());
        store.1.store(false, Ordering::SeqCst);

        let asked = Arc::new(Mutex::new(Vec::new()));
        let phrase = |given: &'static str| {
            let asked = asked.clone();
            keys.clone().passphrase(move |new| {
                asked.lock().unwrap().push(new);
                Ok(given.to_owned())
            })
        };
        assert_eq!(kept(&place, &phrase("a long one").keep(Keep::Passphrase)).unwrap(), Keep::Passphrase);
        assert!(store.0.lock().unwrap().is_empty(), "it is in one place");
        assert_eq!(kept(&place, &phrase("a long one")).unwrap(), Keep::Passphrase);
        assert_eq!(*asked.lock().unwrap(), [true, false]);
        assert!(kept(&place, &phrase("another")).unwrap_err().to_string().contains("not the passphrase"));
        assert!(kept(&place, &keys).unwrap_err().to_string().contains("nobody can be asked"));

        assert_eq!(kept(&place, &phrase("a long one").keep(Keep::File)).unwrap(), Keep::File);
        assert!(!place.device().join(WRAPPED).exists());
        assert_eq!(kept(&place, &Keys::default()).unwrap(), Keep::File);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = place.device().join(FILE);
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
            std::fs::set_permissions(&file, PermissionsExt::from_mode(0o640)).unwrap();
            assert!(kept(&place, &Keys::default()).unwrap_err().to_string().contains("others can read"));
        }
    }

    #[test]
    fn without_a_key_store_it_is_a_file_unless_told_otherwise() {
        let place = Place::new("none");
        let store = Arc::new(Kept::default());
        store.1.store(true, Ordering::SeqCst);
        let keys = Keys::default().store(store);
        let only = place.setup(&keys.clone().keep(Keep::System));
        assert!(Device::found(&place.device(), &only, "Shared").is_err());
        assert!(!Device::is_there(&place.device()));
        drop(Device::found(&place.device(), &place.setup(&keys), "Shared").unwrap());
        assert_eq!(kept(&place, &keys).unwrap(), Keep::File);
    }

    /// The first devices had their `space.db` unsealed.
    #[test]
    fn a_folder_from_before_is_taken_over() {
        let place = Place::new("before");
        let (dir, keys) = (place.device(), Keys::default().keep(Keep::File));
        drop(Device::found(&dir, &place.setup(&keys), "Shared").unwrap());
        // As it was: the same space in an open store, and no word of a key.
        let space = {
            let settings = State::open(&dir.join("device.db")).unwrap();
            for name in ["space.db", "space.db-wal", "space.db-shm", "folder.db", "folder.db-wal"] {
                let _ = std::fs::remove_file(dir.join(name));
            }
            std::fs::remove_file(dir.join(FILE)).unwrap();
            let store = Store::open(&dir.join("space.db")).unwrap();
            let mut streams = kernoid_spaces::vault::open(store, "one", None).unwrap();
            let space = kernoid_spaces::vault::found_among_peers(&mut streams, Some("one"), None, "Old").unwrap();
            settings.set_meta("space", &space.to_string()).unwrap();
            settings.forget_meta(NOTED).unwrap();
            space
        };
        // A break after the key was noted and before the store was sealed.
        {
            let settings = State::open(&dir.join("device.db")).unwrap();
            Keys::default().keep(Keep::File).unlock(&dir, &settings).unwrap();
        }
        assert!(!place.sealed());
        assert_eq!(kept(&place, &Keys::default()).unwrap(), Keep::File);
        assert!(place.sealed());
        let Answer::Status(status) = ask(&dir, &Question::Status, &Keys::default()).unwrap() else { panic!() };
        assert_eq!(status.name.as_deref(), Some("Old"), "{space}");
    }

    #[test]
    fn a_lost_key_is_said_and_never_replaced() {
        let place = Place::new("lost");
        let keys = Keys::default().keep(Keep::File);
        drop(Device::found(&place.device(), &place.setup(&keys), "Shared").unwrap());
        std::fs::remove_file(place.device().join(FILE)).unwrap();
        assert!(kept(&place, &keys).unwrap_err().to_string().contains("invite it anew"));
        assert!(!place.device().join(FILE).exists());
    }
}
