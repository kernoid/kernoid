// SPDX-License-Identifier: MIT
//! The store: a device's spaces of streams in SQLite – part of kernoid's foundation (KPR 0012) – and a program's
//! settings. The bytes of originals are not here but in `kernoid-blob`.
//!
//! One database holds all spaces of a device. Every event and record is kept in its canonical encoding – the form it is
//! hashed and passed on in. The store knows the frame of events, not their kinds; a program builds its own views on them.
//!
//! What the engine keeps is the trait [`streams::StreamBackend`]: [`Store`] keeps it in SQLite, on a device (the feature
//! `sqlite`); a server that is a node of a space keeps it in PostgreSQL (`kernoid-relay`'s module `node`).

#[cfg(feature = "sqlite")]
pub(crate) mod peers;
pub mod streams;

#[cfg(feature = "sqlite")]
use std::path::Path;

#[cfg(feature = "sqlite")]
use std::borrow::Cow;

use kernoid_base::SpaceId;
use kernoid_base::log::EventError;
#[cfg(feature = "sqlite")]
use kernoid_base::{base64url, from_base64url};
#[cfg(feature = "sqlite")]
use kernoid_crypt::seal::{self, Key};
/// The SQLite binding of the store, for programs that keep tables of their own beside it ([`Store::connection`]).
#[cfg(feature = "sqlite")]
pub use rusqlite;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

/// Why the store failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database.
    #[cfg(feature = "sqlite")]
    #[error("database: {0}")]
    Database(#[from] rusqlite::Error),
    /// The store of another backend – a server's database.
    #[error("store: {0}")]
    Backend(String),
    /// A name of a schema in PostgreSQL that is not a plain one.
    #[error("{0:?} is not a name of a schema: a–z, 0–9 and _, starting with a letter, at most 63")]
    Schema(String),
    /// A stored event could not be read – the database was changed from outside.
    #[error("stored event of space {space}: {error}")]
    Event {
        /// The space.
        space: SpaceId,
        /// What was wrong.
        error: EventError,
    },
    /// A stored record of a roster could not be read, or the records do not form a valid roster.
    #[error("roster of space {space}: {error}")]
    Record {
        /// The space.
        space: SpaceId,
        /// What was wrong.
        error: String,
    },
    /// A stored identity that is not one – the database was changed from outside.
    #[error("stored identity {0:?} is not valid")]
    Identity(String),
    /// A sealed store opened without a key ([`Store::open_sealed`]).
    #[cfg(feature = "sqlite")]
    #[error("the store is sealed: it opens only with its key")]
    Sealed,
    /// A sealed store opened with another key than its own, or changed from outside.
    #[cfg(feature = "sqlite")]
    #[error("{0} in the sealed store does not open with this key")]
    Key(&'static str),
    /// Sealing failed: the operating system gave no random numbers.
    #[cfg(feature = "sqlite")]
    #[error("sealing: {0}")]
    Seal(kernoid_crypt::seal::SealError),
    /// A database of a later version of the schema.
    #[error("the database has schema version {0}, this version knows up to {SCHEMA_VERSION}")]
    Version(i64),
}

/// The version of the schema, kept in `user_version`.
pub const SCHEMA_VERSION: i64 = 6;

#[cfg(feature = "sqlite")]
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS settings (
    space TEXT NOT NULL,          -- '' for settings of the device
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (space, key)
) STRICT;
";

/// The settings of a program and its spaces. [`Store`] keeps them in SQLite.
pub trait Backend: std::fmt::Debug + Send {
    /// A setting of a space, or of the device when `space` is none.
    fn setting(&self, space: Option<&SpaceId>, key: &str) -> Result<Option<String>, StoreError>;

    /// Sets a setting of a space, or of the device when `space` is none.
    fn set_setting(&self, space: Option<&SpaceId>, key: &str, value: &str) -> Result<(), StoreError>;
}

/// The store of a device.
#[cfg(feature = "sqlite")]
#[derive(Debug)]
pub struct Store {
    connection: Connection,
    /// What seals the secrets of the spaces, if the program gave a key.
    key: Option<Key>,
    /// Where a store in memory is written to ([`Store::written_with`]).
    #[cfg(feature = "serialize")]
    writer: Option<Writer>,
}

/// Takes a store's bytes to where they are kept.
#[cfg(feature = "serialize")]
type Write = dyn Fn(&[u8]) -> Result<(), String> + Send;

/// Writes a whole database somewhere.
#[cfg(feature = "serialize")]
struct Writer(Box<Write>);

#[cfg(feature = "serialize")]
impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Writer")
    }
}

/// Opens the database file at `path`, creating it if needed, and keeps it from others: only its owner reads it. SQLite
/// gives the files beside it (`-wal`, `-shm`) the same permissions.
#[cfg(feature = "sqlite")]
fn connect(path: &Path) -> Result<Connection, StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let named =
            path.to_str().is_none_or(|text| !text.is_empty() && !text.starts_with(':') && !text.starts_with("file:"));
        if named {
            // Made here, so that it is never readable by others. What goes wrong SQLite says below.
            let _ = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
            // One of before, and what lies beside it.
            for beside in ["", "-wal", "-shm"] {
                let mut file = path.as_os_str().to_owned();
                file.push(beside);
                if let Ok(held) = std::fs::metadata(&file)
                    && held.is_file()
                    && held.permissions().mode() & 0o077 != 0
                {
                    let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
    Ok(Connection::open(path)?)
}

/// The device's setting that marks a store as sealed: a known text, sealed with its key.
#[cfg(feature = "sqlite")]
const SEALED: &str = "kernoid_sealed";

#[cfg(feature = "sqlite")]
impl Store {
    /// Opens the database file at `path`, creating it if needed – for its owner alone: it holds the keys of the spaces.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = connect(path)?;
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;
        Self::prepare(connection, None)
    }

    /// Opens the database file at `path`, creating it if needed, with a key the program keeps apart from it – in the
    /// operating system's key store: the secrets of the spaces are sealed under it ([`kernoid_crypt::seal`]), bound to
    /// what they are and where they belong – the seeds of the device and its person, the keys of streams, the events
    /// read and what waits in the outbox. Rosters, records (sealed with the streams' keys), positions and a program's
    /// own settings and tables stay as they are; to hide those too, seal the whole file (`vault::sealed`, or
    /// `sqlcipher`).
    ///
    /// A store that was open until now is sealed here, once. From then on it opens only so: [`Store::open`] refuses it
    /// ([`StoreError::Sealed`]), and another key is refused before anything is read ([`StoreError::Key`]).
    pub fn open_sealed(path: &Path, key: Key) -> Result<Self, StoreError> {
        let connection = connect(path)?;
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;
        Self::prepare(connection, Some(key))
    }

    /// Opens the database file at `path` encrypted as a whole with SQLCipher under a raw 256-bit `key`, creating it
    /// if needed. A wrong key, or a file that is not encrypted, fails here – with the error of the database ("file is
    /// not a database") – before anything is read.
    #[cfg(feature = "sqlcipher")]
    pub fn open_encrypted(path: &Path, key: &[u8; 32]) -> Result<Self, StoreError> {
        let connection = connect(path)?;
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        // A raw key in hexadecimal: SQLCipher uses it as it is, without deriving it from a passphrase.
        connection.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))?;
        connection.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get::<_, i64>(0))?;
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;
        Self::prepare(connection, None)
    }

    /// A store in memory, gone when dropped – for tests.
    pub fn in_memory() -> Result<Self, StoreError> {
        Self::prepare(Connection::open_in_memory()?, None)
    }

    /// A store in memory with what `bytes` holds – a whole database as [`Store::to_bytes`] gave it –, brought to this
    /// version. Where a program keeps it elsewhere than in a file: a web page's IndexedDB.
    #[cfg(feature = "serialize")]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        let mut connection = Connection::open_in_memory()?;
        connection.deserialize_read_exact(rusqlite::MAIN_DB, bytes, bytes.len(), false)?;
        Self::prepare(connection, None)
    }

    /// The whole database, to keep it elsewhere than in a file.
    #[cfg(feature = "serialize")]
    pub fn to_bytes(&mut self) -> Result<Vec<u8>, StoreError> {
        Ok(self.connection.serialize(rusqlite::MAIN_DB)?.to_vec())
    }

    /// A store in memory writes itself with `write` – which gets the whole database, as [`Store::to_bytes`] – before the
    /// engine sends what cannot be done over without what it just kept ([`streams::StreamBackend::persist`]). The program
    /// goes on writing it after its own changes.
    #[cfg(feature = "serialize")]
    pub fn written_with(&mut self, write: impl Fn(&[u8]) -> Result<(), String> + Send + 'static) {
        self.writer = Some(Writer(Box::new(write)));
    }

    /// Writes a store in memory where it is kept, if the program said how.
    pub(crate) fn write_out(&mut self) -> Result<(), StoreError> {
        #[cfg(feature = "serialize")]
        if self.writer.is_some() {
            let bytes = self.to_bytes()?;
            if let Some(writer) = &self.writer {
                (writer.0)(&bytes).map_err(StoreError::Backend)?;
            }
        }
        Ok(())
    }

    fn prepare(connection: Connection, key: Option<Key>) -> Result<Self, StoreError> {
        connection.execute_batch("PRAGMA foreign_keys = ON;")?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::Version(version));
        }
        if version < SCHEMA_VERSION {
            Self::upgrade(&connection)?;
        }
        let mut store = Store {
            connection,
            key,
            #[cfg(feature = "serialize")]
            writer: None,
        };
        match (Backend::setting(&store, None, SEALED)?, &store.key) {
            (None, None) => {}
            (Some(_), None) => return Err(StoreError::Sealed),
            (Some(mark), Some(_)) => {
                store.unseal_text("the mark", &["mark"], &mark)?;
            }
            (None, Some(_)) => store.seal_all()?,
        }
        Ok(store)
    }

    /// Brings the schema to this version, all of it or nothing: a store is never left between two versions.
    fn upgrade(connection: &Connection) -> Result<(), StoreError> {
        // Writing from the start, so that of two programs opening one store the second waits and finds it done.
        let step = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        step.execute_batch(SCHEMA)?;
        // Version 2: the tables of streams (KPR 0012), added beside those of 1.
        step.execute_batch(streams::SCHEMA)?;
        // Version 3: the outbox of streams – what waits for the relay.
        step.execute_batch(streams::OUTBOX)?;
        // Version 4: streams that wait to be purged.
        if step.prepare("SELECT purging FROM streams").is_err() {
            step.execute_batch(streams::PURGING)?;
        }
        // Version 5: spaces among peers.
        step.execute_batch(peers::SCHEMA)?;
        // Version 6: how large the parts of originals are that were fetched from others.
        if step.prepare("SELECT size FROM peer_originals").is_err() {
            step.execute_batch(peers::SIZES)?;
        }
        step.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
        step.commit()?;
        Ok(())
    }

    fn context(parts: &[&str]) -> Vec<u8> {
        format!("kernoid-store\u{0}{}", parts.join("\u{0}")).into_bytes()
    }

    /// A value as it is kept: sealed, bound to `parts` – what it is and where it belongs –, if the store has a key.
    fn seal<'v>(&self, parts: &[&str], value: &'v [u8]) -> Result<Cow<'v, [u8]>, StoreError> {
        let Some(key) = &self.key else { return Ok(Cow::Borrowed(value)) };
        seal::seal(key, &Self::context(parts), value).map(Cow::Owned).map_err(StoreError::Seal)
    }

    /// A kept value in the clear; `what` names it in the error.
    fn unseal(&self, what: &'static str, parts: &[&str], kept: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        let Some(key) = &self.key else { return Ok(kept) };
        seal::open(key, &Self::context(parts), &kept)
            .map(|mut value| std::mem::take(&mut *value))
            .map_err(|_| StoreError::Key(what))
    }

    /// [`Store::seal`] for a column of text.
    fn seal_text(&self, parts: &[&str], value: &str) -> Result<String, StoreError> {
        Ok(match self.seal(parts, value.as_bytes())? {
            Cow::Borrowed(_) => value.to_owned(),
            Cow::Owned(sealed) => base64url(&sealed),
        })
    }

    fn unseal_text(&self, what: &'static str, parts: &[&str], kept: &str) -> Result<String, StoreError> {
        if self.key.is_none() {
            return Ok(kept.to_owned());
        }
        let sealed = from_base64url(kept).ok_or(StoreError::Key(what))?;
        String::from_utf8(self.unseal(what, parts, sealed)?).map_err(|_| StoreError::Key(what))
    }

    /// Seals what a store kept in the clear until now, all or nothing, and marks it.
    fn seal_all(&mut self) -> Result<(), StoreError> {
        // What was there in the clear is overwritten, not only unlinked.
        self.connection.execute_batch("PRAGMA secure_delete = ON;")?;
        let transaction = self.connection.unchecked_transaction()?;
        self.seal_streams()?;
        self.seal_peers()?;
        let mark = self.seal_text(&["mark"], "kernoid")?;
        self.set_setting(None, SEALED, &mark)?;
        transaction.commit()?;
        self.connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }

    /// The connection, for a program's own tables beside the core's schema – views to search, for example (0001: no
    /// general SQL layer in the core). They are in the same database, encrypted with it under `sqlcipher`. The core's
    /// own tables are written through the store only.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

#[cfg(feature = "sqlite")]
impl Backend for Store {
    fn setting(&self, space: Option<&SpaceId>, key: &str) -> Result<Option<String>, StoreError> {
        let space = space.map_or("", SpaceId::as_str);
        let value = self
            .connection
            .query_row("SELECT value FROM settings WHERE space = ?1 AND key = ?2", params![space, key], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(value)
    }

    fn set_setting(&self, space: Option<&SpaceId>, key: &str, value: &str) -> Result<(), StoreError> {
        let space = space.map_or("", SpaceId::as_str);
        self.connection.execute(
            "INSERT INTO settings (space, key, value) VALUES (?1, ?2, ?3)
             ON CONFLICT (space, key) DO UPDATE SET value = excluded.value",
            params![space, key, value],
        )?;
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::path::PathBuf;

    use kernoid_crypt::stream::{StreamId, StreamKey};

    use super::{streams::StreamBackend as _, *};

    fn space(n: u8) -> SpaceId {
        format!("0192f1e4-0000-7000-8000-0000000000{n:02x}").parse().unwrap()
    }

    /// A temporary folder, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("kernoid-spaces-store-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Scratch(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn settings_are_kept_per_space_and_survive_reopening() {
        let scratch = Scratch::new("settings");
        let file = scratch.0.join("spaces.sqlite");
        {
            let store = Store::open(&file).unwrap();
            store.set_setting(Some(&space(1)), "name", "Home").unwrap();
            store.set_setting(Some(&space(1)), "name", "Household").unwrap();
            store.set_setting(None, "device", "laptop").unwrap();
        }
        let store = Store::open(&file).unwrap();
        assert_eq!(store.setting(Some(&space(1)), "name").unwrap().as_deref(), Some("Household"));
        assert_eq!(store.setting(Some(&space(2)), "name").unwrap(), None);
        assert_eq!(store.setting(None, "name").unwrap(), None);
        assert_eq!(store.setting(None, "device").unwrap().as_deref(), Some("laptop"));
    }

    #[test]
    fn a_roster_grows_with_its_marks_or_not_at_all() {
        use kernoid_crypt::stream::{RosterRecord, StreamId, found};
        let (domain, space) = (kernoid_crypt::Domain::KERNOID, SpaceId::generate(1));
        let keys = kernoid_crypt::pq::HybridKeys::generate(domain);
        let founding = found(domain, &space, &keys, "one".parse().unwrap(), None, None).unwrap();
        let mut store = Store::in_memory().unwrap();
        store.add_roster_record(domain, &founding.record).unwrap();
        let (stream, inbox) = (StreamId::generate(), StreamId::generate());
        store.add_stream(&space, &stream, false).unwrap();
        store.add_stream(&space, &inbox, true).unwrap();
        let next = store.roster(domain, &space).unwrap().next(RosterRecord::blank(&space)).sign(&keys);
        let due = |store: &Store| -> Vec<_> {
            store.streams(&space).unwrap().into_iter().filter(|s| s.due).map(|s| s.stream).collect()
        };
        // The database breaks off at the marks.
        let full = "CREATE TEMP TRIGGER full BEFORE UPDATE ON streams BEGIN SELECT RAISE(ABORT, 'full'); END";
        store.connection().execute_batch(full).unwrap();
        assert!(store.add_roster_records(domain, &space, std::slice::from_ref(&next), true).is_err());
        store.connection().execute_batch("DROP TRIGGER full").unwrap();
        assert_eq!((store.roster(domain, &space).unwrap().records().len(), due(&store).len()), (1, 0));
        store.add_roster_records(domain, &space, &[next], true).unwrap();
        assert_eq!(store.roster(domain, &space).unwrap().records().len(), 2);
        assert_eq!(due(&store), [stream]);
    }

    #[cfg(unix)]
    #[test]
    fn a_store_is_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = Scratch::new("mode");
        let file = scratch.0.join("spaces.sqlite");
        let modes = || -> Vec<u32> {
            let files = std::fs::read_dir(&scratch.0).unwrap();
            files.map(|file| file.unwrap().metadata().unwrap().permissions().mode() & 0o777).collect()
        };
        {
            let store = Store::open(&file).unwrap();
            store.set_setting(None, "device", "laptop").unwrap();
            assert!(modes().len() > 1 && modes().iter().all(|mode| *mode == 0o600), "{:?}", modes());
        }
        // One made before.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let store = Store::open(&file).unwrap();
        assert!(modes().iter().all(|mode| *mode == 0o600), "{:?}", modes());
        assert_eq!(store.setting(None, "device").unwrap().as_deref(), Some("laptop"));
    }

    /// An upgrade that fails halfway leaves the store as it was.
    #[test]
    fn a_store_is_upgraded_whole_or_not_at_all() {
        let scratch = Scratch::new("halfway");
        let file = scratch.0.join("spaces.sqlite");
        let tables = |connection: &Connection| -> i64 {
            connection.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0)).unwrap()
        };
        let connection = Connection::open(&file).unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        // In the way of a step near the end.
        connection.execute_batch("CREATE VIEW peer_originals AS SELECT 1 AS x; PRAGMA user_version = 1;").unwrap();
        let before = tables(&connection);
        assert!(Store::open(&file).is_err());
        assert_eq!(tables(&connection), before);
        connection.execute_batch("DROP VIEW peer_originals;").unwrap();
        drop(connection);
        Store::open(&file).unwrap();
    }

    #[test]
    fn a_store_of_version_5_gets_the_sizes_of_originals() {
        let scratch = Scratch::new("version5");
        let file = scratch.0.join("spaces.sqlite");
        let old = "ALTER TABLE peer_originals DROP COLUMN size; PRAGMA user_version = 5;
                   INSERT INTO peer_originals (space, stream, hash) VALUES ('s', 't', 'h');";
        Store::open(&file).unwrap().connection().execute_batch(old).unwrap();
        let store = Store::open(&file).unwrap();
        let kept: i64 = store.connection().query_row("SELECT size FROM peer_originals", [], |row| row.get(0)).unwrap();
        assert_eq!(kept, 0);
    }

    #[test]
    fn a_store_of_version_2_gets_the_outbox() {
        let scratch = Scratch::new("version2");
        let file = scratch.0.join("spaces.sqlite");
        {
            // A store as 0.7.0 left it: the tables of 1 and 2, `user_version` 2.
            let connection = Connection::open(&file).unwrap();
            connection.execute_batch(SCHEMA).unwrap();
            connection.execute_batch(streams::SCHEMA).unwrap();
            connection.execute_batch("PRAGMA user_version = 2;").unwrap();
            connection
                .execute("INSERT INTO stream_events (space, stream, hash, canonical) VALUES ('s', 't', 'h', x'00')", [])
                .unwrap();
        }
        let store = Store::open(&file).unwrap();
        let version: i64 = store.connection().query_row("PRAGMA user_version", [], |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let kept: i64 =
            store.connection().query_row("SELECT count(*) FROM stream_events", [], |row| row.get(0)).unwrap();
        assert_eq!(kept, 1, "what was there stays");
        let stream = StreamId::generate();
        let first = store.enqueue(&space(1), &stream, "event", b"{}").unwrap();
        let second = store.enqueue(&space(1), &stream, "link", b"{}").unwrap();
        store.enqueue(&space(2), &stream, "event", b"{}").unwrap();
        store.set_outgoing_record(&space(1), first, Some(b"record")).unwrap();
        let outbox = store.outbox(&space(1)).unwrap();
        assert_eq!(outbox.iter().map(|o| o.seq).collect::<Vec<_>>(), vec![first, second]);
        assert_eq!(outbox[0].record.as_deref(), Some(&b"record"[..]));
        store.dequeue(&space(1), first).unwrap();
        assert_eq!(store.outbox(&space(1)).unwrap().len(), 1);
        assert_eq!(store.outbox(&space(2)).unwrap().len(), 1);
    }

    /// What a sealed store holds: the state with its seed, a key, an event, an entry of the outbox.
    fn fill(store: &Store, stream: &StreamId) {
        store.set_space_state(&space(1), r#"{"seed":"SECRET-SEED"}"#).unwrap();
        store.add_stream(&space(1), stream, false).unwrap();
        store.put_stream_key(&space(1), stream, 0, &StreamKey(*b"SECRET-KEY-SECRET-KEY-SECRET-KEY")).unwrap();
        store.add_stream_event(&space(1), stream, "h", b"SECRET-EVENT").unwrap();
        store.enqueue(&space(1), stream, "event", b"SECRET-OUTBOX").unwrap();
    }

    fn check(store: &Store, stream: &StreamId) {
        assert_eq!(store.space_state(&space(1)).unwrap().as_deref(), Some(r#"{"seed":"SECRET-SEED"}"#));
        assert_eq!(store.stream_keys(&space(1), stream).unwrap()[&0].0, *b"SECRET-KEY-SECRET-KEY-SECRET-KEY");
        assert_eq!(store.stream_events(&space(1), stream).unwrap(), [b"SECRET-EVENT"]);
        assert_eq!(store.outbox(&space(1)).unwrap()[0].payload, b"SECRET-OUTBOX");
    }

    /// Whether a secret of [`fill`] is readable in the files of a store.
    fn readable(folder: &Path) -> bool {
        std::fs::read_dir(folder)
            .unwrap()
            .any(|file| std::fs::read(file.unwrap().path()).unwrap().windows(7).any(|window| window == b"SECRET-"))
    }

    #[test]
    fn a_sealed_store_opens_only_with_its_key() {
        let scratch = Scratch::new("sealed");
        let file = scratch.0.join("spaces.sqlite");
        let stream = StreamId::generate();
        let key = || Key::from_bytes([7; 32]);
        {
            let store = Store::open_sealed(&file, key()).unwrap();
            fill(&store, &stream);
            check(&store, &stream);
            assert!(!readable(&scratch.0));
        }
        assert!(matches!(Store::open(&file), Err(StoreError::Sealed)));
        assert!(matches!(Store::open_sealed(&file, Key::from_bytes([8; 32])), Err(StoreError::Key(_))));
        let store = Store::open_sealed(&file, key()).unwrap();
        check(&store, &stream);
        // A sealed value stays where it was put: another stream's does not open here.
        store.connection().execute("UPDATE stream_keys SET generation = 1", []).unwrap();
        assert!(matches!(store.stream_keys(&space(1), &stream), Err(StoreError::Key(_))));
    }

    #[test]
    fn an_open_store_is_sealed_when_it_first_gets_a_key() {
        let scratch = Scratch::new("sealing");
        let file = scratch.0.join("spaces.sqlite");
        let stream = StreamId::generate();
        {
            let store = Store::open(&file).unwrap();
            fill(&store, &stream);
            check(&store, &stream);
        }
        assert!(readable(&scratch.0));
        let store = Store::open_sealed(&file, Key::from_bytes([7; 32])).unwrap();
        check(&store, &stream);
        assert!(!readable(&scratch.0), "nothing of it stays in the clear");
        drop(store);
        check(&Store::open_sealed(&file, Key::from_bytes([7; 32])).unwrap(), &stream);
    }

    #[test]
    fn a_later_schema_is_refused() {
        let scratch = Scratch::new("version");
        let file = scratch.0.join("spaces.sqlite");
        Connection::open(&file).unwrap().execute_batch("PRAGMA user_version = 99;").unwrap();
        assert!(matches!(Store::open(&file), Err(StoreError::Version(99))));
    }

    #[cfg(feature = "sqlcipher")]
    #[test]
    fn an_encrypted_store_opens_only_with_its_key() {
        let scratch = Scratch::new("encrypted");
        let file = scratch.0.join("spaces.sqlite");
        let key = [7u8; 32];
        {
            let store = Store::open_encrypted(&file, &key).unwrap();
            store.set_setting(None, "secret", "a word that must not be found").unwrap();
        }
        let bytes = std::fs::read(&file).unwrap();
        assert!(!bytes.windows(b"must not be found".len()).any(|w| w == b"must not be found"));
        assert!(!bytes.starts_with(b"SQLite format 3"));
        assert!(Store::open_encrypted(&file, &[8u8; 32]).is_err());
        assert!(Store::open(&file).is_err());
        let store = Store::open_encrypted(&file, &key).unwrap();
        assert_eq!(store.setting(None, "secret").unwrap().as_deref(), Some("a word that must not be found"));
    }
}
