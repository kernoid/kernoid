// SPDX-License-Identifier: MIT
//! The store: a device's spaces of streams in SQLite – part of kernoid's foundation (KPR 0010) – and a program's
//! settings. The bytes of originals are not here but in `kernoid-blob`.
//!
//! One database holds all spaces of a device. Every event and record is kept in its canonical encoding – the form it is
//! hashed and passed on in. The store knows the frame of events, not their kinds; a program builds its own views on them.
//!
//! What the engine keeps is the trait [`streams::StreamBackend`]: [`Store`] keeps it in SQLite, on a device (the feature
//! `sqlite`); a server that is a node of a space keeps it in PostgreSQL (`kernoid-relay`'s module `node`).

pub mod streams;

#[cfg(feature = "sqlite")]
use std::path::Path;

use kernoid_base::SpaceId;
use kernoid_base::log::EventError;
/// The SQLite binding of the store, for programs that keep tables of their own beside it ([`Store::connection`]).
#[cfg(feature = "sqlite")]
pub use rusqlite;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};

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
    /// A database of a later version of the schema.
    #[error("the database has schema version {0}, this version knows up to {SCHEMA_VERSION}")]
    Version(i64),
}

/// The version of the schema, kept in `user_version`.
pub const SCHEMA_VERSION: i64 = 3;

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
}

#[cfg(feature = "sqlite")]
impl Store {
    /// Opens the database file at `path`, creating it if needed.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;
        Self::prepare(connection)
    }

    /// Opens the database file at `path` encrypted as a whole with SQLCipher under a raw 256-bit `key`, creating it
    /// if needed. A wrong key, or a file that is not encrypted, fails here – with the error of the database ("file is
    /// not a database") – before anything is read.
    #[cfg(feature = "sqlcipher")]
    pub fn open_encrypted(path: &Path, key: &[u8; 32]) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        // A raw key in hexadecimal: SQLCipher uses it as it is, without deriving it from a passphrase.
        connection.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))?;
        connection.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get::<_, i64>(0))?;
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;
        Self::prepare(connection)
    }

    /// A store in memory, gone when dropped – for tests.
    pub fn in_memory() -> Result<Self, StoreError> {
        Self::prepare(Connection::open_in_memory()?)
    }

    /// A store in memory with what `bytes` holds – a whole database as [`Store::to_bytes`] gave it –, brought to this
    /// version. Where a program keeps it elsewhere than in a file: a web page's IndexedDB.
    #[cfg(feature = "serialize")]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        let mut connection = Connection::open_in_memory()?;
        connection.deserialize_read_exact(rusqlite::MAIN_DB, bytes, bytes.len(), false)?;
        Self::prepare(connection)
    }

    /// The whole database, to keep it elsewhere than in a file.
    #[cfg(feature = "serialize")]
    pub fn to_bytes(&mut self) -> Result<Vec<u8>, StoreError> {
        Ok(self.connection.serialize(rusqlite::MAIN_DB)?.to_vec())
    }

    fn prepare(connection: Connection) -> Result<Self, StoreError> {
        connection.execute_batch("PRAGMA foreign_keys = ON;")?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::Version(version));
        }
        connection.execute_batch(SCHEMA)?;
        // Version 2: the tables of streams (KPR 0012), added beside those of 1.
        connection.execute_batch(streams::SCHEMA)?;
        // Version 3: the outbox of streams – what waits for the relay.
        connection.execute_batch(streams::OUTBOX)?;
        connection.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
        Ok(Store { connection })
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

    use super::*;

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
        assert_eq!(version, 3);
        let kept: i64 =
            store.connection().query_row("SELECT count(*) FROM stream_events", [], |row| row.get(0)).unwrap();
        assert_eq!(kept, 1, "what was there stays");
        let stream: kernoid_crypt::stream::StreamId = kernoid_crypt::stream::StreamId::generate();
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
