// SPDX-License-Identifier: MIT
//! What a device keeps of a space among peers (KPR 0012, 16 to 22) beside what it keeps of every space: the roster's
//! records as they came, on and off the line; its arrival log – the order in which it hands out what it has taken –; every
//! record of the streams it reads with what was decided about it; space keys of losing branches; how far it has read each
//! peer; which originals belong to which stream.

#[cfg(feature = "peer")]
use std::collections::BTreeSet;

#[cfg(feature = "peer")]
use kernoid_base::{Sha256Hash, SpaceId, from_root, to_root};
#[cfg(feature = "peer")]
use kernoid_crypt::stream::{DeviceKeyId, RosterRecord, StreamId, StreamKey};
use rusqlite::params;
#[cfg(feature = "peer")]
use rusqlite::{OptionalExtension, Row};

#[cfg(feature = "peer")]
use super::Backend as _;
#[cfg(feature = "peer")]
use super::streams::identity;
use super::{Store, StoreError};

/// What version 6 adds to version 5.
#[cfg(feature = "sqlite")]
pub(crate) const SIZES: &str = "ALTER TABLE peer_originals ADD COLUMN size INTEGER NOT NULL DEFAULT 0;";

/// Version 5: spaces among peers.
pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS peer_roster (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    space TEXT NOT NULL,
    hash TEXT NOT NULL,
    canonical BLOB NOT NULL,
    UNIQUE (space, hash)
) STRICT;
CREATE TABLE IF NOT EXISTS peer_log (           -- the arrival log: only ever added to
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    record TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS peer_records (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    record TEXT NOT NULL,                       -- its identity
    seq INTEGER NOT NULL,                       -- its newest place in the arrival log
    author TEXT NOT NULL,
    at INTEGER NOT NULL,
    previous TEXT,
    verdict INTEGER NOT NULL,                   -- 0 taken, 1 held (taken until its author lost the right), 2 aside
    opened INTEGER NOT NULL,                    -- 0: no key opened it yet
    event TEXT,                                 -- the hash of the event in it
    cut TEXT,                                   -- of a cut: the record it names
    cut_stream TEXT,                            -- of a cut for a person's stream: that stream
    purge INTEGER NOT NULL DEFAULT 0,
    canonical BLOB NOT NULL,
    PRIMARY KEY (space, stream, record)
) STRICT;
CREATE INDEX IF NOT EXISTS peer_records_seq ON peer_records (space, seq);
CREATE INDEX IF NOT EXISTS peer_records_verdict ON peer_records (space, verdict) WHERE verdict > 0;
CREATE TABLE IF NOT EXISTS peer_space_keys (    -- the space stream's keys of losing branches
    space TEXT NOT NULL,
    generation INTEGER NOT NULL,
    read TEXT NOT NULL,                         -- the hash of the key's read token
    key BLOB NOT NULL,
    PRIMARY KEY (space, generation, read)
) STRICT;
CREATE TABLE IF NOT EXISTS peer_cursors (
    space TEXT NOT NULL,
    peer TEXT NOT NULL,
    cursor TEXT NOT NULL,                       -- JSON, the engine's own
    PRIMARY KEY (space, peer)
) STRICT;
CREATE TABLE IF NOT EXISTS peer_opened (        -- streams read from a peer up to the cursor
    space TEXT NOT NULL,
    peer TEXT NOT NULL,
    stream TEXT NOT NULL,
    PRIMARY KEY (space, peer, stream)
) STRICT;
CREATE TABLE IF NOT EXISTS peer_originals (
    space TEXT NOT NULL,
    stream TEXT NOT NULL,
    hash TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,            -- of one fetched from others; 0: made here
    PRIMARY KEY (space, stream, hash)
) STRICT;
CREATE INDEX IF NOT EXISTS peer_originals_hash ON peer_originals (hash);
";

/// The tables with a column `space`, emptied when a space is forgotten.
pub(super) const TABLES: [&str; 7] =
    ["peer_roster", "peer_log", "peer_records", "peer_space_keys", "peer_cursors", "peer_opened", "peer_originals"];

#[cfg(feature = "peer")]
/// The setting under which a device keeps the identity of its arrival log.
const LOG: &str = "kernoid_peer_log";

#[cfg(feature = "peer")]
/// What was decided about a record (KPR 0012, 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Shown and handed on.
    Taken = 0,
    /// Was taken until its author lost the right to write: a cut has to cover it.
    Held = 1,
    /// Its author's right is not shown: neither shown nor handed on.
    Aside = 2,
}

#[cfg(feature = "peer")]
impl Verdict {
    fn of(value: i64) -> Self {
        match value {
            0 => Verdict::Taken,
            1 => Verdict::Held,
            _ => Verdict::Aside,
        }
    }
}

#[cfg(feature = "peer")]
/// What the device knows of a record without opening it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    pub id: Sha256Hash,
    pub author: DeviceKeyId,
    pub at: u64,
    pub previous: Option<Sha256Hash>,
    pub verdict: Verdict,
    pub opened: bool,
    pub event: Option<String>,
    pub cut: Option<Sha256Hash>,
    pub cut_stream: Option<StreamId>,
    pub purge: bool,
}

#[cfg(feature = "peer")]
fn hash(text: &str) -> Result<Sha256Hash, StoreError> {
    text.parse().map_err(|_| StoreError::Identity(text.to_owned()))
}

#[cfg(feature = "peer")]
const KEPT: &str = "record, author, at, previous, verdict, opened, event, cut, cut_stream, purge";

#[cfg(feature = "peer")]
type KeptRow = (String, String, i64, Option<String>, i64, bool, Option<String>, Option<String>, Option<String>, bool);

#[cfg(feature = "peer")]
fn kept_row(row: &Row<'_>) -> rusqlite::Result<KeptRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}

#[cfg(feature = "peer")]
fn kept(
    (id, author, at, previous, verdict, opened, event, cut, cut_stream, purge): KeptRow,
) -> Result<Kept, StoreError> {
    Ok(Kept {
        id: hash(&id)?,
        author: hash(&author)?,
        at: at as u64,
        previous: previous.as_deref().map(hash).transpose()?,
        verdict: Verdict::of(verdict),
        opened,
        event,
        cut: cut.as_deref().map(hash).transpose()?,
        cut_stream: cut_stream.map(identity).transpose()?,
        purge,
    })
}

impl Store {
    /// Seals what was kept in the clear until the store got its key.
    pub(super) fn seal_peers(&self) -> Result<(), StoreError> {
        let mut statement =
            self.connection.prepare("SELECT rowid, space, generation, read, key FROM peer_space_keys")?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))?
            .collect::<Result<Vec<(i64, String, u32, String, Vec<u8>)>, _>>()?;
        for (id, space, generation, read, key) in rows {
            let sealed = self.seal(&["peer key", &space, &generation.to_string(), &read], &key)?;
            self.connection
                .execute("UPDATE peer_space_keys SET key = ?2 WHERE rowid = ?1", params![id, sealed.as_ref()])?;
        }
        Ok(())
    }
}

#[cfg(feature = "peer")]
impl Store {
    /// Begins what is kept as a whole or not at all ([`Store::peer_end`]); inside another one, a part of that.
    pub(crate) fn peer_begin(&self) -> Result<(), StoreError> {
        Ok(self.connection.execute_batch("SAVEPOINT peers")?)
    }

    pub(crate) fn peer_end(&self, keep: bool) -> Result<(), StoreError> {
        let sql = if keep { "RELEASE peers" } else { "ROLLBACK TO peers; RELEASE peers" };
        Ok(self.connection.execute_batch(sql)?)
    }

    /// The identity of this device's arrival log: another one for another store.
    pub(crate) fn peer_log_id(&self) -> Result<String, StoreError> {
        if let Some(id) = self.setting(None, LOG)? {
            return Ok(id);
        }
        let id = kernoid_codec::hex::encode(kernoid_base::random::<16>());
        self.set_setting(None, LOG, &id)?;
        Ok(id)
    }

    /// Every record of the roster held, in the order it came, after a place.
    pub(crate) fn peer_roster(&self, space: &SpaceId, after: i64) -> Result<Vec<(i64, RosterRecord)>, StoreError> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT seq, canonical FROM peer_roster WHERE space = ?1 AND seq > ?2 ORDER BY seq")?;
        let rows = statement
            .query_map(params![space.as_str(), after], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)))?;
        rows.map(|row| {
            let (seq, canonical) = row?;
            let record = from_root(&canonical)
                .map_err(|error| StoreError::Record { space: space.clone(), error: error.to_string() })?;
            Ok((seq, record))
        })
        .collect()
    }

    pub(crate) fn add_peer_roster(&self, record: &RosterRecord) -> Result<(), StoreError> {
        let canonical = to_root(record).expect("a record has a canonical encoding");
        self.connection.execute(
            "INSERT INTO peer_roster (space, hash, canonical) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
            params![record.space.as_str(), record.hash().to_string(), canonical],
        )?;
        Ok(())
    }

    /// Whether a place in the roster's arrival order holds the record of this hash.
    pub(crate) fn peer_roster_at(&self, space: &SpaceId, seq: i64, hash: &str) -> Result<bool, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT 1 FROM peer_roster WHERE space = ?1 AND seq = ?2 AND hash = ?3")?
            .exists(params![space.as_str(), seq, hash])?)
    }

    /// Puts a line in the place of the roster kept: what the rest of the engine reads.
    pub(crate) fn set_roster(&self, space: &SpaceId, line: &[RosterRecord]) -> Result<(), StoreError> {
        let same: i64 = self.connection.query_row(
            "SELECT count(*) FROM roster WHERE space = ?1",
            params![space.as_str()],
            |row| row.get(0),
        )?;
        self.connection.execute(
            "DELETE FROM roster WHERE space = ?1 AND (seq >= ?2 OR ?2 < ?3)",
            params![space.as_str(), line.len() as i64, same],
        )?;
        for record in line {
            self.connection.execute(
                "INSERT INTO roster (space, seq, canonical) VALUES (?1, ?2, ?3)
                 ON CONFLICT (space, seq) DO UPDATE SET canonical = excluded.canonical",
                params![space.as_str(), record.seq as i64, to_root(record).expect("canonical")],
            )?;
        }
        Ok(())
    }

    fn log_record(&self, space: &SpaceId, stream: &StreamId, id: &str) -> Result<i64, StoreError> {
        self.connection
            .prepare_cached("INSERT INTO peer_log (space, stream, record) VALUES (?1, ?2, ?3)")?
            .execute(params![space.as_str(), stream.as_str(), id])?;
        Ok(self.connection.last_insert_rowid())
    }

    /// Keeps a record of a stream; `false` if it was there.
    pub(crate) fn add_peer_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        kept: &Kept,
        canonical: &[u8],
    ) -> Result<bool, StoreError> {
        if self.has_peer_record(space, stream, &kept.id)? {
            return Ok(false);
        }
        let id = kept.id.to_string();
        let seq = self.log_record(space, stream, &id)?;
        self.connection
            .prepare_cached(
                "INSERT INTO peer_records
                 (space, stream, record, seq, author, at, previous, verdict, opened, event, cut, cut_stream, purge,
                  canonical)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?
            .execute(params![
                space.as_str(),
                stream.as_str(),
                id,
                seq,
                kept.author.to_string(),
                kept.at as i64,
                kept.previous.map(|hash| hash.to_string()),
                kept.verdict as i64,
                kept.opened,
                kept.event,
                kept.cut.map(|hash| hash.to_string()),
                kept.cut_stream.as_ref().map(StreamId::as_str),
                kept.purge,
                canonical,
            ])?;
        Ok(true)
    }

    pub(crate) fn has_peer_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        id: &Sha256Hash,
    ) -> Result<bool, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT 1 FROM peer_records WHERE space = ?1 AND stream = ?2 AND record = ?3")?
            .exists(params![space.as_str(), stream.as_str(), id.to_string()])?)
    }

    /// What is known of the records of a stream, in the order they came.
    pub(crate) fn peer_records(&self, space: &SpaceId, stream: &StreamId) -> Result<Vec<Kept>, StoreError> {
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT {KEPT} FROM peer_records WHERE space = ?1 AND stream = ?2 ORDER BY seq"
        ))?;
        let rows = statement.query_map(params![space.as_str(), stream.as_str()], kept_row)?;
        rows.map(|row| kept(row?)).collect()
    }

    pub(crate) fn peer_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        id: &Sha256Hash,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT canonical FROM peer_records WHERE space = ?1 AND stream = ?2 AND record = ?3")?
            .query_row(params![space.as_str(), stream.as_str(), id.to_string()], |row| row.get(0))
            .optional()?)
    }

    /// Changes what is known of a record. One that comes back from aside gets a new place in the arrival log, so that
    /// peers that read past it are handed it.
    pub(crate) fn update_peer_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        kept: &Kept,
        released: bool,
    ) -> Result<(), StoreError> {
        let id = kept.id.to_string();
        let seq = if released { Some(self.log_record(space, stream, &id)?) } else { None };
        self.connection
            .prepare_cached(
                "UPDATE peer_records SET verdict = ?4, opened = ?5, event = ?6, cut = ?7, cut_stream = ?8, purge = ?9,
                 seq = coalesce(?10, seq) WHERE space = ?1 AND stream = ?2 AND record = ?3",
            )?
            .execute(params![
                space.as_str(),
                stream.as_str(),
                id,
                kept.verdict as i64,
                kept.opened,
                kept.event,
                kept.cut.map(|hash| hash.to_string()),
                kept.cut_stream.as_ref().map(StreamId::as_str),
                kept.purge,
                seq,
            ])?;
        Ok(())
    }

    pub(crate) fn remove_peer_record(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        id: &Sha256Hash,
    ) -> Result<(), StoreError> {
        self.connection.execute(
            "DELETE FROM peer_records WHERE space = ?1 AND stream = ?2 AND record = ?3",
            params![space.as_str(), stream.as_str(), id.to_string()],
        )?;
        Ok(())
    }

    pub(crate) fn remove_stream_event(&self, space: &SpaceId, stream: &StreamId, hash: &str) -> Result<(), StoreError> {
        self.connection.execute(
            "DELETE FROM stream_events WHERE space = ?1 AND stream = ?2 AND hash = ?3",
            params![space.as_str(), stream.as_str(), hash],
        )?;
        Ok(())
    }

    /// The hashes of the events kept of a stream.
    pub(crate) fn stream_event_hashes(
        &self,
        space: &SpaceId,
        stream: &StreamId,
    ) -> Result<BTreeSet<String>, StoreError> {
        let mut statement =
            self.connection.prepare_cached("SELECT hash FROM stream_events WHERE space = ?1 AND stream = ?2")?;
        let rows = statement.query_map(params![space.as_str(), stream.as_str()], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The streams with records that are not taken, or not opened.
    pub(crate) fn unsettled_streams(&self, space: &SpaceId) -> Result<Vec<StreamId>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT stream FROM peer_records WHERE space = ?1 AND (verdict > 0 OR opened = 0)")?;
        let rows = statement.query_map(params![space.as_str()], |row| row.get::<_, String>(0))?;
        rows.map(|row| identity(row?)).collect()
    }

    /// The streams with records of authors that are none of `writers`; without any, every stream with records.
    pub(crate) fn streams_of_others(
        &self,
        space: &SpaceId,
        writers: &[DeviceKeyId],
    ) -> Result<Vec<StreamId>, StoreError> {
        let writers: Vec<String> = writers.iter().map(ToString::to_string).collect();
        let mut statement =
            self.connection.prepare("SELECT DISTINCT stream, author FROM peer_records WHERE space = ?1")?;
        let rows = statement
            .query_map(params![space.as_str()], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        let mut found: Vec<StreamId> = Vec::new();
        for row in rows {
            let (stream, author) = row?;
            if !writers.contains(&author) {
                found.push(identity(stream)?);
            }
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    pub(crate) fn count_aside(&self, space: &SpaceId) -> Result<usize, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT count(*) FROM peer_records WHERE space = ?1 AND verdict > 0")?
            .query_row(params![space.as_str()], |row| row.get::<_, i64>(0))? as usize)
    }

    /// The arrival log after a place, up to `until`: records taken, as long as `wanted` says so of their stream, up to
    /// `bytes` and at least one. Also the place read up to, and whether there is more.
    pub(crate) fn arrived(
        &self,
        space: &SpaceId,
        after: i64,
        until: i64,
        (most, bytes): (usize, usize),
        wanted: impl Fn(&StreamId) -> bool,
    ) -> Result<(Vec<Vec<u8>>, i64, bool), StoreError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT seq, stream, canonical FROM peer_records
             WHERE space = ?1 AND seq > ?2 AND seq <= ?3 AND verdict < 2 ORDER BY seq",
        )?;
        let mut rows = statement.query(params![space.as_str(), after, until])?;
        let (mut found, mut size, mut read): (Vec<Vec<u8>>, usize, i64) = (Vec::new(), 0, after);
        while let Some(row) = rows.next()? {
            let stream: StreamId = identity(row.get::<_, String>(1)?)?;
            if !wanted(&stream) {
                continue;
            }
            let canonical: Vec<u8> = row.get(2)?;
            if !found.is_empty() && (size + canonical.len() > bytes || found.len() >= most) {
                return Ok((found, read, true));
            }
            size += canonical.len();
            read = row.get(0)?;
            found.push(canonical);
        }
        Ok((found, until, false))
    }

    /// The records taken of one stream after a place, up to `until`: likewise.
    pub(crate) fn arrived_of(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        after: i64,
        until: i64,
        (most, bytes): (usize, usize),
    ) -> Result<(Vec<Vec<u8>>, i64, bool), StoreError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT seq, canonical FROM peer_records
             WHERE space = ?1 AND stream = ?2 AND seq > ?3 AND seq <= ?4 AND verdict < 2 ORDER BY seq",
        )?;
        let mut rows = statement.query(params![space.as_str(), stream.as_str(), after, until])?;
        let (mut found, mut size, mut read): (Vec<Vec<u8>>, usize, i64) = (Vec::new(), 0, after);
        while let Some(row) = rows.next()? {
            let canonical: Vec<u8> = row.get(1)?;
            if size + canonical.len() > bytes && size > 0 || found.len() >= most {
                return Ok((found, read, true));
            }
            size += canonical.len();
            read = row.get(0)?;
            found.push(canonical);
        }
        Ok((found, until, false))
    }

    /// Records of a stream that name one before them this device does not hold.
    pub(crate) fn count_missing(&self, space: &SpaceId) -> Result<usize, StoreError> {
        Ok(self.connection.query_row(
            "SELECT count(*) FROM peer_records r JOIN streams s ON s.space = r.space AND s.stream = r.stream
             WHERE r.space = ?1 AND s.purging = 0 AND r.previous IS NOT NULL AND NOT EXISTS
             (SELECT 1 FROM peer_records p WHERE p.space = r.space AND p.stream = r.stream AND p.record = r.previous)",
            params![space.as_str()],
            |row| row.get::<_, i64>(0),
        )? as usize)
    }

    /// The end of the arrival log: its last place, and the record there.
    pub(crate) fn peer_log_end(&self) -> Result<(i64, String), StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT seq, record FROM peer_log ORDER BY seq DESC LIMIT 1")?
            .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?
            .unwrap_or_default())
    }

    /// The record noted at a place of the arrival log.
    pub(crate) fn peer_log_at(&self, seq: i64) -> Result<Option<String>, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT record FROM peer_log WHERE seq = ?1")?
            .query_row(params![seq], |row| row.get(0))
            .optional()?)
    }

    pub(crate) fn add_peer_space_key(
        &self,
        space: &SpaceId,
        generation: u32,
        read: &Sha256Hash,
        key: &StreamKey,
    ) -> Result<(), StoreError> {
        let read = read.to_string();
        let sealed = self.seal(&["peer key", space.as_str(), &generation.to_string(), &read], &key.0)?;
        self.connection.execute(
            "INSERT INTO peer_space_keys (space, generation, read, key) VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![space.as_str(), generation, read, sealed.as_ref()],
        )?;
        Ok(())
    }

    /// The keys of losing branches that a link in the space stream brought, or carried away.
    pub(crate) fn peer_space_keys(&self, space: &SpaceId) -> Result<Vec<(u32, Sha256Hash, StreamKey)>, StoreError> {
        let mut statement =
            self.connection.prepare_cached("SELECT generation, read, key FROM peer_space_keys WHERE space = ?1")?;
        let rows = statement.query_map(params![space.as_str()], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?, row.get::<_, Vec<u8>>(2)?))
        })?;
        rows.map(|row| {
            let (generation, read, key) = row?;
            let key = self.unseal("a space key", &["peer key", space.as_str(), &generation.to_string(), &read], key)?;
            let key: [u8; 32] = key.try_into().map_err(|_| StoreError::Identity("a space key".into()))?;
            Ok((generation, hash(&read)?, StreamKey(key)))
        })
        .collect()
    }

    pub(crate) fn peer_cursor(&self, space: &SpaceId, peer: &DeviceKeyId) -> Result<Option<String>, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT cursor FROM peer_cursors WHERE space = ?1 AND peer = ?2")?
            .query_row(params![space.as_str(), peer.to_string()], |row| row.get(0))
            .optional()?)
    }

    pub(crate) fn set_peer_cursor(&self, space: &SpaceId, peer: &DeviceKeyId, cursor: &str) -> Result<(), StoreError> {
        self.connection
            .prepare_cached(
                "INSERT INTO peer_cursors (space, peer, cursor) VALUES (?1, ?2, ?3)
                 ON CONFLICT (space, peer) DO UPDATE SET cursor = excluded.cursor",
            )?
            .execute(params![space.as_str(), peer.to_string(), cursor])?;
        Ok(())
    }

    /// Reads everything from one peer – or all – again from the start.
    pub(crate) fn reset_peers(&self, space: &SpaceId, peer: Option<&DeviceKeyId>) -> Result<(), StoreError> {
        for table in ["peer_cursors", "peer_opened"] {
            self.connection.execute(
                &format!("DELETE FROM {table} WHERE space = ?1 AND (?2 IS NULL OR peer = ?2)"),
                params![space.as_str(), peer.map(|peer| peer.to_string())],
            )?;
        }
        Ok(())
    }

    /// The streams read from a peer up to its cursor.
    pub(crate) fn peer_opened(&self, space: &SpaceId, peer: &DeviceKeyId) -> Result<Vec<StreamId>, StoreError> {
        let mut statement =
            self.connection.prepare_cached("SELECT stream FROM peer_opened WHERE space = ?1 AND peer = ?2")?;
        let rows = statement.query_map(params![space.as_str(), peer.to_string()], |row| row.get::<_, String>(0))?;
        rows.map(|row| identity(row?)).collect()
    }

    pub(crate) fn add_peer_opened(
        &self,
        space: &SpaceId,
        peer: &DeviceKeyId,
        stream: &StreamId,
    ) -> Result<(), StoreError> {
        self.connection
            .prepare_cached("INSERT INTO peer_opened (space, peer, stream) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING")?
            .execute(params![space.as_str(), peer.to_string(), stream.as_str()])?;
        Ok(())
    }

    /// How much the records of others than `me` take.
    pub(crate) fn size_of_records(&self, space: &SpaceId, me: &DeviceKeyId) -> Result<u64, StoreError> {
        let size: i64 = self.connection.query_row(
            "SELECT coalesce(sum(length(canonical)), 0) FROM peer_records WHERE space = ?1 AND author <> ?2",
            params![space.as_str(), me.to_string()],
            |row| row.get(0),
        )?;
        Ok(size as u64)
    }

    /// How much a part of an original takes that was fetched from others; 0 if it was not.
    pub(crate) fn size_of_original(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &Sha256Hash,
    ) -> Result<u64, StoreError> {
        let size: Option<i64> = self
            .connection
            .prepare_cached("SELECT size FROM peer_originals WHERE space = ?1 AND stream = ?2 AND hash = ?3")?
            .query_row(params![space.as_str(), stream.as_str(), hash.to_string()], |row| row.get(0))
            .optional()?;
        Ok(size.unwrap_or_default() as u64)
    }

    /// How much the parts of originals take that were fetched from others, one that is in several streams once.
    pub(crate) fn size_of_originals(&self, space: &SpaceId) -> Result<u64, StoreError> {
        let size: i64 = self.connection.query_row(
            "SELECT coalesce(sum(size), 0) FROM
             (SELECT max(size) AS size FROM peer_originals WHERE space = ?1 GROUP BY hash)",
            params![space.as_str()],
            |row| row.get(0),
        )?;
        Ok(size as u64)
    }

    /// Notes that a part of an original belongs to a stream, and the size of one that was fetched.
    pub(crate) fn add_peer_original(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &Sha256Hash,
        fetched: Option<u64>,
    ) -> Result<(), StoreError> {
        // Without a size it is what is known of the part from other streams.
        self.connection
            .prepare_cached(
                "INSERT INTO peer_originals (space, stream, hash, size) VALUES (?1, ?2, ?3,
                 coalesce(?4, (SELECT max(size) FROM peer_originals WHERE space = ?1 AND hash = ?3), 0))
                 ON CONFLICT (space, stream, hash) DO UPDATE SET size = coalesce(?4, size)",
            )?
            .execute(params![space.as_str(), stream.as_str(), hash.to_string(), fetched.map(|size| size as i64)])?;
        Ok(())
    }

    pub(crate) fn has_peer_original(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        hash: &Sha256Hash,
    ) -> Result<bool, StoreError> {
        Ok(self
            .connection
            .prepare_cached("SELECT 1 FROM peer_originals WHERE space = ?1 AND stream = ?2 AND hash = ?3")?
            .exists(params![space.as_str(), stream.as_str(), hash.to_string()])?)
    }

    /// Forgets that streams have an original.
    pub(crate) fn forget_peer_original(&self, hash: &Sha256Hash) -> Result<(), StoreError> {
        self.connection.execute("DELETE FROM peer_originals WHERE hash = ?1", params![hash.to_string()])?;
        Ok(())
    }

    /// Forgets the originals of a stream; returns those no other stream has.
    pub(crate) fn remove_peer_originals(
        &self,
        space: &SpaceId,
        stream: &StreamId,
    ) -> Result<Vec<Sha256Hash>, StoreError> {
        let mut statement =
            self.connection.prepare("DELETE FROM peer_originals WHERE space = ?1 AND stream = ?2 RETURNING hash")?;
        let removed = statement
            .query_map(params![space.as_str(), stream.as_str()], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut free = Vec::new();
        for text in removed {
            let used = self
                .connection
                .prepare_cached("SELECT 1 FROM peer_originals WHERE hash = ?1")?
                .exists(params![text])?;
            if !used {
                free.push(hash(&text)?);
            }
        }
        Ok(free)
    }
}
