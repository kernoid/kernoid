// SPDX-License-Identifier: MIT
//! The device queue's store in SQLite (KPR 0018, 2.4): tables `jobs_queue` and `jobs_schedules` beside the program's
//! own in a connection it hands over. The unique indexes do what they do in PostgreSQL: one waiting job per deduping
//! key, one running job per exclusive key, one job per run of a schedule.

use std::sync::Mutex;

use jiff::Timestamp;
/// Starts SQLite once in the process, for programs that open the connection of [`SqliteStore::new`] themselves.
pub use kernoid_db::start_sqlite;
use rusqlite::{Connection, OptionalExtension, params};

use crate::JobError;
use crate::job::{KeyMode, NewJob, State};
use crate::queue::{Claimed, End, JobFilter, JobId, JobRef, JobView, NewSchedule, ScheduleText, Store, StoredSchedule};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS jobs_queue (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL,
    payload       TEXT NOT NULL,
    key           TEXT,
    key_mode      TEXT CHECK (key_mode IN ('dedupe', 'exclusive')),
    state         TEXT NOT NULL CHECK (state IN ('ready', 'running', 'done', 'failed', 'cancelled')),
    priority      INTEGER NOT NULL DEFAULT 0,
    run_at        INTEGER NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    max_attempts  INTEGER NOT NULL,
    lease_until   INTEGER,
    worker        TEXT,
    last_error    TEXT,
    schedule      TEXT,
    scheduled_for INTEGER,
    created_at    INTEGER NOT NULL,
    finished_at   INTEGER,
    cancelling    INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS jobs_queue_dedupe ON jobs_queue (key) WHERE state = 'ready' AND key_mode = 'dedupe';
CREATE UNIQUE INDEX IF NOT EXISTS jobs_queue_exclusive ON jobs_queue (key)
    WHERE state = 'running' AND key_mode = 'exclusive';
CREATE UNIQUE INDEX IF NOT EXISTS jobs_queue_runs ON jobs_queue (schedule, scheduled_for) WHERE schedule IS NOT NULL;
CREATE INDEX IF NOT EXISTS jobs_queue_due ON jobs_queue (state, priority DESC, run_at);
CREATE TABLE IF NOT EXISTS jobs_schedules (
    name     TEXT PRIMARY KEY,
    kind     TEXT NOT NULL,
    payload  TEXT NOT NULL,
    cron     TEXT,
    zone     TEXT,
    at       INTEGER,
    missed   TEXT NOT NULL,
    last_run INTEGER,
    paused   INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 10
);
";

/// Said by a job that ended because one of its deduping key was added while it ran: that one does its work.
const COVERED: &str = "another job of its key waits already";

/// A device's jobs in SQLite.
#[derive(Debug)]
pub struct SqliteStore {
    connection: Mutex<Connection>,
}

fn sql(error: rusqlite::Error) -> JobError {
    JobError::Store(error.to_string())
}

fn ms(at: Timestamp) -> i64 {
    at.as_millisecond()
}

fn from_ms(ms: i64) -> Timestamp {
    Timestamp::from_millisecond(ms).unwrap_or(Timestamp::MAX)
}

fn json(value: &serde_json::Value) -> String {
    value.to_string()
}

impl SqliteStore {
    /// The store in this connection, its tables made if they are missing.
    ///
    /// The program opened it, and with it maybe SQLite itself: where encrypted databases are opened at the same moment
    /// (SQLCipher), it calls [`start_sqlite`] before. [`SqliteStore::open`] and [`SqliteStore::in_memory`] do so.
    pub fn new(connection: Connection) -> Result<SqliteStore, JobError> {
        connection.execute_batch(SCHEMA).map_err(sql)?;
        Ok(SqliteStore { connection: Mutex::new(connection) })
    }

    pub fn open(path: impl AsRef<std::path::Path>) -> Result<SqliteStore, JobError> {
        start_sqlite().map_err(sql)?;
        let connection = Connection::open(path).map_err(sql)?;
        connection.busy_timeout(std::time::Duration::from_secs(5)).map_err(sql)?;
        SqliteStore::new(connection)
    }

    pub fn in_memory() -> Result<SqliteStore, JobError> {
        start_sqlite().map_err(sql)?;
        SqliteStore::new(Connection::open_in_memory().map_err(sql)?)
    }

    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>) -> Result<T, JobError> {
        let mut connection = self.connection.lock().map_err(|_| JobError::Store("poisoned".into()))?;
        f(&mut connection).map_err(sql)
    }
}

fn is_unique_violation(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::SqliteFailure(failure, _) if failure.code == rusqlite::ErrorCode::ConstraintViolation)
}

fn view(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobView> {
    let payload: String = row.get("payload")?;
    let key: Option<String> = row.get("key")?;
    let mode: Option<String> = row.get("key_mode")?;
    let state: String = row.get("state")?;
    Ok(JobView {
        id: JobId(row.get("id")?),
        kind: row.get("kind")?,
        payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
        state: State::from_text(&state).unwrap_or(State::Failed),
        priority: row.get("priority")?,
        run_at: from_ms(row.get("run_at")?),
        attempts: row.get("attempts")?,
        max_attempts: row.get("max_attempts")?,
        key: key.zip(mode.as_deref().and_then(KeyMode::from_text)),
        last_error: row.get("last_error")?,
        schedule: row.get("schedule")?,
        scheduled_for: row.get::<_, Option<i64>>("scheduled_for")?.map(from_ms),
        created_at: from_ms(row.get("created_at")?),
        finished_at: row.get::<_, Option<i64>>("finished_at")?.map(from_ms),
    })
}

impl Store for SqliteStore {
    fn add(&self, job: &NewJob, now: Timestamp) -> Result<JobRef, JobError> {
        if job.requires.is_some() {
            return Err(JobError::Invalid("a device has no runners".into()));
        }
        self.with(|connection| {
            let transaction = connection.transaction()?;
            let (key, mode) = match &job.key {
                Some((key, mode)) => (Some(key.as_str()), Some(mode.as_str())),
                None => (None, None),
            };
            let added = transaction.execute(
                "INSERT INTO jobs_queue (kind, payload, key, key_mode, state, priority, run_at, max_attempts, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'ready', ?5, ?6, ?7, ?8) ON CONFLICT DO NOTHING",
                params![
                    job.kind,
                    json(&job.payload),
                    key,
                    mode,
                    job.priority,
                    ms(job.run_at.unwrap_or(now)),
                    job.max_attempts,
                    ms(now)
                ],
            )?;
            let reference = if added == 1 {
                JobRef { id: JobId(transaction.last_insert_rowid()), added: true }
            } else {
                let id = transaction.query_row(
                    "SELECT id FROM jobs_queue WHERE key = ?1 AND state = 'ready' AND key_mode = 'dedupe'",
                    params![key],
                    |row| row.get(0),
                )?;
                JobRef { id: JobId(id), added: false }
            };
            transaction.commit()?;
            Ok(reference)
        })
    }

    fn claim(
        &self,
        kinds: &[String],
        now: Timestamp,
        lease_until: Timestamp,
        worker: &str,
    ) -> Result<Option<Claimed>, JobError> {
        let kinds = serde_json::to_string(kinds).expect("strings");
        self.with(|connection| {
            let transaction = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let candidates: Vec<i64> = transaction
                .prepare(
                    "SELECT id FROM jobs_queue WHERE state = 'ready' AND run_at <= ?1
                       AND kind IN (SELECT value FROM json_each(?2))
                     ORDER BY priority DESC, run_at, id LIMIT 50",
                )?
                .query_map(params![ms(now), kinds], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let mut claimed = None;
            for id in candidates {
                let taken = transaction.query_row(
                    "UPDATE jobs_queue SET state = 'running', lease_until = ?2, worker = ?3, attempts = attempts + 1
                     WHERE id = ?1 AND state = 'ready'
                     RETURNING id, kind, payload, attempts, max_attempts, scheduled_for",
                    params![id, ms(lease_until), worker],
                    |row| {
                        let payload: String = row.get(2)?;
                        Ok(Claimed {
                            id: JobId(row.get(0)?),
                            kind: row.get(1)?,
                            payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
                            attempt: row.get(3)?,
                            max_attempts: row.get(4)?,
                            scheduled_for: row.get::<_, Option<i64>>(5)?.map(from_ms),
                        })
                    },
                );
                match taken {
                    Ok(job) => {
                        claimed = Some(job);
                        break;
                    }
                    // An exclusive job of the key runs: this one waits.
                    Err(error) if is_unique_violation(&error) => continue,
                    Err(error) => return Err(error),
                }
            }
            transaction.commit()?;
            Ok(claimed)
        })
    }

    fn renew(&self, id: JobId, worker: &str, lease_until: Timestamp) -> Result<bool, JobError> {
        self.with(|connection| {
            let renewed = connection.execute(
                "UPDATE jobs_queue SET lease_until = ?3
                 WHERE id = ?1 AND worker = ?2 AND state = 'running' AND cancelling = 0",
                params![id.0, worker, ms(lease_until)],
            )?;
            Ok(renewed == 1)
        })
    }

    fn finish(&self, id: JobId, worker: &str, end: &End, now: Timestamp) -> Result<bool, JobError> {
        self.with(|connection| {
            let changed = match end {
                End::Done => connection.execute(
                    "UPDATE jobs_queue SET state = CASE cancelling WHEN 1 THEN 'cancelled' ELSE 'done' END,
                       finished_at = ?3, lease_until = NULL
                     WHERE id = ?1 AND worker = ?2 AND state = 'running'",
                    params![id.0, worker, ms(now)],
                )?,
                End::Retry { at, error } => {
                    let ready = connection.execute(
                        "UPDATE jobs_queue SET state = CASE cancelling WHEN 1 THEN 'cancelled' ELSE 'ready' END,
                           run_at = ?3, last_error = ?4, lease_until = NULL, worker = NULL,
                           finished_at = CASE cancelling WHEN 1 THEN ?5 END
                         WHERE id = ?1 AND worker = ?2 AND state = 'running'",
                        params![id.0, worker, ms(*at), error, ms(now)],
                    );
                    match ready {
                        Err(error) if is_unique_violation(&error) => connection.execute(
                            "UPDATE jobs_queue SET state = 'cancelled', last_error = ?3, lease_until = NULL,
                               worker = NULL, finished_at = ?4
                             WHERE id = ?1 AND worker = ?2 AND state = 'running'",
                            params![id.0, worker, COVERED, ms(now)],
                        )?,
                        ready => ready?,
                    }
                }
                End::Failed { error } => connection.execute(
                    "UPDATE jobs_queue SET state = CASE cancelling WHEN 1 THEN 'cancelled' ELSE 'failed' END,
                       last_error = ?3, finished_at = ?4, lease_until = NULL
                     WHERE id = ?1 AND worker = ?2 AND state = 'running'",
                    params![id.0, worker, error, ms(now)],
                )?,
            };
            Ok(changed == 1)
        })
    }

    fn reclaim(&self, now: Timestamp) -> Result<usize, JobError> {
        self.with(|connection| {
            let transaction = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let ended: Vec<i64> = transaction
                .prepare("SELECT id FROM jobs_queue WHERE state = 'running' AND lease_until < ?1 ORDER BY id")?
                .query_map(params![ms(now)], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            // One by one: a job whose key waits already must not keep the others from coming back.
            for id in &ended {
                let ready = transaction.execute(
                    "UPDATE jobs_queue SET
                       state = CASE WHEN cancelling = 1 THEN 'cancelled'
                                    WHEN attempts >= max_attempts THEN 'failed' ELSE 'ready' END,
                       last_error = CASE WHEN cancelling = 1 THEN last_error ELSE 'the lease ended' END,
                       finished_at = CASE WHEN cancelling = 1 OR attempts >= max_attempts THEN ?2 END,
                       lease_until = NULL, worker = NULL
                     WHERE id = ?1",
                    params![id, ms(now)],
                );
                match ready {
                    Err(error) if is_unique_violation(&error) => transaction.execute(
                        "UPDATE jobs_queue SET state = 'cancelled', last_error = ?2, finished_at = ?3,
                           lease_until = NULL, worker = NULL
                         WHERE id = ?1",
                        params![id, COVERED, ms(now)],
                    )?,
                    ready => ready?,
                };
            }
            transaction.commit()?;
            Ok(ended.len())
        })
    }

    fn retry(&self, id: JobId, now: Timestamp) -> Result<bool, JobError> {
        self.with(|connection| {
            let changed = connection.execute(
                "UPDATE jobs_queue SET state = 'ready', attempts = 0, run_at = ?2, finished_at = NULL, cancelling = 0
                 WHERE id = ?1 AND state IN ('failed', 'cancelled')",
                params![id.0, ms(now)],
            );
            match changed {
                Ok(changed) => Ok(changed == 1),
                // One of its deduping key waits already.
                Err(error) if is_unique_violation(&error) => Ok(false),
                Err(error) => Err(error),
            }
        })
    }

    fn cancel(&self, id: JobId, now: Timestamp) -> Result<bool, JobError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            let ready = transaction.execute(
                "UPDATE jobs_queue SET state = 'cancelled', finished_at = ?2 WHERE id = ?1 AND state = 'ready'",
                params![id.0, ms(now)],
            )?;
            let running = transaction
                .execute("UPDATE jobs_queue SET cancelling = 1 WHERE id = ?1 AND state = 'running'", params![id.0])?;
            transaction.commit()?;
            Ok(ready + running == 1)
        })
    }

    fn list(&self, filter: &JobFilter) -> Result<Vec<JobView>, JobError> {
        let limit = if filter.limit == 0 { 100 } else { filter.limit.min(1000) };
        self.with(|connection| {
            connection
                .prepare(
                    "SELECT * FROM jobs_queue
                     WHERE (?1 IS NULL OR state = ?1) AND (?2 IS NULL OR kind = ?2) AND (?3 IS NULL OR id < ?3)
                     ORDER BY id DESC LIMIT ?4",
                )?
                .query_map(
                    params![filter.state.map(State::as_str), filter.kind, filter.before.map(|id| id.0), limit],
                    view,
                )?
                .collect()
        })
    }

    fn remove_done(&self, before: Timestamp) -> Result<usize, JobError> {
        self.with(|connection| {
            connection.execute("DELETE FROM jobs_queue WHERE state = 'done' AND finished_at < ?1", params![ms(before)])
        })
    }

    fn put_schedule(&self, schedule: &NewSchedule, now: Timestamp) -> Result<(), JobError> {
        let text = ScheduleText::of(&schedule.schedule)?;
        // A cron schedule counts from now; an instant from nothing, so that one behind runs at once.
        let first = text.cron.as_ref().map(|_| ms(now));
        self.with(|connection| {
            connection.execute(
                "INSERT INTO jobs_schedules (name, kind, payload, cron, zone, at, missed, last_run, paused, max_attempts)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT (name) DO UPDATE SET kind = excluded.kind, payload = excluded.payload,
                   cron = excluded.cron, zone = excluded.zone, at = excluded.at, missed = excluded.missed,
                   paused = excluded.paused, max_attempts = excluded.max_attempts,
                   last_run = CASE WHEN (jobs_schedules.cron IS NULL) = (excluded.cron IS NULL)
                                   THEN jobs_schedules.last_run ELSE excluded.last_run END",
                params![
                    schedule.name,
                    schedule.kind,
                    json(&schedule.payload),
                    text.cron,
                    text.zone,
                    text.at.map(ms),
                    text.missed,
                    first,
                    schedule.paused,
                    schedule.max_attempts
                ],
            )?;
            Ok(())
        })
    }

    fn remove_schedule(&self, name: &str) -> Result<bool, JobError> {
        self.with(|connection| Ok(connection.execute("DELETE FROM jobs_schedules WHERE name = ?1", [name])? == 1))
    }

    fn schedules(&self) -> Result<Vec<StoredSchedule>, JobError> {
        self.with(|connection| {
            connection
                .prepare("SELECT name, kind, payload, cron, zone, at, missed, last_run, paused FROM jobs_schedules")?
                .query_map([], |row| {
                    let payload: String = row.get(2)?;
                    Ok(StoredSchedule {
                        name: row.get(0)?,
                        kind: row.get(1)?,
                        payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
                        text: ScheduleText {
                            cron: row.get(3)?,
                            zone: row.get(4)?,
                            at: row.get::<_, Option<i64>>(5)?.map(from_ms),
                            missed: row.get(6)?,
                        },
                        last_run: row.get::<_, Option<i64>>(7)?.map(from_ms),
                        paused: row.get(8)?,
                    })
                })?
                .collect()
        })
    }

    fn make_runs(
        &self,
        name: &str,
        seen: Option<Timestamp>,
        runs: &[Timestamp],
        last: Timestamp,
    ) -> Result<usize, JobError> {
        self.with(|connection| {
            let transaction = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let moved = transaction.execute(
                "UPDATE jobs_schedules SET last_run = ?3 WHERE name = ?1 AND last_run IS ?2",
                params![name, seen.map(ms), ms(last)],
            )?;
            if moved == 0 {
                return Ok(0);
            }
            let (kind, payload, max_attempts): (String, String, u32) = transaction.query_row(
                "SELECT kind, payload, max_attempts FROM jobs_schedules WHERE name = ?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            let key = format!("schedule:{name}");
            let mut made = 0;
            for run in runs {
                made += transaction.execute(
                    "INSERT INTO jobs_queue (kind, payload, key, key_mode, state, run_at, max_attempts, schedule,
                       scheduled_for, created_at)
                     VALUES (?1, ?2, ?7, 'exclusive', 'ready', ?3, ?4, ?5, ?3, ?6) ON CONFLICT DO NOTHING",
                    params![kind, payload, ms(*run), max_attempts, name, ms(Timestamp::now()), key],
                )?;
            }
            transaction.commit()?;
            Ok(made)
        })
    }
}

/// One job of a key by id, for tests and for programs that show a single job.
impl SqliteStore {
    pub fn job(&self, id: JobId) -> Result<Option<JobView>, JobError> {
        self.with(|connection| connection.query_row("SELECT * FROM jobs_queue WHERE id = ?1", [id.0], view).optional())
    }
}
