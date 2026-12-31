// SPDX-License-Identifier: MIT
//! The start of SQLite, in one place for all who open a database in a process.

use std::sync::OnceLock;

use rusqlite::{Connection, Error, ffi};

static STARTED: OnceLock<Result<(), (ffi::Error, String)>> = OnceLock::new();

/// Starts SQLite, once in the process, and has whoever comes meanwhile wait until it is done. What opens a database in
/// kernoid's kit calls this before.
///
/// SQLite starts by itself with the first connection, but not safely with SQLCipher in it: `sqlite3_initialize` says that
/// it is ready before SQLCipher's part (`SQLITE_EXTRA_INIT`) has run. A second thread that opened its first database in
/// between got a connection that knows no keys ("PRAGMA key requires a key of one or more characters"). It does not matter
/// whether the first connection is an encrypted one: a program has one SQLite, and whether SQLCipher is in it, another
/// crate may decide.
///
/// The connection in memory calls `sqlite3_initialize` and fails with what it returns; the binding has no safe function for
/// it alone. A failure stays: SQLite would say from the next call on that it is ready.
///
/// A program that opens connections of its own, with `rusqlite` or `sqlx`, calls this before them: they start SQLite, too,
/// and do not wait.
pub fn start_sqlite() -> rusqlite::Result<()> {
    let started = STARTED.get_or_init(|| match Connection::open_in_memory() {
        Ok(_) => Ok(()),
        Err(error) => {
            let code = error.sqlite_error().copied();
            Err((code.unwrap_or(ffi::Error::new(ffi::SQLITE_ERROR)), error.to_string()))
        }
    });
    match started {
        Ok(()) => Ok(()),
        Err((code, text)) => Err(Error::SqliteFailure(*code, Some(format!("SQLite did not start: {text}")))),
    }
}

/// Whether [`start_sqlite`] was called in this process – for tests of what has to call it.
#[doc(hidden)]
pub fn sqlite_started() -> bool {
    STARTED.get().is_some()
}
