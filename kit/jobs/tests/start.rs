// SPDX-License-Identifier: MIT
//! The queue starts SQLite in the one place for all (`start_sqlite`), so that it does not disturb encrypted databases
//! opened at the same moment. In a file of its own: nothing else may have started it in the process.

use kernoid_jobs::sqlite::SqliteStore;

#[test]
fn the_queue_starts_sqlite_for_all() {
    assert!(!kernoid_db::sqlite_started());
    SqliteStore::in_memory().unwrap();
    assert!(kernoid_db::sqlite_started());
}
