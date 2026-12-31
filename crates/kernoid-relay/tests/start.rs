// SPDX-License-Identifier: AGPL-3.0-or-later
//! The relay for tests starts SQLite in the one place for all (`kernoid_db::start_sqlite`), so that it does not disturb
//! encrypted stores the program's tests open at the same moment. In a file of its own: nothing else may have started it in
//! the process.

#[test]
fn the_relay_for_tests_starts_sqlite_for_all() {
    assert!(!kernoid_db::sqlite_started());
    // Not `testing::start`: it may be told to use a relay elsewhere.
    kernoid_relay::testing::start_with_key("notes", "a key");
    assert!(kernoid_db::sqlite_started());
}
