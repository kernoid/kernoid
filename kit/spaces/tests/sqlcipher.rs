// SPDX-License-Identifier: MIT
//! Encrypted stores opened at the same moment, as the first databases of their process.
//!
//! SQLite marks itself as ready before SQLCipher is (`sqlite3_initialize` runs `SQLITE_EXTRA_INIT` after it set `isInit`
//! and let go of its lock). A process has one such moment only, so the test starts itself again for each try.
//!
//! It is a matter of luck which thread comes when: without `store::start_sqlite`, few of the processes fail. A green run
//! alone is therefore no proof; a red one is.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Barrier;
use std::time::{Duration, Instant};

use kernoid_spaces::store::Store;

const TEST: &str = "the_first_stores_of_a_process_open_at_the_same_moment";
/// The directory with the stores; set only in the processes the test starts.
const DIRECTORY: &str = "KERNOID_TEST_FIRST_OPEN";
/// How many stores a process opens, each in a thread.
const STORES: u32 = 8;
/// How many processes run at the same time: more than there are processors, so that threads are interrupted.
const AT_ONCE: usize = 16;
/// How many run one after another in each of these places.
const ROUNDS: usize = 50;
/// How far apart the threads of a process begin, so that some come while SQLite starts.
const APART: Duration = Duration::from_micros(10);

fn file(directory: &Path, store: u32) -> PathBuf {
    directory.join(format!("{store}.sqlite"))
}

#[test]
fn the_first_stores_of_a_process_open_at_the_same_moment() {
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        return open_together(Path::new(&directory));
    }
    let scratch = std::env::temp_dir().join(format!("kernoid-spaces-first-open-{}", std::process::id()));
    let failed: Vec<String> = std::thread::scope(|scope| {
        let places: Vec<_> = (0..AT_ONCE)
            .map(|place| {
                let directory = scratch.join(place.to_string());
                scope.spawn(move || {
                    // Made here, so that the processes only open them.
                    std::fs::create_dir_all(&directory).unwrap();
                    for store in 0..STORES {
                        Store::open_encrypted(&file(&directory, store), &[7; 32]).unwrap();
                    }
                    (0..ROUNDS).filter_map(|_| process(&directory)).collect::<Vec<_>>()
                })
            })
            .collect();
        places.into_iter().flat_map(|place| place.join().unwrap()).collect()
    });
    let _ = std::fs::remove_dir_all(&scratch);
    let processes = AT_ONCE * ROUNDS;
    assert!(failed.is_empty(), "{} of {processes} processes failed, the first with:\n{}", failed.len(), failed[0]);
}

/// Starts this test in a process of its own; what it said if it failed.
fn process(directory: &Path) -> Option<String> {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture"])
        .env(DIRECTORY, directory)
        .output()
        .unwrap();
    (!output.status.success()).then(|| String::from_utf8_lossy(&output.stderr).into_owned())
}

fn open_together(directory: &Path) {
    let start = Barrier::new(STORES as usize);
    let errors: Vec<String> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..STORES)
            .map(|store| {
                let start = &start;
                scope.spawn(move || {
                    let file = file(directory, store);
                    start.wait();
                    let since = Instant::now();
                    while since.elapsed() < APART * store {
                        std::hint::spin_loop();
                    }
                    Store::open_encrypted(&file, &[7; 32]).err().map(|error| error.to_string())
                })
            })
            .collect();
        threads.into_iter().filter_map(|thread| thread.join().unwrap()).collect()
    });
    assert!(errors.is_empty(), "{} of {STORES} stores did not open: {errors:?}", errors.len());
}
