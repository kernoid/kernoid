// SPDX-License-Identifier: MIT
//! The conformance suite on SQLite and in memory, random operations on both and on a device, and names and quoting.

use kernoid_db::conformance::{Dice, part, same, suite};
use kernoid_db::device::Device;
use kernoid_db::memory::Memory;
use kernoid_db::sqlite::SqliteDb;
use kernoid_db::{Db, Error, Field, Object, Part, Step, model::Collection};

mod common;

struct Folder(std::path::PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let path = std::env::temp_dir().join(format!("kernoid-db-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn memory_conforms() {
    suite(&Memory::new().into()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_conforms() {
    let folder = Folder::new("suite");
    suite(&SqliteDb::open(folder.0.join("db")).await.unwrap().into()).await;
    suite(&SqliteDb::in_memory().await.unwrap().into()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_answers_as_memory_does() {
    let (sqlite, memory): (Db, Db) = (SqliteDb::in_memory().await.unwrap().into(), Memory::new().into());
    for db in [&sqlite, &memory] {
        db.migrate(&part()).await.unwrap();
    }
    for seed in 0..60 {
        same(&sqlite, &memory, seed, 150).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_is_whole_while_others_write() {
    let folder = Folder::new("backup");
    let notes = Collection::new("notes").field(Field::int("id")).field(Field::int("twin")).key(&["id"]);
    let part = Part::declare("notes", vec![vec![Step::Create(notes)]]).unwrap();
    let sqlite = SqliteDb::open(folder.0.join("db")).await.unwrap();
    let db: Db = sqlite.clone().into();
    db.migrate(&part).await.unwrap();
    let writing = tokio::spawn({
        let (db, notes) = (db.clone(), part.of("notes").clone());
        async move {
            for id in 0..200_i64 {
                // Two at a time: a copy has both or neither.
                let mut tx = db.begin(kernoid_db::Isolation::Locked).await.unwrap();
                for id in [id, -id - 1] {
                    tx.insert(&notes, Object::new().set("id", id).set("twin", -id - 1)).await.unwrap();
                }
                tx.commit().await.unwrap();
            }
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let copy = folder.0.join("copy.db");
    sqlite.backup(&copy).await.unwrap();
    writing.await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let copied: Db = SqliteDb::open(&copy).await.unwrap().into();
    copied.ready(&part).await.unwrap();
    assert_eq!(copied.count(part.of("notes").all(), 1000).await.unwrap() % 2, 0);
    assert_eq!(db.count(part.of("notes").all(), 1000).await.unwrap(), 400);
    assert!(sqlite.backup(&copy).await.is_err(), "a file that is there stays as it is");
}

/// One build holds sqlx's SQLite and rusqlite's, linked to the same library, and each reads what the other wrote.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_and_a_server_share_a_file() {
    use kernoid_db::{Op, Reply};
    let folder = Folder::new("shared");
    let path = folder.0.join("db");
    let mut device = Device::new(rusqlite::Connection::open(&path).unwrap()).unwrap();
    let part = part();
    device.create(&part).unwrap();
    let counters = part.of("conf_counters");
    let add = |name: &str| Op::insert(counters, Object::new().set("name", name).set("value", 1)).unwrap();
    device.transaction(|run| run(add("device"))).unwrap();
    let undone = device.transaction(|run| {
        run(add("undone"))?;
        Err::<(), _>(Error::Again)
    });
    assert!(undone.is_err());

    let server: Db = SqliteDb::open(&path).await.unwrap().into();
    // Tables that were there before the first migration are taken over.
    server.migrate(&part).await.unwrap();
    server.run(add("server")).await.unwrap();
    let Reply::Rows(rows) = device.run(Op::Find(counters.all())).unwrap() else { panic!("rows") };
    let names: Vec<String> = rows.iter().map(|row| row.get("name").unwrap()).collect();
    assert_eq!(names, ["device", "server"]);
}

#[cfg(unix)]
#[tokio::test]
async fn a_new_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new("private");
    let db: Db = SqliteDb::open(folder.0.join("db")).await.unwrap().into();
    db.migrate(&part()).await.unwrap();
    for file in std::fs::read_dir(&folder.0).unwrap() {
        let file = file.unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0, "{file:?}");
    }
}

#[test]
fn names_are_plain() {
    let declare = |name: &'static str, field: &'static str| {
        let collection = Collection::new(name).field(Field::text(field)).key(&[field]);
        Part::declare("p", vec![vec![Step::Create(collection)]])
    };
    assert!(declare("jobs_2", "a_b").is_ok());
    // A word of SQL is a name like any other: names are quoted.
    assert!(declare("table", "select").is_ok());
    for bad in ["", "A", "1a", "_a", "a-b", "a b", "a\"b", "a;", "ä", "a\0"] {
        assert!(matches!(declare(bad, "a"), Err(Error::Invalid(_))), "{bad:?}");
        assert!(matches!(declare("a", bad), Err(Error::Invalid(_))), "{bad:?}");
    }
    let long: &'static str = "a".repeat(64).leak();
    assert!(declare(long, "a").is_err());
}

#[test]
fn dice_are_repeatable() {
    let roll = |seed| (0..20).map(|_| Dice::new(seed).roll(100)).collect::<Vec<_>>();
    assert_eq!(roll(3), roll(3));
}

#[tokio::test(flavor = "multi_thread")]
async fn versions_follow_each_other() {
    common::history(&Memory::new().into()).await;
    common::history(&SqliteDb::in_memory().await.unwrap().into()).await;
}

#[tokio::test]
async fn sqlite_reads_by_the_index() {
    let sqlite = SqliteDb::in_memory().await.unwrap();
    let db: Db = sqlite.clone().into();
    let part = common::queue();
    db.migrate(&part).await.unwrap();
    for (name, op, index) in common::questions(&part) {
        // Counted by the interface before the adapter sees them.
        let Ok(plan) = sqlite.explain(&op).await else {
            assert_eq!(name, "take");
            continue;
        };
        println!("{name}:\n{plan}\n");
        assert!(plan.contains(index), "{name}: {plan}");
        assert!(!plan.contains("TEMP B-TREE"), "{name} is sorted: {plan}");
        let scans = plan.lines().any(|line| line.starts_with("SCAN jobs") && !line.contains(index));
        assert!(!scans, "{name}: {plan}");
    }
}

/// A program's own transaction, begun with sqlx: the part's changes go with it, or not at all.
#[tokio::test(flavor = "multi_thread")]
async fn sqlx_transactions_are_lent() {
    let folder = Folder::new("lent");
    let sqlite = SqliteDb::open(folder.0.join("db")).await.unwrap();
    let db: Db = sqlite.pool().clone().into();
    let part = part();
    db.migrate(&part).await.unwrap();
    let counters = part.of("conf_counters");
    let one = |name: &str| Object::new().set("name", name).set("value", 1);
    for commit in [false, true] {
        let mut tx = sqlite.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(db.lend(&mut tx).unwrap().insert(counters, one("a")).await.unwrap());
        assert!(db.lend(&mut *tx).unwrap().insert(counters, one("b")).await.unwrap());
        if commit {
            tx.commit().await.unwrap()
        } else {
            tx.rollback().await.unwrap()
        }
        assert_eq!(db.count(counters.all(), 9).await.unwrap(), if commit { 2 } else { 0 });
    }
    // Only to a part in the same kind of database.
    let memory: Db = Memory::new().into();
    let mut tx = sqlite.pool().begin().await.unwrap();
    assert!(matches!(memory.lend(&mut tx), Err(Error::Invalid(_))));
}

/// Tables that are not the declared ones are refused, by what differs.
#[tokio::test]
async fn other_tables_are_not_taken_over() {
    let sqlite = SqliteDb::in_memory().await.unwrap();
    let make = "CREATE TABLE conf_counters (name TEXT PRIMARY KEY, value TEXT NOT NULL, more TEXT NOT NULL)";
    sqlx::Executor::execute(sqlite.pool(), make).await.unwrap();
    let error = Db::from(sqlite).migrate(&part()).await.unwrap_err().to_string();
    for difference in ["value is TEXT, not INTEGER", "more is not declared", "name may be empty"] {
        assert!(error.contains(difference), "{error}");
    }
}
