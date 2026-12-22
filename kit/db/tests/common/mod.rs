// SPDX-License-Identifier: MIT
//! What the tests on both databases share: a part with a history, and the operations whose plans matter.
#![allow(dead_code, reason = "each test uses some")]

use kernoid_db::model::{Collection, Collections};
use kernoid_db::op::{at_least, at_most, empty, is, now};
use kernoid_db::{BoxFuture, Changes, Db, Error, Field, Index, Object, Only, Op, Part, Result, Row, Step, Tx, Value};
use uuid::Uuid;

/// Version 1: notes by their author. Version 2: a note knows its length, and notes are found by it.
pub fn notes(versions: usize, fill: kernoid_db::model::Fill) -> Part {
    let notes = Collection::new("notes")
        .field(Field::id("id"))
        .field(Field::text("author"))
        .field(Field::text("text"))
        .key(&["id"])
        .index(Index::new("author").up("author").up("id"));
    let mut all = vec![
        vec![Step::Create(notes)],
        vec![
            Step::AddField { to: "notes", field: Field::int("length").optional() },
            Step::Fill { of: "notes", fill },
            Step::AddIndex { to: "notes", index: Index::new("length").up("length").up("author").up("id") },
        ],
        vec![Step::RemoveIndex { of: "notes", index: "length" }, Step::RemoveField { of: "notes", field: "length" }],
    ];
    all.truncate(versions);
    Part::declare("notes", all).unwrap()
}

pub fn note(n: u128, text: &str) -> Object {
    Object::new().set("id", Uuid::from_u128(n)).set("author", format!("a{}", n % 7)).set("text", text)
}

pub fn count_length<'a>(
    _: &'a mut Tx<'static>,
    _: &'a Collections,
    row: &'a Row,
) -> BoxFuture<'a, Result<Option<Changes>>> {
    Box::pin(async move {
        if !row.value("length")?.is_empty() {
            return Ok(None);
        }
        Ok(Some(Changes::new().set("length", row.get::<String>("text")?.len() as i64)))
    })
}

/// As [`count_length`], but it breaks at one note.
fn cut_off<'a>(tx: &'a mut Tx<'static>, of: &'a Collections, row: &'a Row) -> BoxFuture<'a, Result<Option<Changes>>> {
    if row.get::<Uuid>("id").unwrap() == Uuid::from_u128(450) {
        return Box::pin(async { Err(Error::Unsupported("cut off".into())) });
    }
    count_length(tx, of, row)
}

/// Every way through a part's history, on any database.
pub async fn history(db: &Db) {
    let old = notes(1, count_length);
    assert_eq!(db.migrate(&old).await.unwrap().versions, [1]);
    let of = old.of("notes");
    for n in 0..500 {
        assert!(db.insert(of, note(n, &"x".repeat(n as usize % 9))).await.unwrap());
    }

    // Cut off in the middle of the second version: what was done stays, and the old program goes on.
    let broken = db.migrate(&notes(2, cut_off)).await;
    assert!(matches!(broken, Err(Error::Unsupported(_))), "{broken:?}");
    let new = notes(2, count_length);
    let filled = new.of("notes").all().when(at_least("length", 0));
    assert_eq!(db.count(filled.clone(), 1000).await.unwrap(), 400, "two pages of 200");
    assert!(db.insert(of, note(1000, "from the old program")).await.unwrap());

    assert_eq!(db.migrate(&new).await.unwrap().versions, [2], "it goes on where it was");
    assert_eq!(db.count(filled, 1000).await.unwrap(), 501);
    db.ready(&new).await.unwrap();
    db.ready(&old).await.expect("the program of the version before still fits");
    let long = db.find(new.of("notes").by("length").when(at_least("length", 9))).await.unwrap();
    assert_eq!(long.len(), 1);

    let last = notes(3, count_length);
    assert_eq!(db.migrate(&last).await.unwrap().versions, [3]);
    assert!(matches!(db.ready(&new).await, Err(Error::Schema(_))), "its field is gone");
    let by_old = db.migrate(&old).await.unwrap();
    assert!(by_old.newer && by_old.versions.is_empty(), "an old program changes nothing: {by_old:?}");
    assert_eq!(db.count(of.all(), 1000).await.unwrap(), 501);
}

/// A part whose objects are many, and what is asked of them: name, operation, and the index each must use.
pub fn queue() -> Part {
    let jobs = Collection::new("jobs")
        .field(Field::id("id"))
        .field(Field::text("kind"))
        .field(Field::text("state").default("ready"))
        .field(Field::text("lane").optional())
        .field(Field::int("priority").default(0))
        .field(Field::time("due"))
        .key(&["id"])
        .index(Index::new("due").down("priority").up("due").only(Only::is("state", "ready")))
        .index(Index::unique("lane").up("lane").only(Only::is("state", "running")));
    let by_kind = Index::new("kinds").up("state").up("kind").up("id");
    Part::declare("queue", vec![vec![Step::Create(jobs)], vec![Step::AddIndex { to: "jobs", index: by_kind }]]).unwrap()
}

pub fn job(n: u128) -> Object {
    let job = Object::new().set("id", Uuid::from_u128(n)).set("kind", format!("k{}", n % 5));
    let job = job.set("priority", (n % 3) as i64).set("due", jiff::Timestamp::from_second(n as i64).unwrap());
    if n.is_multiple_of(10) { job.set("state", "done") } else { job.set("lane", format!("l{}", n % 50)) }
}

pub fn questions(part: &Part) -> Vec<(&'static str, Op, &'static str)> {
    let jobs = part.of("jobs");
    let changes = Changes::new().set("state", "running");
    let take = Op::Take { find: jobs.by("due").when(at_most("due", now())).limit(1), changes: changes.clone() };
    let kinds = jobs.by("kinds");
    let some = Uuid::from_u128(77);
    let tuple = |n: u128| vec![Value::from("ready"), format!("k{}", n % 5).into(), Uuid::from_u128(n).into()];
    let tuples = vec![tuple(77), tuple(1234)];
    vec![
        ("take", take, "jobs_due"),
        ("the first due", Op::Find(jobs.by("due").limit(1)), "jobs_due"),
        ("a priority", Op::Find(jobs.by("due").when(is("priority", 1)).limit(1)), "jobs_due"),
        ("the next kind", Op::Find(kinds.clone().when(is("state", "ready")).after(["k1"]).limit(1)), "jobs_kinds"),
        (
            "a page",
            Op::Find(kinds.clone().after([Value::from("ready"), "k1".into(), some.into()]).limit(20)),
            "jobs_kinds",
        ),
        (
            "a page backwards",
            Op::Find(kinds.clone().after([Value::from("ready"), "k1".into(), some.into()]).backwards().limit(20)),
            "jobs_kinds",
        ),
        (
            "a page of two directions",
            Op::Find(jobs.by("due").when(is("priority", 1)).when(empty("lane")).limit(20)),
            "jobs_due",
        ),
        ("some", Op::Find(kinds.clone().each(&["state", "kind", "id"], tuples)), "jobs_"),
        ("old ones", Op::RemoveAll(kinds.clone().when(is("state", "done")).limit(10)), "jobs_kinds"),
        (
            "a count",
            Op::Count { find: kinds.when(is("state", "ready")).when(is("kind", "k2")).limit(100), size_of: None },
            "jobs_kinds",
        ),
        ("one", Op::Change { one: jobs.at([some]), changes }, "jobs"),
    ]
}
