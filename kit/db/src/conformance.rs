// SPDX-License-Identifier: MIT
//! What every adapter has to pass. [`suite`] runs on a database without the collections of [`part`]; it panics where
//! the adapter does not keep what the interface promises. [`same`] runs random operations on two databases and
//! compares every answer – [`crate::memory::Memory`] is the one to compare with.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::json;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::model::{Collection, Field, Index, Only, Part, Step};
use crate::op::{
    Changes, Cond, Find, Object, Op, ago, all, any, at_least, at_most, below, empty, from_now, holds, is, is_not, now,
    one_of, present, within,
};
use crate::{Capabilities, Db, Error, Isolation, Reply, Row, Value};

/// The collections the suite uses.
pub fn part() -> Part {
    let items = Collection::new("conf_items")
        .field(Field::id("id"))
        .field(Field::text("name").max(200))
        .field(Field::int("rank").default(0))
        .field(Field::bool("flag").default(false))
        .field(Field::time("due"))
        .field(Field::text("state").default("ready"))
        .field(Field::text("lane").optional())
        .field(Field::text("mode").optional())
        .field(Field::text("label").optional())
        .field(Field::text("holder").optional())
        .field(Field::bytes("data").optional().max(1 << 20))
        .field(Field::json("extra").optional())
        .field(Field::texts("tags").optional())
        .key(&["id"])
        .index(Index::new("due").down("rank").up("due").only(Only::is("state", "ready")))
        .index(Index::new("name").up("name").down("rank").up("id"))
        .index(Index::new("label_pages").up("label").up("id").only(Only::present("label")))
        .index(Index::unique("label").up("label"))
        .index(Index::unique("lane").up("lane").only(Only::is("state", "running")).only(Only::is("mode", "exclusive")))
        .wakes("conf");
    let lines = Collection::new("conf_lines")
        .field(Field::id("item"))
        .field(Field::int("seq"))
        .field(Field::text("text"))
        .key(&["item", "seq"])
        .belongs_to("conf_items", &["item"])
        .append_only();
    let counters =
        Collection::new("conf_counters").field(Field::text("name")).field(Field::int("value")).key(&["name"]);
    Part::declare("conformance", vec![vec![Step::Create(items), Step::Create(lines), Step::Create(counters)]])
        .expect("a sound declaration")
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(1_700_000_000 + seconds).expect("a moment")
}

fn item(id: Uuid, name: &str) -> Object {
    Object::new().set("id", id).set("name", name).set("due", at(0))
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn names(rows: &[Row]) -> Vec<String> {
    rows.iter().map(|row| row.get("name").expect("a name")).collect()
}

async fn clean(db: &Db, part: &Part) {
    for name in ["conf_items", "conf_counters"] {
        db.remove_all(part.of(name).all()).await.expect("empty the collection");
    }
}

/// Every promise in turn.
pub async fn suite(db: &Db) {
    let part = part();
    assert!(matches!(db.ready(&part).await, Err(Error::Schema(_))), "nothing is there before the migration");
    assert_eq!(db.migrate(&part).await.expect("migrate").versions, [1]);
    assert_eq!(db.migrate(&part).await.expect("migrate again").versions, [] as [i64; 0]);
    db.ready(&part).await.expect("ready after the migration");
    let needed = Capabilities { transactions: true, ..Capabilities::default() };
    db.needs(needed).expect("transactions");
    let has_clock = db.needs(Capabilities { clock: true, ..needed });
    assert_eq!(has_clock.is_ok(), db.capabilities().clock, "{has_clock:?}");

    values(db, &part).await;
    refusals(db, &part).await;
    conditions(db, &part).await;
    writes(db, &part).await;
    owners(db, &part).await;
    orders(db, &part).await;
    takes(db, &part).await;
    transactions(db, &part).await;
    clock(db, &part).await;
    waking(db, &part).await;
    takers(db, &part).await;
    lanes(db, &part).await;
    counters(db, &part).await;
    skew(db, &part).await;
    clean(db, &part).await;
}

/// What was written comes back, the ends of every kind too.
async fn values(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    let odd = ["", "'", "\"; DROP TABLE conf_items; --", "$1 ?1 %s \\", "é e\u{301} 漢字 🦀", "\u{1}\u{7f}\n\r\t"];
    for (place, text) in odd.iter().enumerate() {
        let whole = item(id(place as u128), text)
            .set("rank", if place % 2 == 0 { i64::MIN } else { i64::MAX })
            .set("flag", place % 2 == 0)
            .set("due", Timestamp::new(-1 - place as i64, -999_999_999).expect("a moment"))
            .set("lane", *text)
            .set("data", (0..=255u8).cycle().take(place * 700).collect::<Vec<_>>())
            .set("extra", json!({ *text: [null, true, 1, -2.5, { "n": "ü" }] }))
            .set("tags", vec![(*text).to_owned(), String::new()]);
        assert!(db.insert(items, whole).await.expect("insert"));
        let row = db.get(items.at([id(place as u128)])).await.expect("get").expect("the object");
        assert_eq!(row.get::<String>("name").expect("name"), *text);
        assert_eq!(row.get::<i64>("rank").expect("rank"), if place % 2 == 0 { i64::MIN } else { i64::MAX });
        assert_eq!(row.get::<bool>("flag").expect("flag"), place % 2 == 0);
        let due = Timestamp::new(-1 - place as i64, -999_999_000).expect("a moment");
        assert_eq!(row.get::<Timestamp>("due").expect("due"), due, "to the microsecond");
        assert_eq!(row.get::<Option<Vec<u8>>>("data").expect("data").map(|data| data.len()), Some(place * 700));
        let extra: serde_json::Value = row.get("extra").expect("extra");
        assert_eq!(extra, json!({ *text: [null, true, 1, -2.5, { "n": "ü" }] }));
        assert_eq!(row.get::<Vec<String>>("tags").expect("tags"), [(*text).to_owned(), String::new()]);
        assert_eq!(row.get::<String>("state").expect("state"), "ready", "the default");
        assert_eq!(row.get::<Option<String>>("holder").expect("holder"), None);
        let found = db.find(items.by("name").when(is("name", *text))).await.expect("find");
        assert_eq!(found.len(), 1, "{text:?} is found by itself");
    }
    // JSON's `null` is a value; an empty field is none.
    db.insert(items, item(id(90), "null").set("extra", json!(null))).await.expect("insert");
    let null = db.get(items.at([id(90)]).when(present("extra"))).await.expect("get");
    assert!(null.is_some_and(|row| row.value("extra").is_ok_and(|extra| *extra == Value::Json(json!(null)))));
    // Only what was asked for is read.
    let some = db.get(items.at([id(90)]).read(&["rank"])).await.expect("get").expect("the object");
    assert!(some.get::<i64>("rank").is_ok() && some.get::<String>("name").is_err());
}

/// What the interface refuses reaches no database.
async fn refusals(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    let refused = |result: Result<bool, Error>, what: &str| {
        assert!(matches!(result, Err(Error::Invalid(_))), "{what}: {result:?}");
    };
    refused(db.insert(items, item(id(1), "a\0b")).await, "NUL in a text");
    refused(db.insert(items, item(id(1), "a").set("extra", json!([{ "a\0": 1 }]))).await, "NUL in JSON");
    refused(db.insert(items, item(id(1), "a").set("tags", vec!["\0".to_owned()])).await, "NUL in a list");
    refused(db.insert(items, Object::new().set("id", id(1))).await, "a missing field");
    refused(db.insert(items, item(id(1), "a").set("nothing", 1)).await, "a field that is not declared");
    refused(db.insert(items, item(id(1), "a").set("rank", "one")).await, "another kind");
    refused(db.insert(items, item(id(1), "a").set("rank", Value::Empty)).await, "an empty field that may not be");
    refused(db.insert(items, item(id(1), &"x".repeat(201))).await, "too long");
    refused(db.insert(items, item(id(1), "a").set("name", now())).await, "a moment in a text");
    let find = async |find: Find, what: &str| {
        let result = db.find(find).await;
        assert!(matches!(result, Err(Error::Invalid(_))), "{what}: {result:?}");
    };
    find(items.by("nothing"), "an index that is not declared").await;
    find(items.by("label"), "an order by what may be empty").await;
    find(items.all().when(is("nothing", 1)), "a condition on no field").await;
    find(items.all().when(is("extra", json!(1))), "comparing JSON").await;
    find(items.all().when(below("lane", Value::Empty)), "less than nothing").await;
    find(items.by("due").after([1i64]).after([Value::from(1i64), at(0).into()]), "pages that lose objects").await;
    find(items.by("name").each(&["rank"], vec![vec![1i64]]), "each of a field that is not the first").await;
    let result = db.change(items.at([id(1)]), Changes::new().set("id", id(2))).await;
    assert!(matches!(result, Err(Error::Invalid(_))), "a key never changes");
    let result = db.change(items.at([id(1)]), Changes::new().set("rank", 1).add("rank", 1)).await;
    assert!(matches!(result, Err(Error::Invalid(_))), "a field changes once");
    assert_eq!(db.count(items.all().when(is("id", id(1))), 10).await.expect("count"), 0, "nothing was written");
}

async fn conditions(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    for n in 0..6i64 {
        let mut object = item(id(n as u128), &format!("n{n}")).set("rank", n).set("due", at(n)).set("flag", n > 3);
        if n % 2 == 0 {
            object = object.set("lane", format!("l{n}")).set("tags", (0..n).map(|t| t.to_string()).collect::<Vec<_>>());
        }
        assert!(db.insert(items, object).await.expect("insert"));
    }
    let found = async |cond: Cond| {
        let rows = db.find(items.all().when(cond.clone())).await.unwrap_or_else(|error| panic!("{cond:?}: {error}"));
        rows.iter().map(|row| row.get::<i64>("rank").expect("rank")).collect::<Vec<_>>()
    };
    assert_eq!(found(is("rank", 3)).await, [3]);
    assert_eq!(found(is("flag", true)).await, [4, 5]);
    assert_eq!(found(is_not("lane", "l2")).await, [0, 1, 3, 4, 5], "an empty field has another value");
    assert_eq!(found(empty("lane")).await, [1, 3, 5]);
    assert_eq!(found(present("lane")).await, [0, 2, 4]);
    assert_eq!(found(below("lane", "l4")).await, [0, 2], "an empty field is not less than anything");
    assert_eq!(found(at_most("due", at(2))).await, [0, 1, 2]);
    assert_eq!(found(at_least("id", id(4))).await, [4, 5]);
    assert_eq!(found(one_of("rank", [1, 4, 9])).await, [1, 4]);
    assert_eq!(found(one_of("name", ["n0", "x"])).await, [0]);
    assert_eq!(found(one_of("due", [at(5)])).await, [5]);
    assert_eq!(found(one_of("id", [id(5)])).await, [5]);
    assert_eq!(found(one_of("rank", Vec::<i64>::new())).await, [] as [i64; 0]);
    let some = ["0".to_owned(), "1".to_owned(), "z".to_owned()];
    assert_eq!(found(within("tags", &some)).await, [0, 2], "a field without a list is within nothing");
    assert_eq!(found(within("tags", &[])).await, [0]);
    assert_eq!(found(holds("tags", "1")).await, [2, 4], "neither an empty list nor none holds anything");
    assert_eq!(found(holds("tags", "z")).await, [] as [i64; 0]);
    assert_eq!(found(any([is("rank", 1), all([is("flag", true), below("rank", 5)])])).await, [1, 4]);
    assert_eq!(found(any([])).await, [] as [i64; 0]);
    assert_eq!(found(all([])).await.len(), 6);
}

async fn writes(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    let first = item(id(1), "first").set("label", "one");
    assert!(db.insert(items, first.clone()).await.expect("insert"));
    assert!(!db.insert(items, first.clone()).await.expect("insert again"), "the key is there");
    assert!(!db.insert(items, item(id(2), "b").set("label", "one")).await.expect("insert"), "the label is taken");
    assert!(db.insert(items, item(id(2), "b")).await.expect("insert"), "no label");
    assert!(db.insert(items, item(id(3), "c")).await.expect("insert"), "empty labels do not meet");

    let taken = db.change(items.at([id(2)]), Changes::new().set("label", "one")).await;
    assert!(matches!(taken, Err(Error::Taken)), "{taken:?}");
    let taken = db.put(items, item(id(2), "b").set("label", "one")).await;
    assert!(matches!(taken, Err(Error::Taken)), "{taken:?}");

    let changed = db.change(items.at([id(1)]).when(is("rank", 0)), Changes::new().add("rank", 5).clear("label")).await;
    let changed = changed.expect("change").expect("it was so");
    assert_eq!((changed.get::<i64>("rank").ok(), changed.get::<Option<String>>("label").ok()), (Some(5), Some(None)));
    let not = db.change(items.at([id(1)]).when(is("rank", 0)), Changes::new().add("rank", 5)).await.expect("change");
    assert!(not.is_none(), "it is not so any more");
    assert!(db.change(items.at([id(77)]), Changes::new().add("rank", 5)).await.expect("change").is_none());

    assert!(!db.put_when(items, item(id(1), "other"), is("rank", 6)).await.expect("put"), "the condition fails");
    assert!(db.put_when(items, item(id(1), "other"), is("rank", 5)).await.expect("put"));
    assert!(db.put_when(items, item(id(4), "new"), is("rank", 99)).await.expect("put"), "nothing to compare with");
    let row = db.get(items.at([id(1)])).await.expect("get").expect("the object");
    assert_eq!((row.get::<String>("name").ok().as_deref(), row.get::<i64>("rank").ok()), (Some("other"), Some(0)));

    assert_eq!(db.change_all(items.all().limit(3), Changes::new().set("holder", "me")).await.expect("change"), 3);
    assert_eq!(db.count(items.all().when(is("holder", "me")), 9).await.expect("count"), 3);
    assert_eq!(db.count(items.all(), 2).await.expect("count"), 2, "no more than asked");
    assert!(!db.remove(items.at([id(1)]).when(is("rank", 3))).await.expect("remove"));
    assert!(db.remove(items.at([id(1)])).await.expect("remove"));
    assert_eq!(db.remove_all(items.all().when(is("holder", "me")).limit(1)).await.expect("remove"), 1);
    assert_eq!(db.remove_all(items.all()).await.expect("remove"), 2);
}

async fn owners(db: &Db, part: &Part) {
    clean(db, part).await;
    let (items, lines) = (part.of("conf_items"), part.of("conf_lines"));
    let line = |of: u128, seq: i64, text: &str| Object::new().set("item", id(of)).set("seq", seq).set("text", text);
    let alone = db.insert(lines, line(1, 0, "x")).await;
    assert!(matches!(alone, Err(Error::NoOwner)), "{alone:?}");
    for of in [1, 2] {
        db.insert(items, item(id(of), "owner")).await.expect("insert");
        for seq in 0..3 {
            assert!(db.insert(lines, line(of, seq, "äx")).await.expect("insert"));
        }
    }
    let of_1 = lines.all().when(is("item", id(1)));
    assert_eq!(db.size(of_1.clone(), "text").await.expect("size"), 9, "bytes, not letters");
    assert_eq!(db.size(of_1.clone().when(at_least("seq", 9)), "text").await.expect("size"), 0);
    assert_eq!(db.sum(of_1.clone(), "seq").await.expect("sum"), 3);
    assert_eq!(db.sum(of_1.clone().when(at_least("seq", 9)), "seq").await.expect("sum"), 0);
    assert!(matches!(db.sum(of_1.clone(), "text").await, Err(Error::Invalid(_))));
    let last = db.first(of_1.clone().backwards().read(&["seq"])).await.expect("find").expect("a line");
    assert_eq!(last.get::<i64>("seq").ok(), Some(2));
    assert!(db.remove(lines.at([Value::from(id(1)), 0.into()])).await.is_err(), "lines go only with their item");
    assert!(db.remove(items.at([id(1)])).await.expect("remove"));
    assert_eq!(db.count(of_1, 9).await.expect("count"), 0, "they went with it");
    assert_eq!(db.count(lines.all().when(is("item", id(2))), 9).await.expect("count"), 3);
}

async fn orders(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    // By bytes, whatever the language of the machine says.
    let sorted = ["", "A", "Z", "_", "a", "ab", "b", "z", "ä", "漢"];
    for (place, name) in sorted.iter().enumerate().rev() {
        for rank in 0..3i64 {
            let object = item(id((place * 10) as u128 + rank as u128), name).set("rank", rank);
            let object = object.set("label", format!("{name}{rank}"));
            db.insert(items, object).await.expect("insert");
        }
    }
    let rows = db.find(items.by("name").when(is("rank", 1))).await.expect("find");
    assert_eq!(names(&rows), sorted);
    let rows = db.find(items.by("name").when(is("rank", 1)).when(at_least("name", "a")).when(below("name", "b"))).await;
    assert_eq!(names(&rows.expect("find")), ["a", "ab"]);

    // Page by page along both directions of a mixed order: everything once.
    let whole = db.find(items.by("name")).await.expect("find");
    let ranks: Vec<i64> = whole.iter().take(3).map(|row| row.get("rank").expect("rank")).collect();
    assert_eq!((whole.len(), ranks), (30, vec![2, 1, 0]));
    for backwards in [false, true] {
        let mut wanted: Vec<_> = whole.iter().map(|row| row.key().expect("key")).collect();
        let mut find = items.by("name").limit(4);
        if backwards {
            wanted.reverse();
            find = find.backwards();
        }
        let (mut seen, mut next) = (Vec::new(), find.clone());
        loop {
            let page = db.find(next).await.expect("find");
            let Some(last) = page.last() else { break };
            next = find.clone().after(["name", "rank", "id"].map(|name| last.value(name).expect("read").clone()));
            seen.extend(page.iter().map(|row| row.key().expect("key")));
        }
        assert_eq!(seen, wanted);
    }
    // Every name once: past all that begin with the last.
    let (mut seen, mut last) = (Vec::new(), None);
    loop {
        let mut find = items.by("name").read(&["name"]);
        if let Some(last) = last {
            find = find.after([Value::Text(last)]);
        }
        let Some(row) = db.first(find).await.expect("find") else { break };
        let name: String = row.get("name").expect("name");
        seen.push(name.clone());
        last = Some(name);
    }
    assert_eq!(seen, sorted);

    // Many beginnings at once, a double one and one that is not there among them.
    let each = items.by("name").each(&["name"], vec![vec!["a"], vec!["漢"], vec!["a"], vec!["nobody"]]);
    assert_eq!(db.find(each).await.expect("find").len(), 6);
    let tuples = vec![vec![Value::from("a"), 1.into()], vec!["b".into(), 2.into()], vec!["b".into(), 7.into()]];
    let mut two = names(&db.find(items.by("name").each(&["name", "rank"], tuples)).await.expect("find"));
    two.sort();
    assert_eq!(two, ["a", "b"]);
    let none = items.by("name").each(&["name"], Vec::<Vec<Value>>::new());
    assert!(db.find(none).await.expect("find").is_empty());
}

fn free(items: &Arc<Collection>) -> Find {
    items.by("due").when(at_most("due", now()))
}

fn mine(holder: &str) -> Changes {
    Changes::new().set("state", "running").set("holder", holder)
}

async fn takes(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    let far = Timestamp::now() + jiff::SignedDuration::from_hours(100);
    let jobs = [("low", 0, at(0)), ("later", 5, far), ("high", 5, at(2)), ("higher", 5, at(1))];
    for (place, (name, rank, due)) in jobs.into_iter().enumerate() {
        let object = item(id(place as u128), name).set("rank", rank).set("due", due);
        db.insert(items, object).await.expect("insert");
    }
    let mut taken = Vec::new();
    while let Some(row) = db.take(free(items), mine("me")).await.expect("take") {
        assert_eq!(row.get::<String>("state").ok().as_deref(), Some("running"), "as it is after the change");
        taken.push(row.get::<String>("name").expect("name"));
    }
    assert_eq!(taken, ["higher", "high", "low"]);

    // What a unique index forbids is passed over, however much of it waits.
    clean(db, part).await;
    for place in 0..70 {
        let lane = item(id(place), "lane").set("lane", "one").set("mode", "exclusive").set("rank", 9);
        db.insert(items, lane).await.expect("insert");
    }
    db.insert(items, item(id(100), "free").set("lane", "one").set("mode", "loose")).await.expect("insert");
    let first = db.take(free(items), mine("a")).await.expect("take").expect("one of the lane");
    assert_eq!(first.get::<String>("name").ok().as_deref(), Some("lane"));
    let second = db.take(free(items), mine("b")).await.expect("take").expect("one outside the lane");
    assert_eq!(second.get::<String>("name").ok().as_deref(), Some("free"));
    // Outside it, too: it says nothing about lanes.
    db.insert(items, item(id(101), "silent").set("lane", "one")).await.expect("insert");
    let third = db.take(free(items), mine("b")).await.expect("take").expect("one outside the lane");
    assert_eq!(third.get::<String>("name").ok().as_deref(), Some("silent"));
    assert!(db.take(free(items), mine("c")).await.expect("take").is_none());
    db.remove(items.at(first.key().expect("key"))).await.expect("remove");
    assert!(db.take(free(items), mine("c")).await.expect("take").is_some());
}

async fn transactions(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    for isolation in [Isolation::Locked, Isolation::Serializable] {
        let mut tx = db.begin(isolation).await.expect("begin");
        assert!(tx.insert(items, item(id(1), "a")).await.expect("insert"));
        assert!(tx.get(items.at([id(1)])).await.expect("get").is_some(), "it sees its own");
        tx.rollback().await.expect("rollback");
        let mut tx = db.begin(isolation).await.expect("begin");
        assert!(tx.insert(items, item(id(1), "a")).await.expect("insert"));
        drop(tx);
        assert_eq!(db.count(items.all(), 9).await.expect("count"), 0, "nothing of either");

        // After an error nothing is committed, not even by one who overlooks it.
        db.insert(items, item(id(5), "e").set("label", "x")).await.expect("insert");
        let mut tx = db.begin(isolation).await.expect("begin");
        assert!(tx.insert(items, item(id(1), "a")).await.expect("insert"));
        assert!(tx.put(items, item(id(2), "b").set("label", "x")).await.is_err());
        assert!(tx.get(items.at([id(1)])).await.is_err());
        assert!(tx.commit().await.is_err());
        assert_eq!(db.count(items.all(), 9).await.expect("count"), 1);

        // Handed on to another part, and committed by who began it.
        let done = crate::transaction!(db, isolation, |tx| {
            tx.insert(items, item(id(1), "a")).await?;
            let mut lent = db.lend(&mut *tx)?;
            lent.insert(items, item(id(2), "b")).await?;
            drop(lent);
            tx.insert(items, item(id(3), "c")).await
        });
        assert!(done.expect("transaction"));
        assert_eq!(db.count(items.all(), 9).await.expect("count"), 4);
        clean(db, part).await;
    }
}

async fn clock(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    db.insert(items, item(id(1), "a").set("due", from_now(Duration::from_secs(60)))).await.expect("insert");
    let due: Timestamp = db.get(items.at([id(1)])).await.expect("get").expect("the object").get("due").expect("due");
    let ahead = db.now().await.expect("now").duration_until(due).as_secs_f64();
    assert!((55.0..=60.0).contains(&ahead), "a minute from now, not {ahead} s");
    let old = items.at([id(1)]).when(below("due", ago(Duration::from_secs(1))));
    assert!(db.get(old).await.expect("get").is_none());
    let soon = items.at([id(1)]).when(below("due", from_now(Duration::from_secs(120))));
    assert!(db.get(soon).await.expect("get").is_some());

    // The same clock inside a transaction, also in one that was handed on; where the database has it, it stands still
    // there and is what `now()` writes.
    let mut tx = db.begin(Isolation::Locked).await.expect("begin");
    let first = tx.now().await.expect("now");
    assert!(first.duration_since(db.now().await.expect("now")).as_secs_f64().abs() < 5.0);
    let mut handed = db.lend(&mut tx).expect("the same database");
    handed.change(items.at([id(1)]), Changes::new().set("due", now())).await.expect("change");
    let again = handed.now().await.expect("now");
    drop(handed);
    let written: Timestamp = tx.get(items.at([id(1)])).await.expect("get").expect("it").get("due").expect("due");
    assert!(first <= written && written <= again, "{first} {written} {again}");
    if db.capabilities().clock {
        assert_eq!(first, again);
    }
    tx.commit().await.expect("commit");
}

async fn waking(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items");
    let mut listener = db.listen(items).await.expect("listen");
    let long = Duration::from_secs(10);
    while listener.wait(Duration::from_millis(600)).await.expect("wait") {}

    let mut tx = db.begin(Isolation::Locked).await.expect("begin");
    tx.insert(items, item(id(1), "a")).await.expect("insert");
    tx.wake(items, "a").await.expect("wake");
    if db.capabilities().several_writers {
        assert!(!listener.wait(Duration::from_millis(300)).await.expect("wait"), "not before the commit");
    }
    tx.commit().await.expect("commit");
    assert!(listener.wait(long).await.expect("wait"), "after the commit");
    assert!(db.get(items.at([id(1)])).await.expect("get").is_some());
    db.wake(items, "b").await.expect("wake");
    assert!(listener.wait(long).await.expect("wait"), "by itself");
}

/// Many take at the same time: every object goes to one of them.
async fn takers(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items").clone();
    for n in 0..120 {
        db.insert(&items, item(id(n), "job").set("rank", (n % 3) as i64)).await.expect("insert");
    }
    let mut tasks = JoinSet::new();
    for taker in 0..8 {
        let (db, items) = (db.clone(), items.clone());
        tasks.spawn(async move {
            let mut own = Vec::new();
            while let Some(row) = db.take(free(&items), mine(&taker.to_string())).await.expect("take") {
                own.push(row.get::<Uuid>("id").expect("id"));
            }
            own
        });
    }
    let taken: Vec<Uuid> = tasks.join_all().await.into_iter().flatten().collect();
    assert_eq!((taken.len(), taken.iter().collect::<BTreeSet<_>>().len()), (120, 120));
}

/// At most one of a lane at a time, with many takers.
async fn lanes(db: &Db, part: &Part) {
    clean(db, part).await;
    let items = part.of("conf_items").clone();
    for n in 0..60u128 {
        let object = item(id(n), "job").set("lane", (n % 3).to_string()).set("mode", "exclusive");
        db.insert(&items, object).await.expect("insert");
    }
    let mut tasks = JoinSet::new();
    for taker in 0..6 {
        let (db, items) = (db.clone(), items.clone());
        tasks.spawn(async move {
            let mut done = 0;
            for _ in 0..4000 {
                match db.take(free(&items), mine(&taker.to_string())).await {
                    Ok(Some(row)) => {
                        let lane: String = row.get("lane").expect("lane");
                        let running = items.by("lane").when(is("lane", lane));
                        assert_eq!(db.count(running, 9).await.expect("count"), 1, "alone in its lane");
                        let own = items.at(row.key().expect("key")).when(is("holder", taker.to_string()));
                        assert!(db.change(own, Changes::new().set("state", "done")).await.expect("done").is_some());
                        done += 1;
                    }
                    Ok(None) if db.count(items.by("due"), 1).await.expect("count") == 0 => break,
                    Ok(None) | Err(Error::Again) => tokio::task::yield_now().await,
                    Err(error) => panic!("{error}"),
                }
            }
            done
        });
    }
    assert_eq!(tasks.join_all().await.into_iter().sum::<i32>(), 60);
}

/// Nothing added is lost, by whatever way it is added.
async fn counters(db: &Db, part: &Part) {
    clean(db, part).await;
    let counters = part.of("conf_counters").clone();
    db.insert(&counters, Object::new().set("name", "n").set("value", 0)).await.expect("insert");
    let mut tasks = JoinSet::new();
    for _ in 0..6 {
        let (db, counters) = (db.clone(), counters.clone());
        tasks.spawn(async move {
            let one = counters.at(["n"]);
            for _ in 0..10 {
                db.change(one.clone(), Changes::new().add("value", 1)).await.expect("change");
                for isolation in [Isolation::Locked, Isolation::Serializable] {
                    let added = crate::transaction!(db, isolation, |tx| {
                        let row = tx.lock(one.clone()).await?.expect("the counter");
                        let next = row.get::<i64>("value")? + 1;
                        tx.change(one.clone(), Changes::new().set("value", next)).await
                    });
                    added.expect("transaction");
                }
            }
        });
    }
    tasks.join_all().await;
    let row = db.get(counters.at(["n"])).await.expect("get").expect("the counter");
    assert_eq!(row.get::<i64>("value").expect("value"), 180);
}

/// Two that each read what the other changes: one after the other, or one again.
async fn skew(db: &Db, part: &Part) {
    clean(db, part).await;
    let counters = part.of("conf_counters").clone();
    for round in 0..15 {
        for name in ["x", "y"] {
            db.put(&counters, Object::new().set("name", name).set("value", 1)).await.expect("put");
        }
        let mut tasks = JoinSet::new();
        for name in ["x", "y", "x", "y"] {
            let (db, counters) = (db.clone(), counters.clone());
            tasks.spawn(async move {
                let left = crate::transaction!(db, Isolation::Serializable, |tx| {
                    let rows = tx.find(counters.all()).await?;
                    let sum = rows.iter().map(|row| row.get::<i64>("value")).sum::<Result<i64, _>>()?;
                    tokio::task::yield_now().await;
                    if sum > 1 {
                        tx.change(counters.at([name]), Changes::new().add("value", -1)).await?;
                    }
                    Ok::<_, Error>(())
                });
                left.expect("transaction");
            });
        }
        tasks.join_all().await;
        let rows = db.find(counters.all()).await.expect("find");
        let sum: i64 = rows.iter().map(|row| row.get::<i64>("value").expect("value")).sum();
        assert_eq!(sum, 1, "round {round}: one of the two always stays");
    }
}

/// Numbers that look random and are the same for the same seed.
#[derive(Debug, Clone)]
pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    /// Below `sides`.
    pub fn roll(&mut self, sides: u64) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % sides
    }

    fn pick<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.roll(of.len() as u64) as usize].clone()
    }
}

const TEXTS: [&str; 7] = ["", "a", "B", "b", "ä", "a'\"", "ready"];

fn random_value(dice: &mut Dice, field: &str) -> Value {
    let maybe = |dice: &mut Dice, value: Value| if dice.roll(3) == 0 { Value::Empty } else { value };
    let text = Value::from(dice.pick(&TEXTS));
    match field {
        "id" => id(dice.roll(25).into()).into(),
        "rank" => (dice.roll(4) as i64 - 1).into(),
        "flag" => (dice.roll(2) == 0).into(),
        "due" => at(dice.roll(5) as i64).into(),
        "state" => dice.pick(&["ready", "running", "done"]).into(),
        "mode" => maybe(dice, "exclusive".into()),
        "lane" | "label" | "holder" => maybe(dice, text),
        "data" => maybe(dice, vec![7u8; dice.clone().roll(9) as usize].into()),
        "extra" => maybe(dice, json!({ "a": [1, "b"] }).into()),
        "tags" => maybe(dice, vec![dice.clone().pick(&TEXTS).to_owned()].into()),
        _ => text,
    }
}

fn random_cond(dice: &mut Dice, deep: bool) -> Cond {
    let field = dice.pick(&["id", "name", "rank", "flag", "due", "state", "lane", "label", "holder"]);
    let value = random_value(dice, field);
    if value.is_empty() {
        return if dice.roll(2) == 0 { empty(field) } else { present(field) };
    }
    match dice.roll(if deep { 10 } else { 8 }) {
        0 | 1 => is(field, value),
        2 => is_not(field, value),
        3 => Cond::Below(field, value.into()),
        4 => Cond::AtLeast(field, value.into()),
        5 => one_of(field, [value, random_value(dice, field)].into_iter().filter(|value| !value.is_empty())),
        6 => within("tags", &[dice.pick(&TEXTS).to_owned(), "a".into()]),
        7 => holds("tags", dice.pick(&TEXTS)),
        8 => any([random_cond(dice, false), random_cond(dice, false)]),
        _ => all([random_cond(dice, false), random_cond(dice, false)]),
    }
}

fn random_find(dice: &mut Dice, items: &Arc<Collection>) -> Find {
    let mut find = match dice.roll(5) {
        0 => items.by("due"),
        1 => items.by("name"),
        2 => items.by("label_pages"),
        3 => items.by("lane").when(present("lane")),
        _ => items.all(),
    };
    for _ in 0..dice.roll(3) {
        find = find.when(random_cond(dice, true));
    }
    if dice.roll(3) == 0 {
        find = find.backwards();
    }
    if dice.roll(6) == 0 && find.index == Some("name") {
        let tuples = (0..dice.roll(4)).map(|_| vec![random_value(dice, "name"), random_value(dice, "rank")]);
        return find.each(&["name", "rank"], tuples.collect());
    }
    let order = find.order().expect("declared");
    // Cut off only where the order says exactly which objects are left.
    if order.iter().any(|(name, _)| *name == "id") {
        if dice.roll(3) == 0 {
            let values: Vec<_> = order.iter().map(|(name, _)| random_value(dice, name)).collect();
            let some = 1 + dice.roll(values.len() as u64) as usize;
            if !values.iter().any(Value::is_empty) {
                find = find.after(values.into_iter().take(some));
            }
        }
        if dice.roll(2) == 0 {
            find = find.limit(1 + dice.roll(6) as u32);
        }
    }
    find
}

fn random_changes(dice: &mut Dice, fields: &[&'static str]) -> Changes {
    let field = dice.pick(fields);
    let changes = Changes::new().set(field, random_value(dice, field));
    if dice.roll(2) == 0 && field != "rank" { changes.add("rank", dice.roll(3) as i64 - 1) } else { changes }
}

fn random_op(dice: &mut Dice, part: &Part) -> Op {
    let (items, lines) = (part.of("conf_items"), part.of("conf_lines"));
    let mut one = items.at([random_value(dice, "id")]);
    if dice.roll(3) == 0 {
        one = one.when(random_cond(dice, true));
    }
    let any_field =
        ["name", "rank", "flag", "due", "state", "lane", "mode", "label", "holder", "data", "extra", "tags"];
    let whole = |dice: &mut Dice| {
        let fields = ["id"].into_iter().chain(any_field);
        fields.fold(Object::new(), |object, field| object.set(field, random_value(dice, field)))
    };
    match dice.roll(15) {
        0..=2 => Op::insert(items, whole(dice)).expect("a whole object"),
        3 => Op::put(items, whole(dice), vec![random_cond(dice, true)]).expect("a whole object"),
        4 | 5 => Op::Change { one, changes: random_changes(dice, &any_field) },
        6 => Op::Remove(one),
        7 | 8 => Op::Find(random_find(dice, items)),
        9 => Op::Count { find: random_find(dice, items), size_of: dice.pick(&[None, Some("name"), Some("data")]) },
        14 => Op::Sum { find: random_find(dice, items), field: "rank" },
        // Fields without a unique index: there the order in which objects change would show.
        10 => Op::ChangeAll {
            find: random_find(dice, items),
            changes: random_changes(dice, &["name", "rank", "flag", "due", "holder"]),
        },
        11 if dice.roll(3) == 0 => Op::RemoveAll(random_find(dice, items)),
        12 => {
            let line = Object::new().set("item", random_value(dice, "id")).set("seq", dice.roll(3) as i64);
            Op::insert(lines, line.set("text", dice.pick(&TEXTS))).expect("a whole object")
        }
        13 => Op::Find(lines.all()),
        _ => {
            // Taken in an order that leaves no choice.
            let find = items.by("name").when(is("state", "ready")).limit(1);
            Op::Take { find, changes: mine("somebody") }
        }
    }
}

/// An answer to compare: objects in no promised order are sorted.
fn plain(op: &Op, reply: Result<Reply, Error>) -> String {
    match reply {
        Ok(Reply::Rows(rows)) => {
            let mut rows: Vec<_> = rows.iter().map(|row| format!("{row:?}")).collect();
            let certain = match op {
                Op::Find(find) => find.order().is_ok_and(|order| order.iter().any(|(name, _)| *name == "id")),
                _ => false,
            };
            if !certain {
                rows.sort();
            }
            rows.join("\n")
        }
        Ok(reply) => format!("{reply:?}"),
        Err(error @ (Error::Taken | Error::NoOwner | Error::Again | Error::Invalid(_))) => format!("{error}"),
        Err(error) => panic!("{op:?}: {error}"),
    }
}

/// Runs the same random operations on both databases, some in transactions that are committed or rolled back, and
/// compares every answer. Both have the collections of [`part`], empty.
pub async fn same(a: &Db, b: &Db, seed: u64, steps: usize) {
    let part = part();
    let mut dice = Dice::new(seed);
    let mut left = steps;
    while left > 0 {
        if dice.roll(6) == 0 {
            let isolation = dice.pick(&[Isolation::Locked, Isolation::Serializable]);
            let mut one = a.begin(isolation).await.expect("begin");
            let mut other = b.begin(isolation).await.expect("begin");
            for _ in 0..1 + dice.roll(8) {
                let op = random_op(&mut dice, &part);
                left = left.saturating_sub(1);
                let answer = one.run(op.clone()).await;
                let failed = answer.is_err();
                let (answer, wanted) = (plain(&op, answer), plain(&op, other.run(op.clone()).await));
                assert_eq!(answer, wanted, "seed {seed}, in a transaction: {op:?}");
                if failed {
                    break;
                }
            }
            if dice.roll(3) == 0 {
                one.rollback().await.expect("rollback");
                other.rollback().await.expect("rollback");
            } else {
                assert_eq!(one.commit().await.is_ok(), other.commit().await.is_ok(), "seed {seed}");
            }
        } else {
            let op = random_op(&mut dice, &part);
            left -= 1;
            let (answer, wanted) = (a.run(op.clone()).await, b.run(op.clone()).await);
            assert_eq!(plain(&op, answer), plain(&op, wanted), "seed {seed}: {op:?}");
        }
    }
    for name in ["conf_items", "conf_lines"] {
        let op = Op::Find(part.of(name).all());
        assert_eq!(plain(&op, a.run(op.clone()).await), plain(&op, b.run(op.clone()).await), "seed {seed}: {name}");
    }
    clean(a, &part).await;
    clean(b, &part).await;
}
