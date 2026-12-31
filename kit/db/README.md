<!-- SPDX-License-Identifier: MIT -->
# kernoid-db

One way to keep data for every part of a program, whichever database holds it ([KPR
0025](https://github.com/kernoid/kernoid/blob/main/kpr/0025-stores-and-modes.md), 3). A part declares **collections** –
typed fields, a key, the indexes it reads by – and asks for a small set of operations; an adapter carries them out. No
SQL, no table name built at run time, no type of a driver in between.

| Feature | Adapter | For |
|---|---|---|
| `postgres` | `postgres::PostgresDb`, or any `sqlx::PgPool` | several processes and servers |
| `sqlite` | `sqlite::SqliteDb`, or any `sqlx::SqlitePool` | one machine; several processes may share the file |
| `device` | `device::Device`, synchronous, on rusqlite | apps, which have no async runtime |
| `start` | – | `start_sqlite`, the start of SQLite once in a process; `sqlite` and `device` have it, too |
| `memory` | `memory::Memory` | tests, and the reference the others are compared with |
| `conformance` | – | the tests every adapter passes, for adapters written elsewhere |

None is on by default. There is no kernoid server in it: any program may keep its data this way.

```rust
# #[cfg(feature = "memory")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
use kernoid_db::op::{at_most, from_now, now};
use kernoid_db::{Changes, Collection, Db, Field, Index, Object, Only, Part, Step};
use std::time::Duration;

let part = Part::declare("reminders", vec![vec![Step::Create(
    Collection::new("reminders")
        .field(Field::id("id"))
        .field(Field::text("text").max(500))
        .field(Field::time("due"))
        .field(Field::text("state").default("waiting"))
        .field(Field::time("lease_until").optional())
        .key(&["id"])
        .index(Index::new("due").up("due").only(Only::is("state", "waiting"))),
)]])?;
let reminders = part.of("reminders");

let db = Db::from(kernoid_db::memory::Memory::new()); // or a pool of sqlx
db.migrate(&part).await?;
db.insert(reminders, Object::new().set("id", uuid::Uuid::from_u128(1)).set("text", "tea").set("due", now())).await?;

// The next one that is due, for a minute – never the same one to two workers.
let lease = Changes::new().set("state", "taken").set("lease_until", from_now(Duration::from_secs(60)));
let next = db.take(reminders.by("due").when(at_most("due", now())), lease).await?.expect("one is due");
assert_eq!(next.get::<String>("text")?, "tea");
# Ok(())
# })}
# #[cfg(not(feature = "memory"))]
# fn main() {}
```

## What it promises

- **Operations.** `get`, `find`, `first`, `count` (up to a limit), `size` (the bytes of a field), `sum` (of an integer
  field), `insert` (says whether it did), `put`, `put_when`, `change`, `change_all`, `remove`, `remove_all`, `take`,
  `lock`, `lock_shared`, `wake`. A `find` names the index it reads by (`collection.by("due")`; `.all()` is the primary key), comes in
  that index's order and goes on after a place (`.after([…])`) – there is no `OFFSET`, no join, no `GROUP BY`.
- **Conditions.** `.when(…)` on any operation. A comparison with an empty field does not hold; `empty` and `present` ask for
  that.
- **`take`** changes the first object found and gives it back, passing over those another transaction holds and those
  whose change a unique index would refuse (a second running job of an exclusive key).
- **Transactions.** `transaction!(db, isolation, |tx| { … })` does the block again when another transaction was in the way
  (`Error::Again`), so it does nothing outside the transaction. `Isolation::Serializable` holds for what was read and written;
  `Isolation::Locked` holds for objects read with `lock` or written – enough, and cheaper, where one object stands for the
  rest. `lock_shared` holds an object that many decide on and few change: they hold it together, and who changes it waits
  for all of them – in PostgreSQL for as long as new ones keep coming.
- **A program's own transaction.** `db.lend(&mut transaction)` runs a part's operations in a transaction of sqlx the program
  began – its change and the part's happen together. In PostgreSQL a unique conflict inside does not break the
  transaction. In SQLite begin with `BEGIN IMMEDIATE`: one that begins by reading may be refused when it writes.
- **Time.** `now()`, `from_now(…)`, `ago(…)` are the database's clock in PostgreSQL, the machine's in SQLite, or one you
  give (`Db::with_clock`). Moments have microseconds. A part that needs the moment itself asks `Db::now`, or inside a
  transaction `Tx::now`, which takes no second connection.
- **Waking.** `Collection::wakes(channel)`, then `db.wake(…)` and `db.listen(…)`: `NOTIFY` in PostgreSQL; in SQLite a signal in
  the process and a look at the file four times a second for other processes. Always wait with a longest time.
- **Texts** compare byte by byte. NUL is refused everywhere, since PostgreSQL has none. Sealed content is a field of bytes:
  the part seals before it stores.
- **Capabilities.** `db.needs(…)` refuses at start what an adapter lacks.

Names come from declarations only: `&'static str`, checked to be plain (`a-z`, `0-9`, `_`) and quoted; every value is bound.

## Versions

`Part::declare(name, versions)` lists every version as steps; `db.migrate(&part)` brings a database to the newest one and is
safe to run again, from several processes, and after it was killed between two steps. Each part has its own history, in
the collection `kernoid_db_versions`.

- Released versions are never edited. A new version adds: a collection, a field with a default or optional, an index –
  made in PostgreSQL without blocking writers. `Step::Fill` computes a new field from the object, a few hundred at a time.
- **Programs of the version before keep working meanwhile.** What takes something away (`RemoveField`, `RemoveIndex`,
  `Remove`) therefore belongs in a release after the last one that needs it.
- **Tables that are there already are used as they stand** if they are what the first version declares – made by a migration
  in SQL, say: `migrate` compares columns, kinds, keys and indexes before it makes anything, and says what differs. Nothing
  is copied. Checks and defaults the table has besides stay. On such a table a text index of the database's own collation
  serves equality, not order; one declared `bytewise()` (`COLLATE "C"` in SQL) and those of `Step::AddIndex` serve both.
- The owner of the tables migrates. In PostgreSQL `PostgresDb::grant(&part, role)` gives a role without ownership what it
  needs; `db.ready(&part)` checks at start that everything is there.

## Which driver, and why

The servers' adapters use **sqlx**, for SQLite, too: a program's own transaction can be lent only in the driver it uses,
and programs on kernoid use sqlx. The device's adapter is **rusqlite**, synchronous like the apps' code and the spaces'
stores. Both are the same SQLite in one build (`libsqlite3-sys` may be linked once): sqlx from 0.9.1 and rusqlite 0.42 agree
on 0.40, and a test opens one file with both.

A process has one SQLite, and where SQLCipher is in it, its start is not safe among threads: a database opened while another
thread starts it may refuse its key. What opens one in the kit calls `start_sqlite` first; so should a program before
connections of its own.

The statements of both SQL adapters come from one place (`sql`), so that they cannot drift apart. SQLite is told which index to
read by (`INDEXED BY`) – its planner otherwise prefers another and sorts –, so a missing index is an error there, not a
slow query.

The stores that exist on devices – the queue of kernoid-jobs, the streams of kernoid-spaces, the tuples of kernoid-access –
keep their tables: they are released, synchronous, and run in WebAssembly, where neither sqlx nor threads do. They share the
rules with the servers' parts, not the tables. New collections on a device can use `device`.

What it costs: kernoid-platform's example `queue-speed` compares the queue through this crate with the statements it had
before, by hand. With 100 000 jobs waiting (2026-12-22, a laptop busy with other work, so only large differences count),
adding, claiming and ending a job showed no consistent difference in PostgreSQL; in SQLite claiming and ending was 11 to
33 % slower. Reading the newest hundred jobs took up to a third longer; asking for the next due job is some forty times
faster, since it now follows an index.

## Moving a part onto it

The queue of kernoid-platform (`jobs`) was moved first; read it beside this list.

1. **List every query** and give it an index: equality on the first fields, then at most one range or the order. What does
   not fit is changed in the part:
   - `CASE` in an update: two conditional changes, or `lock` and then `change` in a transaction.
   - `min`, `max`, `DISTINCT`, `GROUP BY`: skip along an index – `first`, then `.after([that value])`, and so on; counts end at
     a limit.
   - `$1 IS NULL OR field = $1`: build the `Find` in Rust, with the conditions there are.
   - A join: read by key what the first find names, or keep the field in both collections.
   - `OFFSET`: go on after the last key.
   - A sequence: the next number under the `lock` of the object that owns the list. Programs of the version before go on
     taking theirs from the sequence: choose numbers that never meet its, or move the reading and the writing in two
     releases.
   - Arithmetic beyond adding a number: `lock`, compute in Rust, `change`.
   - `INSERT … ON CONFLICT DO UPDATE`: `lock`; if nothing is there `insert`, and if that says no, `lock` again.
2. **Declare version 1 exactly as the released migration made it** – names, kinds, optional or not, indexes with their
   `only` – so that the tables of existing installations fit. An index `due` of `queue_jobs` is called `queue_jobs_due` in the
   database. Defaults are literals: what was `DEFAULT now()` is set by the part. New indexes and fields are version 2.
3. **Change the constructor** to `new(db: impl Into<Db>)` and the functions that took a connection to `transaction: impl
   Into<Tx<'_>>` with `self.db.lend(transaction)?`: callers with a pool, a connection or a transaction of sqlx compile as before.
4. **Keep the migration** in its history and call `migrate(&Db)` after it, as the owner.
5. **Errors:** `Error::Taken` is a unique index that refused a `change`; `Error::Again` is for `transaction!`, which needs the part's
   error to implement `Retry`.
6. **Texts from outside** may hold NUL: replace or refuse them before they are stored.
7. **Run the part's tests on both databases** (`tests/common` of kernoid-platform has `on_both!`), add one that finds
   the released tables to be the ones declared, and look at the plans of the queries that run often (`PostgresDb::explain`, `SqliteDb::explain`).

## Another database

Implement `Adapter` and `Transaction` – they get the operations as values (`Op`) and answer with a `Reply` – and run
`conformance::suite(&db)` and `conformance::same(&db, &memory, seed, steps)`, which does random operations on two adapters
and compares every answer. Several processes and `kill -9` between two steps are tested in `tests/processes.rs`.

In kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
