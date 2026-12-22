// SPDX-License-Identifier: MIT
//! A database as parts use it ([`Db`], [`Tx`]), and what an adapter implements ([`Adapter`], [`Transaction`]).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use jiff::Timestamp;

use crate::model::{Collection, Collections, Part, Step};
use crate::op::{Changes, Cond, Find, Object, One, Op, Reply, Row};
use crate::value::{from_micros, to_micros};
use crate::{BoxFuture, Error, Result, Retry};

/// What an adapter can do. A part asks for what it needs when it starts ([`Db::needs`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Several transactions write at the same time; without it one waits for the other.
    pub several_writers: bool,
    /// Other processes may use the same data.
    pub several_processes: bool,
    /// Those waiting are told of changes; without it they look again and again.
    pub wakes: bool,
    /// Changes to several objects happen together or not at all.
    pub transactions: bool,
    /// The database has a clock that all its users share.
    pub clock: bool,
}

/// What a transaction is protected from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// As if transactions ran one after the other – or the transaction fails with [`Error::Again`].
    Serializable,
    /// Each operation sees what was committed before it. A part first takes the object it decides on with
    /// [`Tx::lock`]; transactions that lock the same object run one after the other, without having to be repeated.
    Locked,
}

/// Which clock [`crate::op::now`] is.
#[derive(Debug, Clone)]
pub enum Clock {
    /// The database's, if it has one, else this machine's.
    Database,
    System,
    /// One a test moves.
    Manual(Manual),
}

/// A clock that stands still until it is moved.
#[derive(Debug, Clone)]
pub struct Manual(Arc<AtomicI64>);

impl Manual {
    pub fn new(at: Timestamp) -> Manual {
        Manual(Arc::new(AtomicI64::new(at.as_microsecond())))
    }

    pub fn now(&self) -> Timestamp {
        from_micros(self.0.load(Ordering::SeqCst))
    }

    pub fn forward(&self, by: Duration) {
        self.0.fetch_add(i64::try_from(by.as_micros()).unwrap_or(i64::MAX), Ordering::SeqCst);
    }
}

/// One database, behind an interface that is the same for all. An adapter keeps what it is told and holds no rule of a
/// part; the conformance suite says whether it does.
pub trait Adapter: Send + Sync + fmt::Debug {
    /// The database's name: a transaction is lent only to an adapter of the same.
    fn name(&self) -> &'static str;

    fn capabilities(&self) -> Capabilities;

    /// Runs one operation by itself: done completely or not at all.
    fn run<'a>(&'a self, op: &'a Op) -> BoxFuture<'a, Result<Reply>>;

    fn begin(&self, isolation: Isolation) -> BoxFuture<'_, Result<Box<dyn Transaction>>>;

    /// The database's clock, if it has one ([`Capabilities::clock`]).
    fn now(&self) -> BoxFuture<'_, Result<Timestamp>> {
        Box::pin(async { Ok(to_micros(Timestamp::now())) })
    }

    /// Waits for [`Op::Wake`]s of a channel.
    fn listen(&self, channel: &'static str) -> BoxFuture<'_, Result<Box<dyn Listen>>>;

    /// A transaction that woke these channels has ended here – committed, or, if it was lent, given back. For adapters
    /// that tell the waiting programs themselves.
    fn woken(&self, channels: &[&'static str]) {
        let _ = channels;
    }

    /// Waits; adapters without a runtime may return at once.
    fn pause(&self, for_: Duration) -> BoxFuture<'_, ()>;

    /// Holds others off from migrating the part until the guard is dropped; steps run beside each other must not harm
    /// anything without it.
    fn alone(&self, part: &'static str) -> BoxFuture<'_, Result<Box<dyn std::any::Any + Send>>> {
        let _ = part;
        Box::pin(async { Ok(Box::new(()) as Box<dyn std::any::Any + Send>) })
    }

    /// Makes what a step says – and nothing, if it is made already. Whether anything was to do. [`Step::Fill`] never
    /// gets here. `collections` are those after the step, or before one that removes.
    fn apply<'a>(&'a self, collections: &'a Collections, step: &'a Step) -> BoxFuture<'a, Result<bool>>;

    /// How what the database has under the collection's name differs from it: empty if it fits, `None` if there is
    /// nothing. A missing index is one if the adapter cannot do without it.
    fn differences<'a>(&'a self, collection: &'a Collection) -> BoxFuture<'a, Result<Option<Vec<String>>>>;
}

/// A transaction of an adapter. Dropped without [`Transaction::commit`], it is rolled back.
pub trait Transaction: Send {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>>;

    /// The database's clock, if it has one ([`Capabilities::clock`]), through this transaction: no other connection is
    /// asked for while it is held.
    fn now(&mut self) -> BoxFuture<'_, Result<Timestamp>> {
        Box::pin(async { Ok(to_micros(Timestamp::now())) })
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<()>>;

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>>;
}

/// One who waits for a channel.
pub trait Listen: Send {
    /// Returns when something may have changed, at the latest after `longest`; whether it was woken.
    fn wait(&mut self, longest: Duration) -> BoxFuture<'_, Result<bool>>;
}

/// A database. Cheap to clone and to make from a pool.
#[derive(Debug, Clone)]
pub struct Db {
    pub(crate) adapter: Arc<dyn Adapter>,
    clock: Clock,
}

fn answer(op: &Op, reply: Reply) -> Error {
    Error::database(format!("the adapter answered {op:?} with {reply:?}"))
}

/// The operations, the same on a database and in a transaction.
macro_rules! operations {
    ($self:ident; $($receiver:tt)+) => {
        /// The object with this key, if its conditions hold.
        pub async fn get($($receiver)+, one: One) -> Result<Option<Row>> {
            $self.row(Op::Get { one, lock: false }).await
        }

        pub async fn find($($receiver)+, find: Find) -> Result<Vec<Row>> {
            let op = Op::Find(find);
            match $self.run(op.clone()).await? {
                Reply::Rows(rows) => Ok(rows),
                other => Err(answer(&op, other)),
            }
        }

        /// The first object found.
        pub async fn first($($receiver)+, find: Find) -> Result<Option<Row>> {
            Ok($self.find(find.limit(1)).await?.pop())
        }

        /// How many there are, counted up to `most`.
        pub async fn count($($receiver)+, find: Find, most: u32) -> Result<u64> {
            let op = Op::Count { find: find.limit(most), size_of: None };
            match $self.run(op.clone()).await? {
                Reply::Count { objects, .. } => Ok(objects),
                other => Err(answer(&op, other)),
            }
        }

        /// The bytes `field` has in all the objects found. It reads them all: for a sum asked often, keep a number in
        /// the object they belong to.
        pub async fn size($($receiver)+, find: Find, field: &'static str) -> Result<u64> {
            let op = Op::Count { find, size_of: Some(field) };
            match $self.run(op.clone()).await? {
                Reply::Count { bytes, .. } => Ok(bytes),
                other => Err(answer(&op, other)),
            }
        }

        /// What an integer field adds up to in all the objects found; 0 for none. Like `size`, it reads them all.
        pub async fn sum($($receiver)+, find: Find, field: &'static str) -> Result<i64> {
            let op = Op::Sum { find, field };
            match $self.run(op.clone()).await? {
                Reply::Sum(sum) => Ok(sum),
                other => Err(answer(&op, other)),
            }
        }

        /// Adds an object. False – and nothing done – if one with its key or with the values of a unique index is there.
        pub async fn insert($($receiver)+, of: &Arc<Collection>, object: Object) -> Result<bool> {
            $self.done(Op::insert(of, object)?).await
        }

        /// Adds an object, or replaces the one with its key as a whole.
        pub async fn put($($receiver)+, of: &Arc<Collection>, object: Object) -> Result<bool> {
            $self.done(Op::put(of, object, Vec::new())?).await
        }

        /// As `put`, but an object that is there is replaced only if the condition holds for it.
        pub async fn put_when($($receiver)+, of: &Arc<Collection>, object: Object, cond: Cond) -> Result<bool> {
            $self.done(Op::put(of, object, vec![cond])?).await
        }

        /// Changes the object if its conditions hold, and gives it as it is then.
        pub async fn change($($receiver)+, one: One, changes: Changes) -> Result<Option<Row>> {
            $self.row(Op::Change { one, changes }).await
        }

        /// Changes every object found; how many.
        pub async fn change_all($($receiver)+, find: Find, changes: Changes) -> Result<u64> {
            $self.many(Op::ChangeAll { find, changes }).await
        }

        /// Removes the object if its conditions hold.
        pub async fn remove($($receiver)+, one: One) -> Result<bool> {
            $self.done(Op::Remove(one)).await
        }

        /// Removes every object found; how many.
        pub async fn remove_all($($receiver)+, find: Find) -> Result<u64> {
            $self.many(Op::RemoveAll(find)).await
        }

        /// Takes the next free object: see [`Op::Take`].
        pub async fn take($($receiver)+, find: Find, changes: Changes) -> Result<Option<Row>> {
            $self.row(Op::Take { find: find.limit(1), changes }).await
        }

        async fn row($($receiver)+, op: Op) -> Result<Option<Row>> {
            match $self.run(op.clone()).await? {
                Reply::Row(row) => Ok(row),
                other => Err(answer(&op, other)),
            }
        }

        async fn done($($receiver)+, op: Op) -> Result<bool> {
            match $self.run(op.clone()).await? {
                Reply::Done(done) => Ok(done),
                other => Err(answer(&op, other)),
            }
        }

        async fn many($($receiver)+, op: Op) -> Result<u64> {
            match $self.run(op.clone()).await? {
                Reply::Many(many) => Ok(many),
                other => Err(answer(&op, other)),
            }
        }
    };
}

/// How often a transaction is tried, and for how long, before "again" is given to the caller.
const TRIES: u32 = 50;
const TRY_FOR: Duration = Duration::from_secs(15);

impl Db {
    pub fn new(adapter: Arc<dyn Adapter>) -> Db {
        Db { adapter, clock: Clock::Database }
    }

    pub fn with_clock(mut self, clock: Clock) -> Db {
        self.clock = clock;
        self
    }

    pub fn capabilities(&self) -> Capabilities {
        self.adapter.capabilities()
    }

    /// Refuses a database that lacks one of the capabilities a part needs, by its name.
    pub fn needs(&self, needed: Capabilities) -> Result<()> {
        let has = self.capabilities();
        let all = [
            ("several writers at a time", needed.several_writers, has.several_writers),
            ("use by several processes", needed.several_processes, has.several_processes),
            ("waking", needed.wakes, has.wakes),
            ("transactions", needed.transactions, has.transactions),
            ("a clock of its own", needed.clock, has.clock),
        ];
        match all.iter().find(|(_, needed, has)| *needed && !has) {
            Some((what, ..)) => Err(Error::Unsupported(format!("{} lacks {what}", self.adapter.name()))),
            None => Ok(()),
        }
    }

    /// Checks that the database has the part's collections, in time to say so when a program starts.
    pub async fn ready(&self, part: &Part) -> Result<()> {
        for collection in part.collections().iter() {
            match self.adapter.differences(collection).await? {
                None => {
                    return Err(Error::Schema(format!(
                        "no {}; run the migrations of {}",
                        collection.name,
                        part.name()
                    )));
                }
                Some(differences) if !differences.is_empty() => {
                    return Err(Error::Schema(format!("{}: {}", collection.name, differences.join("; "))));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// The clock leases, due times and limits count by.
    pub async fn now(&self) -> Result<Timestamp> {
        match self.here() {
            Some(now) => Ok(now),
            None => self.adapter.now().await,
        }
    }

    /// The clock's now, if it is not the database's.
    fn here(&self) -> Option<Timestamp> {
        match &self.clock {
            Clock::Database if self.capabilities().clock => None,
            Clock::Database | Clock::System => Some(to_micros(Timestamp::now())),
            Clock::Manual(manual) => Some(manual.now()),
        }
    }

    /// Runs one operation by itself.
    pub async fn run(&self, mut op: Op) -> Result<Reply> {
        op.check()?;
        if let Some(now) = self.here() {
            op.resolve(now);
        }
        let reply = self.adapter.run(&op).await?;
        if let Op::Wake { of, .. } = &op {
            self.adapter.woken(of.channel.as_slice());
        }
        Ok(reply)
    }

    operations!(self; &self);

    /// Tells those waiting for the collection that something may have changed.
    pub async fn wake(&self, of: &Arc<Collection>, note: &str) -> Result<()> {
        self.done(Op::Wake { of: of.clone(), note: note.to_owned() }).await.map(|_| ())
    }

    /// A transaction to be committed by hand; [`crate::transaction!`] also repeats it when it has to.
    pub async fn begin(&self, isolation: Isolation) -> Result<Tx<'static>> {
        let inner = self.adapter.begin(isolation).await?;
        Ok(Tx {
            inner: Some(inner),
            db: Some(self.clone()),
            woken: Vec::new(),
            broken: false,
            name: self.adapter.name(),
        })
    }

    /// For [`crate::transaction!`]: a transaction that is tried until no other is in the way.
    #[doc(hidden)]
    pub fn tries(&self, isolation: Isolation) -> Tries<'_> {
        Tries { db: self, isolation, tries: 0, began: Timestamp::now() }
    }

    /// Takes a transaction the program began itself – of the adapter's own kind, or a [`Tx`] – so that the part's changes
    /// are committed with the program's, or not at all. It must be on this database.
    ///
    /// The isolation is the one the program chose: a part reads what it decides on with [`Tx::lock`]. After an
    /// error the program rolls the transaction back.
    pub fn lend<'a>(&self, transaction: impl Into<Tx<'a>>) -> Result<Tx<'a>> {
        let mut tx = transaction.into();
        if tx.name != self.adapter.name() {
            return Err(Error::Invalid(format!(
                "a transaction of {}, but the part is in {}",
                tx.name,
                self.adapter.name()
            )));
        }
        tx.db = Some(self.clone());
        Ok(tx)
    }

    /// Someone who waits for changes to a collection.
    pub async fn listen(&self, of: &Collection) -> Result<Listener> {
        let channel =
            of.channel.ok_or_else(|| Error::Invalid(format!("nobody is told of changes to `{}`", of.name)))?;
        Ok(Listener(self.adapter.listen(channel).await?))
    }
}

/// Runs a block in a transaction and commits it if it gives `Ok`; an error rolls it back. If another transaction was in
/// the way, all of it is done again – so the block does nothing outside the transaction.
///
/// ```ignore
/// let added = kernoid_db::transaction!(db, Isolation::Serializable, |tx| {
///     if tx.count(notes.all(), 100).await? == 100 {
///         return Err(TooMany); // of the block, not of the function around it
///     }
///     Ok(tx.insert(notes, note.clone()).await?)
/// })?;
/// ```
///
/// A macro, since Rust cannot say yet that the future of a closure which borrows its argument is `Send`.
#[macro_export]
macro_rules! transaction {
    ($db:expr, $isolation:expr, |$tx:ident| $body:expr) => {{
        let mut tries = $db.tries($isolation);
        loop {
            let mut own = match tries.begin().await {
                Ok(own) => own,
                Err(error) => break Err(::std::convert::From::from(error)),
            };
            let $tx = &mut own;
            let result = async { $body }.await;
            if let Some(done) = tries.end(own, result).await {
                break done;
            }
        }
    }};
}

#[doc(hidden)]
#[derive(Debug)]
pub struct Tries<'a> {
    db: &'a Db,
    isolation: Isolation,
    tries: u32,
    began: Timestamp,
}

impl Tries<'_> {
    pub async fn begin(&mut self) -> Result<Tx<'static>> {
        loop {
            match self.db.begin(self.isolation).await {
                Err(Error::Again) if self.again().await => {}
                begun => return begun,
            }
        }
    }

    /// Ends the transaction; `None` if it is to be done again.
    pub async fn end<T, E: From<Error> + Retry>(
        &mut self,
        tx: Tx<'static>,
        result: Result<T, E>,
    ) -> Option<Result<T, E>> {
        let error = match result {
            Ok(done) => match tx.commit().await {
                Ok(()) => return Some(Ok(done)),
                Err(error) => error.into(),
            },
            Err(error) => {
                let _ = tx.rollback().await;
                error
            }
        };
        if error.is_again() && self.again().await { None } else { Some(Err(error)) }
    }

    /// Whether to try once more, after a moment.
    async fn again(&mut self) -> bool {
        self.tries += 1;
        if self.tries >= TRIES || self.began.duration_until(Timestamp::now()).unsigned_abs() >= TRY_FOR {
            return false;
        }
        // Up to 4, 8, 16 … 128 ms, spread by the clock so that those in each other's way do not meet again.
        let most = 2_000u64 << self.tries.min(6);
        let spread = (Timestamp::now().subsec_nanosecond().unsigned_abs() as u64 / 1_000) % most;
        self.db.adapter.pause(Duration::from_micros(spread)).await;
        true
    }
}

/// A transaction: rolled back unless it is committed. One that was lent is committed by who lent it.
pub struct Tx<'a> {
    inner: Option<Box<dyn Transaction + 'a>>,
    db: Option<Db>,
    woken: Vec<&'static str>,
    broken: bool,
    name: &'static str,
}

impl fmt::Debug for Tx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tx").field("database", &self.name).field("broken", &self.broken).finish_non_exhaustive()
    }
}

impl<'a> Tx<'a> {
    /// A program's own transaction, for adapters: `name` is the adapter's.
    pub fn lent(name: &'static str, transaction: impl Transaction + 'a) -> Tx<'a> {
        Tx { inner: Some(Box::new(transaction)), db: None, woken: Vec::new(), broken: false, name }
    }

    pub async fn run(&mut self, mut op: Op) -> Result<Reply> {
        op.check()?;
        if self.broken {
            return Err(Error::Invalid("the transaction failed before and can only be rolled back".into()));
        }
        if let Some(now) = self.db.as_ref().and_then(Db::here) {
            op.resolve(now);
        }
        let inner = self.inner.as_mut().ok_or_else(|| Error::Invalid("the transaction has ended".into()))?;
        let reply = inner.run(&op).await;
        self.broken = reply.is_err();
        if let (Op::Wake { of, .. }, Ok(_)) = (&op, &reply) {
            self.woken.extend(of.channel.filter(|channel| !self.woken.contains(channel)));
        }
        reply
    }

    operations!(self; &mut self);

    /// The object with this key, held until the transaction ends: no other changes, locks or takes it. Objects that
    /// belong to it may be added meanwhile – unless who adds them locks it first, too.
    pub async fn lock(&mut self, one: One) -> Result<Option<Row>> {
        self.row(Op::Get { one, lock: true }).await
    }

    /// The clock's now, as [`crate::op::now`] counts it here: in PostgreSQL the moment the transaction began.
    pub async fn now(&mut self) -> Result<Timestamp> {
        if self.broken {
            return Err(Error::Invalid("the transaction failed before and can only be rolled back".into()));
        }
        if let Some(now) = self.db.as_ref().and_then(Db::here) {
            return Ok(now);
        }
        let inner = self.inner.as_mut().ok_or_else(|| Error::Invalid("the transaction has ended".into()))?;
        let now = inner.now().await;
        self.broken = now.is_err();
        now
    }

    /// Tells those waiting for the collection, once the transaction is committed.
    pub async fn wake(&mut self, of: &Arc<Collection>, note: &str) -> Result<()> {
        self.done(Op::Wake { of: of.clone(), note: note.to_owned() }).await.map(|_| ())
    }
}

impl Tx<'static> {
    pub async fn commit(mut self) -> Result<()> {
        let inner = self.inner.take().ok_or_else(|| Error::Invalid("the transaction has ended".into()))?;
        if self.broken {
            inner.rollback().await?;
            return Err(Error::Invalid("the transaction failed and was rolled back".into()));
        }
        let ended = inner.commit().await;
        if ended.is_err() {
            self.woken.clear();
        }
        ended
    }

    pub async fn rollback(mut self) -> Result<()> {
        self.woken.clear();
        match self.inner.take() {
            Some(inner) => inner.rollback().await,
            None => Ok(()),
        }
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if let (Some(db), false) = (&self.db, self.woken.is_empty()) {
            db.adapter.woken(&self.woken);
        }
    }
}

/// A transaction handed on to another part.
struct HandedOn<'a, 'b>(&'a mut Tx<'b>);

impl Transaction for HandedOn<'_, '_> {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(self.0.run(op.clone()))
    }

    fn now(&mut self) -> BoxFuture<'_, Result<Timestamp>> {
        Box::pin(self.0.now())
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async { Err(Error::Invalid("a transaction is committed by who began it".into())) })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        self.commit()
    }
}

impl<'a, 'b: 'a> From<&'a mut Tx<'b>> for Tx<'a> {
    fn from(tx: &'a mut Tx<'b>) -> Tx<'a> {
        Tx::lent(tx.name, HandedOn(tx))
    }
}

/// Waits for changes to a collection. Nothing may depend on being woken: whoever waits looks again after the wait.
pub struct Listener(Box<dyn Listen>);

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Listener")
    }
}

impl Listener {
    /// Returns when something may have changed, at the latest after `longest`; whether it was woken. An error means
    /// that this listener hears nothing more.
    pub async fn wait(&mut self, longest: Duration) -> Result<bool> {
        self.0.wait(longest).await
    }
}
