// SPDX-License-Identifier: MIT
//! SQLite through sqlx: a server on one machine, several processes on one file.
//!
//! One transaction writes at a time. Within a process writers wait in line; between processes they wait up to the busy
//! timeout and then get [`Error::Again`]. Every transaction begins with `BEGIN IMMEDIATE`: one that begins by reading and
//! then wants to write would fail as soon as another wrote in between, without any waiting.

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::sqlite::{
    SqliteArguments, SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteRow, SqliteSynchronous,
};
use sqlx::{AssertSqlSafe, ConnectOptions, Row as _, Sqlite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;

use crate::model::{Collection, Collections, Step};
use crate::op::Op;
use crate::signal::Channels;
use crate::sql::{self, Bind, Column, Dialect, Gives, Known, Statement, Stored};
use crate::value::Value;
use crate::{Adapter, BoxFuture, Capabilities, Db, Error, Isolation, Listen, Reply, Result, Transaction, Tx};

const NAME: &str = "SQLite";

/// How often a listener looks whether another process wrote.
const LOOK: Duration = Duration::from_millis(250);

/// How long a writer waits for one of another process.
const BUSY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct SqliteDb {
    pool: SqlitePool,
    /// One place: who writes.
    writer: Arc<Semaphore>,
    channels: Channels,
}

impl SqliteDb {
    /// The database in a file, made if it is not there – readable by this user alone. The directory is the operator's to
    /// protect: SQLite keeps two more files beside the first.
    pub async fn open(path: impl AsRef<Path>) -> Result<SqliteDb> {
        crate::start_sqlite().map_err(Error::database)?;
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let made = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
            if let Err(error) = made
                && error.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(Error::database(error));
            }
        }
        let options = SqliteDb::options(SqliteConnectOptions::new().filename(path).create_if_missing(true));
        let pool = SqlitePoolOptions::new().max_connections(8).connect_with(options).await.map_err(failed)?;
        Ok(SqliteDb::new(pool))
    }

    /// A database that is gone with its last user, for tests.
    pub async fn in_memory() -> Result<SqliteDb> {
        crate::start_sqlite().map_err(Error::database)?;
        let options = SqliteConnectOptions::from_str("sqlite::memory:").map_err(failed)?.foreign_keys(true);
        // Every connection would have a database of its own.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await
            .map_err(failed)?;
        Ok(SqliteDb::new(pool))
    }

    /// What a program's own pool needs for `kernoid-db` to keep its promises: a log ahead of writing, synced at every
    /// commit, foreign keys, and patience with other processes.
    pub fn options(options: SqliteConnectOptions) -> SqliteConnectOptions {
        options
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(BUSY)
    }

    /// A pool of the program, opened with [`SqliteDb::options`] – after [`crate::start_sqlite`], where encrypted databases
    /// are opened at the same moment.
    pub fn new(pool: SqlitePool) -> SqliteDb {
        SqliteDb { pool, writer: Arc::new(Semaphore::new(1)), channels: Channels::default() }
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Writes the database as it is now into a new file – readable by this user alone – while others go on reading and
    /// writing. The file is there once it is whole; one that is there already is an error.
    pub async fn backup(&self, to: impl AsRef<Path>) -> Result<()> {
        let to = to.as_ref();
        if to.exists() {
            return Err(Error::database(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "the file exists")));
        }
        let mut name = to.file_name().unwrap_or_default().to_owned();
        name.push(".partial");
        let partial = to.with_file_name(name);
        // Left by a backup that broke off.
        let _ = std::fs::remove_file(&partial);
        // SQLite writes into an empty file, and leaves its rights as they are.
        let mut new = std::fs::OpenOptions::new();
        new.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut new, 0o600);
        new.open(&partial).map_err(Error::database)?;
        let text = partial.to_str().ok_or_else(|| Error::Schema("the file's name is not UTF-8".into()))?;
        let mut connection = self.pool.acquire().await.map_err(failed)?;
        let written = match ask(&mut connection, "VACUUM INTO ?1", &[text]).await {
            Ok(_) => std::fs::File::open(&partial).and_then(|file| file.sync_all()).map_err(Error::database),
            Err(error) => Err(error),
        };
        let written = written.and_then(|()| std::fs::rename(&partial, to).map_err(Error::database));
        if written.is_err() {
            let _ = std::fs::remove_file(&partial);
        }
        written
    }

    /// How SQLite would run an operation, for tests of a part: that it searches an index and sorts nothing.
    pub async fn explain(&self, op: &Op) -> Result<String> {
        let mut statement = Statement::of(Dialect::Sqlite, op)?;
        statement.sql.insert_str(0, "EXPLAIN QUERY PLAN ");
        let rows = prepared(statement).fetch_all(&self.pool).await.map_err(failed)?;
        let lines: Result<Vec<String>> = rows.iter().map(|row| row.try_get(3).map_err(failed)).collect();
        Ok(lines?.join("\n"))
    }

    /// The place to write; it is never closed.
    async fn writer(&self) -> Result<OwnedSemaphorePermit> {
        self.writer.clone().acquire_owned().await.map_err(Error::database)
    }
}

impl From<SqliteDb> for Db {
    fn from(db: SqliteDb) -> Db {
        Db::new(Arc::new(db))
    }
}

impl From<SqlitePool> for Db {
    fn from(pool: SqlitePool) -> Db {
        SqliteDb::new(pool).into()
    }
}

fn failed(error: sqlx::Error) -> Error {
    let Some(database) = error.as_database_error() else { return Error::database(error) };
    let code: i64 = database.code().and_then(|code| code.parse().ok()).unwrap_or(0);
    match (code, code & 0xff) {
        // SQLITE_BUSY, SQLITE_LOCKED and what extends them.
        (_, 5 | 6) => Error::Again,
        // SQLITE_CONSTRAINT_PRIMARYKEY, _UNIQUE, _ROWID.
        (1555 | 2067 | 2579, _) => Error::Taken,
        (787, _) => Error::NoOwner,
        (1, _) if database.message().starts_with("no such ") => Error::Schema(database.message().to_owned()),
        _ => Error::database(error),
    }
}

type Query = sqlx::query::Query<'static, Sqlite, SqliteArguments>;

#[expect(clippy::disallowed_methods, reason = "statements built from declarations by `sql`, every value bound")]
fn prepared(statement: Statement) -> Query {
    let mut query = sqlx::query(AssertSqlSafe(statement.sql));
    for bind in statement.binds {
        let Bind::One(_, value) = bind else { unreachable!("lists are for PostgreSQL") };
        query = match Stored::of(value) {
            Stored::Empty => query.bind(None::<i64>),
            Stored::Int(int) => query.bind(int),
            Stored::Text(text) => query.bind(text),
            Stored::Bytes(bytes) => query.bind(bytes),
        };
    }
    query
}

async fn execute(connection: &mut SqliteConnection, statement: Statement) -> Result<()> {
    prepared(statement).execute(connection).await.map(|_| ()).map_err(failed)
}

fn stored(row: &SqliteRow, place: usize) -> Result<Stored> {
    use sqlx::{TypeInfo as _, ValueRef as _};
    let raw = row.try_get_raw(place).map_err(failed)?;
    if raw.is_null() {
        return Ok(Stored::Empty);
    }
    match raw.type_info().name() {
        "INTEGER" => row.try_get_unchecked(place).map(Stored::Int),
        "TEXT" => row.try_get_unchecked(place).map(Stored::Text),
        "BLOB" => row.try_get_unchecked(place).map(Stored::Bytes),
        other => return Err(Error::Schema(format!("a value of the type {other}"))),
    }
    .map_err(failed)
}

async fn run(connection: &mut SqliteConnection, op: &Op) -> Result<Reply> {
    if let Op::Wake { .. } = op {
        // Told by `Adapter::woken`, once the transaction is over.
        return Ok(Reply::Done(true));
    }
    let statement = Statement::of(Dialect::Sqlite, op)?;
    match statement.gives {
        Gives::Changed => {
            let done = prepared(statement).execute(connection).await.map_err(failed)?;
            Ok(sql::reply(op, Vec::new(), (0, 0), done.rows_affected()))
        }
        Gives::Count => {
            let row = prepared(statement).fetch_one(connection).await.map_err(failed)?;
            let count = |place| row.try_get_unchecked::<i64, _>(place).map_err(failed);
            Ok(sql::reply(op, Vec::new(), (count(0)?, count(1)?), 0))
        }
        Gives::Rows => {
            let kinds = sql::kinds(op.of(), sql::fields(op))?;
            // To the end, so that a change with `RETURNING` is complete.
            let rows = prepared(statement).fetch_all(connection).await.map_err(failed)?;
            let rows = rows.iter().map(|row| {
                let values = kinds.iter().enumerate().map(|(place, kind)| {
                    stored(row, place)?
                        .value(*kind)
                        .ok_or_else(|| Error::Schema(format!("{} holds what is not {kind:?}", op.of().name)))
                });
                values.collect::<Result<Vec<Value>>>()
            });
            Ok(sql::reply(op, rows.collect::<Result<_>>()?, (0, 0), 0))
        }
    }
}

fn reads(op: &Op) -> bool {
    matches!(op, Op::Get { .. } | Op::Find(_) | Op::Count { .. } | Op::Sum { .. })
}

impl Adapter for SqliteDb {
    fn name(&self) -> &'static str {
        NAME
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { several_writers: false, several_processes: true, wakes: true, transactions: true, clock: false }
    }

    fn run<'a>(&'a self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(async move {
            let _writer = if reads(op) { None } else { Some(self.writer().await?) };
            let mut connection = self.pool.acquire().await.map_err(failed)?;
            run(&mut connection, op).await
        })
    }

    fn begin(&self, _: Isolation) -> BoxFuture<'_, Result<Box<dyn Transaction>>> {
        Box::pin(async {
            let writer = self.writer().await?;
            let transaction = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(failed)?;
            Ok(Box::new(Own { transaction, _writer: writer }) as Box<dyn Transaction>)
        })
    }

    fn listen(&self, channel: &'static str) -> BoxFuture<'_, Result<Box<dyn Listen>>> {
        Box::pin(async move {
            let mut listener = Waiting {
                woken: self.channels.subscribe(channel),
                // Of its own: `data_version` tells what *other* connections wrote.
                connection: self.pool.connect_options().connect().await.map_err(failed)?,
                version: 0,
            };
            listener.version = listener.look().await?;
            Ok(Box::new(listener) as Box<dyn Listen>)
        })
    }

    fn woken(&self, channels: &[&'static str]) {
        self.channels.wake(channels);
    }

    fn pause(&self, for_: Duration) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(for_))
    }

    fn apply<'a>(&'a self, collections: &'a Collections, step: &'a Step) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let collection = &**collections.of(step.of());
            let _writer = self.writer().await?;
            let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(failed)?;
            let there = columns(&mut transaction, collection.name).await?;
            let has = |name: &str| there.iter().any(|column| column.name == name);
            let mut statements = Vec::new();
            match step {
                Step::Create(_) => {
                    if there.is_empty() {
                        let owner = collection.owner.as_ref().map(|owner| &**collections.of(owner.collection));
                        statements.push(Statement::create(Dialect::Sqlite, collection, owner)?);
                    }
                    for index in &collection.indexes {
                        statements.push(Statement::create_index(Dialect::Sqlite, collection, index)?);
                    }
                }
                Step::AddField { field, .. } if !has(field.name) => {
                    statements.push(Statement::add_field(Dialect::Sqlite, collection, field));
                }
                Step::AddIndex { index, .. } => {
                    statements.push(Statement::create_index(Dialect::Sqlite, collection, index)?);
                }
                Step::RemoveIndex { index, .. } => {
                    statements.push(Statement::drop_index(Dialect::Sqlite, &format!("{}_{index}", collection.name)));
                }
                Step::RemoveField { field, .. } if has(field) => {
                    statements.push(Statement::drop_field(Dialect::Sqlite, collection, field));
                }
                Step::Remove(name) => statements.push(Statement::drop(Dialect::Sqlite, name)),
                Step::AddField { .. } | Step::RemoveField { .. } | Step::Fill { .. } => {}
            }
            let any = !statements.is_empty();
            for statement in statements {
                execute(&mut transaction, statement).await?;
            }
            transaction.commit().await.map_err(failed)?;
            Ok(any)
        })
    }

    fn differences<'a>(&'a self, collection: &'a Collection) -> BoxFuture<'a, Result<Option<Vec<String>>>> {
        Box::pin(async move {
            let mut connection = self.pool.acquire().await.map_err(failed)?;
            let columns = columns(&mut connection, collection.name).await?;
            if columns.is_empty() {
                return Ok(None);
            }
            let indexes = indexes(&mut connection, collection).await?;
            let mut found = sql::differences(Dialect::Sqlite, collection, &columns, &indexes);
            let keys = ask(&mut connection, "SELECT foreign_keys FROM pragma_foreign_keys", &[]).await?;
            let keys = keys.first().is_some_and(|row| row.try_get_unchecked::<i64, _>(0).is_ok_and(|on| on == 1));
            if !keys && collection.owner.is_some() {
                found.push("the connections do not keep foreign keys; open them with SqliteDb::options".into());
            }
            Ok(Some(found))
        })
    }
}

#[expect(clippy::disallowed_methods, reason = "constant statements about SQLite's own tables")]
async fn ask(connection: &mut SqliteConnection, sql: &'static str, about: &[&str]) -> Result<Vec<SqliteRow>> {
    let mut query = sqlx::query(sql);
    for name in about {
        query = query.bind((*name).to_owned());
    }
    query.fetch_all(connection).await.map_err(failed)
}

async fn columns(connection: &mut SqliteConnection, table: &str) -> Result<Vec<Column>> {
    let sql = "SELECT name, type, \"notnull\", dflt_value IS NOT NULL FROM pragma_table_xinfo(?1) ORDER BY cid";
    let rows = ask(connection, sql, &[table]).await?;
    rows.iter()
        .map(|row| {
            Ok(Column {
                name: row.try_get_unchecked(0).map_err(failed)?,
                kind: row.try_get_unchecked(1).map_err(failed)?,
                optional: row.try_get_unchecked::<i64, _>(2).map_err(failed)? == 0,
                default: row.try_get_unchecked::<i64, _>(3).map_err(failed)? == 1,
            })
        })
        .collect()
}

async fn indexes(connection: &mut SqliteConnection, collection: &Collection) -> Result<Vec<Known>> {
    let sql = "SELECT name FROM pragma_table_xinfo(?1) WHERE pk > 0 ORDER BY pk";
    let mut key = Vec::new();
    for row in ask(connection, sql, &[collection.name]).await? {
        key.push((row.try_get_unchecked(0).map_err(failed)?, false));
    }
    let mut known = vec![Known { name: String::new(), unique: true, partial: false, primary: true, by: key }];
    let sql = "SELECT name, \"unique\", partial FROM pragma_index_list(?1) WHERE origin = 'c'";
    for row in ask(connection, sql, &[collection.name]).await? {
        let name: String = row.try_get_unchecked(0).map_err(failed)?;
        let sql = "SELECT coalesce(name, ''), \"desc\" FROM pragma_index_xinfo(?1) WHERE key = 1 ORDER BY seqno";
        let mut by = Vec::new();
        for field in ask(connection, sql, &[&name]).await? {
            let down: i64 = field.try_get_unchecked(1).map_err(failed)?;
            by.push((field.try_get_unchecked(0).map_err(failed)?, down == 1));
        }
        known.push(Known {
            name,
            unique: row.try_get_unchecked::<i64, _>(1).map_err(failed)? == 1,
            partial: row.try_get_unchecked::<i64, _>(2).map_err(failed)? == 1,
            primary: false,
            by,
        });
    }
    Ok(known)
}

/// A transaction of the pool.
struct Own {
    transaction: sqlx::Transaction<'static, Sqlite>,
    // After the transaction: the next writer begins when this one is over.
    _writer: OwnedSemaphorePermit,
}

impl Transaction for Own {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(run(&mut self.transaction, op))
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move { self.transaction.commit().await.map_err(failed) })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move { self.transaction.rollback().await.map_err(failed) })
    }
}

/// A transaction a program began with sqlx.
struct Lent<'a>(&'a mut SqliteConnection);

impl Transaction for Lent<'_> {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(run(self.0, op))
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async { Err(Error::Invalid("a transaction is committed by who began it".into())) })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        self.commit()
    }
}

/// The program's transaction, begun with `BEGIN IMMEDIATE` (`pool.begin_with`): one that has read before it writes
/// fails when another wrote in between.
impl<'a> From<&'a mut SqliteConnection> for Tx<'a> {
    fn from(connection: &'a mut SqliteConnection) -> Tx<'a> {
        Tx::lent(NAME, Lent(connection))
    }
}

impl<'a> From<&'a mut sqlx::Transaction<'_, Sqlite>> for Tx<'a> {
    fn from(transaction: &'a mut sqlx::Transaction<'_, Sqlite>) -> Tx<'a> {
        Tx::from(&mut **transaction)
    }
}

struct Waiting {
    woken: watch::Receiver<u64>,
    connection: SqliteConnection,
    version: i64,
}

impl Waiting {
    async fn look(&mut self) -> Result<i64> {
        let rows = ask(&mut self.connection, "SELECT data_version FROM pragma_data_version", &[]).await?;
        rows.first().map_or(Ok(0), |row| row.try_get_unchecked(0).map_err(failed))
    }
}

impl Listen for Waiting {
    fn wait(&mut self, longest: Duration) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let end = Instant::now() + longest;
            loop {
                let next = end.min(Instant::now() + LOOK);
                if let Ok(woken) = tokio::time::timeout_at(next, self.woken.changed()).await {
                    woken.map_err(Error::database)?;
                    self.version = self.look().await?;
                    return Ok(true);
                }
                let version = self.look().await?;
                if version != self.version {
                    self.version = version;
                    return Ok(true);
                }
                if Instant::now() >= end {
                    return Ok(false);
                }
            }
        })
    }
}
