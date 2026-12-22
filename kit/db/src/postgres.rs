// SPDX-License-Identifier: MIT
//! PostgreSQL through sqlx: several processes and servers write at the same time.

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{
    PgArgumentBuffer, PgArguments, PgConnection, PgHasArrayType, PgListener, PgPool, PgRow, PgTypeInfo, PgValueRef,
};
use sqlx::{AssertSqlSafe, Connection as _, Decode, Encode, Postgres, Row as _, Type};
use uuid::Uuid;

use crate::model::{Collection, Collections, Part, Step};
use crate::op::Op;
use crate::sql::{self, Bind, Column, Dialect, Gives, Known, Statement};
use crate::value::{Kind, Value, from_micros};
use crate::{Adapter, BoxFuture, Capabilities, Db, Error, Isolation, Listen, Reply, Result, Transaction, Tx};

const NAME: &str = "PostgreSQL";

#[derive(Debug, Clone)]
pub struct PostgresDb {
    pool: PgPool,
}

impl PostgresDb {
    /// A pool of the program. The tables are those of its connections' schema.
    pub fn new(pool: PgPool) -> PostgresDb {
        PostgresDb { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Lets a role that owns nothing work with a part's collections: read and add, and – unless they are only ever
    /// added to – change and remove. Run by the owner, after the migrations.
    pub async fn grant(&self, part: &Part, role: &str) -> Result<()> {
        if role.is_empty() || role.contains('\0') {
            return Err(Error::Invalid("not a role".into()));
        }
        for collection in part.collections().iter() {
            prepared(Statement::grant(collection, role))?.execute(&self.pool).await.map_err(failed)?;
        }
        Ok(())
    }

    /// How PostgreSQL would run an operation, for tests of a part: that it reads by an index and sorts nothing.
    pub async fn explain(&self, op: &Op) -> Result<String> {
        let mut statement = Statement::of(Dialect::Postgres, op)?;
        statement.sql.insert_str(0, "EXPLAIN ");
        let rows = prepared(statement)?.fetch_all(&self.pool).await.map_err(failed)?;
        let lines: Result<Vec<String>> = rows.iter().map(|row| row.try_get(0).map_err(failed)).collect();
        Ok(lines?.join("\n"))
    }
}

impl From<PostgresDb> for Db {
    fn from(db: PostgresDb) -> Db {
        Db::new(Arc::new(db))
    }
}

impl From<PgPool> for Db {
    fn from(pool: PgPool) -> Db {
        PostgresDb::new(pool).into()
    }
}

fn failed(error: sqlx::Error) -> Error {
    let Some(database) = error.as_database_error() else { return Error::database(error) };
    match database.code().as_deref() {
        // serialization_failure, deadlock_detected, lock_not_available
        Some("40001" | "40P01" | "55P03") => Error::Again,
        Some("23505") => Error::Taken,
        Some("23503") => Error::NoOwner,
        // undefined_table, undefined_column
        Some("42P01" | "42703") => Error::Schema(database.message().to_owned()),
        _ => Error::database(error),
    }
}

/// Microseconds since 1970, as `timestamptz` – which counts them from 2000.
#[derive(Debug, Clone, Copy)]
struct Micros(i64);

const YEAR_2000: i64 = 946_684_800_000_000;

impl Type<Postgres> for Micros {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("timestamptz")
    }
}

impl PgHasArrayType for Micros {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("_timestamptz")
    }
}

impl Encode<'_, Postgres> for Micros {
    fn encode_by_ref(&self, buffer: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        buffer.extend_from_slice(&(self.0 - YEAR_2000).to_be_bytes());
        Ok(IsNull::No)
    }
}

impl Decode<'_, Postgres> for Micros {
    fn decode(value: PgValueRef<'_>) -> Result<Micros, BoxDynError> {
        let bytes: [u8; 8] = value.as_bytes()?.try_into()?;
        Ok(Micros(i64::from_be_bytes(bytes).saturating_add(YEAR_2000)))
    }
}

type Query = sqlx::query::Query<'static, Postgres, PgArguments>;

#[expect(clippy::disallowed_methods, reason = "statements built from declarations by `sql`, every value bound")]
fn prepared(statement: Statement) -> Result<Query> {
    let mut query = sqlx::query(AssertSqlSafe(statement.sql));
    for bind in statement.binds {
        query = match bind {
            Bind::One(kind, Value::Empty) => match kind {
                Kind::Text => query.bind(None::<String>),
                Kind::Int => query.bind(None::<i64>),
                Kind::Bool => query.bind(None::<bool>),
                Kind::Time => query.bind(None::<Micros>),
                Kind::Id => query.bind(None::<Uuid>),
                Kind::Bytes => query.bind(None::<Vec<u8>>),
                Kind::Json => query.bind(None::<serde_json::Value>),
                Kind::Texts => query.bind(None::<Vec<String>>),
            },
            Bind::One(_, value) => match value {
                Value::Text(text) => query.bind(text),
                Value::Int(int) => query.bind(int),
                Value::Bool(bool) => query.bind(bool),
                Value::Time(at) => query.bind(Micros(at.as_microsecond())),
                Value::Id(id) => query.bind(id),
                Value::Bytes(bytes) => query.bind(bytes),
                Value::Json(json) => query.bind(json),
                Value::Texts(texts) => query.bind(texts),
                Value::Empty => unreachable!("matched above"),
            },
            Bind::Many(kind, values) => {
                macro_rules! list {
                    ($($name:ident => $to:expr;)*) => {
                        match kind {
                            $(Kind::$name => query.bind(
                                values.into_iter().map(|value| match value {
                                    Value::$name(value) => Ok($to(value)),
                                    other => Err(Error::Invalid(format!("{other:?} in a list of {kind:?}"))),
                                }).collect::<Result<Vec<_>>>()?,
                            ),)*
                            Kind::Json | Kind::Texts => {
                                return Err(Error::Invalid(format!("no lists of {kind:?}")));
                            }
                        }
                    };
                }
                list! {
                    Text => std::convert::identity;
                    Int => std::convert::identity;
                    Bool => std::convert::identity;
                    Time => |at: Timestamp| Micros(at.as_microsecond());
                    Id => std::convert::identity;
                    Bytes => std::convert::identity;
                }
            }
        };
    }
    Ok(query)
}

fn value(row: &PgRow, place: usize, kind: Kind) -> Result<Value> {
    fn get<'r, T: Decode<'r, Postgres>>(row: &'r PgRow, place: usize, to: fn(T) -> Value) -> Result<Value> {
        // Unchecked: an `integer` of an older table is read as an `i64`, too.
        let value: Option<T> = row.try_get_unchecked(place).map_err(failed)?;
        Ok(value.map_or(Value::Empty, to))
    }
    match kind {
        Kind::Text => get(row, place, Value::Text),
        Kind::Int => get(row, place, Value::Int),
        Kind::Bool => get(row, place, Value::Bool),
        Kind::Time => get(row, place, |micros: Micros| Value::Time(from_micros(micros.0))),
        Kind::Id => get(row, place, Value::Id),
        Kind::Bytes => get(row, place, Value::Bytes),
        Kind::Json => get(row, place, Value::Json),
        Kind::Texts => get(row, place, Value::Texts),
    }
}

async fn run(connection: &mut PgConnection, op: &Op) -> Result<Reply> {
    let statement = Statement::of(Dialect::Postgres, op)?;
    match statement.gives {
        Gives::Changed => {
            let done = prepared(statement)?.execute(connection).await.map_err(failed)?;
            Ok(sql::reply(op, Vec::new(), (0, 0), done.rows_affected()))
        }
        Gives::Count => {
            let row = prepared(statement)?.fetch_one(connection).await.map_err(failed)?;
            let count = |place| row.try_get::<i64, _>(place).map_err(failed);
            Ok(sql::reply(op, Vec::new(), (count(0)?, count(1)?), 0))
        }
        Gives::Rows => {
            let kinds = sql::kinds(op.of(), sql::fields(op))?;
            let rows = prepared(statement)?.fetch_all(connection).await.map_err(failed)?;
            let rows = rows.iter().map(|row| {
                kinds.iter().enumerate().map(|(place, kind)| value(row, place, *kind)).collect::<Result<Vec<_>>>()
            });
            Ok(sql::reply(op, rows.collect::<Result<_>>()?, (0, 0), 0))
        }
    }
}

#[expect(clippy::disallowed_methods, reason = "a constant statement; the kit has no database when it is built")]
async fn clock(connection: &mut PgConnection) -> Result<Timestamp> {
    let row = sqlx::query("SELECT now()").fetch_one(connection).await.map_err(failed)?;
    row.try_get::<Micros, _>(0).map(|micros| from_micros(micros.0)).map_err(failed)
}

/// How often taking an object starts anew because another taker of the same unique values was quicker.
const TAKES: usize = 20;

impl Adapter for PostgresDb {
    fn name(&self) -> &'static str {
        NAME
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { several_writers: true, several_processes: true, wakes: true, transactions: true, clock: true }
    }

    fn run<'a>(&'a self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(async move {
            let mut connection = self.pool.acquire().await.map_err(failed)?;
            let Op::Take { .. } = op else { return run(&mut connection, op).await };
            for _ in 0..TAKES {
                match run(&mut connection, op).await {
                    // The other's change is committed by now: the object is passed over.
                    Err(Error::Taken) => {}
                    done => return done,
                }
            }
            Err(Error::Again)
        })
    }

    fn begin(&self, isolation: Isolation) -> BoxFuture<'_, Result<Box<dyn Transaction>>> {
        Box::pin(async move {
            let begin = match isolation {
                Isolation::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE",
                Isolation::Locked => "BEGIN ISOLATION LEVEL READ COMMITTED",
            };
            let transaction = self.pool.begin_with(begin).await.map_err(failed)?;
            Ok(Box::new(Own(transaction)) as Box<dyn Transaction>)
        })
    }

    fn now(&self) -> BoxFuture<'_, Result<Timestamp>> {
        Box::pin(async {
            let mut connection = self.pool.acquire().await.map_err(failed)?;
            clock(&mut connection).await
        })
    }

    #[expect(clippy::disallowed_methods, reason = "a constant statement; the kit has no database when it is built")]
    fn listen(&self, channel: &'static str) -> BoxFuture<'_, Result<Box<dyn Listen>>> {
        Box::pin(async move {
            // The channel carries the schema: several queues in one database do not wake each other.
            let row = sqlx::query("SELECT current_schema()::text").fetch_one(&self.pool).await.map_err(failed)?;
            let schema: Option<String> = row.try_get(0).map_err(failed)?;
            let schema = schema.ok_or_else(|| Error::Schema("the connection has no schema".into()))?;
            let mut listener = PgListener::connect_with(&self.pool).await.map_err(failed)?;
            listener.listen(&format!("{channel}_{schema}")).await.map_err(failed)?;
            Ok(Box::new(Waiting(listener)) as Box<dyn Listen>)
        })
    }

    fn pause(&self, for_: Duration) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(for_))
    }

    #[expect(clippy::disallowed_methods, reason = "a constant statement; the kit has no database when it is built")]
    fn alone(&self, part: &'static str) -> BoxFuture<'_, Result<Box<dyn std::any::Any + Send>>> {
        Box::pin(async move {
            // Not one of the pool's: an owner's pool may have a single one, which the steps need. Closed, it lets go.
            let mut connection = PgConnection::connect_with(&self.pool.connect_options()).await.map_err(failed)?;
            // Asked again and again instead of waited for: an index is made concurrently only once every statement that
            // runs has ended, and one that waits for this lock would run until the index is made.
            let sql =
                "SELECT pg_try_advisory_lock(hashtextextended('kernoid_db ' || current_schema() || ' ' || $1, 0))";
            loop {
                let row = sqlx::query(sql).bind(part).fetch_one(&mut connection).await.map_err(failed)?;
                if row.try_get(0).map_err(failed)? {
                    return Ok(Box::new(connection) as Box<dyn std::any::Any + Send>);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
    }

    fn apply<'a>(&'a self, collections: &'a Collections, step: &'a Step) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let collection = &**collections.of(step.of());
            let mut connection = self.pool.acquire().await.map_err(failed)?;
            let there = columns(&mut connection, collection.name).await?;
            let has = |name: &str| there.iter().any(|column| column.name == name);
            let mut statements = Vec::new();
            match step {
                Step::Create(_) => {
                    if there.is_empty() {
                        let owner = collection.owner.as_ref().map(|owner| &**collections.of(owner.collection));
                        statements.push(Statement::create(Dialect::Postgres, collection, owner)?);
                    }
                    for index in &collection.indexes {
                        statements.extend(broken(&mut connection, &collection.index_name(index)).await?);
                        statements.push(Statement::create_index(Dialect::Postgres, collection, index)?);
                    }
                }
                Step::AddField { field, .. } if !has(field.name) => {
                    statements.push(Statement::add_field(Dialect::Postgres, collection, field));
                }
                Step::AddIndex { index, .. } => {
                    if let Some(index) = collection.find_index(index.name) {
                        statements.extend(broken(&mut connection, &collection.index_name(index)).await?);
                        statements.push(Statement::create_index(Dialect::Postgres, collection, index)?);
                    }
                }
                Step::RemoveIndex { index, .. } => {
                    statements.push(Statement::drop_index(Dialect::Postgres, &format!("{}_{index}", collection.name)));
                }
                Step::RemoveField { field, .. } if has(field) => {
                    statements.push(Statement::drop_field(Dialect::Postgres, collection, field));
                }
                Step::Remove(name) => statements.push(Statement::drop(Dialect::Postgres, name)),
                Step::AddField { .. } | Step::RemoveField { .. } | Step::Fill { .. } => {}
            }
            let any = !statements.is_empty();
            for statement in statements {
                prepared(statement)?.execute(&mut *connection).await.map_err(failed)?;
            }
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
            let indexes = indexes(&mut connection, collection.name).await?;
            Ok(Some(sql::differences(Dialect::Postgres, collection, &columns, &indexes)))
        })
    }
}

#[expect(clippy::disallowed_methods, reason = "a constant statement about PostgreSQL's own tables")]
async fn columns(connection: &mut PgConnection, table: &str) -> Result<Vec<Column>> {
    let sql = "SELECT a.attname::text, format_type(a.atttypid, NULL), a.attnotnull, a.atthasdef
        FROM pg_attribute a WHERE a.attrelid = to_regclass(quote_ident($1)) AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY a.attnum";
    let rows = sqlx::query(sql).bind(table.to_owned()).fetch_all(connection).await.map_err(failed)?;
    rows.iter()
        .map(|row| {
            Ok(Column {
                name: row.try_get(0).map_err(failed)?,
                kind: row.try_get(1).map_err(failed)?,
                optional: !row.try_get::<bool, _>(2).map_err(failed)?,
                default: row.try_get(3).map_err(failed)?,
            })
        })
        .collect()
}

#[expect(clippy::disallowed_methods, reason = "a constant statement about PostgreSQL's own tables")]
async fn indexes(connection: &mut PgConnection, table: &str) -> Result<Vec<Known>> {
    // An index that is not valid is still being made, or was left behind.
    let sql = "SELECT c.relname::text, i.indisunique, i.indpred IS NOT NULL, i.indisprimary,
            ARRAY(SELECT coalesce(a.attname::text, '') FROM generate_series(0, i.indnkeyatts - 1) AS k
                LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[k] ORDER BY k),
            ARRAY(SELECT i.indoption[k] & 1 = 1 FROM generate_series(0, i.indnkeyatts - 1) AS k ORDER BY k)
        FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
        WHERE i.indrelid = to_regclass(quote_ident($1)) AND i.indisvalid";
    let rows = sqlx::query(sql).bind(table.to_owned()).fetch_all(connection).await.map_err(failed)?;
    rows.iter()
        .map(|row| {
            let names: Vec<String> = row.try_get(4).map_err(failed)?;
            let down: Vec<bool> = row.try_get(5).map_err(failed)?;
            Ok(Known {
                name: row.try_get(0).map_err(failed)?,
                unique: row.try_get(1).map_err(failed)?,
                partial: row.try_get(2).map_err(failed)?,
                primary: row.try_get(3).map_err(failed)?,
                by: names.into_iter().zip(down).collect(),
            })
        })
        .collect()
}

/// Removes an index whose making was cut off: PostgreSQL leaves it there, unused, and `IF NOT EXISTS` is content with it.
#[expect(clippy::disallowed_methods, reason = "a constant statement about PostgreSQL's own tables")]
async fn broken(connection: &mut PgConnection, index: &str) -> Result<Option<Statement>> {
    let sql = "SELECT 1 FROM pg_index WHERE indexrelid = to_regclass(quote_ident($1)) AND NOT indisvalid";
    let left = sqlx::query(sql).bind(index.to_owned()).fetch_optional(connection).await.map_err(failed)?;
    Ok(left.map(|_| Statement::drop_index(Dialect::Postgres, index)))
}

struct Own(sqlx::Transaction<'static, Postgres>);

impl Transaction for Own {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(taking(&mut self.0, op))
    }

    fn now(&mut self) -> BoxFuture<'_, Result<Timestamp>> {
        Box::pin(clock(&mut self.0))
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move { self.0.commit().await.map_err(failed) })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move { self.0.rollback().await.map_err(failed) })
    }
}

/// As [`run`], in a transaction: when another taker was quicker there, all of it has to be done again.
async fn taking(connection: &mut PgConnection, op: &Op) -> Result<Reply> {
    match run(connection, op).await {
        Err(Error::Taken) if matches!(op, Op::Take { .. }) => Err(Error::Again),
        done => done,
    }
}

/// A transaction a program began with sqlx.
struct Lent<'a>(&'a mut PgConnection);

impl Transaction for Lent<'_> {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(taking(self.0, op))
    }

    fn now(&mut self) -> BoxFuture<'_, Result<Timestamp>> {
        Box::pin(clock(self.0))
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async { Err(Error::Invalid("a transaction is committed by who began it".into())) })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        self.commit()
    }
}

impl<'a> From<&'a mut PgConnection> for Tx<'a> {
    fn from(connection: &'a mut PgConnection) -> Tx<'a> {
        Tx::lent(NAME, Lent(connection))
    }
}

impl<'a> From<&'a mut sqlx::Transaction<'_, Postgres>> for Tx<'a> {
    fn from(transaction: &'a mut sqlx::Transaction<'_, Postgres>) -> Tx<'a> {
        Tx::from(&mut **transaction)
    }
}

struct Waiting(PgListener);

impl Listen for Waiting {
    fn wait(&mut self, longest: Duration) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            match tokio::time::timeout(longest, self.0.try_recv()).await {
                Err(_) => Ok(false),
                // `None`: the connection was lost and is made again. Something may have been missed.
                Ok(Ok(_)) => {
                    while self.0.next_buffered().is_some() {}
                    Ok(true)
                }
                Ok(Err(error)) => Err(failed(error)),
            }
        })
    }
}
