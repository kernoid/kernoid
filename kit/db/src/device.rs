// SPDX-License-Identifier: MIT
//! The same operations on a device: SQLite through rusqlite, without a runtime – an app's own store, a web page.
//!
//! A device has one user and one writer, so this is not an [`crate::Adapter`] but the operations alone. It shares the
//! declarations, the statements and the kept form with the servers' SQLite: a file of one is a file of the other.

use jiff::Timestamp;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, params_from_iter};

use crate::model::Part;
use crate::op::Op;
use crate::sql::{self, Bind, Dialect, Gives, Statement, Stored};
use crate::value::{Value, to_micros};
use crate::{Error, Reply, Result};

/// A database of a device.
#[derive(Debug)]
pub struct Device {
    connection: Connection,
}

fn failed(error: rusqlite::Error) -> Error {
    let rusqlite::Error::SqliteFailure(failure, message) = &error else { return Error::database(error) };
    match (failure.code, failure.extended_code) {
        (ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked, _) => Error::Again,
        (_, 1555 | 2067 | 2579) => Error::Taken,
        (_, 787) => Error::NoOwner,
        _ => match message {
            Some(message) if message.starts_with("no such ") => Error::Schema(message.clone()),
            _ => Error::database(error),
        },
    }
}

impl From<Stored> for rusqlite::types::Value {
    fn from(stored: Stored) -> rusqlite::types::Value {
        match stored {
            Stored::Empty => rusqlite::types::Value::Null,
            Stored::Int(int) => int.into(),
            Stored::Text(text) => text.into(),
            Stored::Bytes(bytes) => bytes.into(),
        }
    }
}

impl Device {
    /// Takes over the program's connection and makes it keep foreign keys.
    pub fn new(connection: Connection) -> Result<Device> {
        connection.pragma_update(None, "foreign_keys", true).map_err(failed)?;
        Ok(Device { connection })
    }

    /// Makes the collections of a part that are not there.
    ///
    /// Only that: a device whose tables have to change over time counts their versions itself.
    pub fn create(&mut self, part: &Part) -> Result<()> {
        let mut left: Vec<_> = part.collections().iter().collect();
        let transaction = self.connection.transaction().map_err(failed)?;
        // Owners first.
        while !left.is_empty() {
            let waiting: Vec<_> = left.iter().map(|collection| collection.name).collect();
            let (later, ready): (Vec<_>, Vec<_>) = left.into_iter().partition(|collection| {
                collection.owner.as_ref().is_some_and(|owner| waiting.contains(&owner.collection))
            });
            for collection in ready {
                let owner = collection.owner.as_ref().map(|owner| &**part.of(owner.collection));
                let table = Statement::create(Dialect::Sqlite, collection, owner)?;
                transaction.execute(&table.sql, ()).map_err(failed)?;
                for index in &collection.indexes {
                    let index = Statement::create_index(Dialect::Sqlite, collection, index)?;
                    transaction.execute(&index.sql, ()).map_err(failed)?;
                }
            }
            left = later;
        }
        transaction.commit().map_err(failed)
    }

    /// Runs one operation; the clock is this machine's.
    pub fn run(&self, op: Op) -> Result<Reply> {
        run(&self.connection, op)
    }

    /// Runs `body` in a transaction and commits it if it gives `Ok`.
    pub fn transaction<T, E: From<Error>>(
        &mut self,
        body: impl FnOnce(&dyn Fn(Op) -> Result<Reply>) -> Result<T, E>,
    ) -> Result<T, E> {
        let behavior = rusqlite::TransactionBehavior::Immediate;
        let transaction = self.connection.transaction_with_behavior(behavior).map_err(failed)?;
        let done = body(&|op| run(&transaction, op))?;
        transaction.commit().map_err(failed)?;
        Ok(done)
    }
}

fn run(connection: &Connection, mut op: Op) -> Result<Reply> {
    op.check()?;
    op.resolve(to_micros(Timestamp::now()));
    if let Op::Wake { .. } = op {
        return Ok(Reply::Done(true));
    }
    let Statement { sql, binds, gives, .. } = Statement::of(Dialect::Sqlite, &op)?;
    let binds = binds.into_iter().map(|bind| match bind {
        Bind::One(_, value) => rusqlite::types::Value::from(Stored::of(value)),
        Bind::Many(..) => unreachable!("lists are for PostgreSQL"),
    });
    let mut statement = connection.prepare_cached(&sql).map_err(failed)?;
    match gives {
        Gives::Changed => {
            let changed = statement.execute(params_from_iter(binds)).map_err(failed)?;
            Ok(sql::reply(&op, Vec::new(), (0, 0), changed as u64))
        }
        Gives::Count => {
            let counted = statement.query_row(params_from_iter(binds), |row| Ok((row.get(0)?, row.get(1)?)));
            Ok(sql::reply(&op, Vec::new(), counted.map_err(failed)?, 0))
        }
        Gives::Rows => {
            let kinds = sql::kinds(op.of(), sql::fields(&op))?;
            let mut rows = statement.query(params_from_iter(binds)).map_err(failed)?;
            let mut read = Vec::new();
            while let Some(row) = rows.next().map_err(failed)? {
                let mut values: Vec<Value> = Vec::with_capacity(kinds.len());
                for (place, kind) in kinds.iter().enumerate() {
                    let stored = match row.get_ref(place).map_err(failed)? {
                        ValueRef::Null => Some(Stored::Empty),
                        ValueRef::Integer(int) => Some(Stored::Int(int)),
                        ValueRef::Text(text) => String::from_utf8(text.to_vec()).ok().map(Stored::Text),
                        ValueRef::Blob(bytes) => Some(Stored::Bytes(bytes.to_vec())),
                        ValueRef::Real(_) => None,
                    };
                    let value = stored.and_then(|stored| stored.value(*kind));
                    let wrong = || Error::Schema(format!("{} holds what is not {kind:?}", op.of().name));
                    values.push(value.ok_or_else(wrong)?);
                }
                read.push(values);
            }
            Ok(sql::reply(&op, read, (0, 0), 0))
        }
    }
}
