// SPDX-License-Identifier: MIT
//! SQL for PostgreSQL and SQLite, built from declarations only: words are constants of this file, names come from a
//! declaration and are quoted, every value is bound. There is no way to add other text to a statement – with two
//! exceptions that are written out here: a declaration's constants (an index's condition has to stand in the statement
//! as it does in the index, or the database does not use it) and numbers.

use std::sync::Arc;

use crate::model::{Collection, Field, Index, Literal, Only, Order, Owner};
use crate::op::{Change, Changes, Cond, Find, One, Op, Operand, blocking};
use crate::value::{Kind, Value};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "each adapter uses its own")]
pub(crate) enum Dialect {
    Postgres,
    Sqlite,
}

/// A value to bind, with the kind of the field it is for – what an empty one needs in PostgreSQL.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Bind {
    One(Kind, Value),
    /// A list, as PostgreSQL's arrays.
    Many(Kind, Vec<Value>),
}

/// What comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gives {
    /// Rows of the fields read.
    Rows,
    /// Two integers.
    Count,
    /// Nothing but how many objects it changed.
    Changed,
}

#[derive(Debug)]
pub(crate) struct Statement {
    dialect: Dialect,
    pub sql: String,
    pub binds: Vec<Bind>,
    pub gives: Gives,
}

/// How a text field is compared: with the order of its column – what an index made with the table has –, or by bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Texts {
    Column,
    Bytes,
}

impl Statement {
    fn new(dialect: Dialect, start: &'static str) -> Statement {
        Statement { dialect, sql: start.to_owned(), binds: Vec::new(), gives: Gives::Changed }
    }

    fn push(&mut self, words: &'static str) -> &mut Statement {
        self.sql.push_str(words);
        self
    }

    /// A name of the declaration, quoted. Declarations allow only lower-case letters, digits and `_`; a quote is
    /// doubled all the same.
    fn name(&mut self, name: &str) -> &mut Statement {
        self.sql.push('"');
        self.sql.push_str(&name.replace('"', "\"\""));
        self.sql.push('"');
        self
    }

    fn number(&mut self, number: u32) -> &mut Statement {
        self.sql.push_str(&number.to_string());
        self
    }

    fn literal(&mut self, literal: Literal) -> &mut Statement {
        match (literal, self.dialect) {
            (Literal::Text(text), _) => {
                self.sql.push('\'');
                self.sql.push_str(&text.replace('\'', "''"));
                self.sql.push('\'');
            }
            (Literal::Int(int), _) => self.sql.push_str(&int.to_string()),
            (Literal::Bool(bool), Dialect::Postgres) => self.sql.push_str(if bool { "true" } else { "false" }),
            (Literal::Bool(bool), Dialect::Sqlite) => self.sql.push_str(if bool { "1" } else { "0" }),
        }
        self
    }

    fn bind(&mut self, bind: Bind) -> &mut Statement {
        self.binds.push(bind);
        match self.dialect {
            Dialect::Postgres => self.sql.push('$'),
            Dialect::Sqlite => self.sql.push('?'),
        }
        self.sql.push_str(&self.binds.len().to_string());
        self
    }

    fn operand(&mut self, field: &Field, operand: &Operand) -> Result<&mut Statement> {
        match operand {
            Operand::Value(value) => Ok(self.bind(Bind::One(field.kind, value.clone()))),
            Operand::Now(micros) if self.dialect == Dialect::Postgres => {
                self.push("(now() + ").bind(Bind::One(Kind::Int, Value::Int(*micros)));
                Ok(self.push(" * interval '1 microsecond')"))
            }
            // SQLite has no clock: the interface has counted the moment already.
            Operand::Now(_) => Err(Error::Unsupported("SQLite has no clock".into())),
        }
    }

    fn separated<T>(
        &mut self,
        by: &'static str,
        items: impl IntoIterator<Item = T>,
        mut each: impl FnMut(&mut Statement, T) -> Result<()>,
    ) -> Result<&mut Statement> {
        for (place, item) in items.into_iter().enumerate() {
            if place > 0 {
                self.push(by);
            }
            each(self, item)?;
        }
        Ok(self)
    }

    fn names(&mut self, names: &[&'static str]) -> Result<&mut Statement> {
        self.separated(", ", names, |sql, name| {
            sql.name(name);
            Ok(())
        })
    }

    fn column(&mut self, of: &str, name: &str) -> &mut Statement {
        self.name(of).push(".").name(name)
    }

    /// A column to compare or to order by.
    fn compared(&mut self, of: &str, field: &Field, texts: Texts) -> &mut Statement {
        self.column(of, field.name);
        if self.dialect == Dialect::Postgres && field.kind == Kind::Text && texts == Texts::Bytes {
            self.push(" COLLATE \"C\"");
        }
        self
    }

    fn only(&mut self, of: Option<&str>, only: &Only) -> &mut Statement {
        match of {
            Some(of) => self.column(of, only.field()),
            None => self.name(only.field()),
        };
        match only {
            Only::Is(_, literal) => self.push(" = ").literal(*literal),
            Only::Present(_) => self.push(" IS NOT NULL"),
            Only::OneOf(_, literals) => {
                self.push(" IN (");
                for (place, literal) in literals.iter().enumerate() {
                    if place > 0 {
                        self.push(", ");
                    }
                    self.literal(*literal);
                }
                self.push(")")
            }
        }
    }

    fn cond(&mut self, collection: &Collection, of: &str, cond: &Cond, texts: Texts) -> Result<()> {
        let empty = |operand: &Operand| *operand == Operand::Value(Value::Empty);
        match cond {
            Cond::Is(name, operand) if empty(operand) => {
                self.column(of, name).push(" IS NULL");
            }
            Cond::IsNot(name, operand) if empty(operand) => {
                self.column(of, name).push(" IS NOT NULL");
            }
            Cond::Is(name, operand) => {
                let field = collection.declared(name)?;
                self.compared(of, field, texts).push(" = ").operand(field, operand)?;
            }
            Cond::IsNot(name, operand) => {
                let field = collection.declared(name)?;
                self.push("(").column(of, name).push(" IS NULL OR ").column(of, name).push(" <> ");
                self.operand(field, operand)?.push(")");
            }
            Cond::Below(name, operand)
            | Cond::AtMost(name, operand)
            | Cond::Above(name, operand)
            | Cond::AtLeast(name, operand) => {
                let field = collection.declared(name)?;
                self.compared(of, field, Texts::Bytes);
                self.push(match cond {
                    Cond::Below(..) => " < ",
                    Cond::AtMost(..) => " <= ",
                    Cond::Above(..) => " > ",
                    _ => " >= ",
                });
                self.operand(field, operand)?;
            }
            Cond::OneOf(name, values) => {
                let field = collection.declared(name)?;
                match self.dialect {
                    Dialect::Postgres => {
                        self.compared(of, field, texts).push(" = ANY(");
                        self.bind(Bind::Many(field.kind, values.clone()));
                    }
                    Dialect::Sqlite => {
                        self.column(of, name).push(" IN (");
                        self.separated(", ", values, |sql, value| {
                            sql.bind(Bind::One(field.kind, value.clone()));
                            Ok(())
                        })?;
                    }
                }
                self.push(")");
            }
            Cond::Within(name, within) => {
                let within = Bind::One(Kind::Texts, Value::Texts(within.clone()));
                match self.dialect {
                    Dialect::Postgres => {
                        self.column(of, name).push(" <@ ").bind(within);
                    }
                    Dialect::Sqlite => {
                        self.column(of, name);
                        self.push(" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM json_each(").column(of, name);
                        self.push(") AS \"item\" WHERE \"item\".\"value\" NOT IN (SELECT \"value\" FROM json_each(");
                        self.bind(within).push(")))");
                    }
                }
            }
            Cond::Holds(name, text) => {
                let text = Bind::One(Kind::Text, Value::Text(text.clone()));
                match self.dialect {
                    Dialect::Postgres => {
                        self.bind(text).push(" = ANY(").column(of, name).push(")");
                    }
                    Dialect::Sqlite => {
                        self.bind(text).push(" IN (SELECT \"value\" FROM json_each(").column(of, name).push("))");
                    }
                }
            }
            Cond::Any(conds) if conds.is_empty() => {
                self.push("1 = 0");
            }
            Cond::All(conds) if conds.is_empty() => {
                self.push("1 = 1");
            }
            Cond::Any(conds) | Cond::All(conds) => {
                let by = if matches!(cond, Cond::Any(_)) { " OR " } else { " AND " };
                self.push("(").separated(by, conds, |sql, cond| {
                    sql.push("(").cond(collection, of, cond, texts)?;
                    sql.push(")");
                    Ok(())
                })?;
                self.push(")");
            }
        }
        Ok(())
    }

    /// `WHERE` of an object by its key.
    fn one(&mut self, one: &One) -> Result<&mut Statement> {
        let of = one.of.name;
        self.push(" WHERE ").separated(" AND ", one.of.key.iter().zip(&one.key), |sql, (name, value)| {
            let field = one.of.declared(name)?;
            sql.column(of, name).push(" = ").bind(Bind::One(field.kind, value.clone()));
            Ok(())
        })?;
        for cond in &one.conds {
            self.push(" AND (").cond(&one.of, of, cond, Texts::Column)?;
            self.push(")");
        }
        Ok(self)
    }

    /// `FROM … WHERE … ORDER BY … LIMIT` of what is looked for; `changes` passes over what a unique index forbids. The
    /// order matters only if it is `sorted` for the caller or cut off by a limit.
    fn found(&mut self, find: &Find, changes: Option<&Changes>, sorted: bool) -> Result<&mut Statement> {
        let collection = &*find.of;
        let of = collection.name;
        let index = find.found_index()?;
        let texts = if index.is_some_and(|index| index.bytewise) { Texts::Bytes } else { Texts::Column };
        self.push(" FROM ").name(of);
        if let (Some(index), Dialect::Sqlite) = (index, self.dialect) {
            // SQLite without statistics takes the index with the most equalities, and then sorts.
            self.push(" INDEXED BY ").name(&collection.index_name(index));
        }
        self.push(" WHERE 1 = 1");
        for only in index.iter().flat_map(|index| &index.only) {
            self.push(" AND ").only(Some(of), only);
        }
        for cond in &find.conds {
            self.push(" AND (").cond(collection, of, cond, texts)?;
            self.push(")");
        }
        if let Some((fields, tuples)) = &find.each {
            self.each(collection, fields, tuples, texts)?;
        }
        let order = find.order()?;
        if let Some(after) = &find.after {
            self.push(" AND ").after(collection, &order[..after.len()], after)?;
        }
        for blocking in changes.map(|changes| blocking(collection, changes)).transpose()?.into_iter().flatten() {
            // Not `NOT`: a field that is empty makes the condition neither true nor false.
            self.push(" AND (");
            for only in &blocking.when {
                self.only(Some(of), only).push(" AND ");
            }
            self.push("EXISTS (SELECT 1 FROM ").name(of).push(" AS \"other\" WHERE ");
            for only in &blocking.index.only {
                self.only(Some("other"), only).push(" AND ");
            }
            for (name, value) in &blocking.by {
                self.column("other", name).push(" = ");
                match value {
                    Some(operand) => self.operand(collection.declared(name)?, operand)?,
                    None => self.column(of, name),
                };
                self.push(" AND ");
            }
            self.push("NOT (").separated(" AND ", &collection.key, |sql, name| {
                sql.column("other", name).push(" = ").column(of, name);
                Ok(())
            })?;
            self.push("))) IS NOT TRUE");
        }
        if !order.is_empty() && (sorted || find.limit.is_some()) {
            self.push(" ORDER BY ").separated(", ", &order, |sql, (name, order)| {
                sql.compared(of, collection.declared(name)?, Texts::Bytes);
                sql.push(if *order == Order::Up { " ASC" } else { " DESC" });
                Ok(())
            })?;
        }
        if let Some(limit) = find.limit {
            self.push(" LIMIT ").number(limit);
        }
        Ok(self)
    }

    /// `(a, b) IN (…)`.
    fn each(
        &mut self,
        collection: &Collection,
        fields: &[&'static str],
        tuples: &[Vec<Value>],
        texts: Texts,
    ) -> Result<()> {
        if tuples.is_empty() {
            self.push(" AND 1 = 0");
            return Ok(());
        }
        self.push(" AND (").separated(", ", fields, |sql, name| {
            sql.compared(collection.name, collection.declared(name)?, texts);
            Ok(())
        })?;
        self.push(") IN (");
        match self.dialect {
            Dialect::Postgres => {
                self.push("SELECT * FROM unnest(").separated(
                    ", ",
                    fields.iter().enumerate(),
                    |sql, (place, name)| {
                        let values = tuples.iter().map(|tuple| tuple[place].clone()).collect();
                        sql.bind(Bind::Many(collection.declared(name)?.kind, values));
                        Ok(())
                    },
                )?;
                self.push(")");
            }
            Dialect::Sqlite => {
                self.push("VALUES ").separated(", ", tuples, |sql, tuple| {
                    sql.push("(").separated(", ", fields.iter().zip(tuple), |sql, (name, value)| {
                        sql.bind(Bind::One(collection.declared(name)?.kind, value.clone()));
                        Ok(())
                    })?;
                    sql.push(")");
                    Ok(())
                })?;
            }
        }
        self.push(")");
        Ok(())
    }

    /// What comes after `values` in an order. In one direction it is one comparison of rows, which both databases look
    /// up in an index; in two, the first field at least bounds it.
    fn after(&mut self, collection: &Collection, order: &[(&'static str, Order)], values: &[Value]) -> Result<()> {
        let of = collection.name;
        let than = |order: Order| if order == Order::Up { " > " } else { " < " };
        if order.iter().all(|(_, way)| *way == order[0].1) {
            self.push("(").separated(", ", order, |sql, (name, _)| {
                sql.compared(of, collection.declared(name)?, Texts::Bytes);
                Ok(())
            })?;
            self.push(")").push(than(order[0].1)).push("(");
            self.separated(", ", order.iter().zip(values), |sql, ((name, _), value)| {
                sql.bind(Bind::One(collection.declared(name)?.kind, value.clone()));
                Ok(())
            })?;
            self.push(")");
            return Ok(());
        }
        let (first, way) = order[0];
        let field = collection.declared(first)?;
        self.compared(of, field, Texts::Bytes).push(if way == Order::Up { " >= " } else { " <= " });
        self.bind(Bind::One(field.kind, values[0].clone())).push(" AND (");
        self.separated(" OR ", 0..order.len(), |sql, last| {
            sql.push("(").separated(" AND ", 0..=last, |sql, place| {
                let (name, way) = order[place];
                let field = collection.declared(name)?;
                sql.compared(of, field, Texts::Bytes).push(if place == last { than(way) } else { " = " });
                sql.bind(Bind::One(field.kind, values[place].clone()));
                Ok(())
            })?;
            sql.push(")");
            Ok(())
        })?;
        self.push(")");
        Ok(())
    }

    fn set(&mut self, collection: &Collection, changes: &Changes) -> Result<&mut Statement> {
        self.push(" SET ").separated(", ", changes.iter(), |sql, (name, change)| {
            sql.name(name).push(" = ");
            match change {
                Change::Set(operand) => {
                    sql.operand(collection.declared(name)?, operand)?;
                }
                Change::Add(by) => {
                    sql.column(collection.name, name).push(" + ").bind(Bind::One(Kind::Int, Value::Int(*by)));
                }
            }
            Ok(())
        })
    }

    fn read(&mut self, of: &Collection, fields: Option<&[&'static str]>, qualified: bool) -> Result<&mut Statement> {
        self.gives = Gives::Rows;
        let all: Vec<_> = of.fields.iter().map(|field| field.name).collect();
        self.separated(", ", fields.unwrap_or(&all), |sql, name| {
            if qualified {
                sql.column(of.name, name)
            } else {
                sql.name(name)
            };
            Ok(())
        })
    }

    /// Changes or removes what is found: PostgreSQL holds the objects first, so that none slips away between finding
    /// and changing; in SQLite nobody else writes meanwhile.
    fn found_then(dialect: Dialect, find: &Find, changes: Option<&Changes>, take: bool) -> Result<Statement> {
        let collection = &*find.of;
        let mut sql = Statement::new(dialect, "");
        let blocked = changes.filter(|_| take);
        match dialect {
            // All of them: one statement holds and checks each itself – and, unlike `FOR UPDATE`, asks for no right to
            // change what is only added and removed.
            Dialect::Postgres if changes.is_none() && find.limit.is_none() => {
                sql.push("DELETE").found(find, None, false)?;
            }
            Dialect::Postgres => {
                sql.push("WITH \"found\" AS MATERIALIZED (SELECT ");
                sql.separated(", ", collection.key.iter().enumerate(), |sql, (place, name)| {
                    sql.column(collection.name, name).push(" AS \"k").number(place as u32).push("\"");
                    Ok(())
                })?;
                sql.found(find, blocked, false)?.push(" FOR UPDATE OF ").name(collection.name);
                sql.push(if take { " SKIP LOCKED) " } else { ") " });
                match changes {
                    Some(changes) => {
                        sql.push("UPDATE ").name(collection.name).set(collection, changes)?.push(" FROM \"found\"");
                    }
                    None => {
                        sql.push("DELETE FROM ").name(collection.name).push(" USING \"found\"");
                    }
                }
                sql.push(" WHERE ").separated(" AND ", collection.key.iter().enumerate(), |sql, (place, name)| {
                    sql.column(collection.name, name).push(" = \"found\".\"k").number(place as u32).push("\"");
                    Ok(())
                })?;
            }
            Dialect::Sqlite => {
                match changes {
                    Some(changes) => sql.push("UPDATE ").name(collection.name).set(collection, changes)?,
                    None => sql.push("DELETE FROM ").name(collection.name),
                };
                sql.push(" WHERE (").names(&collection.key)?.push(") IN (SELECT ");
                sql.separated(", ", &collection.key, |sql, name| {
                    sql.column(collection.name, name);
                    Ok(())
                })?;
                sql.found(find, blocked, false)?.push(")");
            }
        }
        if take {
            let qualified = dialect == Dialect::Postgres;
            sql.push(" RETURNING ").read(collection, find.fields.as_deref(), qualified)?;
        }
        Ok(sql)
    }

    /// The statement of an operation. [`Op::Wake`] has none in SQLite.
    pub(crate) fn of(dialect: Dialect, op: &Op) -> Result<Statement> {
        let mut sql = Statement::new(dialect, "");
        let postgres = dialect == Dialect::Postgres;
        match op {
            Op::Get { one, lock } => {
                sql.push("SELECT ").read(&one.of, one.fields.as_deref(), true)?;
                sql.push(" FROM ").name(one.of.name).one(one)?;
                if *lock && postgres {
                    // Not `FOR UPDATE`: who adds an object that belongs to this one need not wait. No key ever changes.
                    sql.push(" FOR NO KEY UPDATE");
                }
            }
            Op::Find(find) => {
                sql.push("SELECT ").read(&find.of, find.fields.as_deref(), true)?.found(find, None, true)?;
            }
            Op::Count { find, size_of } => {
                sql.push(match size_of {
                    None => "SELECT count(*), ",
                    Some(_) => "SELECT count(*), coalesce(sum(octet_length(\"it\")), 0)",
                });
                sql.push(match (size_of, postgres) {
                    (None, true) => "0::bigint",
                    (None, false) => "0",
                    (Some(_), true) => "::bigint",
                    (Some(_), false) => "",
                });
                sql.push(" FROM (SELECT ");
                match size_of {
                    Some(name) => sql.column(find.of.name, name),
                    None => sql.push("1"),
                };
                sql.push(" AS \"it\"").found(find, None, false)?.push(") AS \"found\"");
                sql.gives = Gives::Count;
            }
            Op::Sum { find, field } => {
                sql.push("SELECT count(*), coalesce(sum(\"it\"), 0)").push(if postgres { "::bigint" } else { "" });
                sql.push(" FROM (SELECT ").column(find.of.name, field).push(" AS \"it\"");
                sql.found(find, None, false)?.push(") AS \"found\"");
                sql.gives = Gives::Count;
            }
            Op::Insert { of, object } => {
                sql.insert(of, object)?.push(" ON CONFLICT DO NOTHING");
            }
            Op::Put { of, object, conds } => {
                sql.insert(of, object)?.push(" ON CONFLICT (").names(&of.key)?.push(") DO UPDATE SET ");
                let rest: Vec<_> =
                    of.fields.iter().map(|field| field.name).filter(|name| !of.key.contains(name)).collect();
                sql.separated(", ", if rest.is_empty() { &of.key } else { &rest }, |sql, name| {
                    sql.name(name).push(" = ").column("excluded", name);
                    Ok(())
                })?;
                if !conds.is_empty() {
                    sql.push(" WHERE ").separated(" AND ", conds, |sql, cond| {
                        sql.push("(").cond(of, of.name, cond, Texts::Column)?;
                        sql.push(")");
                        Ok(())
                    })?;
                }
            }
            Op::Change { one, changes } => {
                sql.push("UPDATE ").name(one.of.name).set(&one.of, changes)?.one(one)?;
                sql.push(" RETURNING ").read(&one.of, one.fields.as_deref(), postgres)?;
            }
            Op::ChangeAll { find, changes } => return Statement::found_then(dialect, find, Some(changes), false),
            Op::Remove(one) => {
                sql.push("DELETE FROM ").name(one.of.name).one(one)?;
            }
            Op::RemoveAll(find) => return Statement::found_then(dialect, find, None, false),
            Op::Take { find, changes } => return Statement::found_then(dialect, find, Some(changes), true),
            Op::Wake { of, note } => {
                let channel = of.channel.unwrap_or_default();
                sql.push("SELECT pg_notify(").bind(Bind::One(Kind::Text, channel.into()));
                sql.push(" || '_' || current_schema(), ").bind(Bind::One(Kind::Text, note.into())).push(")");
            }
        }
        Ok(sql)
    }

    fn insert(&mut self, of: &Collection, object: &[Operand]) -> Result<&mut Statement> {
        let names: Vec<_> = of.fields.iter().map(|field| field.name).collect();
        self.push("INSERT INTO ").name(of.name).push(" (").names(&names)?.push(") VALUES (");
        self.separated(", ", of.fields.iter().zip(object), |sql, (field, operand)| {
            sql.operand(field, operand)?;
            Ok(())
        })?;
        Ok(self.push(")"))
    }

    fn field(&mut self, field: &Field) {
        let kind = column_type(self.dialect, field.kind);
        self.name(field.name).push(" ").push(kind);
        if self.dialect == Dialect::Postgres && field.kind == Kind::Text {
            self.push(" COLLATE \"C\"");
        }
        if !field.optional {
            self.push(" NOT NULL");
        }
        if let Some(default) = field.default {
            self.push(" DEFAULT ").literal(default);
        }
    }

    pub(crate) fn create(dialect: Dialect, of: &Collection, owner: Option<&Collection>) -> Result<Statement> {
        let mut sql = Statement::new(dialect, "CREATE TABLE IF NOT EXISTS ");
        sql.name(of.name).push(" (").separated(", ", &of.fields, |sql, field| {
            sql.field(field);
            Ok(())
        })?;
        sql.push(", PRIMARY KEY (").names(&of.key)?.push(")");
        if let (Some(Owner { fields, .. }), Some(owner)) = (&of.owner, owner) {
            sql.push(", FOREIGN KEY (").names(fields)?.push(") REFERENCES ").name(owner.name);
            sql.push(" (").names(&owner.key)?.push(") ON DELETE CASCADE");
        }
        sql.push(if dialect == Dialect::Sqlite { ") STRICT" } else { ")" });
        Ok(sql)
    }

    pub(crate) fn create_index(dialect: Dialect, of: &Collection, index: &Index) -> Result<Statement> {
        let mut sql = Statement::new(dialect, if index.unique { "CREATE UNIQUE INDEX " } else { "CREATE INDEX " });
        if dialect == Dialect::Postgres {
            sql.push("CONCURRENTLY ");
        }
        sql.push("IF NOT EXISTS ").name(&of.index_name(index)).push(" ON ").name(of.name).push(" (");
        sql.separated(", ", &index.by, |sql, (name, order)| {
            sql.name(name);
            let text = of.declared(name)?.kind == Kind::Text;
            if dialect == Dialect::Postgres && index.bytewise && text {
                sql.push(" COLLATE \"C\"");
            }
            sql.push(if *order == Order::Up { "" } else { " DESC" });
            Ok(())
        })?;
        sql.push(")");
        if !index.only.is_empty() {
            sql.push(" WHERE ").separated(" AND ", &index.only, |sql, only| {
                sql.only(None, only);
                Ok(())
            })?;
        }
        Ok(sql)
    }

    pub(crate) fn drop_index(dialect: Dialect, name: &str) -> Statement {
        let mut sql = Statement::new(dialect, "DROP INDEX ");
        if dialect == Dialect::Postgres {
            sql.push("CONCURRENTLY ");
        }
        sql.push("IF EXISTS ").name(name);
        sql
    }

    pub(crate) fn add_field(dialect: Dialect, of: &Collection, field: &Field) -> Statement {
        let mut sql = Statement::new(dialect, "ALTER TABLE ");
        sql.name(of.name).push(" ADD COLUMN ").field(field);
        sql
    }

    pub(crate) fn drop_field(dialect: Dialect, of: &Collection, field: &str) -> Statement {
        let mut sql = Statement::new(dialect, "ALTER TABLE ");
        sql.name(of.name).push(" DROP COLUMN ").name(field);
        sql
    }

    pub(crate) fn drop(dialect: Dialect, name: &str) -> Statement {
        let mut sql = Statement::new(dialect, "DROP TABLE IF EXISTS ");
        sql.name(name);
        sql
    }

    /// Lets a role that owns nothing work with a collection. A role's name is the operator's, not a declaration's:
    /// quoted like any other name.
    #[cfg(feature = "postgres")]
    pub(crate) fn grant(of: &Collection, role: &str) -> Statement {
        let words =
            if of.append_only { "GRANT SELECT, INSERT ON " } else { "GRANT SELECT, INSERT, UPDATE, DELETE ON " };
        let mut sql = Statement::new(Dialect::Postgres, words);
        sql.name(of.name).push(" TO ").name(role);
        sql
    }
}

pub(crate) fn column_type(dialect: Dialect, kind: Kind) -> &'static str {
    match (dialect, kind) {
        (Dialect::Postgres, Kind::Text) => "text",
        (Dialect::Postgres, Kind::Int) => "bigint",
        (Dialect::Postgres, Kind::Bool) => "boolean",
        (Dialect::Postgres, Kind::Time) => "timestamp with time zone",
        (Dialect::Postgres, Kind::Id) => "uuid",
        (Dialect::Postgres, Kind::Bytes) => "bytea",
        (Dialect::Postgres, Kind::Json) => "jsonb",
        (Dialect::Postgres, Kind::Texts) => "text[]",
        (Dialect::Sqlite, Kind::Text | Kind::Id | Kind::Json | Kind::Texts) => "TEXT",
        (Dialect::Sqlite, Kind::Int | Kind::Bool | Kind::Time) => "INTEGER",
        (Dialect::Sqlite, Kind::Bytes) => "BLOB",
    }
}

/// A column as a database describes it.
#[derive(Debug, Clone)]
pub(crate) struct Column {
    pub name: String,
    pub kind: String,
    pub optional: bool,
    pub default: bool,
}

/// An index as a database describes it.
#[derive(Debug, Clone)]
pub(crate) struct Known {
    pub name: String,
    pub unique: bool,
    pub partial: bool,
    pub primary: bool,
    /// The fields, and whether each goes down.
    pub by: Vec<(String, bool)>,
}

/// How a table differs from its declaration. More than declared is fine as long as programs that do not know it can
/// write: a newer version may have added it.
pub(crate) fn differences(dialect: Dialect, of: &Collection, columns: &[Column], indexes: &[Known]) -> Vec<String> {
    let mut found = Vec::new();
    for field in &of.fields {
        let Some(column) = columns.iter().find(|column| column.name == field.name) else {
            found.push(format!("no field {}", field.name));
            continue;
        };
        let wanted = column_type(dialect, field.kind);
        let smaller = dialect == Dialect::Postgres
            && field.kind == Kind::Int
            && matches!(column.kind.as_str(), "smallint" | "integer");
        if column.kind != wanted && !smaller {
            found.push(format!("{} is {}, not {wanted}", field.name, column.kind));
        }
        if column.optional && !field.optional {
            found.push(format!("{} may be empty", field.name));
        }
        if !column.optional && field.optional {
            found.push(format!("{} may not be empty", field.name));
        }
    }
    for column in columns {
        if of.find_field(&column.name).is_none() && !column.optional && !column.default {
            found.push(format!("{} is not declared and has to be given", column.name));
        }
    }
    let primary = indexes.iter().find(|index| index.primary);
    let key = primary.map(|index| index.by.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>());
    if key.as_ref().is_none_or(|key| *key != of.key) {
        found.push(format!("its primary key is {}", key.map_or("missing".into(), |key| key.join(", "))));
    }
    for index in &of.indexes {
        let name = of.index_name(index);
        match indexes.iter().find(|known| known.name == name) {
            Some(known) => {
                let by: Vec<_> = index.by.iter().map(|(name, order)| (*name, *order == Order::Down)).collect();
                let same = known.by.iter().map(|(name, down)| (name.as_str(), *down)).eq(by);
                if !same || known.unique != index.unique || known.partial == index.only.is_empty() {
                    found.push(format!("the index {name} is another one"));
                }
            }
            // Without a plain index PostgreSQL answers later, without a unique one wrongly; SQLite is told to use it.
            None if index.unique || dialect == Dialect::Sqlite => found.push(format!("no index {name}")),
            None => {}
        }
    }
    found
}

/// A value as SQLite keeps it.
#[cfg(any(feature = "sqlite", feature = "device"))]
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Stored {
    Empty,
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
}

#[cfg(any(feature = "sqlite", feature = "device"))]
impl Stored {
    pub(crate) fn of(value: Value) -> Stored {
        match value {
            Value::Empty => Stored::Empty,
            Value::Text(text) => Stored::Text(text),
            Value::Int(int) => Stored::Int(int),
            Value::Bool(bool) => Stored::Int(bool.into()),
            Value::Time(at) => Stored::Int(at.as_microsecond()),
            Value::Id(id) => Stored::Text(id.to_string()),
            Value::Bytes(bytes) => Stored::Bytes(bytes),
            Value::Json(json) => Stored::Text(json.to_string()),
            Value::Texts(texts) => Stored::Text(serde_json::Value::from(texts).to_string()),
        }
    }

    pub(crate) fn value(self, kind: Kind) -> Option<Value> {
        Some(match (self, kind) {
            (Stored::Empty, _) => Value::Empty,
            (Stored::Int(int), Kind::Int) => Value::Int(int),
            (Stored::Int(int), Kind::Bool) => Value::Bool(int != 0),
            (Stored::Int(int), Kind::Time) => Value::Time(crate::value::from_micros(int)),
            (Stored::Text(text), Kind::Text) => Value::Text(text),
            (Stored::Text(text), Kind::Id) => Value::Id(text.parse().ok()?),
            (Stored::Text(text), Kind::Json) => Value::Json(serde_json::from_str(&text).ok()?),
            (Stored::Text(text), Kind::Texts) => {
                let serde_json::Value::Array(items) = serde_json::from_str(&text).ok()? else { return None };
                let texts = items.into_iter().map(|item| match item {
                    serde_json::Value::String(text) => Some(text),
                    _ => None,
                });
                Value::Texts(texts.collect::<Option<_>>()?)
            }
            (Stored::Bytes(bytes), Kind::Bytes) => Value::Bytes(bytes),
            _ => return None,
        })
    }
}

/// The kinds of the fields a statement gives, in order.
pub(crate) fn kinds(of: &Arc<Collection>, fields: Option<&[&'static str]>) -> Result<Vec<Kind>> {
    match fields {
        Some(fields) => fields.iter().map(|name| of.declared(name).map(|field| field.kind)).collect(),
        None => Ok(of.fields.iter().map(|field| field.kind).collect()),
    }
}

/// The fields an operation gives back.
pub(crate) fn fields(op: &Op) -> Option<&[&'static str]> {
    match op {
        Op::Get { one, .. } | Op::Change { one, .. } => one.fields.as_deref(),
        Op::Find(find) | Op::Take { find, .. } => find.fields.as_deref(),
        _ => None,
    }
}

/// The reply made of what a statement gave.
pub(crate) fn reply(op: &Op, rows: Vec<Vec<Value>>, counted: (i64, i64), changed: u64) -> crate::Reply {
    use crate::{Reply, Row};
    let mut rows = rows.into_iter().map(|values| Row::new(op.of(), fields(op), values));
    match op {
        Op::Get { .. } | Op::Change { .. } | Op::Take { .. } => Reply::Row(rows.next()),
        Op::Find(_) => Reply::Rows(rows.collect()),
        Op::Count { .. } => Reply::Count { objects: counted.0.unsigned_abs(), bytes: counted.1.unsigned_abs() },
        Op::Sum { .. } => Reply::Sum(counted.1),
        Op::Insert { .. } | Op::Put { .. } | Op::Remove(_) => Reply::Done(changed > 0),
        Op::ChangeAll { .. } | Op::RemoveAll(_) => Reply::Many(changed),
        Op::Wake { .. } => Reply::Done(true),
    }
}
