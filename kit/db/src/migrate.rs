// SPDX-License-Identifier: MIT
//! Migrations: the versions of a part, run in order while its programs go on working (KPR 0025, 3).
//!
//! What was done is written down after every step, and every step can be done again: a migration that is cut off –
//! anywhere – goes on when it is started again. [`Step::Create`] on tables that are there already checks them instead
//! of making them; that is how tables older than `kernoid-db` are taken over, without copying an object.

use std::sync::LazyLock;

use serde_json::json;

use crate::model::{Collection, Collections, Field, Fill, Part, Step};
use crate::op::{Changes, Object, is, now};
use crate::value::{Kind, Value, from_micros};
use crate::{Db, Error, Isolation, Result};

/// Objects a [`Step::Fill`] changes in one transaction.
const PAGE: u32 = 200;

/// What was done of every part's versions – a part like the others.
static HISTORY: LazyLock<Part> = LazyLock::new(|| {
    let done = Collection::new("kernoid_db_versions")
        .field(Field::text("part"))
        .field(Field::int("version"))
        // How many steps of the version are done, and where a fill is.
        .field(Field::int("steps").default(0))
        .field(Field::json("place").optional())
        .field(Field::time("done_at").optional())
        .key(&["part", "version"]);
    Part::declare("kernoid_db", vec![vec![Step::Create(done)]]).expect("a sound declaration")
});

/// What [`Db::migrate`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Migrated {
    /// The versions that were not complete before.
    pub versions: Vec<i64>,
    /// The database has a version this program does not know: a newer one ran here.
    pub newer: bool,
}

impl Db {
    /// Brings the part's collections to its newest version. Programs of the version before may go on reading and
    /// writing meanwhile; whoever runs this owns the tables.
    pub async fn migrate(&self, part: &Part) -> Result<Migrated> {
        let history = HISTORY.of("kernoid_db_versions");
        let _alone = self.adapter.alone(part.name).await?;
        self.adapter.apply(HISTORY.collections(), &HISTORY.versions[0][0]).await?;

        let mut migrated = Migrated::default();
        let mut collections = Collections::default();
        for (number, steps) in (1i64..).zip(&part.versions) {
            let version = history.at([Value::from(part.name), number.into()]);
            let row = self.get(version.clone()).await?;
            let mut done = match &row {
                Some(row) if row.get::<Option<jiff::Timestamp>>("done_at")?.is_some() => steps.len(),
                Some(row) => usize::try_from(row.get::<i64>("steps")?).unwrap_or(0),
                None => {
                    self.insert(history, Object::new().set("part", part.name).set("version", number)).await?;
                    0
                }
            };
            let complete = done >= steps.len() && row.is_some();
            for (place, step) in steps.iter().enumerate() {
                let before = collections.clone();
                collections.apply(step).map_err(Error::Invalid)?;
                if place < done || complete {
                    continue;
                }
                match step {
                    Step::Fill { of, fill } => self.fill(&collections, of, *fill, part.name, number).await?,
                    Step::Remove(_) | Step::RemoveIndex { .. } | Step::RemoveField { .. } => {
                        self.adapter.apply(&before, step).await?;
                    }
                    Step::Create(collection) => {
                        // Before anything is made: a table that is there already fits, but for its indexes.
                        let bare = Collection { indexes: Vec::new(), ..collection.clone() };
                        self.fits(&bare, true).await?;
                        self.adapter.apply(&collections, step).await?;
                        self.fits(collections.of(collection.name), false).await?;
                    }
                    Step::AddField { .. } | Step::AddIndex { .. } => {
                        self.adapter.apply(&collections, step).await?;
                    }
                }
                done = place + 1;
                self.change(version.clone(), Changes::new().set("steps", done as i64).clear("place")).await?;
            }
            if !complete || row.is_some_and(|row| row.value("done_at").is_ok_and(Value::is_empty)) {
                self.change(version, Changes::new().set("done_at", now())).await?;
                migrated.versions.push(number);
            }
        }
        let newest = self.first(history.all().when(is("part", part.name)).backwards()).await?;
        migrated.newer =
            newest.is_some_and(|row| row.get::<i64>("version").is_ok_and(|newest| newest > part.version()));
        Ok(migrated)
    }

    async fn fits(&self, collection: &Collection, or_missing: bool) -> Result<()> {
        match self.adapter.differences(collection).await? {
            Some(differences) if differences.is_empty() => Ok(()),
            Some(differences) => Err(Error::Schema(format!(
                "{} is there already and is not the one declared: {}",
                collection.name,
                differences.join("; ")
            ))),
            None if or_missing => Ok(()),
            None => Err(Error::Schema(format!("{} was not made", collection.name))),
        }
    }

    async fn fill(&self, collections: &Collections, of: &str, fill: Fill, part: &str, version: i64) -> Result<()> {
        let history = HISTORY.of("kernoid_db_versions");
        let collection = collections.of(of);
        loop {
            let more = crate::transaction!(self, Isolation::Locked, |tx| {
                let here = history.at([Value::from(part), version.into()]);
                let place = tx.lock(here.clone()).await?;
                let place: Option<serde_json::Value> = place.map(|row| row.get("place")).transpose()?.flatten();
                let mut page = collection.all().read(&collection.key).limit(PAGE);
                if let Some(place) = place {
                    page = page.after(read_place(collection, &place)?);
                }
                let rows = tx.find(page).await?;
                let Some(last) = rows.last() else { return Ok(false) };
                let last = last.key()?;
                for row in &rows {
                    let object = collection.at(row.key()?);
                    // It may be gone by now.
                    let Some(whole) = tx.lock(object.clone()).await? else { continue };
                    if let Some(changes) = fill(tx, collections, &whole).await? {
                        tx.change(object, changes).await?;
                    }
                }
                tx.change(here, Changes::new().set("place", write_place(&last))).await?;
                Ok::<_, Error>(rows.len() as u32 == PAGE)
            })?;
            if !more {
                return Ok(());
            }
        }
    }
}

/// A key as JSON.
fn write_place(key: &[Value]) -> serde_json::Value {
    key.iter()
        .map(|value| match value {
            Value::Text(text) => json!(text),
            Value::Int(int) => json!(int),
            Value::Bool(bool) => json!(bool),
            Value::Time(at) => json!(at.as_microsecond()),
            Value::Id(id) => json!(id.to_string()),
            Value::Bytes(bytes) => json!(bytes),
            _ => serde_json::Value::Null,
        })
        .collect()
}

fn read_place(collection: &Collection, place: &serde_json::Value) -> Result<Vec<Value>> {
    let value = |name: &&'static str, value: &serde_json::Value| -> Option<Value> {
        Some(match collection.find_field(name)?.kind {
            Kind::Text => value.as_str()?.into(),
            Kind::Int => value.as_i64()?.into(),
            Kind::Bool => value.as_bool()?.into(),
            Kind::Time => from_micros(value.as_i64()?).into(),
            Kind::Id => Value::Id(value.as_str()?.parse().ok()?),
            Kind::Bytes => {
                let bytes = value.as_array()?.iter().map(|byte| u8::try_from(byte.as_u64()?).ok());
                Value::Bytes(bytes.collect::<Option<_>>()?)
            }
            Kind::Json | Kind::Texts => return None,
        })
    };
    let values = place.as_array().filter(|values| values.len() == collection.key.len());
    values
        .and_then(|values| collection.key.iter().zip(values).map(|(name, json)| value(name, json)).collect())
        .ok_or_else(|| Error::Schema(format!("the place a fill of {} was at is not a key", collection.name)))
}
