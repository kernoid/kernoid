// SPDX-License-Identifier: MIT
//! Everything in memory, for tests of a part that should run without a database – and the plain statement of what every
//! operation means: it looks at every object and uses no index, and the property tests hold the other adapters to it.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedMutexGuard, watch};

use crate::model::{Collection, Collections, Order, Step};
use crate::op::{Change, Changes, Cond, Find, One, Op, Operand, blocking};
use crate::signal::Channels;
use crate::value::Value;
use crate::{Adapter, BoxFuture, Capabilities, Db, Error, Isolation, Listen, Reply, Result, Row, Transaction};

/// A primary key, ordered as the databases order it.
#[derive(Debug, Clone, PartialEq)]
struct Key(Vec<Value>);

impl Eq for Key {}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Key) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Key) -> Ordering {
        let fields = self.0.iter().zip(&other.0).map(|(a, b)| a.compare(b).unwrap_or(Ordering::Equal));
        fields.fold(Ordering::Equal, Ordering::then)
    }
}

type Object = Vec<Value>;

#[derive(Debug, Clone)]
struct Table {
    of: Arc<Collection>,
    objects: BTreeMap<Key, Object>,
}

type State = BTreeMap<&'static str, Table>;

#[derive(Debug, Clone, Default)]
pub struct Memory {
    state: Arc<tokio::sync::Mutex<State>>,
    channels: Channels,
}

impl Memory {
    pub fn new() -> Memory {
        Memory::default()
    }
}

impl From<Memory> for Db {
    fn from(memory: Memory) -> Db {
        Db::new(Arc::new(memory))
    }
}

fn place(of: &Collection, name: &str) -> usize {
    of.fields.iter().position(|field| field.name == name).expect("checked by the interface")
}

fn key(of: &Collection, object: &Object) -> Key {
    Key(of.key.iter().map(|name| object[place(of, name)].clone()).collect())
}

fn plain(operand: &Operand) -> &Value {
    match operand {
        Operand::Value(value) => value,
        Operand::Now(_) => unreachable!("the interface counts moments for adapters without a clock"),
    }
}

fn holds(of: &Collection, object: &Object, cond: &Cond) -> bool {
    let field = |name: &str| &object[place(of, name)];
    let compare = |name: &str, operand: &Operand| field(name).compare(plain(operand));
    match cond {
        Cond::Is(name, operand) => field(name) == plain(operand),
        Cond::IsNot(name, operand) => field(name) != plain(operand),
        Cond::Below(name, operand) => compare(name, operand).is_some_and(Ordering::is_lt),
        Cond::AtMost(name, operand) => compare(name, operand).is_some_and(Ordering::is_le),
        Cond::Above(name, operand) => compare(name, operand).is_some_and(Ordering::is_gt),
        Cond::AtLeast(name, operand) => compare(name, operand).is_some_and(Ordering::is_ge),
        Cond::OneOf(name, values) => values.contains(field(name)),
        Cond::Within(name, texts) => match field(name) {
            Value::Texts(own) => own.iter().all(|text| texts.contains(text)),
            _ => false,
        },
        Cond::Holds(name, text) => match field(name) {
            Value::Texts(own) => own.contains(text),
            _ => false,
        },
        Cond::Any(conds) => conds.iter().any(|cond| holds(of, object, cond)),
        Cond::All(conds) => conds.iter().all(|cond| holds(of, object, cond)),
    }
}

/// Compares along an order; `than` may have fewer values.
fn along(of: &Collection, order: &[(&'static str, Order)], object: &Object, than: &[Value]) -> Ordering {
    let fields = order.iter().zip(than).map(|((name, way), value)| {
        let compared = object[place(of, name)].compare(value).unwrap_or(Ordering::Equal);
        if *way == Order::Up { compared } else { compared.reverse() }
    });
    fields.fold(Ordering::Equal, Ordering::then)
}

impl Table {
    /// What `of` – the collection as the asking program knows it – reads of an object.
    fn row(&self, of: &Arc<Collection>, fields: Option<&[&'static str]>, object: &Object) -> Row {
        let value = |name: &str| object[place(&self.of, name)].clone();
        let values = match fields {
            Some(fields) => fields.iter().map(|name| value(name)).collect(),
            None => of.fields.iter().map(|field| value(field.name)).collect(),
        };
        Row::new(of, fields, values)
    }

    fn one(&self, one: &One) -> Option<(Key, &Object)> {
        let key = Key(one.key.clone());
        let object = self.objects.get(&key)?;
        one.conds.iter().all(|cond| holds(&self.of, object, cond)).then_some((key, object))
    }

    /// Whether another object of a unique index has the same values.
    fn taken(&self, own: &Key, object: &Object) -> bool {
        let of = &*self.of;
        of.indexes.iter().filter(|index| index.unique).any(|index| {
            let values = |object: &Object| -> Option<Key> {
                let held = index.only.iter().all(|only| only.holds(&object[place(of, only.field())]));
                let values: Vec<_> = index.by.iter().map(|(name, _)| object[place(of, name)].clone()).collect();
                (held && !values.iter().any(Value::is_empty)).then_some(Key(values))
            };
            let Some(mine) = values(object) else { return false };
            self.objects.iter().any(|(key, other)| key != own && values(other).is_some_and(|other| other == mine))
        })
    }

    fn found(&self, find: &Find, changes: Option<&Changes>) -> Result<Vec<(Key, &Object)>> {
        let of = &*self.of;
        let index = find.found_index()?;
        let order = find.order()?;
        let mut found: Vec<(Key, &Object)> = Vec::new();
        for (key, object) in &self.objects {
            let held =
                index.is_none_or(|index| index.only.iter().all(|only| only.holds(&object[place(of, only.field())])));
            let each = find.each.as_ref().is_none_or(|(fields, tuples)| {
                tuples
                    .iter()
                    .any(|tuple| fields.iter().zip(tuple).all(|(name, value)| object[place(of, name)] == *value))
            });
            let after = find.after.as_ref().is_none_or(|after| along(of, &order, object, after).is_gt());
            if held && each && after && find.conds.iter().all(|cond| holds(of, object, cond)) {
                found.push((key.clone(), object));
            }
        }
        if let Some(changes) = changes {
            let may_meet = !blocking(of, changes)?.is_empty();
            found.retain(|(key, object)| !may_meet || !self.taken(key, &changed(of, object, changes)));
        }
        let values =
            |object: &Object| -> Vec<Value> { order.iter().map(|(name, _)| object[place(of, name)].clone()).collect() };
        found.sort_by(|(_, a), (_, b)| along(of, &order, a, &values(b)));
        found.truncate(find.limit.map_or(usize::MAX, |limit| limit as usize));
        Ok(found)
    }
}

fn changed(of: &Collection, object: &Object, changes: &Changes) -> Object {
    let mut object = object.clone();
    for (name, change) in changes.iter() {
        let field = &mut object[place(of, name)];
        match change {
            Change::Set(operand) => *field = plain(operand).clone(),
            Change::Add(by) => {
                if let Value::Int(int) = field {
                    *int += by;
                }
            }
        }
    }
    object
}

fn table<'a>(state: &'a mut State, of: &Collection) -> Result<&'a mut Table> {
    state.get_mut(of.name).ok_or_else(|| Error::Schema(format!("no collection {}", of.name)))
}

/// Writes an object if it breaks nothing.
fn write(state: &mut State, of: &Collection, object: Object) -> Result<()> {
    let own = key(of, &object);
    if let Some(owner) = &of.owner {
        let names = Key(owner.fields.iter().map(|name| object[place(of, name)].clone()).collect());
        let there = state.get(owner.collection).is_some_and(|table| table.objects.contains_key(&names));
        if !names.0.iter().any(Value::is_empty) && !there {
            return Err(Error::NoOwner);
        }
    }
    let table = table(state, of)?;
    if table.taken(&own, &object) {
        return Err(Error::Taken);
    }
    table.objects.insert(own, object);
    Ok(())
}

/// Removes an object and what belongs to it.
fn remove(state: &mut State, of: &str, own: &Key) {
    if let Some(table) = state.get_mut(of) {
        table.objects.remove(own);
    }
    let mut belong = Vec::new();
    for table in state.values() {
        let Some(owner) = table.of.owner.as_ref().filter(|owner| owner.collection == of) else { continue };
        for (key, object) in &table.objects {
            if owner.fields.iter().zip(&own.0).all(|(name, value)| object[place(&table.of, name)] == *value) {
                belong.push((table.of.name, key.clone()));
            }
        }
    }
    for (of, key) in belong {
        remove(state, of, &key);
    }
}

fn run(state: &mut State, op: &Op) -> Result<Reply> {
    let asked = op.of();
    let table = table(state, asked)?;
    // A program of another version may ask: what counts is the collection as it is.
    let of = &*table.of.clone();
    if let Some(field) = asked.fields.iter().find(|field| of.find_field(field.name).is_none()) {
        return Err(Error::Schema(format!("no field {}", field.name)));
    }
    let whole = |object: &[Operand]| -> Object {
        let given = |name: &str| asked.fields.iter().position(|field| field.name == name);
        of.fields
            .iter()
            .map(|field| match given(field.name) {
                Some(place) => plain(&object[place]).clone(),
                None => field.default.map_or(Value::Empty, |default| default.value()),
            })
            .collect()
    };
    Ok(match op {
        Op::Get { one, .. } => {
            Reply::Row(table.one(one).map(|(_, object)| table.row(asked, one.fields.as_deref(), object)))
        }
        Op::Find(find) => {
            let found = table.found(find, None)?;
            Reply::Rows(found.iter().map(|(_, object)| table.row(asked, find.fields.as_deref(), object)).collect())
        }
        Op::Count { find, size_of } => {
            let found = table.found(find, None)?;
            let bytes =
                size_of.map_or(0, |name| found.iter().map(|(_, object)| object[place(of, name)].size() as u64).sum());
            Reply::Count { objects: found.len() as u64, bytes }
        }
        Op::Sum { find, field } => {
            let found = table.found(find, None)?;
            let numbers = found.iter().map(|(_, object)| match object[place(of, field)] {
                Value::Int(int) => int,
                _ => 0,
            });
            Reply::Sum(numbers.sum())
        }
        Op::Insert { object, .. } => {
            let object = whole(object);
            let own = key(of, &object);
            if table.objects.contains_key(&own) || table.taken(&own, &object) {
                return Ok(Reply::Done(false));
            }
            write(state, of, object)?;
            Reply::Done(true)
        }
        Op::Put { object, conds, .. } => {
            let object = whole(object);
            let there = table.objects.get(&key(of, &object));
            if there.is_some_and(|there| !conds.iter().all(|cond| holds(of, there, cond))) {
                return Ok(Reply::Done(false));
            }
            write(state, of, object)?;
            Reply::Done(true)
        }
        Op::Change { one, changes } => {
            let Some(object) = table.one(one).map(|(_, object)| changed(of, object, changes)) else {
                return Ok(Reply::Row(None));
            };
            let row = table.row(asked, one.fields.as_deref(), &object);
            write(state, of, object)?;
            Reply::Row(Some(row))
        }
        Op::ChangeAll { find, changes } => {
            let objects: Vec<_> =
                table.found(find, None)?.iter().map(|(_, object)| changed(of, object, changes)).collect();
            let many = objects.len() as u64;
            for object in objects {
                write(state, of, object)?;
            }
            Reply::Many(many)
        }
        Op::Remove(one) => {
            let own = table.one(one).map(|(own, _)| own);
            if let Some(own) = &own {
                remove(state, of.name, own);
            }
            Reply::Done(own.is_some())
        }
        Op::RemoveAll(find) => {
            let keys: Vec<_> = table.found(find, None)?.into_iter().map(|(key, _)| key).collect();
            for key in &keys {
                remove(state, of.name, key);
            }
            Reply::Many(keys.len() as u64)
        }
        Op::Take { find, changes } => {
            let object = table.found(find, Some(changes))?.first().map(|(_, object)| changed(of, object, changes));
            let Some(object) = object else { return Ok(Reply::Row(None)) };
            let row = table.row(asked, find.fields.as_deref(), &object);
            write(state, of, object)?;
            Reply::Row(Some(row))
        }
        Op::Wake { .. } => Reply::Done(true),
    })
}

struct Copy {
    state: OwnedMutexGuard<State>,
    copy: State,
}

impl Transaction for Copy {
    fn run<'a>(&'a mut self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(async move { run(&mut self.copy, op) })
    }

    fn commit(mut self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move {
            *self.state = std::mem::take(&mut self.copy);
            Ok(())
        })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

struct Waiting(watch::Receiver<u64>);

impl Listen for Waiting {
    fn wait(&mut self, longest: Duration) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move { Ok(tokio::time::timeout(longest, self.0.changed()).await.is_ok()) })
    }
}

impl Adapter for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { several_writers: false, several_processes: false, wakes: true, transactions: true, clock: false }
    }

    fn run<'a>(&'a self, op: &'a Op) -> BoxFuture<'a, Result<Reply>> {
        Box::pin(async move {
            let mut state = self.state.lock().await;
            let mut copy = state.clone();
            let reply = run(&mut copy, op)?;
            *state = copy;
            Ok(reply)
        })
    }

    fn begin(&self, _: Isolation) -> BoxFuture<'_, Result<Box<dyn Transaction>>> {
        Box::pin(async {
            let state = self.state.clone().lock_owned().await;
            let copy = state.clone();
            Ok(Box::new(Copy { state, copy }) as Box<dyn Transaction>)
        })
    }

    fn listen(&self, channel: &'static str) -> BoxFuture<'_, Result<Box<dyn Listen>>> {
        Box::pin(async move { Ok(Box::new(Waiting(self.channels.subscribe(channel))) as Box<dyn Listen>) })
    }

    fn woken(&self, channels: &[&'static str]) {
        self.channels.wake(channels);
    }

    fn pause(&self, for_: Duration) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(for_))
    }

    fn apply<'a>(&'a self, collections: &'a Collections, step: &'a Step) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let mut state = self.state.lock().await;
            let of = collections.of(step.of());
            if let Step::Remove(name) = step {
                return Ok(state.remove(name).is_some());
            }
            let table = state.entry(of.name).or_insert_with(|| Table { of: of.clone(), objects: BTreeMap::new() });
            match step {
                Step::AddField { field, .. } if table.of.find_field(field.name).is_none() => {
                    let default = field.default.map_or(Value::Empty, |default| default.value());
                    table.objects.values_mut().for_each(|object| object.push(default.clone()));
                    table.of = of.clone();
                }
                Step::RemoveField { field, .. } if table.of.find_field(field).is_some() => {
                    let gone = place(&table.of, field);
                    table.objects.values_mut().for_each(|object| {
                        object.remove(gone);
                    });
                    let mut left = Collection::clone(&table.of);
                    left.fields.remove(gone);
                    table.of = Arc::new(left);
                }
                Step::RemoveIndex { index, .. } => {
                    let mut left = Collection::clone(&table.of);
                    left.indexes.retain(|known| known.name != *index);
                    table.of = Arc::new(left);
                }
                Step::AddIndex { .. } => {
                    let new = Table { of: of.clone(), objects: table.objects.clone() };
                    if new.objects.iter().any(|(key, object)| new.taken(key, object)) {
                        return Err(Error::Taken);
                    }
                    *table = new;
                }
                _ => {}
            }
            Ok(true)
        })
    }

    fn differences<'a>(&'a self, collection: &'a Collection) -> BoxFuture<'a, Result<Option<Vec<String>>>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            let Some(table) = state.get(collection.name) else { return Ok(None) };
            let missing = collection.fields.iter().filter(|field| table.of.find_field(field.name) != Some(field));
            Ok(Some(missing.map(|field| format!("no field {}", field.name)).collect()))
        })
    }
}
