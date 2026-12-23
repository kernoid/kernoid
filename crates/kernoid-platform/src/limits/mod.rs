// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits (KPR 0021): what a program counts and bounds – per tenant, account, address or whatever else it names –, right
//! across all its processes, since the counts are rows of its database that are locked while they change.
//!
//! A program declares its **meters** ([`Meter`]) and names **scopes** (`account:<id>`, `address:<ip>`). [`Limits::take`]
//! counts an action in several scopes at once, or refuses it and counts nothing; [`Limits::record`] counts what already
//! happened and, past the bound, **blocks** another meter for a while. Bounds come from the narrowest scope that has one
//! ([`store_bound`]), else from the program's configuration.
//!
//! ```no_run
//! # async fn example(pool: sqlx::PgPool) -> Result<(), kernoid_platform::limits::LimitError> {
//! use kernoid_platform::limits::{self, Count, Fails, LimitError, Limits, Meter};
//!
//! const SENT: Meter = Meter { name: "crm.letters", window: 86_400, fails: Fails::Closed };
//!
//! let db = pool.into();
//! limits::migrate(&db).await?; // as the owner of the tables
//! let limits = Limits::new(db);
//! let ada = Count::new("account:ada", Some(100)).or_bound_of("accounts-of:acme");
//! match limits.take(&SENT, 1, &[ada, Count::new("tenant:acme", Some(5000))]).await {
//!     Ok(_) => { /* send it */ }
//!     Err(LimitError::Refused(refusal)) => println!("again in {:?}", refusal.retry_after),
//!     Err(error) => return Err(error),
//! }
//! # Ok(())
//! # }
//! ```

pub mod calc;
mod tables;

use std::net::IpAddr;

use jiff::{SignedDuration, Timestamp};
pub use kernoid_db;
use kernoid_db::{
    Changes, Db, Isolation, Object, Tx,
    op::{at_most, is, now},
};

use crate::metrics;
use calc::{Bucket, Counted, Rate};
pub use tables::{migrate, part};

/// What an unreachable database means for a meter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fails {
    /// The action is refused: the meter guards against abuse.
    Closed,
    /// The action goes through, and the log says so.
    Open,
}

/// Something counted in windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meter {
    pub name: &'static str,
    /// The window's length in seconds; a day begins at midnight UTC.
    pub window: u32,
    pub fails: Fails,
}

/// A scope an action counts in, and what bounds it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    scope: String,
    /// Where else a bound may be set, narrowest first; the scope's own comes before them.
    bounds: Vec<String>,
    default: Option<u64>,
}

impl Count {
    /// `default` holds where no bound is set; `None` for no limit.
    pub fn new(scope: impl Into<String>, default: Option<u64>) -> Self {
        Self { scope: scope.into(), bounds: Vec::new(), default }
    }

    /// The bound set for `scope` holds if this one has none of its own.
    pub fn or_bound_of(mut self, scope: impl Into<String>) -> Self {
        self.bounds.push(scope.into());
        self
    }
}

/// Why an action was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub meter: &'static str,
    /// The scope that refused.
    pub scope: String,
    /// When it may be tried again; `None` if waiting does not help.
    pub retry_after: Option<SignedDuration>,
    /// The scope is blocked, whatever the count says.
    pub blocked: bool,
}

impl Refusal {
    /// `Retry-After`: whole seconds, at least one.
    pub fn retry_seconds(&self) -> Option<u64> {
        self.retry_after.map(|wait| u64::try_from(wait.as_millis()).unwrap_or(0).div_ceil(1000).max(1))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LimitError {
    #[error("the limit of {} is reached", .0.meter)]
    Refused(Refusal),
    #[error(transparent)]
    Database(#[from] kernoid_db::Error),
}

impl kernoid_db::Retry for LimitError {
    fn is_again(&self) -> bool {
        matches!(self, LimitError::Database(kernoid_db::Error::Again))
    }
}

/// How a scope stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub count: u64,
    /// `None` for no limit.
    pub most: Option<u64>,
    /// When the count starts again.
    pub resets: Timestamp,
}

/// A bound set for a scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub meter: String,
    pub scope: String,
    pub most: Option<u64>,
}

/// A block of a scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub meter: String,
    pub scope: String,
    /// `None` until it is lifted.
    pub until: Option<Timestamp>,
    pub reason: String,
    pub set_at: Timestamp,
}

/// What crossing a bound of [`Limits::record`] does: stops `meter` for the scope, for `first`, doubling up to `most` when
/// it happens again before the scope stayed clean for `most`.
#[derive(Debug, Clone, Copy)]
pub struct Consequence {
    pub meter: &'static str,
    pub first: SignedDuration,
    pub most: SignedDuration,
}

/// The limits of a program, in its database.
#[derive(Debug, Clone)]
pub struct Limits {
    db: Db,
}

impl Limits {
    pub fn new(db: impl Into<Db>) -> Self {
        Self { db: db.into() }
    }

    /// Counts `amount` in every scope of `counts`, or refuses it and counts it nowhere.
    pub async fn take(&self, meter: &Meter, amount: u64, counts: &[Count]) -> Result<(), LimitError> {
        let result = self.take_all(meter, amount, counts).await;
        answered(meter.name, meter.fails, result)
    }

    async fn take_all(&self, meter: &Meter, amount: u64, counts: &[Count]) -> Result<(), LimitError> {
        // Always in the same order, so that two actions never wait for each other's rows.
        let mut ordered: Vec<&Count> = counts.iter().collect();
        ordered.sort_by(|a, b| a.scope.cmp(&b.scope));
        let at = self.db.now().await?;
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            for count in &ordered {
                if let Some(refusal) = blocked(tx, meter.name, &count.scope, at).await? {
                    return Err(LimitError::Refused(refusal));
                }
                let most = bound(tx, meter.name, count).await?;
                let (allowed, before, after) = counted(tx, meter, &count.scope, amount, most, at).await?;
                if !allowed {
                    let ends = after.started + SignedDuration::from_secs(meter.window.into());
                    return Err(LimitError::Refused(Refusal {
                        meter: meter.name,
                        scope: count.scope.clone(),
                        // More than a whole window allows never fits.
                        retry_after: most.is_some_and(|most| amount <= most).then(|| ends.duration_since(at)),
                        blocked: false,
                    }));
                }
                if most.is_some_and(|most| nearly(before) < nearly_of(most) && nearly(after.count) >= nearly_of(most)) {
                    metrics::counter("kernoid_limits_total", &[("meter", meter.name), ("result", "warned")], 1);
                    tracing::warn!(meter = meter.name, scope = %count.scope, "four fifths of a limit are used up");
                }
            }
            Ok(())
        })
    }

    /// Counts what already happened, whatever the bound says; past it, `consequence` sets a block. Whether it did.
    /// `within` is the scope whose administrators see the block.
    pub async fn record(
        &self,
        meter: &Meter,
        amount: u64,
        count: &Count,
        consequence: Consequence,
        within: &str,
    ) -> Result<bool, LimitError> {
        let at = self.db.now().await?;
        let set: Result<bool, LimitError> = kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let most = bound(tx, meter.name, count).await?;
            let (allowed, _, _) = counted(tx, meter, &count.scope, amount, None, at)
                .await
                .map(|(_, before, after)| (most.is_none_or(|most| after.count <= most), before, after))?;
            if allowed || blocked(tx, consequence.meter, &count.scope, at).await?.is_some() {
                return Ok(false);
            }
            strike(tx, &count.scope, within, meter.name, consequence, at).await?;
            // The next block needs as many again.
            tx.remove(tables::counters().at([meter.name, count.scope.as_str()])).await?;
            Ok(true)
        });
        if matches!(set, Ok(true)) {
            metrics::counter("kernoid_limit_blocks_total", &[("meter", meter.name)], 1);
            tracing::warn!(meter = meter.name, blocks = consequence.meter, scope = %count.scope, "a limit was crossed; blocked");
        }
        set
    }

    /// Takes `amount` tokens of the bucket of `scope`, or says when they are there.
    pub async fn take_tokens(
        &self,
        meter: &'static str,
        fails: Fails,
        amount: u32,
        scope: &str,
        rate: Rate,
    ) -> Result<(), LimitError> {
        let result = self.take_from_bucket(meter, amount, scope, rate).await;
        answered(meter, fails, result)
    }

    async fn take_from_bucket(
        &self,
        meter: &'static str,
        amount: u32,
        scope: &str,
        rate: Rate,
    ) -> Result<(), LimitError> {
        let at = self.db.now().await?;
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let one = || tables::buckets().at([meter, scope]);
            loop {
                let held = tx.lock(one()).await?;
                let before = match &held {
                    Some(row) => Some(Bucket { microtokens: row.get("microtokens")?, at: row.get("at")? }),
                    None => None,
                };
                let (taken, after) = calc::take(before, amount, rate, at);
                if let Err(retry_after) = taken {
                    return Err(LimitError::Refused(Refusal {
                        meter,
                        scope: scope.to_owned(),
                        retry_after,
                        blocked: false,
                    }));
                }
                let full_at = calc::full_at(after, rate).unwrap_or(Timestamp::MAX);
                if held.is_some() {
                    let changes = Changes::new()
                        .set("microtokens", after.microtokens)
                        .set("at", after.at)
                        .set("full_at", full_at);
                    tx.change(one(), changes).await?;
                    return Ok(());
                }
                let new = Object::new()
                    .set("meter", meter)
                    .set("scope", scope)
                    .set("microtokens", after.microtokens)
                    .set("at", after.at)
                    .set("full_at", full_at);
                // Another process may have made it meanwhile: then it is there to lock.
                if tx.insert(tables::buckets(), new).await? {
                    return Ok(());
                }
            }
        })
    }

    /// Whether `scope` is blocked for `meter` now.
    pub async fn blocked(&self, meter: &'static str, scope: &str) -> Result<Option<Refusal>, LimitError> {
        let at = self.db.now().await?;
        let row = self.db.get(tables::blocks().at([meter, scope])).await?;
        row.map_or(Ok(None), |row| refusal_of(&row, meter, scope, at))
    }

    /// How `count`'s scope stands with `meter`, without counting anything.
    pub async fn usage(&self, meter: &Meter, count: &Count) -> Result<Usage, LimitError> {
        let at = self.db.now().await?;
        let mut most = None;
        for scope in std::iter::once(&count.scope).chain(&count.bounds) {
            if let Some(row) = self.db.get(tables::bounds().at([meter.name, scope])).await? {
                most = Some(row.get::<Option<i64>>("most")?.map(from_db));
                break;
            }
        }
        let held = match self.db.get(tables::counters().at([meter.name, count.scope.as_str()])).await? {
            Some(row) => Some(Counted { count: from_db(row.get("count")?), started: row.get("started")? }),
            None => None,
        };
        let (_, now) = calc::count(held, 0, None, meter.window, at);
        let resets = now.started + SignedDuration::from_secs(meter.window.into());
        Ok(Usage { count: now.count, most: most.unwrap_or(count.default), resets })
    }

    /// The bounds set within a scope (a tenant's), by meter and scope; at most 1000.
    pub async fn bounds(&self, within: &str) -> Result<Vec<Bound>, LimitError> {
        let rows = self.db.find(tables::bounds().by("within").when(is("within", within)).limit(1000)).await?;
        rows.iter()
            .map(|row| {
                Ok(Bound {
                    meter: row.get("meter")?,
                    scope: row.get("scope")?,
                    most: row.get::<Option<i64>>("most")?.map(from_db),
                })
            })
            .collect()
    }

    /// The blocks within a scope that hold now, by meter and scope: the first `limit` of them – after the meter and scope
    /// given, those of the last block seen. Fewer than `limit`: there are no more.
    pub async fn blocks(
        &self,
        within: &str,
        after: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<Vec<Block>, LimitError> {
        let at = self.db.now().await?;
        let mut after = after.map(|(meter, scope)| (meter.to_owned(), scope.to_owned()));
        let mut found = Vec::new();
        loop {
            // Blocks that ended and are not removed yet do not count: then more is read.
            let missing = limit - found.len() as u32;
            let mut page = tables::blocks().by("within").when(is("within", within)).limit(missing);
            if let Some((meter, scope)) = after.take() {
                page = page.after([meter, scope]);
            }
            let rows = if missing == 0 { Vec::new() } else { self.db.find(page).await? };
            for row in &rows {
                found.extend(block_of(row, at)?);
            }
            match rows.last() {
                Some(last) if rows.len() == missing as usize => after = Some((last.get("meter")?, last.get("scope")?)),
                _ => return Ok(found),
            }
        }
    }

    /// The block of `scope` for `meter`, if one holds now.
    pub async fn block(&self, meter: &str, scope: &str) -> Result<Option<Block>, LimitError> {
        let at = self.db.now().await?;
        let row = self.db.get(tables::blocks().at([meter, scope])).await?;
        row.map_or(Ok(None), |row| block_of(&row, at))
    }

    /// Removes what says nothing any more: counters whose window ended, full buckets, forgotten blocks. Run every
    /// minute – no row outlives its window by more, so callers without a name cannot fill the tables.
    pub async fn clean_up(&self) -> Result<u64, LimitError> {
        let mut removed = self.db.remove_all(tables::counters().by("ended").when(at_most("ends", now()))).await?;
        removed += self.db.remove_all(tables::buckets().by("full").when(at_most("full_at", now()))).await?;
        removed += self.db.remove_all(tables::blocks().by("forgotten").when(at_most("forgotten", now()))).await?;
        Ok(removed)
    }
}

/// Sets the bound of `scope` in the caller's transaction – `None` for no limit –, seen by the administrators of `within`.
pub async fn store_bound(
    tx: impl Into<Tx<'_>>,
    meter: &str,
    scope: &str,
    within: &str,
    most: Option<u64>,
) -> Result<(), LimitError> {
    let most = most.map(|most| i64::try_from(most).unwrap_or(i64::MAX));
    let bound = Object::new().set("meter", meter).set("scope", scope).set("within", within).set("most", most);
    tx.into().put(tables::bounds(), bound).await?;
    Ok(())
}

/// Removes the bound of `scope`: the wider one holds again.
pub async fn remove_bound(tx: impl Into<Tx<'_>>, meter: &str, scope: &str) -> Result<(), LimitError> {
    tx.into().remove(tables::bounds().at([meter, scope])).await?;
    Ok(())
}

/// Blocks `scope` for `meter` until `until`, or until it is lifted, in the caller's transaction.
pub async fn store_block(
    tx: impl Into<Tx<'_>>,
    meter: &str,
    scope: &str,
    within: &str,
    until: Option<Timestamp>,
    reason: &str,
) -> Result<(), LimitError> {
    let block = Object::new()
        .set("meter", meter)
        .set("scope", scope)
        .set("within", within)
        .set("until", until)
        .set("forgotten", until)
        .set("reason", reason)
        .set("strikes", 0i64)
        .set("set_at", now());
    tx.into().put(tables::blocks(), block).await?;
    Ok(())
}

/// Lifts the block of `scope`; what it did before is forgotten.
pub async fn remove_block(tx: impl Into<Tx<'_>>, meter: &str, scope: &str) -> Result<(), LimitError> {
    tx.into().remove(tables::blocks().at([meter, scope])).await?;
    Ok(())
}

/// Removes every bound and block within a scope that is gone itself (a deleted tenant's).
pub async fn remove_within(tx: impl Into<Tx<'_>>, within: &str) -> Result<(), LimitError> {
    let mut tx = tx.into();
    tx.remove_all(tables::bounds().by("within").when(is("within", within))).await?;
    tx.remove_all(tables::blocks().by("within").when(is("within", within))).await?;
    Ok(())
}

/// The scope of a client's address: an IPv4 address, or the /64 network of an IPv6 one – what one customer gets, who could
/// otherwise use a new address each time.
pub fn address_scope(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => format!("address:{address}"),
        IpAddr::V6(address) => {
            let network = std::net::Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX));
            format!("address:{network}/64")
        }
    }
}

/// Lets `role`, which owns nothing, count: run by the owner of the tables, after [`migrate`].
pub async fn grant(owner: &sqlx::PgPool, role: &str) -> Result<(), LimitError> {
    Ok(kernoid_db::postgres::PostgresDb::new(owner.clone()).grant(part(), role).await?)
}

/// Describes the metrics limits record: per meter, never per scope.
pub fn describe_metrics() {
    use metrics::Kind;
    metrics::describe("kernoid_limits_total", Kind::Counter, "Actions counted by a limit, by meter and result.");
    metrics::describe("kernoid_limit_blocks_total", Kind::Counter, "Blocks set because a limit was crossed, by meter.");
}

fn answered(meter: &'static str, fails: Fails, result: Result<(), LimitError>) -> Result<(), LimitError> {
    let (name, result) = match result {
        Ok(()) => ("allowed", Ok(())),
        Err(LimitError::Refused(refusal)) => ("refused", Err(LimitError::Refused(refusal))),
        Err(LimitError::Database(error)) => {
            tracing::warn!(%error, meter, refused = fails == Fails::Closed, "a limit could not be asked");
            let result = match fails {
                Fails::Closed => Err(LimitError::Database(error)),
                Fails::Open => Ok(()),
            };
            ("failed", result)
        }
    };
    metrics::counter("kernoid_limits_total", &[("meter", meter), ("result", name)], 1);
    result
}

/// The bound that holds for `count`: the narrowest one set, else the default.
async fn bound(tx: &mut Tx<'_>, meter: &str, count: &Count) -> Result<Option<u64>, LimitError> {
    for scope in std::iter::once(&count.scope).chain(&count.bounds) {
        if let Some(row) = tx.get(tables::bounds().at([meter, scope.as_str()])).await? {
            return Ok(row.get::<Option<i64>>("most")?.map(from_db));
        }
    }
    Ok(count.default)
}

/// Adds to the counter of `scope` if `most` allows it: whether it did, the count before, and the state after.
async fn counted(
    tx: &mut Tx<'_>,
    meter: &Meter,
    scope: &str,
    amount: u64,
    most: Option<u64>,
    at: Timestamp,
) -> Result<(bool, u64, Counted), LimitError> {
    let one = || tables::counters().at([meter.name, scope]);
    loop {
        let row = tx.lock(one()).await?;
        let held = match &row {
            Some(row) => Some(Counted { count: from_db(row.get("count")?), started: row.get("started")? }),
            None => None,
        };
        let (allowed, after) = calc::count(held, amount, most, meter.window, at);
        let before = after.count - amount.min(after.count);
        if !allowed {
            return Ok((false, before, after));
        }
        let ends = after.started + SignedDuration::from_secs(meter.window.into());
        let count = i64::try_from(after.count).unwrap_or(i64::MAX);
        if row.is_some() {
            let changes = Changes::new().set("count", count).set("started", after.started).set("ends", ends);
            tx.change(one(), changes).await?;
            return Ok((true, before, after));
        }
        let new = Object::new()
            .set("meter", meter.name)
            .set("scope", scope)
            .set("count", count)
            .set("started", after.started)
            .set("ends", ends);
        // Another process may have made it meanwhile: then it is there to lock.
        if tx.insert(tables::counters(), new).await? {
            return Ok((true, before, after));
        }
    }
}

async fn blocked(
    tx: &mut Tx<'_>,
    meter: &'static str,
    scope: &str,
    at: Timestamp,
) -> Result<Option<Refusal>, LimitError> {
    let row = tx.get(tables::blocks().at([meter, scope])).await?;
    row.map_or(Ok(None), |row| refusal_of(&row, meter, scope, at))
}

/// The block of a row, if it holds at `at`.
fn block_of(row: &kernoid_db::Row, at: Timestamp) -> Result<Option<Block>, LimitError> {
    let until: Option<Timestamp> = row.get("until")?;
    if until.is_some_and(|until| until <= at) {
        return Ok(None);
    }
    let (meter, scope, reason) = (row.get("meter")?, row.get("scope")?, row.get("reason")?);
    Ok(Some(Block { meter, scope, until, reason, set_at: row.get("set_at")? }))
}

fn refusal_of(
    row: &kernoid_db::Row,
    meter: &'static str,
    scope: &str,
    at: Timestamp,
) -> Result<Option<Refusal>, LimitError> {
    let until: Option<Timestamp> = row.get("until")?;
    Ok(until.is_none_or(|until| until > at).then(|| Refusal {
        meter,
        scope: scope.to_owned(),
        retry_after: until.map(|until| until.duration_since(at)),
        blocked: true,
    }))
}

/// Sets the block a crossed limit asks for, longer than the last one if that is not forgotten yet.
async fn strike(
    tx: &mut Tx<'_>,
    scope: &str,
    within: &str,
    reason: &str,
    consequence: Consequence,
    at: Timestamp,
) -> Result<(), LimitError> {
    let last = tx.lock(tables::blocks().at([consequence.meter, scope])).await?;
    let strikes: i64 = match last {
        Some(last) => last.get::<i64>("strikes")? + 1,
        None => 1,
    };
    let until = at + calc::cool_down(consequence.first, consequence.most, u32::try_from(strikes).unwrap_or(u32::MAX));
    let block = Object::new()
        .set("meter", consequence.meter)
        .set("scope", scope)
        .set("within", within)
        .set("until", until)
        .set("forgotten", until + consequence.most)
        .set("reason", reason)
        .set("strikes", strikes)
        .set("set_at", at);
    tx.put(tables::blocks(), block).await?;
    Ok(())
}

fn from_db(number: i64) -> u64 {
    number.try_into().unwrap_or(0)
}

/// Fifths, to tell when four of them are used up.
fn nearly(count: u64) -> u128 {
    u128::from(count) * 5
}

fn nearly_of(most: u64) -> u128 {
    u128::from(most) * 4
}
