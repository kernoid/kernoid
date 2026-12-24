// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits on what an anonymous caller can guess or set off (KPR 0003, 11): failures per login name and per client
//! address, requests per client address, in windows of 15 minutes.
//!
//! An attempt is **booked before it is checked**, in one statement: however many come at once, no more are checked than
//! the limit leaves. What it became – a failure, a success, neither – is settled after. While attempts are under way
//! and could still use the limit up, a further one waits for them instead of being refused, so that a mail program that
//! opens many connections with the right password at once gets all of them.
//!
//! Whoever hangs up before the answer has made an attempt: one that is dropped unsettled counts as failed.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use sqlx::PgPool;
use uuid::Uuid;

use crate::{Identity, IdentityError, Result};

/// Failed attempts counted in one window.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Failed attempts per login name in a window before further attempts are refused.
pub const FAILURES_PER_NAME: i32 = 5;
/// Failed attempts per client address in a window before further attempts are refused.
pub const FAILURES_PER_ADDRESS: i32 = 50;
/// How long an attempt waits for others under way before it is refused.
const PATIENCE: Duration = Duration::from_secs(10);
/// An attempt that was never settled – its process ended – no longer counts after this.
const ABANDONED_SECONDS: f64 = 30.0;

/// The counting key of a login name: as typed, trimmed and lower case, cut to a sane length.
pub(crate) fn name_key(login: &str) -> String {
    let name: String = login.trim().to_lowercase().chars().take(320).collect();
    format!("name:{name}")
}

/// The counting key of a client: its IPv4 address, or the /64 network of its IPv6 one (KPR 0021).
pub(crate) fn address_key(address: IpAddr) -> String {
    kernoid_platform::limits::address_scope(address)
}

/// An attempt that is booked and not settled yet. Dropped – its client went away –, it is settled as failed.
#[derive(Debug)]
#[must_use = "an attempt is settled as failed, passed or neither"]
pub struct Attempt {
    pool: PgPool,
    instance: Uuid,
    keys: Vec<String>,
}

impl Attempt {
    /// Books it under `key` unless that is used up; whether it was. The row's lock makes attempts that come at once take
    /// their turns.
    async fn book_once(mut self, key: String, limit: i32) -> (Self, sqlx::Result<bool>) {
        let booked = sqlx::query!(
            "INSERT INTO login_failures AS f (instance_id, key, failures, pending, window_start, booked_at)
             VALUES ($1, $2, 0, 1, now(), now())
             ON CONFLICT (instance_id, key) DO UPDATE SET
                 failures = CASE WHEN f.window_start <= now() - make_interval(secs => $4) THEN 0 ELSE f.failures END,
                 window_start = CASE WHEN f.window_start <= now() - make_interval(secs => $4)
                                     THEN now() ELSE f.window_start END,
                 pending = CASE WHEN f.booked_at <= now() - make_interval(secs => $5) THEN 0 ELSE f.pending END + 1,
                 booked_at = now()
             WHERE CASE WHEN f.window_start <= now() - make_interval(secs => $4) THEN 0 ELSE f.failures END
                 + CASE WHEN f.booked_at <= now() - make_interval(secs => $5) THEN 0 ELSE f.pending END < $3",
            self.instance,
            key,
            limit,
            FAILURE_WINDOW.as_secs_f64(),
            ABANDONED_SECONDS,
        )
        .execute(&self.pool)
        .await
        .map(|done| done.rows_affected() == 1);
        if matches!(booked, Ok(true)) {
            self.keys.push(key);
        }
        (self, booked)
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let keys = std::mem::take(&mut self.keys);
        // Without a runtime the process ends: the attempt is forgotten in a while.
        if !keys.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let (pool, instance) = (self.pool.clone(), self.instance);
            runtime.spawn(async move {
                if let Err(error) = record(&pool, instance, &keys, Outcome::Failed).await {
                    tracing::warn!(%error, "counting an attempt whose client went away");
                }
            });
        }
    }
}

/// What became of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Wrong: counts for every key.
    Failed,
    /// Right: the count of the first key starts anew.
    Passed,
    /// Neither, for example because the database could not be asked.
    Undecided,
}

impl Outcome {
    /// Of a check whose refusals of what was entered are `wrong`.
    pub fn of<T>(result: &Result<T>, wrong: impl Fn(&IdentityError) -> bool) -> Self {
        match result {
            Ok(_) => Self::Passed,
            Err(error) if wrong(error.cause()) => Self::Failed,
            Err(_) => Self::Undecided,
        }
    }
}

/// Records what became of an attempt under `keys`.
async fn record(pool: &PgPool, instance: Uuid, keys: &[String], outcome: Outcome) -> sqlx::Result<()> {
    let Some(first) = keys.first() else { return Ok(()) };
    sqlx::query!(
        "UPDATE login_failures SET
             pending = greatest(pending - 1, 0),
             failures = CASE WHEN $3 THEN failures + 1 WHEN $4 AND key = $5 THEN 0 ELSE failures END
         WHERE instance_id = $1 AND key = ANY($2)",
        instance,
        keys,
        outcome == Outcome::Failed,
        outcome == Outcome::Passed,
        first,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Runs `step` to its end, even if whoever waits for it goes away.
async fn to_the_end<T: Send + 'static>(step: impl Future<Output = T> + Send + 'static) -> T {
    match tokio::spawn(step).await {
        Ok(done) => done,
        Err(error) => match error.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // The runtime ends, and whoever waits here with it.
            Err(_) => std::future::pending().await,
        },
    }
}

impl Identity {
    /// Books an attempt under `keys`, each with its limit of failures, the most specific first; refuses with
    /// [`IdentityError::TooManyAttempts`] once one of them is used up.
    pub async fn begin_attempt(&self, instance: Uuid, keys: &[(String, i32)]) -> Result<Attempt> {
        let mut attempt = Attempt { pool: self.pool().clone(), instance, keys: Vec::with_capacity(keys.len()) };
        for (key, limit) in keys {
            let booked;
            (attempt, booked) = self.book(attempt, key, *limit).await;
            if let Err(error) = booked {
                self.settle(attempt, Outcome::Undecided).await?;
                return Err(error);
            }
        }
        Ok(attempt)
    }

    /// Books `attempt` under one more key.
    async fn book(&self, mut attempt: Attempt, key: &str, limit: i32) -> (Attempt, Result<()>) {
        let begun = Instant::now();
        let mut pause = Duration::from_millis(50);
        loop {
            let booked;
            (attempt, booked) = to_the_end(attempt.book_once(key.to_owned(), limit)).await;
            match booked {
                Ok(true) => return (attempt, Ok(())),
                Ok(false) => {}
                Err(error) => return (attempt, Err(error.into())),
            }
            if let Err(error) = self.refuse_if_throttled(attempt.instance, key, limit).await {
                return (attempt, Err(error));
            }
            // Not used up: others are being checked.
            if begun.elapsed() >= PATIENCE {
                let retry_after = Duration::from_secs(ABANDONED_SECONDS as u64);
                return (attempt, Err(IdentityError::TooManyAttempts { retry_after }));
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(500));
        }
    }

    /// Settles what [`begin_attempt`](Self::begin_attempt) booked.
    pub async fn settle(&self, mut attempt: Attempt, outcome: Outcome) -> Result<()> {
        let (pool, instance, keys) = (attempt.pool.clone(), attempt.instance, std::mem::take(&mut attempt.keys));
        Ok(to_the_end(async move { record(&pool, instance, &keys, outcome).await }).await?)
    }

    /// Runs `check` as an attempt under `keys`; its refusals that are `wrong` count as failures.
    pub(crate) async fn attempt<T>(
        &self,
        instance: Uuid,
        keys: &[(String, i32)],
        wrong: impl Fn(&IdentityError) -> bool,
        check: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let attempt = self.begin_attempt(instance, keys).await?;
        let result = check.await;
        self.settle(attempt, Outcome::of(&result, wrong)).await?;
        result
    }

    /// Counts a request that is limited whatever its answer – what it sets off is the cost: refuses with
    /// [`IdentityError::TooManyAttempts`] after `limit` of them in the window.
    pub async fn count_request(&self, instance: Uuid, key: &str, limit: i32) -> Result<()> {
        let window = FAILURE_WINDOW.as_secs_f64();
        let counted = sqlx::query!(
            "INSERT INTO login_failures AS f (instance_id, key, failures, window_start) VALUES ($1, $2, 1, now())
             ON CONFLICT (instance_id, key) DO UPDATE SET
                 failures = CASE WHEN f.window_start <= now() - make_interval(secs => $4) THEN 1 ELSE f.failures + 1 END,
                 window_start = CASE WHEN f.window_start <= now() - make_interval(secs => $4)
                                     THEN now() ELSE f.window_start END
             WHERE f.window_start <= now() - make_interval(secs => $4) OR f.failures < $3",
            instance,
            key,
            limit,
            window,
        )
        .execute(self.pool())
        .await?
        .rows_affected();
        if counted == 1 {
            return Ok(());
        }
        self.refuse_if_throttled(instance, key, limit).await?;
        // The window ended in this moment.
        Err(IdentityError::TooManyAttempts { retry_after: Duration::from_secs(1) })
    }

    /// Refuses with [`IdentityError::TooManyAttempts`] while `key` has failed `limit` times in the window.
    async fn refuse_if_throttled(&self, instance: Uuid, key: &str, limit: i32) -> Result<()> {
        let window = FAILURE_WINDOW.as_secs_f64();
        let row = sqlx::query!(
            r#"SELECT failures, extract(epoch FROM window_start + make_interval(secs => $3) - now())::float8 AS "left!"
               FROM login_failures
               WHERE instance_id = $1 AND key = $2 AND window_start > now() - make_interval(secs => $3)"#,
            instance,
            key,
            window,
        )
        .fetch_optional(self.pool())
        .await?;
        match row {
            Some(row) if row.failures >= limit => Err(IdentityError::TooManyAttempts {
                retry_after: Duration::from_secs(row.left.ceil().max(1.0) as u64),
            }),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert_eq!(name_key("  Alice@Firma.DE "), "name:alice@firma.de");
        assert_eq!(name_key(&"x".repeat(1000)).len(), 5 + 320);
        assert_eq!(address_key("192.0.2.7".parse().unwrap()), "address:192.0.2.7");
        // An IPv6 client counts as its network, an IPv4 one written as IPv6 as itself.
        assert_eq!(address_key("2001:db8::1".parse().unwrap()), address_key("2001:db8::ffff:1".parse().unwrap()));
        assert_ne!(address_key("2001:db8::1".parse().unwrap()), address_key("2001:db8:0:1::1".parse().unwrap()));
        assert_eq!(address_key("::ffff:192.0.2.7".parse().unwrap()), "address:192.0.2.7");
    }
}
