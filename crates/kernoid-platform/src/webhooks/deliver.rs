// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sending what waits: the work of the jobs [`DELIVER`], and of a schedule for what is due later ([`Webhooks::due`]).

use std::{
    fmt::Debug,
    time::{Duration, Instant},
};

use jiff::Timestamp;
use kernoid_crypt::webhook::{Secret, signatures};
use kernoid_db::op::{at_most, from_now, is, now};
use kernoid_db::{Changes, Isolation, Row, Tx};
use kernoid_jobs::{NewJob, backoff::spread};
use uuid::Uuid;

use super::{
    ATTEMPTS, BACKOFF, GIVE_UP_AFTER, HOLD_AFTER, LANES, LEASE, Result, State, WebhookError, Webhooks,
    tables::{deliveries, endpoints},
};
use crate::jobs::worker::BoxFuture;

/// The kind of the jobs that send what is due for an endpoint (`{"endpoint": …}`).
pub const DELIVER: &str = "kernoid.webhooks.deliver";
/// The kind of the jobs that tell somebody an endpoint is no longer sent to (a [`Paused`]).
pub const PAUSED: &str = "kernoid.webhooks.paused";
/// How long one job goes on for an endpoint before it lets others go first.
const TURN: Duration = Duration::from_secs(30);

/// One attempt, ready to send: `POST` with `content-type: application/json` and the three headers of Standard Webhooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub url: String,
    /// `webhook-id`
    pub id: String,
    /// `webhook-timestamp`
    pub timestamp: i64,
    /// `webhook-signature`
    pub signature: String,
    pub body: String,
}

/// What the receiver said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The header `retry-after`, as a time from now.
    pub retry_after: Option<Duration>,
}

/// Sends a request – within [`LEASE`], following no redirect, and only where the program lets requests go. An error is a
/// word for the log, `timeout`: never what the receiver or its network said.
pub trait Sender: Debug + Send + Sync {
    fn send<'a>(&'a self, request: &'a Outgoing) -> BoxFuture<'a, Result<Answer, &'static str>>;
}

/// Why an endpoint is no longer sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// Its receiver took nothing for too long: it is `failing`.
    Failing,
    /// Its receiver answered `410 Gone`: it is `off`.
    Gone,
}

/// The payload of a job [`PAUSED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Paused {
    pub endpoint: Uuid,
    pub why: Why,
}

/// What a job did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Round {
    pub delivered: usize,
    pub failed: usize,
}

/// A delivery taken for an attempt.
struct Taken {
    id: Uuid,
    /// Until when it is this attempt's; whoever took it since has another.
    lease: Timestamp,
    attempt: u32,
    request: Outgoing,
}

impl Webhooks {
    /// The work of a job [`DELIVER`].
    pub async fn deliver_job(&self, payload: &serde_json::Value, sender: &dyn Sender) -> Result<Round> {
        let endpoint = payload.get("endpoint").and_then(|id| id.as_str()).and_then(|id| id.parse().ok());
        let endpoint = endpoint.ok_or_else(|| WebhookError::Invalid("no endpoint in the payload".into()))?;
        self.deliver(endpoint, sender).await
    }

    /// Sends what is due for an endpoint. What is left after a while gets another job.
    pub async fn deliver(&self, endpoint: Uuid, sender: &dyn Sender) -> Result<Round> {
        let started = Instant::now();
        let mut round = Round::default();
        loop {
            let taken = self.take(endpoint).await?;
            if taken.is_empty() {
                return Ok(round);
            }
            let sent = taken.iter().map(|one| async {
                let answer = sender.send(&one.request).await;
                self.ended(endpoint, one, answer).await
            });
            for ended in futures_util::future::join_all(sent).await {
                if ended? { round.delivered += 1 } else { round.failed += 1 }
            }
            if started.elapsed() > TURN {
                self.wake_now(endpoint).await?;
                return Ok(round);
            }
        }
    }

    async fn wake_now(&self, endpoint: Uuid) -> Result<()> {
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| self.wake(tx, endpoint).await)
    }

    /// Adds the jobs of endpoints with something due – after a pause between attempts, or left behind by a process that
    /// died. For a schedule, every minute. Returns how many endpoints there were.
    pub async fn due(&self) -> Result<usize> {
        const PAGE: u32 = 500;
        let due = endpoints().by("due").when(at_most("next_at", now())).read(&["id"]).limit(PAGE);
        let rows = self.db.find(due).await?;
        for row in &rows {
            self.wake_now(row.get("id")?).await?;
        }
        Ok(rows.len())
    }

    /// Takes up to [`LANES`] deliveries that are due – one while the endpoint is on trial – and signs them.
    async fn take(&self, endpoint: Uuid) -> Result<Vec<Taken>> {
        let clock = self.db.now().await?;
        let (held, rows) = kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let Some(held) = tx.lock(endpoints().at([endpoint])).await? else { return Ok((None, Vec::new())) };
            let waits = held.get::<Option<Timestamp>>("resume_at")?.is_some_and(|at| at > clock);
            if State::from_text(&held.get::<String>("state")?) != State::On || waits {
                return Ok((Some(held), Vec::new()));
            }
            let most = if held.get::<i64>("failures")? >= HOLD_AFTER { 1 } else { LANES };
            let mut rows = Vec::new();
            while rows.len() < most {
                let due = deliveries().by("due").when(is("endpoint", endpoint)).when(at_most("next_at", now()));
                let lease = Changes::new().set("next_at", from_now(LEASE)).add("attempts", 1).set("tried_at", now());
                match tx.take(due, lease).await? {
                    Some(row) => rows.push(row),
                    None => break,
                }
            }
            self.plan(tx, &held).await?;
            Ok::<_, WebhookError>((Some(held), rows))
        })?;
        let Some(held) = held.filter(|_| !rows.is_empty()) else { return Ok(Vec::new()) };
        let mut secrets = vec![self.open(endpoint, &held.get::<Vec<u8>>("secret")?)?];
        if held.get::<Option<Timestamp>>("older_until")?.is_some_and(|until| until > clock)
            && let Some(older) = held.get::<Option<Vec<u8>>>("older_secret")?
        {
            secrets.push(self.open(endpoint, &older)?);
        }
        let url: String = held.get("url")?;
        rows.iter().map(|row| signed(row, &url, &secrets, clock)).collect()
    }

    /// Notes how an attempt ended; whether it was taken.
    async fn ended(&self, endpoint: Uuid, taken: &Taken, answer: Result<Answer, &'static str>) -> Result<bool> {
        let clock = self.db.now().await?;
        let success = answer.is_ok_and(|answer| (200..300).contains(&answer.status));
        let gone = answer.is_ok_and(|answer| answer.status == 410);
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let Some(held) = tx.lock(endpoints().at([endpoint])).await? else { return Ok(()) };
            let one = deliveries().at([taken.id]).when(is("state", "waiting")).when(is("next_at", taken.lease));
            let noted = Changes::new();
            let noted = match answer {
                Ok(answer) => noted.set("status", i64::from(answer.status)).clear("error"),
                Err(error) => noted.clear("status").set("error", error),
            };
            let last = gone || taken.attempt >= ATTEMPTS;
            let noted = if success {
                noted.set("state", "delivered").clear("next_at")
            } else if last {
                noted.set("state", "failed").clear("next_at")
            } else {
                noted.set("next_at", from_now(pause(taken, answer.ok().and_then(|answer| answer.retry_after))))
            };
            // Its lease ended and somebody else sent it again: theirs counts.
            let Some(delivery) = tx.change(one, noted).await? else { return Ok(()) };
            if success || last {
                self.next_in_lane(tx, endpoint, &delivery.get::<String>("lane")?).await?;
            }
            let changes = if success {
                Changes::new().set("failures", 0).clear("failing_since").clear("resume_at").set("last_success", now())
            } else {
                let given_up = (last && !gone).then_some(delivery.get::<Timestamp>("created_at")?);
                self.failure(tx, &held, gone, given_up, clock).await?
            };
            if let Some(held) = tx.change(endpoints().at([endpoint]), changes).await? {
                self.plan(tx, &held).await?;
            }
            Ok::<_, WebhookError>(())
        })?;
        let end = if success { "delivered" } else { "failed" };
        crate::metrics::counter("kernoid_webhooks_attempts_total", &[("end", end)], 1);
        Ok(success)
    }

    /// What a failure changes about its endpoint; `given_up`: a delivery had its last attempt, made then.
    async fn failure(
        &self,
        tx: &mut Tx<'_>,
        held: &Row,
        gone: bool,
        given_up: Option<Timestamp>,
        clock: Timestamp,
    ) -> Result<Changes> {
        let endpoint: Uuid = held.get("id")?;
        let since = held.get::<Option<Timestamp>>("failing_since")?;
        let changes = Changes::new().set("failing_since", since.unwrap_or(clock));
        let on = State::from_text(&held.get::<String>("state")?) == State::On;
        let nothing_since = |at: Timestamp| {
            Ok::<_, WebhookError>(held.get::<Option<Timestamp>>("last_success")?.is_none_or(|last| last < at))
        };
        let long = since.is_some_and(|since| clock.duration_since(since).unsigned_abs() >= GIVE_UP_AFTER);
        let why = if gone {
            Some(Why::Gone)
        } else if long || given_up.map(nothing_since).transpose()?.unwrap_or(false) {
            Some(Why::Failing)
        } else {
            None
        };
        if let (Some(why), true) = (why, on) {
            let payload =
                serde_json::to_value(Paused { endpoint, why }).map_err(|e| WebhookError::Invalid(e.to_string()))?;
            self.queue.add(tx, NewJob::new(PAUSED, payload)).await?;
            let state = if why == Why::Gone { State::Off } else { State::Failing };
            return Ok(changes.set("state", state.as_str()));
        }
        // Of requests sent side by side only the first failure counts while the endpoint waits.
        if held.get::<Option<Timestamp>>("resume_at")?.is_some_and(|at| at > clock) {
            return Ok(changes);
        }
        let failures = held.get::<i64>("failures")? + 1;
        let changes = changes.set("failures", failures);
        if failures < HOLD_AFTER {
            return Ok(changes);
        }
        let again = u32::try_from(failures - HOLD_AFTER + 1).unwrap_or(u32::MAX);
        Ok(changes.set("resume_at", from_now(BACKOFF.delay(again, spread(endpoint.as_bytes())))))
    }
}

fn signed(row: &Row, url: &str, secrets: &[Secret], clock: Timestamp) -> Result<Taken> {
    let (id, body): (String, String) = (row.get("message")?, row.get("body")?);
    let timestamp = clock.as_second();
    let signature = signatures(secrets, &id, timestamp, body.as_bytes());
    let lease = row.get::<Option<Timestamp>>("next_at")?.unwrap_or(clock);
    let attempt = u32::try_from(row.get::<i64>("attempts")?).unwrap_or(u32::MAX);
    let request = Outgoing { url: url.to_owned(), id, timestamp, signature, body };
    Ok(Taken { id: row.get("id")?, lease, attempt, request })
}

/// How long until the next attempt: the backoff, or what the receiver asked for if that is longer, up to the longest pause.
fn pause(taken: &Taken, asked: Option<Duration>) -> Duration {
    let seed = [taken.id.as_bytes().as_slice(), &taken.attempt.to_be_bytes()].concat();
    let own = BACKOFF.delay(taken.attempt, spread(&seed));
    asked.map_or(own, |asked| own.max(asked.min(BACKOFF.max)))
}
