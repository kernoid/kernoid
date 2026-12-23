// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks (KPR 0024, 3): telling services outside that something happened – signed, in order, tried again, and with a
//! log of what became of it. In PostgreSQL or SQLite, through kernoid-db.
//!
//! The program says what an event is. It owns the **endpoints** (their settings are its data: [`Webhooks::put`] takes
//! them in the transaction that decides them), seals their secrets ([`Sealer`]), hands over [`Message`]s in the
//! transaction of its events ([`Webhooks::enqueue`]) and sends the requests ([`Sender`]) – so that its rules for
//! requests to the outside hold. This module keeps the rest:
//!
//! - **Order.** Deliveries of an endpoint in the same *lane* – an aggregate – go one after the other: the first of a lane is
//!   `waiting`, the others are `queued` behind it.
//! - **Sending.** One job of the queue per endpoint ([`DELIVER`]), up to [`LANES`] requests at a time. What is being sent is
//!   put off for [`LEASE`] first, so whatever a process that died was sending is sent again.
//! - **Failures.** The backoff of KPR 0024, 3 per delivery; after [`HOLD_AFTER`] failures in a row the endpoint as a whole
//!   waits, too; and an endpoint that takes nothing any more is paused, which adds a job [`PAUSED`] for the program to
//!   tell somebody.

mod deliver;
mod tables;

use std::{fmt::Debug, sync::Arc, time::Duration};

use jiff::Timestamp;
use kernoid_crypt::webhook::Secret;
use kernoid_db::op::{below, from_now, is, now, one_of, present};
use kernoid_db::{Changes, Db, Isolation, Object, Row, Tx, Value};
use kernoid_jobs::{Backoff, NewJob};
use uuid::Uuid;

use crate::jobs::{Queue, QueueError};

pub use deliver::{Answer, DELIVER, Outgoing, PAUSED, Paused, Round, Sender, Why};
use tables::{deliveries, endpoints};
pub use tables::{migrate, part};

/// The longest URL of an endpoint.
pub const MAX_URL: usize = 2000;
/// The longest body of a message.
pub const MAX_BODY: usize = 4096;
/// Endpoints of one owner.
pub const MAX_ENDPOINTS: usize = 20;
/// Lanes of one endpoint sent at a time.
pub const LANES: usize = 8;
/// How often a delivery is tried.
pub const ATTEMPTS: u32 = 10;
/// Failures in a row after which the whole endpoint waits.
pub const HOLD_AFTER: i64 = 5;
/// How long a receiver may take nothing before its endpoint is paused.
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(3 * 24 * 60 * 60);
/// How long deliveries are kept, sent or not.
pub const KEPT: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// How long a delivery being sent is nobody else's: longer than any [`Sender`] may take.
pub const LEASE: Duration = Duration::from_secs(60);
/// The longest a former secret goes on signing beside the new one.
pub const MAX_OVERLAP: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The pauses between attempts: 30 s, 2 min, 8 min … 12 h, up to a fifth less.
pub const BACKOFF: Backoff =
    Backoff { base: Duration::from_secs(30), factor: 4.0, max: Duration::from_secs(12 * 60 * 60), jitter: 0.2 };

#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("{0}")]
    Invalid(String),
    #[error("no such {0}")]
    NotFound(&'static str),
    /// The secret could not be sealed or opened.
    #[error("the webhook's secret: {0}")]
    Seal(String),
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    Database(#[from] kernoid_db::Error),
}

pub type Result<T, E = WebhookError> = std::result::Result<T, E>;

impl kernoid_db::Retry for WebhookError {
    fn is_again(&self) -> bool {
        match self {
            Self::Database(error) => matches!(error, kernoid_db::Error::Again),
            Self::Queue(error) => error.is_again(),
            _ => false,
        }
    }
}

/// Seals the secrets of endpoints under a key of the program's: they are signed with, so a hash is not enough.
pub trait Sealer: Debug + Send + Sync {
    fn seal(&self, endpoint: Uuid, secret: &[u8]) -> Result<Vec<u8>, String>;
    fn open(&self, endpoint: Uuid, sealed: &[u8]) -> Result<Vec<u8>, String>;
}

/// What an endpoint is set to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub id: Uuid,
    /// Whose it is: the owner messages are sent for.
    pub owner: Uuid,
    pub name: String,
    pub url: String,
    /// The types it wants; `*` for all.
    pub events: Vec<String>,
}

/// Whether an endpoint is sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    On,
    /// Nothing is collected or sent.
    Off,
    /// Paused, since the receiver takes nothing: messages are collected, not sent.
    Failing,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Failing => "failing",
        }
    }

    fn from_text(text: &str) -> Self {
        match text {
            "on" => Self::On,
            "failing" => Self::Failing,
            _ => Self::Off,
        }
    }
}

/// An endpoint as its owner sees it – never its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub id: Uuid,
    pub owner: Uuid,
    pub name: String,
    pub url: String,
    pub events: Vec<String>,
    pub state: State,
    pub created_at: Timestamp,
    pub last_success: Option<Timestamp>,
    /// Since when everything failed.
    pub failing_since: Option<Timestamp>,
    /// Until when the former secret signs, too.
    pub older_secret_until: Option<Timestamp>,
}

impl Endpoint {
    fn of(row: &Row) -> Result<Self, kernoid_db::Error> {
        Ok(Self {
            id: row.get("id")?,
            owner: row.get("owner")?,
            name: row.get("name")?,
            url: row.get("url")?,
            events: row.get("events")?,
            state: State::from_text(&row.get::<String>("state")?),
            created_at: row.get("created_at")?,
            last_success: row.get("last_success")?,
            failing_since: row.get("failing_since")?,
            older_secret_until: row.get("older_until")?,
        })
    }

    fn wants(&self, event: &str) -> bool {
        self.events.iter().any(|wanted| wanted == "*" || wanted == event)
    }
}

/// Something that happened, as it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The same whenever the message is sent: `webhook-id`. No full stop in it.
    pub id: String,
    /// The public type.
    pub event: String,
    /// Messages of one lane go out in the order of their sequence.
    pub lane: String,
    pub sequence: i64,
    pub body: String,
    /// When it happened: endpoints made later do not hear of it.
    pub at: Timestamp,
}

impl Message {
    fn check(&self) -> Result<()> {
        let id = !self.id.is_empty() && self.id.len() <= 200;
        if !id || !self.id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')) {
            return Err(WebhookError::Invalid("a message's id has 1 to 200 letters, digits, - and _".into()));
        }
        if self.body.len() > MAX_BODY {
            return Err(WebhookError::Invalid(format!("a message's body has at most {MAX_BODY} bytes")));
        }
        Ok(())
    }
}

/// What became of a delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    Waiting,
    Delivered,
    Failed,
}

impl DeliveryState {
    pub const ALL: [Self; 3] = [Self::Waiting, Self::Delivered, Self::Failed];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == text)
    }

    /// The states in the table.
    fn kept(self) -> &'static [&'static str] {
        match self {
            Self::Waiting => &["waiting", "queued"],
            Self::Delivered => &["delivered"],
            Self::Failed => &["failed"],
        }
    }
}

/// A delivery as the log shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub id: Uuid,
    /// The message's id: `webhook-id`.
    pub message: String,
    pub event: String,
    pub state: DeliveryState,
    pub attempts: u32,
    pub created_at: Timestamp,
    /// The last attempt, and what came of it.
    pub tried_at: Option<Timestamp>,
    pub status: Option<u16>,
    pub error: Option<String>,
    /// The next attempt; none while others of its lane go first, or when it ended.
    pub next_at: Option<Timestamp>,
    pub body: String,
}

impl Delivery {
    fn of(row: &Row) -> Result<Self, kernoid_db::Error> {
        let state: String = row.get("state")?;
        let state = DeliveryState::ALL.into_iter().find(|one| one.kept().contains(&state.as_str()));
        Ok(Self {
            id: row.get("id")?,
            message: row.get("message")?,
            event: row.get("event")?,
            state: state.unwrap_or(DeliveryState::Failed),
            attempts: u32::try_from(row.get::<i64>("attempts")?).unwrap_or(0),
            created_at: row.get("created_at")?,
            tried_at: row.get("tried_at")?,
            status: row.get::<Option<i64>>("status")?.and_then(|status| u16::try_from(status).ok()),
            error: row.get("error")?,
            next_at: row.get("next_at")?,
            body: row.get("body")?,
        })
    }
}

/// The webhooks in a program's database. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Webhooks {
    db: Db,
    queue: Queue,
    sealer: Arc<dyn Sealer>,
}

/// A secret as it is stored ([`Webhooks::sealed_secrets`]).
#[derive(Debug, Clone)]
pub struct SealedSecret {
    pub endpoint: Uuid,
    /// The one before the endpoint's own, which still signs for a while.
    pub older: bool,
    pub sealed: Vec<u8>,
}

impl Webhooks {
    pub fn new(db: impl Into<Db>, sealer: Arc<dyn Sealer>) -> Self {
        let db = db.into();
        Self { queue: Queue::new(db.clone()), db, sealer }
    }

    /// Makes an endpoint, on or off, in the caller's transaction, with its first secret.
    pub async fn add<'a>(
        &self,
        transaction: impl Into<Tx<'a>>,
        settings: &Settings,
        on: bool,
        secret: &Secret,
    ) -> Result<()> {
        let sealed = self.seal(settings.id, secret)?;
        let mut tx = self.db.lend(transaction)?;
        let object = Object::new()
            .set("id", settings.id)
            .set("owner", settings.owner)
            .set("name", &settings.name)
            .set("url", &settings.url)
            .set("events", settings.events.clone())
            .set("state", if on { "on" } else { "off" })
            .set("secret", sealed)
            .set("created_at", now());
        if tx.insert(endpoints(), object).await? { Ok(()) } else { Err(WebhookError::Invalid("it exists".into())) }
    }

    /// Changes an endpoint in the caller's transaction. `on`: `Some(true)` also takes a paused one up again; `None` leaves
    /// the state as it is.
    pub async fn change<'a>(
        &self,
        transaction: impl Into<Tx<'a>>,
        settings: &Settings,
        on: Option<bool>,
    ) -> Result<()> {
        let mut tx = self.db.lend(transaction)?;
        let changes =
            Changes::new().set("name", &settings.name).set("url", &settings.url).set("events", settings.events.clone());
        let changes = match on {
            Some(true) => changes
                .set("state", "on")
                .set("failures", 0)
                .clear("failing_since")
                .clear("resume_at")
                // Something may wait: the next look finds out.
                .set("next_at", now()),
            Some(false) => changes.set("state", "off"),
            None => changes,
        };
        let one = endpoints().at([settings.id]).when(is("owner", settings.owner));
        let held = tx.lock(one.clone()).await?.ok_or(WebhookError::NotFound("webhook"))?;
        tx.change(one, changes).await?;
        if on == Some(true) {
            if State::from_text(&held.get::<String>("state")?) != State::On {
                // Whoever switches it on expects something now, not after the pause of the last attempt.
                let waiting = deliveries().by("due").when(is("endpoint", settings.id)).when(present("next_at"));
                tx.change_all(waiting, Changes::new().set("next_at", now())).await?;
            }
            self.wake(&mut tx, settings.id).await?;
        }
        Ok(())
    }

    /// Replaces the secret; the one before signs beside it for `overlap`, any older one no longer.
    pub async fn replace_secret<'a>(
        &self,
        transaction: impl Into<Tx<'a>>,
        endpoint: Uuid,
        secret: &Secret,
        overlap: Duration,
    ) -> Result<()> {
        if overlap > MAX_OVERLAP {
            return Err(WebhookError::Invalid("the former secret goes on for at most 30 days".into()));
        }
        let sealed = self.seal(endpoint, secret)?;
        let mut tx = self.db.lend(transaction)?;
        let one = endpoints().at([endpoint]);
        let row = tx.lock(one.clone()).await?.ok_or(WebhookError::NotFound("webhook"))?;
        let changes = Changes::new().set("secret", sealed);
        let changes = if overlap.is_zero() {
            changes.clear("older_secret").clear("older_until")
        } else {
            changes.set("older_secret", row.get::<Vec<u8>>("secret")?).set("older_until", from_now(overlap))
        };
        tx.change(one, changes).await?;
        Ok(())
    }

    /// Removes an endpoint with its deliveries.
    pub async fn remove<'a>(&self, transaction: impl Into<Tx<'a>>, endpoint: Uuid) -> Result<()> {
        let mut tx = self.db.lend(transaction)?;
        if tx.remove(endpoints().at([endpoint])).await? { Ok(()) } else { Err(WebhookError::NotFound("webhook")) }
    }

    /// Removes every endpoint of an owner that is gone itself, with what waits for them.
    pub async fn remove_all<'a>(&self, transaction: impl Into<Tx<'a>>, owner: Uuid) -> Result<u64> {
        let mut tx = self.db.lend(transaction)?;
        Ok(tx.remove_all(endpoints().by("owner").when(is("owner", owner))).await?)
    }

    pub async fn endpoint(&self, endpoint: Uuid) -> Result<Option<Endpoint>> {
        Ok(self.db.get(endpoints().at([endpoint])).await?.as_ref().map(Endpoint::of).transpose()?)
    }

    /// An owner's endpoints, oldest first.
    pub async fn endpoints(&self, owner: Uuid) -> Result<Vec<Endpoint>> {
        let rows = self.db.find(endpoints().by("owner").when(is("owner", owner))).await?;
        Ok(rows.iter().map(Endpoint::of).collect::<Result<_, _>>()?)
    }

    /// Queues a message for every endpoint of `owners` that wants it, in the caller's transaction. Returns for how many.
    /// Messages of a lane are handed over in the order of their sequence, by one transaction after the other.
    pub async fn enqueue<'a>(
        &self,
        transaction: impl Into<Tx<'a>>,
        owners: &[Uuid],
        message: &Message,
    ) -> Result<usize> {
        message.check()?;
        let mut tx = self.db.lend(transaction)?;
        let mut queued = 0;
        for owner in owners {
            for row in tx.find(endpoints().by("owner").when(is("owner", *owner))).await? {
                let endpoint = Endpoint::of(&row)?;
                if endpoint.state != State::Off && endpoint.created_at < message.at && endpoint.wants(&message.event) {
                    queued += usize::from(self.put(&mut tx, endpoint.id, message).await?);
                }
            }
        }
        Ok(queued)
    }

    /// Queues a message for one endpoint whatever it wants – a test.
    pub async fn enqueue_for<'a>(
        &self,
        transaction: impl Into<Tx<'a>>,
        endpoint: Uuid,
        message: &Message,
    ) -> Result<Uuid> {
        message.check()?;
        let mut tx = self.db.lend(transaction)?;
        self.put(&mut tx, endpoint, message).await?;
        let made = endpoint_message(&mut tx, endpoint, &message.id).await?;
        made.ok_or(WebhookError::NotFound("webhook"))
    }

    /// Adds a delivery; false when the endpoint is gone or has it already.
    async fn put(&self, tx: &mut Tx<'_>, endpoint: Uuid, message: &Message) -> Result<bool> {
        // The endpoint's lock orders this with a delivery of the lane that ends at the same moment.
        let Some(held) = tx.lock(endpoints().at([endpoint])).await? else { return Ok(false) };
        let ahead = tx.first(lane(endpoint, &message.lane).read(&["id"])).await?.is_some();
        let object = Object::new()
            .set("id", Uuid::now_v7())
            .set("endpoint", endpoint)
            .set("message", &message.id)
            .set("event", &message.event)
            .set("lane", &message.lane)
            .set("sequence", message.sequence)
            .set("body", &message.body)
            .set("state", if ahead { "queued" } else { "waiting" })
            .set("created_at", now());
        let object = if ahead { object } else { object.set("next_at", now()) };
        if !tx.insert(deliveries(), object).await? {
            return Ok(false);
        }
        if !ahead && State::from_text(&held.get::<String>("state")?) == State::On {
            self.look_again(tx, endpoint, held.get("resume_at")?).await?;
        }
        Ok(true)
    }

    /// Something of the endpoint is due now, or – while it waits as a whole – at `resume_at`.
    async fn look_again(&self, tx: &mut Tx<'_>, endpoint: Uuid, resume_at: Option<Timestamp>) -> Result<()> {
        let one = endpoints().at([endpoint]);
        match resume_at {
            Some(at) => tx.change(one, Changes::new().set("next_at", at)).await?,
            None => tx.change(one, Changes::new().set("next_at", now())).await?,
        };
        if resume_at.is_none() {
            self.wake(tx, endpoint).await?;
        }
        Ok(())
    }

    /// The job that sends what is due for an endpoint; one waits at most.
    async fn wake(&self, tx: &mut Tx<'_>, endpoint: Uuid) -> Result<()> {
        let payload = serde_json::json!({ "endpoint": endpoint });
        let job = NewJob::new(DELIVER, payload).max_attempts(3).dedupe(format!("webhook:{endpoint}"));
        self.queue.add(tx, job).await?;
        Ok(())
    }

    /// The deliveries of an endpoint, newest first: at most `limit`, made before `before`.
    pub async fn deliveries(
        &self,
        endpoint: Uuid,
        state: Option<DeliveryState>,
        before: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<Delivery>> {
        let mut find = deliveries().by("log").when(is("endpoint", endpoint)).backwards().limit(limit);
        if let Some(state) = state {
            find = find.when(one_of("state", state.kept().iter().copied()));
        }
        if let Some(before) = before {
            find = find.when(below("id", before));
        }
        let rows = self.db.find(find).await?;
        Ok(rows.iter().map(Delivery::of).collect::<Result<_, _>>()?)
    }

    pub async fn delivery(&self, endpoint: Uuid, delivery: Uuid) -> Result<Option<Delivery>> {
        let row = self.db.get(deliveries().at([delivery]).when(is("endpoint", endpoint))).await?;
        Ok(row.as_ref().map(Delivery::of).transpose()?)
    }

    /// Sends a delivery that ended once more, with all its attempts, whatever else of its lane waits.
    pub async fn redeliver(&self, endpoint: Uuid, delivery: Uuid) -> Result<()> {
        kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
            let held = tx.lock(endpoints().at([endpoint])).await?.ok_or(WebhookError::NotFound("webhook"))?;
            if State::from_text(&held.get::<String>("state")?) != State::On {
                return Err(WebhookError::Invalid("the webhook is not on".into()));
            }
            let one = deliveries().at([delivery]).when(is("endpoint", endpoint));
            let found = tx.get(one.clone().read(&["state"])).await?.ok_or(WebhookError::NotFound("delivery"))?;
            if ["queued", "waiting"].contains(&found.get::<String>("state")?.as_str()) {
                return Err(WebhookError::Invalid("the delivery has not ended yet".into()));
            }
            let again = Changes::new().set("state", "waiting").set("attempts", 0).set("next_at", now());
            tx.change(one, again).await?;
            self.look_again(tx, endpoint, held.get("resume_at")?).await
        })
    }

    /// Removes deliveries older than [`KEPT`], those not sent, too; at most `limit`. Returns how many.
    pub async fn clean_up(&self, limit: u32) -> Result<u64> {
        let old = deliveries().by("old").when(below("created_at", kernoid_db::op::ago(KEPT))).limit(limit);
        let rows = self.db.find(old.read(&["id", "endpoint"])).await?;
        let mut removed = 0;
        for row in rows {
            let (id, endpoint): (Uuid, Uuid) = (row.get("id")?, row.get("endpoint")?);
            removed += kernoid_db::transaction!(self.db, Isolation::Locked, |tx| {
                let Some(held) = tx.lock(endpoints().at([endpoint])).await? else { return Ok(0) };
                let one = deliveries().at([id]);
                let Some(delivery) = tx.get(one.clone().read(&["state", "lane"])).await? else { return Ok(0) };
                tx.remove(one).await?;
                if delivery.get::<String>("state")? == "waiting" {
                    self.next_in_lane(tx, endpoint, &delivery.get::<String>("lane")?).await?;
                    self.plan(tx, &held).await?;
                }
                Ok::<u64, WebhookError>(1)
            })?;
        }
        Ok(removed)
    }

    /// Lets the next of a lane go, unless one of it is on its way.
    async fn next_in_lane(&self, tx: &mut Tx<'_>, endpoint: Uuid, name: &str) -> Result<()> {
        let of = |state: &'static str| lane(endpoint, name).when(is("state", state)).read(&["id"]);
        if tx.first(of("waiting")).await?.is_none()
            && let Some(next) = tx.first(of("queued")).await?
        {
            let go = Changes::new().set("state", "waiting").set("next_at", now());
            tx.change(deliveries().at([next.get::<Uuid>("id")?]), go).await?;
        }
        Ok(())
    }

    /// Notes when the endpoint `held` – locked, as it was read then – has something to send next.
    async fn plan(&self, tx: &mut Tx<'_>, held: &Row) -> Result<()> {
        let id: Uuid = held.get("id")?;
        let resume_at: Option<Timestamp> = held.get("resume_at")?;
        let due = deliveries().by("due").when(is("endpoint", id)).when(present("next_at")).read(&["next_at"]);
        let next = match tx.first(due).await? {
            Some(row) => row.get::<Option<Timestamp>>("next_at")?,
            None => None,
        };
        let next = next.map(|next| resume_at.map_or(next, |resume| next.max(resume)));
        let changes = match next {
            Some(next) => Changes::new().set("next_at", next),
            None => Changes::new().clear("next_at"),
        };
        tx.change(endpoints().at([id]), changes).await?;
        Ok(())
    }

    /// Every secret as it is stored – the endpoints' own and, for a while after a change, the older ones.
    pub async fn sealed_secrets(&self) -> Result<Vec<SealedSecret>> {
        const PAGE: usize = 200;
        let mut found = Vec::new();
        let mut last: Option<(Uuid, Uuid)> = None;
        loop {
            let mut find = endpoints().by("owner").read(&["owner", "id", "secret", "older_secret"]).limit(PAGE as u32);
            if let Some((owner, id)) = last {
                find = find.after([Value::from(owner), Value::from(id)]);
            }
            let rows = self.db.find(find).await?;
            for row in &rows {
                let endpoint: Uuid = row.get("id")?;
                last = Some((row.get("owner")?, endpoint));
                found.push(SealedSecret { endpoint, older: false, sealed: row.get("secret")? });
                if let Some(sealed) = row.get::<Option<Vec<u8>>>("older_secret")? {
                    found.push(SealedSecret { endpoint, older: true, sealed });
                }
            }
            if rows.len() < PAGE {
                return Ok(found);
            }
        }
    }

    /// Puts `new` – the same secret sealed again – where `secret` was read, if it still is there; whether it was.
    pub async fn replace_sealed(&self, secret: &SealedSecret, new: Vec<u8>) -> Result<bool> {
        let field = if secret.older { "older_secret" } else { "secret" };
        let same = endpoints().at([secret.endpoint]).when(is(field, secret.sealed.clone()));
        Ok(self.db.change(same, Changes::new().set(field, new)).await?.is_some())
    }

    /// Seals every secret again, after the program's key changed. Returns how many endpoints there were.
    pub async fn seal_again(&self) -> Result<u64> {
        let mut count = 0;
        for secret in self.sealed_secrets().await? {
            let opened = self.open(secret.endpoint, &secret.sealed)?;
            let replaced = self.replace_sealed(&secret, self.seal(secret.endpoint, &opened)?).await?;
            count += u64::from(replaced && !secret.older);
        }
        Ok(count)
    }

    fn seal(&self, endpoint: Uuid, secret: &Secret) -> Result<Vec<u8>> {
        self.sealer.seal(endpoint, secret.as_bytes()).map_err(WebhookError::Seal)
    }

    fn open(&self, endpoint: Uuid, sealed: &[u8]) -> Result<Secret> {
        let bytes = self.sealer.open(endpoint, sealed).map_err(WebhookError::Seal)?;
        Secret::from_bytes(bytes).map_err(|error| WebhookError::Seal(error.to_string()))
    }
}

/// What waits in a lane, in its order.
fn lane(endpoint: Uuid, name: &str) -> kernoid_db::Find {
    deliveries().by("lane").when(is("endpoint", endpoint)).when(is("lane", name))
}

async fn endpoint_message(tx: &mut Tx<'_>, endpoint: Uuid, message: &str) -> Result<Option<Uuid>> {
    let one = deliveries().by("message").when(is("endpoint", endpoint)).when(is("message", message)).read(&["id"]);
    Ok(tx.first(one).await?.map(|row| row.get("id")).transpose()?)
}
