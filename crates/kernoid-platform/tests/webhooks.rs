// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks (KPR 0024, 3) in PostgreSQL and in SQLite: what is sent, in which order, what is tried again, and when an
//! endpoint is left alone.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use kernoid_crypt::webhook::{Secret, verify};
use kernoid_platform::{
    jobs::{
        JobFilter, Queue,
        kernoid_db::{Clock, Db, Isolation, Manual},
        kernoid_jobs::State as JobState,
        worker::BoxFuture,
    },
    webhooks::*,
};
use uuid::Uuid;

mod common;
use common::on_both;

#[derive(Debug)]
struct Plain;

impl Sealer for Plain {
    fn seal(&self, endpoint: Uuid, secret: &[u8]) -> Result<Vec<u8>, String> {
        Ok([endpoint.as_bytes(), secret].concat())
    }

    fn open(&self, endpoint: Uuid, sealed: &[u8]) -> Result<Vec<u8>, String> {
        sealed.strip_prefix(endpoint.as_bytes().as_slice()).map(<[u8]>::to_vec).ok_or("another endpoint's".into())
    }
}

type Said = Result<Answer, &'static str>;

/// A receiver that answers what it was told to – 200 once that is used up – and remembers the requests.
#[derive(Debug, Default)]
struct Receiver {
    says: Mutex<VecDeque<Said>>,
    always: Mutex<Option<Said>>,
    got: Mutex<Vec<Outgoing>>,
}

fn status(status: u16) -> Said {
    Ok(Answer { status, retry_after: None })
}

impl Receiver {
    fn always(&self, said: Option<Said>) {
        *self.always.lock().unwrap() = said;
    }

    fn says(&self, said: impl IntoIterator<Item = Said>) {
        self.says.lock().unwrap().extend(said);
    }

    fn ids(&self) -> Vec<String> {
        std::mem::take(&mut *self.got.lock().unwrap()).into_iter().map(|one| one.id).collect()
    }
}

impl Sender for Receiver {
    fn send<'a>(&'a self, request: &'a Outgoing) -> BoxFuture<'a, Said> {
        Box::pin(async move {
            self.got.lock().unwrap().push(request.clone());
            let said = self.says.lock().unwrap().pop_front().or(*self.always.lock().unwrap());
            said.unwrap_or(status(200))
        })
    }
}

struct World {
    db: Db,
    clock: Manual,
    hooks: Webhooks,
    receiver: Receiver,
    owner: Uuid,
    endpoint: Uuid,
    secret: Secret,
}

impl World {
    async fn new(db: Db, events: &[&str]) -> World {
        migrate(&db).await.unwrap();
        let clock = Manual::new("2026-12-22T12:00:00Z".parse().unwrap());
        let db = db.with_clock(Clock::Manual(clock.clone()));
        let hooks = Webhooks::new(db.clone(), Arc::new(Plain));
        let (owner, endpoint, secret) = (Uuid::now_v7(), Uuid::now_v7(), Secret::generate().unwrap());
        let world = World { db, clock, hooks, receiver: Receiver::default(), owner, endpoint, secret };
        let settings = world.settings(events);
        kernoid_db_tx(&world.db, async |tx| world.hooks.add(tx, &settings, true, &world.secret).await).await.unwrap();
        world.clock.forward(Duration::from_secs(1));
        world
    }

    fn settings(&self, events: &[&str]) -> Settings {
        Settings {
            id: self.endpoint,
            owner: self.owner,
            name: "Payroll".into(),
            url: "https://hooks.example.org/in".into(),
            events: events.iter().map(|event| (*event).to_owned()).collect(),
        }
    }

    fn message(&self, event: &str, lane: &str, sequence: i64) -> Message {
        Message {
            id: format!("evt_{lane}_{sequence}"),
            event: event.into(),
            lane: lane.into(),
            sequence,
            body: format!(r#"{{"type":"{event}"}}"#),
            at: self.clock.now(),
        }
    }

    async fn happens(&self, event: &str, lane: &str, sequence: i64) -> usize {
        let message = self.message(event, lane, sequence);
        kernoid_db_tx(&self.db, async |tx| self.hooks.enqueue(tx, &[self.owner], &message).await).await.unwrap()
    }

    async fn deliver(&self) -> Round {
        self.hooks.deliver(self.endpoint, &self.receiver).await.unwrap()
    }

    async fn switch(&self, on: bool) {
        let settings = self.settings(&["*"]);
        kernoid_db_tx(&self.db, async |tx| self.hooks.change(tx, &settings, Some(on)).await).await.unwrap();
    }

    async fn state(&self) -> State {
        self.hooks.endpoint(self.endpoint).await.unwrap().unwrap().state
    }

    async fn log(&self, state: Option<DeliveryState>) -> Vec<Delivery> {
        self.hooks.deliveries(self.endpoint, state, None, 100).await.unwrap()
    }

    /// The jobs of a kind that wait.
    async fn jobs(&self, kind: &str) -> usize {
        let filter = JobFilter { state: Some(JobState::Ready), kind: Some(kind.into()), ..JobFilter::default() };
        Queue::new(self.db.clone()).list(&filter).await.unwrap().len()
    }
}

async fn kernoid_db_tx<T>(
    db: &Db,
    work: impl AsyncFnOnce(&mut kernoid_platform::jobs::kernoid_db::Tx<'static>) -> Result<T, WebhookError>,
) -> Result<T, WebhookError> {
    let mut tx = db.begin(Isolation::Locked).await?;
    let done = work(&mut tx).await?;
    tx.commit().await?;
    Ok(done)
}

const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

async fn sends_what_was_asked_for_signed(db: Db) {
    let world = World::new(db, &["account.added", "account.removed"]).await;
    assert_eq!(world.happens("account.added", "a", 1).await, 1);
    assert_eq!(world.happens("account.changed", "a", 2).await, 0);
    // Neither another owner's nor the same message twice.
    let message = world.message("account.added", "a", 1);
    let other = kernoid_db_tx(&world.db, async |tx| world.hooks.enqueue(tx, &[Uuid::now_v7()], &message).await);
    assert_eq!(other.await.unwrap(), 0);
    assert_eq!(world.happens("account.added", "a", 1).await, 0);
    assert_eq!(world.jobs(DELIVER).await, 1);
    assert_eq!(world.deliver().await, Round { delivered: 1, failed: 0 });
    let got = world.receiver.got.lock().unwrap().clone();
    let [one] = got.as_slice() else { panic!("{got:?}") };
    assert_eq!((one.url.as_str(), one.id.as_str()), ("https://hooks.example.org/in", "evt_a_1"));
    let now = world.clock.now().as_second();
    let stamp = one.timestamp.to_string();
    verify(std::slice::from_ref(&world.secret), &one.id, &stamp, &one.signature, one.body.as_bytes(), now).unwrap();
    let log = world.log(None).await;
    assert_eq!((log.len(), log[0].state, log[0].status, log[0].attempts), (1, DeliveryState::Delivered, Some(200), 1));
    assert_eq!(world.deliver().await, Round::default());
}
on_both!(sends_what_was_asked_for_signed);

async fn keeps_the_order_of_a_lane(db: Db) {
    let world = World::new(db, &["*"]).await;
    for sequence in 1..=3 {
        world.happens("account.changed", "a", sequence).await;
    }
    world.happens("group.changed", "g", 1).await;
    // The first of `a` fails: what comes after it waits, `g` does not.
    world.receiver.says([status(500), status(204)]);
    assert_eq!(world.deliver().await, Round { delivered: 1, failed: 1 });
    let mut first = world.receiver.ids();
    first.sort();
    assert_eq!(first, ["evt_a_1", "evt_g_1"]);
    assert_eq!(world.hooks.due().await.unwrap(), 0);
    world.happens("account.changed", "a", 4).await;
    assert_eq!(world.deliver().await, Round::default());
    // After the pause the lane goes on, one after the other.
    world.clock.forward(MINUTE);
    assert_eq!(world.hooks.due().await.unwrap(), 1);
    assert_eq!(world.deliver().await.delivered, 4);
    assert_eq!(world.receiver.ids(), ["evt_a_1", "evt_a_2", "evt_a_3", "evt_a_4"]);
    assert_eq!(world.log(Some(DeliveryState::Waiting)).await, []);
}
on_both!(keeps_the_order_of_a_lane);

async fn pauses_grow_and_a_receiver_may_ask_for_more(db: Db) {
    let world = World::new(db, &["*"]).await;
    world.happens("account.added", "a", 1).await;
    let next = async |said: Said| {
        world.receiver.says([said]);
        assert_eq!(world.deliver().await.failed, 1);
        let next = world.log(None).await[0].next_at.unwrap();
        let pause = next.duration_since(world.clock.now()).unsigned_abs();
        world.clock.forward(pause);
        pause.as_secs()
    };
    let within = |pause: u64, most: u64| assert!((most * 4 / 5 - 1..=most).contains(&pause), "{pause} of {most}");
    within(next(status(500)).await, 30);
    within(next(Err("timeout")).await, 120);
    assert_eq!(world.log(None).await[0].error.as_deref(), Some("timeout"));
    assert_eq!(next(Ok(Answer { status: 429, retry_after: Some(Duration::from_secs(3600)) })).await, 3600);
    assert_eq!(next(Ok(Answer { status: 503, retry_after: Some(DAY) })).await, 12 * 3600);
    // Too short a time asked for changes nothing.
    within(next(Ok(Answer { status: 503, retry_after: Some(Duration::ZERO) })).await, 30 * 256);
}
on_both!(pauses_grow_and_a_receiver_may_ask_for_more);

async fn a_dead_receiver_is_left_alone_and_its_owner_told(db: Db) {
    let world = World::new(db, &["*"]).await;
    world.receiver.always(Some(Err("connect")));
    for lane in 0..20 {
        world.happens("account.added", &lane.to_string(), 1).await;
    }
    world.deliver().await;
    // Not all twenty: after five in a row the whole endpoint waits – those sent side by side end first.
    assert!((5..=16).contains(&world.receiver.ids().len()));
    let mut tries = 0;
    for _ in 0..4 * 24 * 60 {
        if world.state().await != State::On {
            break;
        }
        world.clock.forward(MINUTE);
        if world.hooks.due().await.unwrap() > 0 {
            world.deliver().await;
            tries += 1;
        }
    }
    assert_eq!(world.state().await, State::Failing);
    assert!((5..=40).contains(&tries), "one probe at a time: {tries}");
    world.receiver.ids();
    assert_eq!(world.jobs(PAUSED).await, 1);
    // Nothing is sent any more, but what happens is kept.
    assert_eq!(world.happens("account.added", "later", 1).await, 1);
    assert_eq!((world.hooks.due().await.unwrap(), world.deliver().await), (0, Round::default()));
    assert!(matches!(
        world.hooks.redeliver(world.endpoint, world.log(None).await[0].id).await,
        Err(WebhookError::Invalid(_))
    ));
    // Switched on, it goes on where it stopped – at once.
    world.receiver.always(None);
    world.switch(true).await;
    world.deliver().await;
    assert_eq!(world.log(Some(DeliveryState::Waiting)).await, []);
    assert!(world.log(Some(DeliveryState::Delivered)).await.len() >= 20);
    let endpoint = world.hooks.endpoint(world.endpoint).await.unwrap().unwrap();
    assert_eq!((endpoint.state, endpoint.failing_since), (State::On, None));
}
on_both!(a_dead_receiver_is_left_alone_and_its_owner_told);

async fn one_message_given_up_does_not_pause_the_rest(db: Db) {
    let world = World::new(db, &["*"]).await;
    world.happens("account.added", "bad", 1).await;
    world.happens("account.added", "bad", 2).await;
    for n in 0..ATTEMPTS {
        world.receiver.says([status(400)]);
        assert_eq!(world.deliver().await.failed, 1, "{n}");
        world.happens("account.added", &format!("good{n}"), 1).await;
        world.deliver().await;
        world.clock.forward(Duration::from_secs(12 * 60 * 60));
    }
    assert_eq!(world.state().await, State::On);
    let failed = world.log(Some(DeliveryState::Failed)).await;
    assert_eq!((failed.len(), failed[0].attempts, failed[0].status), (1, ATTEMPTS, Some(400)));
    // The one behind it went on.
    assert_eq!(world.log(Some(DeliveryState::Delivered)).await.len(), 1 + ATTEMPTS as usize);
    // Sent again, singly; one that waits is not.
    world.receiver.ids();
    world.hooks.redeliver(world.endpoint, failed[0].id).await.unwrap();
    assert!(matches!(world.hooks.redeliver(world.endpoint, failed[0].id).await, Err(WebhookError::Invalid(_))));
    assert!(matches!(world.hooks.redeliver(world.endpoint, Uuid::now_v7()).await, Err(WebhookError::NotFound(_))));
    assert!(matches!(world.hooks.redeliver(Uuid::now_v7(), failed[0].id).await, Err(WebhookError::NotFound(_))));
    world.deliver().await;
    assert_eq!(world.receiver.ids(), ["evt_bad_1"]);
}
on_both!(one_message_given_up_does_not_pause_the_rest);

async fn gone_switches_off(db: Db) {
    let world = World::new(db, &["*"]).await;
    world.happens("account.added", "a", 1).await;
    world.receiver.says([status(410)]);
    world.deliver().await;
    assert_eq!((world.state().await, world.jobs(PAUSED).await), (State::Off, 1));
    assert_eq!(world.happens("account.added", "a", 2).await, 0);
    world.switch(true).await;
    assert_eq!(world.happens("account.added", "a", 3).await, 1);
    assert_eq!(world.deliver().await.delivered, 1);
}
on_both!(gone_switches_off);

async fn a_new_secret_signs_beside_the_old_one(db: Db) {
    let world = World::new(db, &["*"]).await;
    let [second, third] = [Secret::generate().unwrap(), Secret::generate().unwrap()];
    let replace = async |secret: &Secret, overlap| {
        kernoid_db_tx(&world.db, async |tx| world.hooks.replace_secret(tx, world.endpoint, secret, overlap).await).await
    };
    let mut lane = 0;
    let mut signs = async || {
        lane += 1;
        world.happens("account.added", &lane.to_string(), 1).await;
        world.deliver().await;
        let got = std::mem::take(&mut *world.receiver.got.lock().unwrap());
        let one = &got[0];
        [&world.secret, &second, &third].map(|secret| {
            let (stamp, now) = (one.timestamp.to_string(), one.timestamp);
            verify(std::slice::from_ref(secret), &one.id, &stamp, &one.signature, one.body.as_bytes(), now).is_ok()
        })
    };
    assert_eq!(signs().await, [true, false, false]);
    replace(&second, DAY).await.unwrap();
    assert_eq!(signs().await, [true, true, false]);
    world.clock.forward(DAY + MINUTE);
    assert_eq!(signs().await, [false, true, false]);
    replace(&third, DAY).await.unwrap();
    assert_eq!(signs().await, [false, true, true]);
    // Sealed again, both go on.
    assert_eq!(world.hooks.seal_again().await.unwrap(), 1);
    assert_eq!(signs().await, [false, true, true]);
    replace(&second, Duration::ZERO).await.unwrap();
    assert_eq!(signs().await, [false, true, false]);
    assert!(matches!(replace(&third, 31 * DAY).await, Err(WebhookError::Invalid(_))));
}
on_both!(a_new_secret_signs_beside_the_old_one);

async fn what_a_dead_process_was_sending_is_sent_again(db: Db) {
    #[derive(Debug)]
    struct Dies;
    impl Sender for Dies {
        fn send<'a>(&'a self, _: &'a Outgoing) -> BoxFuture<'a, Said> {
            Box::pin(std::future::pending())
        }
    }
    let world = World::new(db, &["*"]).await;
    world.happens("account.added", "a", 1).await;
    let died = tokio::time::timeout(Duration::from_millis(300), world.hooks.deliver(world.endpoint, &Dies)).await;
    assert!(died.is_err());
    // Its lease still runs: nobody else sends it.
    assert_eq!(world.deliver().await, Round::default());
    world.clock.forward(LEASE + Duration::from_secs(1));
    assert_eq!(world.hooks.due().await.unwrap(), 1);
    assert_eq!(world.deliver().await.delivered, 1);
    assert_eq!(world.log(None).await[0].attempts, 2);
}
on_both!(what_a_dead_process_was_sending_is_sent_again);

async fn old_deliveries_go_and_lanes_go_on(db: Db) {
    let world = World::new(db, &["*"]).await;
    world.happens("account.added", "a", 1).await;
    world.deliver().await;
    world.switch(false).await;
    assert_eq!(world.happens("account.added", "a", 2).await, 0);
    world.switch(true).await;
    world.happens("account.added", "a", 3).await;
    world.happens("account.added", "a", 4).await;
    world.switch(false).await;
    world.clock.forward(29 * DAY);
    assert_eq!(world.hooks.clean_up(100).await.unwrap(), 0);
    world.switch(true).await;
    world.happens("account.added", "a", 5).await;
    world.clock.forward(2 * DAY);
    assert_eq!(world.hooks.clean_up(100).await.unwrap(), 3);
    assert_eq!(world.hooks.clean_up(100).await.unwrap(), 0);
    world.receiver.ids();
    assert_eq!(world.deliver().await.delivered, 1);
    assert_eq!(world.receiver.ids(), ["evt_a_5"]);
    // Removed, nothing is left.
    kernoid_db_tx(&world.db, async |tx| world.hooks.remove(tx, world.endpoint).await).await.unwrap();
    assert_eq!((world.log(None).await, world.hooks.endpoint(world.endpoint).await.unwrap()), (vec![], None));
}
on_both!(old_deliveries_go_and_lanes_go_on);

async fn refuses_what_does_not_fit(db: Db) {
    let world = World::new(db, &["*"]).await;
    for (id, body) in [("", "{}"), ("evt.1", "{}"), ("evt_1", &*"x".repeat(MAX_BODY + 1))] {
        let message = Message { id: id.into(), body: body.into(), ..world.message("account.added", "a", 1) };
        let refused = kernoid_db_tx(&world.db, async |tx| world.hooks.enqueue(tx, &[world.owner], &message).await);
        assert!(matches!(refused.await, Err(WebhookError::Invalid(_))), "{id}");
    }
    // What happened before the endpoint was made is not its business.
    let early = Message {
        at: world.clock.now() - jiff::SignedDuration::from_secs(1),
        ..world.message("account.added", "a", 1)
    };
    let early = kernoid_db_tx(&world.db, async |tx| world.hooks.enqueue(tx, &[world.owner], &early).await);
    assert_eq!(early.await.unwrap(), 0);
    // Another owner changes nothing.
    let foreign = Settings { owner: Uuid::now_v7(), ..world.settings(&["*"]) };
    let refused = kernoid_db_tx(&world.db, async |tx| world.hooks.change(tx, &foreign, None).await).await;
    assert!(matches!(refused, Err(WebhookError::NotFound(_))));
}
on_both!(refuses_what_does_not_fit);
