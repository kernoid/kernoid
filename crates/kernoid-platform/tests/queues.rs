// SPDX-License-Identifier: AGPL-3.0-or-later
//! One meaning, three stores (KPR 0018, 1): the server's queue in PostgreSQL and SQLite and the device's queue
//! (`kernoid_jobs::sqlite`) pass the same tests. A rule of the queue is tested here, not in one of them alone.

mod common;

use std::time::Duration;

use jiff::Timestamp;
use kernoid_jobs::queue::{JobId, Store, later};
use kernoid_jobs::sqlite::SqliteStore;
use kernoid_jobs::{NewJob, State};
use kernoid_platform::jobs::kernoid_db::Db;
use kernoid_platform::jobs::{End, Queue};
use serde_json::json;
use uuid::Uuid;

const LEASE: Duration = Duration::from_secs(60);

/// How an attempt ends, for either.
#[derive(Clone, Copy)]
enum Ends {
    Done,
    Retry,
    Failed,
}

/// What both kinds of queue do. Ids are texts here.
trait Jobs {
    async fn add(&self, job: NewJob) -> (String, bool);
    async fn claim(&self, worker: &str, lease: Duration) -> Option<(String, u32)>;
    /// Whether the worker still holds the job and should go on.
    async fn renew(&self, id: &str, worker: &str) -> bool;
    async fn finish(&self, id: &str, worker: &str, end: Ends) -> bool;
    async fn reclaim(&self) -> u64;
    async fn retry(&self, id: &str) -> bool;
    async fn cancel(&self, id: &str) -> bool;
    async fn state(&self, id: &str) -> (State, Option<String>);
}

fn uuid(id: &str) -> Uuid {
    id.parse().unwrap()
}

impl Jobs for Queue {
    async fn add(&self, job: NewJob) -> (String, bool) {
        let job = self.add_now(job).await.unwrap();
        (job.id.to_string(), job.added)
    }

    async fn claim(&self, worker: &str, lease: Duration) -> Option<(String, u32)> {
        let job = Queue::claim(self, &["x".to_owned()], worker, lease).await.unwrap();
        job.map(|job| (job.id.to_string(), job.attempt))
    }

    async fn renew(&self, id: &str, worker: &str) -> bool {
        Queue::renew(self, uuid(id), worker, LEASE).await.unwrap() == Some(false)
    }

    async fn finish(&self, id: &str, worker: &str, end: Ends) -> bool {
        let end = match end {
            Ends::Done => End::Done,
            Ends::Retry => End::Retry { after: Duration::ZERO, error: "again".into() },
            Ends::Failed => End::Failed { error: "broken".into() },
        };
        Queue::finish(self, uuid(id), worker, &end).await.unwrap()
    }

    async fn reclaim(&self) -> u64 {
        Queue::reclaim(self).await.unwrap()
    }

    async fn retry(&self, id: &str) -> bool {
        Queue::retry(self, uuid(id)).await.unwrap()
    }

    async fn cancel(&self, id: &str) -> bool {
        Queue::cancel(self, uuid(id)).await.unwrap()
    }

    async fn state(&self, id: &str) -> (State, Option<String>) {
        let job = self.job(uuid(id)).await.unwrap().unwrap();
        (job.state, job.last_error)
    }
}

fn device(id: &str) -> JobId {
    JobId(id.parse().unwrap())
}

impl Jobs for SqliteStore {
    async fn add(&self, job: NewJob) -> (String, bool) {
        let job = Store::add(self, &job, Timestamp::now()).unwrap();
        (job.id.to_string(), job.added)
    }

    async fn claim(&self, worker: &str, lease: Duration) -> Option<(String, u32)> {
        let now = Timestamp::now();
        let job = Store::claim(self, &["x".to_owned()], now, later(now, lease), worker).unwrap();
        job.map(|job| (job.id.to_string(), job.attempt))
    }

    async fn renew(&self, id: &str, worker: &str) -> bool {
        Store::renew(self, device(id), worker, later(Timestamp::now(), LEASE)).unwrap()
    }

    async fn finish(&self, id: &str, worker: &str, end: Ends) -> bool {
        use kernoid_jobs::queue::End;
        let now = Timestamp::now();
        let end = match end {
            Ends::Done => End::Done,
            Ends::Retry => End::Retry { at: now, error: "again".into() },
            Ends::Failed => End::Failed { error: "broken".into() },
        };
        Store::finish(self, device(id), worker, &end, now).unwrap()
    }

    async fn reclaim(&self) -> u64 {
        Store::reclaim(self, Timestamp::now()).unwrap() as u64
    }

    async fn retry(&self, id: &str) -> bool {
        Store::retry(self, device(id), Timestamp::now()).unwrap()
    }

    async fn cancel(&self, id: &str) -> bool {
        Store::cancel(self, device(id), Timestamp::now()).unwrap()
    }

    async fn state(&self, id: &str) -> (State, Option<String>) {
        let job = self.job(device(id)).unwrap().unwrap();
        (job.state, job.last_error)
    }
}

/// The test `name(jobs: impl Jobs)` on every store.
macro_rules! on_all {
    ($name:ident) => {
        mod $name {
            async fn server(db: super::Db) {
                super::$name(super::Queue::new(db)).await;
            }
            crate::common::on_both!(server);

            #[tokio::test]
            async fn device() {
                super::$name(super::SqliteStore::in_memory().unwrap()).await;
            }
        }
    };
}

fn job(n: i64) -> NewJob {
    NewJob::new("x", json!(n)).max_attempts(3)
}

async fn past(lease: Duration) {
    tokio::time::sleep(lease + Duration::from_millis(50)).await;
}

const SHORT: Duration = Duration::from_millis(1);

on_all!(a_job_is_claimed_once_and_ends);
async fn a_job_is_claimed_once_and_ends(jobs: impl Jobs) {
    let (id, _) = jobs.add(job(1)).await;
    assert_eq!(jobs.claim("a", LEASE).await, Some((id.clone(), 1)));
    assert_eq!(jobs.claim("b", LEASE).await, None);
    assert!(jobs.renew(&id, "a").await && !jobs.renew(&id, "b").await);
    assert!(!jobs.finish(&id, "b", Ends::Done).await);
    assert!(jobs.finish(&id, "a", Ends::Done).await);
    assert_eq!(jobs.state(&id).await.0, State::Done);
    assert!(!jobs.finish(&id, "a", Ends::Failed).await && !jobs.retry(&id).await && !jobs.cancel(&id).await);
}

on_all!(a_retry_and_a_lost_lease_count_attempts);
async fn a_retry_and_a_lost_lease_count_attempts(jobs: impl Jobs) {
    let (id, _) = jobs.add(job(1)).await;
    jobs.claim("a", LEASE).await.unwrap();
    assert!(jobs.finish(&id, "a", Ends::Retry).await);
    assert_eq!(jobs.state(&id).await, (State::Ready, Some("again".into())));
    past(SHORT).await;
    assert_eq!(jobs.claim("a", SHORT).await, Some((id.clone(), 2)));
    past(SHORT).await;
    assert_eq!(jobs.reclaim().await, 1);
    assert_eq!(jobs.state(&id).await, (State::Ready, Some("the lease ended".into())));
    // Its last attempt.
    assert_eq!(jobs.claim("a", SHORT).await, Some((id.clone(), 3)));
    past(SHORT).await;
    assert_eq!(jobs.reclaim().await, 1);
    assert_eq!(jobs.state(&id).await.0, State::Failed);
    assert_eq!(jobs.reclaim().await, 0);
    assert!(jobs.retry(&id).await);
    assert_eq!(jobs.claim("a", LEASE).await, Some((id, 1)));
}

on_all!(a_cancelled_job_ends_cancelled_however_it_ends);
async fn a_cancelled_job_ends_cancelled_however_it_ends(jobs: impl Jobs) {
    let (waiting, _) = jobs.add(job(0)).await;
    assert!(jobs.cancel(&waiting).await);
    assert_eq!(jobs.state(&waiting).await.0, State::Cancelled);
    for end in [Ends::Done, Ends::Retry, Ends::Failed] {
        let (id, _) = jobs.add(job(1)).await;
        jobs.claim("a", LEASE).await.unwrap();
        assert!(jobs.cancel(&id).await);
        assert!(!jobs.renew(&id, "a").await);
        assert!(jobs.finish(&id, "a", end).await);
        assert_eq!(jobs.state(&id).await.0, State::Cancelled);
    }
    // Its worker died: cancelled all the same.
    let (id, _) = jobs.add(job(1)).await;
    jobs.claim("a", SHORT).await.unwrap();
    assert!(jobs.cancel(&id).await);
    past(SHORT).await;
    assert_eq!(jobs.reclaim().await, 1);
    assert_eq!(jobs.state(&id).await.0, State::Cancelled);
}

on_all!(a_job_that_comes_back_makes_way_for_one_of_its_key);
async fn a_job_that_comes_back_makes_way_for_one_of_its_key(jobs: impl Jobs) {
    let (first, _) = jobs.add(job(1).dedupe("k")).await;
    assert_eq!(jobs.add(job(2).dedupe("k")).await, (first.clone(), false));
    jobs.claim("a", LEASE).await.unwrap();
    // The one that runs does not count: another may wait.
    let (second, added) = jobs.add(job(3).dedupe("k")).await;
    assert!(added && second != first);
    assert!(jobs.finish(&first, "a", Ends::Retry).await);
    let covered = (State::Cancelled, Some("another job of its key waits already".to_owned()));
    assert_eq!(jobs.state(&first).await, covered);
    // The same when a lease ends – and the jobs beside it are taken back, too.
    let (other, _) = jobs.add(job(4)).await;
    assert_eq!(jobs.claim("a", SHORT).await, Some((second.clone(), 1)));
    assert_eq!(jobs.claim("a", SHORT).await, Some((other.clone(), 1)));
    let (third, _) = jobs.add(job(5).dedupe("k")).await;
    past(SHORT).await;
    assert_eq!(jobs.reclaim().await, 2);
    assert_eq!(jobs.state(&second).await, covered);
    assert_eq!((jobs.state(&other).await.0, jobs.state(&third).await.0), (State::Ready, State::Ready));
    // Nor does an operator's retry put a second one beside it.
    assert!(!jobs.retry(&first).await);
}

on_all!(two_that_lost_their_leases_come_back_as_one);
async fn two_that_lost_their_leases_come_back_as_one(jobs: impl Jobs) {
    let (first, _) = jobs.add(job(1).dedupe("k")).await;
    jobs.claim("a", SHORT).await.unwrap();
    let (second, _) = jobs.add(job(2).dedupe("k")).await;
    jobs.claim("a", SHORT).await.unwrap();
    past(SHORT).await;
    assert_eq!(jobs.reclaim().await, 2);
    let states = [jobs.state(&first).await.0, jobs.state(&second).await.0];
    assert!(states.contains(&State::Ready) && states.contains(&State::Cancelled), "{states:?}");
}

on_all!(an_exclusive_key_runs_one_at_a_time);
async fn an_exclusive_key_runs_one_at_a_time(jobs: impl Jobs) {
    let (first, _) = jobs.add(job(1).exclusive("k")).await;
    let (second, added) = jobs.add(job(2).exclusive("k")).await;
    assert!(added);
    assert_eq!(jobs.claim("a", LEASE).await, Some((first.clone(), 1)));
    assert_eq!(jobs.claim("b", LEASE).await, None);
    assert!(jobs.finish(&first, "a", Ends::Retry).await);
    past(SHORT).await;
    let (next, _) = jobs.claim("b", LEASE).await.unwrap();
    assert!(next == first || next == second);
    assert_eq!(jobs.claim("a", LEASE).await, None);
}
