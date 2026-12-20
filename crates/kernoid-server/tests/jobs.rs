// SPDX-License-Identifier: AGPL-3.0-or-later
//! Identity's background work as jobs of the queue (KPR 0018, 3.4): its schedules are put once and its runs are made,
//! claimed and done by a worker; kernoid's own schedules that no longer apply go, a program's stay.

use std::time::Duration;

use kernoid_accounts::Identity;
use kernoid_passport::Oidc;
use kernoid_platform::jobs::kernoid_jobs::{NewSchedule, Outcome, Schedule, State};
use kernoid_platform::jobs::worker::{Worker, WorkerOptions};
use kernoid_platform::jobs::{JobFilter, Queue};
use kernoid_server::jobs::{self, IdentityWork};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, crypto::Key};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

fn work(pool: &PgPool) -> IdentityWork {
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    IdentityWork {
        identity: Identity::with_secrets(events.clone(), main.clone()),
        oidc: Oidc::new(events, main, "https"),
        db: pool.clone(),
        config: kernoid_config::Oidc::default(),
        orderer: None,
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn identity_work_runs_as_scheduled_jobs(pool: PgPool) {
    let work = work(&pool);
    let queue = Queue::new(pool.clone());
    // A schedule kernoid no longer has, and one of a program built on it.
    queue.schedule_now(jobs::every("kernoid.gone", "@daily")).await.unwrap();
    queue.schedule_now(jobs::every("music.digest", "@daily")).await.unwrap();
    jobs::put_schedules(&queue, work.schedules()).await.unwrap();
    // A second worker starting puts them again: nothing doubles.
    jobs::put_schedules(&queue, work.schedules()).await.unwrap();
    let names: Vec<String> = queue.schedules().await.unwrap().into_iter().map(|schedule| schedule.name).collect();
    #[cfg_attr(not(feature = "eudi"), allow(unused_mut))]
    let mut expected = vec![jobs::CLEAN_UP, jobs::LOGOUT_NOTIFICATIONS, jobs::ROTATE_KEYS, "music.digest"];
    #[cfg(feature = "eudi")]
    expected.splice(0..0, [jobs::REVOKE_INACTIVE, jobs::TRUSTED_LISTS]);
    assert_eq!(names, expected);

    // The hourly rotation runs now, not in an hour: as an instant behind.
    queue
        .schedule_now(NewSchedule::new("kernoid.test.rotate", jobs::ROTATE_KEYS, Schedule::at(jiff::Timestamp::now())))
        .await
        .unwrap();
    let shutdown = CancellationToken::new();
    let options = WorkerOptions { poll: Duration::from_millis(200), ..WorkerOptions::default() };
    let worker = tokio::spawn(Worker::new(queue.clone(), work.handlers(), options).run(shutdown.clone()));
    let mut done = Vec::new();
    for _ in 0..200 {
        done = queue.list(&JobFilter { state: Some(State::Done), ..JobFilter::default() }).await.unwrap();
        let kinds: Vec<&str> = done.iter().map(|job| job.kind.as_str()).collect();
        if kinds.contains(&jobs::LOGOUT_NOTIFICATIONS) && kinds.contains(&jobs::ROTATE_KEYS) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    shutdown.cancel();
    worker.await.unwrap();
    assert!(done.iter().any(|job| job.kind == jobs::LOGOUT_NOTIFICATIONS), "{done:?}");
    assert!(done.iter().any(|job| job.kind == jobs::ROTATE_KEYS), "{done:?}");
    assert!(queue.list(&JobFilter { state: Some(State::Failed), ..JobFilter::default() }).await.unwrap().is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_handlers_say_done(pool: PgPool) {
    let work = work(&pool);
    assert_eq!(jobs::clean_up(&work.identity, &work.oidc).await, Outcome::Done);
    assert_eq!(jobs::logout_notifications(&work.oidc).await, Outcome::Done);
    assert_eq!(jobs::rotate_keys(&work.oidc, &pool, &work.config).await, Outcome::Done);
}
