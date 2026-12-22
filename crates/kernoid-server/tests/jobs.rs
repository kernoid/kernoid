// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's background work as jobs of the queue (KPR 0018, 3.4): its schedules are put once and its runs are made,
//! claimed and done by a worker; kernoid's own schedules that no longer apply go, a program's stay.

use std::{sync::Arc, time::Duration};

use kernoid_accounts::Identity;
use kernoid_passport::Oidc;
use kernoid_platform::jobs::kernoid_jobs::{NewJob, NewSchedule, Outcome, Schedule, State};
use kernoid_platform::jobs::worker::{Handlers, JobContext};
use kernoid_platform::jobs::{JobFilter, Queue};
use kernoid_server::jobs::{self, IdentityWork, Work};
use kernoid_server::stores::Stores;
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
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
    jobs::put_schedules(&queue, work.work().schedules).await.unwrap();
    // A second worker starting puts them again: nothing doubles.
    jobs::put_schedules(&queue, work.work().schedules).await.unwrap();
    let names: Vec<String> = queue.schedules().await.unwrap().into_iter().map(|schedule| schedule.name).collect();
    #[cfg_attr(not(feature = "eudi"), allow(unused_mut))]
    let mut expected = vec![jobs::CLEAN_UP, jobs::LOGOUT_NOTIFICATIONS, jobs::ROTATE_KEYS, "music.digest"];
    #[cfg(feature = "eudi")]
    expected.splice(0..0, [jobs::REVOKE_INACTIVE, jobs::TRUSTED_LISTS]);
    assert_eq!(names, expected);

    // The hourly rotation runs now, not in an hour: as an instant behind.
    queue
        .schedule_now(NewSchedule::new("test.rotate", jobs::ROTATE_KEYS, Schedule::at(jiff::Timestamp::now())))
        .await
        .unwrap();
    let done = run_until(&queue, work.work(), &[jobs::LOGOUT_NOTIFICATIONS, jobs::ROTATE_KEYS]).await;
    assert!(done.iter().any(|kind| kind == jobs::ROTATE_KEYS), "{done:?}");
}

/// Runs `work` until a job of each of `kinds` is done; the kinds of the done jobs. None may have failed.
async fn run_until(queue: &Queue, work: Work, kinds: &[&str]) -> Vec<String> {
    let shutdown = CancellationToken::new();
    let worker = tokio::spawn(work.start(queue.clone(), shutdown.clone()).await.unwrap());
    let mut done = Vec::new();
    for _ in 0..400 {
        let list = queue.list(&JobFilter { state: Some(State::Done), ..JobFilter::default() }).await.unwrap();
        done = list.into_iter().map(|job| job.kind).collect();
        if kinds.iter().all(|kind| done.iter().any(|done| done == kind)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    shutdown.cancel();
    worker.await.unwrap();
    assert!(kinds.iter().all(|kind| done.iter().any(|done| done == kind)), "{kinds:?} of {done:?}");
    let failed = queue.list(&JobFilter { state: Some(State::Failed), ..JobFilter::default() }).await.unwrap();
    assert!(failed.is_empty(), "{failed:?}");
    done
}

/// An installation with every service, objects in memory.
fn stores(pool: &PgPool, more: &str) -> Stores {
    let toml = format!(
        "[database]\nurl = \"postgres://unused\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n{more}",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::from_config(&config.blob, keys.clone()).unwrap();
    Stores { config, db: pool.clone(), main_keys, keys, blobs, events: EventStore::new(pool.clone()) }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn every_store_does_its_own_housekeeping(pool: PgPool) {
    let queue = Queue::new(pool.clone());
    let all = |stores: &Stores| jobs::stores::all(stores, None).unwrap();
    let everything = stores(&pool, "");
    // What 'kernoid migrate' makes after the migrations in SQL.
    kernoid_server::stores::migrate_parts(&pool, &everything.config, false).await.unwrap();
    // Every schedule of the stores runs now: a job of each kind, as if its time had come.
    let work = all(&everything);
    let names: Vec<String> = work.schedules.iter().map(|schedule| schedule.name.clone()).collect();
    for name in &names {
        queue.add_now(NewJob::new(name.clone(), serde_json::Value::Null).max_attempts(1)).await.unwrap();
    }
    let kinds: Vec<&str> = names.iter().map(String::as_str).collect();
    run_until(&queue, work, &kinds).await;
    #[cfg(feature = "data")]
    {
        use kernoid_server::jobs::stores as names;
        for name in
            [names::MAIL_HOUSEKEEPING, names::HELD_LEFT, names::CALENDARS_HOUSEKEEPING, names::FILES_HOUSEKEEPING]
        {
            assert!(kinds.contains(&name), "{name}");
        }
        // Without mail, nothing sends held emails; the journals are pruned all the same.
        let without = all(&stores(&pool, "[services]\nmail = false\n"));
        let has = |name: &str| without.schedules.iter().any(|schedule| schedule.name == name);
        assert!(!has(names::HELD_LEFT) && has(names::MAIL_HOUSEKEEPING));
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_operators_pause_and_an_upgrade_do_no_harm(pool: PgPool) {
    let queue = Queue::new(pool.clone());
    let schedules = work(&pool).work().schedules;
    jobs::put_schedules(&queue, schedules.clone()).await.unwrap();
    // Paused by the operator: a restart leaves it so.
    queue.pause_schedule(jobs::CLEAN_UP, true).await.unwrap();
    jobs::put_schedules(&queue, schedules.clone()).await.unwrap();
    let paused: Vec<String> =
        queue.schedules().await.unwrap().into_iter().filter(|s| s.paused).map(|schedule| schedule.name).collect();
    assert_eq!(paused, [jobs::CLEAN_UP]);
    // A worker of the version before took one away that it does not know: it comes back, the others stay as they are.
    queue.remove_schedule(jobs::ROTATE_KEYS).await.unwrap();
    assert_eq!(jobs::put_missing(&queue, &schedules).await.unwrap(), 1);
    assert_eq!(jobs::put_missing(&queue, &schedules).await.unwrap(), 0);
    assert!(queue.schedules().await.unwrap().iter().any(|s| s.name == jobs::CLEAN_UP && s.paused));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_programs_jobs_run_in_the_same_worker(pool: PgPool) {
    let queue = Queue::new(pool.clone());
    queue.add_now(NewJob::new("music.import", serde_json::Value::Null)).await.unwrap();
    let program = Handlers::new().on("music.import", |_: JobContext, _| async { Outcome::Done });
    run_until(&queue, work(&pool).work().handling(program), &["music.import"]).await;
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_handlers_say_done(pool: PgPool) {
    let work = work(&pool);
    assert_eq!(jobs::logout_notifications(&work.oidc).await, Outcome::Done);
    assert_eq!(jobs::rotate_keys(&work.oidc, &pool, &work.config).await, Outcome::Done);
}
