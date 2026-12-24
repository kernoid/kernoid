// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runners' protocol against PostgreSQL (KPR 0018, 4), through its routes.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::on_both;
use http_body_util::BodyExt;
use kernoid_platform::jobs::kernoid_db::Db;
use kernoid_platform::jobs::kernoid_jobs::{NewJob, State};
use kernoid_platform::jobs::runner::{self, MemoryResults, RunnerOptions, StaticTokens};
use kernoid_platform::jobs::{JobFilter, Queue};
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "runner-token-of-the-test";

fn routes(db: &Db, results: Arc<MemoryResults>) -> (Queue, Router) {
    let queue = Queue::new(db.clone());
    let options = RunnerOptions { long_poll: Duration::from_millis(300), ..RunnerOptions::default() };
    let tokens = StaticTokens::new().with(TOKEN, "service:ci").with("other-token", "service:other");
    (queue.clone(), runner::router(queue, Arc::new(tokens), results, options))
}

async fn call(router: &Router, method: &str, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn register(router: &Router, capabilities: &[&str]) -> String {
    let (status, body) = call(
        router,
        "POST",
        "/runners/register",
        TOKEN,
        json!({ "name": "builder", "capabilities": capabilities, "kinds": ["process"], "version": "test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body["id"].as_str().unwrap().to_owned()
}

on_both!(a_runner_takes_a_job_it_can_run_and_ends_it);
async fn a_runner_takes_a_job_it_can_run_and_ends_it(db: Db) {
    let results = Arc::new(MemoryResults::default());
    let (queue, router) = routes(&db, results.clone());
    let wanted = queue
        .add_now(NewJob::new("process", json!({ "command": ["true"] })).requires(["linux", "container"]))
        .await
        .unwrap();
    let beyond = queue.add_now(NewJob::new("process", json!({})).requires(["gpu"])).await.unwrap();
    // A job without `requires` is for the program's own workers, never for runners.
    queue.add_now(NewJob::new("process", json!({}))).await.unwrap();

    let id = register(&router, &["linux", "container", "arm64"]).await;
    let (status, job) = call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(job["id"], json!(wanted.id));
    assert_eq!(job["attempt"], json!(1));
    let job_id = wanted.id;

    // Nothing more it can run: the long poll ends empty.
    let (status, _) = call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, beat) = call(&router, "POST", &format!("/jobs/{job_id}/heartbeat"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(beat, json!({ "cancel": false }));

    let lines = json!({ "lines": [
        { "seq": 1, "stream": "stdout", "text": "building" },
        { "seq": 2, "stream": "stderr", "text": "a warning" },
    ]});
    let (status, _) = call(&router, "POST", &format!("/jobs/{job_id}/logs"), TOKEN, lines.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Sent again after a broken connection: written once.
    call(&router, "POST", &format!("/jobs/{job_id}/logs"), TOKEN, lines).await;
    let logs = queue.logs(job_id, 0, 100).await.unwrap();
    assert_eq!(logs.iter().map(|line| line.text.as_str()).collect::<Vec<_>>(), ["building", "a warning"]);

    let request = Request::builder()
        .method("PUT")
        .uri(format!("/jobs/{job_id}/results/report.txt"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from("all green"))
        .unwrap();
    assert_eq!(router.clone().oneshot(request).await.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(results.get(job_id, "report.txt").unwrap().as_ref(), b"all green");
    let manifest = queue.results(job_id).await.unwrap();
    assert_eq!(manifest.len(), 1);
    assert_eq!(manifest[0].size, 9);
    assert_eq!(manifest[0].sha256.len(), 64);

    let (status, _) = call(&router, "POST", &format!("/jobs/{job_id}/finish"), TOKEN, json!({ "end": "done" })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(queue.job(job_id).await.unwrap().unwrap().state, State::Done);
    // Ended: the runner holds it no more.
    let (status, _) = call(&router, "POST", &format!("/jobs/{job_id}/heartbeat"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);

    assert_eq!(queue.job(beyond.id).await.unwrap().unwrap().state, State::Ready);
    assert_eq!(queue.runners().await.unwrap().len(), 1);
}

on_both!(strangers_and_other_accounts_are_refused);
async fn strangers_and_other_accounts_are_refused(db: Db) {
    let (queue, router) = routes(&db, Arc::new(MemoryResults::default()));
    let job = queue.add_now(NewJob::new("process", json!({})).requires(["linux"])).await.unwrap();

    let (status, _) = call(
        &router,
        "POST",
        "/runners/register",
        "wrong",
        json!({
            "name": "x", "capabilities": ["linux"], "kinds": ["process"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let id = register(&router, &["linux"]).await;
    // Another account's token does not claim with this runner …
    let (status, _) = call(&router, "POST", &format!("/runners/{id}/claim"), "other-token", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    // … nor writes to the job it holds.
    for (path, body) in [
        ("heartbeat", json!({})),
        ("logs", json!({ "lines": [{ "seq": 1, "stream": "stdout", "text": "x" }] })),
        ("finish", json!({ "end": "done" })),
    ] {
        let (status, _) = call(&router, "POST", &format!("/jobs/{}/{path}", job.id), "other-token", body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
    }
    assert!(queue.logs(job.id, 0, 10).await.unwrap().is_empty());

    let request = Request::builder()
        .method("PUT")
        .uri(format!("/jobs/{}/results/..secret", job.id))
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(router.clone().oneshot(request).await.unwrap().status(), StatusCode::BAD_REQUEST);
}

on_both!(cancelling_retrying_and_failing_through_a_runner);
async fn cancelling_retrying_and_failing_through_a_runner(db: Db) {
    let (queue, router) = routes(&db, Arc::new(MemoryResults::default()));
    let job = queue.add_now(NewJob::new("process", json!({})).requires(["linux"]).max_attempts(2)).await.unwrap();
    let id = register(&router, &["linux"]).await;

    call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await;
    assert!(queue.cancel(job.id).await.unwrap());
    let (_, beat) = call(&router, "POST", &format!("/jobs/{}/heartbeat", job.id), TOKEN, json!({})).await;
    assert_eq!(beat, json!({ "cancel": true }));
    call(&router, "POST", &format!("/jobs/{}/finish", job.id), TOKEN, json!({ "end": "failed", "error": "cancelled" }))
        .await;
    // A cancelled job ends cancelled, however its runner ends it.
    assert_eq!(queue.job(job.id).await.unwrap().unwrap().state, State::Cancelled);

    let again = queue.add_now(NewJob::new("process", json!({})).requires(["linux"]).max_attempts(2)).await.unwrap();
    call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await;
    let retry = json!({ "end": "retry", "reason": "network", "after_seconds": 0 });
    let (status, _) = call(&router, "POST", &format!("/jobs/{}/finish", again.id), TOKEN, retry.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let view = queue.job(again.id).await.unwrap().unwrap();
    assert_eq!((view.state, view.last_error.as_deref()), (State::Ready, Some("network")));
    // The last attempt's retry fails it for good.
    let (status, job) = call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await;
    assert_eq!((status, job["attempt"].clone()), (StatusCode::OK, json!(2)));
    call(&router, "POST", &format!("/jobs/{}/finish", again.id), TOKEN, retry).await;
    assert_eq!(queue.job(again.id).await.unwrap().unwrap().state, State::Failed);
    let failed = queue.list(&JobFilter { state: Some(State::Failed), ..JobFilter::default() }).await.unwrap();
    assert_eq!(failed.len(), 1);
}

on_both!(a_waiting_claim_ends_when_the_program_stops);
async fn a_waiting_claim_ends_when_the_program_stops(db: Db) {
    let options = RunnerOptions { long_poll: Duration::from_secs(20), ..RunnerOptions::default() };
    let tokens = StaticTokens::new().with(TOKEN, "service:ci");
    let router = runner::router(Queue::new(db), Arc::new(tokens), Arc::new(MemoryResults::default()), options);
    let stopping = tokio_util::sync::CancellationToken::new();
    let router = router.layer(axum::Extension(stopping.clone()));
    let id = register(&router, &[]).await;
    let waiting =
        tokio::spawn(async move { call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished());
    stopping.cancel();
    let (status, _) = tokio::time::timeout(Duration::from_millis(500), waiting).await.expect("at once").unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT);
}

on_both!(a_waiting_claim_is_woken_by_a_new_job);
async fn a_waiting_claim_is_woken_by_a_new_job(db: Db) {
    let queue = Queue::new(db.clone());
    let options = RunnerOptions { long_poll: Duration::from_secs(20), ..RunnerOptions::default() };
    let router = runner::router(
        queue.clone(),
        Arc::new(StaticTokens::new().with(TOKEN, "service:ci")),
        Arc::new(MemoryResults::default()),
        options,
    );
    let id = register(&router, &["linux"]).await;
    let started = std::time::Instant::now();
    let waiting = {
        let router = router.clone();
        tokio::spawn(async move { call(&router, "POST", &format!("/runners/{id}/claim"), TOKEN, json!({})).await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let job = queue.add_now(NewJob::new("process", json!({})).requires(["linux"])).await.unwrap();
    let (status, claimed) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claimed["id"], json!(job.id));
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// Hands the next job to the runner, and gives the attempt it is.
async fn claim(router: &Router, runner: &str) -> u64 {
    let (status, job) = call(router, "POST", &format!("/runners/{runner}/claim"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    job["attempt"].as_u64().unwrap()
}

async fn put(router: &Router, path: &str, bytes: &'static str) -> StatusCode {
    let request =
        Request::put(path).header("authorization", format!("Bearer {TOKEN}")).body(Body::from(bytes)).unwrap();
    router.clone().oneshot(request).await.unwrap().status()
}

fn hex(bytes: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

on_both!(every_attempt_has_its_log_and_the_manifest_follows_the_bytes);
async fn every_attempt_has_its_log_and_the_manifest_follows_the_bytes(db: Db) {
    let results = Arc::new(MemoryResults::default());
    let (queue, router) = routes(&db, results.clone());
    let job = queue.add_now(NewJob::new("process", json!({})).requires(["linux"]).max_attempts(2)).await.unwrap().id;
    let runner = register(&router, &["linux"]).await;
    let line = |text: &str| json!({ "lines": [{ "seq": 1, "stream": "stdout", "text": text }] });

    assert_eq!(claim(&router, &runner).await, 1);
    call(&router, "POST", &format!("/jobs/{job}/logs?attempt=1"), TOKEN, line("first")).await;
    assert_eq!(put(&router, &format!("/jobs/{job}/results/a?attempt=1"), "first").await, StatusCode::NO_CONTENT);
    let retry = json!({ "end": "retry", "reason": "network", "after_seconds": 0 });
    call(&router, "POST", &format!("/jobs/{job}/finish?attempt=1"), TOKEN, retry).await;

    assert_eq!(claim(&router, &runner).await, 2);
    call(&router, "POST", &format!("/jobs/{job}/logs?attempt=2"), TOKEN, line("second")).await;
    call(&router, "POST", &format!("/jobs/{job}/logs?attempt=2"), TOKEN, line("second")).await;
    assert_eq!(put(&router, &format!("/jobs/{job}/results/a?attempt=2"), "the second").await, StatusCode::NO_CONTENT);
    let texts = |logs: Vec<runner::LogView>| logs.into_iter().map(|line| line.text).collect::<Vec<_>>();
    assert_eq!(texts(queue.logs(job, 0, 100).await.unwrap()), ["first", "second"]);

    // What comes late, of the attempt before, is not taken for this one's.
    for (path, body) in [("heartbeat", json!({})), ("logs", line("late")), ("finish", json!({ "end": "done" }))] {
        let (status, _) = call(&router, "POST", &format!("/jobs/{job}/{path}?attempt=1"), TOKEN, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
    }
    assert_eq!(put(&router, &format!("/jobs/{job}/results/a?attempt=1"), "late").await, StatusCode::CONFLICT);
    let manifest = queue.results(job).await.unwrap();
    assert_eq!(results.get(job, "a").unwrap().as_ref(), b"the second");
    assert_eq!((manifest[0].sha256.clone(), manifest[0].size), (hex("the second"), 10));

    // Tried again by an operator, attempts count from one again; the logs go on.
    call(&router, "POST", &format!("/jobs/{job}/finish?attempt=2"), TOKEN, json!({ "end": "failed", "error": "x" }))
        .await;
    assert!(queue.retry(job).await.unwrap());
    assert_eq!(claim(&router, &runner).await, 1);
    call(&router, "POST", &format!("/jobs/{job}/logs?attempt=1"), TOKEN, line("third")).await;
    let logs = queue.logs(job, 0, 100).await.unwrap();
    let after = logs[1].seq;
    assert_eq!(texts(logs), ["first", "second", "third"]);
    assert_eq!(texts(queue.logs(job, after, 100).await.unwrap()), ["third"]);
}

on_both!(a_runner_that_does_not_name_its_attempt_goes_on);
async fn a_runner_that_does_not_name_its_attempt_goes_on(db: Db) {
    let (queue, router) = routes(&db, Arc::new(MemoryResults::default()));
    let job = queue.add_now(NewJob::new("process", json!({})).requires(["linux"])).await.unwrap().id;
    let runner = register(&router, &["linux"]).await;
    claim(&router, &runner).await;
    let lines = json!({ "lines": [{ "seq": 1, "stream": "stdout", "text": "x" }] });
    call(&router, "POST", &format!("/jobs/{job}/logs"), TOKEN, lines).await;
    assert_eq!(put(&router, &format!("/jobs/{job}/results/a"), "x").await, StatusCode::NO_CONTENT);
    let (status, _) = call(&router, "POST", &format!("/jobs/{job}/finish"), TOKEN, json!({ "end": "done" })).await;
    assert_eq!((status, queue.logs(job, 0, 10).await.unwrap().len()), (StatusCode::NO_CONTENT, 1));
}

on_both!(a_job_bound_to_accounts_goes_to_no_other);
async fn a_job_bound_to_accounts_goes_to_no_other(db: Db) {
    let (queue, router) = routes(&db, Arc::new(MemoryResults::default()));
    let bound = NewJob::new("process", json!({})).requires(["linux"]).accounts(["service:other", "service:third"]);
    let bound = queue.add_now(bound).await.unwrap().id;
    let view = queue.job(bound).await.unwrap().unwrap();
    assert_eq!(view.requires, Some(vec!["linux".to_owned()]));
    assert_eq!(view.accounts, Some(vec!["service:other".to_owned(), "service:third".to_owned()]));
    let own = queue.add_now(NewJob::new("process", json!({})).accounts(["service:ci"])).await.unwrap().id;
    let everyones = queue.add_now(NewJob::new("process", json!({})).requires(["linux"])).await.unwrap().id;

    // Whatever a runner says of itself: its name or its capabilities.
    let registration =
        |name: &str, capabilities: &[&str]| json!({ "name": name, "capabilities": capabilities, "kinds": ["process"] });
    let (_, runner) =
        call(&router, "POST", "/runners/register", TOKEN, registration("service:other", &["linux", "service:other"]))
            .await;
    let claim = format!("/runners/{}/claim", runner["id"].as_str().unwrap());
    let mut got = Vec::new();
    loop {
        let (status, job) = call(&router, "POST", &claim, TOKEN, json!({})).await;
        if status == StatusCode::NO_CONTENT {
            break;
        }
        got.push(job["id"].as_str().unwrap().parse::<uuid::Uuid>().unwrap());
    }
    got.sort();
    assert_eq!(got, [own, everyones]);
    assert_eq!(queue.job(bound).await.unwrap().unwrap().state, State::Ready);
    // The program's own workers do not take it either.
    assert!(queue.claim(&["process".into()], "w", Duration::from_secs(9)).await.unwrap().is_none());

    let (_, other) = call(&router, "POST", "/runners/register", "other-token", registration("o", &["linux"])).await;
    let claim = format!("/runners/{}/claim", other["id"].as_str().unwrap());
    let (status, job) = call(&router, "POST", &claim, "other-token", json!({})).await;
    assert_eq!((status, job["id"].clone()), (StatusCode::OK, json!(bound)));

    // Bound to nobody, or without being for runners: a mistake, not a job for everyone.
    let nobody = NewJob::new("process", json!({})).accounts(Vec::<String>::new());
    assert!(queue.add_now(nobody).await.is_err());
    let no_runners = NewJob { requires: None, ..NewJob::new("process", json!({})).accounts(["service:ci"]) };
    assert!(queue.add_now(no_runners).await.is_err());
}

/// Answers by what the job's payload says, and writes down whom it was asked for.
#[derive(Default)]
struct Asked(std::sync::Mutex<Vec<(uuid::Uuid, u32, runner::Recipient)>>);

impl runner::Handover for Asked {
    fn hand_over<'a>(
        &'a self,
        job: &'a kernoid_platform::jobs::Claimed,
        to: &'a runner::Recipient,
    ) -> kernoid_platform::jobs::worker::BoxFuture<'a, runner::Handed> {
        self.0.lock().unwrap().push((job.id, job.attempt, to.clone()));
        Box::pin(async move {
            match job.payload["do"].as_str() {
                Some("complete") => {
                    let mut payload = job.payload.clone();
                    payload["token"] = json!(format!("top-secret-{}", job.attempt));
                    runner::Handed::With(payload)
                }
                Some("refuse") => runner::Handed::Refuse { reason: "its secret is gone".into() },
                Some("later") => {
                    runner::Handed::Later { reason: "no secrets now".into(), after: Some(Duration::from_secs(600)) }
                }
                Some("hang") => std::future::pending().await,
                _ => runner::Handed::Unchanged,
            }
        })
    }
}

on_both!(the_program_completes_or_refuses_a_job_as_it_is_handed_out);
async fn the_program_completes_or_refuses_a_job_as_it_is_handed_out(db: Db) {
    let queue = Queue::new(db.clone());
    let asked = Arc::new(Asked::default());
    let options = RunnerOptions {
        // Two seconds for the one that hangs, and time enough for the others on a busy machine.
        lease: Duration::from_secs(3),
        long_poll: Duration::from_secs(10),
        ..RunnerOptions::default()
    };
    let router = runner::router_with_handover(
        queue.clone(),
        Arc::new(StaticTokens::new().with(TOKEN, "service:ci")),
        Arc::new(MemoryResults::default()),
        asked.clone(),
        options,
    );
    let runner = register(&router, &["linux"]).await;
    let add = async |what: &str, priority| {
        let job = NewJob::new("process", json!({ "do": what })).requires(["linux"]).max_attempts(2).priority(priority);
        queue.add_now(job).await.unwrap().id
    };
    let refused = add("refuse", 9).await;
    let later = add("later", 8).await;
    let hangs = add("hang", 7).await;
    let completed = add("complete", 6).await;
    let plain = add("nothing", 5).await;

    // One claim passes over those not handed out.
    let claim = || {
        Request::post(format!("/runners/{runner}/claim"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap()
    };
    let response = router.clone().oneshot(claim()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let job: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!((job["id"].clone(), job["payload"]["token"].clone()), (json!(completed), json!("top-secret-1")));
    let to = runner::Recipient { runner: runner.parse().unwrap(), account: "service:ci".into() };
    assert_eq!(asked.0.lock().unwrap()[0], (refused, 1, to));

    // What was added is nowhere in the queue.
    let view = queue.job(completed).await.unwrap().unwrap();
    assert_eq!((view.state, view.payload), (State::Running, json!({ "do": "complete" })));
    assert!(!format!("{:?}", queue.list(&JobFilter::default()).await.unwrap()).contains("top-secret"));
    assert!(!format!("{:?}", runner::Handed::With(json!("top-secret"))).contains("top-secret"));

    let ended = async |id| {
        let view = queue.job(id).await.unwrap().unwrap();
        (view.state, view.attempts, view.last_error.unwrap_or_default())
    };
    assert_eq!(ended(refused).await, (State::Failed, 1, "its secret is gone".to_owned()));
    assert_eq!(ended(later).await, (State::Ready, 1, "no secrets now".to_owned()));
    assert!(queue.job(later).await.unwrap().unwrap().run_at > jiff::Timestamp::now() + Duration::from_secs(300));
    let (state, _, error) = ended(hangs).await;
    assert_eq!((state, error.as_str()), (State::Ready, "the program took too long to hand the job over"));
    assert_eq!(queue.job(plain).await.unwrap().unwrap().state, State::Ready);

    // The next attempt asks again, and so does an operator's retry of a refused job.
    let retry = json!({ "end": "retry", "reason": "network", "after_seconds": 0 });
    call(&router, "POST", &format!("/jobs/{completed}/finish?attempt=1"), TOKEN, retry).await;
    assert!(queue.cancel(hangs).await.unwrap() && queue.cancel(plain).await.unwrap());
    let (_, job) = call(&router, "POST", &format!("/runners/{runner}/claim"), TOKEN, json!({})).await;
    assert_eq!((job["id"].clone(), job["payload"]["token"].clone()), (json!(completed), json!("top-secret-2")));
    assert!(queue.retry(refused).await.unwrap());
    let (status, _) = call(&router, "POST", &format!("/runners/{runner}/claim"), TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(asked.0.lock().unwrap().iter().filter(|(id, ..)| *id == refused).count(), 2);
}

/// Whoever sends the token, until told otherwise.
struct Door(std::sync::Mutex<Result<Option<String>, runner::Unavailable>>);

impl runner::Runners for Door {
    fn account<'a>(
        &'a self,
        _: &'a axum::http::HeaderMap,
    ) -> kernoid_platform::jobs::worker::BoxFuture<'a, Result<Option<String>, runner::Unavailable>> {
        let account = self.0.lock().unwrap().clone();
        Box::pin(async move { account })
    }
}

on_both!(a_runner_that_lost_its_role_while_it_waited_gets_no_job);
async fn a_runner_that_lost_its_role_while_it_waited_gets_no_job(db: Db) {
    let queue = Queue::new(db.clone());
    let door = Arc::new(Door(std::sync::Mutex::new(Ok(Some("service:ci".into())))));
    let asked = Arc::new(Asked::default());
    let options = RunnerOptions { long_poll: Duration::from_secs(20), ..RunnerOptions::default() };
    let results = Arc::new(MemoryResults::default());
    let router = runner::router_with_handover(queue.clone(), door.clone(), results, asked.clone(), options);
    let id = register(&router, &["linux"]).await;
    let claim = format!("/runners/{id}/claim");
    for (now, status) in
        [(Ok(None), StatusCode::UNAUTHORIZED), (Err(runner::Unavailable), StatusCode::SERVICE_UNAVAILABLE)]
    {
        let waiting = {
            let (router, claim) = (router.clone(), claim.clone());
            tokio::spawn(async move { call(&router, "POST", &claim, TOKEN, json!({})).await })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        *door.0.lock().unwrap() = now;
        let job = queue.add_now(NewJob::new("process", json!({ "do": "complete" })).requires(["linux"])).await.unwrap();
        assert_eq!(waiting.await.unwrap().0, status);
        // As if it had not been claimed, and the program was not asked for its secret.
        let view = queue.job(job.id).await.unwrap().unwrap();
        assert_eq!((view.state, view.attempts, view.worker), (State::Ready, 0, None));
        assert!(asked.0.lock().unwrap().is_empty());
        *door.0.lock().unwrap() = Ok(Some("service:ci".into()));
        assert_eq!(call(&router, "POST", &claim, TOKEN, json!({})).await.1["attempt"], json!(1));
        asked.0.lock().unwrap().clear();
    }
}

on_both!(the_job_of_a_runner_that_is_gone_goes_to_the_next);
async fn the_job_of_a_runner_that_is_gone_goes_to_the_next(db: Db) {
    let queue = Queue::new(db.clone());
    let options =
        RunnerOptions { lease: Duration::from_secs(1), long_poll: Duration::from_secs(10), ..RunnerOptions::default() };
    let tokens = Arc::new(StaticTokens::new().with(TOKEN, "service:ci"));
    let router = runner::router(queue.clone(), tokens, Arc::new(MemoryResults::default()), options);
    let job = queue.add_now(NewJob::new("process", json!({})).requires(["linux"]).max_attempts(2)).await.unwrap().id;
    let gone = register(&router, &["linux"]).await;
    assert_eq!(claim(&router, &gone).await, 1);
    // No worker runs, and no heartbeat comes: the next runner gets it.
    let next = register(&router, &["linux"]).await;
    assert_eq!(claim(&router, &next).await, 2);
    let view = queue.job(job).await.unwrap().unwrap();
    assert_eq!((view.state, view.worker), (State::Running, Some(format!("runner:{next}"))));
}
