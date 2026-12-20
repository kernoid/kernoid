// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runners' protocol against PostgreSQL (KPR 0018, 4), through its routes.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kernoid_platform::queue::kernoid_jobs::{NewJob, State};
use kernoid_platform::queue::runner::{self, MemoryResults, RunnerOptions, StaticTokens};
use kernoid_platform::queue::{JobFilter, Queue};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const TOKEN: &str = "runner-token-of-the-test";

fn routes(pool: &PgPool, results: Arc<MemoryResults>) -> (Queue, Router) {
    let queue = Queue::new(pool.clone());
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_runner_takes_a_job_it_can_run_and_ends_it(pool: PgPool) {
    let results = Arc::new(MemoryResults::default());
    let (queue, router) = routes(&pool, results.clone());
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn strangers_and_other_accounts_are_refused(pool: PgPool) {
    let (queue, router) = routes(&pool, Arc::new(MemoryResults::default()));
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn cancelling_retrying_and_failing_through_a_runner(pool: PgPool) {
    let (queue, router) = routes(&pool, Arc::new(MemoryResults::default()));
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

#[sqlx::test(migrator = "kernoid_platform::queue::MIGRATOR")]
async fn a_waiting_claim_is_woken_by_a_new_job(pool: PgPool) {
    let queue = Queue::new(pool.clone());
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
