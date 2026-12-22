// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runner against the routes of `kernoid_platform::jobs` on a real queue (set `DATABASE_URL` as for the other crates).

use std::sync::Arc;
use std::time::Duration;

use kernoid_platform::jobs::kernoid_jobs::{NewJob, State};
use kernoid_platform::jobs::runner::{self, MemoryResults, RunnerOptions, StaticTokens};
use kernoid_platform::jobs::{JobRef, Queue};
use kernoid_runner::{Client, Config};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "a-token-for-the-runner";

async fn serve(queue: &Queue, results: Arc<MemoryResults>) -> String {
    let routes = runner::router(
        queue.clone(),
        Arc::new(StaticTokens::new().with(TOKEN, "service:test")),
        results,
        RunnerOptions {
            lease: Duration::from_secs(3),
            long_poll: Duration::from_millis(500),
            ..RunnerOptions::default()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, routes).await });
    format!("http://127.0.0.1:{}", address.port())
}

fn config(dir: &std::path::Path) -> Config {
    Config {
        name: "test".into(),
        capabilities: vec!["unix".into()],
        kinds: vec!["process".into()],
        work_dir: dir.to_owned(),
        container_tool: None,
        concurrency: 2,
        max_log: 1024 * 1024,
    }
}

async fn until_ended(queue: &Queue, job: &JobRef) -> State {
    for _ in 0..200 {
        let state = queue.job(job.id).await.unwrap().unwrap().state;
        if !matches!(state, State::Ready | State::Running) {
            return state;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the job did not end");
}

fn process(payload: Value) -> NewJob {
    NewJob::new("process", payload).requires(["unix"]).max_attempts(1)
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn processes_run_with_logs_results_and_their_end(pool: PgPool) {
    let queue = Queue::new(pool);
    let results = Arc::new(MemoryResults::default());
    let url = serve(&queue, results.clone()).await;
    let work = std::env::temp_dir().join(format!("kernoid-runner-test-{}-{}", std::process::id(), jiff_free_nanos()));

    let good = queue
        .add_now(process(json!({
            "command": ["sh", "-c", "echo hello; echo warn >&2; echo \"$GREETING\" > out.txt; echo \"home=$HOME\""],
            "env": { "GREETING": "from the job" },
            "results": ["out.txt"],
        })))
        .await
        .unwrap();
    let failing = queue.add_now(process(json!({ "command": ["sh", "-c", "exit 3"] }))).await.unwrap();
    let slow = queue.add_now(process(json!({ "command": ["sleep", "30"], "timeout_seconds": 1 }))).await.unwrap();
    let missing = queue.add_now(process(json!({ "command": ["true"], "results": ["nothing.txt"] }))).await.unwrap();
    let invalid = queue.add_now(process(json!({ "command": ["true"], "results": ["../x"] }))).await.unwrap();

    let shutdown = CancellationToken::new();
    let runner = tokio::spawn(kernoid_runner::run(
        Client::new(&url, kernoid_runner::Credentials::Token(TOKEN.into())).unwrap(),
        config(&work),
        shutdown.clone(),
    ));

    assert_eq!(until_ended(&queue, &good).await, State::Done);
    assert_eq!(results.get(good.id, "out.txt").unwrap().as_ref(), b"from the job\n");
    let logs = queue.logs(good.id, 0, 100).await.unwrap();
    let texts: Vec<_> = logs.iter().map(|line| (line.stream.as_str(), line.text.as_str())).collect();
    assert!(texts.contains(&("stdout", "hello")), "{texts:?}");
    assert!(texts.contains(&("stderr", "warn")), "{texts:?}");
    // HOME is the job's working directory.
    assert!(
        texts.iter().any(|(_, text)| text.starts_with("home=") && text.contains("kernoid-runner-test-")),
        "{texts:?}"
    );
    assert!(texts.iter().any(|(stream, text)| *stream == "event" && text.starts_with("ended")));

    assert_eq!(until_ended(&queue, &failing).await, State::Failed);
    assert_eq!(queue.job(failing.id).await.unwrap().unwrap().last_error.as_deref(), Some("exit status 3"));
    assert_eq!(until_ended(&queue, &slow).await, State::Failed);
    assert!(queue.job(slow.id).await.unwrap().unwrap().last_error.unwrap().starts_with("timed out"));
    assert_eq!(until_ended(&queue, &missing).await, State::Failed);
    assert_eq!(until_ended(&queue, &invalid).await, State::Failed);

    // A cancelled job is stopped through its heartbeat.
    let long = queue.add_now(process(json!({ "command": ["sleep", "30"] }))).await.unwrap();
    for _ in 0..100 {
        if queue.job(long.id).await.unwrap().unwrap().state == State::Running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(queue.cancel(long.id).await.unwrap());
    assert_eq!(until_ended(&queue, &long).await, State::Cancelled);

    shutdown.cancel();
    runner.await.unwrap().unwrap();
    // Every job's working directory is gone.
    assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    let _ = std::fs::remove_dir(&work);
}

fn jiff_free_nanos() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}
