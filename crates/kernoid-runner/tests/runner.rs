// SPDX-License-Identifier: AGPL-3.0-or-later
//! The runner against the routes of `kernoid_platform::jobs` on a real queue (set `DATABASE_URL` as for the other crates).

use std::sync::Arc;
use std::time::Duration;

use kernoid_platform::jobs::kernoid_jobs::{NewJob, State};
use kernoid_platform::jobs::runner::{self, MemoryResults, RunnerOptions, StaticTokens};
use kernoid_platform::jobs::{JobRef, Queue};
use kernoid_runner::{Client, Config};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "a-token-for-the-runner";

/// What serves the runner, with connections of its own: sqlx gives the tests of a program 20 together, and as each takes
/// up to five here, they would hold some and wait for others, 30 seconds at a time.
struct Server {
    pool: PgPool,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    /// Lets go of the test's database, which is removed next.
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
        self.pool.close().await;
    }
}

async fn serve(of_test: PgPool, results: Arc<dyn runner::Results>) -> (Queue, String, Server) {
    let connect = (*of_test.connect_options()).clone();
    of_test.close().await;
    let pool = PgPoolOptions::new().max_connections(5).connect_with(connect).await.unwrap();
    let queue = Queue::new(pool.clone());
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
    let task = tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    (queue, format!("http://127.0.0.1:{}", address.port()), Server { pool, task })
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
    let results = Arc::new(MemoryResults::default());
    let (queue, url, server) = serve(pool, results.clone()).await;
    let work = std::env::temp_dir().join(format!("kernoid-runner-test-{}", uuid::Uuid::now_v7()));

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
    server.stop().await;
}

/// A runner of a queue, its working directory and what stops it.
struct Running {
    queue: Queue,
    results: Arc<MemoryResults>,
    work: std::path::PathBuf,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    server: Server,
}

impl Running {
    async fn start(pool: PgPool, change: impl FnOnce(&mut Config)) -> Running {
        let results = Arc::new(MemoryResults::default());
        Running::with_results(pool, results.clone(), results, change).await
    }

    async fn with_results(
        pool: PgPool,
        served: Arc<dyn runner::Results>,
        results: Arc<MemoryResults>,
        change: impl FnOnce(&mut Config),
    ) -> Running {
        let (queue, url, server) = serve(pool, served).await;
        let name = format!("kernoid-runner-test-{}", uuid::Uuid::now_v7());
        let work = std::env::temp_dir().join(name);
        std::fs::create_dir(&work).unwrap();
        let mut config = config(&work.join("jobs"));
        change(&mut config);
        let shutdown = CancellationToken::new();
        let client = Client::new(&url, kernoid_runner::Credentials::Token(TOKEN.into())).unwrap();
        let stop = shutdown.clone();
        let task = tokio::spawn(async move { kernoid_runner::run(client, config, stop).await.unwrap() });
        Running { queue, results, work, shutdown, task, server }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
        assert_eq!(std::fs::read_dir(self.work.join("jobs")).unwrap().count(), 0, "a working directory is left");
        std::fs::remove_dir_all(&self.work).unwrap();
        self.server.stop().await;
    }

    async fn error(&self, job: &JobRef) -> String {
        self.queue.job(job.id).await.unwrap().unwrap().last_error.unwrap_or_default()
    }

    /// Waits until a file is there, and reads it.
    async fn read(&self, name: &str) -> String {
        for _ in 0..200 {
            if let Ok(text) = std::fs::read_to_string(self.work.join(name))
                && !text.is_empty()
            {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no {name}");
    }

    /// Whether the process whose id a job wrote to a file is gone.
    async fn gone(&self, name: &str) -> bool {
        let pid = self.read(name).await.trim().to_owned();
        for _ in 0..40 {
            let mut alive = std::process::Command::new("kill");
            alive.args(["-0", &pid]).stderr(std::process::Stdio::null());
            if !alive.status().unwrap().success() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }
}

fn script(work: &std::path::Path, text: &str) -> Value {
    json!({ "command": ["sh", "-c", text], "env": { "OUT": work } })
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_time_limit_ends_everything_the_job_started(pool: PgPool) {
    let runner = Running::start(pool, |_| {}).await;
    let mut slow = script(&runner.work, "sleep 611 & echo $! > \"$OUT/child\"; sleep 612; true");
    slow["timeout_seconds"] = json!(1);
    let started = std::time::Instant::now();
    let slow = runner.queue.add_now(process(slow)).await.unwrap();
    assert_eq!(until_ended(&runner.queue, &slow).await, State::Failed);
    assert!(started.elapsed() < Duration::from_secs(9), "{:?}", started.elapsed());
    assert!(runner.error(&slow).await.starts_with("timed out"));
    assert!(runner.gone("child").await);

    // One that does not listen is killed after its grace.
    let mut deaf = script(&runner.work, "trap '' TERM; echo $$ > \"$OUT/deaf\"; while :; do sleep 1; done");
    deaf["timeout_seconds"] = json!(1);
    let deaf = runner.queue.add_now(process(deaf)).await.unwrap();
    assert_eq!(until_ended(&runner.queue, &deaf).await, State::Failed);
    assert!(runner.gone("deaf").await);
    runner.stop().await;
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn cancelling_ends_everything_the_job_started(pool: PgPool) {
    let runner = Running::start(pool, |_| {}).await;
    let text = "sleep 621 & echo $! > \"$OUT/child\"; trap 'echo told > \"$OUT/told\"; exit 1' TERM; wait; sleep 622";
    let job = runner.queue.add_now(process(script(&runner.work, text))).await.unwrap();
    runner.read("child").await;
    assert!(runner.queue.cancel(job.id).await.unwrap());
    assert_eq!(until_ended(&runner.queue, &job).await, State::Cancelled);
    assert!(runner.gone("child").await);
    // Told first, so that it can clean up.
    assert_eq!(runner.read("told").await, "told\n");
    runner.stop().await;
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn what_outlives_the_command_ends_with_the_job(pool: PgPool) {
    let runner = Running::start(pool, |_| {}).await;
    let text = "sleep 631 & echo $! > \"$OUT/daemon\"; echo last words";
    let job = runner.queue.add_now(process(script(&runner.work, text))).await.unwrap();
    assert_eq!(until_ended(&runner.queue, &job).await, State::Done);
    assert!(runner.gone("daemon").await);
    let logs = runner.queue.logs(job.id, 0, 100).await.unwrap();
    assert!(logs.iter().any(|line| line.text == "last words"), "{logs:?}");
    runner.stop().await;
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_stopping_runner_gives_its_jobs_back(pool: PgPool) {
    let runner = Running::start(pool, |_| {}).await;
    let text = "sleep 641 & echo $! > \"$OUT/child\"; wait";
    let job = process(script(&runner.work, text)).max_attempts(2);
    let job = runner.queue.add_now(job).await.unwrap();
    runner.read("child").await;
    let queue = runner.queue.clone();
    assert!(runner.gone_after_stop().await);
    let view = queue.job(job.id).await.unwrap().unwrap();
    assert_eq!((view.state, view.worker, view.last_error.as_deref()), (State::Ready, None, Some("the runner stopped")));
}

impl Running {
    async fn gone_after_stop(mut self) -> bool {
        self.shutdown.cancel();
        (&mut self.task).await.unwrap();
        let gone = self.gone("child").await;
        std::fs::remove_dir_all(&self.work).unwrap();
        gone
    }
}

/// A `docker` that writes down how it was called and with what environment. Its `run` waits like the real client.
const DOCKER: &str = r#"#!/bin/sh
out="$(dirname "$0")"
echo "$@" >> "$out/calls"
case "$1" in
run)
    env > "$out/environment"
    for arg in "$@"; do last="$arg"; done
    if [ "$last" = quick ]; then exit 0; fi
    trap 'exit 143' TERM
    sleep 651 &
    echo started > "$out/started"
    wait
    ;;
rm) echo "$3" > "$out/removed" ;;
esac
"#;

#[cfg(unix)]
fn fake_docker(config: &mut Config) {
    use std::os::unix::fs::PermissionsExt;
    let tool = config.work_dir.parent().unwrap().join("docker");
    std::fs::write(&tool, DOCKER).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    config.container_tool = Some(tool.display().to_string());
    config.kinds = vec!["container".into()];
}

#[cfg(unix)]
#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_containers_secrets_are_on_no_command_line(pool: PgPool) {
    let runner = Running::start(pool, fake_docker).await;
    let key = "-----BEGIN KEY-----\nsecret-lines\n-----END KEY-----";
    let job = NewJob::new(
        "container",
        json!({
            "image": "alpine", "command": ["quick"],
            "env": { "TOKEN": "secret-token", "KEY": key, "LD_PRELOAD": "/secret-library", "PATH": "/secret-path" },
        }),
    );
    let job = runner.queue.add_now(job.requires(["unix"]).max_attempts(1)).await.unwrap();
    assert_eq!(until_ended(&runner.queue, &job).await, State::Done);
    let calls = runner.read("calls").await;
    assert!(!calls.contains("secret"), "{calls}");
    assert!(calls.contains("--env TOKEN") && calls.contains("--env KEY"), "{calls}");
    let environment = runner.read("environment").await;
    assert!(environment.contains("TOKEN=secret-token") && environment.contains("secret-lines"), "{environment}");
    // What would steer the client itself does not reach it.
    assert!(!environment.contains("secret-library") && !environment.contains("secret-path"), "{environment}");
    runner.stop().await;
}

#[cfg(unix)]
#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_container_is_removed_when_its_job_is_stopped(pool: PgPool) {
    let runner = Running::start(pool, fake_docker).await;
    let container = |payload| NewJob::new("container", payload).requires(["unix"]).max_attempts(1);
    let slow = json!({ "image": "alpine", "command": ["slow"], "timeout_seconds": 1 });
    let slow = runner.queue.add_now(container(slow)).await.unwrap();
    assert_eq!(until_ended(&runner.queue, &slow).await, State::Failed);
    let name = format!("kernoid-runner-{}-1", slow.id);
    assert_eq!(runner.read("removed").await.trim(), name);
    assert!(runner.read("calls").await.contains(&format!("--name {name} ")));

    std::fs::remove_file(runner.work.join("started")).unwrap();
    std::fs::remove_file(runner.work.join("removed")).unwrap();
    let cancelled = runner.queue.add_now(container(json!({ "image": "alpine", "command": ["slow"] }))).await.unwrap();
    runner.read("started").await;
    assert!(runner.queue.cancel(cancelled.id).await.unwrap());
    assert_eq!(until_ended(&runner.queue, &cancelled).await, State::Cancelled);
    assert_eq!(runner.read("removed").await.trim(), format!("kernoid-runner-{}-1", cancelled.id));
    runner.stop().await;
}

/// Storage that takes longer than a lease.
struct Slow(Arc<MemoryResults>);

impl runner::Results for Slow {
    fn put<'a>(
        &'a self,
        job: uuid::Uuid,
        name: &'a str,
        bytes: bytes::Bytes,
    ) -> kernoid_platform::jobs::worker::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            self.0.put(job, name, bytes).await
        })
    }
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_job_is_kept_until_its_last_result_is_sent(pool: PgPool) {
    let results = Arc::new(MemoryResults::default());
    let runner = Running::with_results(pool, Arc::new(Slow(results.clone())), results, |_| {}).await;
    let payload = json!({ "command": ["sh", "-c", "echo x > out.txt"], "results": ["out.txt"] });
    let job = runner.queue.add_now(process(payload)).await.unwrap();
    // The lease is three seconds; whoever takes back lost ones finds none.
    let mut reclaimed = 0;
    while runner.queue.job(job.id).await.unwrap().unwrap().state != State::Done {
        reclaimed += runner.queue.reclaim().await.unwrap();
        assert_eq!(reclaimed, 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(runner.results.get(job.id, "out.txt").is_some());
    runner.stop().await;
}

#[cfg(unix)]
#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn a_result_is_a_file_of_the_working_directory(pool: PgPool) {
    let runner = Running::start(pool, |_| {}).await;
    std::fs::write(runner.work.join("of-the-machine"), "private").unwrap();
    for text in ["ln -s \"$OUT/of-the-machine\" out.txt", "ln -s \"$OUT\" dir", "mkfifo out.txt"] {
        let mut payload = script(&runner.work, text);
        payload["results"] = json!([if text.ends_with("dir") { "dir/of-the-machine" } else { "out.txt" }]);
        let job = runner.queue.add_now(process(payload)).await.unwrap();
        assert_eq!(until_ended(&runner.queue, &job).await, State::Failed, "{text}");
        assert!(runner.queue.results(job.id).await.unwrap().is_empty());
    }
    runner.stop().await;
}

#[sqlx::test(migrator = "kernoid_platform::jobs::MIGRATOR")]
async fn output_without_line_breaks_arrives_in_bounded_lines(pool: PgPool) {
    let runner = Running::start(pool, |_| {}).await;
    let text = "i=0; while [ $i -lt 400 ]; do printf '%01000d' $i; i=$((i+1)); done; printf '\\nend'";
    let job = runner.queue.add_now(process(json!({ "command": ["sh", "-c", text] }))).await.unwrap();
    assert_eq!(until_ended(&runner.queue, &job).await, State::Done);
    let logs = runner.queue.logs(job.id, 0, 1000).await.unwrap();
    let texts: Vec<&str> = logs.iter().filter(|line| line.stream == "stdout").map(|line| line.text.as_str()).collect();
    assert_eq!(texts.last(), Some(&"end"));
    assert!(texts.iter().all(|text| text.len() <= runner::MAX_LINE));
    assert_eq!(texts[..texts.len() - 1].iter().map(|text| text.len()).sum::<usize>(), 400_000);
    runner.stop().await;
}
