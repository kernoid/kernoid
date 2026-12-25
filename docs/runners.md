---
title: Runners
nav_order: 8.72
permalink: /runners/
---

# Runners

A program built on kernoid can hand jobs to other machines – with other tools, another architecture, other trust.
`kernoid-runner` runs on such a machine: it asks the program for jobs, runs each as a process or in a container, and
sends back its output, its results and how it ended ([KPR 0018](https://github.com/kernoid/kernoid/blob/main/kpr/0018-jobs.md), 4).
It connects to the program, never the other way round: it needs no open port.

## The program's side

The program keeps the queue in its own database and serves the runners' routes:

```toml
[dependencies]
axum = "0.8"
kernoid-auth = "0.10.1"
kernoid-platform = { version = "0.10.1", features = ["service-accounts"] }   # brings the feature jobs
serde_json = "1"
sqlx = { version = "0.9", features = ["postgres", "runtime-tokio"] }
tokio = { version = "1", features = ["fs", "macros", "net", "rt-multi-thread"] }
toml = "1"
tracing-subscriber = "0.3"
uuid = "1"
```

```rust
use std::{path::PathBuf, sync::Arc};

use axum::{Router, body::Bytes};
use kernoid_auth::relying::{RelyingParty, Settings};
use kernoid_platform::jobs::{
    self, Queue,
    kernoid_db::Db,
    kernoid_jobs::NewJob,
    runner::{self, Results, RunnerOptions, ServiceAccounts},
    worker::BoxFuture,
};
use serde_json::json;

/// Keeps the files that jobs send as their results.
struct Files(PathBuf);

impl Results for Files {
    fn put<'a>(&'a self, job: uuid::Uuid, name: &'a str, bytes: Bytes) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let dir = self.0.join(job.to_string());
            tokio::fs::create_dir_all(&dir).await.map_err(|error| error.to_string())?;
            tokio::fs::write(dir.join(name), bytes).await.map_err(|error| error.to_string())
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init(); // the program's log
    let db = Db::from(sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?);
    jobs::migrate(&db).await?; // makes the tables of the queue, as their owner
    let queue = Queue::new(db);

    // The login of the program, a confidential application of the project whose role `runner` counts.
    let settings: Settings = toml::from_str(&std::fs::read_to_string("login.toml")?)?;
    let runners = Arc::new(ServiceAccounts::new(RelyingParty::new(settings)?));
    let results = Arc::new(Files("results".into()));
    let app =
        Router::new().nest("/queue", runner::router(queue.clone(), runners, results, RunnerOptions::default()));

    let job = json!({
        "image": "docker.io/library/alpine:3.22",
        "command": ["sh", "-c", "uname -a | tee system.txt"],
        "results": ["system.txt"],
        "timeout_seconds": 600,
    });
    queue.add_now(NewJob::new("container", job).requires(["linux-arm64"]).max_attempts(3)).await?;

    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:8112").await?, app).await?;
    Ok(())
}
```

`login.toml` is the program's login as in [Building on kernoid]({{ '/building-on-kernoid/' | relative_url }}#beside-kernoid-kernoid-auth),
with its `client_secret`. At every request the program asks kernoid whether the account is active and holds the project
role `runner` – also after a runner waited for a job, before it gets one. A token that is not good is answered `401`;
if kernoid cannot be asked, `503` with a warning in the program's log. A runner that is running comes again then; one
that is just starting ends, for the service manager to start it again. Is it `401` although the account has the role, the
program's application most likely belongs to another project: its log says why a token was not taken. Without kernoid,
`runner::StaticTokens` takes tokens the operator hands out.

A job goes to a runner that has every capability it `requires` and runs its kind; `requires([])` is for any runner, a
job without `requires` for the program's own `Worker`. A runner that is gone loses its job when the lease ends (a
minute; `RunnerOptions::lease`): the routes put it back as others ask for jobs. A program with schedules, or one that
wants old jobs removed, runs a `Worker` somewhere, too.

## Set up a runner

In kernoid, add the role `runner` to the program's project, make a [service
account]({{ '/login/' | relative_url }}#service-accounts) with a secret, and give it the role – in the
web app's administration, or over the API with an administrator's `$ADMIN` token:

```sh
kernoid account add-service "$TENANT" --name "Runner 1"      # prints the account's id
kernoid account service-secret add "$ACCOUNT"                # prints the secret, once
API=https://id.example.org/v1/projects/$PROJECT
curl -X PUT -H "authorization: Bearer $ADMIN" "$API/roles/runner" \
  -H 'content-type: application/json' -d '{"display_name": "Runs jobs"}'
curl -X PUT -H "authorization: Bearer $ADMIN" "$API/authorizations/runner/account/$ACCOUNT"
```

On the machine, install the runner with a Rust toolchain and start it as a user of its own:

```sh
cargo install kernoid-runner --root /usr/local
kernoid-runner --url https://ci.example.org/queue --issuer https://id.example.org \
  --client-id "$ACCOUNT" --project "$PROJECT" --secret-file /etc/kernoid-runner/secret \
  --name builder-1 --capability linux-arm64 --kind process,container --container-tool podman \
  --work-dir /var/lib/kernoid-runner
```

| Option | Default | Meaning |
|---|---|---|
| `--url` | – | where the program serves the routes; `KERNOID_RUNNER_URL` |
| `--issuer`, `--client-id`, `--project` | – | the service account; `KERNOID_RUNNER_ISSUER`, `…_CLIENT_ID`, `…_PROJECT` |
| `--secret-file` | – | its secret; else `KERNOID_RUNNER_SECRET` |
| `--token-file` | – | instead of a service account: a token the operator handed out; else `KERNOID_RUNNER_TOKEN` |
| `--name` | `runner` | what the operator sees |
| `--capability` | none | what the machine offers, repeated or separated by commas |
| `--kind` | `process` | `process`, `container`, or both |
| `--container-tool` | – | `podman` or `docker`; needed for `container` |
| `--work-dir` | a directory of the user's in the system's temporary one | where the jobs' directories are; it belongs to the runner's user or root, and nobody else may write in it |
| `--concurrency` | `1` | jobs at the same time |
| `--max-log` | `16777216` | the most bytes of a job's output that are sent |

As a service of systemd:

```ini
[Unit]
Description=kernoid-runner
Wants=network-online.target
After=network-online.target

[Service]
User=kernoid-runner
StateDirectory=kernoid-runner
EnvironmentFile=/etc/kernoid-runner/env
ExecStart=/usr/local/bin/kernoid-runner --kind process --work-dir /var/lib/kernoid-runner
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

`env` holds the variables of the table, readable for root alone. Stopping the runner (`SIGTERM`) ends its jobs and
gives them back to the queue. One that is killed cannot: the program takes its jobs back when the lease ends, systemd ends
what it had started, and the next runner that starts in the same directory removes what is left there – the jobs'
directories and their containers – unless another one is still working in it.

## What a job says

The payload of a job is JSON; a field that is not in this table fails the job.

| Field | Kind | Meaning |
|---|---|---|
| `command` | both | the program and its arguments, as a list – no shell unless it names one. A `process` needs it; in a container it follows the image, and without it the image's own runs |
| `env` | both | variables, by name. A process has these, `PATH` and `HOME` (its directory), nothing else of the runner's; none is on a command line |
| `timeout_seconds` | both | default 3600, at most 86400 – more fails the job; then everything it started is ended |
| `results` | both | files of the working directory, by relative path, that are sent when the command succeeded; one that is missing fails the job. In the program's storage `/` becomes `_`; at most 256 MiB each |
| `image` | `container` | the image, best by digest; needed |
| `network` | `container` | `true` for a network; default none |
| `memory` | `container` | a limit as the tool takes it, `"512m"` |
| `cpus` | `container` | a limit as the tool takes it, `"1.5"` |

What is for a `container` alone fails a `process`: it has no limits of its own.

Every attempt begins in an empty directory – in a container it is `/work` –, which is removed with it. The exit status
0 is success; any other is a failure and is not tried again. A job whose runner stopped or was lost is, up to `max_attempts`.

`process` is for work that is trusted: it runs as the runner's user and can read what that user reads, the runner's own
credentials included. Everything else belongs in a container. What must not lie in the queue, like a secret, is added
when the job is handed out ([Jobs, schedules and runners]({{ '/building-on-kernoid/' | relative_url }}#jobs-schedules-and-runners)).
