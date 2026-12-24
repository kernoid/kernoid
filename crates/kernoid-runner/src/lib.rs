// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-runner`: runs jobs of a program's queue on another machine (KPR 0018, 4.3) – it registers with its
//! capabilities, claims jobs by a long poll, keeps them with heartbeats, sends their output as logs, puts the files they
//! name as results and ends them.
//!
//! A job's kind is its execution kind, and its payload says what to run ([`exec::Spec`]):
//!
//! - `process` – a command in a fresh working directory, with a cleared environment (only `PATH`, `HOME` – the working
//!   directory – and the job's own variables), limits of time and output; for trusted work.
//! - `container` – an OCI image run through a tool present on the machine (`podman` or `docker`), the working directory
//!   mounted at `/work`, without network unless the job asks for it.
//!
//! A job ends with its command: when it exits, takes too long, is cancelled or the runner stops, everything it started is
//! told to end (`SIGTERM` to its process group), killed after five seconds, and its container removed.

pub mod client;
pub mod exec;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kernoid_config::error;
use kernoid_config::{bail, format_err};
use tokio_util::sync::CancellationToken;

pub use client::{Client, Credentials, RunnerJob};

/// How a runner is set up.
#[derive(Debug, Clone)]
pub struct Config {
    pub name: String,
    pub capabilities: Vec<String>,
    /// `process`, `container`.
    pub kinds: Vec<String>,
    /// Working directories of jobs are made below it, one per job, and removed after it – those of a runner that was
    /// killed when the next one starts. Several runners may share it.
    pub work_dir: PathBuf,
    /// The tool that runs containers: `podman` or `docker`.
    pub container_tool: Option<String>,
    /// Jobs run at the same time.
    pub concurrency: usize,
    /// The most output of a job sent as its log; more is dropped (and said once).
    pub max_log: usize,
}

/// Registers, then claims and runs jobs until `shutdown`; a running job is ended with it and given back to the queue.
pub async fn run(client: Client, config: Config, shutdown: CancellationToken) -> error::Result<()> {
    if config.kinds.iter().any(|kind| kind == "container") && config.container_tool.is_none() {
        bail!("a runner of containers needs a container tool (--container-tool podman|docker)");
    }
    exec::prepare_work_dir(&config.work_dir).map_err(|error| format_err!("{error}"))?;
    // Held until the last job ended.
    let _held = match exec::hold_work_dir(&config.work_dir, config.container_tool.as_deref()).await {
        Ok(held) => Some(held),
        Err(error) => {
            // A file system without locks, say: jobs run all the same.
            tracing::warn!(%error, "what killed runners left in the working directory is not looked for");
            None
        }
    };
    let id = client.register(&config).await?;
    tracing::info!(%id, name = config.name, "registered");
    let client = Arc::new(client);
    let config = Arc::new(config);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..config.concurrency.max(1) {
        let (client, config, shutdown) = (client.clone(), config.clone(), shutdown.clone());
        tasks.spawn(async move { claim_loop(&client, &config, id, &shutdown).await });
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn claim_loop(client: &Client, config: &Config, id: uuid::Uuid, shutdown: &CancellationToken) {
    let mut pause = Duration::from_secs(1);
    loop {
        let claimed = tokio::select! {
            _ = shutdown.cancelled() => return,
            claimed = client.claim(id) => claimed,
        };
        match claimed {
            Ok(Some(job)) => {
                pause = Duration::from_secs(1);
                exec::run_job(client, config, job, shutdown).await;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "claiming a job");
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(pause) => {}
                }
                pause = (pause * 2).min(Duration::from_secs(60));
            }
        }
    }
}
