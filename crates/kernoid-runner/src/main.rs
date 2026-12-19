// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-runner`: runs jobs of a program's queue on this machine (RFC 0018, 6). The service account's token comes
//! from `KERNOID_RUNNER_TOKEN` or a file – never from an argument.

use std::path::PathBuf;

use clap::Parser;
use kernoid_runner::{Client, Config, exec};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(version, about = "Runs jobs of a kernoid queue: processes and containers")]
struct Args {
    /// Where the program serves the runners' routes (`https://ci.example.org/queue`).
    #[arg(long, env = "KERNOID_RUNNER_URL")]
    url: String,
    /// A file holding the service account's token (else `KERNOID_RUNNER_TOKEN`).
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// The runner's name, as the operator sees it.
    #[arg(long, default_value = "runner")]
    name: String,
    /// What this machine offers – jobs whose `requires` these hold come here (repeat, or separate by commas).
    #[arg(long = "capability", value_delimiter = ',')]
    capabilities: Vec<String>,
    /// The execution kinds: `process`, `container`.
    #[arg(long = "kind", value_delimiter = ',', default_value = "process")]
    kinds: Vec<String>,
    /// `podman` or `docker`, for the kind `container`.
    #[arg(long)]
    container_tool: Option<String>,
    /// Below it, a working directory per job.
    #[arg(long)]
    work_dir: Option<PathBuf>,
    /// Jobs at the same time.
    #[arg(long, default_value_t = 1)]
    concurrency: usize,
    /// The most bytes of a job's output sent as its log.
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    max_log: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let token = match &args.token_file {
        Some(file) => std::fs::read_to_string(file)?.trim().to_owned(),
        None => std::env::var("KERNOID_RUNNER_TOKEN")
            .map_err(|_| anyhow::anyhow!("no token: set KERNOID_RUNNER_TOKEN or --token-file"))?,
    };
    if let Some(unknown) = args.kinds.iter().find(|kind| !matches!(kind.as_str(), "process" | "container")) {
        anyhow::bail!("unknown kind {unknown:?}: process or container");
    }
    let client = Client::new(&args.url, token)?;
    let config = Config {
        name: args.name,
        capabilities: args.capabilities,
        kinds: args.kinds,
        work_dir: args.work_dir.unwrap_or_else(exec::default_work_dir),
        container_tool: args.container_tool,
        concurrency: args.concurrency,
        max_log: args.max_log,
    };
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    kernoid_runner::run(client, config, shutdown).await
}
