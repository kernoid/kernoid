// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-runner`: runs jobs of a program's queue on this machine (KPR 0018, 4.3). It logs in as a service account of
//! the program's project (`--issuer`, `--client-id`, `--project`; the secret from `KERNOID_RUNNER_SECRET` or a file)
//! and fetches its tokens itself – or sends a token the operator handed out (`KERNOID_RUNNER_TOKEN` or a file).
//! Secrets and tokens never come from an argument.

use std::path::PathBuf;

use kernoid_config::error;
use kernoid_config::{bail, format_err};
use kernoid_runner::{Client, Config, Credentials, exec};
use tokio_util::sync::CancellationToken;

kernoid_base::commands! {
    /// Runs jobs of a kernoid queue: processes and containers.
    struct Args {
        /// Where the program serves the runners' routes (`https://ci.example.org/queue`).
        #[arg(long, env = "KERNOID_RUNNER_URL")]
        url: String,
        /// The service account's provider: kernoid's issuer (`https://id.example.org`). Without it, a token the operator
        /// handed out is sent.
        #[arg(long, env = "KERNOID_RUNNER_ISSUER")]
        issuer: Option<String>,
        /// The service account's id.
        #[arg(long, env = "KERNOID_RUNNER_CLIENT_ID", requires = "issuer")]
        client_id: Option<String>,
        /// The program's project in kernoid, which the account holds the role `runner` of.
        #[arg(long, env = "KERNOID_RUNNER_PROJECT", requires = "issuer")]
        project: Option<String>,
        /// A file holding the service account's secret (else `KERNOID_RUNNER_SECRET`).
        #[arg(long, requires = "issuer")]
        secret_file: Option<PathBuf>,
        /// A file holding a token the operator handed out (else `KERNOID_RUNNER_TOKEN`).
        #[arg(long, conflicts = "issuer")]
        token_file: Option<PathBuf>,
        /// The runner's name, as the operator sees it.
        #[arg(long, default = "runner")]
        name: String,
        /// What this machine offers – jobs whose `requires` these hold come here (repeat, or separate by commas).
        #[arg(long = "capability", delimiter = ',')]
        capabilities: Vec<String>,
        /// The execution kinds: `process`, `container`.
        #[arg(long = "kind", delimiter = ',', default = "process")]
        kinds: Vec<String>,
        /// `podman` or `docker`, for the kind `container`.
        #[arg(long)]
        container_tool: Option<String>,
        /// Below it, a working directory per job.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Jobs at the same time.
        #[arg(long, default = "1")]
        concurrency: usize,
        /// The most bytes of a job's output sent as its log.
        #[arg(long, default = "16777216")]
        max_log: usize,
    }
}

#[tokio::main]
async fn main() -> error::Result<()> {
    use kernoid_config::log::{Filter, LogFormat};
    kernoid_config::log::init(Filter::from_setting_or_env(None)?, LogFormat::Text, None::<()>)?;
    let args = kernoid_base::cli::parse::<Args>("kernoid-runner", env!("CARGO_PKG_VERSION"));
    let read = |file: &Option<PathBuf>, variable: &str, what: &str| -> error::Result<String> {
        match file {
            Some(file) => Ok(std::fs::read_to_string(file)?.trim().to_owned()),
            None => std::env::var(variable).map_err(|_| format_err!("no {what}: set {variable} or its file")),
        }
    };
    let credentials = match args.issuer.clone() {
        Some(issuer) => Credentials::ServiceAccount {
            issuer,
            client_id: args.client_id.clone().ok_or_else(|| format_err!("--client-id is missing"))?,
            project: args.project.clone().ok_or_else(|| format_err!("--project is missing"))?,
            secret: read(&args.secret_file, "KERNOID_RUNNER_SECRET", "secret")?,
        },
        None => Credentials::Token(read(&args.token_file, "KERNOID_RUNNER_TOKEN", "token")?),
    };
    if let Some(unknown) = args.kinds.iter().find(|kind| !matches!(kind.as_str(), "process" | "container")) {
        bail!("unknown kind {unknown:?}: process or container");
    }
    let client = Client::new(&args.url, credentials)?;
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
        stop_signal().await;
        stop.cancel();
    });
    kernoid_runner::run(client, config, shutdown).await
}

/// Waits for what tells a service to stop: `SIGTERM`, or an interrupt.
async fn stop_signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::Args;

    /// Every option, default and variable of 0.9.0 is there and read the same.
    #[test]
    fn reads_what_0_9_0_did() {
        let differences = kernoid_base::cli::differences::<Args>(
            "kernoid-runner",
            include_str!("testdata/outline.txt"),
            include_str!("testdata/cases-0.9.0.txt"),
        );
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}
