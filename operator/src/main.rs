// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-operator`: runs kernoid on Kubernetes as `Kernoid` resources describe (docs: Operations, Kubernetes).
//!
//! - `kernoid-operator run [--namespace <NS>]` – the controller, in the cluster with its service account or outside
//!   with a kubeconfig.
//! - `kernoid-operator crd` – the CustomResourceDefinition of `Kernoid`, as JSON for `kubectl apply -f -`.

mod controller;
mod crd;
mod resources;

use clap::{Parser, Subcommand};
use kernoid_config::error;
use kube::CustomResourceExt;

#[derive(Debug, Parser)]
#[command(version, about = "Runs kernoid on Kubernetes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Keeps every `Kernoid` running as it says.
    Run {
        /// Only the `Kernoid` resources of this namespace; all namespaces unless set.
        #[arg(long, env = "KERNOID_OPERATOR_NAMESPACE")]
        namespace: Option<String>,
        /// `json` for logs a collector reads.
        #[arg(long, env = "KERNOID_OPERATOR_LOG_FORMAT", default_value = "text")]
        log_format: String,
    },
    /// Prints the CustomResourceDefinition of `Kernoid`.
    Crd,
}

#[tokio::main]
async fn main() -> error::Result<()> {
    match Cli::parse().command {
        Command::Crd => {
            println!("{}", serde_json::to_string_pretty(&crd::Kernoid::crd())?);
            Ok(())
        }
        Command::Run { namespace, log_format } => {
            use kernoid_config::log::{Filter, LogFormat};
            let format = if log_format == "json" { LogFormat::Json } else { LogFormat::Text };
            kernoid_config::log::init(Filter::from_setting_or_env(None)?, format, None::<()>)?;
            let client = kube::Client::try_default().await?;
            tracing::info!(version = env!("CARGO_PKG_VERSION"), ?namespace, "starting");
            controller::run(client, namespace).await;
            Ok(())
        }
    }
}
