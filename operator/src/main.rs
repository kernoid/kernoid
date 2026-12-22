// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-operator`: runs kernoid on Kubernetes as `Kernoid` resources describe (docs: Operations, Kubernetes).
//!
//! - `kernoid-operator run [--namespace <NS>]` – the controller, in the cluster with its service account or outside
//!   with a kubeconfig.
//! - `kernoid-operator crd` – the CustomResourceDefinition of `Kernoid`, as JSON for `kubectl apply -f -`.

mod controller;
mod crd;
mod resources;

use kernoid_config::error;
use kube::CustomResourceExt;

kernoid_base::commands! {
    /// Runs kernoid on Kubernetes.
    struct Cli {
        #[arg(command)]
        command: Command,
    }
}

kernoid_base::commands! {
    enum Command {
        /// Keeps every `Kernoid` running as it says.
        Run {
            /// Only the `Kernoid` resources of this namespace; all namespaces unless set.
            #[arg(long, env = "KERNOID_OPERATOR_NAMESPACE")]
            namespace: Option<String>,
            /// `json` for logs a collector reads.
            #[arg(long, env = "KERNOID_OPERATOR_LOG_FORMAT", default = "text")]
            log_format: String,
        },
        /// Prints the CustomResourceDefinition of `Kernoid`.
        Crd,
    }
}

#[tokio::main]
async fn main() -> error::Result<()> {
    match kernoid_base::cli::parse::<Cli>("kernoid-operator", env!("CARGO_PKG_VERSION")).command {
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

#[cfg(test)]
mod tests {
    use super::Cli;

    /// Every option, default and variable of 0.9.0 is there and read the same.
    #[test]
    fn reads_what_0_9_0_did() {
        let differences = kernoid_base::cli::differences::<Cli>(
            "kernoid-operator",
            include_str!("testdata/outline.txt"),
            include_str!("testdata/cases-0.9.0.txt"),
        );
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}
