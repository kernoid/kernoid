// SPDX-License-Identifier: AGPL-3.0-or-later
//! Serving HTTP, as kernoid's programs do it: the loop that accepts connections, plain or over TLS (`listener`), who is
//! asking behind a proxy (`forwarded`), what one address may ask (`gate`), and certificates from files (`certificates`).

pub mod certificates;
pub mod forwarded;
pub mod gate;
pub mod listener;

use std::sync::Arc;

use rustls::{ConfigBuilder, ServerConfig, server::WantsServerCert};

/// HTTPS's TLS configuration: TLS 1.2 and 1.3 with rustls' defaults on AWS-LC (post-quantum key exchange first), the
/// crypto provider chosen here, not process-wide; ALPN `h2` and `http/1.1`.
pub fn https(
    certificates: impl FnOnce(ConfigBuilder<ServerConfig, WantsServerCert>) -> Result<ServerConfig, rustls::Error>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let builder = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth();
    let mut config = certificates(builder)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Done when the process is told to stop, by SIGINT or SIGTERM.
pub async fn shutdown_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c().await.expect("listening for SIGINT");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("listening for SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}
