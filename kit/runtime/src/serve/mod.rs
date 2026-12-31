// SPDX-License-Identifier: MIT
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

/// Done when the process is told to stop, by SIGINT or SIGTERM (Ctrl-C on Windows).
///
/// It listens from the call on, not only once it is awaited: call it before saying that the program is ready, or a signal
/// that comes in between ends the process at once.
///
/// So the call itself needs a running Tokio runtime, since 0.13.0; up to 0.12 only awaiting it did. Call it inside the
/// runtime, not as an argument to a function that has yet to build one:
///
/// ```
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// runtime.block_on(async {
///     let told = kernoid_runtime::serve::shutdown_signal();
///     // … say that the program is ready, and serve until `told` is done.
///     # drop(told);
/// });
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// # Panics
///
/// If called outside a Tokio runtime, and if the system refuses to listen for signals.
pub fn shutdown_signal() -> impl Future<Output = ()> + Send + 'static {
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::interrupt()).expect("listening for SIGINT"),
            signal(SignalKind::terminate()).expect("listening for SIGTERM"),
        )
    };
    #[cfg(windows)]
    let mut interrupt = tokio::signal::windows::ctrl_c().expect("listening for Ctrl-C");
    async move {
        #[cfg(unix)]
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        #[cfg(windows)]
        interrupt.recv().await;
        tracing::info!("shutting down");
    }
}
