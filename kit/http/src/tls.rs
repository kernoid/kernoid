// SPDX-License-Identifier: MIT
//! TLS settings: rustls on AWS-LC, TLS 1.2 and 1.3, the post-quantum key exchange X25519MLKEM768 preferred (KPR 0006, 2).

use std::sync::{Arc, OnceLock};

#[cfg(not(target_os = "android"))]
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, crypto::CryptoProvider};
use rustls_platform_verifier::Verifier;

use crate::error::{Error, Kind, Result};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new(Kind::Tls, format!("TLS cannot be set up: {error}"))
}

fn with_verifier(verifier: Verifier) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions();
    // "Dangerous" is rustls' word for any verifier but its own; this one is the operating system's.
    let builder = builder.map_err(failed)?.dangerous().with_custom_certificate_verifier(Arc::new(verifier));
    Ok(builder.with_no_client_auth())
}

/// Certificates checked by the operating system, against its trust store (rustls-platform-verifier) – on Android after
/// `rustls_platform_verifier::android::init_with_env`.
pub fn platform() -> Result<ClientConfig> {
    with_verifier(Verifier::new(provider()).map_err(failed)?)
}

/// The same, with `roots` trusted besides – a private CA's.
#[cfg(not(target_os = "android"))]
pub fn platform_and(roots: impl IntoIterator<Item = CertificateDer<'static>>) -> Result<ClientConfig> {
    with_verifier(Verifier::new_with_extra_roots(roots, provider()).map_err(failed)?)
}

/// [`platform`], made once for all clients of the process: the trust store is read once, sessions are resumed.
pub(crate) fn shared() -> Result<Arc<ClientConfig>> {
    static SHARED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(config) = SHARED.get() {
        return Ok(config.clone());
    }
    let config = Arc::new(for_http(platform()?));
    Ok(SHARED.get_or_init(|| config).clone())
}

/// The settings with this client's one protocol in ALPN.
pub(crate) fn for_http(mut config: ClientConfig) -> ClientConfig {
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}
