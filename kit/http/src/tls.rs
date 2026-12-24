// SPDX-License-Identifier: MIT
//! TLS settings: rustls on AWS-LC, TLS 1.2 and 1.3, the post-quantum key exchange X25519MLKEM768 preferred (KPR 0006, 2).

use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

use rustls::{
    ClientConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, pem::PemObject},
};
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

/// The certificates of a PEM file, to trust besides the system's.
pub fn roots(file: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let unusable = |error: &dyn std::fmt::Display| {
        Error::new(Kind::Tls, format!("root certificates of {}: {error}", file.display()))
    };
    let pem = std::fs::read(file).map_err(|error| unusable(&error))?;
    let roots = CertificateDer::pem_slice_iter(&pem).collect::<std::result::Result<Vec<_>, _>>();
    match roots.map_err(|error| unusable(&error))? {
        roots if roots.is_empty() => Err(unusable(&"none in there")),
        roots => {
            // One that cannot be a root is told of with the name of its file.
            #[cfg(not(target_os = "android"))]
            platform_and(roots.clone()).map_err(|error| unusable(&error))?;
            Ok(roots)
        }
    }
}

/// What [`trust`] was given.
#[cfg(not(target_os = "android"))]
static OWN: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();

/// Trusts `roots` – those of a private CA – besides the system's, in the whole process: in every [`Client`](crate::Client)
/// without TLS settings of its own, and in [`trusted`]. To be called at the start, before the first client is built;
/// afterwards it is refused, as is another set of roots.
#[cfg(not(target_os = "android"))]
pub fn trust(roots: Vec<CertificateDer<'static>>) -> Result<()> {
    // Refuses a certificate that cannot be a root here, not at the first request.
    platform_and(roots.clone())?;
    if OWN.get().is_none() && SHARED.get().is_some() {
        return Err(failed("root certificates have to be named before the first client is built"));
    }
    if *OWN.get_or_init(|| roots.clone()) == roots { Ok(()) } else { Err(failed("other root certificates are in use")) }
}

/// [`platform`], and what the process was told to [`trust`].
pub fn trusted() -> Result<ClientConfig> {
    #[cfg(not(target_os = "android"))]
    if let Some(roots) = OWN.get() {
        return platform_and(roots.iter().cloned());
    }
    platform()
}

static SHARED: OnceLock<Arc<ClientConfig>> = OnceLock::new();

/// [`trusted`], made once for all clients of the process: the trust store is read once, sessions are resumed.
pub(crate) fn shared() -> Result<Arc<ClientConfig>> {
    if let Some(config) = SHARED.get() {
        return Ok(config.clone());
    }
    let config = Arc::new(for_http(trusted()?));
    Ok(SHARED.get_or_init(|| config).clone())
}

/// The settings with this client's one protocol in ALPN.
pub(crate) fn for_http(mut config: ClientConfig) -> ClientConfig {
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}
