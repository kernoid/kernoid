// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a process with `[http.acme]` runs, put together in one place for `kernoid serve` and for a program kernoid is
//! built into ([`crate::embedded`]): who orders certificates, the certificates its listeners serve, and the port the
//! CA asks.

use std::sync::Arc;

use kernoid_accounts::Identity;
use kernoid_config::serve::listener;
use tokio::net::TcpListener;

use super::{AcmeError, Certificates, Orderer, http_router, static_certificate};
use crate::{SHUTDOWN_GRACE, ServeError, stores::Stores};

/// Who orders certificates, for the worker ([`crate::jobs::IdentityWork`]); none without `[http.acme]`. Fails where the
/// settings are wrong, so that a process stops at its start instead of finding out later.
pub fn orderer(stores: &Stores) -> Result<Option<Orderer>, AcmeError> {
    let settings = stores.config.http.acme.clone();
    settings.map(|settings| Orderer::new(stores.db.clone(), stores.main_keys.clone(), settings)).transpose()
}

/// The certificates for this process's listeners, those there are loaded; none without `[http.acme]`. The certificate
/// of `http.tls` is served for names that have none. Whoever calls it keeps them fresh
/// ([`Certificates::keep_fresh`]).
pub async fn certificates(stores: &Stores) -> Result<Option<Arc<Certificates>>, AcmeError> {
    let http = &stores.config.http;
    if http.acme.is_none() {
        return Ok(None);
    }
    let fallback = match &http.tls {
        Some(tls) => Some(Arc::new(static_certificate(&tls.certificate, &tls.key)?)),
        None => None,
    };
    let served = Certificates::new(stores.db.clone(), stores.main_keys.clone(), fallback);
    served.refresh().await?;
    Ok(Some(Arc::new(served)))
}

/// Listens on `http.acme.http_listen` for the CA's HTTP-01 requests, and sends everyone else on to HTTPS: bound when
/// this returns, served by the future it returns, until `shutdown`. None without `[http.acme]`.
pub async fn challenges(
    stores: &Stores,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<Option<impl Future<Output = Result<(), ServeError>> + Send + 'static>, ServeError> {
    let Some(acme) = &stores.config.http.acme else { return Ok(None) };
    let listener = TcpListener::bind(acme.http_listen).await?;
    tracing::info!(address = %listener.local_addr()?, "http listening (ACME challenges)");
    let router = http_router(stores.db.clone(), Identity::new(stores.events.clone()));
    Ok(Some(async move { Ok(listener::serve(listener, None, router, shutdown, SHUTDOWN_GRACE).await?) }))
}
