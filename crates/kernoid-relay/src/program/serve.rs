// SPDX-License-Identifier: AGPL-3.0-or-later
//! `serve`: the relay over HTTP or HTTPS, with health checks, and what is done now and then beside it.

use std::{sync::Arc, time::Duration};

use axum::{Router, extract::State, http::StatusCode, middleware, routing::get};
use kernoid_config::{
    error::{self, Context},
    log::{self, Filter},
    serve::{certificates::FileCertificates, forwarded, gate, https, listener, shutdown_signal},
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::{
    Opened,
    config::{Config, Founding},
    limits,
};
use crate::{Relay, router, tables};

/// How long requests may still take once the relay is told to stop.
const GRACE: Duration = Duration::from_secs(30);
/// How often requests to join that nobody answered, and objects nothing needs, are removed.
const CLEAN_UP: Duration = Duration::from_secs(5 * 60);

pub(super) async fn serve(config: Config) -> error::Result<()> {
    log::init(Filter::from_setting_or_env(config.log.filter.as_deref())?, config.log.format, None::<()>)?;
    let new = config.is_new();
    let opened = Opened::open(&config).await?;
    if new {
        tracing::info!(file = %config.file().display(), "no relay was here: a new one was made");
    }
    let relay = opened.relay(&config)?;
    let stop = CancellationToken::new();

    let tls = match &config.http.tls {
        Some(tls) => {
            let files = FileCertificates::load(&tls.certificate, &tls.key).context("http.tls")?;
            let files = Arc::new(files);
            tokio::spawn(files.clone().keep_fresh(stop.clone().cancelled_owned()));
            Some(TlsAcceptor::from(https(|builder| Ok(builder.with_cert_resolver(files))).context("http.tls")?))
        }
        None => None,
    };
    let listen = config.http.listen;
    let listener = TcpListener::bind(listen).await.with_context(|| format!("listening on {listen}"))?;
    let keeps = opened.sqlite.as_ref().map_or_else(|| "PostgreSQL".into(), |_| config.data.display().to_string());
    tracing::info!(address = %listener.local_addr()?, tls = tls.is_some(), domains = ?config.domains, keeps, "relay listening");
    match config.founding {
        Founding::Key => {}
        Founding::Anyone => tracing::warn!("founding = \"anyone\": whoever reaches this relay may keep spaces on it"),
        Founding::Nobody => tracing::info!("founding = \"nobody\": no new spaces"),
    }
    if tls.is_none() && !listen.ip().is_loopback() && config.http.trusted_proxies.is_empty() {
        tracing::warn!(
            "plain HTTP beyond this machine: who listens in reads tokens and founding keys – set http.tls, or put a \
             proxy with HTTPS in front and name it in http.trusted_proxies"
        );
    }

    let cleaning = tokio::spawn(clean_up(relay.clone(), stop.clone()));
    let shutdown = {
        let stop = stop.clone();
        async move {
            shutdown_signal().await;
            stop.cancel();
        }
    };
    let connections = listener::Connections {
        total: config.limits.connections as usize,
        per_address: config.limits.connections_per_address as usize,
        proxies: config.http.trusted_proxies.clone(),
        ..listener::Connections::default()
    };
    listener::serve_within(listener, tls, app(relay, &config), connections, shutdown, GRACE).await?;
    let _ = cleaning.await;
    Ok(())
}

fn app(relay: Relay, config: &Config) -> Router {
    let listener = forwarded::Listener {
        trusted_proxies: config.http.trusted_proxies.clone(),
        headers: config.http.forwarded_headers,
        tls: config.http.tls.is_some(),
    };
    router(relay.clone())
        .layer(middleware::from_fn_with_state(Arc::new(limits::gate(&config.limits)), gate::layer))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready).with_state(relay))
        .layer(middleware::from_fn_with_state(listener, forwarded::layer))
}

/// Whether the database answers.
async fn ready(State(relay): State<Relay>) -> (StatusCode, &'static str) {
    match relay.db.count(tables::of("relay_spaces").all(), 1).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(error) => {
            tracing::error!(%error, "the database does not answer");
            (StatusCode::SERVICE_UNAVAILABLE, "the database does not answer")
        }
    }
}

async fn clean_up(relay: Relay, stop: CancellationToken) {
    loop {
        match relay.remove_expired_requests().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "requests to join that nobody answered removed"),
            Err(error) => tracing::warn!(%error, "removing old requests to join failed"),
        }
        match relay.remove_unneeded_objects().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "objects that nothing needs removed"),
            Err(error) => tracing::warn!(%error, "removing objects that nothing needs failed"),
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(CLEAN_UP) => {}
        }
    }
}
