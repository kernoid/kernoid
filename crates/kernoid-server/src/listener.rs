// SPDX-License-Identifier: AGPL-3.0-or-later
//! Serving a router on a TCP port, plain or over TLS: kernoid's own loop on tokio, hyper-util and tokio-rustls.
//!
//! - Each connection is HTTP/1.1 or HTTP/2 (by ALPN over TLS, by the preface in plain text), with upgrades
//!   (WebSockets); the router sees the peer's address as `ConnectInfo<SocketAddr>`, which `Client` reads.
//! - A TLS handshake has [`HANDSHAKE`] to finish; one that fails ends that connection only.
//! - When `shutdown` completes, no connection is accepted any more, open ones are asked to close after their running
//!   requests (HTTP/1.1: after the response, HTTP/2: GOAWAY), and those still open after `grace` are dropped.
//! - An error of `accept` (too many open files) is waited out, as the listener stays usable.

use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use axum::{Router, extract::ConnectInfo};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower_http::add_extension::AddExtension;

/// Longest a TLS handshake may take.
pub(crate) const HANDSHAKE: Duration = Duration::from_secs(10);

/// Serves `router` on `listener` until `shutdown` completes; then waits up to `grace` for open connections.
pub(crate) async fn serve(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace: Duration,
) -> io::Result<()> {
    let builder = Arc::new(Builder::new(TokioExecutor::new()));
    let stopping = CancellationToken::new();
    let dropping = CancellationToken::new();
    let connections = TaskTracker::new();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::debug!(%error, "accepting a connection failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let service = AddExtension::new(router.clone(), ConnectInfo(peer));
        connections.spawn(connection(
            stream,
            peer,
            tls.clone(),
            service,
            builder.clone(),
            stopping.clone(),
            dropping.clone(),
        ));
    }
    // Refuse new connections at once rather than leave them waiting in the backlog.
    drop(listener);
    stopping.cancel();
    connections.close();
    if tokio::time::timeout(grace, connections.wait()).await.is_err() {
        dropping.cancel();
        connections.wait().await;
    }
    Ok(())
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<TlsAcceptor>,
    service: AddExtension<Router, ConnectInfo<SocketAddr>>,
    builder: Arc<Builder<TokioExecutor>>,
    stopping: CancellationToken,
    dropping: CancellationToken,
) {
    let service = TowerToHyperService::new(service);
    match tls {
        None => run(TokioIo::new(stream), service, &builder, &stopping, &dropping).await,
        Some(acceptor) => {
            let handshake = tokio::select! {
                () = stopping.cancelled() => return,
                result = tokio::time::timeout(HANDSHAKE, acceptor.accept(stream)) => result,
            };
            match handshake {
                Ok(Ok(stream)) => run(TokioIo::new(stream), service, &builder, &stopping, &dropping).await,
                Ok(Err(error)) => tracing::debug!(%peer, %error, "TLS handshake failed"),
                Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
            }
        }
    }
}

async fn run<I>(
    io: TokioIo<I>,
    service: TowerToHyperService<AddExtension<Router, ConnectInfo<SocketAddr>>>,
    builder: &Builder<TokioExecutor>,
    stopping: &CancellationToken,
    dropping: &CancellationToken,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let connection = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(connection);
    tokio::select! {
        biased;
        () = stopping.cancelled() => {
            connection.as_mut().graceful_shutdown();
            tokio::select! {
                biased;
                () = dropping.cancelled() => {}
                _ = connection.as_mut() => {}
            }
        }
        _ = connection.as_mut() => {}
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn get_once(address: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn requests_see_the_peer_and_shutdown_waits_for_running_ones() {
        let router = Router::new()
            .route("/peer", get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    "done"
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let server =
            tokio::spawn(serve(listener, None, router, stop.clone().cancelled_owned(), Duration::from_secs(5)));
        let response = get_once(address, "/peer").await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with("127.0.0.1"), "{response}");
        let slow = tokio::spawn(get_once(address, "/slow"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        stop.cancel();
        server.await.unwrap().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(150), "the running request was waited for");
        assert!(slow.await.unwrap().ends_with("done"));
        assert!(TcpStream::connect(address).await.is_err(), "no new connections after shutdown");
    }

    #[tokio::test]
    async fn connections_still_open_after_the_grace_are_dropped() {
        let router = Router::new().route(
            "/forever",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                "late"
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let server =
            tokio::spawn(serve(listener, None, router, stop.clone().cancelled_owned(), Duration::from_millis(200)));
        let forever = tokio::spawn(get_once(address, "/forever"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), server).await.unwrap().unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(forever.await.unwrap(), "", "dropped without a response");
    }
}
