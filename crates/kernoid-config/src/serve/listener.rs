// SPDX-License-Identifier: AGPL-3.0-or-later
//! Serving a router on a TCP port, plain or over TLS: kernoid's own loop on tokio, hyper-util and tokio-rustls.
//!
//! - Each connection is HTTP/1.1 or HTTP/2 (by ALPN over TLS, by the preface in plain text), with upgrades
//!   (WebSockets); the router sees the peer's address as `ConnectInfo<SocketAddr>`, which `Client` reads.
//! - A TLS handshake has [`HANDSHAKE`] to finish; one that fails ends that connection only.
//! - When `shutdown` completes, no connection is accepted any more, open ones are asked to close after their running
//!   requests (HTTP/1.1: after the response, HTTP/2: GOAWAY), and those still open after `grace` are dropped.
//! - An answer that stays open – an event stream, a WebSocket, a long poll – ends by itself when the `CancellationToken`
//!   in its request's extensions is cancelled, which is when `shutdown` completes; nobody waits out `grace` for it.
//! - [`serve_within`] keeps no more connections than its [`Connections`] allow, and none that ask for nothing.
//! - A connection that ends is read for [`LINGER`] more: who still sends – a body that was answered before it was read –
//!   gets the answer, and no reset.
//! - An error of `accept` (too many open files) is waited out, as the listener stays usable.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use axum::{
    Router,
    extract::{ConnectInfo, Request},
    middleware::map_request,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use ipnet::IpNet;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::Sleep,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower_http::add_extension::{AddExtension, AddExtensionLayer};

/// Longest a TLS handshake may take.
pub const HANDSHAKE: Duration = Duration::from_secs(10);

/// How long a limited connection may take until its first request, wait for the next (HTTP/1.1), and leave a ping
/// unanswered (HTTP/2).
pub const IDLE: Duration = Duration::from_secs(30);

/// How long a connection that ends is still read, for the answer to arrive before the end.
pub const LINGER: Duration = Duration::from_secs(2);

/// A connection that, when it is shut down, takes no notice of what still comes until the other side ends it, too, or
/// [`LINGER`] is over. Closed with something unread, TCP would reset it, and the answer could be lost on the way.
struct Lingering<I> {
    io: I,
    until: Option<Pin<Box<Sleep>>>,
}

impl<I> Lingering<I> {
    fn new(io: I) -> Self {
        Self { io, until: None }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for Lingering<I> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Lingering<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.until.is_none() {
            ready!(Pin::new(&mut this.io).poll_shutdown(cx))?;
        }
        let until = this.until.get_or_insert_with(|| Box::pin(tokio::time::sleep(LINGER)));
        let mut unread = [0; 16 * 1024];
        loop {
            // First, so that who sends without end is no reason to stay.
            if until.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
            let mut buf = ReadBuf::new(&mut unread);
            match ready!(Pin::new(&mut this.io).poll_read(cx, &mut buf)) {
                Ok(()) if !buf.filled().is_empty() => {}
                _ => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// How many connections are open at once; 0 is no limit. One more is closed at once.
#[derive(Debug, Clone)]
pub struct Connections {
    pub total: usize,
    /// Of one address, see [`scope`].
    pub per_address: usize,
    /// Proxies, whose connections are many clients': the total alone counts for them.
    pub proxies: Vec<IpNet>,
    /// See [`IDLE`].
    pub idle: Duration,
}

impl Default for Connections {
    fn default() -> Self {
        Self { total: 0, per_address: 0, proxies: Vec::new(), idle: IDLE }
    }
}

/// What counts as one address: of IPv6 the network of one connection, a /64.
pub fn scope(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
    }
}

/// The connections open now, by address.
#[derive(Debug, Default)]
struct Open(Mutex<(usize, HashMap<IpAddr, usize>)>);

/// One open connection; gone from the count when dropped.
#[derive(Debug)]
struct Place(Arc<Open>, IpAddr);

impl Open {
    fn enter(self: &Arc<Self>, address: IpAddr, limits: &Connections) -> Result<Place, &'static str> {
        let address = address.to_canonical();
        let proxy = limits.proxies.iter().any(|network| network.contains(&address));
        let address = scope(address);
        let mut open = self.0.lock().expect("no panic while held");
        let (total, by_address) = &mut *open;
        if limits.total > 0 && *total >= limits.total {
            return Err("as many connections as may be open are");
        }
        let of_address = by_address.get(&address).copied().unwrap_or(0);
        if limits.per_address > 0 && !proxy && of_address >= limits.per_address {
            return Err("an address has as many connections open as it may");
        }
        *total += 1;
        by_address.insert(address, of_address + 1);
        Ok(Place(self.clone(), address))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.0.0.lock().expect("no panic while held");
        open.0 -= 1;
        if let Some(count) = open.1.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                open.1.remove(&self.1);
            }
        }
    }
}

/// Serves `router` on `listener` until `shutdown` completes; then waits up to `grace` for open connections.
pub async fn serve(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace: Duration,
) -> io::Result<()> {
    run_loop(listener, tls, router, None, shutdown, grace).await
}

/// The same with no more connections than `limits`; one that asks for nothing is closed.
pub async fn serve_within(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    router: Router,
    limits: Connections,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace: Duration,
) -> io::Result<()> {
    run_loop(listener, tls, router, Some(limits), shutdown, grace).await
}

async fn run_loop(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    router: Router,
    limits: Option<Connections>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace: Duration,
) -> io::Result<()> {
    let mut builder = Builder::new(TokioExecutor::new());
    let idle = limits.as_ref().map(|limits| limits.idle);
    if let Some(idle) = idle {
        builder.http1().timer(TokioTimer::new()).header_read_timeout(idle);
        builder
            .http2()
            .timer(TokioTimer::new())
            .keep_alive_interval(idle)
            .keep_alive_timeout(idle)
            .max_header_list_size(64 * 1024);
    }
    let builder = Arc::new(builder);
    let limits = limits.unwrap_or_default();
    let open = Arc::new(Open::default());
    let mut told: Option<Instant> = None;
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
        let place = match open.enter(peer.ip(), &limits) {
            Ok(place) => place,
            Err(reason) => {
                // Once a minute: whoever opens too many opens many more.
                if told.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
                    told = Some(Instant::now());
                    tracing::warn!(%peer, "a connection was closed at once: {reason}");
                }
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        // Set by the first request: hyper waits for the first byte as long as it takes.
        let asked = Arc::new(AtomicBool::new(idle.is_none()));
        let mut router = router.clone().layer(AddExtensionLayer::new(stopping.clone()));
        if idle.is_some() {
            let asked = asked.clone();
            router = router.layer(map_request(move |request: Request| {
                asked.store(true, Ordering::Relaxed);
                std::future::ready(request)
            }));
        }
        let service = AddExtension::new(router, ConnectInfo(peer));
        let connection =
            connection(stream, peer, tls.clone(), service, builder.clone(), stopping.clone(), dropping.clone());
        connections.spawn(async move {
            let silent = async {
                tokio::time::sleep(idle.unwrap_or_default()).await;
                if asked.load(Ordering::Relaxed) {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = connection => {}
                () = silent => tracing::debug!(%peer, "a connection that asked for nothing was closed"),
            }
            drop(place);
        });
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
        None => run(TokioIo::new(Lingering::new(stream)), service, &builder, &stopping, &dropping).await,
        Some(acceptor) => {
            let handshake = tokio::select! {
                () = stopping.cancelled() => return,
                result = tokio::time::timeout(HANDSHAKE, acceptor.accept(stream)) => result,
            };
            match handshake {
                Ok(Ok(stream)) => {
                    run(TokioIo::new(Lingering::new(stream)), service, &builder, &stopping, &dropping).await;
                }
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

    use axum::{Extension, http::StatusCode, routing::get};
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

    /// As a proxy sends it: it reads the answer after the body, or when it can write no more.
    #[tokio::test]
    async fn an_answer_before_the_end_of_the_body_arrives() {
        let router =
            Router::new().route("/", axum::routing::put(|| async { (StatusCode::INSUFFICIENT_STORAGE, "full") }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let stopped = stop.clone().cancelled_owned();
        let server = tokio::spawn(serve(listener, None, router, stopped, Duration::from_secs(5)));
        let body = vec![0; 32 * 1024 * 1024];
        for _ in 0..5 {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let head = format!("PUT / HTTP/1.1\r\nhost: test\r\ncontent-length: {}\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.expect("no reset while it is sent");
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.expect("and none before the answer is read");
            assert!(answer.starts_with("HTTP/1.1 507"), "{answer}");
        }
        stop.cancel();
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn what_stays_open_ends_with_the_shutdown() {
        let router = Router::new().route(
            "/listen",
            get(|Extension(stopping): Extension<CancellationToken>| async move {
                stopping.cancelled().await;
                "ended"
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let server =
            tokio::spawn(serve(listener, None, router, stop.clone().cancelled_owned(), Duration::from_secs(30)));
        let listening = tokio::spawn(get_once(address, "/listen"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        stop.cancel();
        server.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(listening.await.unwrap().ends_with("ended"));
    }

    #[test]
    fn an_address_has_its_share() {
        let proxies = vec!["192.0.2.9/32".parse().unwrap()];
        let limits = Connections { total: 4, per_address: 2, proxies, ..Connections::default() };
        let open = Arc::new(Open::default());
        let enter = |address: &str| open.enter(address.parse().unwrap(), &limits);
        let first = enter("192.0.2.1").unwrap();
        let _second = enter("::ffff:192.0.2.1").unwrap();
        assert!(enter("192.0.2.1").is_err(), "two of one address");
        drop(first);
        let _again = enter("192.0.2.1").unwrap();
        let network = enter("2001:db8::1").unwrap();
        let _same = enter("2001:db8::2").unwrap();
        assert!(enter("192.0.2.2").is_err(), "four in all");
        drop(network);
        drop(_same);
        assert_eq!(open.0.lock().unwrap().1.len(), 1, "nothing is kept of who left");
        let _proxied = [enter("192.0.2.9").unwrap(), enter("192.0.2.9").unwrap()];
        assert!(enter("192.0.2.9").is_err(), "the total holds for a proxy, too");
    }

    #[tokio::test]
    async fn one_connection_too_many_is_closed() {
        let router = Router::new().route("/", get(|| async { "here" }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limits = Connections { per_address: 1, ..Connections::default() };
        let stop = CancellationToken::new();
        let stopped = stop.clone().cancelled_owned();
        let server = tokio::spawn(serve_within(listener, None, router, limits, stopped, Duration::from_secs(1)));
        let mut held = TcpStream::connect(address).await.unwrap();
        held.write_all(b"GET / HTTP/1.1\r\nhost: test\r\n\r\n").await.unwrap();
        assert!(held.read(&mut [0; 1024]).await.unwrap() > 0);
        let mut refused = TcpStream::connect(address).await.unwrap();
        // Closed without an answer: an end, or a reset.
        assert_eq!(refused.read(&mut [0; 1024]).await.unwrap_or(0), 0);
        drop(held);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(get_once(address, "/").await.ends_with("here"), "there is room again");
        stop.cancel();
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn who_asks_for_nothing_is_closed() {
        let slow = get(|| async {
            tokio::time::sleep(Duration::from_millis(900)).await;
            "done"
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limits = Connections { idle: Duration::from_millis(300), ..Connections::default() };
        let stop = CancellationToken::new();
        let (router, stopped) = (Router::new().route("/slow", slow), stop.clone().cancelled_owned());
        let server = tokio::spawn(serve_within(listener, None, router, limits, stopped, Duration::from_secs(1)));
        for said in ["", "GET / HTTP/1.1\r\nho", "GET / HTTP/1.1\r\nhost: test\r\n\r\n"] {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(said.as_bytes()).await.unwrap();
            let closed = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut Vec::new())).await;
            assert!(closed.is_ok(), "still open after {said:?}");
        }
        assert!(get_once(address, "/slow").await.ends_with("done"), "an answer may take longer");
        stop.cancel();
        server.await.unwrap().unwrap();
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
