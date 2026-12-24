// SPDX-License-Identifier: AGPL-3.0-or-later
//! What one address may ask of a program that faces the internet: requests in a second, the size of their bodies, how
//! long they take, and how much of all bodies is in memory at once – for programs that read a body whole before they
//! know who sent it. Counted in the memory of one process. Connections are bounded before
//! ([`Connections`](super::listener::Connections)).
//!
//! ```no_run
//! use std::{sync::Arc, time::Duration};
//! use kernoid_config::serve::gate::{self, Bodies, Gate};
//!
//! const MIB: usize = 1024 * 1024;
//! let small = Bodies { most: 2 * MIB, memory: 64 * MIB, timeout: Duration::from_secs(30) };
//! let uploads = Bodies { most: 256 * MIB, memory: 1024 * MIB, timeout: Duration::from_secs(15 * 60) };
//! let gate = Gate::new(50, 200, small).with(uploads, |method, path| method == "PUT" && path.starts_with("/files/"));
//! let app: axum::Router = axum::Router::new()
//!     .layer(axum::middleware::from_fn_with_state(Arc::new(gate), gate::layer));
//! // … and around it `forwarded::layer`, which says who asks.
//! ```

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    body::{Body, HttpBody},
    extract::{ConnectInfo, Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body_util::Limited;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{forwarded::Client, listener::scope};

/// One address has a quarter of the memory for bodies.
const SHARE: usize = 4;
/// Memory is given out in pieces of this size.
const PIECE: usize = 64 * 1024;
/// How long a body waits for its turn.
const TURN: Duration = Duration::from_secs(30);
/// How many addresses are remembered; more share one bucket.
const ADDRESSES: usize = 50_000;

/// What the requests of a kind may bring.
#[derive(Debug, Clone, Copy)]
pub struct Bodies {
    /// The largest body, in bytes; a larger one is answered `413`.
    pub most: usize,
    /// What the bodies of all requests of this kind may take of the memory at once, in bytes; those of one address a
    /// quarter of it, but one body always fits. Who waits longer than half a minute for a turn is answered `503`.
    pub memory: usize,
    /// How long a request may take until its answer begins; then it is answered `408`.
    pub timeout: Duration,
}

/// Which requests are of a kind, by their method and path.
type Which = Box<dyn Fn(&Method, &str) -> bool + Send + Sync>;

struct Kind {
    bodies: Bodies,
    memory: Memory,
    /// None: every request that is of no other kind.
    which: Option<Which>,
}

impl Kind {
    fn new(bodies: Bodies, which: Option<Which>) -> Self {
        Self { bodies, memory: Memory::new(bodies.memory, bodies.most), which }
    }
}

impl fmt::Debug for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kind").field("bodies", &self.bodies).finish_non_exhaustive()
    }
}

/// The limits of a program, counted in it. The refusals are JSON, `{"error": "…"}`.
#[derive(Debug)]
#[must_use]
pub struct Gate {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// The first that matches is a request's; the last matches all.
    kinds: Vec<Kind>,
    /// Whether a proxy that is not trusted was told of.
    told: AtomicBool,
}

/// Tokens, and when they were counted.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Gate {
    /// Each address – an IPv6 network of a connection is one – may send `burst` requests at once and
    /// `requests_per_second` after them, answered `429` with `Retry-After` beyond that; 0 a second is no limit. Every
    /// request is held to `bodies`, but those of a kind of their own ([`with`](Self::with)).
    pub fn new(requests_per_second: u32, burst: u32, bodies: Bodies) -> Self {
        Self {
            rate: f64::from(requests_per_second),
            burst: f64::from(burst.max(1)),
            buckets: Mutex::new(HashMap::new()),
            kinds: vec![Kind::new(bodies, None)],
            told: AtomicBool::new(false),
        }
    }

    /// The same with other bounds for the requests that are `which`, asked before those named so far are.
    pub fn with(mut self, bodies: Bodies, which: impl Fn(&Method, &str) -> bool + Send + Sync + 'static) -> Self {
        self.kinds.insert(0, Kind::new(bodies, Some(Box::new(which))));
        self
    }

    fn kind(&self, method: &Method, path: &str) -> &Kind {
        let is = |kind: &&Kind| kind.which.as_ref().is_none_or(|which| which(method, path));
        self.kinds.iter().find(is).expect("the last kind is every request's")
    }

    /// Takes one request of an address; else how long until it may come again.
    fn take(&self, address: IpAddr, now: Instant) -> Result<(), Duration> {
        let Self { rate, burst, .. } = *self;
        if rate == 0.0 {
            return Ok(());
        }
        let mut buckets = self.buckets.lock().expect("no panic while held");
        let refilled = |bucket: &Bucket| {
            (bucket.tokens + now.saturating_duration_since(bucket.at).as_secs_f64() * rate).min(burst)
        };
        let mut scope = scope(address);
        if buckets.len() >= ADDRESSES && !buckets.contains_key(&scope) {
            buckets.retain(|_, bucket| refilled(bucket) < burst);
            if buckets.len() >= ADDRESSES {
                scope = Ipv6Addr::UNSPECIFIED.into();
            }
        }
        let bucket = buckets.entry(scope).or_insert(Bucket { tokens: burst, at: now });
        *bucket = Bucket { tokens: refilled(bucket), at: now };
        if bucket.tokens < 1.0 {
            return Err(Duration::from_secs_f64((1.0 - bucket.tokens) / rate));
        }
        bucket.tokens -= 1.0;
        Ok(())
    }
}

/// Memory for bodies, given out in pieces: as much as a body says it has, before it is read.
#[derive(Debug)]
struct Memory {
    whole: Arc<Semaphore>,
    /// What one address may have of it.
    share: usize,
    by_address: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
}

/// Given back when dropped.
type Taken = (OwnedSemaphorePermit, OwnedSemaphorePermit);

impl Memory {
    /// `bytes`, of which one body takes up to `most`.
    fn new(bytes: usize, most: usize) -> Self {
        let share = (bytes / PIECE / SHARE).max(most.div_ceil(PIECE));
        let pieces = (bytes / PIECE).max(share);
        Self { whole: Arc::new(Semaphore::new(pieces)), share, by_address: Mutex::default() }
    }

    /// Waits up to `turn` for the memory of a body of `bytes`: first for the address's own share, so that who has used
    /// it up is in nobody's way.
    async fn take(&self, address: IpAddr, bytes: usize, turn: Duration) -> Option<Taken> {
        let pieces = u32::try_from(bytes.div_ceil(PIECE)).ok()?;
        let own = {
            let mut by_address = self.by_address.lock().expect("no panic while held");
            // Who has nothing and waits for nothing is forgotten.
            by_address.retain(|_, own| Arc::strong_count(own) > 1);
            by_address.entry(scope(address)).or_insert_with(|| Arc::new(Semaphore::new(self.share))).clone()
        };
        let both = async {
            let own = own.acquire_many_owned(pieces).await.ok()?;
            Some((own, self.whole.clone().acquire_many_owned(pieces).await.ok()?))
        };
        tokio::time::timeout(turn, both).await.ok().flatten()
    }
}

fn refused(status: StatusCode, message: &'static str) -> Response {
    let body = format!("{{\"error\":\"{message}\"}}");
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Asked before every request, within [`forwarded::layer`](super::forwarded::layer), which knows the client's address:
/// `middleware::from_fn_with_state(Arc::new(gate), gate::layer)`. Without a known address no requests are counted, and
/// their bodies share the part of one.
pub async fn layer(State(gate): State<Arc<Gate>>, request: Request, next: Next) -> Response {
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    // HTTP/2 ends a stream alone; before it, what is left of a body ends the connection.
    let ends = request.version() < axum::http::Version::HTTP_2 && request.body().size_hint().exact() != Some(0);
    let response = match within(&gate, request, next).await {
        Ok(response) => response,
        Err(mut refused) => {
            if ends {
                refused.headers_mut().insert(header::CONNECTION, axum::http::HeaderValue::from_static("close"));
            }
            refused
        }
    };
    // Neither tokens nor signatures: they are in headers.
    tracing::debug!(%method, path, status = response.status().as_u16(), "request");
    response
}

#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
/// The answer; an error is one given without reading the whole body.
async fn within(gate: &Gate, request: Request, next: Next) -> Result<Response, Response> {
    let forwarded = ["forwarded", "x-forwarded-for"].iter().any(|name| request.headers().contains_key(*name));
    let client = request.extensions().get::<Client>();
    let address = client.map_or(Ipv6Addr::UNSPECIFIED.into(), |client| client.address);
    if let Some(client) = client {
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>();
        if forwarded
            && peer.is_some_and(|peer| peer.0.ip() == client.address)
            && !gate.told.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                proxy = %client.address,
                "requests come through a proxy that is not in http.trusted_proxies: all its clients share one limit"
            );
        }
        if let Err(wait) = gate.take(client.address, Instant::now()) {
            let seconds = wait.as_secs_f64().ceil().max(1.0) as u64;
            let mut response = refused(StatusCode::TOO_MANY_REQUESTS, "too many requests: try again later");
            response.headers_mut().insert(header::RETRY_AFTER, seconds.into());
            return Err(response);
        }
    }
    let kind = gate.kind(request.method(), request.uri().path());
    let Bodies { most, timeout, .. } = kind.bodies;
    // What it says it has, or as much as it may.
    let bytes = match request.body().size_hint().exact() {
        Some(bytes) if bytes > most as u64 => {
            return Err(refused(StatusCode::PAYLOAD_TOO_LARGE, "the request is too large"));
        }
        Some(bytes) => bytes as usize,
        None => most,
    };
    // Held until the answer: a body is in memory until then.
    let _taken = if bytes > 0 {
        let Some(taken) = kind.memory.take(address, bytes, TURN).await else {
            return Err(refused(StatusCode::SERVICE_UNAVAILABLE, "too many large requests at once: try again"));
        };
        Some(taken)
    } else {
        None
    };
    let request = request.map(|body| Body::new(Limited::new(body, most)));
    match tokio::time::timeout(timeout, next.run(request)).await {
        Ok(response) => Ok(response),
        Err(_) => Err(refused(StatusCode::REQUEST_TIMEOUT, "the request took too long")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: Bodies = Bodies { most: 4, memory: 1024, timeout: Duration::from_millis(50) };

    fn gate(requests_per_second: u32, burst: u32) -> Gate {
        Gate::new(requests_per_second, burst, SMALL)
    }

    #[test]
    fn an_address_has_a_burst_and_then_a_rate() {
        let (gate, start) = (gate(2, 3), Instant::now());
        let (ada, grace) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for _ in 0..3 {
            gate.take(ada, start).unwrap();
        }
        assert_eq!(gate.take(ada, start), Err(Duration::from_millis(500)));
        gate.take(grace, start).unwrap();
        gate.take(ada, start + Duration::from_millis(500)).unwrap();
        assert!(gate.take(ada, start + Duration::from_millis(500)).is_err());
        gate.take(ada, start + Duration::from_secs(60)).unwrap();
    }

    #[test]
    fn the_addresses_of_one_connection_count_as_one() {
        let (gate, start) = (gate(1, 1), Instant::now());
        gate.take("2001:db8::1".parse().unwrap(), start).unwrap();
        assert!(gate.take("2001:db8::2".parse().unwrap(), start).is_err());
        gate.take("2001:db8:0:1::1".parse().unwrap(), start).unwrap();
        gate.take("::ffff:192.0.2.1".parse().unwrap(), start).unwrap();
        assert!(gate.take("192.0.2.1".parse().unwrap(), start).is_err());
    }

    #[tokio::test]
    async fn bodies_take_no_more_memory_than_there_is() {
        let memory = Memory::new(8 * PIECE, PIECE);
        let (ada, grace) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let take = |address, bytes| memory.take(address, bytes, Duration::from_millis(20));
        let first = take(ada, PIECE + 1).await.expect("two pieces, all of a share");
        assert!(take(ada, 1).await.is_none(), "an address has its share");
        let others = [2, 3, 4].map(|n| IpAddr::from([192, 0, 2, n]));
        let mut held = Vec::new();
        for other in others {
            held.push(take(other, 2 * PIECE).await.unwrap());
        }
        assert!(take("192.0.2.5".parse().unwrap(), 1).await.is_none(), "all of it is taken");
        drop(first);
        drop(take(ada, 2 * PIECE).await.expect("given back"));
        drop(held);
        let _least = take(grace, 1).await.unwrap();
        assert_eq!(memory.by_address.lock().unwrap().len(), 1, "who has none is forgotten");
        // One body fits, however little memory there is said to be.
        assert!(Memory::new(0, 5 * PIECE).take(ada, 5 * PIECE, Duration::ZERO).await.is_some());
    }

    #[test]
    fn no_rate_is_no_limit() {
        let (gate, start) = (gate(0, 0), Instant::now());
        for _ in 0..100 {
            gate.take("192.0.2.1".parse().unwrap(), start).unwrap();
        }
    }

    #[tokio::test]
    async fn an_answer_before_the_body_was_read_ends_the_connection() {
        use axum::{Router, http::Version, middleware, routing::post};
        use tower::ServiceExt as _;

        let app = Router::new()
            .route("/", post(|| async {}))
            .layer(middleware::from_fn_with_state(Arc::new(gate(0, 0)), layer));
        let send = async |version, body: &'static str| {
            let request = Request::builder().method("POST").version(version).uri("/").body(Body::from(body)).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            (response.status().as_u16(), response.headers().contains_key(header::CONNECTION))
        };
        assert_eq!(send(Version::HTTP_11, "12345").await, (413, true));
        assert_eq!(send(Version::HTTP_2, "12345").await, (413, false), "not a header of HTTP/2");
        assert_eq!(send(Version::HTTP_11, "1234").await, (200, false));
    }

    #[tokio::test]
    async fn requests_are_held_to_the_bounds_of_their_kind() {
        use axum::{Extension, Router, body::to_bytes, middleware, routing::post};
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        let large = Bodies { most: 8, ..SMALL };
        let gate = Gate::new(1, 6, SMALL).with(large, |method, path| method == Method::POST && path == "/large");
        let echo = |body: axum::body::Bytes| async move { body };
        let slow = || async { tokio::time::sleep(Duration::from_secs(60)).await };
        let app = Router::new()
            .route("/small", post(echo))
            .route("/large", post(echo))
            .route("/slow", post(slow))
            .layer(middleware::from_fn_with_state(Arc::new(gate), layer))
            .layer(Extension(Client { address: "192.0.2.1".parse().unwrap(), host: None, https: false }));
        let send = async |path: &str, body: Body| {
            let request = Request::builder().method("POST").uri(path).body(body).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let status = response.status().as_u16();
            (status, to_bytes(response.into_body(), 1024).await.unwrap())
        };
        // Without a length, too, no more than the bound is read.
        let streamed = |bytes: &'static [u8]| Body::new(Body::from(bytes).map_frame(|frame| frame));
        assert_eq!(send("/small", Body::from("1234")).await, (200, "1234".into()));
        assert_eq!(send("/small", Body::from("12345")).await.0, 413);
        assert_eq!(send("/small", streamed(b"12345")).await.0, 413);
        assert_eq!(send("/large", streamed(b"12345678")).await, (200, "12345678".into()));
        assert_eq!(send("/large", Body::from("123456789")).await.0, 413);
        assert_eq!(send("/slow", Body::empty()).await.0, 408);
        let (status, body) = send("/small", Body::empty()).await;
        assert_eq!((status, body), (429, r#"{"error":"too many requests: try again later"}"#.into()));
    }
}
