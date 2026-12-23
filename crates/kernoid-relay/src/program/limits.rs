// SPDX-License-Identifier: AGPL-3.0-or-later
//! What one address may ask of the relay: requests in a second, the size of their bodies, how long they take, and how
//! much of all bodies is in memory at once – they are read whole before a signature is checked. Counted in memory: a
//! relay alone is one process.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::{Body, HttpBody},
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body_util::Limited;
use kernoid_config::serve::{forwarded::Client, listener::scope};
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::config;
use crate::MAX_BODY;

/// The largest body of anything but an original: a record of the roster has up to 4 MiB.
const SMALL_BODY: usize = 5 * 1024 * 1024;
/// How long a request may take, and one with an original.
const TIMEOUT: Duration = Duration::from_secs(60);
const ORIGINAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// What the bodies of originals – of up to 64 MiB each – take of the memory at once, all others, and what of either one
/// address may take. In pieces of [`PIECE`].
const ORIGINALS: usize = 512 * MIB / PIECE;
const OTHERS: usize = 64 * MIB / PIECE;
const SHARE: usize = 4;
const PIECE: usize = 64 * 1024;
const MIB: usize = 1024 * 1024;
/// How long a body waits for its turn.
const TURN: Duration = Duration::from_secs(30);
/// How many addresses are remembered; more share one bucket.
const ADDRESSES: usize = 50_000;

#[derive(Debug, Clone)]
pub(super) struct Gate(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    originals: Memory,
    others: Memory,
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
    pub fn new(limits: &config::Limits) -> Self {
        Self(Arc::new(Inner {
            rate: f64::from(limits.requests_per_second),
            burst: f64::from(limits.burst),
            buckets: Mutex::new(HashMap::new()),
            originals: Memory::new(ORIGINALS),
            others: Memory::new(OTHERS),
            told: AtomicBool::new(false),
        }))
    }

    /// Takes one request of an address; else how long until it may come again.
    fn take(&self, address: IpAddr, now: Instant) -> Result<(), Duration> {
        let Inner { rate, burst, .. } = *self.0;
        if rate == 0.0 {
            return Ok(());
        }
        let mut buckets = self.0.buckets.lock().expect("no panic while held");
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
    fn new(pieces: usize) -> Self {
        let share = pieces / SHARE;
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

fn refused(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Asked before every request of the protocol.
pub(super) async fn layer(State(gate): State<Gate>, request: Request, next: Next) -> Response {
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    let response = within(&gate, request, next).await;
    // Neither tokens nor signatures: they are in headers.
    tracing::debug!(%method, path, status = response.status().as_u16(), "request");
    response
}

async fn within(gate: &Gate, request: Request, next: Next) -> Response {
    let forwarded = ["forwarded", "x-forwarded-for"].iter().any(|name| request.headers().contains_key(*name));
    let client = request.extensions().get::<Client>();
    let address = client.map_or(Ipv6Addr::UNSPECIFIED.into(), |client| client.address);
    if let Some(client) = client {
        let peer = request.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>();
        if forwarded
            && peer.is_some_and(|peer| peer.0.ip() == client.address)
            && !gate.0.told.swap(true, Ordering::Relaxed)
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
            return response;
        }
    }
    let original = request.method() == Method::PUT && request.uri().path().contains("/originals/");
    let (memory, most, timeout) = match original {
        true => (&gate.0.originals, MAX_BODY, ORIGINAL_TIMEOUT),
        false => (&gate.0.others, SMALL_BODY, TIMEOUT),
    };
    // What it says it has, or as much as it may.
    let bytes = match request.body().size_hint().exact() {
        Some(bytes) if bytes > most as u64 => {
            return refused(StatusCode::PAYLOAD_TOO_LARGE, "the request is too large");
        }
        Some(bytes) => bytes as usize,
        None => most,
    };
    // Held until the answer: a body is in memory until then.
    let _taken = if bytes > 0 {
        let Some(taken) = memory.take(address, bytes, TURN).await else {
            return refused(StatusCode::SERVICE_UNAVAILABLE, "the relay is busy: try again");
        };
        Some(taken)
    } else {
        None
    };
    let request = request.map(|body| Body::new(Limited::new(body, most)));
    match tokio::time::timeout(timeout, next.run(request)).await {
        Ok(response) => response,
        Err(_) => refused(StatusCode::REQUEST_TIMEOUT, "the request took too long"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(requests_per_second: u32, burst: u32) -> Gate {
        Gate::new(&config::Limits { requests_per_second, burst, ..config::Limits::default() })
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
        let memory = Memory::new(8);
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
        // One body fits a share.
        const { assert!(MAX_BODY / PIECE <= ORIGINALS / SHARE && SMALL_BODY / PIECE <= OTHERS / SHARE) };
    }

    #[test]
    fn no_rate_is_no_limit() {
        let (gate, start) = (gate(0, 0), Instant::now());
        for _ in 0..100 {
            gate.take("192.0.2.1".parse().unwrap(), start).unwrap();
        }
    }
}
