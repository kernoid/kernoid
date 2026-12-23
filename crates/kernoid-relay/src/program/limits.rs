// SPDX-License-Identifier: AGPL-3.0-or-later
//! What one address may ask of the relay: requests in a second, the size of their bodies, how long they take, and how
//! many large ones are taken at once. In memory: a relay alone is one process.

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
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body_util::Limited;
use kernoid_config::serve::forwarded::Client;
use serde_json::json;
use tokio::sync::Semaphore;

use super::config;

/// The largest body of anything but an original: a record of the roster has up to 4 MiB.
const SMALL_BODY: usize = 5 * 1024 * 1024;
/// How long a request may take, and one with an original.
const TIMEOUT: Duration = Duration::from_secs(60);
const ORIGINAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How many originals – of up to 64 MiB, each in memory – are taken at once, and how long another waits for its turn.
const ORIGINALS: usize = 8;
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
    originals: Semaphore,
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
            originals: Semaphore::new(ORIGINALS),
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

/// What counts as one address: of IPv6 the network of one connection, a /64.
fn scope(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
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
    if let Some(client) = request.extensions().get::<Client>() {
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
    let (request, _turn, timeout) = if original {
        let Ok(Ok(turn)) = tokio::time::timeout(TURN, gate.0.originals.acquire()).await else {
            return refused(StatusCode::SERVICE_UNAVAILABLE, "the relay is busy: try again");
        };
        (request, Some(turn), ORIGINAL_TIMEOUT)
    } else {
        let length = request.headers().get(header::CONTENT_LENGTH);
        let length = length.and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
        if length.is_some_and(|length| length > SMALL_BODY as u64) {
            return refused(StatusCode::PAYLOAD_TOO_LARGE, "the request is too large");
        }
        (request.map(|body| Body::new(Limited::new(body, SMALL_BODY))), None, TIMEOUT)
    };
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

    #[test]
    fn no_rate_is_no_limit() {
        let (gate, start) = (gate(0, 0), Instant::now());
        for _ in 0..100 {
            gate.take("192.0.2.1".parse().unwrap(), start).unwrap();
        }
    }
}
