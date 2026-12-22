// SPDX-License-Identifier: MIT
//! Connections: making them – names resolved by the system, addresses raced, through a proxy, TLS – and one request
//! and its answer on one.

use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use tokio_rustls::TlsConnector;
use url::Host;

use crate::{
    address::is_public,
    error::{Error, Kind, Result},
    message::Method,
    proxy::Proxy,
    wire::{Head, HeadReader, request_head},
};

/// How long the next address of a name waits for the one before (RFC 8305, 5).
const NEXT_ADDRESS: Duration = Duration::from_millis(250);
/// When a peer that says nothing is asked whether it is still there, how often, and how many times – so that a push
/// stream or a download notices a network that went away.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const KEEP_ALIVE_PROBES: u32 = 3;
/// How much of a body is written at once, and read into the buffer at once.
const PIECE: usize = 64 * 1024;
/// How long an answer is waited for once the server has stopped taking the request.
const LAST_WORDS: Duration = Duration::from_secs(5);

/// What a connection is made of: TCP, or TLS on it – or on a tunnel through TLS.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Sync + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> Io for T {}

/// Where a connection leads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub tls: bool,
    pub host: Host,
    pub port: u16,
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", if self.tls { "https" } else { "http" }, self.authority())
    }
}

impl Target {
    /// The value of `Host`: without the port if it is the scheme's.
    pub fn authority(&self) -> String {
        if self.port == if self.tls { 443 } else { 80 } {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// How connections are made.
pub(crate) struct Connector {
    /// The time for all of it: resolving, connecting, the proxy, TLS.
    pub timeout: Option<Duration>,
    pub tls: Arc<ClientConfig>,
    /// Names with addresses of their own, in lower case.
    pub resolve: HashMap<String, IpAddr>,
    /// Only public addresses – of targets; a proxy may be anywhere, it is the environment's word.
    pub public_only: bool,
}

/// A connection between requests: what is read and not yet used is in `buf`.
pub(crate) struct Conn {
    pub io: Box<dyn Io>,
    pub buf: BytesMut,
}

impl Connector {
    /// A connection to `target`; the second value says whether requests go to a proxy as they are (plain HTTP), not
    /// through a tunnel.
    pub async fn connect(&self, target: &Target, proxy: Option<&Proxy>) -> Result<Conn> {
        let connecting = self.make(target, proxy);
        let io = match self.timeout {
            None => connecting.await?,
            Some(limit) => timeout(limit, connecting)
                .await
                .map_err(|_| Error::new(Kind::Timeout, format!("no connection within {limit:?}")))??,
        };
        Ok(Conn { io, buf: BytesMut::new() })
    }

    async fn make(&self, target: &Target, proxy: Option<&Proxy>) -> Result<Box<dyn Io>> {
        let mut io: Box<dyn Io> = match proxy {
            None => Box::new(self.tcp(&target.host, target.port, self.public_only).await?),
            Some(proxy) => {
                let through = |error: Error| Error::new(error.kind(), format!("the proxy {proxy:?}: {error}"));
                let mut io: Box<dyn Io> = Box::new(self.tcp(&proxy.host, proxy.port, false).await.map_err(through)?);
                if proxy.tls {
                    io = self.tls(io, &proxy.host).await.map_err(through)?;
                }
                if target.tls {
                    tunnel(&mut io, target, proxy).await.map_err(through)?;
                }
                io
            }
        };
        if target.tls {
            io = self.tls(io, &target.host).await?;
        }
        Ok(io)
    }

    async fn tls(&self, io: Box<dyn Io>, host: &Host) -> Result<Box<dyn Io>> {
        let name = match host {
            Host::Domain(name) => ServerName::try_from(name.trim_end_matches('.').to_owned())
                .map_err(|_| Error::new(Kind::Request, format!("{name} is no name a certificate can have")))?,
            Host::Ipv4(address) => ServerName::from(IpAddr::V4(*address)),
            Host::Ipv6(address) => ServerName::from(IpAddr::V6(*address)),
        };
        let stream = TlsConnector::from(self.tls.clone()).connect(name, io).await;
        Ok(Box::new(stream.map_err(|error| Error::new(Kind::Tls, format!("TLS: {error}")))?))
    }

    async fn addresses(&self, host: &Host, port: u16, public_only: bool) -> Result<Vec<SocketAddr>> {
        let found = match host {
            Host::Ipv4(address) => vec![SocketAddr::new((*address).into(), port)],
            Host::Ipv6(address) => vec![SocketAddr::new((*address).into(), port)],
            Host::Domain(name) => match self.resolve.get(&name.to_ascii_lowercase()) {
                Some(address) => vec![SocketAddr::new(*address, port)],
                None => tokio::net::lookup_host((name.as_str(), port))
                    .await
                    .map_err(|error| Error::new(Kind::Connect, format!("the name is not found: {error}")))?
                    .collect(),
            },
        };
        if found.is_empty() {
            return Err(Error::new(Kind::Connect, "the name has no address"));
        }
        if !public_only {
            return Ok(found);
        }
        let public: Vec<_> = found.into_iter().filter(|address| is_public(address.ip())).collect();
        if public.is_empty() { Err(Error::new(Kind::Refused, "not a public address")) } else { Ok(public) }
    }

    /// Connects to the first address that answers: IPv6 and IPv4 in turn, each a little after the one before, or as
    /// soon as that has failed (RFC 8305). With `public_only`, public addresses alone.
    async fn tcp(&self, host: &Host, port: u16, public_only: bool) -> Result<TcpStream> {
        let mut waiting = in_turn(self.addresses(host, port, public_only).await?).into_iter().peekable();
        let mut racing = JoinSet::new();
        let mut last = None;
        loop {
            if let Some(address) = waiting.next() {
                racing.spawn(TcpStream::connect(address));
            }
            if racing.is_empty() {
                let error = last.map_or_else(|| "no address".to_owned(), |error: io::Error| error.to_string());
                return Err(Error::new(Kind::Connect, format!("cannot connect: {error}")));
            }
            let done = if waiting.peek().is_some() {
                timeout(NEXT_ADDRESS, racing.join_next()).await.unwrap_or(None)
            } else {
                racing.join_next().await
            };
            match done {
                Some(Ok(Ok(stream))) => return settle(stream, public_only),
                Some(Ok(Err(error))) => last = Some(error),
                Some(Err(error)) => last = Some(io::Error::other(error)),
                None => {}
            }
        }
    }
}

/// A connection as it is used from here on; refused if it has to lead to a public address and does not.
fn settle(stream: TcpStream, public_only: bool) -> Result<TcpStream> {
    // The address this connection really has: what was checked before was the resolver's word.
    let peer = stream.peer_addr().map_err(|error| Error::new(Kind::Connect, error.to_string()))?;
    if public_only && !is_public(peer.ip()) {
        return Err(Error::new(Kind::Refused, "not a public address"));
    }
    // Neither is needed to talk.
    let _ = stream.set_nodelay(true);
    let keep_alive = socket2::TcpKeepalive::new().with_time(KEEP_ALIVE);
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple", target_os = "windows"))]
    let keep_alive = keep_alive.with_interval(KEEP_ALIVE).with_retries(KEEP_ALIVE_PROBES);
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keep_alive);
    Ok(stream)
}

/// IPv6 and IPv4 addresses in turn, beginning with the family the resolver put first (RFC 8305, 4).
fn in_turn(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (a, b): (Vec<_>, Vec<_>) = addresses.into_iter().partition(|address| address.is_ipv6() == first);
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    let mut out = Vec::new();
    loop {
        match (a.next(), b.next()) {
            (None, None) => return out,
            (one, other) => out.extend(one.into_iter().chain(other)),
        }
    }
}

/// Asks the proxy for a tunnel to `target` (RFC 9110, 9.3.6).
async fn tunnel(io: &mut Box<dyn Io>, target: &Target, proxy: &Proxy) -> Result<()> {
    let authority = format!("{}:{}", target.host, target.port);
    let authorization = proxy.authorization.iter().map(|value| ("proxy-authorization", value.as_bytes()));
    let broken = |error: io::Error| Error::new(Kind::Connect, error.to_string());
    io.write_all(&request_head("CONNECT", &authority, &authority, authorization)).await.map_err(broken)?;
    io.flush().await.map_err(broken)?;
    let (mut reader, mut buf) = (HeadReader::default(), BytesMut::new());
    let head = read_head(io, &mut buf, &mut reader, || {}).await.map_err(|failure| failure.error)?;
    if !head.status.is_success() {
        return Err(Error::new(Kind::Connect, format!("it answered {}", head.status)));
    }
    // Whatever follows is the target's, which does not speak first.
    if buf.is_empty() { Ok(()) } else { Err(Error::new(Kind::Protocol, "it said more than it was asked")) }
}

/// A request's body.
#[derive(Default)]
pub enum Body {
    #[default]
    Empty,
    Bytes(Bytes),
    /// Read as it is sent, no faster than the server takes it; sent in chunks if the length is not known.
    Reader(Pin<Box<dyn AsyncRead + Send>>, Option<u64>),
    /// A reader that has been sent.
    #[doc(hidden)]
    Gone,
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Body::Empty => f.write_str("Empty"),
            Body::Bytes(bytes) => write!(f, "Bytes({})", bytes.len()),
            Body::Reader(_, length) => write!(f, "Reader({length:?})"),
            Body::Gone => f.write_str("Gone"),
        }
    }
}

impl Body {
    /// A body read from `reader`: `length` bytes, or as many as it gives.
    pub fn reader(reader: impl AsyncRead + Send + 'static, length: Option<u64>) -> Self {
        Body::Reader(Box::pin(reader), length)
    }

    /// Whether it can be sent again.
    pub(crate) fn again(&self) -> bool {
        matches!(self, Body::Empty | Body::Bytes(_))
    }

    /// `Content-Length`, unless it is not known.
    pub(crate) fn length(&self) -> Option<u64> {
        match self {
            Body::Empty | Body::Gone => Some(0),
            Body::Bytes(bytes) => Some(bytes.len() as u64),
            Body::Reader(_, length) => *length,
        }
    }
}

impl From<Bytes> for Body {
    fn from(bytes: Bytes) -> Self {
        Body::Bytes(bytes)
    }
}

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Body::Bytes(bytes.into())
    }
}

impl From<String> for Body {
    fn from(text: String) -> Self {
        Body::Bytes(text.into())
    }
}

impl From<&'static str> for Body {
    fn from(text: &'static str) -> Self {
        Body::Bytes(Bytes::from_static(text.as_bytes()))
    }
}

/// What an exchange waits for.
enum Event {
    Answer(std::result::Result<Head, Failure>),
    Written(Result<()>),
    Stalled,
}

/// A request that failed on a connection.
pub(crate) struct Failure {
    pub error: Error,
    /// The server had begun to answer.
    pub answered: bool,
}

impl Conn {
    /// Sends a request and reads the head of the answer – both at once, since a server may answer, refuse and close
    /// before it has taken all. Fails if neither moves for `idle`. Also whether all of the request was sent.
    ///
    /// Dropped before it is done, the connection is of no use any more: it is the caller's to drop too.
    pub async fn exchange(
        &mut self,
        head: Vec<u8>,
        body: &mut Body,
        idle: Option<Duration>,
    ) -> std::result::Result<(Head, bool), Failure> {
        let moved = Mutex::new(Instant::now());
        let progress = || *moved.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
        let last = || *moved.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (mut reading, mut writing) = tokio::io::split(&mut self.io);
        let mut reader = HeadReader::default();
        let mut read = pin!(read_head(&mut reading, &mut self.buf, &mut reader, progress));
        let mut write = pin!(write_request(&mut writing, head, body, progress));
        let mut stopped: Option<(Error, Instant)> = None;
        let mut sent = false;
        loop {
            let until = match &stopped {
                Some((_, at)) => Some(*at + LAST_WORDS),
                None => idle.map(|idle| last() + idle),
            };
            let mut stalled = pin!(async {
                match until {
                    Some(until) => sleep_until(until).await,
                    None => std::future::pending().await,
                }
            });
            let writes = !sent && stopped.is_none();
            let event = poll_fn(|cx| {
                if let Poll::Ready(answer) = read.as_mut().poll(cx) {
                    return Poll::Ready(Event::Answer(answer));
                }
                if writes && let Poll::Ready(written) = write.as_mut().poll(cx) {
                    return Poll::Ready(Event::Written(written));
                }
                stalled.as_mut().poll(cx).map(|()| Event::Stalled)
            });
            match event.await {
                Event::Answer(answer) => {
                    return match (answer, stopped) {
                        (Ok(head), _) => Ok((head, sent)),
                        // Why the request could not be sent says more than that the server closed the connection.
                        (Err(failure), Some((error, _))) if !failure.answered => {
                            Err(Failure { error, answered: false })
                        }
                        (Err(failure), _) => Err(failure),
                    };
                }
                Event::Written(written) => match written {
                    Ok(()) => sent = true,
                    // The body's own mistake; the server has nothing to say about it.
                    Err(error) if error.is_request() => return Err(Failure { error, answered: true }),
                    Err(error) => stopped = Some((error, Instant::now())),
                },
                Event::Stalled => {
                    if let Some((error, _)) = stopped {
                        return Err(Failure { error, answered: false });
                    }
                    if idle.is_some_and(|idle| last().elapsed() >= idle) {
                        let error =
                            Error::new(Kind::Timeout, format!("nothing moved for {:?}", idle.unwrap_or_default()));
                        return Err(Failure { error, answered: true });
                    }
                }
            }
        }
    }

    /// Reads more of the answer into the buffer: `false` at its end.
    pub async fn fill(&mut self) -> io::Result<bool> {
        self.buf.reserve(PIECE);
        Ok(self.io.read_buf(&mut self.buf).await? > 0)
    }
}

/// Reads the head of the answer – the one that counts, after any interim ones.
async fn read_head(
    io: &mut (impl AsyncRead + Unpin),
    buf: &mut BytesMut,
    reader: &mut HeadReader,
    progress: impl Fn(),
) -> std::result::Result<Head, Failure> {
    /// Interim answers passed over.
    const INTERIM: usize = 16;
    let mut interim = 0;
    let mut answered = false;
    let broken = |answered, message: String| Failure { error: Error::new(Kind::Protocol, message), answered };
    loop {
        while let Some(head) = reader.take(buf).map_err(|message| broken(true, message))? {
            if !head.is_interim() {
                return Ok(head);
            }
            interim += 1;
            if interim > INTERIM {
                return Err(broken(true, "interim answers without end".into()));
            }
        }
        buf.reserve(PIECE / 4);
        match io.read_buf(buf).await {
            Ok(0) if answered => return Err(broken(true, "the answer broke off".into())),
            Ok(0) => {
                let error = Error::new(Kind::Io, "the server closed the connection without an answer");
                return Err(Failure { error, answered });
            }
            Ok(_) => {
                answered = true;
                progress();
            }
            Err(error) => return Err(Failure { error: Error::new(Kind::Io, error.to_string()), answered }),
        }
    }
}

async fn write_request(
    io: &mut (impl AsyncWrite + Unpin),
    mut head: Vec<u8>,
    body: &mut Body,
    progress: impl Fn(),
) -> Result<()> {
    let mut write = async |bytes: &[u8]| {
        let mut rest = bytes;
        while !rest.is_empty() {
            let written = io.write(&rest[..rest.len().min(PIECE)]).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            progress();
            rest = &rest[written..];
        }
        // An empty piece ends the request.
        if bytes.is_empty() { io.flush().await } else { Ok(()) }
    };
    let broken = |error: io::Error| Error::new(Kind::Io, format!("sending: {error}"));
    match body {
        Body::Empty | Body::Gone => write(&head).await.map_err(broken)?,
        Body::Bytes(bytes) if bytes.len() <= PIECE => {
            head.extend_from_slice(bytes);
            write(&head).await.map_err(broken)?;
        }
        Body::Bytes(bytes) => {
            write(&head).await.map_err(broken)?;
            write(bytes).await.map_err(broken)?;
        }
        Body::Reader(..) => {
            let Body::Reader(mut reader, length) = std::mem::replace(body, Body::Gone) else { unreachable!() };
            write(&head).await.map_err(broken)?;
            let mut left = length;
            let mut piece = BytesMut::with_capacity(PIECE);
            // A length is kept to: what the reader has beyond it is not sent – the server would take it for the next
            // request –, and a reader that ends before it fails the request.
            while left != Some(0) {
                piece.clear();
                let most = left.map_or(PIECE, |left| usize::try_from(left).unwrap_or(PIECE).min(PIECE));
                let read = (&mut reader).take(most as u64).read_buf(&mut piece).await;
                let read = read.map_err(|error| Error::new(Kind::Request, format!("the request's body: {error}")))?;
                progress();
                match &mut left {
                    Some(_) if read == 0 => {
                        return Err(Error::new(Kind::Request, "the request's body ended before its length"));
                    }
                    Some(left) => {
                        *left -= read as u64;
                        write(&piece).await.map_err(broken)?;
                    }
                    None => {
                        write(format!("{read:x}\r\n").as_bytes()).await.map_err(broken)?;
                        if read > 0 {
                            write(&piece).await.map_err(broken)?;
                        }
                        write(b"\r\n").await.map_err(broken)?;
                        if read == 0 {
                            break;
                        }
                    }
                }
            }
        }
    }
    write(&[]).await.map_err(broken)
}

/// Waits as long as `limit` says, if it says.
pub(crate) async fn within<T>(limit: Option<Duration>, future: impl Future<Output = T>) -> Option<T> {
    match limit {
        Some(limit) => timeout(limit, future).await.ok(),
        None => Some(future.await),
    }
}

/// Whether nothing asks for a body's length to be said: no body, and a method that has none.
pub(crate) fn says_length(method: &Method, body: &Body) -> bool {
    method.expects_body() || !matches!(body, Body::Empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_take_turns() {
        let addresses = |list: &[&str]| -> Vec<SocketAddr> {
            list.iter().map(|ip| SocketAddr::new(ip.parse().unwrap(), 1)).collect()
        };
        let mixed = addresses(&["2a00::1", "2a00::2", "2a00::3", "1.1.1.1", "1.1.1.2"]);
        assert_eq!(in_turn(mixed), addresses(&["2a00::1", "1.1.1.1", "2a00::2", "1.1.1.2", "2a00::3"]));
        let four = addresses(&["1.1.1.1", "2a00::1"]);
        assert_eq!(in_turn(four.clone()), four);
        assert!(in_turn(vec![]).is_empty());
    }

    #[test]
    fn authorities() {
        let target = |tls, host: &str, port| Target { tls, host: Host::parse(host).unwrap(), port }.to_string();
        assert_eq!(target(true, "a.example", 443), "https://a.example");
        assert_eq!(target(true, "a.example", 80), "https://a.example:80");
        assert_eq!(target(false, "[::1]", 8080), "http://[::1]:8080");
    }
}
