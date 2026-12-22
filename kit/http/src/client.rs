// SPDX-License-Identifier: MIT
//! The client, its settings, and requests.

use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use rustls::ClientConfig;
use tokio::time::{Instant, timeout_at};
use url::Url;

use crate::{
    address::check_public_url,
    conn::{Body, Connector, Target, says_length},
    error::{Error, Kind, Result},
    message::{Headers, Method, Status},
    pool::Pool,
    proxy::Proxies,
    response::{Incoming, Response},
    tls,
    wire::request_head,
};

/// Fields the client writes itself: they frame the message.
const OWN: [&str; 8] =
    ["host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "proxy-authorization"];

/// Fields that go along to another origin when a redirect leads there. All others stay: any may be a credential.
const HARMLESS: [&str; 5] = ["accept", "accept-language", "content-type", "range", "user-agent"];

/// An HTTP client. Cheap to clone; the clones share their connections.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    connector: Connector,
    proxies: Proxies,
    pool: Arc<Pool>,
    user_agent: Option<String>,
    timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    redirects: usize,
    https_only: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").field("user_agent", &self.inner.user_agent).finish_non_exhaustive()
    }
}

/// The settings of a [`Client`].
#[derive(Clone, Default)]
pub struct ClientBuilder {
    user_agent: Option<String>,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    redirects: usize,
    https_only: bool,
    public_only: bool,
    trust_proxy: bool,
    tls: Option<ClientConfig>,
    resolve: HashMap<String, IpAddr>,
}

impl std::fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientBuilder").field("user_agent", &self.user_agent).finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// What `User-Agent` says; none is sent without it.
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// The time for a whole exchange, from sending the request to the last byte of the answer; none by default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The time for a connection: the name, TCP, the proxy, TLS.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// The longest time in which no byte moves, neither of the request nor of the answer.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Follows up to so many redirects; none by default – the answer is the redirect then. Never from HTTPS to HTTP;
    /// credentials (every field but a few harmless ones) and bodies never go to another origin.
    pub fn redirects(mut self, most: usize) -> Self {
        self.redirects = most;
        self
    }

    /// Refuses plain HTTP, in redirects too.
    pub fn https_only(mut self, only: bool) -> Self {
        self.https_only = only;
        self
    }

    /// Only HTTPS to public addresses ([`is_public`](crate::is_public)), for requests to where someone else says. The
    /// address is checked when connecting, on every redirect; proxies of the environment are not used, since they
    /// would resolve the name themselves – unless they are [trusted](Self::trust_proxy) with that.
    pub fn public_only(mut self, only: bool) -> Self {
        self.public_only = only;
        self
    }

    /// With [`public_only`](Self::public_only): requests go through the proxy the environment names, by `CONNECT`, and
    /// **it alone** sees what a name resolves to – refusing names that point inside is its task then. What the client
    /// can tell by itself it still refuses, in redirects too: plain HTTP, `localhost`, and URLs whose host is an address
    /// that is not public. Where no proxy is named, and for the hosts of `NO_PROXY`, the addresses are checked as ever.
    /// Without `public_only` it changes nothing: such a client uses the proxies anyway.
    pub fn trust_proxy(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        self
    }

    /// TLS settings of one's own instead of the system's trust store ([`tls`]); ALPN is the client's.
    pub fn tls(mut self, config: ClientConfig) -> Self {
        self.tls = Some(config);
        self
    }

    /// Reaches `host` at `address` without asking the system's resolver.
    pub fn resolve(mut self, host: &str, address: IpAddr) -> Self {
        self.resolve.insert(host.to_ascii_lowercase(), address);
        self
    }

    /// The client. Fails if TLS cannot be set up, or the user agent has characters no header may have.
    pub fn build(self) -> Result<Client> {
        self.build_with(Proxies::from_env())
    }

    pub(crate) fn build_with(self, proxies: Proxies) -> Result<Client> {
        if self.user_agent.as_ref().is_some_and(|value| !crate::message::is_value(value.as_bytes())) {
            return Err(Error::new(Kind::Request, "the user agent has control characters"));
        }
        let tls = match self.tls {
            Some(config) => Arc::new(tls::for_http(config)),
            None => tls::shared()?,
        };
        Ok(Client {
            inner: Arc::new(Inner {
                connector: Connector {
                    timeout: self.connect_timeout,
                    tls,
                    resolve: self.resolve,
                    public_only: self.public_only,
                },
                proxies: if self.public_only && !self.trust_proxy { Proxies::default() } else { proxies },
                pool: Arc::default(),
                user_agent: self.user_agent,
                timeout: self.timeout,
                read_timeout: self.read_timeout,
                redirects: self.redirects,
                https_only: self.https_only,
            }),
        })
    }
}

/// What can be the URL of a request.
pub trait IntoUrl {
    fn into_url(self) -> std::result::Result<Url, url::ParseError>;
}

impl IntoUrl for Url {
    fn into_url(self) -> std::result::Result<Url, url::ParseError> {
        Ok(self)
    }
}

impl IntoUrl for &Url {
    fn into_url(self) -> std::result::Result<Url, url::ParseError> {
        Ok(self.clone())
    }
}

impl IntoUrl for &str {
    fn into_url(self) -> std::result::Result<Url, url::ParseError> {
        Url::parse(self)
    }
}

impl IntoUrl for &String {
    fn into_url(self) -> std::result::Result<Url, url::ParseError> {
        Url::parse(self)
    }
}

impl IntoUrl for String {
    fn into_url(self) -> std::result::Result<Url, url::ParseError> {
        Url::parse(&self)
    }
}

/// A request, checked: its URL is HTTP with a host.
struct Request {
    method: Method,
    url: Url,
    headers: Headers,
    body: Body,
}

/// A request being put together. What is wrong with it is said by [`send`](RequestBuilder::send).
#[must_use = "a request is sent by `send`"]
pub struct RequestBuilder {
    client: Client,
    request: Result<Request>,
}

impl std::fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBuilder").finish_non_exhaustive()
    }
}

impl RequestBuilder {
    /// Adds a header field. The client writes those that frame the message itself (`Host`, `Content-Length` …).
    pub fn header(mut self, name: &str, value: impl AsRef<str>) -> Self {
        if let Ok(request) = &mut self.request {
            let own = OWN.iter().any(|own| own.eq_ignore_ascii_case(name));
            if own || !request.headers.append(name.as_bytes(), value.as_ref().as_bytes()) {
                // The name only: the value may be a secret.
                self.request = Err(Error::new(Kind::Request, format!("the header {name:?} cannot be sent")));
            }
        }
        self
    }

    fn content_type(self, value: &str) -> Self {
        let has = self.request.as_ref().is_ok_and(|request| request.headers.contains("content-type"));
        if has { self } else { self.header("content-type", value) }
    }

    /// `Authorization: Bearer`.
    pub fn bearer_auth(self, token: impl AsRef<str>) -> Self {
        self.header("authorization", format!("Bearer {}", token.as_ref()))
    }

    /// `Authorization: Basic`.
    pub fn basic_auth(self, user: &str, password: &str) -> Self {
        self.header("authorization", basic(user, password))
    }

    pub fn body(mut self, body: impl Into<Body>) -> Self {
        if let Ok(request) = &mut self.request {
            request.body = body.into();
        }
        self
    }

    /// A body of `application/x-www-form-urlencoded` pairs.
    pub fn form<K: AsRef<str>, V: AsRef<str>>(self, pairs: &[(K, V)]) -> Self {
        let pairs = pairs.iter().map(|(name, value)| (name.as_ref(), value.as_ref()));
        let body = kernoid_codec::percent::form::encode(pairs);
        self.content_type("application/x-www-form-urlencoded").body(body)
    }

    /// A JSON body.
    #[cfg(feature = "json")]
    pub fn json(mut self, value: &(impl serde::Serialize + ?Sized)) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => self.content_type("application/json").body(body),
            Err(error) => {
                self.request = self.request.and_then(|_| {
                    Err(Error::new(Kind::Request, format!("the body cannot be written as JSON: {error}")))
                });
                self
            }
        }
    }

    /// Sends the request and waits for the head of the answer. Dropping the future gives the request up.
    pub async fn send(self) -> Result<Response> {
        let RequestBuilder { client, request } = self;
        let request = request?;
        let origin = target_of(&request.url)?.to_string();
        let deadline = client.inner.timeout.map(|timeout| Instant::now() + timeout);
        let sending = client.inner.follow(request, deadline);
        let answer = match deadline {
            None => sending.await,
            Some(deadline) => timeout_at(deadline, sending).await.unwrap_or_else(|_| {
                let limit = client.inner.timeout.unwrap_or_default();
                Err(Error::new(Kind::Timeout, format!("no answer within {limit:?}")))
            }),
        };
        answer.map_err(|error| error.at(&origin))
    }
}

fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", kernoid_codec::base64::STANDARD.encode(format!("{user}:{password}")))
}

/// The origin of a URL; fails unless it is HTTP or HTTPS.
fn target_of(url: &Url) -> Result<Target> {
    let tls = match url.scheme() {
        "https" => true,
        "http" => false,
        scheme => return Err(Error::new(Kind::Request, format!("{scheme} is not HTTP"))),
    };
    match (url.host(), url.port_or_known_default()) {
        (Some(host), Some(port)) => Ok(Target { tls, host: host.to_owned(), port }),
        _ => Err(Error::new(Kind::Request, "a URL without a host")),
    }
}

impl Client {
    /// A client's settings: the system's trust store, proxies of the environment, no time limits, no redirects.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// A request of any method.
    pub fn request(&self, method: Method, url: impl IntoUrl) -> RequestBuilder {
        let request = url
            .into_url()
            .map_err(|error| Error::new(Kind::Request, format!("not a URL: {error}")))
            .and_then(|mut url| {
                target_of(&url)?;
                let mut headers = Headers::default();
                // `https://user:password@host`: said as RFC 7617 has it, never in the request's target.
                if !url.username().is_empty() || url.password().is_some() {
                    let decode = |text| String::from_utf8_lossy(&kernoid_codec::percent::decode(text)).into_owned();
                    let value = basic(&decode(url.username()), &decode(url.password().unwrap_or_default()));
                    let _ = headers.append(b"authorization", value.as_bytes());
                    let _ = url.set_username("");
                    let _ = url.set_password(None);
                }
                Ok(Request { method, url, headers, body: Body::Empty })
            });
        RequestBuilder { client: self.clone(), request }
    }

    pub fn get(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    pub fn head(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    pub fn post(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    pub fn put(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    #[cfg(test)]
    pub(crate) fn idle(&self) -> usize {
        self.inner.pool.len()
    }
}

impl Inner {
    /// Sends a request, and again where redirects lead (RFC 9110, 15.4).
    async fn follow(&self, mut request: Request, deadline: Option<Instant>) -> Result<Response> {
        let mut followed = 0;
        loop {
            let target = target_of(&request.url)?;
            let refused = |message: String| Error::new(Kind::Refused, message);
            if self.connector.public_only {
                check_public_url(&request.url).map_err(refused)?;
            } else if self.https_only && !target.tls {
                return Err(refused("not HTTPS".into()));
            }
            let response =
                self.exchange(&mut request, &target, deadline).await.map_err(|error| error.at(&target.to_string()))?;
            let status = response.status();
            let moved = matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308);
            let Some(location) = response.headers().get("location").filter(|_| moved && self.redirects > 0) else {
                return Ok(response);
            };
            let wrong = |message: &str| Error::new(Kind::Redirect, message).at(&target.to_string());
            if followed == self.redirects {
                return Err(wrong("too many redirects"));
            }
            followed += 1;
            let url = request.url.join(location).map_err(|_| wrong("a redirect to something that is no URL"))?;
            let next = target_of(&url).map_err(|_| wrong("a redirect to something that is not HTTP"))?;
            if target.tls && !next.tls {
                return Err(wrong("a redirect from HTTPS to HTTP"));
            }
            let get = match status {
                Status::SEE_OTHER => request.method != Method::HEAD,
                // What everyone does, and RFC 9110, 15.4.2 allows.
                Status::MOVED_PERMANENTLY | Status::FOUND => request.method == Method::POST,
                _ => false,
            };
            if get {
                request.method = Method::GET;
                request.body = Body::Empty;
                request.headers.retain(|name| name != "content-type");
            }
            if !request.body.again() {
                // It cannot be sent a second time: the caller sees the redirect.
                return Ok(response);
            }
            if next != target {
                if !matches!(request.body, Body::Empty) {
                    return Err(wrong("a redirect of a request with a body to another origin"));
                }
                request.headers.retain(|name| HARMLESS.contains(&name));
            }
            request.url = url;
        }
    }

    /// Sends a request once: on a connection kept from before – and then on a new one, if that turns out to have been
    /// closed before the server said anything and sending twice does no harm (RFC 9110, 9.2.2) –, or on a new one.
    async fn exchange(&self, request: &mut Request, target: &Target, deadline: Option<Instant>) -> Result<Response> {
        let proxy = self.proxies.of(&request.url).map_err(|message| Error::new(Kind::Connect, message))?;
        // Plain HTTP goes to the proxy as it is, with the whole URL as its target (RFC 9112, 3.2.2).
        let plainly = proxy.filter(|_| !target.tls);
        let path = &request.url[url::Position::BeforePath..url::Position::AfterQuery];
        let path = if plainly.is_some() { format!("{target}{path}") } else { path.to_owned() };
        let mut own = Vec::new();
        if says_length(&request.method, &request.body) {
            own.push(match request.body.length() {
                Some(length) => ("content-length", length.to_string()),
                None => ("transfer-encoding", "chunked".to_owned()),
            });
        }
        if !request.headers.contains("accept") {
            own.push(("accept", "*/*".to_owned()));
        }
        if let Some(user_agent) = self.user_agent.as_ref().filter(|_| !request.headers.contains("user-agent")) {
            own.push(("user-agent", user_agent.clone()));
        }
        if let Some(authorization) = plainly.and_then(|proxy| proxy.authorization.clone()) {
            own.push(("proxy-authorization", authorization));
        }
        let fields = request.headers.iter().chain(own.iter().map(|(name, value)| (*name, value.as_bytes())));
        let head = request_head(request.method.as_str(), &path, &target.authority(), fields);

        let mut kept = self.pool.take(target).await;
        loop {
            let old = kept.is_some();
            let mut conn = match kept.take() {
                Some(conn) => conn,
                None => self.connector.connect(target, proxy).await?,
            };
            match conn.exchange(head.clone(), &mut request.body, self.read_timeout).await {
                Ok((head, sent)) => {
                    let framing = head.framing(&request.method);
                    let (decoder, keep) = framing.map_err(|message| Error::new(Kind::Protocol, message))?;
                    let length = match &decoder {
                        crate::wire::Decoder::Length(length) => Some(*length),
                        crate::wire::Decoder::Done => Some(0),
                        _ => None,
                    };
                    let body = Incoming {
                        conn: Some(conn),
                        decoder,
                        length,
                        pool: (keep && sent).then(|| self.pool.clone()),
                        target: target.clone(),
                        deadline,
                        idle: self.read_timeout,
                    };
                    return Ok(Response::new(head.status, head.headers, body));
                }
                Err(failure) if old && !failure.answered && request.method.is_idempotent() && request.body.again() => {}
                Err(failure) => return Err(failure.error),
            }
        }
    }
}
