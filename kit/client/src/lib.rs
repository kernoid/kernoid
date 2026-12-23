// SPDX-License-Identifier: MIT
//! kernoid's Rust SDK for clients. JMAP (RFC 8620) over HTTPS: the session, method calls with result references,
//! uploads, downloads and the push stream. Typed calls for mail, files, calendars, tasks, contacts and principals are in the
//! submodules; end-to-end encrypted mail in `e2e` (KPR 0006), finding a server in `srv`, iCalendar and vCard files in
//! `transfer`, a folder kept in step with a file store in `sync` (the feature `sync`), calendars, tasks and contacts in an
//! encrypted space instead of on a server in `collections` (the feature of that name). Everything is async on tokio;
//! the terminal app and the apps share it.

pub mod account;
pub mod attachments;
pub mod calendars;
#[cfg(feature = "collections")]
pub mod collections;
pub mod contacts;
#[cfg(feature = "credentials")]
pub mod credentials;
pub mod e2e;
pub mod files;
mod instances;
#[cfg(feature = "keystore")]
pub use kernoid_crypt::keystore;
pub mod mail;
pub mod notifications;
pub mod oidc;
pub mod push;
pub mod reply;
pub mod srv;
#[cfg(feature = "sync")]
pub mod sync;
pub mod tasks;
pub mod transfer;
pub mod uploads;

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{Stream, stream};
use kernoid_http::Kind;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const CALENDARS: &str = "urn:ietf:params:jmap:calendars";
pub const TASKS: &str = "urn:ietf:params:jmap:tasks";
pub const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
pub const FILENODE: &str = "urn:ietf:params:jmap:filenode";
/// kernoid's extension for the versions of a file (`FileVersion/get`).
pub const FILE_VERSIONS: &str = "https://kernoid.dev/jmap/file-versions";
/// kernoid's extension for links to files for people without an account (`FileLink/*`).
pub const FILE_LINKS: &str = "https://kernoid.dev/jmap/file-links";
pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
pub const VACATION: &str = "urn:ietf:params:jmap:vacationresponse";
/// Blobs: joining uploads into one (`Blob/upload`, RFC 9404).
pub const BLOB: &str = "urn:ietf:params:jmap:blob";
/// kernoid's extension for large uploads in parts that belong together ([`uploads`]).
pub const UPLOAD_SESSIONS: &str = "https://kernoid.dev/jmap/upload-sessions";

/// What went wrong talking to the server.
#[derive(Debug)]
pub enum Error {
    /// The address and password were not accepted (401).
    Unauthorized,
    /// The server answered with another status than expected; with the detail of its problem, if it sent one.
    Status(u16, Option<String>),
    /// The connection failed or broke.
    Transport(String),
    /// A method call failed (RFC 8620, 3.6.2) or a request was refused as a whole (3.6.1).
    Method { kind: String, description: Option<String> },
    /// A change of `*/set` was refused (RFC 8620, 5.3).
    Set { kind: String, description: Option<String> },
    /// The answer was not what JMAP says it is.
    Protocol(String),
    /// Reading or writing a local file.
    Io(std::io::Error),
    /// End-to-end encryption: unlocking the key, encrypting, decrypting (KPR 0006).
    E2e(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "the address or password was not accepted"),
            Self::Status(status, Some(detail)) => write!(f, "the server answered {status}: {detail}"),
            Self::Status(status, None) => write!(f, "the server answered {status}"),
            Self::Transport(error) => write!(f, "connection: {error}"),
            Self::Method { kind, description: Some(description) }
            | Self::Set { kind, description: Some(description) } => {
                write!(f, "{kind}: {description}")
            }
            Self::Method { kind, description: None } | Self::Set { kind, description: None } => write!(f, "{kind}"),
            Self::Protocol(error) => write!(f, "unexpected answer: {error}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::E2e(error) => write!(f, "end-to-end encryption: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<kernoid_http::Error> for Error {
    fn from(error: kernoid_http::Error) -> Self {
        Self::Transport(error.to_string())
    }
}

impl From<kernoid_crypt::openpgp::Error> for Error {
    fn from(error: kernoid_crypt::openpgp::Error) -> Self {
        Self::E2e(error.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// An account in the session (RFC 8620, 2): the user's own, one shared with them, or a drive of their tenant.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub name: String,
    #[serde(default)]
    pub is_personal: bool,
    #[serde(default)]
    pub is_read_only: bool,
    #[serde(default)]
    pub account_capabilities: Map<String, Value>,
    /// kernoid marks the accounts that are drives – folders the tenant owns (KPR 0005).
    #[serde(default, rename = "kernoid:drive")]
    pub drive: bool,
}

/// The session resource (RFC 8620, 2).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    #[serde(default)]
    pub capabilities: Map<String, Value>,
    pub accounts: BTreeMap<String, Account>,
    #[serde(default)]
    pub primary_accounts: BTreeMap<String, String>,
    pub username: String,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    #[serde(default)]
    pub event_source_url: String,
    #[serde(default)]
    pub state: String,
}

impl Session {
    /// The user's own account for a capability.
    pub fn primary(&self, capability: &str) -> Option<&str> {
        self.primary_accounts.get(capability).map(String::as_str)
    }

    /// The accounts that have a capability, the primary one first, then by name.
    pub fn accounts_with(&self, capability: &str) -> Vec<(&str, &Account)> {
        let primary = self.primary(capability);
        let mut out: Vec<_> = self
            .accounts
            .iter()
            .filter(|(_, account)| account.account_capabilities.contains_key(capability))
            .map(|(id, account)| (id.as_str(), account))
            .collect();
        out.sort_by(|a, b| (Some(a.0) != primary, &a.1.name).cmp(&(Some(b.0) != primary, &b.1.name)));
        out
    }
}

/// The responses to one request, in order: name, arguments, call id.
#[derive(Debug, Clone)]
pub struct Responses(pub Vec<(String, Value, String)>);

impl Responses {
    /// The (first) response to a call id.
    pub fn get(&self, id: &str) -> Option<&Value> {
        self.0.iter().find(|(_, _, call)| call == id).map(|(_, value, _)| value)
    }

    /// The (first) response to a call id, as `T`.
    pub fn parse<T: serde::de::DeserializeOwned>(&self, id: &str) -> Result<T> {
        let value = self.get(id).ok_or_else(|| Error::Protocol(format!("no response to {id}")))?;
        serde_json::from_value(value.clone()).map_err(|error| Error::Protocol(format!("{id}: {error}")))
    }
}

/// The scheme and authority of an absolute URL (`https://host:port`), and the rest (path and query, at least `/`).
/// `None` for one with a user in it, or with characters readers of URLs disagree about: what is taken for the host here
/// must be what is connected to.
pub fn split_origin(url: &str) -> Option<(&str, &str)> {
    let (scheme, after) = url.split_once("://")?;
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) {
        return None;
    }
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..end];
    if authority.is_empty()
        || authority.contains(['@', '\\'])
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let origin = &url[..scheme.len() + 3 + end];
    let rest = &after[end..];
    Some((origin, if rest.is_empty() { "/" } else { rest }))
}

/// The host of an origin, without port and brackets.
fn host(origin: &str) -> &str {
    let authority = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(host, _)| host);
    }
    authority.split_once(':').map_or(authority, |(host, _)| host)
}

/// Whether plain HTTP to this origin stays on this machine: loopback addresses, `localhost` and `*.localhost`.
pub fn is_local(origin: &str) -> bool {
    // Read as the HTTP client does.
    let Some(url) = split_origin(origin).and_then(|(origin, _)| url::Url::parse(origin).ok()) else { return false };
    match url.host() {
        Some(url::Host::Domain(host)) => host == "localhost" || host.ends_with(".localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// Percent-encodes everything but RFC 3986's unreserved characters, for the variables of URL templates.
pub fn encode(value: &str) -> String {
    kernoid_codec::percent::encode(value, &kernoid_codec::percent::NOT_UNRESERVED)
}

/// Where to find the session for what the user gave: a server (`https://host`, with or without a path) or, without
/// one, the domain of the address – `https://<domain>/.well-known/jmap` (RFC 8620, 2.2).
pub fn session_url(server: Option<&str>, address: &str) -> Result<String> {
    let server = match server {
        Some(server) if server.contains("://") => server.trim_end_matches('/').to_owned(),
        Some(server) => format!("https://{}", server.trim_end_matches('/')),
        None => {
            let domain = address
                .rsplit_once('@')
                .map(|(_, domain)| domain)
                .filter(|domain| !domain.is_empty())
                .ok_or_else(|| Error::Protocol("give a server, or an address with a domain".into()))?;
            format!("https://{domain}")
        }
    };
    let (_, path) = split_origin(&server).ok_or_else(|| Error::Protocol(format!("not a URL: {server}")))?;
    Ok(if path == "/" { format!("{server}/.well-known/jmap") } else { server })
}

/// How a connection is made.
#[derive(Debug, Clone)]
pub struct Options {
    /// Allow plain HTTP to hosts other than this machine (the password would travel readable).
    pub allow_http: bool,
    /// Who is asking, in `User-Agent` (`kernoid-tui/0.9.0`).
    pub user_agent: String,
}

impl Default for Options {
    fn default() -> Self {
        Self { allow_http: false, user_agent: concat!("kernoid-client/", env!("CARGO_PKG_VERSION")).into() }
    }
}

/// What a request to kernoid's own API carries.
pub(crate) enum Body {
    Json(Value),
    Bytes(Vec<u8>, String),
}

/// A logged-in JMAP client: the session and the credentials, sent only to the origin the session came from.
#[derive(Clone)]
pub struct Client {
    http: kernoid_http::Client,
    /// A client without overall timeout, for transfers and the push stream.
    streaming: kernoid_http::Client,
    /// `Basic …` or `Bearer …`; shared by the clones, so that a renewed access token reaches them all.
    authorization: std::sync::Arc<std::sync::RwLock<String>>,
    origin: String,
    session_url: String,
    pub session: Session,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("origin", &self.origin).field("username", &self.session.username).finish()
    }
}

/// The problem detail of an error answer (RFC 9457), if it has one.
fn problem_detail(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    value.get("detail").or_else(|| value.get("description")).and_then(Value::as_str).map(str::to_owned)
}

/// An HTTP client (kernoid-http): TLS on AWS-LC with the system's trust store, post-quantum key exchange preferred;
/// redirects followed up to five times – without the credentials to another origin.
fn http(origin: &str, user_agent: &str, timeout: Option<Duration>) -> Result<kernoid_http::Client> {
    let mut builder =
        kernoid_http::Client::builder().redirects(5).connect_timeout(Duration::from_secs(15)).user_agent(user_agent);
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    // `*.localhost` is this machine (RFC 6761), but not every system's resolver knows it.
    let name = host(origin);
    if name.ends_with(".localhost") {
        builder = builder.resolve(name, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    Ok(builder.build()?)
}

impl Client {
    /// Fetches the session at `session_url` with HTTP Basic – the address and an app password.
    pub async fn connect(session_url: &str, username: &str, password: &str, options: &Options) -> Result<Self> {
        let credentials = kernoid_codec::base64::STANDARD.encode(format!("{username}:{password}"));
        Self::open(session_url, username, format!("Basic {credentials}"), options).await
    }

    /// Fetches the session at `session_url` with an OpenID Connect access token of kernoid with the scope
    /// `urn:kernoid:data` – from [`oidc`]. Renew it with [`Client::set_access_token`] before it expires.
    pub async fn connect_with_token(session_url: &str, access_token: &str, options: &Options) -> Result<Self> {
        Self::open(session_url, "", format!("Bearer {access_token}"), options).await
    }

    /// A new access token for this client and its clones (after [`oidc::refresh`]).
    pub fn set_access_token(&self, access_token: &str) {
        *self.authorization.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = format!("Bearer {access_token}");
    }

    /// The access token of a login by token – what the relay takes from an account (not an app password).
    pub(crate) fn bearer(&self) -> Option<String> {
        self.authorization().strip_prefix("Bearer ").map(str::to_owned)
    }

    fn authorization(&self) -> String {
        self.authorization.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    async fn open(session_url: &str, username: &str, authorization: String, options: &Options) -> Result<Self> {
        let (origin, _) =
            split_origin(session_url).ok_or_else(|| Error::Protocol(format!("not a URL: {session_url}")))?;
        let origin = origin.to_owned();
        if !origin.starts_with("https://")
            && !(options.allow_http && origin.starts_with("http://"))
            && !is_local(&origin)
        {
            return Err(Error::Protocol(format!("{origin} is not HTTPS; the password would travel readable")));
        }
        let mut client = Self {
            http: http(&origin, &options.user_agent, Some(Duration::from_secs(120)))?,
            streaming: http(&origin, &options.user_agent, None)?,
            authorization: std::sync::Arc::new(std::sync::RwLock::new(authorization)),
            origin,
            session_url: session_url.to_owned(),
            session: Session {
                capabilities: Map::new(),
                accounts: BTreeMap::new(),
                primary_accounts: BTreeMap::new(),
                username: username.to_owned(),
                api_url: String::new(),
                download_url: String::new(),
                upload_url: String::new(),
                event_source_url: String::new(),
                state: String::new(),
            },
        };
        client.session = client.fetch_session(session_url).await?;
        Ok(client)
    }

    /// Fetches the session again (after a `StateChange` of the session, or to see new accounts).
    pub async fn refresh_session(&mut self) -> Result<()> {
        self.session = self.fetch_session(&self.session_url.clone()).await?;
        Ok(())
    }

    async fn fetch_session(&self, url: &str) -> Result<Session> {
        let response = self
            .http
            .get(url)
            .header("authorization", self.authorization())
            .header("accept", "application/json")
            .send()
            .await?;
        let body = check(response, 200).await?;
        serde_json::from_str(&body).map_err(|error| Error::Protocol(format!("the session: {error}")))
    }

    /// The origin this client talks to.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// A URL of the session on the origin the session came from – the credentials go nowhere else. A server that
    /// serves its API on another host is not supported (OPEN).
    pub(crate) fn here(&self, url: &str) -> String {
        match split_origin(url) {
            Some((_, rest)) => format!("{}{rest}", self.origin),
            None if url.starts_with('/') => format!("{}{url}", self.origin),
            None => format!("{}/{url}", self.origin),
        }
    }

    /// How many objects one `*/set` may create, change and destroy (RFC 8620, 2: `maxObjectsInSet`).
    pub(crate) fn objects_in_set(&self) -> usize {
        self.at_once("maxObjectsInSet")
    }

    /// How many objects one `*/get` answers (`maxObjectsInGet`).
    pub(crate) fn objects_in_get(&self) -> usize {
        self.at_once("maxObjectsInGet")
    }

    fn at_once(&self, limit: &str) -> usize {
        let most = self.session.capabilities.get(CORE).and_then(|core| core.get(limit)).and_then(Value::as_u64);
        most.map_or(500, |most| most.max(1) as usize)
    }

    /// The user's own account for a capability.
    pub fn primary(&self, capability: &str) -> Result<String> {
        self.session
            .primary(capability)
            .map(str::to_owned)
            .ok_or_else(|| Error::Method { kind: "accountNotFound".into(), description: Some(capability.into()) })
    }

    /// Runs method calls; the first method error fails them all.
    pub async fn request(&self, using: &[&str], calls: Vec<(&str, Value, &str)>) -> Result<Responses> {
        self.request_with(&self.http, using, calls).await
    }

    /// The same with the client given: the one for transfers waits for what takes the server long.
    async fn request_with(
        &self,
        http: &kernoid_http::Client,
        using: &[&str],
        calls: Vec<(&str, Value, &str)>,
    ) -> Result<Responses> {
        let mut capabilities = vec![CORE];
        capabilities.extend(using.iter().filter(|capability| **capability != CORE));
        let calls: Vec<Value> = calls.into_iter().map(|(name, arguments, id)| json!([name, arguments, id])).collect();
        let body = json!({ "using": capabilities, "methodCalls": calls }).to_string();
        let response = http
            .post(self.here(&self.session.api_url))
            .header("authorization", self.authorization())
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(body)
            .send()
            .await?;
        let status = response.status().as_u16();
        let text = limited_text(response, 64 << 20).await?;
        if status == 401 {
            return Err(Error::Unauthorized);
        }
        let value: Value = serde_json::from_str(&text).map_err(|_| Error::Status(status, problem_detail(&text)))?;
        if status != 200 {
            // A request refused as a whole (RFC 8620, 3.6.1) is a problem with a type.
            let kind = value.get("type").and_then(Value::as_str).unwrap_or("serverFail");
            let kind = kind.rsplit(':').next().unwrap_or(kind).to_owned();
            return Err(Error::Method { kind, description: problem_detail(&text) });
        }
        let responses = value
            .get("methodResponses")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::Protocol("no methodResponses".into()))?;
        let mut out = Vec::with_capacity(responses.len());
        for response in responses {
            let (Some(name), Some(arguments), Some(id)) =
                (response.get(0).and_then(Value::as_str), response.get(1), response.get(2).and_then(Value::as_str))
            else {
                return Err(Error::Protocol("a malformed method response".into()));
            };
            if name == "error" {
                return Err(Error::Method {
                    kind: arguments.get("type").and_then(Value::as_str).unwrap_or("serverFail").to_owned(),
                    description: arguments.get("description").and_then(Value::as_str).map(str::to_owned),
                });
            }
            out.push((name.to_owned(), arguments.clone(), id.to_owned()));
        }
        Ok(Responses(out))
    }

    /// Every object of `kind` that `query` finds, as `get` asks for them – both with the `accountId` –, however many
    /// there are: page by page, as a server refuses a `*/get` of more than it answers at once.
    pub(crate) async fn find(
        &self,
        using: &[&str],
        kind: &str,
        mut query: Value,
        mut get: Value,
    ) -> Result<Vec<Value>> {
        let (query_name, get_name) = (format!("{kind}/query"), format!("{kind}/get"));
        let limit = self.objects_in_get();
        get["#ids"] = ids_of("q", &query_name);
        query["limit"] = json!(limit);
        let mut found = Vec::new();
        let mut position = 0;
        loop {
            query["position"] = json!(position);
            let calls = vec![(query_name.as_str(), query.clone(), "q"), (get_name.as_str(), get.clone(), "g")];
            let responses = self.request(using, calls).await?;
            let list = |call: &str, member: &str| -> Vec<Value> {
                let list = responses.get(call).and_then(|response| response.get(member)).and_then(Value::as_array);
                list.cloned().unwrap_or_default()
            };
            let ids = list("q", "ids").len();
            found.extend(list("g", "list"));
            // A server may give fewer than asked for, and says so (RFC 8620, 5.5).
            let most = responses.get("q").and_then(|query| query.get("limit")).and_then(Value::as_u64);
            if ids == 0 || ids < most.map_or(limit, |most| most as usize) {
                return Ok(found);
            }
            position += ids;
        }
    }

    /// One method call; its response.
    pub async fn call(&self, using: &[&str], name: &str, arguments: Value) -> Result<Value> {
        let responses = self.request(using, vec![(name, arguments, "0")]).await?;
        responses.get("0").cloned().ok_or_else(|| Error::Protocol(format!("no response to {name}")))
    }

    /// A request to kernoid's own API (`/v1/…`, Problem Details on errors) on the origin of the session, with the
    /// login's credentials; the answer's body, empty for `204`. `body` is JSON, or bytes with their media type.
    pub(crate) async fn rest(&self, method: kernoid_http::Method, path: &str, body: Option<Body>) -> Result<String> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.origin))
            .header("authorization", self.authorization())
            .header("accept", "application/json");
        request = match body {
            Some(Body::Json(value)) => request.header("content-type", "application/json").body(value.to_string()),
            Some(Body::Bytes(bytes, kind)) => request.header("content-type", kind).body(bytes),
            None => request,
        };
        let response = request.send().await?;
        let status = response.status().as_u16();
        let text = limited_text(response, 4 << 20).await?;
        match status {
            401 => Err(Error::Unauthorized),
            200..=299 => Ok(text),
            status => Err(Error::Status(status, problem_detail(&text))),
        }
    }

    /// Bytes from kernoid's own API – a picture.
    pub(crate) async fn rest_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(format!("{}{path}", self.origin))
            .header("authorization", self.authorization())
            .send()
            .await?;
        match response.status().as_u16() {
            401 => Err(Error::Unauthorized),
            200 => Ok(response.bytes(64 << 20).await?.to_vec()),
            status => Err(Error::Status(status, None)),
        }
    }

    /// `<type>/set` (RFC 8620, 5.3); the first refused change fails it. `extra` adds arguments
    /// (`onDestroyRemoveChildren`, `onExists`).
    pub async fn set(&self, using: &[&str], kind: &str, account: &str, change: Value, extra: Value) -> Result<Value> {
        let mut arguments = json!({ "accountId": account });
        for source in [change, extra] {
            if let (Some(target), Value::Object(source)) = (arguments.as_object_mut(), source) {
                target.extend(source);
            }
        }
        let result = self.call(using, &format!("{kind}/set"), arguments).await?;
        set_error(&result)?;
        Ok(result)
    }

    /// The URL a blob is downloaded from (RFC 8620, 6.2).
    pub fn download_url(&self, account: &str, blob: &str, name: &str, kind: &str) -> String {
        let url = self
            .session
            .download_url
            .replace("{accountId}", &encode(account))
            .replace("{blobId}", &encode(blob))
            .replace("{name}", &encode(name))
            .replace("{type}", &encode(kind));
        self.here(&url)
    }

    /// Downloads a blob into `out`; `progress` hears the bytes so far and the whole, if the server said it.
    pub async fn download(
        &self,
        account: &str,
        blob: &str,
        name: &str,
        kind: &str,
        out: &mut (dyn AsyncWrite + Unpin + Send),
        progress: &mut (dyn FnMut(u64, Option<u64>) + Send),
    ) -> Result<u64> {
        self.download_from(account, blob, name, kind, 0, out, progress).await
    }

    /// Downloads a blob from byte `from` on (an HTTP range, RFC 9110, 14) into `out` – to go on with a download that
    /// broke off. `progress` hears the bytes of the whole blob so far (`from` included) and its size, if the server
    /// said it. Returns the bytes written to `out`. A server that sends the whole blob instead of the range is an
    /// error: what is in `out` would be wrong.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_from(
        &self,
        account: &str,
        blob: &str,
        name: &str,
        kind: &str,
        from: u64,
        out: &mut (dyn AsyncWrite + Unpin + Send),
        progress: &mut (dyn FnMut(u64, Option<u64>) + Send),
    ) -> Result<u64> {
        let url = self.download_url(account, blob, name, kind);
        let mut request = self.streaming.get(url).header("authorization", self.authorization());
        if from > 0 {
            request = request.header("range", format!("bytes={from}-"));
        }
        let mut response = request.send().await?;
        let status = response.status().as_u16();
        if status == 401 {
            return Err(Error::Unauthorized);
        }
        let expected = if from > 0 { 206 } else { 200 };
        if status != expected {
            let body = limited_text(response, 16 << 20).await.unwrap_or_default();
            return Err(Error::Status(status, problem_detail(&body)));
        }
        let length = response.content_length();
        let mut done = 0;
        while let Some(chunk) = response.chunk().await? {
            out.write_all(&chunk).await?;
            done += chunk.len() as u64;
            progress(from + done, length.map(|length| from + length));
        }
        out.flush().await?;
        if length.is_some_and(|length| length != done) {
            return Err(Error::Transport("the download broke off".into()));
        }
        Ok(done)
    }

    /// Joins uploaded blobs, in order, into one (`Blob/upload`, RFC 9404) – the way to send a large file in pieces, each
    /// of which can be sent again alone. The pieces are uploads, which the server keeps for a day.
    pub async fn join(&self, account: &str, kind: &str, pieces: &[String]) -> Result<Upload> {
        let data: Vec<Value> = pieces.iter().map(|blob| json!({ "blobId": blob })).collect();
        let arguments = json!({ "accountId": account, "create": { "whole": { "type": kind, "data": data } } });
        let result = self.call(&[BLOB], "Blob/upload", arguments).await?;
        set_error(&result)?;
        let whole =
            result.pointer("/created/whole").ok_or_else(|| Error::Protocol("Blob/upload made nothing".into()))?;
        Ok(Upload {
            account_id: account.to_owned(),
            blob_id: whole
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Protocol("Blob/upload without an id".into()))?
                .to_owned(),
            kind: kind.to_owned(),
            size: whole.get("size").and_then(Value::as_u64).unwrap_or_default(),
        })
    }

    /// Copies blobs into another account without fetching them (`Blob/copy`, RFC 8620, 6.3): those one may read in
    /// `from` are uploads in `to` then. For each id the new one; the first that was refused fails them all.
    pub async fn copy_blobs(&self, from: &str, to: &str, blobs: &[String]) -> Result<BTreeMap<String, String>> {
        let arguments = json!({ "fromAccountId": from, "accountId": to, "blobIds": blobs });
        let mut result = self.call(&[], "Blob/copy", arguments).await?;
        if let Some(refused) = result["notCopied"].as_object().and_then(|refused| refused.values().next()) {
            return Err(Error::Set {
                kind: refused["type"].as_str().unwrap_or("serverFail").to_owned(),
                description: refused["description"].as_str().map(str::to_owned),
            });
        }
        match result["copied"].take() {
            Value::Null => Ok(BTreeMap::new()),
            copied => serde_json::from_value(copied).map_err(|_| Error::Protocol("Blob/copy without ids".into())),
        }
    }

    /// Uploads content of `size` bytes (RFC 8620, 6.1); `progress` hears the bytes sent so far.
    pub async fn upload(
        &self,
        account: &str,
        kind: &str,
        content: impl AsyncRead + Send + 'static,
        size: u64,
        progress: impl FnMut(u64, u64) + Send + 'static,
    ) -> Result<Upload> {
        let url = self.here(&self.session.upload_url.replace("{accountId}", &encode(account)));
        let content = Counted { content: Box::pin(content), done: 0, size, progress: Box::new(progress) };
        let response = self
            .streaming
            .post(url)
            .header("authorization", self.authorization())
            .header("content-type", kind)
            .body(kernoid_http::Body::reader(content, Some(size)))
            .send()
            .await?;
        let body = check(response, 201).await?;
        serde_json::from_str(&body).map_err(|error| Error::Protocol(format!("the upload: {error}")))
    }

    /// Opens the push stream (RFC 8620, 7.3) for all types, with a ping each `ping` seconds: its bytes as they come.
    pub async fn event_source(
        &self,
        ping: u64,
    ) -> Result<impl Stream<Item = std::io::Result<bytes::Bytes>> + Send + Unpin + use<>> {
        let url = self
            .session
            .event_source_url
            .replace("{types}", "*")
            .replace("{closeafter}", "no")
            .replace("{ping}", &ping.to_string());
        let response = self
            .streaming
            .get(self.here(&url))
            .header("authorization", self.authorization())
            .header("accept", "text/event-stream")
            .send()
            .await?;
        match response.status().as_u16() {
            200 => Ok(Box::pin(stream::try_unfold(response, |mut response| async move {
                let chunk = response.chunk().await.map_err(std::io::Error::other)?;
                Ok(chunk.map(|chunk| (chunk, response)))
            }))),
            401 => Err(Error::Unauthorized),
            status => Err(Error::Status(status, None)),
        }
    }
}

/// The body of an answer, refused beyond `limit` bytes.
async fn limited_text(response: kernoid_http::Response, limit: usize) -> Result<String> {
    response.text(limit).await.map_err(|error| match error.kind() {
        Kind::TooLarge | Kind::Decode => Error::Protocol(error.to_string()),
        _ => error.into(),
    })
}

/// Content being uploaded, telling `progress` how much of it has been taken.
struct Counted {
    content: Pin<Box<dyn AsyncRead + Send>>,
    done: u64,
    size: u64,
    progress: Box<dyn FnMut(u64, u64) + Send>,
}

impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        std::task::ready!(this.content.as_mut().poll_read(cx, buf))?;
        let read = (buf.filled().len() - before) as u64;
        if read > 0 {
            this.done += read;
            (this.progress)(this.done, this.size);
        }
        Poll::Ready(Ok(()))
    }
}

/// The body of an answer with the status expected; else the error it amounts to.
async fn check(response: kernoid_http::Response, expected: u16) -> Result<String> {
    let status = response.status().as_u16();
    let body = limited_text(response, 16 << 20).await.unwrap_or_default();
    match status {
        401 => Err(Error::Unauthorized),
        status if status == expected || (expected == 201 && status == 200) => Ok(body),
        status => Err(Error::Status(status, problem_detail(&body))),
    }
}

/// The first refused change of a `*/set` response, as an error.
pub fn set_error(result: &Value) -> Result<()> {
    for key in ["notCreated", "notUpdated", "notDestroyed"] {
        if let Some(first) = result.get(key).and_then(Value::as_object).and_then(|failed| failed.values().next()) {
            return Err(Error::Set {
                kind: first.get("type").and_then(Value::as_str).unwrap_or("serverFail").to_owned(),
                description: first.get("description").and_then(Value::as_str).map(str::to_owned),
            });
        }
    }
    Ok(())
}

/// The answer to an upload (RFC 8620, 6.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Upload {
    pub account_id: String,
    pub blob_id: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    pub size: u64,
}

/// `#ids` referring to the `/ids` of a query call (RFC 8620, 3.7).
pub fn ids_of(call: &str, name: &str) -> Value {
    json!({ "resultOf": call, "name": name, "path": "/ids" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(split_origin("https://a.example/jmap/api"), Some(("https://a.example", "/jmap/api")));
        assert_eq!(split_origin("http://[::1]:8080"), Some(("http://[::1]:8080", "/")));
        assert_eq!(split_origin("https://a.example?x"), Some(("https://a.example", "?x")));
        assert_eq!(split_origin("/jmap/api"), None);
        assert_eq!(split_origin("https:///x"), None);
        assert!(is_local("http://localhost:8080"));
        assert!(is_local("http://login.example.localhost"));
        assert!(is_local("http://127.0.0.1:1"));
        assert!(is_local("http://[::1]:1"));
        assert!(!is_local("http://example.org"));
        assert!(!is_local("http://localhost.example.org"));
    }

    #[test]
    fn a_host_is_what_is_connected_to() {
        // Readers of URLs take a backslash for a slash, and what is before an `@` for a user.
        for url in
            ["http://evil.example\\@localhost/", "http://localhost@evil.example/", "http://evil.example\t.localhost/"]
        {
            assert_eq!(split_origin(url), None, "{url}");
            assert!(!is_local(url) && session_url(Some(url), "a@x.example").is_err(), "{url}");
        }
        assert!(session_url(Some("alice:secret@login.example"), "a").is_err());
    }

    #[test]
    fn session_urls() {
        assert_eq!(session_url(None, "a@firma.example").unwrap(), "https://firma.example/.well-known/jmap");
        assert_eq!(session_url(Some("login.example"), "a").unwrap(), "https://login.example/.well-known/jmap");
        assert_eq!(session_url(Some("http://localhost:8080/"), "a").unwrap(), "http://localhost:8080/.well-known/jmap");
        assert_eq!(session_url(Some("https://x/jmap/session"), "a").unwrap(), "https://x/jmap/session");
        assert!(session_url(None, "nodomain").is_err());
    }

    #[test]
    fn encoding() {
        assert_eq!(encode("a b/ä.txt"), "a%20b%2F%C3%A4.txt");
        assert_eq!(encode("text/plain"), "text%2Fplain");
    }

    #[test]
    fn set_errors() {
        assert!(set_error(&json!({ "created": { "a": {} } })).is_ok());
        let error = set_error(&json!({ "notUpdated": { "x": { "type": "forbidden", "description": "no" } } }));
        assert!(matches!(error, Err(Error::Set { kind, .. }) if kind == "forbidden"));
    }
}
