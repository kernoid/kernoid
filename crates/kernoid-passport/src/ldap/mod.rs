// SPDX-License-Identifier: AGPL-3.0-or-later
//! The directory over LDAPv3 (RFC 4511; KPR 0023, 4) for software that reads one: each tenant's people and groups,
//! read only. Messages are kernoid's own too (`proto`: BER as RFC 4511 has it).
//!
//! An account binds over TLS – LDAPS, or after `StartTLS` – with its address or its DN and an app password, or its
//! password if it needs no second factor; failures count like failed logins. A bound account reads its tenant's
//! tree (`tree`); without a bind, only the root DSE. What would change the directory is refused: the directory is
//! kept with kernoid's API, SCIM or the web app. A session ends when the login it was bound with does.

pub mod proto;
pub mod tree;

use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::{SinkExt, StreamExt};
use kernoid_accounts::{Identity, IdentityError, account::AccountInfo};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{codec::Framed, sync::CancellationToken};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ldap::proto::{
    BindAuth, BindResponse, Codec, Control, ExtendedResponse, LdapResult, Message, Op, ResultCode, Scope, SearchRequest,
};

/// A connection, plain or upgraded to TLS.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The server's settings, from `[ldap]`.
#[derive(Debug, Clone)]
pub struct Settings {
    /// How long a session may say nothing.
    pub timeout: Duration,
    /// The most entries one search returns.
    pub max_entries: usize,
    /// How long a bind stands before the login it was made with is checked again.
    pub recheck: Duration,
}

/// [`Settings::recheck`] of the server.
const RECHECK: Duration = Duration::from_secs(5 * 60);

impl Settings {
    pub fn from_config(ldap: &kernoid_config::Ldap) -> Self {
        Self { timeout: Duration::from_secs(ldap.timeout_seconds), max_entries: ldap.max_entries, recheck: RECHECK }
    }
}

struct Inner {
    settings: Settings,
    identity: Identity,
    tls: TlsAcceptor,
    /// Port 636: TLS before anything is said; otherwise `StartTLS`.
    implicit_tls: bool,
}

/// An LDAP listener.
#[derive(Clone)]
pub struct Server(Arc<Inner>);

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").field("implicit_tls", &self.0.implicit_tls).finish_non_exhaustive()
    }
}

impl Server {
    /// Binding needs TLS, so there is no server without certificates.
    pub fn new(settings: Settings, identity: Identity, tls: Arc<rustls::ServerConfig>, implicit_tls: bool) -> Self {
        Self(Arc::new(Inner { settings, identity, tls: TlsAcceptor::from(tls), implicit_tls }))
    }

    /// Accepts connections until `shutdown`, at most `max_connections` sessions at once.
    pub async fn serve(self, listener: TcpListener, max_connections: usize, shutdown: CancellationToken) {
        let sessions = Arc::new(Semaphore::new(max_connections.max(1)));
        loop {
            let permit = tokio::select! {
                () = shutdown.cancelled() => return,
                permit = sessions.clone().acquire_owned() => permit.expect("the semaphore stays open"),
            };
            let accepted = tokio::select! {
                () = shutdown.cancelled() => return,
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, remote)) => {
                    let server = self.clone();
                    let stop = shutdown.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            () = stop.cancelled() => {}
                            () = server.session(stream, remote.ip()) => {}
                        }
                        drop(permit);
                    });
                }
                Err(error) => tracing::warn!(%error, "accepting an LDAP connection"),
            }
        }
    }

    /// One session on `stream` from `remote` – for the listener, and for tests over an in-memory stream.
    pub async fn session(&self, stream: impl Io + 'static, remote: IpAddr) {
        let mut stream: Box<dyn Io> = Box::new(stream);
        if self.0.implicit_tls {
            match self.start_tls(stream).await {
                Some(tls) => stream = tls,
                None => return,
            }
        }
        Session { inner: self.0.clone(), remote, tls: self.0.implicit_tls, bound: None }.run(stream).await;
    }

    async fn start_tls(&self, plain: Box<dyn Io>) -> Option<Box<dyn Io>> {
        match tokio::time::timeout(Duration::from_secs(60), self.0.tls.accept(plain)).await {
            Ok(Ok(tls)) => Some(Box::new(tls)),
            _ => None,
        }
    }
}

/// RFC 4511, 4.1.9.
const UNAVAILABLE_CRITICAL_EXTENSION: ResultCode = ResultCode::Code(12);

/// Who is bound, and with what: a login that was taken away since ends the session.
struct Bound {
    account: Uuid,
    tenant: Uuid,
    dn: String,
    login: String,
    password: Zeroizing<String>,
    /// When the login was last found good.
    checked: Instant,
}

struct Session {
    inner: Arc<Inner>,
    remote: IpAddr,
    tls: bool,
    bound: Option<Bound>,
}

fn done(code: ResultCode, message: &str) -> LdapResult {
    LdapResult::new(code, message)
}

fn success() -> LdapResult {
    done(ResultCode::Success, "")
}

/// The answer to a request that carries `result`; `None` for what is not answered.
fn answer(request: &Op, result: LdapResult) -> Option<Op> {
    Some(match request {
        Op::BindRequest(_) => Op::BindResponse(BindResponse { result, sasl_credentials: None }),
        Op::SearchRequest(_) => Op::SearchResultDone(result),
        Op::ModifyRequest(_) => Op::ModifyResponse(result),
        Op::AddRequest(_) => Op::AddResponse(result),
        Op::DelRequest(_) => Op::DelResponse(result),
        Op::ModifyDnRequest(_) => Op::ModifyDnResponse(result),
        Op::CompareRequest(_) => Op::CompareResponse(result),
        Op::ExtendedRequest(_) => extended(result, None),
        _ => return None,
    })
}

/// What a session does after a message.
enum Next {
    Continue,
    StartTls,
    Close,
}

impl Session {
    async fn run(mut self, stream: Box<dyn Io>) {
        let mut framed = Framed::new(stream, Codec);
        loop {
            let message = match tokio::time::timeout(self.inner.settings.timeout, framed.next()).await {
                Ok(Some(Ok(message))) => message,
                // A message that does not parse ends the session (RFC 4511, 4.1.1): there is no telling where
                // the next one starts.
                Ok(Some(Err(_))) | Ok(None) | Err(_) => return,
            };
            let msgid = message.id;
            let (responses, controls, next) = self.handle(message).await;
            let count = responses.len();
            for (index, op) in responses.into_iter().enumerate() {
                let mut response = Message::new(msgid, op);
                if index + 1 == count {
                    response.controls = controls.clone();
                }
                if framed.send(response).await.is_err() {
                    return;
                }
            }
            match next {
                Next::Continue => {}
                Next::Close => return,
                Next::StartTls => {
                    // Nothing the client sent after StartTLS may be read as plain text.
                    if !framed.read_buffer().is_empty() {
                        return;
                    }
                    let plain = framed.into_inner();
                    match Server(self.inner.clone()).start_tls(plain).await {
                        Some(tls) => {
                            self.tls = true;
                            framed = Framed::new(tls, Codec);
                        }
                        None => return,
                    }
                }
            }
        }
    }

    /// The responses to a message, the controls of the last, and what comes next.
    async fn handle(&mut self, message: Message) -> (Vec<Op>, Vec<Control>, Next) {
        // RFC 4511, 4.1.11: a critical control the server does not know makes the operation fail.
        let critical = |control: &Control| matches!(control, Control::Other { critical: true, .. });
        if message.controls.iter().any(critical)
            && let Some(refused) = answer(&message.op, done(UNAVAILABLE_CRITICAL_EXTENSION, "unknown critical control"))
        {
            if matches!(message.op, Op::BindRequest(_)) {
                self.bound = None;
            }
            return (vec![refused], Vec::new(), Next::Continue);
        }
        if let Op::SearchRequest(request) = &message.op {
            if let Err((result, next)) = self.still_bound().await {
                return (vec![Op::SearchResultDone(result)], Vec::new(), next);
            }
            let (responses, controls) = self.search(request, &message.controls).await;
            return (responses, controls, Next::Continue);
        }
        let (responses, next) = self.handle_other(message).await;
        (responses, Vec::new(), next)
    }

    async fn handle_other(&mut self, message: Message) -> (Vec<Op>, Next) {
        match message.op {
            Op::BindRequest(request) => {
                let result = self.bind(&request.dn, request.auth).await;
                (vec![Op::BindResponse(BindResponse { result, sasl_credentials: None })], Next::Continue)
            }
            Op::UnbindRequest => (Vec::new(), Next::Close),
            Op::ExtendedRequest(request) => match request.name.as_str() {
                tree::OID_START_TLS if self.tls => {
                    (vec![extended(done(ResultCode::OperationsError, "TLS is up already"), None)], Next::Continue)
                }
                tree::OID_START_TLS => (vec![extended(success(), Some(tree::OID_START_TLS))], Next::StartTls),
                tree::OID_WHOAMI => {
                    let who = self.bound.as_ref().map(|bound| format!("dn:{}", bound.dn)).unwrap_or_default();
                    let response = ExtendedResponse { result: success(), name: None, value: Some(who.into_bytes()) };
                    (vec![Op::ExtendedResponse(response)], Next::Continue)
                }
                _ => (
                    vec![extended(done(ResultCode::ProtocolError, "unsupported extended operation"), None)],
                    Next::Continue,
                ),
            },
            Op::AbandonRequest(_) => (Vec::new(), Next::Continue),
            op => {
                let refused = done(ResultCode::UnwillingToPerform, "the directory is read only");
                match answer(&op, refused) {
                    Some(response) => (vec![response], Next::Continue),
                    // A response from a client: not something a client sends.
                    None => (Vec::new(), Next::Close),
                }
            }
        }
    }

    /// A simple bind (RFC 4513, 5.1): anonymous, or an account with its password – over TLS only.
    async fn bind(&mut self, dn: &str, auth: BindAuth) -> LdapResult {
        self.bound = None;
        let BindAuth::Simple(password) = auth else {
            return done(ResultCode::AuthMethodNotSupported, "only simple binds");
        };
        match (dn.is_empty(), password.is_empty()) {
            (true, true) => return success(),
            // An unauthenticated bind (RFC 4513, 5.1.2) would look like a successful one to careless software.
            (false, true) => return done(ResultCode::UnwillingToPerform, "a bind needs a password"),
            (true, false) => return done(ResultCode::InvalidCredentials, "invalid credentials"),
            (false, false) => {}
        }
        if !self.tls {
            return done(ResultCode::ConfidentialityRequired, "bind over TLS: LDAPS or StartTLS");
        }
        let login = tree::bind_login(dn).unwrap_or_else(|| dn.trim().to_owned());
        match self.login(&login, &password).await {
            Ok(account) => {
                self.bound = Some(Bound {
                    account: account.id,
                    tenant: account.tenant,
                    dn: tree::person_dn(account.tenant, &account.address),
                    login,
                    password: Zeroizing::new(password),
                    checked: Instant::now(),
                });
                success()
            }
            Err(refused) => refused,
        }
    }

    async fn login(&self, login: &str, password: &str) -> Result<AccountInfo, LdapResult> {
        match self.inner.identity.program_login(login, password, Some(self.remote), &[], None).await {
            Ok(account) => Ok(account),
            Err(IdentityError::InvalidCredentials | IdentityError::AccountDeactivated) => {
                Err(done(ResultCode::InvalidCredentials, "invalid credentials"))
            }
            Err(IdentityError::TooManyAttempts { .. }) => {
                Err(done(ResultCode::Busy, "too many attempts; try again later"))
            }
            Err(error) => {
                tracing::warn!(%error, "an LDAP bind");
                Err(done(ResultCode::Other, "try again later"))
            }
        }
    }

    /// Whether what the session was bound with still holds: the account at every search, its login – the app password
    /// may have been removed, the password changed – every [`Settings::recheck`]. If not, the session ends.
    async fn still_bound(&mut self) -> Result<(), (LdapResult, Next)> {
        let Some(bound) = &self.bound else { return Ok(()) };
        let holds = match self.inner.identity.account(bound.account).await {
            Ok(account) if !account.active => Err(done(ResultCode::InvalidCredentials, "")),
            Ok(_) if bound.checked.elapsed() < self.inner.settings.recheck => return Ok(()),
            Ok(_) => self.login(&bound.login, &bound.password).await,
            Err(error) => {
                tracing::warn!(%error, "an LDAP search");
                Err(done(ResultCode::Other, "try again later"))
            }
        };
        match holds {
            Ok(_) => {
                if let Some(bound) = &mut self.bound {
                    bound.checked = Instant::now();
                }
                Ok(())
            }
            Err(result) if result.code == ResultCode::InvalidCredentials => {
                self.bound = None;
                Err((done(ResultCode::InsufficientAccessRights, "the login has ended; bind again"), Next::Close))
            }
            Err(result) => Err((result, Next::Continue)),
        }
    }

    /// A search: its entries and result, and the controls of the result.
    async fn search(&self, request: &SearchRequest, controls: &[Control]) -> (Vec<Op>, Vec<Control>) {
        let paged = controls.iter().any(|control| matches!(control, Control::PagedResults { .. }));
        let finish = |result: LdapResult, mut out: Vec<Op>| {
            out.push(Op::SearchResultDone(result));
            // Every entry comes on the first page; the empty cookie says there is no other (RFC 2696).
            let controls = if paged { vec![Control::PagedResults { size: 0, cookie: Vec::new() }] } else { Vec::new() };
            (out, controls)
        };
        let base = tree::normalize(&request.base);
        if base.is_empty() && request.scope == Scope::Base {
            let context = self.bound.as_ref().map(|bound| tree::base_dn(bound.tenant));
            let entry = tree::root_dse(context);
            let mut out = Vec::new();
            if tree::matches(&entry, &request.filter) {
                out.push(Op::SearchResultEntry(tree::result(&entry, &request.attributes, request.types_only)));
            }
            return finish(success(), out);
        }
        let Some(bound) = &self.bound else {
            return finish(done(ResultCode::InsufficientAccessRights, "bind first"), Vec::new());
        };
        let directory = match self.inner.identity.directory(bound.tenant).await {
            Ok(directory) => directory,
            Err(error) => {
                tracing::warn!(%error, "an LDAP search");
                return finish(done(ResultCode::Other, "try again later"), Vec::new());
            }
        };
        let entries = tree::entries(bound.tenant, &directory);
        let tenant_base = tree::normalize(&tree::base_dn(bound.tenant));
        let exists = entries.iter().any(|entry| tree::normalize(&entry.dn) == base);
        if !exists {
            let matched = if base.below(&tenant_base) { tree::base_dn(bound.tenant) } else { String::new() };
            let mut result = done(ResultCode::NoSuchObject, "no such entry");
            result.matched_dn = matched;
            return finish(result, Vec::new());
        }
        let limit = match usize::try_from(request.size_limit) {
            Ok(asked) if asked > 0 => asked.min(self.inner.settings.max_entries),
            _ => self.inner.settings.max_entries,
        };
        let mut out = Vec::new();
        for entry in &entries {
            if !tree::in_scope(&tree::normalize(&entry.dn), &base, &request.scope)
                || !tree::matches(entry, &request.filter)
            {
                continue;
            }
            if out.len() == limit {
                return finish(done(ResultCode::SizeLimitExceeded, "more entries than the limit"), out);
            }
            out.push(Op::SearchResultEntry(tree::result(entry, &request.attributes, request.types_only)));
        }
        finish(success(), out)
    }
}

fn extended(result: LdapResult, name: Option<&str>) -> Op {
    Op::ExtendedResponse(ExtendedResponse { result, name: name.map(str::to_owned), value: None })
}
