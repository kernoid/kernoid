// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP over HTTP (RFC 8620, KPR 0002, 11.1): the session at `/.well-known/jmap`, the API, uploads, downloads and the
//! push stream. A caller logs in with a kernoid session (bearer token or cookie) or with HTTP Basic – an address and
//! an app password, or the password of an account that needs no second factor. The protocol itself is
//! `kernoid-jmap`'s.

use kernoid_core::{
    media::{MediaType, Shown},
    policy::{
        Level,
        kernoid::{DOWNLOAD, SHOW, names},
    },
};
use kernoid_store::policies::Policies;
use std::{convert::Infallible, time::Duration};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{FromRef, FromRequest, FromRequestParts, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{
        IntoResponse, Redirect, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream::{self, Stream, StreamExt};
use kernoid_accounts::{
    Identity, IdentityError, account::AccountInfo, app_password::AppLogin, logged_in::LoggedIn, services::Service,
};
use kernoid_config::Services;
use kernoid_jmap::{Caller, Jmap};
use kernoid_mail::SessionError;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{AppState, Client, Problem, instance::of_request, jmap_watch::Watcher};

/// The JMAP of this installation; absent where kernoid handles no mail and no files.
#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
fn jmap(state: &AppState) -> Result<&Jmap, Response> {
    state.jmap.as_ref().ok_or_else(|| Problem::new(StatusCode::NOT_FOUND).detail("no mail here").into_response())
}

/// "Log in": programs – mail, calendar and file clients – are asked for HTTP Basic, so that they prompt for an address
/// and an app password. A script of a web page (the web app finding no session) is asked for a session instead:
/// a Basic challenge would make the browser open its own login box before the page can send to the login.
pub(crate) fn unauthorized(headers: &HeaderMap) -> Response {
    let mut response = Problem::new(StatusCode::UNAUTHORIZED).detail("log in").into_response();
    let challenge = if from_a_page(headers) { "Bearer realm=\"kernoid\"" } else { "Basic realm=\"kernoid\"" };
    response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    response
}

/// Whether a request comes from a script of a web page: browsers mark those (`Sec-Fetch-Mode` other than
/// `navigate`), and kernoid's own pages also send `kernoid-csrf`. Programs send neither.
fn from_a_page(headers: &HeaderMap) -> bool {
    headers.contains_key("kernoid-csrf")
        || headers.get("sec-fetch-mode").and_then(|value| value.to_str().ok()).is_some_and(|mode| mode != "navigate")
}

/// The account of a request by a mail program – CalDAV, CardDAV – logged in, with the service `mail`.
pub(crate) struct DavCaller {
    pub account: kernoid_accounts::account::AccountInfo,
    /// The instance's address.
    pub base: String,
}

#[allow(clippy::result_large_err, reason = "the error is the finished answer, built once on the error path")]
/// Logs in the caller of a program's request – with a kernoid session or HTTP Basic – as an account of this instance
/// with a service. Which one it needs is the caller's to check.
async fn log_in(parts: &Parts, state: &AppState) -> Result<(AppLogin, String), Response> {
    let client = parts.extensions.get::<Client>().cloned();
    let instance =
        of_request(&state.identity, client.as_ref()).await.map_err(IntoResponse::into_response)?.ok_or_else(|| {
            Problem::new(StatusCode::NOT_FOUND)
                .kind("unknown-instance")
                .detail("no instance at this host")
                .into_response()
        })?;
    let base = state.oidc.issuer(&instance.primary_domain);
    let basic = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .and_then(|(_, token)| kernoid_codec::base64::STANDARD.decode(token.trim()).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok());
    let whole = |account, with| AppLogin { account, tasks_only: false, project: None, with };
    let login = if let Some(basic) = basic {
        let (user, password) = basic.split_once(':').ok_or_else(|| unauthorized(&parts.headers))?;
        let address = client.as_ref().map(|client| client.address);
        match state.identity.log_program_in(user, password, address, &Service::ALL, Some(instance.id)).await {
            Ok((account, with)) => whole(account, with),
            Err(IdentityError::InvalidCredentials) => return Err(unauthorized(&parts.headers)),
            Err(error) => return Err(crate::sessions::problem(error)),
        }
    } else {
        let token = crate::cookie::session_token(state, &parts.method, &parts.headers, Some(&instance))
            .map_err(|_| unauthorized(&parts.headers))?;
        // A kernoid session (`ks1.…`), or an app's OpenID Connect access token with the scope `urn:kernoid:data`
        // or `urn:kernoid:data:tasks`.
        let login = if token.starts_with("ks1.") {
            let session = state.identity.data_session(instance.id, &token).await;
            session.map(|session| whole(session.account, LoggedIn::Session(session.id)))
        } else {
            state.identity.app_token_login(&token).await
        };
        login.map_err(|error| match error {
            // A login of one's own that lacks a second factor: the page can ask for it.
            IdentityError::MfaRequired => crate::sessions::problem(error),
            _ => unauthorized(&parts.headers),
        })?
    };
    // An account of another instance does not use this one.
    if login.account.instance != instance.id {
        return Err(unauthorized(&parts.headers));
    }
    Ok((login, base))
}

/// The answer to an access token for tasks alone where there is more than tasks (KPR 0004, 13.6; RFC 6750, 3.1).
fn tasks_only() -> Response {
    let mut response = Problem::new(StatusCode::FORBIDDEN).detail("this login is for tasks over JMAP").into_response();
    let challenge = "Bearer realm=\"kernoid\", error=\"insufficient_scope\", scope=\"urn:kernoid:data\"";
    response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    response
}

impl<S> FromRequestParts<S> for DavCaller
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let state = AppState::from_ref(state);
        let (login, base) = log_in(parts, &state).await?;
        if login.tasks_only {
            return Err(tasks_only());
        }
        let account = login.account;
        // CalDAV and CardDAV are the service `calendars`, which the account (KPR 0003, 4) and its tenant (KPR 0008, 4)
        // may be without.
        match state.identity.has_service(account.id, Service::Calendars).await {
            Ok(true) => Ok(Self { account, base }),
            Ok(false) => Err(Problem::new(StatusCode::FORBIDDEN)
                .kind("service-off")
                .detail("this account has no calendars")
                .into_response()),
            Err(error) => Err(crate::sessions::problem(error)),
        }
    }
}

/// Accounts as JMAP's callers: what each has, as far as the installation and its tenant have it (KPR 0008, 4).
#[derive(Debug, Clone)]
pub struct Callers {
    identity: Identity,
    services: Services,
}

impl Callers {
    pub fn new(identity: Identity, services: Services) -> Self {
        Self { identity, services }
    }

    /// `account` now, with a login for all it has; none when it is not active or has none of JMAP's services.
    pub(crate) async fn by_id(&self, account: Uuid) -> Result<Option<Caller>, IdentityError> {
        self.now(account, false, None, None).await
    }

    /// `caller` now: its account as it is, its login no wider than it was; none when that login ended, too.
    pub(crate) async fn again(&self, caller: &Caller) -> Result<Option<Caller>, IdentityError> {
        if let Some(login) = &caller.login
            && !login.stands(self.identity.events().pool(), caller.account).await?
        {
            return Ok(None);
        }
        self.now(caller.account, caller.tasks_only, caller.program, caller.login.clone()).await
    }

    async fn now(
        &self,
        account: Uuid,
        tasks_only: bool,
        project: Option<Uuid>,
        login: Option<LoggedIn>,
    ) -> Result<Option<Caller>, IdentityError> {
        match self.identity.account(account).await {
            Ok(account) if account.active && !account.removed => self.of(account, tasks_only, project, login).await,
            Ok(_) | Err(IdentityError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// What the account has, as far as the installation runs it and gives the tenant (KPR 0008, 4), and – with a login
    /// for tasks alone (KPR 0004, 13.6) – of that only the calendars' store, where tasks live.
    async fn of(
        &self,
        account: AccountInfo,
        tasks_only: bool,
        project: Option<Uuid>,
        login: Option<LoggedIn>,
    ) -> Result<Option<Caller>, IdentityError> {
        let mail = self.identity.has_service(account.id, Service::Mail).await?;
        let calendars = self.identity.has_service(account.id, Service::Calendars).await?;
        let files = self.identity.has_service(account.id, Service::Files).await?;
        let off = self.identity.account_services_off(account.id).await?;
        let on = |service: &str| !off.iter().any(|name| name == service);
        let services = self.services;
        let caller = Caller {
            account: account.id,
            tenant: account.tenant,
            username: account.address,
            mail: !tasks_only && mail && services.mail,
            calendars: calendars && services.calendars,
            files: !tasks_only && files && services.files,
            shared_files: !tasks_only && services.files && on("files"),
            relay: !tasks_only && services.relay && on("relay"),
            tasks_only,
            program: project,
            login,
        };
        Ok((caller.mail || caller.calendars || caller.files).then_some(caller))
    }
}

/// The caller of a JMAP request, logged in: an account with mail, calendars or files (KPR 0003, 4).
pub(crate) struct JmapCaller(pub(crate) Caller, pub(crate) String);

impl<S> FromRequestParts<S> for JmapCaller
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let state = AppState::from_ref(state);
        let (login, base) = log_in(parts, &state).await?;
        let callers = Callers::new(state.identity.clone(), state.services);
        let AppLogin { account, tasks_only, project, with } = login;
        let caller =
            callers.of(account, tasks_only, project, Some(with)).await.map_err(crate::sessions::problem)?.ok_or_else(
                || {
                    Problem::new(StatusCode::FORBIDDEN)
                        .detail("this account has no mail, calendars or files")
                        .into_response()
                },
            )?;
        Ok(Self(caller, base))
    }
}

/// The same for what is not JMAP – WebDAV, a file written directly, an email shown: not with a login for tasks alone.
pub(crate) struct DataCaller(pub(crate) Caller);

impl<S> FromRequestParts<S> for DataCaller
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let JmapCaller(caller, _) = JmapCaller::from_request_parts(parts, state).await?;
        if caller.tasks_only { Err(tasks_only()) } else { Ok(Self(caller)) }
    }
}

pub(crate) async fn well_known() -> Redirect {
    Redirect::permanent("/jmap/session")
}

pub(crate) async fn session(State(state): State<AppState>, JmapCaller(caller, base): JmapCaller) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    match jmap.session(&caller, &base).await {
        Ok(session) => Json(session).into_response(),
        Err(error) => {
            tracing::warn!(%error, "the JMAP session");
            Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
    }
}

/// A JMAP request. It has the time of every other request, unless it has the server copy or join contents
/// (`Blob/copy`, `Blob/upload`), which takes as long as a transfer.
pub(crate) async fn api(State(state): State<AppState>, request: Request) -> Response {
    let too_late = |_| Problem::new(StatusCode::REQUEST_TIMEOUT).into_response();
    let arriving = async {
        let (mut parts, body) = request.into_parts();
        let JmapCaller(caller, _) = JmapCaller::from_request_parts(&mut parts, &state).await?;
        let body = Bytes::from_request(Request::from_parts(parts, body), &state).await;
        Ok((caller, body.map_err(IntoResponse::into_response)?))
    };
    let begun = tokio::time::Instant::now();
    let (caller, body) = match tokio::time::timeout(crate::REQUEST_TIMEOUT, arriving).await {
        Ok(Ok(arrived)) => arrived,
        Ok(Err(response)) => return response,
        Err(late) => return too_late(late),
    };
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    if body.len() > kernoid_jmap::MAX_SIZE_REQUEST {
        return (StatusCode::BAD_REQUEST, Json(kernoid_jmap::RequestError::Limit("maxSizeRequest").problem()))
            .into_response();
    }
    let time = if kernoid_jmap::moves_contents(&body) { crate::TRANSFER_TIMEOUT } else { crate::REQUEST_TIMEOUT };
    match tokio::time::timeout_at(begun + time, jmap.api(&caller, &body)).await {
        Ok(Ok(response)) => Json(response).into_response(),
        Ok(Err(error)) => {
            let mut response = (StatusCode::BAD_REQUEST, Json(error.problem())).into_response();
            response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
            response
        }
        Err(late) => too_late(late),
    }
}

fn blob_problem(error: kernoid_jmap::blob::BlobError) -> Response {
    use kernoid_jmap::blob::BlobError;
    match error {
        BlobError::NotFound => Problem::new(StatusCode::NOT_FOUND).detail("no such blob").into_response(),
        BlobError::Forbidden => Problem::new(StatusCode::FORBIDDEN).detail("not your account").into_response(),
        BlobError::TooLarge(detail) => Problem::new(StatusCode::PAYLOAD_TOO_LARGE).detail(detail).into_response(),
        BlobError::Refused(refused) => refused_problem(&refused),
        BlobError::Mail(error) => {
            tracing::warn!(%error, "a JMAP blob");
            Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
        BlobError::Files(error) => {
            tracing::warn!(%error, "a JMAP blob");
            Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
        BlobError::Blob(error) => {
            tracing::warn!(%error, "a JMAP blob");
            Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
    }
}

/// Content the malware scanner refused: 422 with the malware's name, or 503 when it could not be asked.
pub(crate) fn refused_problem(refused: &kernoid_store::scan::Refused) -> Response {
    let status = match refused {
        kernoid_store::scan::Refused::Infected(_) => StatusCode::UNPROCESSABLE_ENTITY,
        kernoid_store::scan::Refused::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    Problem::new(status).detail(refused.to_string()).into_response()
}

/// A `Range` header with one range of bytes (RFC 9110, 14.1.2): its start and inclusive end; `bytes=-n` (the last n
/// bytes) is not supported and reads as the whole, as does a range that ends before it starts, which is none.
pub(crate) fn byte_range(headers: &HeaderMap) -> Option<(u64, Option<u64>)> {
    let value = headers.get(header::RANGE)?.to_str().ok()?.strip_prefix("bytes=")?;
    if value.contains(',') {
        return None;
    }
    let (start, end) = value.split_once('-')?;
    let start = start.trim().parse().ok()?;
    let end = match end.trim() {
        "" => None,
        end => Some(end.parse().ok()?),
    };
    if end.is_some_and(|end| end < start) {
        return None;
    }
    Some((start, end))
}

/// What a downloaded blob may do in the browser. Its type comes from whoever stored it, and it is served from the
/// instance's origin: an HTML or SVG file opened directly would run its scripts there. So the browser takes the type
/// as sent (`nosniff`) and treats the content as a sandboxed document of its own origin – except a PDF, which the
/// browsers' viewers refuse in a sandbox, and which the web app shows in a frame of the same origin.
const DOWNLOAD_POLICY: &str = "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'";
/// The PDF viewers of browsers are plugins: `default-src 'none'` (and so `object-src`) would block them.
const PDF_POLICY: &str = "frame-ancestors 'self'";

/// The policy `files.active_content` in force.
pub(crate) fn active_content(policies: &Policies) -> String {
    policies.get(names::FILES_ACTIVE_CONTENT).value.word().to_owned()
}

/// How a file is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    /// The browser shows it in place.
    Shown,
    /// HTML written anew, as a page.
    Page,
    /// A document that can carry programs, as plain text.
    Text,
    /// The browser saves it.
    Saved,
}

/// How a file of type `kind` is sent where it was asked to be shown (`inline`): in place if it is of one of
/// the types browsers show (`kernoid_core::media`). What can carry programs – HTML, SVG, other XML – is never sent as it is to be shown:
/// whoever wrote it does not show pages at this server's address. `active` is the policy `files.active_content` in
/// force where the file lies (KPR 0027, 5.2). An `<img>` shows an SVG either way.
pub(crate) fn way(inline: bool, kind: &MediaType, active: &str) -> Way {
    match kind.shown() {
        _ if !inline => Way::Saved,
        Shown::AsIs => Way::Shown,
        Shown::Active if active == SHOW => {
            if kind.is_html() {
                Way::Page
            } else {
                Way::Text
            }
        }
        Shown::Active | Shown::Saved => Way::Saved,
    }
}

/// The largest HTML file written anew to be shown; a larger one is saved.
const MAX_PAGE: u64 = 4 * 1024 * 1024;

/// A file sent as `way` says, with its name.
pub(crate) async fn file_response(
    mut download: kernoid_jmap::Download,
    ranged: bool,
    way: Way,
    name: &str,
) -> Response {
    let ascii: String = name.chars().filter(|c| c.is_ascii_graphic() && *c != '"' && *c != '\\').collect();
    let encoded = kernoid_codec::percent::encode(name, &kernoid_codec::percent::FORM);
    let way = if way == Way::Page && download.size > MAX_PAGE { Way::Saved } else { way };
    let mut response = match way {
        Way::Page => match whole(download).await {
            Ok(html) => page(kernoid_jmap::safe_page(&html, &mut |_| None)),
            Err(response) => return response,
        },
        _ => {
            if way == Way::Text {
                download.kind = Some("text/plain; charset=utf-8".into());
            }
            download_response(download, ranged).await
        }
    };
    if !response.status().is_success() {
        return response;
    }
    let disposition = if way == Way::Saved { "attachment" } else { "inline" };
    // Only printable ASCII in the quoted name, so that it cannot break the header.
    let value = format!("{disposition}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}");
    if let Ok(value) = HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// The text of a whole file.
async fn whole(download: kernoid_jmap::Download) -> Result<String, Response> {
    let mut content = download.content;
    let mut bytes = Vec::new();
    while let Some(piece) = content.next().await {
        match piece {
            Ok(piece) => bytes.extend_from_slice(&piece),
            Err(error) => {
                tracing::error!(%error, "a file could not be read");
                let problem = Problem::new(StatusCode::INTERNAL_SERVER_ERROR);
                return Err(problem.detail("the content could not be read").into_response());
            }
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A page of HTML written anew, in the sandbox of [`VIEW_POLICY`].
fn page(html: String) -> Response {
    let mut response = html.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(VIEW_POLICY));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    response
}

/// An email shown as its sender laid it out (`/jmap/view`): its own styles, embedded images – nothing else. No scripts,
/// forms or plugins (sandbox), nothing loaded from elsewhere – no remote images, so no tracking –, framed only by the
/// web app; links open outside the frame.
const VIEW_POLICY: &str = "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; \
    style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'self'";

/// The HTML part of an email as a page of its own, for the web app's original view.
pub(crate) async fn view(
    State(state): State<AppState>,
    DataCaller(caller): DataCaller,
    Path((account, blob)): Path<(String, String)>,
) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    match jmap.email_view(&caller, &account, &blob).await {
        Ok(html) => page(html),
        Err(error) => blob_problem(error),
    }
}

/// The answer to a download: the whole, or the part a range asked for (206); nothing has no parts, so it is always
/// whole. Made once its first part could be read: content that cannot be read (an object missing in
/// storage, a key that does not open it) is a problem with a status, not a connection that breaks off empty.
pub(crate) async fn download_response(download: kernoid_jmap::Download, ranged: bool) -> Response {
    let length = download.end - download.start;
    let mut content = download.content;
    let first = match content.next().await {
        Some(Err(error)) => {
            tracing::error!(%error, "a download could not be read");
            return Problem::new(StatusCode::INTERNAL_SERVER_ERROR)
                .detail("the content could not be read")
                .into_response();
        }
        first => first,
    };
    let mut response = axum::body::Body::from_stream(stream::iter(first).chain(content)).into_response();
    if ranged && download.size > 0 {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        let range = format!("bytes {}-{}/{}", download.start, download.end.saturating_sub(1), download.size);
        if let Ok(range) = HeaderValue::from_str(&range) {
            response.headers_mut().insert(header::CONTENT_RANGE, range);
        }
    }
    response.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    response.headers_mut().insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let kind = MediaType::read(download.kind.as_deref().unwrap_or_default());
    // Whoever asks may say more; without a word a browser would show a page opened by its address.
    if kind.shown() != Shown::AsIs {
        response.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
    }
    if let Ok(kind) = HeaderValue::from_str(&kind.to_string()) {
        response.headers_mut().insert(header::CONTENT_TYPE, kind);
    }
    let headers = response.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(if kind.is_pdf() { PDF_POLICY } else { DOWNLOAD_POLICY }),
    );
    response
}

pub(crate) async fn upload(
    State(state): State<AppState>,
    JmapCaller(caller, _): JmapCaller,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    let kind =
        headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("application/octet-stream");
    match jmap.upload(&caller, &account, kind, body.into_data_stream()).await {
        Ok(answer) => (StatusCode::CREATED, Json(answer)).into_response(),
        Err(error) => blob_problem(error),
    }
}

/// Longest time for a part of an upload session to arrive: 8 MiB, on the slowest line.
const PART_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Stores a part of an upload session (KPR 0005, 5.1). What it must have is asked first; no more than that is read.
pub(crate) async fn upload_part(
    State(state): State<AppState>,
    JmapCaller(caller, _): JmapCaller,
    Path((account, session, part)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    let (Ok(session), Ok(part)) = (Uuid::parse_str(&session), part.parse()) else {
        return session_problem(SessionError::NotFound);
    };
    let expected = match jmap.upload_part_size(&caller, &account, session, part).await {
        Ok(expected) => expected,
        Err(error) => return session_problem(error),
    };
    let announced = headers.get(header::CONTENT_LENGTH).and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    if let Some(found) = announced.filter(|found| *found != expected) {
        return session_problem(SessionError::WrongSize { expected, found });
    }
    let most = usize::try_from(expected).unwrap_or(usize::MAX);
    let content = match tokio::time::timeout(PART_TIMEOUT, axum::body::to_bytes(body, most)).await {
        Ok(Ok(content)) => content,
        Ok(Err(_)) => {
            let detail = format!("the part could not be read, or has more than {expected} bytes");
            return Problem::new(StatusCode::BAD_REQUEST).detail(detail).into_response();
        }
        Err(_) => return Problem::new(StatusCode::REQUEST_TIMEOUT).into_response(),
    };
    match jmap.upload_part(&caller, &account, session, part, content).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => session_problem(error),
    }
}

fn session_problem(error: SessionError) -> Response {
    let status = match &error {
        SessionError::NotFound | SessionError::NoPart(_) => StatusCode::NOT_FOUND,
        SessionError::WrongSize { .. } => StatusCode::BAD_REQUEST,
        SessionError::OtherContent => StatusCode::CONFLICT,
        SessionError::TooSlow => StatusCode::SERVICE_UNAVAILABLE,
        _ => {
            tracing::warn!(%error, "a part of an upload");
            return Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response();
        }
    };
    Problem::new(status).detail(error.to_string()).into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct DownloadQuery {
    accept: Option<String>,
    /// `1`: shown in place (`Content-Disposition: inline`) rather than saved.
    inline: Option<String>,
}

pub(crate) async fn download(
    State(state): State<AppState>,
    JmapCaller(caller, _): JmapCaller,
    Path((account, blob, name)): Path<(String, String, String)>,
    Query(query): Query<DownloadQuery>,
    headers: HeaderMap,
) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    let range = byte_range(&headers);
    match jmap.download(&caller, &account, &blob, range).await {
        Ok(mut download) => {
            if range.is_some_and(|(start, _)| start >= download.size && download.size > 0) {
                let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                if let Ok(value) = HeaderValue::from_str(&format!("bytes */{}", download.size)) {
                    response.headers_mut().insert(header::CONTENT_RANGE, value);
                }
                return response;
            }
            let kind = MediaType::read(&query.accept.or(download.kind).unwrap_or_default());
            let inline = query.inline.as_deref() == Some("1");
            let active = inline && kind.shown() == Shown::Active;
            let rule = match (active, Uuid::parse_str(&account)) {
                (true, Ok(owner)) => match state.identity.link_policies(owner).await {
                    Ok(policies) => active_content(&policies),
                    Err(error) => return crate::sessions::problem(error),
                },
                _ => DOWNLOAD.to_owned(),
            };
            let way = way(inline, &kind, &rule);
            // A page is written from the whole.
            if way == Way::Page && range.is_some() {
                match jmap.download(&caller, &account, &blob, None).await {
                    Ok(all) => download = all,
                    Err(error) => return blob_problem(error),
                }
            }
            download.kind = Some(kind.to_string());
            let mut response = file_response(download, range.is_some(), way, &name).await;
            if response.status().is_success() {
                // What the rules decide is asked anew each time.
                let keep = if active { "private, no-store" } else { "private, immutable, max-age=31536000" };
                response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(keep));
            }
            response
        }
        Err(error) => blob_problem(error),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct EventSourceQuery {
    /// The types to hear of, comma-separated; `*` or nothing: all.
    types: Option<String>,
    closeafter: Option<String>,
    ping: Option<u64>,
}

/// Writes a file's content directly (draft-ietf-jmap-filenode, 4.1; KPR 0005, 8): `PUT` with the new content.
pub(crate) async fn write_file(
    State(state): State<AppState>,
    DataCaller(caller): DataCaller,
    Path((account, node)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap,
        Err(response) => return response,
    };
    let kind = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok());
    match jmap.write_file(&caller, &account, &node, kind, body.into_data_stream()).await {
        Ok(answer) => Json(answer).into_response(),
        Err(error) => write_problem(error),
    }
}

/// A file the administration does not let the store take.
pub(crate) fn policy_problem(policy: &str, origin: Option<Level>, message: impl Into<String>) -> Problem {
    let large = policy == names::UPLOADS_MAX_BYTES;
    let status = if large { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::FORBIDDEN };
    Problem::new(status).detail(message).policy(policy, origin)
}

/// A file that could not be written, as a problem – a direct write, or a file added through a link.
pub(crate) fn write_problem(error: kernoid_files::FilesError) -> Response {
    use kernoid_files::FilesError;
    let status = match &error {
        FilesError::NotFound(_) => StatusCode::NOT_FOUND,
        FilesError::Invalid(_) => StatusCode::BAD_REQUEST,
        FilesError::TooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        FilesError::OverQuota => StatusCode::INSUFFICIENT_STORAGE,
        FilesError::Forbidden(_) => StatusCode::FORBIDDEN,
        FilesError::Refused(refused) => return refused_problem(refused),
        FilesError::Policy { policy, origin, message } => {
            return policy_problem(policy, *origin, message).into_response();
        }
        _ => {
            tracing::warn!(%error, "a file was not written");
            return Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response();
        }
    };
    Problem::new(status).detail(error.to_string()).into_response()
}

/// The push stream (RFC 8620, 7.3): a `state` event with the current states of all the caller reaches, then one
/// whenever some of them moved, a `taskAlert` event for each alert of a task, and pings if asked for.
pub(crate) async fn event_source(
    State(state): State<AppState>,
    JmapCaller(caller, _): JmapCaller,
    Query(query): Query<EventSourceQuery>,
    stopping: Option<Extension<CancellationToken>>,
) -> Response {
    let jmap = match jmap(&state) {
        Ok(jmap) => jmap.clone(),
        Err(response) => return response,
    };
    let Some(events) = &state.mail_events else {
        return Problem::new(StatusCode::NOT_FOUND).detail("no push here").into_response();
    };
    let close_after_state = query.closeafter.as_deref() == Some("state");
    let types = query.types.as_deref().filter(|types| !types.is_empty() && *types != "*");
    let types = types.map(|types| types.split(',').map(|kind| kind.trim().to_owned()).collect());
    let watcher = Watcher::new(jmap, Callers::new(state.identity.clone(), state.services), caller, events, types);
    let changes = stream::unfold(watcher, |mut watcher| async move { Some((watcher.next().await?, watcher)) });
    // With the process: the client comes back to the next one.
    let changes = changes.take_until(stopping.unwrap_or_default().0.cancelled_owned());
    let stream: std::pin::Pin<Box<dyn Stream<Item = serde_json::Value> + Send>> = Box::pin(changes);
    let stream = if close_after_state { Box::pin(stream.take(1)) } else { stream };
    let events = stream.map(|told| {
        // The alert of a task has an event of its own (KPR 0004, 15).
        let event = if told["@type"] == kernoid_jmap::TASK_ALERT { "taskAlert" } else { "state" };
        Ok::<_, Infallible>(Event::default().event(event).data(told.to_string()))
    });
    // A ping interval of at least 30 seconds (RFC 8620, 7.3 lets the server choose); without, keep-alive comments.
    let keep_alive = match query.ping.filter(|ping| *ping > 0) {
        Some(ping) => KeepAlive::new().interval(Duration::from_secs(ping.max(30))).event(
            Event::default().event("ping").data(format!("{{\"@type\":\"Ping\",\"interval\":{}}}", ping.max(30))),
        ),
        None => KeepAlive::new().interval(Duration::from_secs(60)),
    };
    Sse::new(events).keep_alive(keep_alive).into_response()
}

#[cfg(test)]
mod challenge_tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::unauthorized;

    fn challenge(pairs: &[(&'static str, &'static str)]) -> String {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_static(value));
        }
        unauthorized(&headers).headers()[header::WWW_AUTHENTICATE].to_str().unwrap().to_owned()
    }

    #[test]
    fn programs_are_asked_for_basic_and_pages_for_a_session() {
        // A mail or file program sends no Fetch metadata: it should prompt for an app password.
        assert_eq!(challenge(&[]), "Basic realm=\"kernoid\"");
        // A browser opening the address itself may prompt too.
        assert_eq!(challenge(&[("sec-fetch-mode", "navigate")]), "Basic realm=\"kernoid\"");
        // A page's script must not make the browser open its login box.
        assert_eq!(challenge(&[("sec-fetch-mode", "cors")]), "Bearer realm=\"kernoid\"");
        assert_eq!(challenge(&[("sec-fetch-mode", "same-origin")]), "Bearer realm=\"kernoid\"");
        assert_eq!(challenge(&[("kernoid-csrf", "1")]), "Bearer realm=\"kernoid\"");
    }
}
