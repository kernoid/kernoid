// SPDX-License-Identifier: AGPL-3.0-or-later
//! WebDAV for files (RFC 4918; KPR 0005, 9) at `/webdav/`: for the file managers of operating systems (Finder,
//! Windows Explorer, GNOME Files, Dolphin) and other WebDAV programs. Class 1 and 2: PROPFIND, GET and HEAD (with
//! ranges), PUT, DELETE, MKCOL, COPY, MOVE, PROPPATCH, LOCK and UNLOCK. Content streams both ways.
//!
//! `/webdav/` lists the stores the caller reaches – its own, those shared with it, the tenant's drives – each named
//! as JMAP names it; below a store the path is the names of the nodes. Rights and locks are `kernoid-files`'s; the
//! XML and WebDAV's headers are `kernoid_dav::proto`'s, as for CalDAV. A caller logs in like a JMAP program.

use axum::{
    Router,
    body::Body,
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use kernoid_codec::percent::{self, AsciiSet, CONTROLS};
use kernoid_dav::proto::{
    Depth, IfCondition, RequestHeaders, Timeout,
    schema::{
        property::{ActiveLock, DavProperty, DavPropertyValue, DavValue, LockScope, ResourceType, WebDavProperty},
        request::{LockInfo, PropFind, PropertyUpdate},
        response::{MultiStatus, PropResponse, PropStat, Response as DavResponse},
    },
};
use kernoid_files::{
    Copying, FileAccess, Files, FilesError, Guard, LockRequest, NewNode, NodeInfo, NodeType, NodeUpdate, OnExists,
    Rights, SetOptions, View,
};
use kernoid_jmap::Caller;
use uuid::Uuid;

use crate::{
    AppState, Problem,
    jmap::{DataCaller, policy_problem},
};

const BASE: &str = "/webdav/";
/// Largest XML body of PROPFIND, PROPPATCH and LOCK.
const XML_LIMIT: usize = 256 * 1024;
/// How long a lock lasts when the client does not say (RFC 4918, 10.7 leaves it to the server).
const DEFAULT_LOCK_SECONDS: u64 = 600;
/// Characters escaped in a path segment.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'/')
    .add(b'\\');

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/webdav", axum::routing::any(handle))
        .route("/webdav/", axum::routing::any(handle))
        .route("/webdav/{*path}", axum::routing::any(handle))
}

/// A store at the top of `/webdav/`: its owner, its name there and what the caller may do in it.
struct Store {
    owner: Uuid,
    name: String,
    access: FileAccess,
}

/// Why a request failed.
enum Failure {
    Status(StatusCode),
    Files(FilesError),
}

impl From<FilesError> for Failure {
    fn from(error: FilesError) -> Self {
        Self::Files(error)
    }
}

impl From<StatusCode> for Failure {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Status(status) => status,
            Self::Files(error) => match error {
                FilesError::NotFound(_) => StatusCode::NOT_FOUND,
                FilesError::Forbidden(_) => StatusCode::FORBIDDEN,
                FilesError::Invalid(_) => StatusCode::BAD_REQUEST,
                FilesError::AlreadyExists(_) | FilesError::Changed => StatusCode::PRECONDITION_FAILED,
                FilesError::HasChildren => StatusCode::CONFLICT,
                FilesError::TooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                FilesError::OverQuota => StatusCode::INSUFFICIENT_STORAGE,
                FilesError::Locked => StatusCode::LOCKED,
                error @ (FilesError::Held | FilesError::HoldsVault) => {
                    return Problem::new(StatusCode::FORBIDDEN).detail(error.to_string()).into_response();
                }
                FilesError::Policy { policy, origin, message } => {
                    return policy_problem(policy, origin, message).into_response();
                }
                // Malware is forbidden content, as WebDAV servers commonly answer; a scanner away is a pause.
                FilesError::Refused(kernoid_store::scan::Refused::Infected(name)) => {
                    return Problem::new(StatusCode::FORBIDDEN)
                        .detail(format!("the content contains malware ({name})"))
                        .into_response();
                }
                FilesError::Refused(kernoid_store::scan::Refused::Unavailable) => StatusCode::SERVICE_UNAVAILABLE,
                other => {
                    tracing::warn!(error = %other, "a WebDAV request");
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            },
        };
        Problem::new(status).into_response()
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// The path's segments below `/webdav/`, decoded; `None` for a path that is not below it or not UTF-8.
fn segments(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix("/webdav")?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    rest.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| String::from_utf8(percent::decode(segment)).ok())
        .collect()
}

/// The path of a `Destination` header, which may be a whole URL.
fn destination(value: &str) -> Option<Vec<String>> {
    let path = match value.split_once("://") {
        Some((_, rest)) => &rest[rest.find('/')?..],
        None => value,
    };
    segments(path)
}

fn href(store: &str, names: &[String], collection: bool) -> String {
    let mut out = String::from(BASE);
    percent::encode_into(&mut out, store, SEGMENT);
    for name in names {
        out.push('/');
        percent::encode_into(&mut out, name, SEGMENT);
    }
    if collection {
        out.push('/');
    }
    out
}

/// The stores the caller reaches, with names unique among them.
async fn stores(state: &AppState, caller: &Caller) -> Result<(Files, Vec<Store>)> {
    let jmap = state.jmap.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    let files = jmap.files().ok_or(StatusCode::NOT_FOUND)?.clone();
    let mut stores = Vec::new();
    if caller.files {
        stores.push(Store {
            owner: caller.account,
            name: caller.username.clone(),
            access: FileAccess::own(caller.account),
        });
    }
    let shared = match caller.shared_files {
        true => files.shared_with(caller.account).await?,
        false => Vec::new(),
    };
    for shared in shared {
        let access = files.access(caller.account, shared.owner).await?;
        stores.push(Store { owner: shared.owner, name: shared.name.replace('/', "-"), access });
    }
    tell_apart(&mut stores);
    Ok((files, stores))
}

/// Gives stores of the same name each a mark of its own – the end of its owner's id –, whichever others come
/// and go beside them: such a path never leads to another store. The caller's own store has its name for itself.
fn tell_apart(stores: &mut [Store]) {
    let names: Vec<String> = stores.iter().map(|store| store.name.clone()).collect();
    for store in stores.iter_mut().filter(|store| !store.access.owned) {
        // Said the same by some file managers, which do not tell the case apart.
        let same = |name: &&String| name.to_lowercase() == store.name.to_lowercase();
        if names.iter().filter(same).count() > 1 {
            let id = store.owner.simple().to_string();
            store.name = format!("{} ({})", store.name, &id[id.len() - 8..]);
        }
    }
}

/// The node at `names` below the top of a store's view: `None` for the top itself. Vaults are not there: what is in
/// them only kernoid's apps can read (KPR 0006, 6).
fn resolve<'a>(view: &'a View, names: &[String]) -> std::result::Result<Option<&'a NodeInfo>, StatusCode> {
    let mut parent: Option<&NodeInfo> = None;
    for name in names {
        let next = view
            .nodes()
            .find(|node| node.parent == parent.map(|parent| parent.id) && &node.name == name && node.space.is_none())
            .ok_or(StatusCode::NOT_FOUND)?;
        parent = Some(next);
    }
    Ok(parent)
}

fn children(view: &View, parent: Option<Uuid>) -> Vec<&NodeInfo> {
    kernoid_files::copy::children(view, parent).into_iter().filter(|node| node.space.is_none()).collect()
}

/// The names from the top of the store down to a node.
fn names(view: &View, node: &NodeInfo) -> Vec<String> {
    let mut out: Vec<String> =
        view.ancestors(node.id).iter().rev().filter_map(|id| view.node(*id).map(|node| node.name.clone())).collect();
    out.push(node.name.clone());
    out
}

/// A media type for a file by its name, where the client sent none of use.
pub(crate) fn guess(name: &str) -> &'static str {
    let extension = name.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase()).unwrap_or_default();
    match extension.as_str() {
        "txt" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "text/javascript",
        "json" => "application/json",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "heic" => "image/heic",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "ics" => "text/calendar",
        "vcf" => "text/vcard",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

fn etag(node: &NodeInfo) -> String {
    match node.content {
        Some(content) => format!("\"{content}\""),
        None => format!("\"{}\"", node.changed.as_microsecond()),
    }
}

/// A response of `kernoid_dav::proto`, which writes the XML declaration itself – once.
fn xml(status: StatusCode, body: impl std::fmt::Display) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml; charset=utf-8"));
    response
}

/// What the conditions of a request are about: a store's nodes as they are, below its name.
struct Place<'a> {
    store: &'a Store,
    view: &'a View,
}

/// Whether a list of entity tags (`If-Match`, `If-None-Match`) names this node.
fn names_tag(list: &str, node: Option<&NodeInfo>) -> bool {
    let Some(node) = node else { return false };
    let tag = etag(node);
    list.trim() == "*" || list.split(',').any(|one| one.trim().trim_start_matches("W/") == tag)
}

/// Checks the conditions of a request that changes something – `If-Match`, `If-None-Match` (RFC 9110, 13.1) and `If` (RFC
/// 4918, 10.4) – and gives what they were checked against, to be checked again where it is changed ([`Guard`]). The lock
/// tokens of `If` hold as long as they are in force in the store; whether they are the right ones, the locks tell.
async fn conditions(
    files: &Files,
    headers: &RequestHeaders,
    raw: &HeaderMap,
    below: &[String],
    places: &[Place<'_>],
) -> Result<Guard> {
    let tokens = headers.state_tokens();
    let mut seen: Vec<(Uuid, NodeInfo)> = Vec::new();
    let mut remember = |owner: Uuid, node: Option<&NodeInfo>| {
        if let Some(node) = node
            && !seen.iter().any(|(_, seen)| seen.id == node.id)
        {
            seen.push((owner, node.clone()));
        }
    };
    let here = &places[0];
    let node = resolve(here.view, below).ok().flatten();
    let text = |name| raw.get_all(name).iter().map(|value| value.to_str().unwrap_or_default()).collect::<Vec<_>>();
    let (matching, none_matching) = (text(header::IF_MATCH), text(header::IF_NONE_MATCH));
    if !matching.is_empty() || !none_matching.is_empty() {
        remember(here.store.owner, node);
    }
    if !matching.is_empty() && !matching.iter().any(|list| names_tag(list, node))
        || none_matching.iter().any(|list| names_tag(list, node))
    {
        return Err(StatusCode::PRECONDITION_FAILED.into());
    }
    if headers.if_.is_empty() {
        return Ok(Guard { tokens, seen });
    }
    let mut in_force = Vec::new();
    for place in places {
        in_force.extend(files.locks_in_force(place.store.owner, &tokens).await?);
    }
    let mut holds = false;
    for list in &headers.if_ {
        let (owner, node) = match list.resource.as_deref().map(destination) {
            None => (here.store.owner, node),
            Some(path) => {
                let path = path.unwrap_or_default();
                let Some((place, below)) = path
                    .split_first()
                    .and_then(|(name, below)| Some((places.iter().find(|place| &place.store.name == name)?, below)))
                else {
                    // Of something else on this server, which this request does not reach: it cannot hold.
                    continue;
                };
                (place.store.owner, resolve(place.view, below).ok().flatten())
            }
        };
        let tag = node.map(etag);
        let mut tagged = false;
        let all = !list.conditions.is_empty()
            && list.conditions.iter().all(|condition| match condition {
                IfCondition::StateToken { is_not, token } => in_force.contains(token) != *is_not,
                IfCondition::ETag { is_not, tag: wanted } => {
                    tagged = true;
                    (tag.as_deref() == Some(wanted.trim_start_matches("W/"))) != *is_not
                }
            });
        if all && tagged {
            remember(owner, node);
        }
        holds |= all;
    }
    if holds { Ok(Guard { tokens, seen }) } else { Err(StatusCode::PRECONDITION_FAILED.into()) }
}

/// Refuses before anything is stored what could not be written: a file larger than allowed, or one the quota has no room
/// for. What a request does not tell in advance, the change itself finds.
async fn has_room(files: &Files, owner: Uuid, headers: &HeaderMap) -> Result<()> {
    let length = headers.get(header::CONTENT_LENGTH).and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    let Some(length) = length else { return Ok(()) };
    let limit = files.limits().max_file_size;
    if length > limit {
        return Err(FilesError::TooLarge { limit }.into());
    }
    let (used, quota) = files.quota(owner).await?;
    if quota.is_some_and(|quota| used.saturating_add(length) > quota) {
        return Err(FilesError::OverQuota.into());
    }
    Ok(())
}

/// The times and attributes Windows sets on every file it writes. They are accepted, as it calls the file broken else,
/// and not kept (OPEN).
fn is_of_windows(property: &DavProperty) -> bool {
    ["Win32CreationTime", "Win32LastAccessTime", "Win32LastModifiedTime", "Win32FileAttributes"]
        .iter()
        .any(|name| property.is("urn:schemas-microsoft-com:", name))
}

/// Whether the caller may put something into a directory, or at the top of the store.
fn may_add(view: &View, parent: Option<&NodeInfo>) -> bool {
    match parent {
        Some(parent) => view.rights(parent.id).contains(Rights::ADD),
        None => view.access.may_create_top_level(),
    }
}

pub(crate) async fn handle(State(state): State<AppState>, request: Request) -> Response {
    let (mut parts, body) = request.into_parts();
    if parts.method == Method::OPTIONS {
        return options();
    }
    let caller = match DataCaller::from_request_parts(&mut parts, &state).await {
        Ok(DataCaller(caller)) => caller,
        Err(response) => return response,
    };
    let path = parts.uri.path().to_owned();
    match dispatch(&state, &caller, &parts.method, &path, &parts.headers, body).await {
        Ok(response) => response,
        Err(failure) => failure.into_response(),
    }
}

fn options() -> Response {
    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    headers.insert("dav", HeaderValue::from_static("1, 2"));
    headers.insert("ms-author-via", HeaderValue::from_static("DAV"));
    headers.insert(
        header::ALLOW,
        HeaderValue::from_static(
            "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK",
        ),
    );
    response
}

async fn xml_body(body: Body) -> Result<Vec<u8>> {
    Ok(axum::body::to_bytes(body, XML_LIMIT).await.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?.to_vec())
}

async fn dispatch(
    state: &AppState,
    caller: &Caller,
    method: &Method,
    path: &str,
    raw_headers: &HeaderMap,
    body: Body,
) -> Result<Response> {
    let headers = RequestHeaders::from_map(raw_headers);
    let path_names = segments(path).ok_or(StatusCode::NOT_FOUND)?;
    let (files, stores) = stores(state, caller).await?;
    // The top: the stores, read-only.
    let Some((store_name, below)) = path_names.split_first() else {
        return match method.as_str() {
            "PROPFIND" => {
                let propfind = parse_propfind(xml_body(body).await?)?;
                let mut responses = vec![props(&propfind, &Item::Top, BASE.to_owned(), &files).await];
                if headers.depth != Depth::Zero {
                    for store in &stores {
                        let item = Item::Store(store);
                        responses.push(props(&propfind, &item, href(&store.name, &[], true), &files).await);
                    }
                }
                Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(responses)))
            }
            "GET" | "HEAD" => Err(StatusCode::METHOD_NOT_ALLOWED.into()),
            _ => Err(StatusCode::FORBIDDEN.into()),
        };
    };
    let store = stores.iter().find(|store| &store.name == store_name).ok_or(StatusCode::NOT_FOUND)?;
    let view = files.view(store.access.clone()).await?;
    let places = [Place { store, view: &view }];
    match method.as_str() {
        "PROPFIND" => {
            let propfind = parse_propfind(xml_body(body).await?)?;
            let node = resolve(&view, below)?;
            let item = node.map_or(Item::Store(store), |node| Item::Node(store, node));
            let mut responses = vec![props(&propfind, &item, item.href(&view), &files).await];
            let directory = node.is_none_or(|node| node.node_type == NodeType::Directory);
            if directory && headers.depth != Depth::Zero {
                for child in children(&view, node.map(|node| node.id)) {
                    let item = Item::Node(store, child);
                    responses.push(props(&propfind, &item, item.href(&view), &files).await);
                }
            }
            Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(responses)))
        }
        "GET" | "HEAD" => {
            let node = resolve(&view, below)?.ok_or(StatusCode::METHOD_NOT_ALLOWED)?;
            let content = node.content.ok_or(StatusCode::METHOD_NOT_ALLOWED)?;
            let jmap = state.jmap.as_ref().ok_or(StatusCode::NOT_FOUND)?;
            let range = crate::jmap::byte_range(raw_headers);
            let download = jmap.file_content(caller, store.owner, content, range).await?;
            if range.is_some_and(|(start, _)| start >= download.size && download.size > 0) {
                return Err(StatusCode::RANGE_NOT_SATISFIABLE.into());
            }
            let download = kernoid_jmap::Download {
                size: download.size,
                start: download.start,
                end: download.end,
                kind: Some(download.media_type),
                content: download.content,
            };
            let mut response = crate::jmap::download_response(download, range.is_some()).await;
            if !response.status().is_success() {
                return Ok(response);
            }
            if let Ok(value) = HeaderValue::from_str(&etag(node)) {
                response.headers_mut().insert(header::ETAG, value);
            }
            if let Ok(value) = jiff::fmt::rfc2822::DateTimePrinter::new()
                .timestamp_to_rfc9110_string(&node.modified)
                .map_err(|_| ())
                .and_then(|date| HeaderValue::from_str(&date).map_err(|_| ()))
            {
                response.headers_mut().insert(header::LAST_MODIFIED, value);
            }
            if method == Method::HEAD {
                *response.body_mut() = Body::empty();
            }
            Ok(response)
        }
        "PUT" => {
            let (parent_names, name) =
                below.split_last().map(|(name, parent)| (parent, name)).ok_or(StatusCode::CONFLICT)?;
            let parent = resolve(&view, parent_names).map_err(|_| StatusCode::CONFLICT)?;
            if parent.is_some_and(|parent| parent.node_type != NodeType::Directory) {
                return Err(StatusCode::CONFLICT.into());
            }
            let existing = resolve(&view, below).ok().flatten();
            if existing.is_some_and(|node| node.node_type == NodeType::Directory) {
                return Err(StatusCode::METHOD_NOT_ALLOWED.into());
            }
            let guard = conditions(&files, &headers, raw_headers, below, &places).await?;
            // All of it once more in the change itself: here so that nothing is stored in vain.
            if let Some(target) = existing.or(parent) {
                files.check_unlocked(&store.access, target.id, false, &guard.tokens).await?;
            }
            let may =
                existing.map_or_else(|| may_add(&view, parent), |node| view.rights(node.id).contains(Rights::WRITE));
            if !may {
                return Err(StatusCode::FORBIDDEN.into());
            }
            has_room(&files, store.owner, raw_headers).await?;
            let files = files.guarded(guard);
            let sent = raw_headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok());
            let sent = sent.map(|kind| kind.split(';').next().unwrap_or_default().trim().to_owned());
            let media_type = match sent.filter(|kind| !kind.is_empty() && kind != "application/octet-stream") {
                Some(kind) => kind,
                None => guess(name).to_owned(),
            };
            let media_type = kernoid_files::check_media_type(&media_type).unwrap_or_else(|_| guess(name).to_owned());
            let content = files.store(store.owner, body.into_data_stream()).await?;
            let (status, node) = match existing {
                Some(node) => {
                    (StatusCode::NO_CONTENT, files.write(&store.access, node.id, content, Some(&media_type)).await?)
                }
                None => {
                    let new = NewNode::file(parent.map(|parent| parent.id), name.clone(), content, Some(media_type));
                    (StatusCode::CREATED, files.create(&store.access, new, &SetOptions::default()).await?.node)
                }
            };
            let mut response = status.into_response();
            if let Ok(value) = HeaderValue::from_str(&etag(&node)) {
                response.headers_mut().insert(header::ETAG, value);
            }
            Ok(response)
        }
        "DELETE" => {
            let node = resolve(&view, below)?.ok_or(StatusCode::FORBIDDEN)?;
            let guard = conditions(&files, &headers, raw_headers, below, &places).await?;
            // Into the trash of the store, and for good only from there (KPR 0005, 9).
            files.guarded(guard).discard(&store.access, node.id).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        "MKCOL" => {
            if !xml_body(body).await?.is_empty() {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into());
            }
            let (parent_names, name) =
                below.split_last().map(|(name, parent)| (parent, name)).ok_or(StatusCode::METHOD_NOT_ALLOWED)?;
            if resolve(&view, below).is_ok() {
                return Err(StatusCode::METHOD_NOT_ALLOWED.into());
            }
            let parent = resolve(&view, parent_names).map_err(|_| StatusCode::CONFLICT)?;
            let guard = conditions(&files, &headers, raw_headers, below, &places).await?;
            let new = NewNode::directory(parent.map(|parent| parent.id), name.clone());
            files.guarded(guard).create(&store.access, new, &SetOptions::default()).await?;
            Ok(StatusCode::CREATED.into_response())
        }
        "COPY" | "MOVE" => {
            let node = resolve(&view, below)?.ok_or(StatusCode::FORBIDDEN)?;
            let target = headers.destination.as_deref().and_then(destination).ok_or(StatusCode::BAD_REQUEST)?;
            let (target_store, target_below) = target.split_first().ok_or(StatusCode::FORBIDDEN)?;
            // Into another store the caller reaches – a drive, a store shared with them – as well as within this one.
            let other = stores.iter().find(|other| &other.name == target_store).ok_or(StatusCode::BAD_GATEWAY)?;
            let across = other.owner != store.owner;
            let other_view = if across { Some(files.view(other.access.clone()).await?) } else { None };
            let target_view = other_view.as_ref().unwrap_or(&view);
            let (parent_names, name) =
                target_below.split_last().map(|(name, parent)| (parent, name)).ok_or(StatusCode::FORBIDDEN)?;
            let parent = resolve(target_view, parent_names).map_err(|_| StatusCode::CONFLICT)?;
            let existing = resolve(target_view, target_below).ok().flatten();
            if existing.is_some() && headers.overwrite_fail {
                return Err(StatusCode::PRECONDITION_FAILED.into());
            }
            // Onto itself, into itself, onto what it lies in (RFC 4918, 9.8.5 and 9.9.4).
            if !across && (target_below.starts_with(below) || below.starts_with(target_below)) {
                return Err(StatusCode::FORBIDDEN.into());
            }
            let mut places = vec![Place { store, view: &view }];
            places.extend(other_view.as_ref().map(|view| Place { store: other, view }));
            let files = files.guarded(conditions(&files, &headers, raw_headers, below, &places).await?);
            let options = SetOptions { on_exists: OnExists::Keep, remove_children: true, ..SetOptions::default() };
            let parent_id = parent.map(|parent| parent.id);
            if method.as_str() == "MOVE" && !across {
                let update = NodeUpdate { parent: Some(parent_id), name: Some(name.clone()), ..NodeUpdate::default() };
                files.update(&store.access, node.id, update, &options).await?;
            } else {
                let copying = Copying {
                    from: &store.access,
                    node: node.id,
                    to: &other.access,
                    parent: parent_id,
                    name: name.clone(),
                    options,
                    alone: headers.depth == Depth::Zero,
                };
                if method.as_str() == "MOVE" {
                    files.move_across(copying).await?;
                } else {
                    files.copy(copying).await?;
                }
            }
            Ok(if existing.is_some() { StatusCode::NO_CONTENT } else { StatusCode::CREATED }.into_response())
        }
        "PROPPATCH" => {
            let node = resolve(&view, below)?;
            let guard = conditions(&files, &headers, raw_headers, below, &places).await?;
            if let Some(node) = node {
                files.check_unlocked(&store.access, node.id, false, &guard.tokens).await?;
            }
            let update = PropertyUpdate::parse(&xml_body(body).await?).map_err(|_| StatusCode::BAD_REQUEST)?;
            let named = update.set.into_iter().map(|value| value.property).chain(update.remove);
            let (accepted, refused): (Vec<DavProperty>, Vec<DavProperty>) = named.partition(is_of_windows);
            let list = |properties: Vec<DavProperty>| {
                PropStat::new_list(properties.into_iter().map(DavPropertyValue::empty).collect())
            };
            // All or nothing (RFC 4918, 9.2).
            let stats = if refused.is_empty() {
                vec![list(accepted)]
            } else {
                let mut stats = vec![list(refused).with_status(StatusCode::FORBIDDEN)];
                if !accepted.is_empty() {
                    stats.push(list(accepted).with_status(StatusCode::FAILED_DEPENDENCY));
                }
                stats
            };
            let item = node.map_or(Item::Store(store), |node| Item::Node(store, node));
            let response = DavResponse::new_propstat(item.href(&view), stats);
            Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(vec![response])))
        }
        "LOCK" => {
            let timeout = match headers.timeout {
                Timeout::Second(seconds) => seconds,
                Timeout::Infinite | Timeout::None => DEFAULT_LOCK_SECONDS,
            };
            let timeout = jiff::SignedDuration::from_secs(i64::try_from(timeout).unwrap_or(i64::MAX).min(3600));
            let body = xml_body(body).await?;
            // No body: a refresh of a lock named in the If header.
            if body.is_empty() {
                let tokens = headers.state_tokens();
                let token = tokens.first().ok_or(StatusCode::BAD_REQUEST)?;
                let lock = match files.refresh_lock(&store.access, token, timeout).await {
                    // No such lock of the caller's here (RFC 4918, 9.10.6).
                    Err(FilesError::NotFound(_)) => return Err(StatusCode::PRECONDITION_FAILED.into()),
                    lock => lock?,
                };
                let node = view.node(lock.node).ok_or(StatusCode::NOT_FOUND)?;
                return Ok(lock_response(StatusCode::OK, &lock, &href(&store.name, &names(&view, node), false)));
            }
            let info = LockInfo::parse(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            let files = files.guarded(conditions(&files, &headers, raw_headers, below, &places).await?);
            // A lock on a name that is free makes an empty file there (RFC 4918, 9.10.4).
            let (node, status) = match resolve(&view, below) {
                Ok(Some(node)) => (node.clone(), StatusCode::OK),
                Ok(None) => return Err(StatusCode::FORBIDDEN.into()),
                Err(_) => {
                    let (parent_names, name) =
                        below.split_last().map(|(name, parent)| (parent, name)).ok_or(StatusCode::CONFLICT)?;
                    let parent = resolve(&view, parent_names).map_err(|_| StatusCode::CONFLICT)?;
                    if !may_add(&view, parent) {
                        return Err(StatusCode::FORBIDDEN.into());
                    }
                    let empty = files.store_bytes(store.owner, bytes::Bytes::new()).await?;
                    let new =
                        NewNode::file(parent.map(|parent| parent.id), name.clone(), empty, Some(guess(name).into()));
                    (files.create(&store.access, new, &SetOptions::default()).await?.node, StatusCode::CREATED)
                }
            };
            let request = LockRequest {
                exclusive: info.scope == LockScope::Exclusive,
                deep: headers.depth != Depth::Zero && node.node_type == NodeType::Directory,
                owner_info: info.owner,
                timeout,
            };
            let lock = files.lock(&store.access, node.id, request).await?;
            let collection = node.node_type == NodeType::Directory;
            Ok(lock_response(status, &lock, &href(&store.name, &names(&view, &node), collection)))
        }
        "UNLOCK" => {
            let token = headers.lock_token.as_deref().ok_or(StatusCode::BAD_REQUEST)?;
            files.unlock(&store.access, token).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED.into()),
    }
}

/// A LOCK's answer: the lock in `lockdiscovery`, and its token in `Lock-Token`.
fn lock_response(status: StatusCode, lock: &kernoid_files::Lock, root: &str) -> Response {
    let active = active_lock(lock, root, Some(lock.token.clone()));
    let discovery = DavPropertyValue::new(WebDavProperty::LockDiscovery, DavValue::Locks(vec![active]));
    let mut response = xml(status, PropResponse(vec![discovery]));
    if let Ok(value) = HeaderValue::from_str(&format!("<{}>", lock.token)) {
        response.headers_mut().insert("lock-token", value);
    }
    response
}

/// A lock as `lockdiscovery` shows it; the token only to the one who took it.
fn active_lock(lock: &kernoid_files::Lock, root: &str, token: Option<String>) -> ActiveLock {
    ActiveLock {
        root: root.to_owned(),
        scope: if lock.exclusive { LockScope::Exclusive } else { LockScope::Shared },
        depth: if lock.deep { Depth::Infinity } else { Depth::Zero },
        timeout: Some((lock.expires_at - jiff::Timestamp::now()).as_secs().max(1) as u64),
        owner: lock.owner_info.clone(),
        token,
    }
}

fn parse_propfind(body: Vec<u8>) -> Result<PropFind> {
    PropFind::parse(&body).map_err(|_| StatusCode::BAD_REQUEST.into())
}

/// What a PROPFIND answers for.
enum Item<'a> {
    Top,
    Store(&'a Store),
    Node(&'a Store, &'a NodeInfo),
}

impl Item<'_> {
    fn href(&self, view: &View) -> String {
        match self {
            Self::Top => BASE.to_owned(),
            Self::Store(store) => href(&store.name, &[], true),
            Self::Node(store, node) => href(&store.name, &names(view, node), node.node_type == NodeType::Directory),
        }
    }
}

const ALL_PROPERTIES: [WebDavProperty; 11] = [
    WebDavProperty::DisplayName,
    WebDavProperty::ResourceType,
    WebDavProperty::GetContentLength,
    WebDavProperty::GetContentType,
    WebDavProperty::GetETag,
    WebDavProperty::GetLastModified,
    WebDavProperty::CreationDate,
    WebDavProperty::SupportedLock,
    WebDavProperty::LockDiscovery,
    WebDavProperty::QuotaUsedBytes,
    WebDavProperty::QuotaAvailableBytes,
];

/// The properties of one item that a PROPFIND asks for, found and not found.
async fn props(propfind: &PropFind, item: &Item<'_>, href: String, files: &Files) -> DavResponse {
    let (wanted, names_only): (Vec<DavProperty>, bool) = match propfind {
        PropFind::PropName => (ALL_PROPERTIES.iter().cloned().map(DavProperty::WebDav).collect(), true),
        PropFind::AllProp(_) => (ALL_PROPERTIES.iter().cloned().map(DavProperty::WebDav).collect(), false),
        PropFind::Prop(list) => (list.clone(), false),
    };
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for property in wanted {
        let value = if names_only { Some(DavValue::Empty) } else { value(&property, item, &href, files).await };
        match value {
            Some(value) => found.push(DavPropertyValue::new(property, value)),
            None if !matches!(propfind, PropFind::Prop(_)) => {}
            None => missing.push(DavPropertyValue::empty(property)),
        }
    }
    let mut propstat = Vec::new();
    if !found.is_empty() {
        propstat.push(PropStat::new_list(found));
    }
    if !missing.is_empty() {
        propstat.push(PropStat::new_list(missing).with_status(StatusCode::NOT_FOUND));
    }
    DavResponse::new_propstat(href, propstat)
}

async fn value(property: &DavProperty, item: &Item<'_>, href: &str, files: &Files) -> Option<DavValue> {
    let DavProperty::WebDav(property) = property else { return None };
    let node = match item {
        Item::Node(_, node) => Some(*node),
        _ => None,
    };
    let collection = node.is_none_or(|node| node.node_type == NodeType::Directory);
    match property {
        WebDavProperty::DisplayName => Some(DavValue::String(match item {
            Item::Top => "kernoid".into(),
            Item::Store(store) => store.name.clone(),
            Item::Node(_, node) => node.name.clone(),
        })),
        WebDavProperty::ResourceType => {
            Some(DavValue::ResourceTypes(if collection { vec![ResourceType::Collection] } else { Vec::new() }))
        }
        WebDavProperty::GetContentLength => node.and_then(|node| node.size).map(DavValue::Number),
        WebDavProperty::GetContentType => node.and_then(|node| node.media_type.clone()).map(DavValue::String),
        WebDavProperty::GetETag => node.map(|node| DavValue::String(etag(node))),
        WebDavProperty::GetLastModified => node.map(|node| DavValue::HttpDate(node.modified.as_second())),
        WebDavProperty::CreationDate => node.map(|node| DavValue::CreationDate(node.created.as_second())),
        WebDavProperty::SupportedLock => Some(DavValue::SupportedLocks),
        WebDavProperty::LockDiscovery => {
            let Item::Node(_, node) = item else { return Some(DavValue::Locks(Vec::new())) };
            let locks = files.locks(node.id).await.unwrap_or_default();
            Some(DavValue::Locks(locks.iter().map(|lock| active_lock(lock, href, None)).collect()))
        }
        WebDavProperty::QuotaUsedBytes | WebDavProperty::QuotaAvailableBytes => {
            let Item::Store(store) = item else { return None };
            let (used, quota) = files.usage(store.owner).await.ok()?;
            match property {
                WebDavProperty::QuotaUsedBytes => Some(DavValue::Number(used)),
                _ => quota.map(|quota| DavValue::Number(quota.saturating_sub(used))),
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_decoded_and_encoded_back() {
        assert_eq!(segments("/webdav/").unwrap(), Vec::<String>::new());
        assert_eq!(segments("/webdav/alice%40firma.de/A%20B/c.txt").unwrap(), vec!["alice@firma.de", "A B", "c.txt"]);
        assert_eq!(href("alice@firma.de", &["A B".into()], true), "/webdav/alice@firma.de/A%20B/");
        assert_eq!(destination("https://host.example/webdav/s/x%23y").unwrap(), vec!["s", "x#y"]);
        assert!(segments("/other").is_none());
    }

    #[test]
    fn types_are_guessed_by_extension() {
        assert_eq!(guess("Report.PDF"), "application/pdf");
        assert_eq!(guess("noextension"), "application/octet-stream");
    }
}
