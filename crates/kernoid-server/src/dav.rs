// SPDX-License-Identifier: AGPL-3.0-or-later
//! CalDAV and CardDAV over HTTP (KPR 0004, 8.1): everything below `/dav/`, and `/.well-known/caldav` and
//! `/.well-known/carddav` pointing there (RFC 6764). A caller logs in like a mail program (`jmap::DavCaller`); the
//! protocol itself is `kernoid-dav`'s.

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use kernoid_dav::{DavRequest, Target, parse_path};
use kernoid_groupware::{Groupware, GroupwareError, attachments::AttachedTo};
use uuid::Uuid;

use crate::{
    AppState, Problem,
    jmap::{DavCaller, byte_range, download_response},
};

/// Largest object that is stored: its text is at most 1 MiB, what is attached to it may come within it.
pub(crate) const DAV_BODY_LIMIT: usize = kernoid_groupware::attachments::MAX_RECEIVED;
/// Largest body of the other requests, XML.
const XML_LIMIT: usize = 2 * 1024 * 1024;

pub(crate) async fn handle(
    State(state): State<AppState>,
    caller: DavCaller,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(dav) = &state.dav else {
        return Problem::new(StatusCode::NOT_FOUND).detail("no calendars here").into_response();
    };
    if body.len() > XML_LIMIT && method != Method::PUT {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    if (method == Method::GET || method == Method::HEAD)
        && let Some(Target::Attachment(owner, id)) = parse_path(uri.path())
    {
        return attachment(dav.groupware(), caller.account.id, owner, id, &headers).await;
    }
    let (path, account) = (uri.path().to_owned(), caller.account.id);
    let request = DavRequest { method, path, headers, body: body.to_vec(), account, origin: caller.base };
    let response = dav.handle(request).await;
    let (parts, body) = response.into_parts();
    let mut response = (parts.status, body).into_response();
    for (name, value) in parts.headers {
        if let Some(name) = name {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

/// An attachment by the address that CalDAV and CardDAV give for it, to who reads an object that names it.
async fn attachment(groupware: &Groupware, user: Uuid, owner: Uuid, id: Uuid, headers: &HeaderMap) -> Response {
    let found = match groupware.attachment(user, owner, id, AttachedTo::ANY).await {
        Ok(found) => found,
        Err(GroupwareError::NoAttachment | GroupwareError::NotFound(_)) => {
            return StatusCode::NOT_FOUND.into_response();
        }
        Err(error) => {
            tracing::warn!(%error, "an attachment could not be looked up");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let range = byte_range(headers);
    let (start, end) = match range {
        Some((start, _)) if start >= found.size => {
            let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{}", found.size)) {
                response.headers_mut().insert(header::CONTENT_RANGE, value);
            }
            return response;
        }
        // The last byte is part of the range (RFC 9110, 14.1.2).
        Some((start, end)) => (start, end.map_or(found.size, |end| end.saturating_add(1).clamp(start, found.size))),
        None => (0, found.size),
    };
    let content = Box::pin(groupware.read_attachment(&found, start, end));
    let download = kernoid_jmap::Download { size: found.size, start, end, kind: Some(found.media_type), content };
    let mut response = download_response(download, range.is_some()).await;
    // For a program to keep, not for a browser to show at the instance's origin.
    response.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
    response
}

/// `/.well-known/caldav` and `/.well-known/carddav`: the context path, for any method (RFC 6764, 5).
pub(crate) async fn well_known() -> Response {
    let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
    response.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/dav/"));
    response
}
