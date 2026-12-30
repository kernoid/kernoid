// SPDX-License-Identifier: AGPL-3.0-or-later
//! Versions of objects as ETags (RFC 9110, 8.8.3 and 13.1.1): the sequence of the object's last event. A client that
//! sends the tag it knows with `If-Match` changes the object only if nobody else did since; the check is part of the
//! transaction that writes.

use axum::{
    http::{HeaderMap, HeaderName, HeaderValue, header},
    response::Response,
};
use kernoid_accounts::guard::Versions;

/// The versions `If-Match` names; `None` without the header. A tag kernoid did not make names no version.
pub(crate) fn if_match(headers: &HeaderMap) -> Option<Versions> {
    versions(headers, header::IF_MATCH)
}

/// The versions `If-None-Match` names: those the client has already.
pub(crate) fn if_none_match(headers: &HeaderMap) -> Option<Versions> {
    versions(headers, header::IF_NONE_MATCH)
}

fn versions(headers: &HeaderMap, name: HeaderName) -> Option<Versions> {
    let mut given = headers.get_all(name).iter().peekable();
    given.peek()?;
    let mut versions = Vec::new();
    for tag in given.filter_map(|value| value.to_str().ok()).flat_map(|value| value.split(',')).map(str::trim) {
        if tag == "*" {
            return Some(Versions::Existing);
        }
        let tag = tag.strip_prefix("W/").unwrap_or(tag);
        versions.extend(tag.strip_prefix('"').and_then(|t| t.strip_suffix('"')).and_then(|t| t.parse::<i64>().ok()));
    }
    Some(Versions::These(versions))
}

/// `response` with the version as its ETag.
pub(crate) fn with(mut response: Response, version: i64) -> Response {
    if let Ok(tag) = HeaderValue::from_str(&format!("\"{version}\"")) {
        response.headers_mut().insert(header::ETAG, tag);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> Option<Versions> {
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, value.parse().unwrap());
        if_match(&headers)
    }

    #[test]
    fn tags_name_versions() {
        assert_eq!(if_match(&HeaderMap::new()), None);
        assert_eq!(parse("\"7\""), Some(Versions::These(vec![7])));
        assert_eq!(parse("W/\"7\", \"9\""), Some(Versions::These(vec![7, 9])));
        assert_eq!(parse("*"), Some(Versions::Existing));
        // Neither a tag of someone else's nor a bare number passes for a version.
        assert_eq!(parse("\"abc\", 7"), Some(Versions::These(vec![])));
    }
}
