// SPDX-License-Identifier: AGPL-3.0-or-later
//! Where the member at fault is in the request (KPR 0024, 4). The crates below name members as the API does –
//! `address`, `members/3` –, not knowing whether a route takes them in the path, the query or the body; the layer here
//! does, and its answer goes into the problem. It also makes problems of what axum itself refuses – a body that is no
//! JSON or not of the form described –, so that these are told like everything else.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{MatchedPath, Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use kernoid_codec::percent::{AsciiSet, NOT_UNRESERVED};

use crate::{Problem, openapi::QueryParameters, problem::Fault};

/// The longest refusal of axum's that is read; they are a sentence each.
const MAX_REFUSAL: usize = 64 * 1024;

/// What a URI fragment does not take as it is (RFC 3986, 3.5), of what may be in a member's name.
const FRAGMENT: AsciiSet = NOT_UNRESERVED.remove(b'/').remove(b':').remove(b'@');

/// What a route takes outside the body.
#[derive(Debug, Default)]
struct Route {
    /// The names of its path parameters.
    parameters: Vec<String>,
    /// It has a body: what is not in the path is in it, not in the query.
    body: bool,
}

tokio::task_local! {
    static ROUTE: Route;
}

pub(crate) async fn layer(State(known): State<Arc<QueryParameters>>, request: Request, next: Next) -> Response {
    let path = request.extensions().get::<MatchedPath>().map_or("", MatchedPath::as_str);
    let query = request.uri().query().unwrap_or_default();
    if let Some(name) = known.unknown(path, request.method(), query) {
        let detail = format!("the operation takes no parameter `{name}`");
        let mut problem = Problem::new(StatusCode::BAD_REQUEST).kind("malformed").detail(detail.clone());
        problem.errors = vec![Fault { parameter: Some(name), detail, ..Fault::default() }];
        return problem.into_response();
    }
    let route = Route { parameters: parameters(path), body: has_body(request.method()) };
    ROUTE.scope(route, async { told(next.run(request).await).await }).await
}

fn has_body(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH)
}

fn parameters(path: &str) -> Vec<String> {
    path.split('/')
        .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}'))
        .map(|name| name.trim_start_matches('*').to_owned())
        .collect()
}

/// The fault of a member, placed in the request being answered.
pub(crate) fn placed(member: &str, detail: String) -> Fault {
    ROUTE.try_with(|route| in_route(route, member, &detail)).unwrap_or_else(|_| pointer(member, detail))
}

fn in_route(route: &Route, member: &str, detail: &str) -> Fault {
    let detail = detail.to_owned();
    if member == crate::admin::TENANT_HEADER {
        Fault { header: Some(member.into()), detail, ..Fault::default() }
    } else if !route.body || route.parameters.iter().any(|name| name == member) {
        Fault { parameter: Some(member.into()), detail, ..Fault::default() }
    } else {
        pointer(member, detail)
    }
}

/// A member of a body. Members are names of the API and positions; `~` and `/` do not occur in them but as the
/// separator (RFC 6901, 3), and what a URI fragment does not take is escaped.
fn pointer(member: &str, detail: String) -> Fault {
    let escaped = kernoid_codec::percent::encode(member, &FRAGMENT);
    Fault { pointer: Some(format!("#/{escaped}")), detail, ..Fault::default() }
}

/// `response`, or – if axum refused the request itself, in plain text – the problem it is.
async fn told(response: Response) -> Response {
    let status = response.status();
    if status == StatusCode::METHOD_NOT_ALLOWED && !is_json(&response) {
        let mut problem = Problem::new(status).into_response();
        if let Some(allowed) = response.headers().get(header::ALLOW) {
            problem.headers_mut().insert(header::ALLOW, allowed.clone());
        }
        return problem;
    }
    let refused = matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::UNPROCESSABLE_ENTITY
    );
    let plain = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|kind| kind.to_str().ok())
        .is_some_and(|kind| kind.starts_with("text/plain"));
    if !refused || !plain {
        return response;
    }
    let (parts, body) = response.into_parts();
    let Ok(text) = axum::body::to_bytes(body, MAX_REFUSAL).await else {
        return Response::from_parts(parts, Body::empty());
    };
    malformed(status, &String::from_utf8_lossy(&text)).into_response()
}

/// What the bounds of size and time around every route refuse, as problems too.
pub(crate) async fn bounds(request: Request, next: Next) -> Response {
    let scim = request.uri().path().starts_with("/scim/v2/");
    let response = next.run(request).await;
    let kind = response.headers().get(header::CONTENT_TYPE).and_then(|kind| kind.to_str().ok());
    let status = response.status();
    let bare = match status {
        StatusCode::PAYLOAD_TOO_LARGE => kind.is_none_or(|kind| kind.starts_with("text/plain")),
        StatusCode::REQUEST_TIMEOUT => kind.is_none(),
        _ => false,
    };
    if !bare {
        return response;
    }
    if scim && status == StatusCode::PAYLOAD_TOO_LARGE {
        return crate::scim::too_large();
    }
    // What the layers in between said stays, such as who may read the answer (CORS).
    let mut problem = Problem::new(status).into_response();
    for (name, value) in response.headers() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            problem.headers_mut().append(name, value.clone());
        }
    }
    problem
}

fn is_json(response: &Response) -> bool {
    let kind = response.headers().get(header::CONTENT_TYPE).and_then(|kind| kind.to_str().ok());
    kind.is_some_and(|kind| kind.contains("json"))
}

fn malformed(status: StatusCode, text: &str) -> Problem {
    let mut problem = Problem::new(status).detail(text);
    if status != StatusCode::PAYLOAD_TOO_LARGE {
        problem = problem.kind("malformed");
    }
    if let Some((member, detail)) = member_of(text) {
        problem.errors = vec![placed(&member, detail)];
    }
    problem
}

/// The member a refusal of serde's is about, and what it says of it: `…: options.format: unknown variant …`,
/// `…: missing field `name` at line 1`.
fn member_of(text: &str) -> Option<(String, String)> {
    let (_, said) = text.split_once("target type: ").or_else(|| text.split_once("query string: "))?;
    let (path, rest) = match said.split_once(": ") {
        Some((path, rest)) if path.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b)) => (path, rest),
        _ => ("", said),
    };
    let mut member = path.replace('[', "/").replace(']', "").replace('.', "/");
    // A missing member is not on the path yet; an unknown one may be.
    let named = ["missing field `", "unknown field `"].iter().find_map(|start| rest.strip_prefix(start));
    if let Some((name, _)) = named.and_then(|named| named.split_once('`'))
        && member.rsplit('/').next() != Some(name)
    {
        if !member.is_empty() {
            member.push('/');
        }
        member.push_str(name);
    }
    let detail = rest.split_once(" at line ").map_or(rest, |(detail, _)| detail);
    (!member.is_empty()).then(|| (member, detail.to_owned()))
}

/// The answer at the paths of a service this installation does not run (KPR 0008, 4): the path is known, only the
/// service is off.
pub(crate) fn service_off(service: &'static str) -> Response {
    crate::errors::Failure::service_off(service).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_placed_in_the_request() {
        let route = Route { parameters: parameters("/v1/groups/{id}/members/{account}"), body: true };
        let fault = |member| in_route(&route, member, "no");
        assert_eq!(fault("account").parameter.as_deref(), Some("account"));
        assert_eq!(fault("members/3").pointer.as_deref(), Some("#/members/3"));
        assert_eq!(fault("kernoid-tenant").header.as_deref(), Some("kernoid-tenant"));
        // Without a body, what is not in the path is in the query.
        let route = Route { parameters: Vec::new(), body: false };
        assert_eq!(in_route(&route, "cursor", "no").parameter.as_deref(), Some("cursor"));
        assert_eq!(pointer("a b", String::new()).pointer.as_deref(), Some("#/a%20b"));
    }

    #[test]
    fn refusals_of_serde_name_their_member() {
        let of = |said: &str| {
            let text = format!("Failed to deserialize the JSON body into the target type: {said}");
            member_of(&text).map(|(member, _)| member)
        };
        assert_eq!(of("name: invalid type: integer `1`, expected a string at line 1 column 9").unwrap(), "name");
        assert_eq!(of("redirect_uris[2]: invalid type: null").unwrap(), "redirect_uris/2");
        assert_eq!(of("missing field `name` at line 1 column 2").unwrap(), "name");
        assert_eq!(of("options: missing field `format` at line 1 column 2").unwrap(), "options/format");
        assert_eq!(of("naem: unknown field `naem`, expected `name`").unwrap(), "naem");
        assert_eq!(of("invalid type: string \"x\", expected struct Body"), None);
        assert_eq!(member_of("Failed to parse the request body as JSON: EOF"), None);
        let query = "Failed to deserialize query string: missing field `kind`";
        assert_eq!(member_of(query).unwrap().0, "kind");
    }
}
