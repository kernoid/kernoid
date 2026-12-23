// SPDX-License-Identifier: AGPL-3.0-or-later
//! `idempotency-key` for the administration API (KPR 0024, 4): a `POST` sent again with the same key gets the first
//! answer again instead of creating a second object.
//!
//! The key belongs to the administrator and the tenant they act on; who that is, is checked before anything is looked
//! up, at every request. Only answers of the administration are kept – never a login or anything of an account's own –,
//! only of requests that succeeded, and without the secrets they showed: those are shown once.

use std::cell::{Cell, RefCell};

use axum::{
    body::{Body, Bytes},
    extract::{FromRequestParts, Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    IdentityError,
    idempotency::{Begun, KeptAnswer, RequestKey},
};

use crate::{
    AppState, BODY_LIMIT, Problem,
    admin::AdminSession,
    errors::{Code, Failure},
    problem::Fault,
};

const KEY: HeaderName = HeaderName::from_static("idempotency-key");
/// Says that an answer is the one given before.
const REPLAYED: HeaderName = HeaderName::from_static("idempotent-replayed");
const MAX_KEY: usize = 128;

/// What the handlers said about the request being answered.
#[derive(Debug, Default)]
struct Said {
    administrative: Cell<bool>,
    personal: Cell<bool>,
    secrets: RefCell<Vec<String>>,
}

tokio::task_local! {
    static SAID: Said;
}

/// Marks a secret that the answer shows once: a repeated answer leaves it out.
pub(crate) fn once(secret: String) -> String {
    let _ = SAID.try_with(|said| said.secrets.borrow_mut().push(secret.clone()));
    secret
}

/// The request is one of the administration: its answer may be kept.
pub(crate) fn administrative() {
    let _ = SAID.try_with(|said| said.administrative.set(true));
}

/// The answer holds something of an account's own – a session, a factor: it is never kept.
pub(crate) fn personal() {
    let _ = SAID.try_with(|said| said.personal.set(true));
}

pub(crate) async fn layer(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if request.method() != Method::POST || !request.headers().contains_key(KEY) {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    let key = parts.headers.get(KEY).and_then(|key| key.to_str().ok()).unwrap_or_default().to_owned();
    if key.is_empty() || key.len() > MAX_KEY || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        let detail = "an idempotency key is 1 to 128 visible ASCII characters";
        let mut problem = Problem::new(StatusCode::BAD_REQUEST).kind("invalid").detail(detail);
        problem.errors =
            vec![Fault { header: Some("idempotency-key".into()), detail: detail.into(), ..Fault::default() }];
        return problem.into_response();
    }
    // Without an administrator there is nothing to keep; the handler says what is wrong.
    let Ok(AdminSession(admin)) = AdminSession::from_request_parts(&mut parts, &state).await else {
        return next.run(Request::from_parts(parts, body)).await;
    };
    let Ok(body) = axum::body::to_bytes(body, BODY_LIMIT).await else {
        return Failure::new(Code::TooLarge, "a request with an idempotency key has at most 2 MiB").into_response();
    };
    let target = parts.uri.path_and_query().map_or("", |target| target.as_str());
    // The length says where the target ends.
    let asked = [&(target.len() as u64).to_be_bytes(), target.as_bytes(), &body].concat();
    let scope = format!("{}/{}", admin.account(), admin.tenant());
    let request_key = RequestKey { instance: admin.instance(), scope: &scope, key: &key };
    let turn = match state.identity.begin_request(request_key, &asked).await {
        Ok(Begun::New(turn)) => turn,
        Ok(Begun::Repeated(answer)) => return repeated(answer),
        Err(error) => return Failure::from(error).into_response(),
    };
    let (response, said) = SAID
        .scope(Said::default(), async {
            let response = next.run(Request::from_parts(parts, Body::from(body))).await;
            (response, SAID.with(|said| (said.administrative.get() && !said.personal.get(), said.secrets.take())))
        })
        .await;
    let (parts, body) = response.into_parts();
    let (keep, secrets) = said;
    let Ok(body) = axum::body::to_bytes(body, usize::MAX).await else {
        return Failure::internal("idempotency", &"the answer cannot be read").into_response();
    };
    let kept = (keep && parts.status.is_success()).then(|| without(&body, &secrets)).flatten();
    let done = match kept {
        Some(body) => {
            let etag = parts.headers.get(header::ETAG).and_then(|tag| tag.to_str().ok()).map(str::to_owned);
            let answer = KeptAnswer { status: parts.status.as_u16(), etag, body };
            state.identity.finish_request(request_key, turn, &answer).await
        }
        None => state.identity.drop_request(request_key, turn).await,
    };
    // The request itself succeeded or failed already; its answer goes out either way.
    if let Err(error) = done {
        log(&error);
    }
    Response::from_parts(parts, Body::from(body))
}

fn log(error: &IdentityError) {
    tracing::error!(%error, "cannot keep the answer to a request with an idempotency key");
}

fn repeated(answer: KeptAnswer) -> Response {
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    let mut response = (status, Bytes::from(answer.body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(REPLAYED, HeaderValue::from_static("true"));
    if let Some(tag) = answer.etag.and_then(|tag| HeaderValue::from_str(&tag).ok()) {
        headers.insert(header::ETAG, tag);
    }
    response
}

/// The body to keep: without the secrets, a member that holds one left out (REST) or null (GraphQL, where the client
/// asked for it). `None` if the answer is not to be kept: a GraphQL request that failed, or a secret elsewhere.
fn without(body: &[u8], secrets: &[String]) -> Option<Vec<u8>> {
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if value.get("errors").is_some_and(|errors| !errors.is_null()) {
        return None;
    }
    let graphql = value.get("data").is_some();
    strip(&mut value, secrets, graphql);
    let kept = serde_json::to_string(&value).ok()?;
    (!secrets.iter().any(|secret| kept.contains(secret.as_str()))).then(|| kept.into_bytes())
}

fn strip(value: &mut serde_json::Value, secrets: &[String], graphql: bool) {
    let secret = |value: &serde_json::Value| value.as_str().is_some_and(|text| secrets.iter().any(|s| s == text));
    match value {
        serde_json::Value::Object(members) => {
            if !graphql {
                members.retain(|_, member| !secret(member));
            }
            for member in members.values_mut() {
                if secret(member) {
                    *member = serde_json::Value::Null;
                } else {
                    strip(member, secrets, graphql);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(|item| strip(item, secrets, graphql)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_not_kept() {
        let secrets = ["s3cret".to_owned()];
        let kept = |body: &str| without(body.as_bytes(), &secrets).map(|kept| String::from_utf8(kept).unwrap());
        assert_eq!(kept(r#"{"id":"1","secret":"s3cret"}"#).unwrap(), r#"{"id":"1"}"#);
        let answer = kept(r#"{"data":{"add":{"secret":"s3cret"}}}"#).unwrap();
        assert_eq!(answer, r#"{"data":{"add":{"secret":null}}}"#);
        // A secret inside something else: better no answer than one that shows it.
        assert_eq!(kept(r#"{"url":"https://example.org/#s3cret"}"#), None);
        assert_eq!(kept(r#"{"data":null,"errors":[{"message":"no"}]}"#), None);
        assert_eq!(kept("").unwrap(), "");
    }
}
