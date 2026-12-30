// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bulk (RFC 7644, 3.7): many changes in one request.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};

use super::{
    Body, Fault, MAX_OPERATIONS, MAX_PAYLOAD, Scim, bad, body, error,
    groups::{create_group, delete_group, patch_group, replace_group},
    returned::Selection,
    users::{create_user, delete_user, patch_user, replace_user},
};
use crate::AppState;

const BULK_REQUEST: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const BULK_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";

/// The id of the resource `bulkId:<id>` stands for; `None` if it is no such reference.
fn made_as(text: &str, made: &HashMap<String, String>) -> Result<Option<String>, String> {
    let Some(reference) = text.strip_prefix("bulkId:") else { return Ok(None) };
    made.get(reference).cloned().map(Some).ok_or_else(|| format!("bulkId:{reference} is not known yet"))
}

/// The segments of an operation's path, references replaced: `/Users/bulkId:1`.
fn segments(path: &str, made: &HashMap<String, String>) -> Result<Vec<String>, String> {
    path.trim_matches('/').split('/').map(|part| Ok(made_as(part, made)?.unwrap_or_else(|| part.to_owned()))).collect()
}

/// Replaces `bulkId:<id>` references with the ids of resources made earlier in the request.
fn resolve(value: &mut Value, made: &HashMap<String, String>) -> Result<(), String> {
    match value {
        Value::String(text) => {
            if let Some(id) = made_as(text, made)? {
                *text = id;
            }
        }
        Value::Array(list) => list.iter_mut().try_for_each(|item| resolve(item, made))?,
        Value::Object(fields) => fields.values_mut().try_for_each(|item| resolve(item, made))?,
        _ => {}
    }
    Ok(())
}

/// One operation of a Bulk request, run as the single request it stands for.
async fn run_operation(
    state: &AppState,
    Scim(client, base): &Scim,
    method: &str,
    path: &[String],
    data: Value,
    version: Option<&str>,
) -> Response {
    let mut headers = HeaderMap::new();
    if let Some(version) = version {
        match HeaderValue::from_str(version) {
            Ok(version) => headers.insert(header::IF_MATCH, version),
            Err(_) => return bad("version is an ETag"),
        };
    }
    let bytes = Ok(Bytes::from(data.to_string()));
    let (state, scim, all) = (State(state.clone()), Scim(*client, base.clone()), Selection::default());
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let of = |id: &str| Path(id.to_owned());
    match (method, path.as_slice()) {
        ("POST", ["Users"]) => create_user(state, scim, all, bytes).await,
        ("PUT", ["Users", id]) => replace_user(state, scim, all, of(id), headers, bytes).await,
        ("PATCH", ["Users", id]) => patch_user(state, scim, all, of(id), headers, bytes).await,
        ("DELETE", ["Users", id]) => delete_user(state, scim, of(id), headers).await,
        ("POST", ["Groups"]) => create_group(state, scim, all, bytes).await,
        ("PUT", ["Groups", id]) => replace_group(state, scim, all, of(id), headers, bytes).await,
        ("PATCH", ["Groups", id]) => patch_group(state, scim, all, of(id), headers, bytes).await,
        ("DELETE", ["Groups", id]) => delete_group(state, scim, of(id), headers).await,
        _ => Err(bad("a Bulk operation is POST, PUT, PATCH or DELETE on /Users or /Groups")),
    }
    .unwrap_or_else(|refused| refused)
}

/// Bulk (RFC 7644, 3.7): many operations in one request, run in order. `bulkId:<id>` in a path or value refers to a
/// resource made by an earlier operation; with `failOnErrors`, kernoid stops after that many errors.
pub(crate) async fn bulk(State(state): State<AppState>, scim: Scim, bytes: Body) -> Result<Response, Response> {
    if bytes.as_ref().is_ok_and(|bytes| bytes.len() > MAX_PAYLOAD) {
        let detail = format!("the Bulk request exceeds maxPayloadSize ({MAX_PAYLOAD})");
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, &detail, None));
    }
    let request = body(bytes)?;
    if !request["schemas"].as_array().is_some_and(|schemas| schemas.iter().any(|schema| schema == BULK_REQUEST)) {
        return Err(Fault::syntax("a BulkRequest is expected").into());
    }
    let Some(operations) = request["Operations"].as_array() else {
        return Err(Fault::syntax("Operations are missing").into());
    };
    if operations.len() > MAX_OPERATIONS {
        let detail = format!("the Bulk request exceeds maxOperations ({MAX_OPERATIONS})");
        return Err(error(StatusCode::PAYLOAD_TOO_LARGE, &detail, None));
    }
    let fail_on_errors = request["failOnErrors"].as_u64().filter(|limit| *limit > 0);
    let mut made = HashMap::new();
    let mut results = Vec::new();
    let mut errors = 0;
    for operation in operations {
        if fail_on_errors.is_some_and(|limit| errors >= limit) {
            break;
        }
        let method = operation["method"].as_str().unwrap_or_default().to_ascii_uppercase();
        let bulk_id = operation["bulkId"].as_str();
        let mut data = operation["data"].clone();
        let path = segments(operation["path"].as_str().unwrap_or_default(), &made);
        let (path, response) = match path.and_then(|path| resolve(&mut data, &made).map(|()| path)) {
            Ok(path) => {
                let response = run_operation(&state, &scim, &method, &path, data, operation["version"].as_str()).await;
                (Some(path), response)
            }
            Err(detail) => (None, error(StatusCode::CONFLICT, &detail, Some("invalidValue"))),
        };
        let status = response.status();
        let etag = response.headers().get(header::ETAG).and_then(|value| value.to_str().ok()).map(str::to_owned);
        let body = axum::body::to_bytes(response.into_body(), MAX_PAYLOAD).await.unwrap_or_default();
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let mut result = json!({ "method": method, "status": status.as_u16().to_string() });
        if let Some(bulk_id) = bulk_id {
            result["bulkId"] = json!(bulk_id);
        }
        if let Some(location) = body["meta"]["location"].as_str() {
            result["location"] = json!(location);
        } else if let Some(path) = path.filter(|_| method != "POST") {
            // Missing only where nothing was made (RFC 7644, 3.7.3).
            result["location"] = json!(format!("{}/{}", scim.1, path.join("/")));
        }
        if let Some(etag) = etag {
            result["version"] = json!(etag);
        }
        if status.is_success() {
            if let (Some(bulk_id), Some(id)) = (bulk_id, body["id"].as_str()) {
                made.insert(bulk_id.to_owned(), id.to_owned());
            }
        } else {
            errors += 1;
            result["response"] = body;
        }
        results.push(result);
    }
    Ok(super::scim(StatusCode::OK, &json!({ "schemas": [BULK_RESPONSE], "Operations": results })))
}
