// SPDX-License-Identifier: AGPL-3.0-or-later
//! SCIM 2.0 (RFC 7643, RFC 7644; KPR 0023, 3 and 10) at `/scim/v2`: a tenant's directory – Entra ID, Okta, … – creates,
//! changes and deactivates accounts and groups. Requests carry a SCIM token of the tenant as the bearer token.
//!
//! - **Users** (`users`) are the accounts of people: `userName` is the login name (an address on a verified domain of the
//!   tenant, or a username where the tenant uses them), further `emails` on such domains become aliases,
//!   `displayName` (or `name`) the display name. `DELETE` deactivates – an account is also a mailbox and owns files;
//!   kernoid does not delete it on a directory's word.
//! - **Groups** (`groups`) are groups, with accounts of the tenant as members.
//! - A SCIM token may neither change how an account that holds permissions beyond accounts and groups logs in, nor
//!   deactivate it, nor change the members of a group that holds roles – the same safeguards as for administrators.
//! - **What there is** says `schema`: names in filters, paths, bodies and parameters are looked up there.
//! - **Lists** (`query`): filters (`filter` reads them, `matching` decides them over resources as they are shown),
//!   sorting, pages; `returned` leaves out what was not asked for.
//! - **Changes** (`draft`): what a body or a PATCH makes of a resource, worked out before anything is changed.
//! - ETags (`meta.version` from the resource's last event; `If-Match` on changes, `If-None-Match` on reads), passwords
//!   (only for accounts SCIM may manage; they end the account's sessions), and `bulk` (RFC 7644, 3.7).
#![allow(
    clippy::result_large_err,
    reason = "the helpers return the finished SCIM error answer; it is built once, on the error path"
)]

mod bulk;
mod discovery;
mod draft;
mod filter;
mod groups;
mod matching;
mod query;
mod returned;
mod schema;
mod users;

use axum::{
    Router,
    body::Bytes,
    extract::{FromRef, FromRequestParts, rejection::BytesRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use kernoid_accounts::{
    Identity, IdentityError, InstanceInfo,
    provisioning::{ScimClient, ScimMeta},
    version::Versioned,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{AppState, CurrentInstance, etag, sessions::bearer};
use returned::Selection;

const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
/// Most operations in one Bulk request.
const MAX_OPERATIONS: usize = 100;
/// Largest Bulk request body.
const MAX_PAYLOAD: usize = 1024 * 1024;
/// Most resources in one answer.
const MAX_RESULTS: i64 = 200;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/scim/v2", get(query::list_all))
        .route("/scim/v2/", get(query::list_all))
        .route("/scim/v2/.search", post(query::search_all))
        .route("/scim/v2/ServiceProviderConfig", get(discovery::service_provider_config))
        .route("/scim/v2/ResourceTypes", get(discovery::resource_types))
        .route("/scim/v2/ResourceTypes/{id}", get(discovery::one_resource_type))
        .route("/scim/v2/Schemas", get(discovery::schemas))
        .route("/scim/v2/Schemas/{id}", get(discovery::one_schema))
        .route("/scim/v2/Users", get(query::list_users).post(users::create_user))
        .route("/scim/v2/Users/.search", post(query::search_users))
        .route(
            "/scim/v2/Users/{id}",
            get(users::get_user).put(users::replace_user).patch(users::patch_user).delete(users::delete_user),
        )
        .route("/scim/v2/Groups", get(query::list_groups).post(groups::create_group))
        .route("/scim/v2/Groups/.search", post(query::search_groups))
        .route(
            "/scim/v2/Groups/{id}",
            get(groups::get_group).put(groups::replace_group).patch(groups::patch_group).delete(groups::delete_group),
        )
        .route("/scim/v2/Bulk", post(bulk::bulk))
        .route("/scim/v2/Me", any(me))
        .route("/scim/v2/{*rest}", any(unknown))
        .method_not_allowed_fallback(async || {
            error(StatusCode::METHOD_NOT_ALLOWED, "this method is not for this address", None)
        })
}

/// A token stands for a directory, not for a person (RFC 7644, 3.11).
async fn me(_: Scim) -> Response {
    error(StatusCode::NOT_IMPLEMENTED, "a SCIM token stands for a directory: there is no /Me", None)
}

async fn unknown(_: Scim) -> Response {
    not_found()
}

/// A SCIM answer: `application/scim+json`.
fn scim(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
    response
}

/// One resource as asked for, with its version as the ETag and its address.
fn resource(status: StatusCode, body: Value, meta: &ScimMeta, shown: &Selection) -> Response {
    let location = body["meta"]["location"].as_str().and_then(|location| HeaderValue::from_str(location).ok());
    let mut response = scim(status, &shown.of(body));
    if let Some(location) = location {
        response.headers_mut().insert(header::LOCATION, location);
    }
    with_etag(response, meta)
}

fn with_etag(mut response: Response, meta: &ScimMeta) -> Response {
    if let Ok(etag) = HeaderValue::from_str(&meta.etag()) {
        response.headers_mut().insert(header::ETAG, etag);
    }
    response
}

/// `If-None-Match`: the answer to a client that knows this version already (RFC 7644, 3.14).
fn known(headers: &HeaderMap, thing: &Versioned, meta: &ScimMeta) -> Option<Response> {
    let versions = etag::if_none_match(headers)?;
    thing.allows(&versions, meta.version).then(|| with_etag(StatusCode::NOT_MODIFIED.into_response(), meta))
}

/// `If-Match`: the change only applies to a version the client knows (RFC 7644, 3.14) – else `412`. The versions are
/// checked in the transaction that writes, so that no other change slips in between.
fn expected(identity: &Identity, client: &ScimClient, headers: &HeaderMap, thing: Versioned) -> Identity {
    match etag::if_match(headers) {
        Some(versions) => identity.at_version(client.instance, thing, versions),
        None => identity.clone(),
    }
}

fn meta_json(resource_type: &str, location: String, meta: &ScimMeta) -> Value {
    json!({
        "resourceType": resource_type,
        "location": location,
        "created": meta.created.to_string(),
        "lastModified": meta.last_modified.to_string(),
        "version": meta.etag(),
    })
}

/// What a request says wrong: a `400` with its `scimType` (RFC 7644, 3.12).
#[derive(Debug)]
pub(crate) struct Fault {
    kind: &'static str,
    detail: String,
}

impl Fault {
    fn syntax(detail: impl Into<String>) -> Self {
        Self { kind: "invalidSyntax", detail: detail.into() }
    }

    fn value(detail: impl Into<String>) -> Self {
        Self { kind: "invalidValue", detail: detail.into() }
    }

    fn path(detail: impl Into<String>) -> Self {
        Self { kind: "invalidPath", detail: detail.into() }
    }

    fn mutability(detail: impl Into<String>) -> Self {
        Self { kind: "mutability", detail: detail.into() }
    }
}

impl From<Fault> for Response {
    fn from(fault: Fault) -> Self {
        error(StatusCode::BAD_REQUEST, &fault.detail, Some(fault.kind))
    }
}

/// A SCIM error (RFC 7644, 3.12).
fn error(status: StatusCode, detail: &str, scim_type: Option<&str>) -> Response {
    let mut body = json!({ "schemas": [ERROR], "status": status.as_u16().to_string(), "detail": detail });
    if let Some(kind) = scim_type {
        body["scimType"] = json!(kind);
    }
    scim(status, &body)
}

fn identity_error(failure: IdentityError) -> Response {
    // Someone named in the request is not there – not the resource it is about.
    if let IdentityError::At { .. } = &failure
        && let IdentityError::NotFound(_) = failure.cause()
    {
        return bad(&failure.to_string());
    }
    match failure.cause() {
        IdentityError::NotFound(_) => error(StatusCode::NOT_FOUND, &failure.to_string(), None),
        IdentityError::Exists(_) | IdentityError::AddressTaken(_) => {
            error(StatusCode::CONFLICT, &failure.to_string(), Some("uniqueness"))
        }
        IdentityError::Forbidden(_) => error(StatusCode::FORBIDDEN, &failure.to_string(), None),
        IdentityError::Changed => error(StatusCode::PRECONDITION_FAILED, &failure.to_string(), None),
        IdentityError::Store(store) => {
            tracing::error!(error = %store, "scim");
            error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", None)
        }
        _ => error(StatusCode::BAD_REQUEST, &failure.to_string(), Some("invalidValue")),
    }
}

fn bad(detail: &str) -> Response {
    error(StatusCode::BAD_REQUEST, detail, Some("invalidValue"))
}

fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "no such resource", None)
}

/// The answer to a body larger than kernoid reads.
pub(crate) fn too_large() -> Response {
    error(StatusCode::PAYLOAD_TOO_LARGE, "the request is too large", None)
}

/// Where the resources of an instance are.
fn base(state: &AppState, instance: &InstanceInfo) -> String {
    format!("{}/scim/v2", state.oidc.issuer(&instance.primary_domain))
}

/// The SCIM client of a request: its token at the instance of its host.
pub struct Scim(ScimClient, String);

impl<S> FromRequestParts<S> for Scim
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let CurrentInstance(instance) =
            CurrentInstance::from_request_parts(parts, state).await.map_err(IntoResponse::into_response)?;
        let state = AppState::from_ref(state);
        let unauthorized = || {
            let mut response = error(StatusCode::UNAUTHORIZED, "a valid SCIM token is required", None);
            response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            response
        };
        let token = bearer(&parts.headers).ok_or_else(unauthorized)?;
        let client =
            state.identity.scim_client(instance.id, &token).await.map_err(identity_error)?.ok_or_else(unauthorized)?;
        Ok(Self(client, base(&state, &instance)))
    }
}

/// A request's body, or why it could not be read.
type Body = Result<Bytes, BytesRejection>;

/// The JSON object of a request body, whatever its content type says.
fn body(bytes: Body) -> Result<Value, Response> {
    let bytes = bytes.map_err(|refused| match refused.into_response().status() {
        StatusCode::PAYLOAD_TOO_LARGE => too_large(),
        _ => Fault::syntax("the body cannot be read").into(),
    })?;
    match serde_json::from_slice(&bytes) {
        Ok(value @ Value::Object(_)) => Ok(value),
        _ => Err(Fault::syntax("the body is not a JSON object").into()),
    }
}

/// An answer with several resources, `start` the place of the first among all.
fn list(total: i64, start: i64, resources: &[Value]) -> Response {
    scim(
        StatusCode::OK,
        &json!({ "schemas": [LIST], "totalResults": total, "startIndex": start, "itemsPerPage": resources.len(), "Resources": resources }),
    )
}

fn id(value: &str) -> Result<Uuid, Response> {
    Uuid::parse_str(value).map_err(|_| not_found())
}

/// A boolean as directories send it – Entra ID sometimes sends `"False"`.
fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// A filter and a PATCH path as somebody may send them, read, understood and used on a user and a group.
#[cfg(any(test, fuzzing))]
pub(crate) fn fuzz(text: &str) {
    use schema::Kind;

    let user = json!({
        "schemas": [schema::USER], "id": "1", "userName": "a@b.de", "displayName": "Ä", "active": true,
        "emails": [{ "value": "a@b.de", "type": "work", "primary": true }], "meta": { "created": "2026-01-01T00:00:00Z" },
    });
    let group = json!({ "schemas": [schema::GROUP], "id": "2", "displayName": "G", "members": [{ "value": "1" }] });
    if let Ok(filter) = filter::parse_filter(text)
        && let Ok(condition) = matching::Condition::of(&filter, &[Kind::Group])
    {
        let _ = (condition.lookup(), condition.holds(&user), condition.holds(&group));
    }
    for (kind, resource) in [(Kind::User, user), (Kind::Group, group)] {
        for op in ["add", "replace", "remove"] {
            for value in [json!("x"), json!({ "value": "x" }), json!({ text: "x" })] {
                let body = json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{ "op": op, "path": text, "value": value }, { "op": op, "value": value }],
                });
                if let Ok(operations) = draft::operations(&body) {
                    let _ = draft::Draft::patched(kind, resource.clone(), &operations);
                    let _ = draft::Draft::patched(kind, resource.clone(), &operations[1..]);
                }
            }
        }
    }
}
