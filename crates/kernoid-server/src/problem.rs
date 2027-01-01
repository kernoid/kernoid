// SPDX-License-Identifier: AGPL-3.0-or-later
//! Errors of the HTTP API as problem details (RFC 9457, `application/problem+json`) – one format for every error,
//! including unknown paths and panics. Problems say what went wrong for the caller, never internal details; those go
//! to the log, findable by the `x-request-id` every response carries.

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kernoid_core::policy::Level;
use serde::Serialize;

/// What the types of kernoid's problems start with (KPR 0024, 10.5).
const TYPES: &str = "urn:kernoid:problem:";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Problem {
    /// A URI identifying the kind of problem, `urn:kernoid:problem:…`: stable, for programs to tell problems apart.
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub status: u16,
    /// For people; its words may change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The parts of the request at fault, where it is not the request as a whole.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub errors: Vec<Fault>,
    /// The permission the caller lacks (type `forbidden`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    /// The service that is switched off (type `service-off`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// The policy that does not allow it (type `policy`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// The level that says so: `operator`, `tenant` or `place`; absent where it is the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// One part of the request at fault: exactly one of `pointer`, `parameter` and `header` says which.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Fault {
    /// A member of the body, as a JSON Pointer in a URI fragment (RFC 6901, 6): `#/members/3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// A parameter of the path or the query, by its name in the description of the API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    /// A header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// What is wrong with it, for people.
    pub detail: String,
}

impl Problem {
    pub fn new(status: StatusCode) -> Self {
        Self {
            kind: format!("{TYPES}{}", name(status)),
            title: status.canonical_reason().unwrap_or("Error").to_owned(),
            status: status.as_u16(),
            ..Self::default()
        }
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// A policy of the administration does not allow it (KPR 0027, 4).
    pub fn policy(mut self, policy: impl Into<String>, origin: Option<Level>) -> Self {
        self.policy = Some(policy.into());
        self.origin = origin.map(|level| level.as_str().to_owned());
        self.kind("policy")
    }

    /// A problem of another type than the status alone says: `kind` is the part after `urn:kernoid:problem:`.
    pub fn kind(mut self, kind: &str) -> Self {
        self.kind = format!("{TYPES}{kind}");
        self
    }
}

/// The type a status has where nothing says more.
fn name(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "refused",
        StatusCode::UNAUTHORIZED => "unauthenticated",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not-found",
        StatusCode::METHOD_NOT_ALLOWED => "method-not-allowed",
        StatusCode::REQUEST_TIMEOUT => "timeout",
        StatusCode::CONFLICT => "exists",
        StatusCode::PRECONDITION_FAILED => "changed",
        StatusCode::PAYLOAD_TOO_LARGE => "too-large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE | StatusCode::UNPROCESSABLE_ENTITY => "malformed",
        StatusCode::TOO_MANY_REQUESTS => "too-many-attempts",
        StatusCode::SERVICE_UNAVAILABLE => "unavailable",
        _ if status.is_server_error() => "internal",
        _ => "refused",
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = (status, axum::Json(self)).into_response();
        response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
        response
    }
}

/// For paths nothing is served at.
pub async fn not_found() -> Problem {
    Problem::new(StatusCode::NOT_FOUND).kind("unknown-path")
}

/// For handlers that panicked: the request fails, the process keeps running.
pub fn panicked(_: Box<dyn std::any::Any + Send + 'static>) -> Response {
    tracing::error!("request handler panicked");
    Problem::new(StatusCode::INTERNAL_SERVER_ERROR).into_response()
}
