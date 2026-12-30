// SPDX-License-Identifier: AGPL-3.0-or-later
//! What this SCIM service is (RFC 7644, 4): its configuration, types of resources and schemas.

use axum::{
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{
    MAX_OPERATIONS, MAX_PAYLOAD, MAX_RESULTS, Scim, base, error, list, not_found,
    schema::{ALL, CONFIG, Kind, RESOURCE_TYPE, schema},
    scim,
};
use crate::{AppState, CurrentInstance, Problem};

/// Open to all, so that a client learns how to authenticate (RFC 7643, 5).
pub(crate) async fn service_provider_config(
    State(state): State<AppState>,
    instance: Result<CurrentInstance, Problem>,
) -> Result<Response, Response> {
    let CurrentInstance(instance) = instance.map_err(IntoResponse::into_response)?;
    let documentation = "https://kernoid.dev/federation/";
    Ok(scim(
        StatusCode::OK,
        &json!({
            "schemas": [CONFIG],
            "documentationUri": documentation,
            "patch": { "supported": true },
            "bulk": { "supported": true, "maxOperations": MAX_OPERATIONS, "maxPayloadSize": MAX_PAYLOAD },
            "filter": { "supported": true, "maxResults": MAX_RESULTS },
            "changePassword": { "supported": true },
            "sort": { "supported": true },
            "etag": { "supported": true },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "SCIM token",
                "description": "A SCIM token of the tenant (kscim1.…) as the bearer token",
                "specUri": "https://www.rfc-editor.org/info/rfc6750",
                "documentationUri": documentation,
                "primary": true,
            }],
            "meta": {
                "resourceType": "ServiceProviderConfig",
                "location": format!("{}/ServiceProviderConfig", base(&state, &instance)),
            },
        }),
    ))
}

fn resource_type(kind: Kind, base: &str) -> Value {
    let schemas = kind.schemas();
    let extensions = |schemas: &[&super::schema::Schema]| -> Vec<Value> {
        schemas.iter().map(|schema| json!({ "schema": schema.id, "required": false })).collect()
    };
    json!({
        "schemas": [RESOURCE_TYPE],
        "id": kind.name(),
        "name": kind.name(),
        "description": match kind { Kind::User => "The accounts of people", Kind::Group => "Groups of accounts" },
        "endpoint": kind.endpoint(),
        "schema": schemas[0].id,
        "schemaExtensions": extensions(&schemas[1..]),
        "meta": { "resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/{}", kind.name()) },
    })
}

/// A filter here is refused, so that nobody takes the whole list for its answer.
#[allow(clippy::result_large_err, reason = "as in scim.rs")]
fn unfiltered(query: Option<&str>) -> Result<(), Response> {
    let named =
        query.is_some_and(|query| url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "filter"));
    if named { Err(error(StatusCode::FORBIDDEN, "this list is not filtered", None)) } else { Ok(()) }
}

pub(crate) async fn resource_types(Scim(_, base): Scim, RawQuery(query): RawQuery) -> Result<Response, Response> {
    unfiltered(query.as_deref())?;
    Ok(list(2, 1, &[Kind::User, Kind::Group].map(|kind| resource_type(kind, &base))))
}

pub(crate) async fn one_resource_type(Scim(_, base): Scim, Path(id): Path<String>) -> Result<Response, Response> {
    let kind = [Kind::User, Kind::Group].into_iter().find(|kind| kind.name() == id).ok_or_else(not_found)?;
    Ok(scim(StatusCode::OK, &resource_type(kind, &base)))
}

pub(crate) async fn schemas(Scim(_, base): Scim, RawQuery(query): RawQuery) -> Result<Response, Response> {
    unfiltered(query.as_deref())?;
    let all: Vec<Value> = ALL.iter().map(|schema| schema.describe(&base)).collect();
    Ok(list(all.len() as i64, 1, &all))
}

pub(crate) async fn one_schema(Scim(_, base): Scim, Path(id): Path<String>) -> Result<Response, Response> {
    Ok(scim(StatusCode::OK, &schema(&id).ok_or_else(not_found)?.describe(&base)))
}
