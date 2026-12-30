// SPDX-License-Identifier: AGPL-3.0-or-later
//! Groups, with accounts of the tenant as members.

use std::collections::BTreeSet;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    IdentityError,
    group::GroupUpdate,
    provisioning::{ScimClient, ScimGroup},
    version::Versioned,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Body, Fault, Scim, bad, body,
    draft::{Draft, operations},
    error, expected, id, identity_error, known, meta_json, resource,
    returned::Selection,
    schema::{GROUP, Kind},
};
use crate::AppState;

/// The group; who asks without members gets none to leave out.
pub(super) fn group_json(group: &ScimGroup, base: &str) -> Value {
    let members: Vec<Value> = group
        .members
        .iter()
        .map(|(id, address)| {
            json!({ "value": id.to_string(), "display": address, "type": "User", "$ref": format!("{base}/Users/{id}") })
        })
        .collect();
    let mut value = json!({
        "schemas": [GROUP],
        "id": group.id.to_string(),
        "displayName": group.name,
        "members": members,
        "meta": meta_json("Group", format!("{base}/Groups/{}", group.id), &group.meta),
    });
    if let Some(external) = &group.external_id {
        value["externalId"] = json!(external);
    }
    value
}

pub(crate) async fn get_group(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    Path(group): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let ids = [id(&group)?];
    let found = state.identity.scim_groups_of(client.tenant, &ids, shown.shows("members")).await;
    let group = found.map_err(identity_error)?.pop().ok_or_else(super::not_found)?;
    Ok(known(&headers, &Versioned::group(group.id), &group.meta)
        .unwrap_or_else(|| resource(StatusCode::OK, group_json(&group, &base), &group.meta, &shown)))
}

/// The accounts named as members.
fn members(draft: &Draft) -> Result<BTreeSet<Uuid>, Fault> {
    draft
        .values("members")
        .map(|value| Uuid::parse_str(value).map_err(|_| Fault::value("a member's value is an account id")))
        .collect()
}

/// How often a change of a group is worked out again when someone else changed it in between.
const ATTEMPTS: usize = 3;

/// Changes a group in one command. `change` turns the group as it is into what it should be; the result only takes
/// effect if the group is still as `change` saw it – otherwise it is worked out again, unless the client named the
/// version it knows (`If-Match`).
async fn change_group(
    state: &AppState,
    client: &ScimClient,
    group: Uuid,
    headers: &HeaderMap,
    change: impl Fn(&ScimGroup) -> Result<GroupUpdate, Fault>,
) -> Result<ScimGroup, Response> {
    let known = crate::etag::if_match(headers);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let current = state.identity.scim_group(client.tenant, group).await.map_err(identity_error)?;
        let versions = match &known {
            Some(versions) if !Versioned::group(group).allows(versions, current.meta.version) => {
                return Err(identity_error(IdentityError::Changed));
            }
            _ => vec![current.meta.version],
        };
        let members: BTreeSet<Uuid> = current.members.iter().map(|(id, _)| *id).collect();
        let mut update = change(&current)?;
        update.members = update.members.filter(|wanted| *wanted != members);
        let mut identity = state.identity.at_version(client.instance, Versioned::group(group), versions.into());
        if let Some(wanted) = &update.members {
            identity = identity.scim_over_group(client, group, !wanted.is_subset(&members));
        }
        match identity.update_group(client.tenant, group, &update, &client.creator()).await {
            Ok(()) => return state.identity.scim_group(client.tenant, group).await.map_err(identity_error),
            Err(IdentityError::Changed) if known.is_none() && attempt < ATTEMPTS => continue,
            Err(failure) => return Err(identity_error(failure)),
        }
    }
}

pub(crate) async fn create_group(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    bytes: Body,
) -> Result<Response, Response> {
    let draft = Draft::of_body(Kind::Group, &body(bytes)?)?;
    let Some(name) = draft.text("displayName") else { return Err(bad("displayName is required")) };
    let members = members(&draft)?;
    let creator = client.creator();
    let created = async {
        let external_id = draft.text("externalId");
        let group = state.identity.add_group_with(client.tenant, name, external_id, &members, &creator).await?;
        state.identity.scim_group(client.tenant, group).await
    };
    let group = created.await.map_err(identity_error)?;
    Ok(resource(StatusCode::CREATED, group_json(&group, &base), &group.meta, &shown))
}

pub(crate) async fn replace_group(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    Path(group): Path<String>,
    headers: HeaderMap,
    bytes: Body,
) -> Result<Response, Response> {
    let group = id(&group)?;
    let draft = Draft::of_body(Kind::Group, &body(bytes)?)?;
    let Some(name) = draft.text("displayName") else { return Err(bad("displayName is required")) };
    let members = members(&draft)?;
    let group = change_group(&state, &client, group, &headers, |_| {
        Ok(GroupUpdate {
            name: Some(name.to_owned()),
            external_id: Some(draft.text("externalId").map(str::to_owned)),
            members: Some(members.clone()),
            ..GroupUpdate::default()
        })
    })
    .await?;
    Ok(resource(StatusCode::OK, group_json(&group, &base), &group.meta, &shown))
}

pub(crate) async fn patch_group(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    Path(group): Path<String>,
    headers: HeaderMap,
    bytes: Body,
) -> Result<Response, Response> {
    let group = id(&group)?;
    let operations = operations(&body(bytes)?)?;
    let group = change_group(&state, &client, group, &headers, |current| {
        let draft = Draft::patched(Kind::Group, group_json(current, &base), &operations)?;
        Ok(GroupUpdate {
            name: draft.text("displayName").map(str::to_owned),
            external_id: draft.said("externalId").then(|| draft.text("externalId").map(str::to_owned)),
            members: draft.said("members").then(|| members(&draft)).transpose()?,
            ..GroupUpdate::default()
        })
    })
    .await?;
    Ok(resource(StatusCode::OK, group_json(&group, &base), &group.meta, &shown))
}

/// Removes a group – refused while it holds roles.
pub(crate) async fn delete_group(
    State(state): State<AppState>,
    Scim(client, _): Scim,
    Path(group): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let group = id(&group)?;
    let identity = expected(&state.identity, &client, &headers, Versioned::group(group));
    match identity.remove_group(client.tenant, group, &client.creator()).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(IdentityError::Refused(detail)) => Err(error(StatusCode::CONFLICT, &detail, Some("mutability"))),
        Err(failure) => Err(identity_error(failure)),
    }
}
