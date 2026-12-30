// SPDX-License-Identifier: AGPL-3.0-or-later
//! Lists of resources (RFC 7644, 3.4.2 and 3.4.3): filtered, sorted and in pages, of one type or of all.
//!
//! The database pages through a whole list. A filter, or an order the database does not know, is decided here over the
//! resources as they are shown, read some at a time: what stays in memory are ids, and of an order as many keys as lead
//! up to the end of the page.

use std::{cmp::Ordering, collections::BinaryHeap};

use axum::{
    extract::{Query, State, rejection::QueryRejection},
    response::Response,
};
use kernoid_accounts::provisioning::{ScimClient, ScimSort};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{
    MAX_RESULTS, Scim, bad, body, error,
    filter::parse_filter,
    groups::group_json,
    identity_error, list,
    matching::{Condition, Key, key},
    returned::Selection,
    schema::{Kind, Name, Target, Type},
    users::user_json,
};
use crate::AppState;

const SEARCH: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";
/// Resources in an answer whose request does not say how many.
const DEFAULT_RESULTS: i64 = 100;
/// How many resources are read at a time.
const BATCH: usize = 500;
/// The same for groups with their members, of whom there may be many.
const BATCH_WITH_MEMBERS: usize = 25;

/// The parameters of a GET.
#[derive(Debug, Deserialize)]
pub(crate) struct Parameters {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<i64>,
    count: Option<i64>,
    #[serde(rename = "sortBy")]
    sort_by: Option<String>,
    #[serde(rename = "sortOrder")]
    sort_order: Option<String>,
}

type Given = Result<Query<Parameters>, QueryRejection>;

pub(crate) async fn list_users(
    state: State<AppState>,
    scim: Scim,
    shown: Selection,
    query: Given,
) -> Result<Response, Response> {
    get(state, scim, &[Kind::User], shown, query).await
}

pub(crate) async fn list_groups(
    state: State<AppState>,
    scim: Scim,
    shown: Selection,
    query: Given,
) -> Result<Response, Response> {
    get(state, scim, &[Kind::Group], shown, query).await
}

pub(crate) async fn list_all(
    state: State<AppState>,
    scim: Scim,
    shown: Selection,
    query: Given,
) -> Result<Response, Response> {
    get(state, scim, &[Kind::User, Kind::Group], shown, query).await
}

async fn get(
    State(state): State<AppState>,
    scim: Scim,
    kinds: &[Kind],
    shown: Selection,
    query: Given,
) -> Result<Response, Response> {
    let Query(given) = query.map_err(|error| bad(&error.body_text()))?;
    find(&state, &scim, kinds, &shown, given).await
}

pub(crate) async fn search_users(
    State(state): State<AppState>,
    scim: Scim,
    bytes: super::Body,
) -> Result<Response, Response> {
    search(&state, &scim, &[Kind::User], bytes).await
}

pub(crate) async fn search_groups(
    State(state): State<AppState>,
    scim: Scim,
    bytes: super::Body,
) -> Result<Response, Response> {
    search(&state, &scim, &[Kind::Group], bytes).await
}

pub(crate) async fn search_all(
    State(state): State<AppState>,
    scim: Scim,
    bytes: super::Body,
) -> Result<Response, Response> {
    search(&state, &scim, &[Kind::User, Kind::Group], bytes).await
}

/// The same parameters in a body, which no log of addresses keeps.
async fn search(state: &AppState, scim: &Scim, kinds: &[Kind], bytes: super::Body) -> Result<Response, Response> {
    let mut request = body(bytes)?;
    if !request["schemas"].as_array().is_some_and(|schemas| schemas.iter().any(|schema| schema == SEARCH)) {
        return Err(error(axum::http::StatusCode::BAD_REQUEST, "a SearchRequest is expected", Some("invalidSyntax")));
    }
    let mut names = |member: &str| match request[member].take() {
        Value::Null => Ok(None),
        Value::String(names) => Ok(Some(names.split(',').map(str::to_owned).collect())),
        value => serde_json::from_value::<Vec<String>>(value)
            .map(Some)
            .map_err(|_| bad(&format!("{member} is a list of attributes"))),
    };
    let shown = Selection::new(names("attributes")?, names("excludedAttributes")?)?;
    let given = serde_json::from_value(request).map_err(|error| bad(&error.to_string()))?;
    find(state, scim, kinds, &shown, given).await
}

async fn find(
    state: &AppState,
    Scim(client, base): &Scim,
    kinds: &[Kind],
    shown: &Selection,
    given: Parameters,
) -> Result<Response, Response> {
    let condition = match &given.filter {
        Some(filter) => Some(parse_filter(filter).and_then(|filter| Condition::of(&filter, kinds))?),
        None => None,
    };
    let by = given.sort_by.as_deref().map(|by| sort_target(by, kinds)).transpose()?;
    let descending = match given.sort_order.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("ascending") => false,
        Some("descending") => by.is_some(),
        Some(_) => return Err(bad("sortOrder is ascending or descending")),
    };
    let start = given.start_index.unwrap_or(1).max(1);
    let count = given.count.unwrap_or(DEFAULT_RESULTS).clamp(0, MAX_RESULTS);
    let members = shown.shows("members");
    let source = Source { state, client, base };
    let (total, page) = match (kinds, &condition, database_sort(by.as_ref())) {
        ([kind], None, Some(sort)) => source.page(*kind, start, count, sort, descending, members).await?,
        _ => {
            let wanted = Wanted { condition, by, descending, start: start as usize - 1, count: count as usize };
            let (total, page) = source.scan(kinds, &wanted).await?;
            let mut resources = Vec::with_capacity(page.len());
            // One after the other in the order found, those of a type together where they follow each other.
            for run in page.chunk_by(|one, next| one.0 == next.0) {
                let ids: Vec<Uuid> = run.iter().map(|(_, id)| *id).collect();
                resources.extend(source.resources(run[0].0, &ids, members).await?);
            }
            (total, resources)
        }
    };
    let page: Vec<Value> = page.into_iter().map(|resource| shown.of(resource)).collect();
    Ok(list(total, start, &page))
}

#[allow(clippy::result_large_err, reason = "as in scim.rs")]
fn sort_target(by: &str, kinds: &[Kind]) -> Result<Target, Response> {
    let mut target = Name::parse(by.trim())
        .and_then(|name| Target::find(name, kinds))
        .filter(Target::shown)
        .ok_or_else(|| bad("sortBy names an attribute that is returned"))?;
    if target.leaf().kind == Type::Complex {
        // A list is sorted by its values.
        target.sub = target.attribute.find_sub("value").filter(|_| target.attribute.multi);
        if target.sub.is_none() {
            return Err(bad(&format!("sortBy names a part of {}", target.attribute.name)));
        }
    }
    Ok(target)
}

/// The order, if the database knows it.
fn database_sort(by: Option<&Target>) -> Option<ScimSort> {
    let Some(target) = by else { return Some(ScimSort::Created) };
    match (target.attribute.name, target.sub.map(|sub| sub.name)) {
        ("id", _) => Some(ScimSort::Id),
        ("userName", _) => Some(ScimSort::UserName),
        ("displayName", _) | ("name", Some("formatted")) => Some(ScimSort::DisplayName),
        ("externalId", _) => Some(ScimSort::ExternalId),
        ("meta", Some("created")) => Some(ScimSort::Created),
        _ => None,
    }
}

struct Wanted {
    condition: Option<Condition>,
    by: Option<Target>,
    descending: bool,
    /// How many come before the page.
    start: usize,
    count: usize,
}

/// A resource found, in its place among the others.
struct Found {
    key: Option<Key>,
    /// The order they were found in, for those of the same key.
    place: usize,
    descending: bool,
    resource: (Kind, Uuid),
}

impl Ord for Found {
    fn cmp(&self, other: &Self) -> Ordering {
        // Those without a value come last, descending first (RFC 7644, 3.4.2.3).
        let ascending = match (&self.key, &other.key) {
            (Some(one), Some(other)) => one.cmp(other),
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
        };
        let order = if self.descending { ascending.reverse() } else { ascending };
        order.then(self.place.cmp(&other.place))
    }
}

impl PartialOrd for Found {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Found {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Found {}

/// The resources of the tenant whose token it is – of no other.
struct Source<'a> {
    state: &'a AppState,
    client: &'a ScimClient,
    base: &'a str,
}

impl Source<'_> {
    async fn page(
        &self,
        kind: Kind,
        start: i64,
        count: i64,
        sort: ScimSort,
        descending: bool,
        members: bool,
    ) -> Result<(i64, Vec<Value>), Response> {
        let (identity, tenant) = (&self.state.identity, self.client.tenant);
        match kind {
            Kind::User => {
                let page = identity.scim_users(tenant, start, count, sort, descending).await;
                page.map(|(total, users)| (total, users.iter().map(|user| user_json(user, self.base)).collect()))
            }
            Kind::Group => {
                let page = identity.scim_groups(tenant, start, count, sort, descending, members).await;
                page.map(|(total, groups)| (total, groups.iter().map(|group| group_json(group, self.base)).collect()))
            }
        }
        .map_err(identity_error)
    }

    async fn resources(&self, kind: Kind, ids: &[Uuid], members: bool) -> Result<Vec<Value>, Response> {
        let (identity, tenant) = (&self.state.identity, self.client.tenant);
        match kind {
            Kind::User => {
                let users = identity.scim_users_of(tenant, ids).await;
                users.map(|users| users.iter().map(|user| user_json(user, self.base)).collect())
            }
            Kind::Group => {
                let groups = identity.scim_groups_of(tenant, ids, members).await;
                groups.map(|groups| groups.iter().map(|group| group_json(group, self.base)).collect())
            }
        }
        .map_err(identity_error)
    }

    /// Looks at every resource the condition can hold for; returns how many it holds for, and those of the page.
    async fn scan(&self, kinds: &[Kind], wanted: &Wanted) -> Result<(i64, Vec<(Kind, Uuid)>), Response> {
        let (identity, tenant) = (&self.state.identity, self.client.tenant);
        let lookup = wanted.condition.as_ref().and_then(Condition::lookup);
        let members = wanted.condition.as_ref().is_some_and(|condition| condition.mentions("members"))
            || wanted.by.as_ref().is_some_and(|by| by.attribute.name == "members");
        let end = wanted.start.saturating_add(wanted.count);
        let mut total = 0;
        // The first `end` of them, the last on top.
        let mut first: BinaryHeap<Found> = BinaryHeap::new();
        for kind in kinds {
            let ids = match kind {
                Kind::User => identity.scim_user_ids(tenant, lookup.as_ref()).await,
                Kind::Group => identity.scim_group_ids(tenant, lookup.as_ref()).await,
            }
            .map_err(identity_error)?;
            let batch = if members && *kind == Kind::Group { BATCH_WITH_MEMBERS } else { BATCH };
            for ids in ids.chunks(batch) {
                for resource in self.resources(*kind, ids, members).await? {
                    if members {
                        // Many values to compare: others get their turn.
                        tokio::task::yield_now().await;
                    }
                    if !wanted.condition.as_ref().is_none_or(|condition| condition.holds(&resource)) {
                        continue;
                    }
                    total += 1;
                    let Some(id) = resource["id"].as_str().and_then(|id| Uuid::parse_str(id).ok()) else { continue };
                    if wanted.by.is_none() && total > end {
                        continue;
                    }
                    first.push(Found {
                        key: wanted.by.as_ref().and_then(|by| key(by, &resource)),
                        place: total,
                        descending: wanted.descending,
                        resource: (*kind, id),
                    });
                    if first.len() > end {
                        first.pop();
                    }
                }
            }
        }
        let page = first.into_sorted_vec().into_iter().skip(wanted.start).map(|found| found.resource).collect();
        Ok((total as i64, page))
    }
}
