// SPDX-License-Identifier: AGPL-3.0-or-later
//! The administration API (KPR 0001, 7.4): tenants, accounts, groups, roles, projects, applications and the
//! instance. The session token says who acts; the tenant administered is the account's own, or – for instance
//! administrators – the one named by the `kernoid-tenant` header (like ZITADEL's `x-zitadel-orgid`). Every operation
//! checks its permission in `kernoid_accounts::admin` or `kernoid_passport`'s admin functions, the same for GraphQL.

pub(crate) mod accounts;
pub(crate) mod applications;
pub(crate) mod audit;
#[cfg(feature = "data")]
pub(crate) mod collections;
pub(crate) mod directory;
#[cfg(feature = "data")]
pub(crate) mod files;
pub(crate) mod identity_providers;
pub(crate) mod instance;
pub(crate) mod logins;
#[cfg(feature = "data")]
pub(crate) mod mail;
pub(crate) mod projects;
pub(crate) mod provisioning;
pub(crate) mod saml_applications;
pub(crate) mod scim_targets;
pub(crate) mod service_accounts;
pub(crate) mod tenant;
pub(crate) mod webhooks;

use std::borrow::Cow;

use axum::{
    Json,
    extract::{FromRef, FromRequestParts, Query},
    http::{HeaderMap, StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    AtMember, IdentityError,
    guard::Versions,
    page::{Page, Paged},
    role::Admin,
    version::Versioned,
};
use kernoid_passport::OidcError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AppState, CurrentInstance,
    errors::{Answer, Failure},
    etag, oidc, sessions,
};

/// The header naming the tenant an instance administrator acts on.
pub const TENANT_HEADER: &str = "kernoid-tenant";

/// The tenant a request names in [`TENANT_HEADER`]; a value that is not a tenant id names no tenant there is.
pub(crate) fn target_tenant(headers: &HeaderMap) -> Result<Option<Uuid>, IdentityError> {
    match headers.get(TENANT_HEADER) {
        None => Ok(None),
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|value| Uuid::parse_str(value.trim()).ok())
            .map(Some)
            .ok_or_else(|| IdentityError::NotFound("the tenant").at(TENANT_HEADER)),
    }
}

/// The administrator of a request: its bearer token at the instance of its host, for the tenant it names.
#[derive(Debug)]
pub struct AdminSession(pub Admin);

impl<S> FromRequestParts<S> for AdminSession
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let CurrentInstance(instance) =
            CurrentInstance::from_request_parts(parts, state).await.map_err(IntoResponse::into_response)?;
        let state = AppState::from_ref(state);
        let token = crate::cookie::session_token(&state, &parts.method, &parts.headers, Some(&instance))?;
        let tenant = target_tenant(&parts.headers).map_err(sessions::problem)?;
        crate::idempotency::administrative();
        state.identity.admin(instance.id, &token, tenant).await.at(TENANT_HEADER).map(Self).map_err(sessions::problem)
    }
}

pub(crate) fn respond<T>(result: Result<T, IdentityError>, ok: impl FnOnce(T) -> Response) -> Response {
    match result {
        Ok(value) => ok(value),
        Err(error) => sessions::problem(error),
    }
}

pub(crate) fn respond_oidc<T>(result: Result<T, OidcError>, ok: impl FnOnce(T) -> Response) -> Response {
    match result {
        Ok(value) => ok(value),
        Err(error) => oidc::problem(error),
    }
}

pub(crate) fn id(value: &str, what: &'static str) -> Result<Uuid, IdentityError> {
    Uuid::parse_str(value).map_err(|_| IdentityError::NotFound(what))
}

pub(crate) fn no_content<T>(_: T) -> Response {
    StatusCode::NO_CONTENT.into_response()
}

/// A page of a list: the objects, and the `cursor` of the next page – null at the end.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name_type)]
pub(crate) struct List<T: utoipa::ToSchema + async_graphql::OutputType> {
    items: Vec<T>,
    /// Ask with it as `cursor` for the objects after these; null: there are none.
    next: Option<String>,
}

impl<T: utoipa::ToSchema + async_graphql::OutputType> async_graphql::TypeName for List<T> {
    fn type_name() -> Cow<'static, str> {
        format!("{}List", T::type_name()).into()
    }
}

impl<T: utoipa::ToSchema + async_graphql::OutputType> List<T> {
    pub(crate) fn of<S: Into<T>>(page: Paged<S>) -> Self {
        let Paged { items, next } = page.map(Into::into);
        Self { items, next }
    }

    /// The part of a list read whole because it is short by nature, in the order of `key`.
    pub(crate) fn part<S: Into<T>>(page: &Page, list: Vec<S>, key: impl Fn(&T) -> String) -> Self {
        let Paged { items, next } = page.slice(list.into_iter().map(Into::into).collect(), key);
        Self { items, next }
    }
}

/// Which part of a list to answer with.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct PageParams {
    /// At most this many objects: 1 to 500, 100 if left out.
    limit: Option<u32>,
    /// The `next` of the page before; opaque.
    cursor: Option<String>,
}

impl PageParams {
    pub(crate) fn page(&self) -> Result<Page, IdentityError> {
        Page::new(self.limit, self.cursor.as_deref())
    }
}

/// The page a request asks for.
#[derive(Debug)]
pub(crate) struct PageQuery(pub Page);

impl<S: Send + Sync> FromRequestParts<S> for PageQuery {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Failure> {
        let refused = || IdentityError::Refused("limit is a number, cursor the `next` of a page".into());
        let params = Query::<PageParams>::from_request_parts(parts, state).await;
        let Query(params) = params.map_err(|_| refused().at("limit"))?;
        Ok(Self(params.page()?))
    }
}

/// Answers with a page of a list.
pub(crate) fn listed<T, S>(result: Result<Paged<S>, impl Into<Failure>>) -> Response
where
    S: Into<T>,
    T: Serialize + utoipa::ToSchema + async_graphql::OutputType,
{
    match result {
        Ok(page) => Json(List::<T>::of(page)).into_response(),
        Err(error) => error.into().into_response(),
    }
}

/// Answers with the page asked for of a list read whole.
pub(crate) fn part<T, S>(
    page: &Page,
    result: Result<Vec<S>, impl Into<Failure>>,
    key: impl Fn(&T) -> String,
) -> Response
where
    S: Into<T>,
    T: Serialize + utoipa::ToSchema + async_graphql::OutputType,
{
    match result {
        Ok(list) => Json(List::<T>::part(page, list, key)).into_response(),
        Err(error) => error.into().into_response(),
    }
}

/// A member of a change that may also be null: absent, it stays as it is.
#[cfg(feature = "data")]
pub(crate) fn given<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

/// The versions a request's `If-Match` names, if it has one.
#[derive(Debug)]
pub(crate) struct IfMatch(Option<Versions>);

/// The `If-Match` header, for the OpenAPI description.
#[derive(utoipa::IntoParams)]
#[into_params(parameter_in = Header)]
pub(crate) struct IfMatchHeader {
    /// The `ETag` of the object as the caller knows it: the change is refused (412) if someone else changed it since.
    #[param(rename = "if-match")]
    #[allow(dead_code)]
    if_match: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for IfMatch {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(etag::if_match(&parts.headers)))
    }
}

impl IfMatch {
    /// `state` whose commands take effect only while `thing` is at one of these versions.
    pub(crate) fn on(self, state: &AppState, admin: &Admin, thing: Versioned) -> AppState {
        let mut state = state.clone();
        if let Some(versions) = self.0 {
            state.identity = state.identity.at_version(admin.instance(), thing, versions);
            state.oidc = state.oidc.with_identity(state.identity.clone());
        }
        state
    }
}

/// An object, or a part of one, with its version as the ETag. The version is read first: a change in between makes the
/// tag older than what is shown, so that `If-Match` refuses, never newer.
pub(crate) async fn show<V, T, E>(
    state: &AppState,
    admin: &Admin,
    thing: Versioned,
    status: StatusCode,
    load: impl Future<Output = Result<T, E>>,
) -> Answer<Response>
where
    V: From<T> + Serialize,
    E: Into<Failure>,
{
    let version = state.identity.version(admin.instance(), &thing).await?;
    let object = load.await.map_err(Into::into)?;
    let answer = (status, Json(V::from(object))).into_response();
    // What nobody can change – a built-in role – has none.
    Ok(if thing.exists(version) { etag::with(answer, version) } else { answer })
}

/// The answer to a change: the object as it is now – or, to a caller who may change it but not read it, only its
/// version.
pub(crate) async fn changed<V, T, E>(
    state: &AppState,
    admin: &Admin,
    thing: Versioned,
    load: impl Future<Output = Result<T, E>>,
) -> Answer<Response>
where
    V: From<T> + Serialize,
    E: Into<Failure>,
{
    match show::<V, T, E>(state, admin, thing.clone(), StatusCode::OK, load).await {
        Err(failure) if failure.code == crate::errors::Code::Forbidden => {
            let version = state.identity.version(admin.instance(), &thing).await?;
            Ok(etag::with(StatusCode::NO_CONTENT.into_response(), version))
        }
        answer => answer,
    }
}

/// A role assignment: who holds which role.
#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "RoleAssignment")]
pub(crate) struct AssignmentView {
    role: String,
    /// `account` or `group`.
    principal_kind: String,
    principal_id: String,
}

impl AssignmentView {
    pub(crate) fn key(&self) -> String {
        format!("{}/{}/{}", self.role, self.principal_kind, self.principal_id)
    }

    pub(crate) fn new(principal: kernoid_accounts::role::Principal, role: impl ToString) -> Self {
        Self {
            role: role.to_string(),
            principal_kind: principal.kind().into(),
            principal_id: principal.id().to_string(),
        }
    }
}

impl From<kernoid_accounts::role::Assignment> for AssignmentView {
    fn from(assignment: kernoid_accounts::role::Assignment) -> Self {
        Self::new(assignment.principal, assignment.role)
    }
}

/// The account or group a request names in two members of these names.
pub(crate) fn principal(
    kind: &str,
    value: &str,
    [kind_member, id_member]: [&str; 2],
) -> Result<kernoid_accounts::role::Principal, IdentityError> {
    let id = id(value, "the principal").at(id_member)?;
    kernoid_accounts::role::Principal::new(kind, id).at(kind_member)
}

/// [`principal`] of a grant.
#[cfg(feature = "data")]
pub(crate) fn grantee(kind: &str, value: &str) -> Result<kernoid_accounts::role::Principal, IdentityError> {
    principal(kind, value, ["grantee_kind", "grantee_id"])
}
