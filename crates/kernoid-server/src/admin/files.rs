// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files of the tenant administered (KPR 0005, 11–13): an account's usage and quota, the tenant's default quota, who
//! may use whose files, and the tenant's drives.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    grants::Grant,
    shared::{DriveInfo, DriveUpdate},
    version::Versioned,
};
use kernoid_files::DirectoryInfo;
use serde::{Deserialize, Serialize};

use super::{
    AdminSession, IfMatch, IfMatchHeader, List, PageParams, PageQuery, changed, grantee, id, listed, no_content, part,
    principal, show, tenant::TenantHeader,
};
use crate::{
    AppState, Problem,
    errors::Answer,
    files_admin::{self, FilesAdminError, problem},
};
use kernoid_accounts::AtMember;

fn respond<T>(result: Result<T, FilesAdminError>, ok: impl FnOnce(T) -> Response) -> Response {
    match result {
        Ok(value) => ok(value),
        Err(error) => problem(error),
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "FilesOverview")]
pub(crate) struct FilesOverviewView {
    used_bytes: u64,
    /// The account's own quota; null when the tenant's default holds.
    quota: Option<u64>,
    /// What holds: the account's own quota or the tenant's default; null for no limit.
    effective_quota: Option<u64>,
}

impl From<files_admin::FilesOverview> for FilesOverviewView {
    fn from(overview: files_admin::FilesOverview) -> Self {
        Self { used_bytes: overview.used_bytes, quota: overview.quota, effective_quota: overview.effective_quota }
    }
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilesQuota {
    /// Bytes; null for none (the tenant's default, or no limit).
    bytes: Option<u64>,
}

/// An account's files: usage and quota (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/accounts/{id}/files", tag = "files", params(TenantHeader),
    responses((status = 200, body = FilesOverviewView), (status = 404, body = Problem)))]
pub(crate) async fn overview(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
) -> Response {
    let result = async { files_admin::overview(&state, &admin, id(&account, "the account")?).await }.await;
    respond(result, |overview| Json(FilesOverviewView::from(overview)).into_response())
}

/// Sets an account's files quota; null for the tenant's default (needs `accounts.manage`).
#[utoipa::path(put, path = "/v1/accounts/{id}/files/quota", tag = "files", params(TenantHeader),
    request_body = FilesQuota, responses((status = 204), (status = 404, body = Problem)))]
pub(crate) async fn set_quota(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(account): Path<String>,
    Json(body): Json<FilesQuota>,
) -> Response {
    let result = async { files_admin::set_quota(&state, &admin, id(&account, "the account")?, body.bytes).await }.await;
    respond(result, no_content)
}

/// The tenant's default files quota (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/files-quota", tag = "files", params(TenantHeader),
    responses((status = 200, body = FilesQuota)))]
pub(crate) async fn default_quota(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
) -> Answer<Response> {
    let load = async { files_admin::default_quota(&state, &admin).await.map(|bytes| FilesQuota { bytes }) };
    show::<FilesQuota, _, _>(&state, &admin, Versioned::files_quota(admin.tenant()), StatusCode::OK, load).await
}

/// Sets the tenant's default files quota, for every account without its own; null for no limit (needs
/// `tenant.manage`).
#[utoipa::path(put, path = "/v1/tenant/files-quota", tag = "files", params(TenantHeader, IfMatchHeader), request_body = FilesQuota,
    responses((status = 204), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_default_quota(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<FilesQuota>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::files_quota(admin.tenant()));
    respond(files_admin::set_default_quota(&state, &admin, body.bytes).await, no_content)
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilesRetention {
    /// Days what is in a file trash stays; null keeps it.
    trash_days: Option<u32>,
}

/// How long what is in the accounts' file trash stays (needs `directory.read`).
#[utoipa::path(get, path = "/v1/tenant/files-retention", tag = "files", params(TenantHeader),
    responses((status = 200, body = FilesRetention)))]
pub(crate) async fn retention(State(state): State<AppState>, AdminSession(admin): AdminSession) -> Answer<Response> {
    let load = async { files_admin::retention(&state, &admin).await.map(|trash_days| FilesRetention { trash_days }) };
    show::<FilesRetention, _, _>(&state, &admin, Versioned::files_retention(admin.tenant()), StatusCode::OK, load).await
}

/// Sets how long what is in the accounts' file trash stays, 1 to 3650 days; null keeps it (needs `tenant.manage`).
#[utoipa::path(put, path = "/v1/tenant/files-retention", tag = "files", params(TenantHeader, IfMatchHeader),
    request_body = FilesRetention, responses((status = 204), (status = 400, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_retention(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Json(body): Json<FilesRetention>,
) -> Response {
    let state = known.on(&state, &admin, Versioned::files_retention(admin.tenant()));
    respond(files_admin::set_retention(&state, &admin, body.trash_days).await, no_content)
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "Drive")]
pub(crate) struct DriveView {
    id: String,
    name: String,
    active: bool,
    /// Its own quota in bytes; null when the tenant's default holds.
    quota: Option<u64>,
}

impl From<DriveInfo> for DriveView {
    fn from(drive: DriveInfo) -> Self {
        Self { id: drive.id.to_string(), name: drive.name, active: drive.active, quota: drive.quota }
    }
}

#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DriveChange {
    name: Option<String>,
    /// `false`: nobody reaches it any more; what it keeps stays.
    active: Option<bool>,
    /// Bytes; null for the tenant's default.
    #[serde(default, deserialize_with = "super::given")]
    #[schema(value_type = Option<u64>)]
    quota: Option<Option<u64>>,
}

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub(crate) struct DriveRemoval {
    /// Remove the drive even though it keeps files. Without, one that is not empty is refused.
    #[serde(default)]
    with_content: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewDrive {
    name: String,
}

/// The tenant's drives: file stores that belong to the tenant, not to a person (needs `directory.read`).
#[utoipa::path(get, path = "/v1/drives", tag = "files", params(TenantHeader, PageParams),
    responses((status = 200, body = List<DriveView>)))]
pub(crate) async fn drives(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
) -> Response {
    listed::<DriveView, _>(files_admin::drives(&state, &admin, &page).await)
}

/// One drive (needs `directory.read`).
#[utoipa::path(get, path = "/v1/drives/{id}", tag = "files", params(TenantHeader),
    responses((status = 200, body = DriveView), (status = 404, body = Problem)))]
pub(crate) async fn drive(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(drive): Path<String>,
) -> Answer<Response> {
    let drive = id(&drive, "the drive")?;
    let load = state.identity.admin_drive(&admin, drive);
    show::<DriveView, _, _>(&state, &admin, Versioned::account(drive), StatusCode::OK, load).await
}

/// Changes a drive's name, state or quota – all of it or nothing (needs `accounts.manage`).
#[utoipa::path(patch, path = "/v1/drives/{id}", tag = "files", params(TenantHeader, IfMatchHeader),
    request_body = DriveChange, responses((status = 200, body = DriveView),
        (status = 204, description = crate::openapi::UNSEEN),
        (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn change_drive(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(drive): Path<String>,
    Json(body): Json<DriveChange>,
) -> Answer<Response> {
    let drive = id(&drive, "the drive")?;
    let state = known.on(&state, &admin, Versioned::account(drive));
    let change = DriveUpdate { name: body.name, active: body.active, quota: body.quota };
    files_admin::update_drive(&state.identity, &admin, drive, &change).await?;
    let load = state.identity.admin_drive(&admin, drive);
    changed::<DriveView, _, _>(&state, &admin, Versioned::account(drive), load).await
}

/// Removes a drive for good, with every grant on it (needs `accounts.manage`). One that keeps files is refused unless
/// `with_content` says that they go too.
#[utoipa::path(delete, path = "/v1/drives/{id}", tag = "files", params(TenantHeader, IfMatchHeader, DriveRemoval),
    responses((status = 204), (status = 400, description = "not empty", body = Problem), (status = 404, body = Problem),
        (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_drive(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(drive): Path<String>,
    Query(removal): Query<DriveRemoval>,
) -> Answer<Response> {
    let drive = id(&drive, "the drive")?;
    let state = known.on(&state, &admin, Versioned::account(drive));
    files_admin::remove_drive(&state, &state.identity, &admin, drive, removal.with_content).await?;
    Ok(no_content(()))
}

/// Creates a drive of the tenant; people reach it through grants (needs `accounts.manage`).
#[utoipa::path(post, path = "/v1/drives", tag = "files", params(TenantHeader), request_body = NewDrive,
    responses((status = 201, body = DriveView), (status = 400, body = Problem)))]
pub(crate) async fn add_drive(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Json(body): Json<NewDrive>,
) -> Answer<Response> {
    let drive = files_admin::add_drive(&state, &admin, &body.name).await?;
    let maker = admin.reading();
    let load = state.identity.admin_drive(&maker, drive);
    show::<DriveView, _, _>(&state, &admin, Versioned::account(drive), StatusCode::CREATED, load).await
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "FileGrant")]
pub(crate) struct FileGrantView {
    /// `account` or `group`.
    grantee_kind: String,
    grantee_id: String,
    /// The account's address, or `$` and the group's name.
    grantee_name: String,
    /// A directory; null: the whole store.
    node: Option<String>,
    /// Letters of `randws`: read, add, rename, delete, write content, share.
    rights: String,
}

impl From<Grant> for FileGrantView {
    fn from(grant: Grant) -> Self {
        Self {
            grantee_kind: grant.grantee.kind().into(),
            grantee_id: grant.grantee.id().to_string(),
            node: grant.object().map(|node| node.to_string()),
            grantee_name: grant.grantee_name,
            rights: grant.rights,
        }
    }
}

impl FileGrantView {
    pub(crate) fn key(&self) -> String {
        format!("{}/{}/{}", self.grantee_kind, self.grantee_id, self.node.as_deref().unwrap_or_default())
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileGrantChange {
    /// `account` or `group`.
    grantee_kind: String,
    grantee_id: String,
    /// A directory of the account; leave out for the whole store.
    node: Option<String>,
    /// Letters of `randws`: read, add, rename, delete, write content, share.
    rights: String,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub(crate) struct FileGrantQuery {
    /// `account` or `group`.
    grantee_kind: String,
    grantee_id: String,
    /// The directory of the grant; leave out for the grant on the whole store.
    node: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct SharedNode {
    /// The directory shared; leave out for the share of the whole store.
    node: Option<String>,
}

fn node_id(value: Option<&str>) -> Result<Option<uuid::Uuid>, FilesAdminError> {
    value.map(|value| id(value, "the directory")).transpose().at("node").map_err(FilesAdminError::from)
}

#[derive(Debug, Serialize, utoipa::ToSchema, async_graphql::SimpleObject)]
#[graphql(name = "DriveDirectory")]
pub(crate) struct DirectoryView {
    id: String,
    /// The directory it lies in; null at the top of the drive.
    parent: Option<String>,
    name: String,
}

impl From<DirectoryInfo> for DirectoryView {
    fn from(directory: DirectoryInfo) -> Self {
        Self {
            id: directory.id.to_string(),
            parent: directory.parent.map(|parent| parent.to_string()),
            name: directory.name,
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewDirectory {
    /// 1 to 255 bytes, without `/<>:"\|?*` and control characters.
    name: String,
    /// The directory to make it in; at the top of the drive if left out.
    parent: Option<String>,
}

/// The directories of a drive, to share them (needs `accounts.manage`): no files, no vaults, nothing in the trash.
#[utoipa::path(get, path = "/v1/drives/{id}/directories", tag = "files", params(TenantHeader, PageParams),
    responses((status = 200, body = List<DirectoryView>), (status = 404, body = Problem)))]
pub(crate) async fn directories(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(drive): Path<String>,
) -> Answer<Json<List<DirectoryView>>> {
    let list = files_admin::directories(&state, &admin, id(&drive, "the drive")?, &page).await?;
    Ok(Json(List::of(list)))
}

/// One directory of a drive (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/drives/{id}/directories/{directory}", tag = "files", params(TenantHeader),
    responses((status = 200, body = DirectoryView), (status = 404, body = Problem)))]
pub(crate) async fn directory(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((drive, directory)): Path<(String, String)>,
) -> Answer<Json<DirectoryView>> {
    let (drive, directory) = (id(&drive, "the drive")?, id(&directory, "the directory")?);
    Ok(Json(files_admin::directory(&state, &admin, drive, directory).await?.into()))
}

/// Makes a directory in a drive, to share it (needs `accounts.manage`). The audit log says who made it.
#[utoipa::path(post, path = "/v1/drives/{id}/directories", tag = "files", params(TenantHeader),
    request_body = NewDirectory, responses((status = 201, body = DirectoryView), (status = 400, body = Problem),
        (status = 404, body = Problem), (status = 409, description = "the name is taken", body = Problem)))]
pub(crate) async fn add_directory(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path(drive): Path<String>,
    Json(body): Json<NewDirectory>,
) -> Answer<Response> {
    let drive = id(&drive, "the drive")?;
    let parent = body.parent.as_deref().map(|parent| id(parent, "the directory").at("parent")).transpose()?;
    let made = files_admin::add_directory(&state, &admin, drive, parent, &body.name).await?;
    Ok((StatusCode::CREATED, Json(DirectoryView::from(made))).into_response())
}

/// Who may use an account's files or a drive (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/accounts/{id}/files/access", tag = "files", params(TenantHeader, PageParams),
    responses((status = 200, body = List<FileGrantView>), (status = 404, body = Problem)))]
pub(crate) async fn access(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    PageQuery(page): PageQuery,
    Path(account): Path<String>,
) -> Response {
    let result = async { files_admin::access(&state, &admin, id(&account, "the account")?).await }.await;
    part::<FileGrantView, _>(&page, result, FileGrantView::key)
}

/// One share: the grant of an account or a group on an account's files or a drive (needs `accounts.manage`).
#[utoipa::path(get, path = "/v1/accounts/{id}/files/access/{kind}/{grantee}", tag = "files",
    params(TenantHeader, SharedNode), responses((status = 200, body = FileGrantView), (status = 404, body = Problem)))]
pub(crate) async fn one_access(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    Path((account, kind, grantee)): Path<(String, String, String)>,
    Query(query): Query<SharedNode>,
) -> Answer<Response> {
    let owner = id(&account, "the account")?;
    let grantee = principal(&kind, &grantee, ["kind", "grantee"])?;
    let node = node_id(query.node.as_deref())?;
    let load = files_admin::one_access(&state, &admin, owner, node, grantee);
    let thing = Versioned::file_access(owner, node, grantee);
    show::<FileGrantView, _, _>(&state, &admin, thing, StatusCode::OK, load).await
}

/// Grants an account or a group of the tenant rights on an account's files or a drive – a directory and what lies below
/// it, or the whole store – replacing an earlier grant there (needs `accounts.manage` and every permission the account
/// holds).
#[utoipa::path(put, path = "/v1/accounts/{id}/files/access", tag = "files", params(TenantHeader, IfMatchHeader),
    request_body = FileGrantChange,
    responses((status = 204), (status = 400, body = Problem), (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn set_access(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
    Json(body): Json<FileGrantChange>,
) -> Response {
    let result = async {
        let owner = id(&account, "the account")?;
        let grantee = grantee(&body.grantee_kind, &body.grantee_id)?;
        let node = node_id(body.node.as_deref())?;
        let state = known.on(&state, &admin, Versioned::file_access(owner, node, grantee));
        files_admin::set_access(&state, &admin, owner, node, grantee, &body.rights).await
    }
    .await;
    respond(result, no_content)
}

/// Removes a grant on an account's files or a drive (needs `accounts.manage`).
#[utoipa::path(delete, path = "/v1/accounts/{id}/files/access", tag = "files", params(TenantHeader, IfMatchHeader, FileGrantQuery),
    responses((status = 204), (status = 404, body = Problem), (status = 412, description = "changed since", body = Problem)))]
pub(crate) async fn remove_access(
    State(state): State<AppState>,
    AdminSession(admin): AdminSession,
    known: IfMatch,
    Path(account): Path<String>,
    Query(query): Query<FileGrantQuery>,
) -> Response {
    let result = async {
        let owner = id(&account, "the account")?;
        let grantee = grantee(&query.grantee_kind, &query.grantee_id)?;
        let node = node_id(query.node.as_deref())?;
        let state = known.on(&state, &admin, Versioned::file_access(owner, node, grantee));
        files_admin::remove_access(&state, &admin, owner, node, grantee).await
    }
    .await;
    respond(result, no_content)
}
