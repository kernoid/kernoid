// SPDX-License-Identifier: AGPL-3.0-or-later
//! Administration of files (KPR 0005, 13), for REST and GraphQL alike: the quota is an event and goes through
//! `kernoid_accounts::quota`, which checks its permissions; the usage is file data, read once the
//! administrator may manage the account.

use kernoid_accounts::{
    IdentityError,
    grants::Grant,
    page::{Page, Paged},
    role::{Admin, Principal},
    shared::{DriveInfo, DriveUpdate},
};
use kernoid_files::{DirectoryInfo, Files, FilesError};
use uuid::Uuid;

use crate::{
    AppState,
    errors::{Code, Failure},
};

#[derive(Debug, thiserror::Error)]
pub(crate) enum FilesAdminError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Files(#[from] FilesError),
    /// From making a directory, where a name or a parent may be at fault.
    #[error(transparent)]
    Directory(FilesError),
    #[error("this installation does not handle files")]
    NoFiles,
}

impl FilesAdminError {
    /// The error of a command that changed the file store in its transaction.
    fn of_command(error: IdentityError) -> Self {
        match error {
            IdentityError::Store(kernoid_store::events::Error::Refused(refusal)) => {
                match refusal.downcast::<FilesError>() {
                    Ok(error) => Self::Directory(*error),
                    Err(other) => IdentityError::Store(kernoid_store::events::Error::Refused(other)).into(),
                }
            }
            error => error.into(),
        }
    }
}

pub(crate) type Result<T> = std::result::Result<T, FilesAdminError>;

/// An account's files as its administrators see them.
#[derive(Debug, Clone)]
pub(crate) struct FilesOverview {
    pub used_bytes: u64,
    /// The account's own quota; `None` when the tenant's default holds.
    pub quota: Option<u64>,
    /// What holds: the account's own quota, or else the tenant's default.
    pub effective_quota: Option<u64>,
}

fn files(state: &AppState) -> Result<&Files> {
    state.jmap.as_ref().and_then(kernoid_jmap::Jmap::files).ok_or(FilesAdminError::NoFiles)
}

pub(crate) async fn overview(state: &AppState, admin: &Admin, account: Uuid) -> Result<FilesOverview> {
    let quota = state.identity.admin_files_quota(admin, account).await?;
    let (used_bytes, effective_quota) = files(state)?.usage(account).await?;
    Ok(FilesOverview { used_bytes, quota, effective_quota })
}

pub(crate) async fn set_quota(state: &AppState, admin: &Admin, account: Uuid, bytes: Option<u64>) -> Result<()> {
    Ok(state.identity.admin_set_files_quota(admin, account, bytes).await?)
}

pub(crate) async fn default_quota(state: &AppState, admin: &Admin) -> Result<Option<u64>> {
    Ok(state.identity.admin_default_files_quota(admin).await?)
}

pub(crate) async fn set_default_quota(state: &AppState, admin: &Admin, bytes: Option<u64>) -> Result<()> {
    Ok(state.identity.admin_set_default_files_quota(admin, bytes).await?)
}

pub(crate) async fn retention(state: &AppState, admin: &Admin) -> Result<Option<u32>> {
    Ok(state.identity.admin_files_retention(admin).await?)
}

pub(crate) async fn set_retention(state: &AppState, admin: &Admin, trash_days: Option<u32>) -> Result<()> {
    Ok(state.identity.admin_set_files_retention(admin, trash_days).await?)
}

pub(crate) async fn drives(state: &AppState, admin: &Admin, page: &Page) -> Result<Paged<DriveInfo>> {
    Ok(state.identity.admin_drives(admin, page).await?)
}

pub(crate) async fn add_drive(state: &AppState, admin: &Admin, name: &str) -> Result<Uuid> {
    Ok(state.identity.admin_add_drive(admin, name).await?)
}

/// Changes a drive; `identity` may stand under a condition.
pub(crate) async fn update_drive(
    identity: &kernoid_accounts::Identity,
    admin: &Admin,
    drive: Uuid,
    change: &DriveUpdate,
) -> Result<()> {
    Ok(identity.admin_update_drive(admin, drive, change).await?)
}

/// Removes a drive, with `with_content` also one that is not empty. What it kept goes the way of all removed content:
/// first the nodes – here, or by the worker if this does not finish – then the blobs nothing else refers to.
pub(crate) async fn remove_drive(
    state: &AppState,
    identity: &kernoid_accounts::Identity,
    admin: &Admin,
    drive: Uuid,
    with_content: bool,
) -> Result<()> {
    identity.admin_remove_drive(admin, drive, with_content).await?;
    if let Ok(files) = files(state)
        && let Err(error) = files.clear_removed(1).await
    {
        tracing::warn!(%error, "the content of a removed drive is left to the worker");
    }
    Ok(())
}

pub(crate) async fn access(state: &AppState, admin: &Admin, owner: Uuid) -> Result<Vec<Grant>> {
    Ok(state.identity.admin_file_access(admin, owner).await?)
}

pub(crate) async fn one_access(
    state: &AppState,
    admin: &Admin,
    owner: Uuid,
    node: Option<Uuid>,
    grantee: Principal,
) -> Result<Grant> {
    Ok(state.identity.admin_one_file_access(admin, owner, node, grantee).await?)
}

/// Grants access to an account's files and records it as a change of what it covers (KPR 0005, 11.2).
pub(crate) async fn set_access(
    state: &AppState,
    admin: &Admin,
    owner: Uuid,
    node: Option<Uuid>,
    grantee: Principal,
    rights: &str,
) -> Result<()> {
    let tell = files(state)?.touching(owner, node);
    state.identity.admin_set_file_access(admin, owner, node, grantee, rights, tell).await?;
    Ok(())
}

pub(crate) async fn remove_access(
    state: &AppState,
    admin: &Admin,
    owner: Uuid,
    node: Option<Uuid>,
    grantee: Principal,
) -> Result<()> {
    let tell = files(state)?.touching(owner, node);
    state.identity.admin_remove_file_access(admin, owner, node, grantee, tell).await?;
    Ok(())
}

/// The directories of a drive, to share them: names and places, no files, nothing of vaults (KPR 0005, 12).
pub(crate) async fn directories(
    state: &AppState,
    admin: &Admin,
    drive: Uuid,
    page: &Page,
) -> Result<Paged<DirectoryInfo>> {
    state.identity.admin_managed_drive(admin, drive).await?;
    let list = files(state)?.directories(drive, page.after_id()?, page.rows()).await?;
    Ok(page.of(list, |directory| directory.id.to_string()))
}

pub(crate) async fn directory(state: &AppState, admin: &Admin, drive: Uuid, id: Uuid) -> Result<DirectoryInfo> {
    state.identity.admin_managed_drive(admin, drive).await?;
    Ok(files(state)?.directory(drive, id).await?)
}

pub(crate) async fn add_directory(
    state: &AppState,
    admin: &Admin,
    drive: Uuid,
    parent: Option<Uuid>,
    name: &str,
) -> Result<DirectoryInfo> {
    let (files, id) = (files(state)?, Uuid::now_v7());
    let made = state.identity.admin_add_directory(admin, drive, id, files.making(drive, id, parent, name)).await;
    made.map_err(FilesAdminError::of_command)?;
    Ok(DirectoryInfo { id, parent, name: name.to_owned() })
}

/// The problem details of an error, never with internal details.
pub(crate) fn problem(error: FilesAdminError) -> axum::response::Response {
    axum::response::IntoResponse::into_response(Failure::from(error))
}

impl From<FilesAdminError> for Failure {
    fn from(error: FilesAdminError) -> Self {
        match error {
            FilesAdminError::Identity(error) => error.into(),
            FilesAdminError::NoFiles => Self::service_off("files"),
            FilesAdminError::Files(FilesError::NotFound(what)) => {
                Self::new(Code::NotFound, format!("{what} does not exist"))
            }
            FilesAdminError::Directory(error) => match error {
                FilesError::NotFound("the parent") => {
                    Self::new(Code::NotFound, "the directory does not exist").at("parent")
                }
                FilesError::AlreadyExists(_) => {
                    Self::new(Code::Conflict, "the drive has something of this name there already").at("name")
                }
                FilesError::Invalid(detail) | FilesError::Forbidden(detail) => {
                    Self::new(Code::BadRequest, detail).at("name")
                }
                error => FilesAdminError::Files(error).into(),
            },
            FilesAdminError::Files(error @ (FilesError::Held | FilesError::TooMany(_))) => {
                Self::new(Code::BadRequest, error.to_string())
            }
            FilesAdminError::Files(error) => Self::internal("file store", &error),
        }
    }
}
