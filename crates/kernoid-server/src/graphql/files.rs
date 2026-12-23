// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files in GraphQL (KPR 0005, 13) – the same operations and checks as the REST routes in `crate::admin::files`,
//! both through `crate::files_admin`.

use async_graphql::{Context, MaybeUndefined, Object};
use kernoid_accounts::shared::DriveUpdate;

use super::{
    admin::{admin, grantee, uuid, uuid_at},
    error, paged,
};
use crate::{
    AppState,
    admin::{
        List,
        files::{DirectoryView, DriveView, FileGrantView, FilesOverviewView},
    },
    files_admin::{self, FilesAdminError},
};

/// A files administration error as a GraphQL error with a code.
fn files_error(failure: FilesAdminError) -> async_graphql::Error {
    crate::errors::Failure::from(failure).graphql()
}

/// The state – only where the installation has the service `files` (KPR 0008, 4).
fn state<'a>(context: &'a Context<'_>) -> async_graphql::Result<&'a AppState> {
    let state = context.data::<AppState>()?;
    if !state.services.files {
        return Err(crate::graphql::service_off("files"));
    }
    Ok(state)
}

fn node(value: Option<&str>) -> async_graphql::Result<Option<uuid::Uuid>> {
    value.map(|value| uuid_at(value, "the directory", "node")).transpose()
}

#[derive(Debug, Default)]
pub struct FilesQuery;

#[Object]
impl FilesQuery {
    /// An account's files: usage and quota (needs `accounts.manage`).
    async fn account_files(&self, context: &Context<'_>, account: String) -> async_graphql::Result<FilesOverviewView> {
        let (_, admin) = admin(context).await?;
        let overview = files_admin::overview(state(context)?, &admin, uuid(&account, "the account")?)
            .await
            .map_err(files_error)?;
        Ok(overview.into())
    }

    /// The tenant's default files quota (needs `directory.read`).
    async fn tenant_files_quota(&self, context: &Context<'_>) -> async_graphql::Result<Option<u64>> {
        let (_, admin) = admin(context).await?;
        files_admin::default_quota(state(context)?, &admin).await.map_err(files_error)
    }

    /// Days what is in the accounts' file trash stays; null keeps it (needs `directory.read`).
    async fn files_retention(&self, context: &Context<'_>) -> async_graphql::Result<Option<u32>> {
        let (_, admin) = admin(context).await?;
        files_admin::retention(state(context)?, &admin).await.map_err(files_error)
    }

    /// The tenant's drives (needs `directory.read`).
    async fn drives(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<DriveView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        Ok(List::of(files_admin::drives(state(context)?, &admin, &page).await.map_err(files_error)?))
    }

    /// One drive (needs `directory.read`).
    async fn drive(&self, context: &Context<'_>, id: String) -> async_graphql::Result<DriveView> {
        let (identity, admin) = admin(context).await?;
        state(context)?;
        Ok(identity.admin_drive(&admin, uuid(&id, "the drive")?).await.map_err(error)?.into())
    }

    /// Who may use an account's files or a drive (needs `accounts.manage`).
    async fn file_access(
        &self,
        context: &Context<'_>,
        account: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<FileGrantView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let grants =
            files_admin::access(state(context)?, &admin, uuid(&account, "the account")?).await.map_err(files_error)?;
        Ok(List::part(&page, grants, FileGrantView::key))
    }

    /// The directories of a drive, to share them (needs `accounts.manage`): no files, no vaults, nothing in the trash.
    async fn drive_directories(
        &self,
        context: &Context<'_>,
        drive: String,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<DirectoryView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = files_admin::directories(state(context)?, &admin, uuid(&drive, "the drive")?, &page).await;
        Ok(List::of(list.map_err(files_error)?))
    }

    /// One directory of a drive (needs `accounts.manage`).
    async fn drive_directory(
        &self,
        context: &Context<'_>,
        drive: String,
        id: String,
    ) -> async_graphql::Result<DirectoryView> {
        let (_, admin) = admin(context).await?;
        let (drive, id) = (uuid(&drive, "the drive")?, uuid(&id, "the directory")?);
        Ok(files_admin::directory(state(context)?, &admin, drive, id).await.map_err(files_error)?.into())
    }

    /// One share: a grant on a directory, or on the whole store when `node` is null (needs `accounts.manage`).
    async fn file_share(
        &self,
        context: &Context<'_>,
        account: String,
        grantee_kind: String,
        grantee_id: String,
        node: Option<String>,
    ) -> async_graphql::Result<FileGrantView> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        let node = self::node(node.as_deref())?;
        let grant = files_admin::one_access(state(context)?, &admin, owner, node, grantee).await;
        Ok(grant.map_err(files_error)?.into())
    }
}

#[derive(Debug, Default)]
pub struct FilesMutation;

#[Object]
impl FilesMutation {
    /// Sets an account's files quota; null for the tenant's default (needs `accounts.manage`).
    async fn set_files_quota(
        &self,
        context: &Context<'_>,
        account: String,
        bytes: Option<u64>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        files_admin::set_quota(state(context)?, &admin, uuid(&account, "the account")?, bytes)
            .await
            .map_err(files_error)?;
        Ok(true)
    }

    /// Creates a drive of the tenant (needs `accounts.manage`).
    async fn add_drive(&self, context: &Context<'_>, name: String) -> async_graphql::Result<DriveView> {
        let (identity, admin) = admin(context).await?;
        let id = files_admin::add_drive(state(context)?, &admin, &name).await.map_err(files_error)?;
        Ok(identity.admin_drive(&admin.reading(), id).await.map_err(error)?.into())
    }

    /// Changes a drive's name, state or quota – all of it or nothing; a null `quota` is the tenant's default (needs
    /// `accounts.manage`).
    async fn update_drive(
        &self,
        context: &Context<'_>,
        id: String,
        name: Option<String>,
        active: Option<bool>,
        quota: MaybeUndefined<u64>,
    ) -> async_graphql::Result<DriveView> {
        let (identity, admin) = admin(context).await?;
        state(context)?;
        let quota = match quota {
            MaybeUndefined::Undefined => None,
            MaybeUndefined::Null => Some(None),
            MaybeUndefined::Value(bytes) => Some(Some(bytes)),
        };
        let drive = uuid(&id, "the drive")?;
        let change = DriveUpdate { name, active, quota };
        files_admin::update_drive(identity, &admin, drive, &change).await.map_err(files_error)?;
        Ok(identity.admin_drive(&admin.reading(), drive).await.map_err(error)?.into())
    }

    /// Removes a drive for good, with every grant on it (needs `accounts.manage`). One that keeps files is refused
    /// unless `withContent` says that they go too.
    async fn remove_drive(
        &self,
        context: &Context<'_>,
        id: String,
        #[graphql(default)] with_content: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let drive = uuid(&id, "the drive")?;
        files_admin::remove_drive(state(context)?, identity, &admin, drive, with_content).await.map_err(files_error)?;
        Ok(true)
    }

    /// Makes a directory in a drive – in `parent`, or at the top –, to share it (needs `accounts.manage`).
    async fn add_drive_directory(
        &self,
        context: &Context<'_>,
        drive: String,
        name: String,
        parent: Option<String>,
    ) -> async_graphql::Result<DirectoryView> {
        let (_, admin) = admin(context).await?;
        let drive = uuid(&drive, "the drive")?;
        let parent = parent.map(|parent| uuid_at(&parent, "the directory", "parent")).transpose()?;
        let made = files_admin::add_directory(state(context)?, &admin, drive, parent, &name).await;
        Ok(made.map_err(files_error)?.into())
    }

    /// Grants rights on an account's files or a drive – a directory, or the whole store when `node` is null – replacing
    /// an earlier grant there (needs `accounts.manage` and every permission the account holds).
    async fn set_file_access(
        &self,
        context: &Context<'_>,
        account: String,
        grantee_kind: String,
        grantee_id: String,
        node: Option<String>,
        rights: String,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        files_admin::set_access(state(context)?, &admin, owner, self::node(node.as_deref())?, grantee, &rights)
            .await
            .map_err(files_error)?;
        Ok(true)
    }

    /// Removes a grant on an account's files or a drive (needs `accounts.manage`).
    async fn remove_file_access(
        &self,
        context: &Context<'_>,
        account: String,
        grantee_kind: String,
        grantee_id: String,
        node: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        let owner = uuid(&account, "the account")?;
        let grantee = grantee(&grantee_kind, &grantee_id)?;
        files_admin::remove_access(state(context)?, &admin, owner, self::node(node.as_deref())?, grantee)
            .await
            .map_err(files_error)?;
        Ok(true)
    }

    /// Sets how many days (1 to 3650) what is in the accounts' file trash stays; null keeps it (needs
    /// `tenant.manage`).
    async fn set_files_retention(&self, context: &Context<'_>, trash_days: Option<u32>) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        files_admin::set_retention(state(context)?, &admin, trash_days).await.map_err(files_error)?;
        Ok(true)
    }

    /// Sets the tenant's default files quota; null for no limit (needs `tenant.manage`).
    async fn set_tenant_files_quota(&self, context: &Context<'_>, bytes: Option<u64>) -> async_graphql::Result<bool> {
        let (_, admin) = admin(context).await?;
        files_admin::set_default_quota(state(context)?, &admin, bytes).await.map_err(files_error)?;
        Ok(true)
    }
}
