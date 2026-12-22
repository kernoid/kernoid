// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts nobody logs in as, used through grants ([`grants`](crate::grants)): shared mailboxes (KPR 0002, 12.1) and
//! drives, the file stores of a tenant (KPR 0005, 12).

use kernoid_store::events::{InlineFuture, inline};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Address, AtMember, Identity, IdentityError, Result,
    account::{Account, AccountEvent, AccountUpdate, on_verified_domain},
    page::{Page, Paged},
    role::{Admin, Permission},
    valid_name,
};

/// A drive of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveInfo {
    pub id: Uuid,
    pub name: String,
    pub active: bool,
    /// Its own quota in bytes; `None` when the tenant's default holds.
    pub quota: Option<u64>,
}

/// What [`Identity::admin_update_drive`] changes; what is `None` stays.
#[derive(Debug, Clone, Default)]
pub struct DriveUpdate {
    pub name: Option<String>,
    pub active: Option<bool>,
    /// `Some(None)`: the tenant's default.
    pub quota: Option<Option<u64>>,
}

impl Identity {
    /// Creates a shared mailbox of `tenant` with `address`; returns its id.
    pub async fn add_shared_mailbox(
        &self,
        tenant: Uuid,
        address: &Address,
        display_name: &str,
        creator: &str,
    ) -> Result<Uuid> {
        let display_name = valid_name(display_name).at("display_name")?;
        let instance = self.tenant_instance(tenant).await?;
        let tenant_state = self.tenant(instance, tenant).await?.state;
        if !tenant_state.active {
            return Err(IdentityError::Refused("the tenant is deactivated".into()));
        }
        on_verified_domain(&tenant_state, address).at("address")?;
        let id = Uuid::now_v7();
        self.account_command(instance, tenant, id, creator, Some(address), |account| {
            if account.exists {
                return Err(IdentityError::Exists("the account"));
            }
            Ok(vec![AccountEvent::SharedAdded { address: address.clone(), display_name: display_name.clone() }])
        })
        .await?;
        Ok(id)
    }

    /// Creates a drive of `tenant` (KPR 0005, 12): a file store nobody logs in as, used through grants.
    pub async fn add_drive(&self, tenant: Uuid, name: &str, creator: &str) -> Result<Uuid> {
        let name = valid_name(name).at("name")?;
        let instance = self.tenant_instance(tenant).await?;
        let id = Uuid::now_v7();
        self.account_command(instance, tenant, id, creator, None, |account| {
            if account.exists {
                return Err(IdentityError::Exists("the account"));
            }
            Ok(vec![AccountEvent::DriveAdded { display_name: name.clone() }])
        })
        .await?;
        Ok(id)
    }

    /// The tenant's drives by name.
    pub async fn drives(&self, tenant: Uuid) -> Result<Vec<DriveInfo>> {
        let mut list = self.drives_page(tenant, &Page::all()).await?.items;
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// A page of them, in the order of their creation.
    pub async fn drives_page(&self, tenant: Uuid, page: &Page) -> Result<Paged<DriveInfo>> {
        let list = self.drives_where(tenant, None, page.after_id()?, page.rows()).await?;
        Ok(page.of(list, |item| item.id.to_string()))
    }

    pub async fn drive(&self, tenant: Uuid, drive: Uuid) -> Result<DriveInfo> {
        self.drives_where(tenant, Some(drive), None, 1).await?.pop().ok_or(IdentityError::NotFound("the drive"))
    }

    async fn drives_where(
        &self,
        tenant: Uuid,
        id: Option<Uuid>,
        after: Option<Uuid>,
        rows: i64,
    ) -> Result<Vec<DriveInfo>> {
        let rows = sqlx::query!(
            "SELECT id, display_name, active, files_quota FROM accounts
             WHERE tenant_id = $1 AND kind = 'drive' AND removed_at IS NULL
               AND ($2::uuid IS NULL OR id = $2) AND ($3::uuid IS NULL OR id > $3)
             ORDER BY id LIMIT $4",
            tenant,
            id,
            after,
            rows,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| DriveInfo {
                id: row.id,
                name: row.display_name,
                active: row.active,
                quota: row.files_quota.map(|bytes| bytes as u64),
            })
            .collect())
    }

    /// Removes a drive with the grants on it. Unless `with_content`, only an empty one – decided while nobody can write
    /// to it; what it held is removed by `kernoid_files` afterwards (`Files::clear_removed`).
    pub async fn remove_drive(&self, tenant: Uuid, drive: Uuid, with_content: bool, creator: &str) -> Result<()> {
        self.drive(tenant, drive).await?;
        let instance = self.tenant_instance(tenant).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.drive = Some((drive, !with_content));
        });
        identity
            .account_command(instance, tenant, drive, creator, None, |state| {
                Ok(if state.exists && !state.removed { vec![AccountEvent::Removed] } else { Vec::new() })
            })
            .await
    }

    /// Records that a directory is made in a drive, and has `make` make it in the same transaction: neither is there
    /// without the other.
    pub async fn add_directory(
        &self,
        tenant: Uuid,
        drive: Uuid,
        node: Uuid,
        creator: &str,
        make: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        self.drive(tenant, drive).await?;
        let instance = self.tenant_instance(tenant).await?;
        // Under the lock removing a drive takes as well.
        let identity = self.under(|c| c.instance = Some(instance));
        let decide = |state: &Account| {
            if !state.exists || state.removed {
                return Err(IdentityError::NotFound("the drive"));
            }
            Ok(vec![AccountEvent::DirectoryAdded { node }])
        };
        let store = inline(move |connection, _| {
            let make = make.clone();
            Box::pin(async move { make(connection).await }) as InlineFuture<'_>
        });
        identity.events.execute_with(instance, tenant, &drive.to_string(), creator, decide, store).await?;
        Ok(())
    }

    // Administration

    /// The drive, for an administrator who may share it.
    pub async fn admin_managed_drive(&self, admin: &Admin, drive: Uuid) -> Result<DriveInfo> {
        admin.require(Permission::AccountsManage)?;
        self.drive(admin.tenant(), drive).await
    }

    pub async fn admin_add_directory(
        &self,
        admin: &Admin,
        drive: Uuid,
        node: Uuid,
        make: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        self.admin_managed_drive(admin, drive).await?;
        let identity = self.acting(admin, Permission::AccountsManage);
        identity.add_directory(admin.tenant(), drive, node, &admin.creator(), make).await
    }

    pub async fn admin_add_shared_mailbox(&self, admin: &Admin, address: &Address, display_name: &str) -> Result<Uuid> {
        admin.require(Permission::AccountsManage)?;
        self.acting(admin, Permission::AccountsManage)
            .add_shared_mailbox(admin.tenant(), address, display_name, &admin.creator())
            .await
    }

    pub async fn admin_drives(&self, admin: &Admin, page: &Page) -> Result<Paged<DriveInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.drives_page(admin.tenant(), page).await
    }

    pub async fn admin_drive(&self, admin: &Admin, drive: Uuid) -> Result<DriveInfo> {
        admin.require(Permission::DirectoryRead)?;
        self.drive(admin.tenant(), drive).await
    }

    pub async fn admin_add_drive(&self, admin: &Admin, name: &str) -> Result<Uuid> {
        admin.require(Permission::AccountsManage)?;
        self.acting(admin, Permission::AccountsManage).add_drive(admin.tenant(), name, &admin.creator()).await
    }

    pub async fn admin_update_drive(&self, admin: &Admin, drive: Uuid, change: &DriveUpdate) -> Result<()> {
        admin.require(Permission::AccountsManage)?;
        self.drive(admin.tenant(), drive).await?;
        let change = AccountUpdate {
            display_name: change.name.clone(),
            active: change.active,
            files_quota: change.quota,
            ..AccountUpdate::default()
        };
        self.acting(admin, Permission::AccountsManage).update_account(drive, &change, &admin.creator()).await.map_err(
            |error| match error {
                IdentityError::At { member, error } if member == "display_name" => error.at("name"),
                error => error,
            },
        )
    }

    pub async fn admin_remove_drive(&self, admin: &Admin, drive: Uuid, with_content: bool) -> Result<()> {
        admin.require(Permission::AccountsManage)?;
        self.acting(admin, Permission::AccountsManage)
            .remove_drive(admin.tenant(), drive, with_content, &admin.creator())
            .await
    }
}
