// SPDX-License-Identifier: AGPL-3.0-or-later
//! How much accounts may store and how long what they threw away stays: quotas of mail (KPR 0002, 12), files (KPR 0005,
//! 13) and the relay (KPR 0012, 14), and the retention of trash and junk (KPR 0002, 13.2; KPR 0005, 4) – decisions of
//! administrators, so events here; the data itself is in the crates of each service.

use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    role::{Admin, Permission},
    tenant::TenantEvent,
};

impl Identity {
    /// Sets the mail quota of every account of `tenant` without its own; `None` for no limit.
    pub async fn set_default_mail_quota(&self, tenant: Uuid, bytes: Option<u64>, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            if state.default_mail_quota == bytes {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::DefaultMailQuotaSet { bytes }])
        })
        .await
    }

    /// The tenant's default quota.
    pub async fn default_mail_quota(&self, tenant: Uuid) -> Result<Option<u64>> {
        let bytes = sqlx::query_scalar!("SELECT default_mail_quota FROM tenants WHERE id = $1", tenant)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the tenant"))?;
        Ok(bytes.map(|bytes| bytes as u64))
    }

    /// An account's own quota; `None` when the tenant's default holds.
    pub async fn mail_quota(&self, account: Uuid) -> Result<Option<u64>> {
        let bytes = sqlx::query_scalar!("SELECT mail_quota FROM accounts WHERE id = $1", account)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the account"))?;
        Ok(bytes.map(|bytes| bytes as u64))
    }

    /// Sets how many days emails stay in the Trash and the Junk of the tenant's accounts (KPR 0002, 13.2); `None`
    /// keeps them. At most ten years.
    pub async fn set_mail_retention(
        &self,
        tenant: Uuid,
        trash_days: Option<u32>,
        junk_days: Option<u32>,
        creator: &str,
    ) -> Result<()> {
        self.change_mail_retention(tenant, Some(trash_days), Some(junk_days), creator).await
    }

    /// The same for one of the two: `None` leaves it as it is when the change takes effect.
    pub async fn change_mail_retention(
        &self,
        tenant: Uuid,
        trash_days: Option<Option<u32>>,
        junk_days: Option<Option<u32>>,
        creator: &str,
    ) -> Result<()> {
        for (days, member) in [(trash_days, "trash_days"), (junk_days, "junk_days")] {
            if days.flatten().is_some_and(|days| days == 0 || days > 3650) {
                return Err(IdentityError::Refused("retention is 1 to 3650 days".into()).at(member));
            }
        }
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            let (trash, junk) = state.mail_retention;
            let (trash_days, junk_days) = (trash_days.unwrap_or(trash), junk_days.unwrap_or(junk));
            if state.mail_retention == (trash_days, junk_days) {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::MailRetentionSet { trash_days, junk_days }])
        })
        .await
    }

    /// Days in Trash and in Junk.
    pub async fn mail_retention(&self, tenant: Uuid) -> Result<(Option<u32>, Option<u32>)> {
        let row = sqlx::query!("SELECT trash_retention_days, junk_retention_days FROM tenants WHERE id = $1", tenant)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the tenant"))?;
        Ok((row.trash_retention_days.map(|days| days as u32), row.junk_retention_days.map(|days| days as u32)))
    }

    /// Sets the files quota of every account of `tenant` without its own; `None` for no limit.
    pub async fn set_default_files_quota(&self, tenant: Uuid, bytes: Option<u64>, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            if state.default_files_quota == bytes {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::DefaultFilesQuotaSet { bytes }])
        })
        .await
    }

    /// The tenant's default files quota.
    pub async fn default_files_quota(&self, tenant: Uuid) -> Result<Option<u64>> {
        let bytes = sqlx::query_scalar!("SELECT default_files_quota FROM tenants WHERE id = $1", tenant)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the tenant"))?;
        Ok(bytes.map(|bytes| bytes as u64))
    }

    /// An account's own files quota; `None` when the tenant's default holds.
    pub async fn files_quota(&self, account: Uuid) -> Result<Option<u64>> {
        let bytes = sqlx::query_scalar!("SELECT files_quota FROM accounts WHERE id = $1", account)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the account"))?;
        Ok(bytes.map(|bytes| bytes as u64))
    }

    /// Sets how many days what is in the file trash of the tenant's accounts stays (KPR 0005, 4); `None` keeps it.
    /// At most ten years.
    pub async fn set_files_retention(&self, tenant: Uuid, trash_days: Option<u32>, creator: &str) -> Result<()> {
        if trash_days.is_some_and(|days| days == 0 || days > 3650) {
            return Err(IdentityError::Refused("retention is 1 to 3650 days".into()).at("trash_days"));
        }
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            if state.files_retention == trash_days {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::FilesRetentionSet { trash_days }])
        })
        .await
    }

    /// Days in the file trash.
    pub async fn files_retention(&self, tenant: Uuid) -> Result<Option<u32>> {
        let days = sqlx::query_scalar!("SELECT files_trash_retention_days FROM tenants WHERE id = $1", tenant)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the tenant"))?;
        Ok(days.map(|days| days as u32))
    }

    /// Sets what the tenant's spaces on the relay may take together (KPR 0012, 14); `None` for no limit.
    pub async fn set_relay_quota(&self, tenant: Uuid, bytes: Option<u64>, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            if state.relay_quota == bytes {
                return Ok(Vec::new());
            }
            Ok(vec![TenantEvent::RelayQuotaSet { bytes }])
        })
        .await
    }

    /// The tenant's relay quota.
    pub async fn relay_quota(&self, tenant: Uuid) -> Result<Option<u64>> {
        let bytes = sqlx::query_scalar!("SELECT relay_quota FROM tenants WHERE id = $1", tenant)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the tenant"))?;
        Ok(bytes.map(|bytes| bytes as u64))
    }

    // Administration

    pub async fn admin_set_mail_quota(&self, admin: &Admin, account: Uuid, bytes: Option<u64>) -> Result<()> {
        self.managed_account(admin, account).await?;
        self.acting(admin, Permission::AccountsManage).set_mail_quota(account, bytes, &admin.creator()).await
    }

    pub async fn admin_default_mail_quota(&self, admin: &Admin) -> Result<Option<u64>> {
        admin.require(Permission::DirectoryRead)?;
        self.default_mail_quota(admin.tenant()).await
    }

    pub async fn admin_set_default_mail_quota(&self, admin: &Admin, bytes: Option<u64>) -> Result<()> {
        admin.require(Permission::TenantManage)?;
        self.acting(admin, Permission::TenantManage)
            .set_default_mail_quota(admin.tenant(), bytes, &admin.creator())
            .await
    }

    pub async fn admin_mail_retention(&self, admin: &Admin) -> Result<(Option<u32>, Option<u32>)> {
        admin.require(Permission::DirectoryRead)?;
        self.mail_retention(admin.tenant()).await
    }

    pub async fn admin_set_mail_retention(
        &self,
        admin: &Admin,
        trash_days: Option<u32>,
        junk_days: Option<u32>,
    ) -> Result<()> {
        admin.require(Permission::TenantManage)?;
        self.acting(admin, Permission::TenantManage)
            .set_mail_retention(admin.tenant(), trash_days, junk_days, &admin.creator())
            .await
    }

    /// An account's own files quota, for an administrator who manages it.
    pub async fn admin_files_quota(&self, admin: &Admin, account: Uuid) -> Result<Option<u64>> {
        self.managed_account(admin, account).await?;
        self.files_quota(account).await
    }

    pub async fn admin_set_files_quota(&self, admin: &Admin, account: Uuid, bytes: Option<u64>) -> Result<()> {
        self.managed_account(admin, account).await?;
        self.acting(admin, Permission::AccountsManage).set_files_quota(account, bytes, &admin.creator()).await
    }

    pub async fn admin_default_files_quota(&self, admin: &Admin) -> Result<Option<u64>> {
        admin.require(Permission::DirectoryRead)?;
        self.default_files_quota(admin.tenant()).await
    }

    pub async fn admin_set_default_files_quota(&self, admin: &Admin, bytes: Option<u64>) -> Result<()> {
        admin.require(Permission::TenantManage)?;
        self.acting(admin, Permission::TenantManage)
            .set_default_files_quota(admin.tenant(), bytes, &admin.creator())
            .await
    }

    pub async fn admin_files_retention(&self, admin: &Admin) -> Result<Option<u32>> {
        admin.require(Permission::DirectoryRead)?;
        self.files_retention(admin.tenant()).await
    }

    pub async fn admin_set_files_retention(&self, admin: &Admin, trash_days: Option<u32>) -> Result<()> {
        admin.require(Permission::TenantManage)?;
        self.acting(admin, Permission::TenantManage)
            .set_files_retention(admin.tenant(), trash_days, &admin.creator())
            .await
    }

    pub async fn admin_relay_quota(&self, admin: &Admin) -> Result<Option<u64>> {
        admin.require(Permission::DirectoryRead)?;
        self.relay_quota(admin.tenant()).await
    }

    pub async fn admin_set_relay_quota(&self, admin: &Admin, bytes: Option<u64>) -> Result<()> {
        admin.require(Permission::TenantManage)?;
        self.acting(admin, Permission::TenantManage).set_relay_quota(admin.tenant(), bytes, &admin.creator()).await
    }
}
