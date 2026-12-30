// SPDX-License-Identifier: AGPL-3.0-or-later
//! What administrators do with connected services: with `provisioning.manage`, in the tenant they administer.

use kernoid_accounts::{
    IdentityError,
    page::{Page, Paged},
    role::{Admin, Permission, Principal},
};
use uuid::Uuid;

use super::{
    Provisioning,
    preview::Preview,
    settings::{Assignment, TargetInfo, TargetObject, TargetSettings, TargetUpdate},
};
use crate::{Oidc, Result};

const PERMISSION: Permission = Permission::ProvisioningManage;

impl Oidc {
    pub async fn admin_scim_targets(&self, admin: &Admin) -> Result<Vec<TargetInfo>> {
        admin.require(PERMISSION)?;
        self.scim_targets(admin.tenant()).await
    }

    /// One service of the administered tenant. Who may see none learns nothing about which there are.
    pub async fn admin_scim_target(&self, admin: &Admin, target: Uuid) -> Result<TargetInfo> {
        admin.require(PERMISSION)?;
        self.scim_target_of(admin.tenant(), target).await
    }

    pub async fn admin_add_scim_target(&self, admin: &Admin, settings: &TargetSettings, secret: &str) -> Result<Uuid> {
        admin.require(PERMISSION)?;
        self.acting(admin, PERMISSION).add_scim_target(admin.tenant(), settings, secret, &admin.creator()).await
    }

    pub async fn admin_change_scim_target(&self, admin: &Admin, target: Uuid, change: &TargetUpdate) -> Result<()> {
        admin.require(PERMISSION)?;
        self.acting(admin, PERMISSION).change_scim_target(admin.tenant(), target, change, &admin.creator()).await
    }

    pub async fn admin_switch_scim_target(&self, admin: &Admin, target: Uuid, on: bool) -> Result<()> {
        admin.require(PERMISSION)?;
        self.acting(admin, PERMISSION).switch_scim_target(admin.tenant(), target, on, &admin.creator()).await
    }

    pub async fn admin_remove_scim_target(&self, admin: &Admin, target: Uuid) -> Result<()> {
        admin.require(PERMISSION)?;
        self.acting(admin, PERMISSION).remove_scim_target(admin.tenant(), target, &admin.creator()).await
    }

    pub async fn admin_scim_assignments(&self, admin: &Admin, target: Uuid) -> Result<Vec<Assignment>> {
        self.admin_scim_target(admin, target).await?;
        self.scim_target_assignments(target).await
    }

    pub async fn admin_assign_scim_target(
        &self,
        admin: &Admin,
        target: Uuid,
        principal: Principal,
        as_group: bool,
    ) -> Result<()> {
        admin.require(PERMISSION)?;
        let oidc = self.acting(admin, PERMISSION);
        oidc.assign_scim_target(admin.tenant(), target, principal, as_group, &admin.creator()).await
    }

    pub async fn admin_unassign_scim_target(&self, admin: &Admin, target: Uuid, principal: Principal) -> Result<()> {
        admin.require(PERMISSION)?;
        self.acting(admin, PERMISSION).unassign_scim_target(admin.tenant(), target, principal, &admin.creator()).await
    }

    pub async fn admin_confirm_scim_removals(&self, admin: &Admin, target: Uuid, accounts: u32) -> Result<()> {
        admin.require(PERMISSION)?;
        self.acting(admin, PERMISSION).confirm_scim_removals(admin.tenant(), target, accounts, &admin.creator()).await
    }

    pub async fn admin_scim_objects(
        &self,
        admin: &Admin,
        target: Uuid,
        state: Option<&str>,
        page: &Page,
    ) -> Result<Paged<TargetObject>> {
        self.admin_scim_target(admin, target).await?;
        self.scim_target_objects(target, state, page).await
    }

    /// Has the worker find out what switching a service on would do.
    pub async fn admin_ask_scim_preview(&self, admin: &Admin, target: Uuid) -> Result<()> {
        self.admin_scim_target(admin, target).await?;
        Provisioning::new(self.clone()).ask_preview(target).await
    }

    pub async fn admin_scim_preview(&self, admin: &Admin, target: Uuid) -> Result<Preview> {
        self.admin_scim_target(admin, target).await?;
        let preview = self.scim_target_preview(target).await?;
        preview.ok_or_else(|| IdentityError::NotFound("a preview").into())
    }

    /// Has the worker compare a service with what should be there now, not at the next daily look.
    pub async fn admin_reconcile_scim_target(&self, admin: &Admin, target: Uuid) -> Result<()> {
        self.admin_scim_target(admin, target).await?;
        if Provisioning::new(self.clone()).ask_reconciliation(target).await? {
            return Ok(());
        }
        Err(IdentityError::Refused("the service is not switched on".into()).into())
    }
}
