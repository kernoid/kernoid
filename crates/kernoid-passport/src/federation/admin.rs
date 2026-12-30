// SPDX-License-Identifier: AGPL-3.0-or-later
//! What administrators do with providers and with the instance's SAML keys, as far as their permissions go (KPR 0001,
//! 7.4).

use kernoid_accounts::{
    IdentityError,
    role::{Admin, Permission},
};
use uuid::Uuid;

#[cfg(feature = "saml")]
use super::saml_keys::SamlKeyInfo;
use super::{
    IdpInfo, IdpOwner,
    settings::{IdpSettings, IdpUpdate},
};
use crate::{Oidc, Result};

impl Oidc {
    // Administration

    /// A provider the administrator may see: one of the tenant, or one of its instance.
    async fn visible_idp(&self, admin: &Admin, idp: Uuid) -> Result<IdpInfo> {
        match self.identity_provider(idp).await {
            Ok(info) if info.tenant == Some(admin.tenant()) => Ok(info),
            Ok(info) if info.tenant.is_none() && info.instance == admin.instance() => Ok(info),
            Ok(_) => Err(IdentityError::NotFound("the identity provider").into()),
            Err(error) => Err(error),
        }
    }

    /// The owner of a provider the administrator may change: the tenant's own needs `identity_providers.manage`, the
    /// instance's `instance.manage`.
    ///
    /// Who controls a provider can log in as the accounts linked to it. So changing one – its settings, its secret,
    /// switching it on – needs, like setting a password, every permission those accounts hold; the `Oidc` returned
    /// checks both when a command takes effect.
    async fn managed_idp(&self, admin: &Admin, idp: Uuid) -> Result<(Self, IdpOwner)> {
        // Who may change none learns nothing about which there are.
        if admin.require(Permission::InstanceManage).is_err() {
            admin.require(Permission::IdentityProvidersManage)?;
        }
        let info = self.visible_idp(admin, idp).await?;
        let owner = info.owner();
        let permission = match owner {
            IdpOwner::Tenant(_) => Permission::IdentityProvidersManage,
            IdpOwner::Instance(_) => Permission::InstanceManage,
        };
        admin.require(permission)?;
        Ok((self.with_identity(self.identity.acting(admin, permission).over_linked(idp)), owner))
    }

    pub async fn admin_identity_providers(&self, admin: &Admin) -> Result<Vec<IdpInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.identity_providers(admin.tenant()).await
    }

    pub async fn admin_identity_provider(&self, admin: &Admin, idp: Uuid) -> Result<IdpInfo> {
        admin.require(Permission::DirectoryRead)?;
        self.visible_idp(admin, idp).await
    }

    /// Connects a provider to the administered tenant – or, with `instance_wide` (needs `instance.manage`), to the
    /// whole instance.
    pub async fn admin_add_identity_provider(
        &self,
        admin: &Admin,
        settings: &IdpSettings,
        client_secret: Option<&str>,
        instance_wide: bool,
    ) -> Result<Uuid> {
        let (owner, permission) = if instance_wide {
            (IdpOwner::Instance(admin.instance()), Permission::InstanceManage)
        } else {
            (IdpOwner::Tenant(admin.tenant()), Permission::IdentityProvidersManage)
        };
        admin.require(permission)?;
        self.acting(admin, permission).add_identity_provider(owner, settings, client_secret, &admin.creator()).await
    }

    pub async fn admin_update_identity_provider(
        &self,
        admin: &Admin,
        idp: Uuid,
        settings: &IdpSettings,
        active: Option<bool>,
    ) -> Result<()> {
        let (oidc, owner) = self.managed_idp(admin, idp).await?;
        oidc.change_identity_provider(owner, idp, settings, active, &admin.creator()).await
    }

    /// Changes what `change` names; the rest stays, also what someone else changes at the same time.
    pub async fn admin_change_identity_provider(&self, admin: &Admin, idp: Uuid, change: &IdpUpdate) -> Result<()> {
        let (oidc, owner) = self.managed_idp(admin, idp).await?;
        oidc.change_identity_provider_in_part(owner, idp, change, &admin.creator()).await
    }

    pub async fn admin_set_identity_provider_secret(
        &self,
        admin: &Admin,
        idp: Uuid,
        secret: Option<&str>,
    ) -> Result<()> {
        let (oidc, owner) = self.managed_idp(admin, idp).await?;
        oidc.set_identity_provider_secret(owner, idp, secret, &admin.creator()).await
    }

    pub async fn admin_remove_identity_provider(&self, admin: &Admin, idp: Uuid) -> Result<()> {
        let (oidc, owner) = self.managed_idp(admin, idp).await?;
        oidc.remove_identity_provider(owner, idp, &admin.creator()).await
    }

    pub async fn admin_check_identity_provider(&self, admin: &Admin, idp: Uuid) -> Result<()> {
        let (oidc, owner) = self.managed_idp(admin, idp).await?;
        oidc.check_identity_provider(owner, idp).await
    }

    /// The instance an administrator administers.
    #[cfg(feature = "saml")]
    pub(crate) async fn admin_instance(&self, admin: &Admin) -> Result<kernoid_accounts::InstanceInfo> {
        let instances = self.identity.instances().await?;
        instances
            .into_iter()
            .find(|instance| instance.id == admin.instance())
            .ok_or_else(|| IdentityError::NotFound("the instance").into())
    }

    #[cfg(feature = "saml")]
    pub async fn admin_saml_keys(&self, admin: &Admin) -> Result<Vec<SamlKeyInfo>> {
        admin.require(Permission::InstanceRead)?;
        self.saml_keys(admin.instance()).await
    }

    #[cfg(feature = "saml")]
    pub async fn admin_add_saml_key(&self, admin: &Admin) -> Result<Uuid> {
        admin.require(Permission::InstanceManage)?;
        self.add_saml_key(&self.admin_instance(admin).await?).await
    }

    #[cfg(feature = "saml")]
    pub async fn admin_activate_saml_key(&self, admin: &Admin, key: Uuid) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.activate_saml_key(admin.instance(), key).await
    }
}
