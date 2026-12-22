// SPDX-License-Identifier: AGPL-3.0-or-later
//! Administration of applications (by tenant administrators) and signing keys (by instance administrators), with
//! the same permission checks for REST and GraphQL – see `kernoid_accounts::admin`.

use kernoid_accounts::page::{Page, Paged};
use kernoid_accounts::{
    IdentityError,
    consent::ConsentInfo,
    role::{Admin, Permission},
};
use uuid::Uuid;

use crate::{
    Oidc, OidcError, Result,
    application::{ApplicationInfo, ApplicationUpdate, ClientSecret, NewApplication},
    keys::KeyInfo,
};

impl Oidc {
    /// An application of the administered tenant; one of another tenant is unknown.
    pub async fn admin_application(&self, admin: &Admin, application: Uuid) -> Result<ApplicationInfo> {
        admin.require(Permission::DirectoryRead)?;
        match self.application(application).await {
            Ok(info) if info.tenant == Some(admin.tenant()) => Ok(info),
            Ok(_) | Err(OidcError::InvalidClient) => Err(IdentityError::NotFound("the application").into()),
            Err(error) => Err(error),
        }
    }

    pub async fn admin_applications(&self, admin: &Admin, page: &Page) -> Result<Paged<ApplicationInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.applications_page(admin.tenant(), page).await
    }

    async fn managed_application(&self, admin: &Admin, application: Uuid) -> Result<ApplicationInfo> {
        admin.require(Permission::ApplicationsManage)?;
        self.admin_application(admin, application).await
    }

    /// Registers an application in a project of the tenant; returns its id and, for a confidential one without a chosen
    /// secret, the generated one.
    pub async fn admin_add_application(&self, admin: &Admin, new: &NewApplication) -> Result<(Uuid, Option<String>)> {
        admin.require(Permission::ApplicationsManage)?;
        self.acting(admin, Permission::ApplicationsManage)
            .register_application(admin.tenant(), new, &admin.creator())
            .await
    }

    /// Changes several things of an application at once. Requiring a second factor can only make logins stricter: the
    /// tenant's own requirement still holds.
    pub async fn admin_update_application(
        &self,
        admin: &Admin,
        application: Uuid,
        change: &ApplicationUpdate,
    ) -> Result<()> {
        self.managed_application(admin, application).await?;
        self.acting(admin, Permission::ApplicationsManage)
            .update_application(application, change, &admin.creator())
            .await
    }

    pub async fn admin_remove_application(&self, admin: &Admin, application: Uuid) -> Result<()> {
        self.managed_application(admin, application).await?;
        self.acting(admin, Permission::ApplicationsManage).remove_application(application, &admin.creator()).await
    }

    /// Replaces the secret of a confidential application; returns the new one, shown this once, unless it was chosen.
    pub async fn admin_new_client_secret(
        &self,
        admin: &Admin,
        application: Uuid,
        chosen: Option<&ClientSecret>,
    ) -> Result<Option<String>> {
        self.managed_application(admin, application).await?;
        self.acting(admin, Permission::ApplicationsManage)
            .new_client_secret(application, chosen, &admin.creator())
            .await
    }

    // Consents of the tenant's accounts

    pub async fn admin_account_consents(&self, admin: &Admin, account: Uuid) -> Result<Vec<ConsentInfo>> {
        self.identity.managed_account(admin, account).await?;
        Ok(self.identity.consents(account).await?)
    }

    /// Withdraws an account's consent to an application and the application's tokens for it – like ending a session,
    /// it needs every permission the account holds.
    pub async fn admin_revoke_consent(&self, admin: &Admin, account: Uuid, application: Uuid) -> Result<()> {
        self.identity.weaker_account(admin, account).await?;
        self.revoke_consent(account, application, &admin.creator()).await
    }

    // Signing keys of the instance

    pub async fn admin_signing_keys(&self, admin: &Admin) -> Result<Vec<KeyInfo>> {
        admin.require(Permission::InstanceRead)?;
        self.signing_keys(admin.instance()).await
    }

    pub async fn admin_add_signing_key(&self, admin: &Admin) -> Result<String> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage).add_signing_key(admin.instance(), &admin.creator()).await
    }

    pub async fn admin_activate_signing_key(&self, admin: &Admin, kid: &str) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .activate_signing_key(admin.instance(), kid, &admin.creator())
            .await
    }

    pub async fn admin_remove_signing_key(&self, admin: &Admin, kid: &str) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage).remove_signing_key(admin.instance(), kid, &admin.creator()).await
    }
}
