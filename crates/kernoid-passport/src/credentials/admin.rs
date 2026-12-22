// SPDX-License-Identifier: AGPL-3.0-or-later
//! The administration of digital credentials (KPR 0022, 12) with its permission checks – REST, GraphQL and the CLI
//! only translate. Trust configurations, keys and status lists are the instance's (`instance.read`/`instance.manage`);
//! purposes and credential types the tenant's (`directory.read`/`identity_providers.manage`); offers, issued
//! credentials and links of accounts need `accounts.manage` and an account no stronger than the administrator.

use kernoid_accounts::{InstanceInfo, role::Admin, role::Permission};
use uuid::Uuid;

use super::{
    authorization::IssuerSettings,
    config::{PurposeInfo, PurposeSettings, TrustInfo, TrustSettings, TypeInfo, TypeSettings},
    issuer::{IssuedInfo, MadeOffer, OfferInfo, StatusListInfo},
    keys::{CredentialKeyInfo, KeyPurpose},
    not_found,
    verifier::CredentialLink,
};
use crate::{Oidc, Result};

fn own_instance(admin: &Admin, instance: &InstanceInfo) -> Result<()> {
    if admin.instance() == instance.id { Ok(()) } else { Err(not_found("the instance")) }
}

impl Oidc {
    // ---- Keys (instance) ----

    pub async fn admin_credential_keys(&self, admin: &Admin) -> Result<Vec<CredentialKeyInfo>> {
        admin.require(Permission::InstanceRead)?;
        self.credential_keys(admin.instance()).await
    }

    pub async fn admin_add_credential_key(
        &self,
        admin: &Admin,
        instance: &InstanceInfo,
        purpose: KeyPurpose,
    ) -> Result<Uuid> {
        admin.require(Permission::InstanceManage)?;
        own_instance(admin, instance)?;
        // The first key of each kind exists before a second is added, so that the new one waits.
        self.active_credential_key(instance, purpose).await?;
        self.add_credential_key(instance, purpose).await
    }

    pub async fn admin_credential_key_request(
        &self,
        admin: &Admin,
        instance: &InstanceInfo,
        key: Uuid,
    ) -> Result<String> {
        admin.require(Permission::InstanceManage)?;
        own_instance(admin, instance)?;
        self.credential_key_request(instance, key).await
    }

    pub async fn admin_import_credential_chain(&self, admin: &Admin, key: Uuid, chain_pem: &str) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.import_credential_chain(admin.instance(), key, chain_pem).await
    }

    pub async fn admin_activate_credential_key(&self, admin: &Admin, key: Uuid) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.activate_credential_key(admin.instance(), key).await
    }

    pub async fn admin_remove_credential_key(&self, admin: &Admin, key: Uuid) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.remove_credential_key(admin.instance(), key).await
    }

    // ---- Trust (instance) ----

    pub async fn admin_credential_trusts(&self, admin: &Admin) -> Result<Vec<TrustInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.credential_trusts(admin.instance()).await
    }

    pub async fn admin_add_credential_trust(&self, admin: &Admin, settings: &TrustSettings) -> Result<Uuid> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .add_credential_trust(admin.instance(), settings, &admin.creator())
            .await
    }

    pub async fn admin_change_credential_trust(&self, admin: &Admin, id: Uuid, settings: &TrustSettings) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .change_credential_trust(admin.instance(), id, settings, &admin.creator())
            .await
    }

    pub async fn admin_remove_credential_trust(&self, admin: &Admin, id: Uuid) -> Result<()> {
        admin.require(Permission::InstanceManage)?;
        self.acting(admin, Permission::InstanceManage)
            .remove_credential_trust(admin.instance(), id, &admin.creator())
            .await
    }

    /// Reads a trust configuration's trusted list again now (needs `instance.manage`).
    pub async fn admin_refresh_trusted_list(&self, admin: &Admin, id: Uuid) -> Result<TrustInfo> {
        admin.require(Permission::InstanceManage)?;
        self.refresh_trusted_list(admin.instance(), id).await?;
        self.credential_trust(admin.instance(), id).await
    }

    // ---- The issuer's settings (tenant) ----

    pub async fn admin_credential_issuer_settings(&self, admin: &Admin) -> Result<IssuerSettings> {
        admin.require(Permission::DirectoryRead)?;
        self.credential_issuer_settings(admin.tenant()).await
    }

    pub async fn admin_set_credential_issuer_settings(&self, admin: &Admin, settings: &IssuerSettings) -> Result<()> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .set_credential_issuer_settings(admin.tenant(), settings, &admin.creator())
            .await
    }

    // ---- Purposes (tenant) ----

    pub async fn admin_credential_purposes(&self, admin: &Admin) -> Result<Vec<PurposeInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.credential_purposes(admin.tenant()).await
    }

    pub async fn admin_add_credential_purpose(&self, admin: &Admin, settings: &PurposeSettings) -> Result<Uuid> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .add_credential_purpose(admin.tenant(), settings, &admin.creator())
            .await
    }

    pub async fn admin_change_credential_purpose(
        &self,
        admin: &Admin,
        id: Uuid,
        settings: &PurposeSettings,
    ) -> Result<()> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .change_credential_purpose(admin.tenant(), id, settings, &admin.creator())
            .await
    }

    pub async fn admin_remove_credential_purpose(&self, admin: &Admin, id: Uuid) -> Result<()> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .remove_credential_purpose(admin.tenant(), id, &admin.creator())
            .await
    }

    // ---- Credential types (tenant) ----

    pub async fn admin_credential_types(&self, admin: &Admin) -> Result<Vec<TypeInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.credential_types(admin.tenant()).await
    }

    pub async fn admin_add_credential_type(&self, admin: &Admin, settings: &TypeSettings) -> Result<Uuid> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .add_credential_type(admin.tenant(), settings, &admin.creator())
            .await
    }

    pub async fn admin_change_credential_type(&self, admin: &Admin, id: Uuid, settings: &TypeSettings) -> Result<()> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .change_credential_type(admin.tenant(), id, settings, &admin.creator())
            .await
    }

    pub async fn admin_remove_credential_type(&self, admin: &Admin, id: Uuid) -> Result<()> {
        admin.require(Permission::IdentityProvidersManage)?;
        self.acting(admin, Permission::IdentityProvidersManage)
            .remove_credential_type(admin.tenant(), id, &admin.creator())
            .await
    }

    // ---- Offers and issued credentials (tenant) ----

    pub async fn admin_make_credential_offer(
        &self,
        admin: &Admin,
        instance: &InstanceInfo,
        account: Uuid,
        credential_type: Uuid,
        tx_code: bool,
    ) -> Result<MadeOffer> {
        admin.require(Permission::AccountsManage)?;
        own_instance(admin, instance)?;
        self.identity.weaker_account(admin, account).await?;
        self.make_credential_offer(instance, admin.tenant(), account, credential_type, tx_code, &admin.creator()).await
    }

    pub async fn admin_credential_offers(&self, admin: &Admin, account: Option<Uuid>) -> Result<Vec<OfferInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.credential_offers(admin.tenant(), account).await
    }

    pub async fn admin_withdraw_credential_offer(&self, admin: &Admin, offer: Uuid) -> Result<()> {
        admin.require(Permission::AccountsManage)?;
        self.acting(admin, Permission::AccountsManage)
            .withdraw_credential_offer(admin.tenant(), offer, &admin.creator())
            .await
    }

    pub async fn admin_issued_credentials(&self, admin: &Admin, account: Option<Uuid>) -> Result<Vec<IssuedInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.issued_credentials(admin.tenant(), account).await
    }

    pub async fn admin_set_issued_status(&self, admin: &Admin, id: Uuid, status: u8) -> Result<()> {
        admin.require(Permission::AccountsManage)?;
        let issued = self
            .issued_credentials(admin.tenant(), None)
            .await?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| not_found("the credential"))?;
        self.identity.weaker_account(admin, issued.account).await?;
        self.set_issued_status(admin.tenant(), id, status, &admin.creator()).await
    }

    pub async fn admin_status_lists(&self, admin: &Admin, instance: &InstanceInfo) -> Result<Vec<StatusListInfo>> {
        admin.require(Permission::InstanceRead)?;
        own_instance(admin, instance)?;
        self.status_lists(instance).await
    }

    // ---- Links of accounts ----

    pub async fn admin_credential_links(&self, admin: &Admin, account: Uuid) -> Result<Vec<CredentialLink>> {
        self.identity.admin_account(admin, account).await?;
        self.credential_links(account).await
    }

    pub async fn admin_unlink_credential(&self, admin: &Admin, account: Uuid, link: Uuid) -> Result<()> {
        admin.require(Permission::AccountsManage)?;
        self.identity.weaker_account(admin, account).await?;
        self.unlink_credential(account, link, &admin.creator()).await
    }
}
