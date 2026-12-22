// SPDX-License-Identifier: AGPL-3.0-or-later
//! The tenant in GraphQL – the operations, checks and views of the REST routes in `crate::admin`.

use async_graphql::{Context, Object};
use kernoid_accounts::{IdentityError, TenantUpdate, audit::AuditQuery};

use super::super::{error, paged};
use super::{admin, domain};
use crate::{
    AppState,
    admin::{
        List,
        audit::AuditEntryView,
        tenant::{
            DomainView, E2ePolicyBody, E2ePolicyView, ModuleView, PermissionsView, TenantServiceView, TenantView,
            claim, module_views, service_views,
        },
    },
};

#[derive(Debug, Default)]
pub struct TenantQuery;

#[Object]
impl TenantQuery {
    /// The tenant administered (needs `directory.read`).
    async fn tenant(&self, context: &Context<'_>) -> async_graphql::Result<TenantView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_tenant(&admin).await.map_err(error)?.into())
    }

    /// The tenant's mail domains, with the TXT record that proves each (needs `directory.read`).
    async fn tenant_domains(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<DomainView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = identity.admin_tenant(&admin).await.map_err(error)?.domains;
        Ok(List::part(&page, list, DomainView::key))
    }

    /// The language of the emails kernoid writes to the tenant's accounts that chose none: `en`, `de`; null for
    /// English (needs `directory.read`).
    async fn tenant_language(&self, context: &Context<'_>) -> async_graphql::Result<Option<String>> {
        let (identity, admin) = admin(context).await?;
        identity.admin_tenant_language(&admin).await.map_err(error)
    }

    /// What the tenant's accounts may encrypt end to end, and its recovery key (needs `directory.read`).
    async fn tenant_end_to_end_policy(&self, context: &Context<'_>) -> async_graphql::Result<E2ePolicyView> {
        let (identity, admin) = admin(context).await?;
        Ok(identity.admin_e2e_policy(&admin).await.map_err(error)?.into())
    }

    /// The modules the installation has switched on, which the tenant may use, and whether it does.
    async fn tenant_modules(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ModuleView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = module_views(context.data()?, &admin).await.map_err(error)?;
        Ok(List::part(&page, list, ModuleView::key))
    }

    /// The services the installation runs and whether the tenant gets each (needs `directory.read`; KPR 0008, 4).
    async fn tenant_services(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<TenantServiceView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = service_views(context.data()?, &admin).await.map_err(error)?;
        Ok(List::part(&page, list, TenantServiceView::key))
    }

    /// The tenant's verified domains as mail domains: the DNS records to publish and whether they are published
    /// (reads DNS, changes nothing).
    #[cfg(feature = "data")]
    async fn mail_dns(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<crate::admin::tenant::MailDnsView>> {
        let (_, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let list = crate::admin::tenant::mail_dns_views(context.data()?, &admin).await.map_err(error)?;
        Ok(List::part(&page, list, crate::admin::tenant::MailDnsView::key))
    }

    /// The caller's permissions for the tenant administered.
    async fn permissions(&self, context: &Context<'_>) -> async_graphql::Result<PermissionsView> {
        Ok(PermissionsView::of(&admin(context).await?.1))
    }

    /// What happened in the tenant (`scope` "tenant", needs `directory.read`) or the instance ("instance", needs
    /// `instance.read`): the events, newest first.
    async fn audit_log(
        &self,
        context: &Context<'_>,
        scope: Option<String>,
        aggregate_type: Option<String>,
        aggregate_id: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<AuditEntryView>> {
        let (identity, admin) = admin(context).await?;
        let page = paged(limit, cursor.as_deref())?;
        let scope = crate::admin::audit::scope(scope.as_deref()).map_err(error)?;
        let query = AuditQuery { aggregate_type, aggregate_id };
        Ok(List::of(identity.admin_audit_log(&admin, scope, &query, &page).await.map_err(error)?))
    }
}

#[derive(Debug, Default)]
pub struct TenantMutation;

#[Object]
impl TenantMutation {
    /// Changes the tenant – all of it or nothing: its name (needs `tenant.manage`), whether every login to an application
    /// of it needs a second factor, and how many days accounts without one may still log in (`mfaGraceDays`, 0 to 365;
    /// need `policies.manage`).
    async fn update_own_tenant(
        &self,
        context: &Context<'_>,
        name: Option<String>,
        mfa_required: Option<bool>,
        mfa_grace_days: Option<u32>,
    ) -> async_graphql::Result<TenantView> {
        let (identity, admin) = admin(context).await?;
        let change = TenantUpdate { name, mfa_required, mfa_grace_days, active: None };
        identity.admin_update_own_tenant(&admin, &change).await.map_err(error)?;
        Ok(identity.admin_tenant(&admin.reading()).await.map_err(error)?.into())
    }

    /// Sets the language of the emails kernoid writes to the tenant's accounts that chose none: `en`, `de`, or null
    /// for English (needs `tenant.manage`).
    async fn set_tenant_language(
        &self,
        context: &Context<'_>,
        language: Option<String>,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_set_tenant_language(&admin, language.as_deref()).await.map_err(error)?;
        Ok(true)
    }

    /// Sets what the tenant's accounts may encrypt end to end, and whether their keys must be recoverable (needs
    /// `tenant.manage`; recovery needs the recovery key first).
    async fn set_tenant_end_to_end_policy(
        &self,
        context: &Context<'_>,
        policy: E2ePolicyBody,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_set_e2e_policy(&admin, policy.into()).await.map_err(error)?;
        Ok(true)
    }

    /// Sets the tenant's recovery key: an OpenPGP public key (base64) an administrator's app made, whose secret key
    /// stays with the administrators. Returns its fingerprint (needs `tenant.manage`).
    async fn set_tenant_recovery_key(
        &self,
        context: &Context<'_>,
        public_key: String,
    ) -> async_graphql::Result<String> {
        let (identity, admin) = admin(context).await?;
        let key = kernoid_codec::base64::STANDARD
            .decode(public_key.trim())
            .map_err(|_| error(IdentityError::Refused("the public key is base64".into())))?;
        identity.admin_set_recovery_key(&admin, &key).await.map_err(error)
    }

    /// Switches a module on or off for the tenant (needs `tenant.manage`); only a module the installation has switched
    /// on can be switched on.
    async fn set_tenant_module(
        &self,
        context: &Context<'_>,
        module: String,
        enabled: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let modules = &context.data::<AppState>()?.modules;
        identity.admin_set_module(&admin, &module, enabled, modules).await.map_err(error)?;
        Ok(true)
    }

    /// Switches one of the installation's services on or off for the tenant (needs `instance.manage`).
    async fn set_tenant_service(
        &self,
        context: &Context<'_>,
        service: String,
        enabled: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        if !crate::admin::tenant::installed(context.data::<AppState>()?.services).contains(&service.as_str()) {
            return Err(crate::graphql::service_off(&service));
        }
        identity.admin_switch_tenant_service(&admin, &service, enabled).await.map_err(error)?;
        Ok(true)
    }

    /// Claims a mail domain; returns the TXT record that proves it (needs `domains.manage`).
    async fn add_tenant_domain(&self, context: &Context<'_>, domain: String) -> async_graphql::Result<DomainView> {
        let (_, admin) = admin(context).await?;
        Ok(claim(context.data()?, &admin, &domain).await?)
    }

    /// Verifies a domain by its TXT record (needs `domains.manage`), or without DNS with `trust` (needs
    /// `tenants.manage`).
    async fn verify_tenant_domain(
        &self,
        context: &Context<'_>,
        domain: String,
        #[graphql(default)] trust: bool,
    ) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        let domain = self::domain(&domain)?;
        if trust {
            identity.admin_trust_domain(&admin, &domain).await.map_err(error)?;
        } else {
            let dns = context.data::<AppState>()?.dns.as_ref();
            let dns = dns.ok_or_else(|| error(IdentityError::Verification("no DNS resolver available".into())))?;
            identity.admin_verify_domain(&admin, &domain, dns).await.map_err(error)?;
        }
        Ok(true)
    }

    /// Starts a change of a verified mail domain's DKIM key (needs `domains.manage`); `algorithm` is `rsa` (the
    /// default) or `ed25519`. Returns the new key's selector; `mailDns` shows its record.
    async fn rotate_dkim_key(
        &self,
        context: &Context<'_>,
        domain: String,
        algorithm: Option<String>,
    ) -> async_graphql::Result<String> {
        let (identity, admin) = admin(context).await?;
        let domain = self::domain(&domain)?;
        identity.admin_mail_domain(&admin, &domain).await.map_err(error)?;
        let Some(checker) = context.data::<AppState>()?.mail_dns.as_ref() else {
            return Err(error(IdentityError::Refused("this installation does not handle mail".into())));
        };
        checker.rotate_dkim(domain.as_str(), algorithm.as_deref().unwrap_or("rsa")).await.map_err(|failure| {
            match failure {
                crate::mail_dns::DkimFailure::UnknownAlgorithm => error(IdentityError::Refused(failure.to_string())),
                crate::mail_dns::DkimFailure::Failed(_) => {
                    tracing::warn!(error = %failure, "changing a DKIM key failed");
                    async_graphql::Error::new("the key could not be made")
                }
            }
        })
    }

    /// Gives a mail domain up (needs `domains.manage`).
    async fn remove_tenant_domain(&self, context: &Context<'_>, domain: String) -> async_graphql::Result<bool> {
        let (identity, admin) = admin(context).await?;
        identity.admin_remove_domain(&admin, &self::domain(&domain)?).await.map_err(error)?;
        Ok(true)
    }
}
