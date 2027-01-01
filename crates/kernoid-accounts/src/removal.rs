// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deleting accounts and tenants for good (KPR 0024, 4). Only what is deactivated can be deleted: that is the time to
//! think again, so deleting itself has none. One transaction decides, takes the object out of use for ever and frees its
//! names; what it held is erased afterwards by the worker, through every store (KPR 0020, 4.3).
//!
//! The commands take `begin`, run last in their transaction: it refuses what a hold covers, and has the worker begin.

use kernoid_store::events::{InlineFuture, inline};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{self, Account, AccountEvent},
    erasable,
    guard::{self, refuse},
    limits::LimitScope,
    role::{Admin, Permission},
    tenant::{self, TenantEvent},
};

fn refused(reason: &str) -> IdentityError {
    IdentityError::Refused(reason.into())
}

impl Identity {
    /// Deletes a deactivated account – of a person, a shared mailbox or a service. A drive has its own removal
    /// ([`remove_drive`](Self::remove_drive)).
    pub async fn remove_account(
        &self,
        account: Uuid,
        creator: &str,
        begin: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.keep_admin.get_or_insert_default().insert(tenant);
        });
        let decide = |state: &Account| {
            if !state.exists || state.removed {
                return Err(IdentityError::NotFound("the account"));
            }
            if state.drive {
                return Err(refused("a drive is removed as a drive"));
            }
            if !state.deactivated {
                return Err(refused("only a deactivated account can be deleted"));
            }
            Ok(vec![AccountEvent::Erased])
        };
        let store = inline(move |connection, events| {
            let begin = begin.clone();
            Box::pin(async move {
                if guard::last_admin(connection, account).await? {
                    return Err(refuse(refused("the last administrator cannot be deleted")));
                }
                erasable::forget_attempts(connection, instance, account).await?;
                account::project(connection, events).await?;
                begin(connection).await
            }) as InlineFuture<'_>
        });
        identity.events.execute_with(instance, tenant, &account.to_string(), creator, decide, store).await?;
        Ok(())
    }

    /// Deletes a deactivated tenant with everything it owns. While it holds active accounts, drives or projects only
    /// `with_content`.
    pub async fn remove_tenant(
        &self,
        instance: Uuid,
        tenant: Uuid,
        with_content: bool,
        creator: &str,
        begin: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        // Its webhooks go with it; without the main keys there are none.
        let webhooks = self.webhooks().ok();
        let identity = self.under(|c| c.instance = Some(instance));
        let decide = |state: &tenant::Tenant| {
            crate::existing_tenant(state)?;
            if state.active {
                return Err(refused("only a deactivated tenant can be deleted"));
            }
            Ok(vec![TenantEvent::Removed])
        };
        let store = inline(move |connection, events| {
            let (begin, webhooks) = (begin.clone(), webhooks.clone());
            Box::pin(async move {
                let found = sqlx::query!(
                    r#"SELECT EXISTS (SELECT 1 FROM instances WHERE registration_tenant = $1) AS "registers!",
                              EXISTS (SELECT 1 FROM accounts WHERE tenant_id = $1 AND kind <> 'drive' AND active)
                                AS "accounts!",
                              EXISTS (SELECT 1 FROM accounts WHERE tenant_id = $1 AND kind = 'drive'
                                        AND removed_at IS NULL) AS "drives!",
                              EXISTS (SELECT 1 FROM projects WHERE tenant_id = $1) AS "projects!""#,
                    tenant,
                )
                .fetch_one(&mut *connection)
                .await?;
                if found.registers {
                    return Err(refuse(refused("people register with this tenant: name another one first")));
                }
                let held =
                    [(found.accounts, "active accounts"), (found.drives, "drives"), (found.projects, "projects")];
                if let (false, Some((_, what))) = (with_content, held.iter().find(|(held, _)| *held)) {
                    return Err(refuse(IdentityError::Refused(format!("the tenant still has {what}"))));
                }
                begin(&mut *connection).await?;
                forget_attempts(&mut *connection, instance, tenant).await?;
                tenant::project(&mut *connection, events).await?;
                let failed = |error: &dyn std::fmt::Display| {
                    kernoid_store::events::Error::Database(sqlx::Error::Protocol(error.to_string()))
                };
                if let Some(webhooks) = webhooks {
                    webhooks.remove_all(&mut *connection, tenant).await.map_err(|error| failed(&error))?;
                }
                kernoid_platform::limits::remove_within(&mut *connection, &LimitScope::Tenant.key(tenant))
                    .await
                    .map_err(|error| failed(&error))
            }) as InlineFuture<'_>
        });
        identity.events.execute_with(instance, tenant, &tenant.to_string(), creator, decide, store).await?;
        Ok(())
    }

    /// Whether a tenant was deleted.
    pub async fn tenant_removed(&self, tenant: Uuid) -> Result<bool> {
        let removed =
            sqlx::query_scalar!(r#"SELECT removed_at IS NOT NULL AS "removed!" FROM tenants WHERE id = $1"#, tenant)
                .fetch_optional(self.pool())
                .await?;
        Ok(removed.unwrap_or(false))
    }

    // Administration

    /// Deletes an account, if the administrator holds everything it holds. Nobody deletes themselves.
    pub async fn admin_remove_account(
        &self,
        admin: &Admin,
        account: Uuid,
        begin: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let identity = self.over_account(admin, account).await?;
        if admin.account() == account {
            return Err(refused("nobody deletes themselves"));
        }
        identity.remove_account(account, &admin.creator(), begin).await
    }

    pub async fn admin_remove_service_account(
        &self,
        admin: &Admin,
        account: Uuid,
        begin: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        self.managed_service(admin, account).await?;
        self.admin_remove_account(admin, account, begin).await
    }

    /// Deletes a tenant, if the administrator holds everything its accounts hold in the instance.
    pub async fn admin_remove_tenant(
        &self,
        admin: &Admin,
        tenant: Uuid,
        with_content: bool,
        begin: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        admin.require(Permission::TenantsManage)?;
        if self.tenant_instance(tenant).await? != admin.instance() {
            return Err(IdentityError::NotFound("the tenant"));
        }
        if tenant == admin.own_tenant() {
            return Err(refused("an administrator cannot delete their own tenant"));
        }
        self.acting(admin, Permission::TenantsManage)
            .under(|c| c.over_tenant = Some(tenant))
            .remove_tenant(admin.instance(), tenant, with_content, &admin.creator(), begin)
            .await
    }
}

/// The counts of failed logins under the names of a tenant's accounts, before those are free again.
async fn forget_attempts(connection: &mut PgConnection, instance: Uuid, tenant: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        "DELETE FROM login_failures f
         USING (SELECT address AS name FROM addresses WHERE tenant_id = $2
                UNION SELECT username FROM accounts WHERE tenant_id = $2
                UNION SELECT email FROM accounts WHERE tenant_id = $2
                UNION SELECT id::text FROM accounts WHERE tenant_id = $2) n
         WHERE f.instance_id = $1 AND n.name <> '' AND right(f.key, length(n.name) + 1) = ':' || lower(n.name)",
        instance,
        tenant,
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Takes everything a deleted tenant is known by and configured with out of the read models, and its accounts out of use.
/// Its row stays, without its name. What its accounts kept is the worker's to erase.
pub(crate) async fn clear_tenant(connection: &mut PgConnection, tenant: Uuid) -> sqlx::Result<()> {
    macro_rules! clear {
        ($($statement:literal),* $(,)?) => {
            $(sqlx::query!($statement, tenant).execute(&mut *connection).await?;)*
        };
    }
    clear!(
        "UPDATE tenants SET name = '', active = false, removed_at = now(), registration_allowed = false,
                registration_domains = '{}', language = NULL WHERE id = $1",
        "UPDATE sessions SET terminated_at = coalesce(terminated_at, now()) WHERE tenant_id = $1",
        // The names, free from now on.
        "DELETE FROM addresses WHERE tenant_id = $1",
        "DELETE FROM account_usernames WHERE account_id IN (SELECT id FROM accounts WHERE tenant_id = $1)",
        "DELETE FROM account_emails WHERE account_id IN (SELECT id FROM accounts WHERE tenant_id = $1)",
        "DELETE FROM tenant_domains WHERE tenant_id = $1",
        "DELETE FROM registrations WHERE tenant_id = $1",
        "DELETE FROM contact_codes WHERE account_id IN (SELECT id FROM accounts WHERE tenant_id = $1)",
        // Who may do what: in the tenant, in the instance, in projects of others.
        "DELETE FROM instance_role_assignments
         WHERE principal_id IN (SELECT id FROM accounts WHERE tenant_id = $1
                                UNION ALL SELECT id FROM groups WHERE tenant_id = $1)",
        "DELETE FROM role_assignments WHERE tenant_id = $1",
        "DELETE FROM tenant_roles WHERE tenant_id = $1",
        "DELETE FROM service_admin_tokens WHERE tenant_id = $1",
        "DELETE FROM scim_tokens WHERE tenant_id = $1",
        "DELETE FROM project_authorizations WHERE tenant_id = $1",
        "DELETE FROM project_grants WHERE tenant_id = $1",
        // Its projects and applications, with what others got through them.
        "DELETE FROM project_authorizations WHERE project_id IN (SELECT id FROM projects WHERE tenant_id = $1)",
        "DELETE FROM access_tokens WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = $1)",
        "DELETE FROM refresh_tokens WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = $1)",
        "DELETE FROM auth_requests WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = $1)",
        "DELETE FROM consents WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = $1)",
        "DELETE FROM application_secrets WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = $1)",
        "DELETE FROM applications WHERE tenant_id = $1",
        "DELETE FROM projects WHERE tenant_id = $1",
        "DELETE FROM account_links WHERE idp_id IN (SELECT id FROM identity_providers WHERE tenant_id = $1)",
        "DELETE FROM identity_providers WHERE tenant_id = $1",
        // What it signed with as an identity provider.
        "DELETE FROM saml_keys WHERE tenant_id = $1",
        "DELETE FROM groups WHERE tenant_id = $1",
        // Services kernoid put its people in: they go once those are deleted there (KPR 0023, 9) – at once where nobody
        // is, or an administrator had switched it off.
        "DELETE FROM scim_targets t WHERE t.tenant_id = $1
           AND (t.state IN ('draft', 'off')
                OR NOT EXISTS (SELECT 1 FROM scim_target_objects o WHERE o.target_id = t.id AND o.tried_at IS NOT NULL))",
        "DELETE FROM scim_target_assignments WHERE target_id IN (SELECT id FROM scim_targets WHERE tenant_id = $1)",
        "DELETE FROM scim_target_previews WHERE target_id IN (SELECT id FROM scim_targets WHERE tenant_id = $1)",
        "UPDATE scim_targets SET name = '', everyone = false, mapping = '[]', reconcile_at = NULL WHERE tenant_id = $1",
        // Digital credentials: what is issued stays on record until it is revoked and expired (KPR 0022, 10.4).
        "DELETE FROM credential_links WHERE tenant_id = $1",
        "DELETE FROM credential_types WHERE tenant_id = $1",
        "DELETE FROM credential_purposes WHERE tenant_id = $1",
        "DELETE FROM credential_attestation_challenges WHERE tenant_id = $1",
        "DELETE FROM credential_issuer_settings WHERE tenant_id = $1",
        // Its settings.
        "DELETE FROM tenant_modules WHERE tenant_id = $1",
        "DELETE FROM tenant_service_policies WHERE tenant_id = $1",
        "DELETE FROM policies WHERE tenant_id = $1",
        "DELETE FROM tenant_recovery_keys WHERE tenant_id = $1",
        "DELETE FROM notify_preferences WHERE scope = 'tenant' AND scope_id = ($1::uuid)::text",
        // Last: until here they said whose the names were.
        "UPDATE accounts SET active = false, username = NULL, email = NULL, email_verified = false,
                primary_address = NULL, external_id = NULL, removed_at = coalesce(removed_at, now())
         WHERE tenant_id = $1",
    );
    Ok(())
}
