// SPDX-License-Identifier: AGPL-3.0-or-later
//! A tenant's defaults of notifications (KPR-0019, 3.3 and 5.2): what an administrator decides is an event of the
//! tenant (`tenant.notify_default_set`), projected into kernoid-notify's `notify_preferences`. What a setting may say
//! is kernoid-notify's to check – the server checks it before it calls these.

use serde_json::Value;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    role::{Admin, Permission},
    tenant::TenantEvent,
};

/// A tenant's default for a program and kind (empty: every one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyDefault {
    pub program: String,
    pub kind: String,
    pub setting: Value,
}

fn store_error(error: sqlx::Error) -> IdentityError {
    IdentityError::Store(error.into())
}

impl Identity {
    /// Sets a tenant's default for a program and kind; `None` removes it.
    pub async fn set_notify_default(
        &self,
        tenant: Uuid,
        program: &str,
        kind: &str,
        setting: Option<Value>,
        creator: &str,
    ) -> Result<()> {
        if program.len() > 100 || kind.len() > 100 {
            return Err(IdentityError::Refused("a program or kind of at most 100 bytes".into()));
        }
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the tenant"));
            }
            Ok(vec![TenantEvent::NotifyDefaultSet {
                program: program.to_owned(),
                kind: kind.to_owned(),
                setting: setting.clone(),
            }])
        })
        .await
    }

    /// The tenant's defaults.
    pub async fn notify_defaults(&self, tenant: Uuid) -> Result<Vec<NotifyDefault>> {
        let rows = sqlx::query!(
            "SELECT program, kind, setting FROM notify_preferences WHERE scope = 'tenant' AND scope_id = $1
             ORDER BY program, kind",
            tenant.to_string(),
        )
        .fetch_all(self.pool())
        .await
        .map_err(store_error)?;
        Ok(rows
            .into_iter()
            .map(|row| NotifyDefault { program: row.program, kind: row.kind, setting: row.setting })
            .collect())
    }

    pub async fn admin_notify_defaults(&self, admin: &Admin) -> Result<Vec<NotifyDefault>> {
        admin.require(Permission::DirectoryRead)?;
        self.notify_defaults(admin.tenant()).await
    }

    pub async fn admin_set_notify_default(
        &self,
        admin: &Admin,
        program: &str,
        kind: &str,
        setting: Option<Value>,
    ) -> Result<()> {
        admin.require(Permission::NotifyManage)?;
        self.set_notify_default(admin.tenant(), program, kind, setting, &admin.creator()).await
    }
}
