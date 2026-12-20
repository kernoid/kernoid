// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service accounts (KPR 0003, 9): accounts of the kind `service`, for software acting on its own. They never log in
//! at the login UI or over the mail protocols; they authenticate with a secret – kept only as its SHA-256 in
//! `service_secrets` – for OAuth's client credentials grant, which kernoid-passport serves.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_store::events::{InlineFuture, inline};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent, project},
    command_error,
    role::{Admin, Permission},
    valid_name,
};

/// Secrets one service account may have at a time: enough to replace one without a gap.
pub const MAX_SECRETS: usize = 5;
/// The prefix of a service account's secret, so that a leaked one is recognised.
pub const SECRET_PREFIX: &str = "kss1.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountInfo {
    pub id: Uuid,
    pub tenant: Uuid,
    pub display_name: String,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSecretInfo {
    pub id: Uuid,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
}

/// Who a secret authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePrincipal {
    pub account: Uuid,
    pub tenant: Uuid,
}

fn hash(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

fn generate() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| IdentityError::Refused("no randomness available".into()))?;
    Ok(format!("{SECRET_PREFIX}{}", kernoid_codec::base64::URL_SAFE_NO_PAD.encode(bytes)))
}

fn service(account: &Account) -> Result<()> {
    if !account.exists || !account.service {
        return Err(IdentityError::NotFound("the service account"));
    }
    Ok(())
}

impl Identity {
    /// Adds a service account to a tenant.
    pub async fn add_service(&self, tenant: Uuid, name: &str, creator: &str) -> Result<Uuid> {
        let name = valid_name(name)?;
        let instance = self.tenant_instance(tenant).await?;
        let id = Uuid::now_v7();
        self.account_command(instance, tenant, id, creator, None, |account| {
            if account.exists {
                return Err(IdentityError::Exists("the account"));
            }
            Ok(vec![AccountEvent::ServiceAdded { display_name: name.clone() }])
        })
        .await?;
        Ok(id)
    }

    /// The service accounts of a tenant.
    pub async fn service_accounts(&self, tenant: Uuid) -> Result<Vec<ServiceAccountInfo>> {
        let rows = sqlx::query!(
            "SELECT id, tenant_id, display_name, active FROM accounts
             WHERE tenant_id = $1 AND kind = 'service' ORDER BY display_name, id",
            tenant,
        )
        .fetch_all(self.pool())
        .await
        .map_err(|error| IdentityError::Store(error.into()))?;
        Ok(rows
            .into_iter()
            .map(|row| ServiceAccountInfo {
                id: row.id,
                tenant: row.tenant_id,
                display_name: row.display_name,
                active: row.active,
            })
            .collect())
    }

    /// Adds a secret to a service account, valid until `expires_at` if given; the secret is returned once.
    pub async fn add_service_secret(
        &self,
        account: Uuid,
        expires_at: Option<Timestamp>,
        creator: &str,
    ) -> Result<(Uuid, String)> {
        if expires_at.is_some_and(|at| at <= Timestamp::now()) {
            return Err(IdentityError::Refused("a secret cannot expire in the past".into()));
        }
        let (instance, tenant) = self.account_owner(account).await?;
        let secret = generate()?;
        let (id, hashed) = (Uuid::now_v7(), hash(&secret));
        let store = inline(move |connection, events| {
            let hashed = hashed.clone();
            Box::pin(async move {
                project(connection, events).await?;
                sqlx::query!(
                    "INSERT INTO service_secrets (id, account_id, secret_hash, expires_at) VALUES ($1, $2, $3, $4)",
                    id,
                    account,
                    hashed,
                    expires_at.map(|at| at.to_sqlx()),
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| {
                    service(state)?;
                    if state.service_secrets.len() >= MAX_SECRETS {
                        return Err(IdentityError::Refused(format!(
                            "a service account has at most {MAX_SECRETS} secrets"
                        )));
                    }
                    Ok(vec![AccountEvent::ServiceSecretAdded { id, expires_at }])
                },
                store,
            )
            .await
            .map_err(|error| command_error(error, None))?;
        Ok((id, secret))
    }

    pub async fn remove_service_secret(&self, account: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            service(state)?;
            if !state.service_secrets.contains(&id) {
                return Err(IdentityError::NotFound("the secret"));
            }
            Ok(vec![AccountEvent::ServiceSecretRemoved { id }])
        })
        .await
    }

    pub async fn service_secrets(&self, account: Uuid) -> Result<Vec<ServiceSecretInfo>> {
        let rows = sqlx::query!(
            "SELECT id, created_at, expires_at, last_used_at FROM service_secrets
             WHERE account_id = $1 ORDER BY created_at, id",
            account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(|error| IdentityError::Store(error.into()))?;
        Ok(rows
            .into_iter()
            .map(|row| ServiceSecretInfo {
                id: row.id,
                created_at: row.created_at.to_jiff(),
                expires_at: row.expires_at.map(|at| at.to_jiff()),
                last_used_at: row.last_used_at.map(|at| at.to_jiff()),
            })
            .collect())
    }

    /// The service account a client id and secret name, in `instance`: active, of the kind `service`, the secret
    /// unexpired. Anything else is the one [`IdentityError::InvalidCredentials`].
    pub async fn authenticate_service(
        &self,
        instance: Uuid,
        client_id: &str,
        secret: &str,
    ) -> Result<ServicePrincipal> {
        let account = Uuid::parse_str(client_id).map_err(|_| IdentityError::InvalidCredentials)?;
        if !secret.starts_with(SECRET_PREFIX) {
            return Err(IdentityError::InvalidCredentials);
        }
        // The secret's hash is unique and 256 bits are random: looking it up by its hash tells nothing by timing.
        let row = sqlx::query!(
            "UPDATE service_secrets s SET last_used_at = now()
             FROM accounts a JOIN tenants t ON t.id = a.tenant_id
             WHERE s.secret_hash = $1 AND s.account_id = $2 AND a.id = s.account_id
               AND a.kind = 'service' AND a.active AND t.instance_id = $3
               AND (s.expires_at IS NULL OR s.expires_at > now())
             RETURNING a.tenant_id",
            &hash(secret)[..],
            account,
            instance,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(|error| IdentityError::Store(error.into()))?;
        match row {
            Some(row) => Ok(ServicePrincipal { account, tenant: row.tenant_id }),
            None => Err(IdentityError::InvalidCredentials),
        }
    }

    /// Whether `account` is an active service account (for tokens issued to it, checked again on use).
    pub async fn active_service(&self, account: Uuid) -> Result<Option<Uuid>> {
        sqlx::query_scalar!("SELECT tenant_id FROM accounts WHERE id = $1 AND kind = 'service' AND active", account)
            .fetch_optional(self.pool())
            .await
            .map_err(|error| IdentityError::Store(error.into()))
    }

    // Administration: the permission `accounts.manage` to change, `directory.read` to list.

    pub async fn admin_add_service(&self, admin: &Admin, name: &str) -> Result<Uuid> {
        admin.require(Permission::AccountsManage)?;
        self.add_service(admin.tenant(), name, &admin.creator()).await
    }

    pub async fn admin_service_accounts(&self, admin: &Admin) -> Result<Vec<ServiceAccountInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.service_accounts(admin.tenant()).await
    }

    async fn managed_service(&self, admin: &Admin, account: Uuid) -> Result<()> {
        let info = self.managed_account(admin, account).await?;
        if !info.service {
            return Err(IdentityError::NotFound("the service account"));
        }
        Ok(())
    }

    pub async fn admin_add_service_secret(
        &self,
        admin: &Admin,
        account: Uuid,
        expires_at: Option<Timestamp>,
    ) -> Result<(Uuid, String)> {
        self.managed_service(admin, account).await?;
        self.add_service_secret(account, expires_at, &admin.creator()).await
    }

    pub async fn admin_remove_service_secret(&self, admin: &Admin, account: Uuid, id: Uuid) -> Result<()> {
        self.managed_service(admin, account).await?;
        self.remove_service_secret(account, id, &admin.creator()).await
    }

    pub async fn admin_service_secrets(&self, admin: &Admin, account: Uuid) -> Result<Vec<ServiceSecretInfo>> {
        self.managed_service(admin, account).await?;
        self.service_secrets(account).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Secrets issued before are found by the same hash: SHA-256 of the whole secret.
    #[test]
    fn secret_hashes_stay_as_they_were() {
        assert_eq!(
            kernoid_codec::base64::hex::encode(hash("kss1.secret")),
            "82fc15da3325e0b50ec35970f36177b8c1cdc6b3fa407f7e3b288436da862f47"
        );
    }

    #[test]
    fn secrets_carry_their_prefix_and_256_bits() {
        let secret = generate().unwrap();
        assert!(secret.starts_with(SECRET_PREFIX));
        assert_eq!(secret.len(), SECRET_PREFIX.len() + 43);
        assert_ne!(secret, generate().unwrap());
    }
}
