// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service accounts (KPR 0023, 5): accounts of the kind `service`, for software acting on its own. They never log in
//! at the login UI or over the mail protocols; they authenticate with a secret – kept only as its SHA-256 in
//! `service_secrets` – for OAuth's client credentials grant, which kernoid-passport serves.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_store::events::{Error, InlineFuture, aggregate::CommandError, inline};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    AtMember, Identity, IdentityError, Result,
    account::{Account, AccountEvent, project},
    command_error,
    page::{Page, Paged},
    role::{Admin, Permission},
    token::{self, Token},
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
    /// The secret it authenticated with.
    pub secret: Uuid,
    pub tenant: Uuid,
}

/// Keeps a new secret's hash, in the transaction of its event.
pub(crate) async fn store(
    connection: &mut PgConnection,
    account: Uuid,
    id: Uuid,
    hash: &[u8],
    expires_at: Option<Timestamp>,
) -> std::result::Result<(), Error> {
    sqlx::query!(
        "INSERT INTO service_secrets (id, account_id, secret_hash, expires_at) VALUES ($1, $2, $3, $4)",
        id,
        account,
        hash,
        expires_at.map(|at| at.to_sqlx()),
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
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
        let name = valid_name(name).at("name")?;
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

    /// The tenant's service accounts by name.
    pub async fn service_accounts(&self, tenant: Uuid) -> Result<Vec<ServiceAccountInfo>> {
        let mut list = self.service_accounts_page(tenant, &Page::all()).await?.items;
        list.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        Ok(list)
    }

    /// A page of them, in the order of their creation.
    pub async fn service_accounts_page(&self, tenant: Uuid, page: &Page) -> Result<Paged<ServiceAccountInfo>> {
        let list = self.services_where(tenant, None, page.after_id()?, page.rows()).await?;
        Ok(page.of(list, |item| item.id.to_string()))
    }

    pub async fn service_account(&self, tenant: Uuid, account: Uuid) -> Result<ServiceAccountInfo> {
        let found = self.services_where(tenant, Some(account), None, 1).await?.pop();
        found.ok_or(IdentityError::NotFound("the service account"))
    }

    async fn services_where(
        &self,
        tenant: Uuid,
        id: Option<Uuid>,
        after: Option<Uuid>,
        rows: i64,
    ) -> Result<Vec<ServiceAccountInfo>> {
        let rows = sqlx::query!(
            "SELECT id, tenant_id, display_name, active FROM accounts
             WHERE tenant_id = $1 AND kind = 'service' AND removed_at IS NULL
               AND ($2::uuid IS NULL OR id > $2) AND ($3::uuid IS NULL OR id = $3) ORDER BY id LIMIT $4",
            tenant,
            after,
            id,
            rows,
        )
        .fetch_all(self.pool())
        .await?;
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
        let secret = Token::generate(SECRET_PREFIX)?;
        let id = self.add_chosen_service_secret(account, &secret, expires_at, creator).await?;
        Ok((id, secret.expose().to_owned()))
    }

    /// The same with a secret the caller made ([`Token::chosen`]).
    pub async fn add_chosen_service_secret(
        &self,
        account: Uuid,
        secret: &Token,
        expires_at: Option<Timestamp>,
        creator: &str,
    ) -> Result<Uuid> {
        if expires_at.is_some_and(|at| at <= Timestamp::now()) {
            return Err(IdentityError::Refused("a secret cannot expire in the past".into()).at("expires_at"));
        }
        let (instance, tenant) = self.account_owner(account).await?;
        let (id, hashed) = (Uuid::now_v7(), secret.hash());
        let store = inline(move |connection, events| {
            let hashed = hashed.clone();
            Box::pin(async move {
                project(connection, events).await?;
                store(connection, account, id, &hashed, expires_at).await
            }) as InlineFuture<'_>
        });
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.secrets_expire = true;
        });
        identity
            .events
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
            .map_err(|error| match error {
                CommandError::Store(Error::Database(sqlx::Error::Database(database)))
                    if database.constraint() == Some("service_secrets_secret_hash_key") =>
                {
                    IdentityError::Exists("the secret").at("secret")
                }
                error => command_error(error, None),
            })?;
        Ok(id)
    }

    pub async fn remove_service_secret(&self, account: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            service(state)?;
            if !state.service_secrets.contains(&id) {
                return Err(IdentityError::NotFound("the secret").at("secret"));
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
        .await?;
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
               AND a.kind = 'service' AND a.active AND t.active AND t.instance_id = $3
               AND (s.expires_at IS NULL OR s.expires_at > now())
             RETURNING a.tenant_id, s.id",
            token::hash(secret),
            account,
            instance,
        )
        .fetch_optional(self.pool())
        .await?;
        match row {
            Some(row) => {
                crate::recognised::mark();
                Ok(ServicePrincipal { account, secret: row.id, tenant: row.tenant_id })
            }
            None => Err(IdentityError::InvalidCredentials),
        }
    }

    /// Whether `account` is an active service account (for tokens issued to it, checked again on use).
    pub async fn active_service(&self, account: Uuid) -> Result<Option<Uuid>> {
        sqlx::query_scalar!(
            "SELECT a.tenant_id FROM accounts a JOIN tenants t ON t.id = a.tenant_id
             WHERE a.id = $1 AND a.kind = 'service' AND a.active AND t.active",
            account
        )
        .fetch_optional(self.pool())
        .await
        .map_err(IdentityError::from)
    }

    // Administration: the permission `accounts.manage` to change, `directory.read` to list.

    pub async fn admin_add_service(&self, admin: &Admin, name: &str) -> Result<Uuid> {
        admin.require(Permission::AccountsManage)?;
        self.acting(admin, Permission::AccountsManage).add_service(admin.tenant(), name, &admin.creator()).await
    }

    pub async fn admin_service_accounts(&self, admin: &Admin, page: &Page) -> Result<Paged<ServiceAccountInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.service_accounts_page(admin.tenant(), page).await
    }

    pub async fn admin_service_account(&self, admin: &Admin, account: Uuid) -> Result<ServiceAccountInfo> {
        admin.require(Permission::DirectoryRead)?;
        self.service_account(admin.tenant(), account).await
    }

    /// The service account, and the identity to change its secrets with: whoever sets one can act as the account, so
    /// that needs everything the account holds.
    async fn over_service(&self, admin: &Admin, account: Uuid) -> Result<Self> {
        self.managed_service(admin, account).await?;
        self.over_account(admin, account).await
    }

    pub(crate) async fn managed_service(&self, admin: &Admin, account: Uuid) -> Result<()> {
        let info = self.managed_account(admin, account).await?;
        if !info.service {
            return Err(IdentityError::NotFound("the service account"));
        }
        Ok(())
    }

    /// The identity to add a secret with.
    async fn giving_secrets(&self, admin: &Admin, account: Uuid) -> Result<Self> {
        // A program does not prolong its own access: its secret comes from a person or another account.
        if admin.is_service() && admin.account() == account {
            return Err(IdentityError::Refused("a service account cannot add secrets to itself".into()));
        }
        self.over_service(admin, account).await
    }

    pub async fn admin_add_service_secret(
        &self,
        admin: &Admin,
        account: Uuid,
        expires_at: Option<Timestamp>,
    ) -> Result<(Uuid, String)> {
        let identity = self.giving_secrets(admin, account).await?;
        identity.add_service_secret(account, expires_at, &admin.creator()).await
    }

    /// The same with a secret the administrator chose.
    pub async fn admin_add_chosen_service_secret(
        &self,
        admin: &Admin,
        account: Uuid,
        secret: &str,
        expires_at: Option<Timestamp>,
    ) -> Result<Uuid> {
        let identity = self.giving_secrets(admin, account).await?;
        let secret = Token::chosen(SECRET_PREFIX, secret).at("secret")?;
        identity.add_chosen_service_secret(account, &secret, expires_at, &admin.creator()).await
    }

    pub async fn admin_remove_service_secret(&self, admin: &Admin, account: Uuid, id: Uuid) -> Result<()> {
        let identity = self.over_service(admin, account).await?;
        identity.remove_service_secret(account, id, &admin.creator()).await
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
            kernoid_codec::base64::hex::encode(token::hash("kss1.secret")),
            "82fc15da3325e0b50ec35970f36177b8c1cdc6b3fa407f7e3b288436da862f47"
        );
    }

    #[test]
    fn secrets_carry_their_prefix_and_256_bits() {
        let secret = Token::generate(SECRET_PREFIX).unwrap();
        assert!(secret.expose().starts_with(SECRET_PREFIX));
        assert_eq!(secret.expose().len(), SECRET_PREFIX.len() + 43);
        assert_ne!(secret.expose(), Token::generate(SECRET_PREFIX).unwrap().expose());
    }
}
