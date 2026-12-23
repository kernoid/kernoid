// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deferred issuance (KPR 0022, 10.2) and the revocation of what inactive accounts hold (10.4).
//!
//! A credential type with `approval` issues nothing at the credential endpoint: the request – its checked proofs'
//! keys, the account, the format – waits as a row of `credential_deferred`, and the wallet gets a `transaction_id`
//! and an `interval` (OpenID4VCI 1.0, 8.3). An administrator approves or declines it; the wallet asks the deferred
//! credential endpoint (9) with the same DPoP-bound access token – which serves this transaction alone – and gets the
//! credentials once approved (signed then, with the account's claims of that moment), `credential_request_denied`
//! once declined, the same `transaction_id` again while it waits, and `invalid_transaction_id` for one that is
//! unknown, answered or expired.
//!
//! A deactivated or erased account's issued credentials are revoked by the worker's schedule
//! `kernoid.credentials.revoke_inactive` (status `INVALID` – final: they stay revoked if the account is active
//! again), and its waiting requests are declined.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use kernoid_accounts::{InstanceInfo, role::Admin, role::Permission};
use kernoid_credentials::{
    openid4vci::{self, VciError},
    status,
};
use kernoid_crypt::{jose::PublicKey, secret};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    issuer::{Issuance, Issued, WalletError, WalletResult},
    not_found, now, refused,
};
use crate::{Oidc, OidcError, Result, internal};

/// How long a request may wait for an administrator.
pub const DEFERRED_LIFETIME: i64 = 7 * 24 * 3600;
/// How often a wallet should ask again, in seconds (OpenID4VCI 1.0, 8.3).
pub const INTERVAL: u32 = 60;
/// Who revokes the credentials of inactive accounts.
pub const REVOKER: &str = "system:credentials";

fn hash(text: &str) -> Vec<u8> {
    secret::lookup_hash(text).to_vec()
}

/// A credential request waiting for an administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredInfo {
    pub id: Uuid,
    pub account: Uuid,
    pub credential_type: Uuid,
    pub format: String,
    /// How many credentials it asks for (one per holder key).
    pub count: u32,
    /// `pending`, `approved` or `declined`.
    pub state: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Keeps a credential request of a type that needs approval; gives the wallet its transaction (8.3).
pub(crate) async fn defer_credentials(
    connection: &mut PgConnection,
    issuance: &Issuance<'_>,
    keys: &[PublicKey],
    token: &str,
    thumbprint: &[u8],
) -> WalletResult<Issued> {
    let transaction = secret::token_of(32).map_err(OidcError::from)?;
    let holder_keys = Value::Array(keys.iter().map(PublicKey::to_jwk).collect());
    let expires = Timestamp::from_second(now() + DEFERRED_LIFETIME).map_err(internal)?;
    sqlx::query!(
        "INSERT INTO credential_deferred (id, instance_id, tenant_id, account_id, type_id, format, holder_keys,
             transaction_hash, token_hash, dpop_thumbprint, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        Uuid::now_v7(),
        issuance.instance.id,
        issuance.tenant,
        issuance.account,
        issuance.t.id,
        issuance.format,
        holder_keys,
        hash(&transaction),
        hash(token),
        thumbprint,
        expires.to_sqlx(),
    )
    .execute(connection)
    .await
    .map_err(internal)?;
    Ok(Issued::Deferred(openid4vci::deferred_response(&transaction, INTERVAL)))
}

impl Oidc {
    /// The deferred credential endpoint (OpenID4VCI 1.0, 9): the credentials of an approved request, issued now.
    pub async fn deferred_credentials(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        authorization: Option<&str>,
        dpop: Option<&str>,
        body: &Value,
    ) -> WalletResult<Issued> {
        let issuer = self.credential_issuer(instance, tenant);
        let token = authorization
            .and_then(|a| a.strip_prefix("DPoP "))
            .ok_or_else(|| WalletError::new(401, "invalid_token", "the access token is unknown or expired"))?;
        let thumbprint = self.dpop(dpop, "POST", &format!("{issuer}/deferred_credential"), Some(token)).await?;
        let transaction = openid4vci::read_deferred_request(body)?;
        let row = sqlx::query!(
            "SELECT id, account_id, type_id, format, holder_keys, token_hash, dpop_thumbprint, state
             FROM credential_deferred
             WHERE transaction_hash = $1 AND instance_id = $2 AND tenant_id = $3 AND expires_at > now()",
            hash(&transaction),
            instance.id,
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or(VciError::InvalidTransactionId)?;
        // The token and its DPoP key are the ones that asked: another wallet holding the id gets nothing.
        if !secret::eq(&row.token_hash, &hash(token)) || !secret::eq(&row.dpop_thumbprint, &thumbprint) {
            return Err(WalletError::new(401, "invalid_token", "the access token is unknown or expired"));
        }
        match row.state.as_str() {
            "pending" => return Ok(Issued::Deferred(openid4vci::deferred_response(&transaction, INTERVAL))),
            "declined" => {
                self.forget_deferred(row.id).await?;
                return Err(VciError::Denied.into());
            }
            _ => {}
        }
        let keys = row
            .holder_keys
            .as_array()
            .ok_or_else(|| internal("holder keys"))?
            .iter()
            .map(PublicKey::from_jwk)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(internal)?;
        let t = self.credential_type(tenant, row.type_id).await.ok();
        // The type is gone, or the account was deactivated meanwhile: nothing is issued, and the transaction ends.
        let issuance = match &t {
            Some(t) => match self.prepare_issuance(instance, tenant, row.account_id, t, &row.format).await {
                Ok(issuance) => Some(issuance),
                Err(OidcError::Internal(error)) => return Err(OidcError::Internal(error).into()),
                Err(_) => None,
            },
            None => None,
        };
        let Some(issuance) = issuance else {
            self.forget_deferred(row.id).await?;
            return Err(VciError::Denied.into());
        };
        // Answered once, with the credentials: if issuing fails, the wallet may ask again.
        let mut transaction = self.pool().begin().await.map_err(internal)?;
        let ended = sqlx::query!("DELETE FROM credential_deferred WHERE id = $1", row.id)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        if ended.rows_affected() == 0 {
            return Err(VciError::InvalidTransactionId.into());
        }
        let credentials = self.issue_to_keys(&mut transaction, &issuance, &keys).await?;
        transaction.commit().await.map_err(internal)?;
        Ok(Issued::Now(openid4vci::credential_response(&credentials, None)))
    }

    async fn forget_deferred(&self, id: Uuid) -> Result<()> {
        sqlx::query!("DELETE FROM credential_deferred WHERE id = $1", id)
            .execute(self.pool())
            .await
            .map_err(internal)
            .map(drop)
    }

    /// A tenant's waiting and decided requests, newest first.
    pub async fn deferred_requests(&self, tenant: Uuid, account: Option<Uuid>) -> Result<Vec<DeferredInfo>> {
        let rows = sqlx::query!(
            r#"SELECT id, account_id, type_id, format, jsonb_array_length(holder_keys) AS "count!", state, created_at,
                   expires_at
               FROM credential_deferred
               WHERE tenant_id = $1 AND ($2::uuid IS NULL OR account_id = $2) AND expires_at > now()
               ORDER BY created_at DESC, id DESC"#,
            tenant,
            account,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|r| DeferredInfo {
                id: r.id,
                account: r.account_id,
                credential_type: r.type_id,
                format: r.format,
                count: r.count as u32,
                state: r.state,
                created_at: r.created_at.to_jiff(),
                expires_at: r.expires_at.to_jiff(),
            })
            .collect())
    }

    /// Approves or declines a waiting request of the tenant.
    pub async fn decide_deferred(&self, tenant: Uuid, id: Uuid, approve: bool) -> Result<()> {
        let decided = sqlx::query!(
            "UPDATE credential_deferred SET state = $3, decided_at = now()
             WHERE id = $1 AND tenant_id = $2 AND state = 'pending' AND expires_at > now()",
            id,
            tenant,
            if approve { "approved" } else { "declined" },
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        if decided.rows_affected() == 0 {
            return Err(not_found("the waiting request"));
        }
        Ok(())
    }

    /// Revokes the issued credentials of every deactivated or erased account and declines their waiting requests
    /// (KPR 0022, 10.4); gives how many credentials were revoked.
    pub async fn revoke_inactive_credentials(&self) -> Result<usize> {
        sqlx::query!(
            "UPDATE credential_deferred d SET state = 'declined', decided_at = now()
             FROM accounts a WHERE a.id = d.account_id AND NOT a.active AND d.state <> 'declined'"
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        let rows = sqlx::query!(
            "SELECT c.id, c.tenant_id FROM issued_credentials c JOIN accounts a ON a.id = c.account_id
             WHERE NOT a.active AND c.status <> $1 AND c.expires_at > now()
             ORDER BY c.issued_at LIMIT 1000",
            i16::from(status::INVALID),
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        for row in &rows {
            self.set_issued_status(row.tenant_id, row.id, status::INVALID, REVOKER).await?;
        }
        Ok(rows.len())
    }

    // ---- Administration ----

    pub async fn admin_deferred_requests(&self, admin: &Admin, account: Option<Uuid>) -> Result<Vec<DeferredInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.deferred_requests(admin.tenant(), account).await
    }

    pub async fn admin_decide_deferred(&self, admin: &Admin, id: Uuid, approve: bool) -> Result<()> {
        admin.require(Permission::AccountsManage)?;
        let request = self
            .deferred_requests(admin.tenant(), None)
            .await?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| not_found("the waiting request"))?;
        if request.state != "pending" {
            return Err(refused("the request was decided"));
        }
        self.identity.weaker_account(admin, request.account).await?;
        self.decide_deferred(admin.tenant(), id, approve).await
    }
}
