// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tokens with which a service account administers (KPR 0024, 6): issued by the client credentials grant for the
//! scope `urn:kernoid:admin`, accepted by the REST and GraphQL administration and by nothing else.
//!
//! A token is opaque and kept only as its SHA-256; it says who acts and to what it is restricted, never what is
//! allowed: that is read from the account's roles at every request. It hangs on the secret it was issued for, so that
//! removing the secret, deactivating the account or its tenant, or taking a role back works at once, not when the
//! token runs out.

use std::{collections::BTreeSet, time::Duration};

use jiff::Timestamp;
use kernoid_crypt::secret::{self, lookup_hash};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    guard::MAX_INSTANCE_SECRET_DAYS,
    role::{Permission, Restriction},
};

/// The prefix of these tokens, so that a leaked one is recognised and no other check takes one for its own.
pub const PREFIX: &str = "ksa1.";
/// How long a token is valid. Nothing renews one; the client asks for another with its secret.
pub const LIFETIME: Duration = Duration::from_secs(15 * 60);

/// A new token – shown once.
#[derive(Clone, PartialEq, Eq)]
pub struct NewAdminToken {
    pub token: String,
    pub expires_in: Duration,
}

impl std::fmt::Debug for NewAdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAdminToken").field("expires_in", &self.expires_in).finish_non_exhaustive()
    }
}

/// Whose a valid token is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminToken {
    pub id: Uuid,
    pub account: Uuid,
    /// The tenant the account belongs to.
    pub tenant: Uuid,
    pub restriction: Restriction,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Whether token `id` still counts: not expired nor revoked, its secret there and unexpired, account and tenant active.
pub(crate) async fn valid(
    connection: &mut PgConnection,
    id: Uuid,
) -> std::result::Result<bool, kernoid_store::events::Error> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM service_admin_tokens k
               JOIN service_secrets s ON s.id = k.secret_id
               JOIN accounts a ON a.id = s.account_id
               JOIN tenants t ON t.id = a.tenant_id
               WHERE k.id = $1 AND k.expires_at > now() AND (s.expires_at IS NULL OR s.expires_at > now())
                 AND a.kind = 'service' AND a.active AND t.active) AS "valid!""#,
        id,
    )
    .fetch_one(connection)
    .await?)
}

impl Identity {
    /// Issues a token for administration to the service account `client_id` with its `secret`. Refused if the account
    /// administers nothing within the restriction, or if it holds an instance role and its secret does not expire.
    pub async fn issue_admin_token(
        &self,
        instance: Uuid,
        client_id: &str,
        secret: &str,
        restriction: Restriction,
    ) -> Result<NewAdminToken> {
        let service = self.authenticate_service(instance, client_id, secret).await?;
        let target = restriction.tenant.unwrap_or(service.tenant);
        let held = self.rights(target, service.account).await?;
        if held.restricted(&restriction, target).all().is_empty() {
            return Err(IdentityError::Refused("the service account administers nothing within this scope".into()));
        }
        let lasting = sqlx::query_scalar!(
            r#"SELECT (s.expires_at IS NULL OR s.expires_at > s.created_at + make_interval(days => $2)) AS "lasting!"
               FROM service_secrets s WHERE s.id = $1"#,
            service.secret,
            MAX_INSTANCE_SECRET_DAYS,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidCredentials)?;
        let own = self.rights(service.tenant, service.account).await?;
        if lasting && !(own.instance.is_empty() && own.everywhere.is_empty()) {
            return Err(IdentityError::Refused(format!(
                "a service account with an instance role needs a secret that expires, within \
                 {MAX_INSTANCE_SECRET_DAYS} days"
            )));
        }
        let token = format!("{PREFIX}{}", secret::token()?);
        let permissions: Option<Vec<String>> =
            restriction.permissions.map(|names| names.iter().map(ToString::to_string).collect());
        sqlx::query!(
            "INSERT INTO service_admin_tokens (id, token_hash, secret_id, tenant_id, permissions, expires_at)
             VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
            Uuid::now_v7(),
            &lookup_hash(&token)[..],
            service.secret,
            restriction.tenant,
            permissions.as_deref(),
            LIFETIME.as_secs_f64(),
        )
        .execute(self.pool())
        .await?;
        tracing::info!(account = %service.account, tenant = %service.tenant, "a service account got a token to administer");
        Ok(NewAdminToken { token, expires_in: LIFETIME })
    }

    /// A valid token at `instance`, if it is one.
    pub async fn admin_token(&self, instance: Uuid, token: &str) -> Result<Option<AdminToken>> {
        if !token.starts_with(PREFIX) {
            return Ok(None);
        }
        // Found by the hash of 256 random bits: the lookup tells nothing by timing.
        let row = sqlx::query!(
            r#"SELECT k.id, k.tenant_id AS "only?", k.permissions, k.created_at, k.expires_at, a.id AS account, a.tenant_id
               FROM service_admin_tokens k
               JOIN service_secrets s ON s.id = k.secret_id
               JOIN accounts a ON a.id = s.account_id
               JOIN tenants t ON t.id = a.tenant_id
               WHERE k.token_hash = $1 AND t.instance_id = $2 AND k.expires_at > now()
                 AND (s.expires_at IS NULL OR s.expires_at > now())
                 AND a.kind = 'service' AND a.active AND t.active"#,
            &lookup_hash(token)[..],
            instance,
        )
        .fetch_optional(self.pool())
        .await?;
        if row.is_some() {
            crate::recognised::mark();
        }
        Ok(row.map(|row| AdminToken {
            id: row.id,
            account: row.account,
            tenant: row.tenant_id,
            restriction: Restriction {
                tenant: row.only,
                // A permission this version no longer knows allows nothing.
                permissions: row.permissions.map(|names| {
                    names.iter().filter_map(|name| name.parse::<Permission>().ok()).collect::<BTreeSet<_>>()
                }),
            },
            issued_at: row.created_at.to_jiff(),
            expires_at: row.expires_at.to_jiff(),
        }))
    }

    /// Ends a token of `account`; one that is not its own, or none, changes nothing.
    pub async fn revoke_admin_token(&self, account: Uuid, token: &str) -> Result<()> {
        sqlx::query!(
            "DELETE FROM service_admin_tokens k USING service_secrets s
             WHERE k.token_hash = $1 AND s.id = k.secret_id AND s.account_id = $2",
            &lookup_hash(token)[..],
            account,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }
}
