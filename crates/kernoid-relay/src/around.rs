// SPDX-License-Identifier: AGPL-3.0-or-later
//! What is around a relay: an installation of kernoid, with its tenants, accounts, vaults and object storage – or
//! nothing, for a relay alone. Only here does the relay read tables that are not its own.

use std::time::Instant;

use axum::body::Bytes;
use kernoid_db::{Object, Tx, Value, op};
use kernoid_privacy::holder::{HolderError, Subject};
use kernoid_store::{
    BlobStore, PgPool, garbage,
    subject::{Person, person},
};
use uuid::Uuid;

use crate::{RelayError, tables, unavailable};

/// Originals up to this size stay in kernoid's database; larger ones go to object storage.
const INLINE: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) enum Around {
    Kernoid {
        pool: PgPool,
        blobs: BlobStore,
    },
    /// Everything is in the relay's own tables. `quota` is what a tenant's spaces may take together, in bytes.
    Nothing {
        quota: Option<i64>,
    },
}

/// Where the bytes of an original are.
#[derive(Debug, Clone)]
pub(crate) enum Place {
    Here(Vec<u8>),
    Object(String),
}

impl Around {
    /// What a tenant's spaces may take together (`tenant.relay_quota_set`).
    pub async fn quota(&self, tenant: Uuid) -> Result<Option<i64>, RelayError> {
        match self {
            Self::Kernoid { pool, .. } => {
                Ok(sqlx::query_scalar!("SELECT relay_quota FROM tenants WHERE id = $1", tenant)
                    .fetch_optional(pool)
                    .await?
                    .flatten())
            }
            Self::Nothing { quota } => Ok(*quota),
        }
    }

    /// Whether a space is a vault, and `account` or its tenant deactivated.
    pub async fn deactivated(&self, space: &str, account: Uuid) -> Result<bool, RelayError> {
        let Self::Kernoid { pool, .. } = self else { return Ok(false) };
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM accounts a JOIN tenants t ON t.id = a.tenant_id
                              WHERE a.id = $1 AND NOT (a.active AND t.active)
                                AND EXISTS (SELECT 1 FROM file_nodes WHERE space_id = $2)) AS "deactivated!""#,
            account,
            space,
        )
        .fetch_one(pool)
        .await?)
    }

    /// The account whose file store has the space as a vault.
    pub async fn vault_of(&self, space: &str) -> Result<Option<Uuid>, HolderError> {
        let Self::Kernoid { pool, .. } = self else { return Ok(None) };
        sqlx::query_scalar!("SELECT account_id FROM file_nodes WHERE space_id = $1 LIMIT 1", space)
            .fetch_optional(pool)
            .await
            .map_err(HolderError::new)
    }

    /// The account and tenant a subject names. A relay alone has no accounts to look at: whoever founds its spaces
    /// says who they are.
    pub async fn person(&self, subject: &Subject) -> Result<Person, HolderError> {
        match self {
            Self::Kernoid { pool, .. } => person(pool, subject).await,
            Self::Nothing { .. } => match (Uuid::parse_str(&subject.owner), Uuid::parse_str(&subject.id)) {
                (Ok(tenant), Ok(account)) => Ok(Person { tenant, account }),
                _ => Err(HolderError::new("the subject is not an account")),
            },
        }
    }

    /// Puts an original where it is kept, before its row is written: an object is garbage until [`Around::kept`].
    pub async fn place(&self, tenant: Uuid, key: String, body: Bytes) -> Result<Place, RelayError> {
        match self {
            Self::Kernoid { pool, blobs } if body.len() > INLINE => {
                garbage::pending(pool, tenant, &key).await?;
                blobs.put(tenant, &key, body).await?;
                Ok(Place::Object(key))
            }
            _ => Ok(Place::Here(body.to_vec())),
        }
    }

    pub async fn object(&self, tenant: Uuid, key: &str) -> Result<Bytes, RelayError> {
        match self {
            Self::Kernoid { blobs, .. } => Ok(blobs.get(tenant, key).await?),
            Self::Nothing { .. } => {
                tracing::error!(key, "relay: an original in object storage, which a relay alone has not");
                Err(unavailable())
            }
        }
    }
}

/// Takes an object back from the garbage, in the transaction that needs it (as `kernoid_store::garbage::keep`). `began`
/// is a moment before the transaction: the database counts from its beginning. False if there is no mark, or the object
/// may be gone before the transaction is committed – which must not be, then.
pub(crate) async fn keep(tx: &mut Tx<'_>, tenant: Uuid, key: &str, began: Instant) -> Result<bool, kernoid_db::Error> {
    let later = garbage::MARGIN.unsigned_abs() + began.elapsed();
    let mark = tables::garbage().at([Value::from(tenant), key.into()]);
    tx.remove(mark.when(op::above("due_at", op::from_now(later)))).await
}

/// Marks objects as garbage now, in the transaction that no longer needs them (as `kernoid_store::garbage::mark_now`).
pub(crate) async fn discard(tx: &mut Tx<'_>, tenant: Uuid, keys: &[String]) -> Result<(), kernoid_db::Error> {
    for key in keys {
        let mark = Object::new().set("tenant_id", tenant).set("key", key.as_str()).set("due_at", op::now());
        tx.put_when(tables::garbage(), mark, op::above("due_at", op::now())).await?;
    }
    Ok(())
}
