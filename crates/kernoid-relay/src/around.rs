// SPDX-License-Identifier: AGPL-3.0-or-later
//! What is around a relay: an installation of kernoid, with its tenants, accounts, vaults and object storage – or
//! nothing, for a relay alone. Only here does the relay read tables that are not its own.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::body::Bytes;
use kernoid_blob::objects::Objects;
use kernoid_db::{Changes, Collection, Db, Object, Tx, Value, op};
#[cfg(feature = "installation")]
use kernoid_privacy::holder::{HolderError, Subject};
#[cfg(feature = "installation")]
use kernoid_store::{
    BlobStore, PgPool, garbage,
    subject::{Person, person},
};
use uuid::Uuid;

use crate::{RelayError, tables, unavailable};

/// Originals up to this size stay in the database; larger ones go to object storage, where there is one.
const INLINE: usize = 64 * 1024;

/// How long an object may wait for the transaction that needs it, and how much of that must be left when it comes –
/// as in kernoid's stores (`kernoid_store::garbage`).
const PENDING: Duration = Duration::from_secs(60 * 60);
const MARGIN: Duration = Duration::from_secs(10 * 60);
#[cfg(feature = "installation")]
const _: () = assert!(
    PENDING.as_secs() as i64 == garbage::PENDING.as_secs() && MARGIN.as_secs() as i64 == garbage::MARGIN.as_secs()
);
/// How long an object that could not be removed waits for the next attempt.
const AGAIN: Duration = Duration::from_secs(30 * 60);

/// What spaces may take on a relay alone.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Limits {
    /// The spaces of a tenant together, in bytes.
    pub tenant: Option<i64>,
    /// One space, in bytes.
    pub space: Option<i64>,
    /// How many spaces a tenant has.
    pub spaces: Option<u32>,
}

#[derive(Debug, Clone)]
pub(crate) enum Around {
    #[cfg(feature = "installation")]
    Kernoid { pool: PgPool, blobs: BlobStore },
    /// Everything is in the relay's own tables – but large originals, where it was given `objects`.
    Nothing { limits: Limits, objects: Option<Arc<dyn Objects>> },
}

/// Where the bytes of an original are.
#[derive(Debug, Clone)]
pub(crate) enum Place {
    Here(Vec<u8>),
    Object(String),
}

impl Around {
    /// The limits of a relay alone, which are kept in the transaction that writes; none in kernoid.
    pub fn limits(&self) -> Option<Limits> {
        match self {
            #[cfg(feature = "installation")]
            Self::Kernoid { .. } => None,
            Self::Nothing { limits, .. } => Some(*limits),
        }
    }

    /// What a tenant's spaces may take together in kernoid (`tenant.relay_quota_set`).
    pub async fn quota(&self, tenant: Uuid) -> Result<Option<i64>, RelayError> {
        match self {
            #[cfg(feature = "installation")]
            Self::Kernoid { pool, .. } => {
                Ok(sqlx::query_scalar!("SELECT relay_quota FROM tenants WHERE id = $1", tenant)
                    .fetch_optional(pool)
                    .await?
                    .flatten())
            }
            Self::Nothing { .. } => {
                let _ = tenant;
                Ok(None)
            }
        }
    }

    /// Whether a space is a vault, and `account` or its tenant deactivated.
    pub async fn deactivated(&self, space: &str, account: Uuid) -> Result<bool, RelayError> {
        match self {
            #[cfg(feature = "installation")]
            Self::Kernoid { pool, .. } => Ok(sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM accounts a JOIN tenants t ON t.id = a.tenant_id
                              WHERE a.id = $1 AND NOT (a.active AND t.active)
                                AND EXISTS (SELECT 1 FROM file_nodes WHERE space_id = $2)) AS "deactivated!""#,
                account,
                space,
            )
            .fetch_one(pool)
            .await?),
            Self::Nothing { .. } => {
                let _ = (space, account);
                Ok(false)
            }
        }
    }

    /// The account whose file store has the space as a vault.
    #[cfg(feature = "installation")]
    pub async fn vault_of(&self, space: &str) -> Result<Option<Uuid>, HolderError> {
        let Self::Kernoid { pool, .. } = self else { return Ok(None) };
        sqlx::query_scalar!("SELECT account_id FROM file_nodes WHERE space_id = $1 LIMIT 1", space)
            .fetch_optional(pool)
            .await
            .map_err(HolderError::new)
    }

    /// The account and tenant a subject names. A relay alone has no accounts to look at: whoever founds its spaces
    /// says who they are.
    #[cfg(feature = "installation")]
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
    pub async fn place(&self, db: &Db, tenant: Uuid, key: String, body: Bytes) -> Result<Place, RelayError> {
        match self {
            Self::Nothing { objects: Some(objects), .. } if body.len() > INLINE => {
                // One that is due already stays so: it may be going right now.
                let mark = mark(tenant, &key).set("due_at", op::from_now(PENDING));
                let sooner = op::above("due_at", op::from_now(PENDING));
                db.put_when(tables::garbage_alone(), mark, sooner).await?;
                objects.put(&key, body).await.map_err(failed)?;
                Ok(Place::Object(key))
            }
            #[cfg(feature = "installation")]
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
            #[cfg(feature = "installation")]
            Self::Kernoid { blobs, .. } => Ok(blobs.get(tenant, key).await?),
            Self::Nothing { objects: Some(objects), .. } => objects.read(key).await.map_err(failed),
            Self::Nothing { objects: None, .. } => {
                tracing::error!(%tenant, key, "relay: an original in object storage, which the relay was not given");
                Err(unavailable())
            }
        }
    }

    /// Where objects wait to be removed.
    fn garbage(&self) -> &'static Arc<Collection> {
        match self {
            #[cfg(feature = "installation")]
            Self::Kernoid { .. } => tables::garbage(),
            Self::Nothing { .. } => tables::garbage_alone(),
        }
    }

    /// Takes an object back from the garbage, in the transaction that needs it (as `kernoid_store::garbage::keep`).
    /// `began` is a moment before the transaction: the database counts from its beginning. False if there is no mark, or
    /// the object may be gone before the transaction is committed – which must not be, then.
    pub async fn keep(
        &self,
        tx: &mut Tx<'_>,
        tenant: Uuid,
        key: &str,
        began: Instant,
    ) -> Result<bool, kernoid_db::Error> {
        let later = MARGIN + began.elapsed();
        let mark = self.garbage().at([Value::from(tenant), key.into()]);
        tx.remove(mark.when(op::above("due_at", op::from_now(later)))).await
    }

    /// Marks objects as garbage now, in the transaction that no longer needs them (as
    /// `kernoid_store::garbage::mark_now`).
    pub async fn discard(&self, tx: &mut Tx<'_>, tenant: Uuid, keys: &[String]) -> Result<(), kernoid_db::Error> {
        for key in keys {
            let mark = mark(tenant, key).set("due_at", op::now());
            tx.put_when(self.garbage(), mark, op::above("due_at", op::now())).await?;
        }
        Ok(())
    }

    /// Removes up to `limit` objects of a relay alone that are due; how many. One that cannot be removed waits and holds
    /// up no other. In kernoid its worker does it.
    pub async fn collect(&self, db: &Db, limit: u32) -> Result<u64, kernoid_db::Error> {
        let Self::Nothing { objects: Some(objects), .. } = self else { return Ok(0) };
        let due = || op::at_most("due_at", op::now());
        let mut removed = 0;
        for row in db.find(self.garbage().by("by_due").when(due()).limit(limit)).await? {
            let (tenant, key): (Uuid, String) = (row.get("tenant_id")?, row.get("key")?);
            let mark = self.garbage().at([Value::from(tenant), key.as_str().into()]).when(due());
            match objects.delete(&key).await {
                // The mark goes after the object: what fails in between is done again.
                Ok(()) => removed += u64::from(db.remove(mark).await?),
                Err(error) => {
                    tracing::warn!(%error, key, "relay: an object could not be removed; trying again later");
                    db.change(mark, Changes::new().set("due_at", op::from_now(AGAIN))).await?;
                }
            }
        }
        Ok(removed)
    }
}

fn mark(tenant: Uuid, key: &str) -> Object {
    Object::new().set("tenant_id", tenant).set("key", key)
}

fn failed(error: kernoid_blob::objects::ObjectError) -> RelayError {
    tracing::error!(%error, "relay: object storage");
    unavailable()
}
