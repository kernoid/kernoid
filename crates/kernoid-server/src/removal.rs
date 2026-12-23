// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deleting accounts and tenants for good (KPR 0024, 4), put together for the APIs, the command line and the worker: the
//! identity decides and frees the names ([`kernoid_accounts`]), privacy refuses what is held and erases what was kept
//! (KPR 0020, 4.3), and the worker clears what a tenant leaves behind. There is no second way to erase: an account that is
//! deleted goes through the same request and the same stores as one whose person asked for it.
//!
//! A deletion is accepted in one transaction, with the job that carries it out. What a crash interrupts goes on with the
//! next run of the schedule, since everything still to do can be read from the database.

use jiff::Timestamp;
use kernoid_accounts::{
    Identity, IdentityError,
    role::{Admin, Permission},
};
use kernoid_platform::{
    jobs::{Queue, kernoid_jobs::NewJob, schedule_key},
    privacy::{Privacy, PrivacyError, Progress},
};
use kernoid_store::{
    events::{Error, InlineFuture},
    garbage,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{jobs::stores::PRIVACY_REQUESTS, stores::Stores};

/// Who the worker's own steps are written by.
const WORKER: &str = "system";
/// Accounts of a deleted tenant whose erasure begins in one round.
const ACCOUNTS: i64 = 500;

/// A refusal of privacy as the command it is part of tells it.
fn passed(error: PrivacyError) -> Error {
    match error {
        PrivacyError::Refused(reason) => Error::Refused(Box::new(IdentityError::Refused(reason))),
        PrivacyError::Events(error) => error,
        PrivacyError::Database(error) => Error::Database(error),
        other => Error::Database(sqlx::Error::Protocol(other.to_string())),
    }
}

/// Has the worker look at the privacy requests as soon as it can, never beside the schedule's own run.
async fn wake_worker(connection: &mut PgConnection, db: &PgPool) -> Result<(), Error> {
    let job = NewJob::new(PRIVACY_REQUESTS, serde_json::Value::Null).exclusive(schedule_key(PRIVACY_REQUESTS));
    Queue::new(db.clone())
        .add(connection, job)
        .await
        .map_err(|error| Error::Database(sqlx::Error::Protocol(error.to_string())))?;
    Ok(())
}

/// What runs last in the transaction that deletes an account: refused while a hold covers something of it, and its
/// erasure begins.
fn erasing(
    privacy: &Privacy,
    (instance, tenant): (Uuid, Uuid),
    account: Uuid,
    by: &str,
) -> impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static {
    let (privacy, by) = (privacy.clone(), by.to_owned());
    move |connection| {
        let (privacy, by) = (privacy.clone(), by.clone());
        Box::pin(async move {
            let subject = account.to_string();
            privacy.refuse_held(connection, instance, tenant, Some(&subject)).await.map_err(passed)?;
            privacy.begin_erasure(connection, instance, tenant, &subject, &by).await.map_err(passed)?;
            wake_worker(connection, privacy.events().pool()).await
        })
    }
}

/// The same for a tenant: any hold in it refuses. The erasures of its accounts begin with the worker's next round.
fn clearing(
    privacy: &Privacy,
    instance: Uuid,
    tenant: Uuid,
) -> impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static {
    let privacy = privacy.clone();
    move |connection| {
        let privacy = privacy.clone();
        Box::pin(async move {
            privacy.refuse_held(connection, instance, tenant, None).await.map_err(passed)?;
            wake_worker(connection, privacy.events().pool()).await
        })
    }
}

/// Deletes an account of the tenant administered – with `service`, only a service account.
pub(crate) async fn admin_remove_account(
    identity: &Identity,
    privacy: &Privacy,
    admin: &Admin,
    account: Uuid,
    service: bool,
) -> Result<(), IdentityError> {
    let begin = erasing(privacy, (admin.instance(), admin.tenant()), account, &admin.creator());
    if service {
        identity.admin_remove_service_account(admin, account, begin).await
    } else {
        identity.admin_remove_account(admin, account, begin).await
    }
}

/// Deletes a tenant of the instance administered.
pub(crate) async fn admin_remove_tenant(
    identity: &Identity,
    privacy: &Privacy,
    admin: &Admin,
    tenant: Uuid,
    with_content: bool,
) -> Result<(), IdentityError> {
    admin.require(Permission::TenantsManage)?;
    identity.admin_remove_tenant(admin, tenant, with_content, clearing(privacy, admin.instance(), tenant)).await
}

/// Deletes an account, for the operator.
pub async fn remove_account(
    identity: &Identity,
    privacy: &Privacy,
    account: Uuid,
    by: &str,
) -> Result<(), IdentityError> {
    let tenant = identity.account(account).await?.tenant;
    let instance = identity.tenant_instance(tenant).await?;
    identity.remove_account(account, by, erasing(privacy, (instance, tenant), account, by)).await
}

/// Deletes a tenant, for the operator.
pub async fn remove_tenant(
    identity: &Identity,
    privacy: &Privacy,
    tenant: Uuid,
    with_content: bool,
    by: &str,
) -> Result<(), IdentityError> {
    let instance = identity.tenant_instance(tenant).await?;
    identity.remove_tenant(instance, tenant, with_content, by, clearing(privacy, instance, tenant)).await
}

/// Why the worker could not clear a deleted tenant; it tries again.
#[derive(Debug, thiserror::Error)]
pub enum ClearError {
    #[error(transparent)]
    Privacy(#[from] PrivacyError),
    #[error(transparent)]
    Garbage(#[from] garbage::GarbageError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// One run of the worker: the accounts of deleted tenants are given to privacy, every request that is due goes on, and
/// tenants of which nothing is left to erase are cleared.
pub async fn run(stores: &Stores, privacy: &Privacy) -> Result<Progress, ClearError> {
    while erase_accounts(stores, privacy).await? == ACCOUNTS as usize {}
    let progress = privacy.run_due(Timestamp::now()).await?;
    let ready = sqlx::query_scalar!(
        "SELECT t.id FROM tenants t
         WHERE t.removed_at IS NOT NULL AND t.cleared_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.tenant_id = t.id
                             AND NOT EXISTS (SELECT 1 FROM privacy_requests r
                                             WHERE r.owner = t.id AND r.subject = a.id::text AND r.kind = 'erase'
                                               AND r.state = 'done'))
         ORDER BY t.id",
    )
    .fetch_all(&stores.db)
    .await?;
    for tenant in ready {
        // The others are not to wait for one that fails.
        if let Err(error) = clear_tenant(stores, tenant).await {
            tracing::warn!(%tenant, %error, "clearing a deleted tenant failed; it is tried again");
        }
    }
    Ok(progress)
}

/// Begins to erase accounts of deleted tenants, of whatever kind; returns how many.
async fn erase_accounts(stores: &Stores, privacy: &Privacy) -> Result<usize, ClearError> {
    let due = sqlx::query!(
        "SELECT a.id, a.tenant_id, t.instance_id FROM accounts a JOIN tenants t ON t.id = a.tenant_id
         WHERE t.removed_at IS NOT NULL AND t.cleared_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM privacy_requests r
                           WHERE r.owner = t.id AND r.subject = a.id::text AND r.kind = 'erase'
                             AND r.state IN ('erasing', 'restricted', 'done'))
         ORDER BY a.id LIMIT $1",
        ACCOUNTS,
    )
    .fetch_all(&stores.db)
    .await?;
    for account in &due {
        let mut tx = stores.db.begin().await?;
        privacy.begin_erasure(&mut tx, account.instance_id, account.tenant_id, &account.id.to_string(), WORKER).await?;
        tx.commit().await?;
    }
    Ok(due.len())
}

/// Removes what a deleted tenant still has once its accounts are erased, its keys last: with them goes whatever a backup
/// of the object storage alone still holds.
async fn clear_tenant(stores: &Stores, tenant: Uuid) -> Result<(), ClearError> {
    let db = &stores.db;
    #[cfg(feature = "relay")]
    {
        let relay = stores.relay().map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
        let spaces =
            sqlx::query_scalar!("SELECT space FROM relay_spaces WHERE tenant_id = $1", tenant).fetch_all(db).await?;
        for space in spaces {
            relay.remove_space(tenant, &space).await?;
        }
    }
    #[cfg(feature = "data")]
    stores.mail().remove_queue(tenant).await.map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    let mut tx = db.begin().await?;
    sqlx::query!("DELETE FROM dkim_keys WHERE tenant_id = $1", tenant).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM jitsi_rooms WHERE tenant_id = $1", tenant).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM privacy_consent_texts WHERE owner = $1", tenant).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM privacy_retention WHERE owner = $1", tenant).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM privacy_settings WHERE owner = $1", tenant).execute(&mut *tx).await?;
    garbage::sooner(&mut tx, tenant, "").await?;
    tx.commit().await?;
    while garbage::collect(db, &stores.blobs, 500).await? > 0 {}
    let mut tx = db.begin().await?;
    sqlx::query!(
        "DELETE FROM tenant_keys WHERE tenant_id = $1
           AND EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND removed_at IS NOT NULL)",
        tenant,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!("UPDATE tenants SET cleared_at = now() WHERE id = $1 AND removed_at IS NOT NULL", tenant)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(%tenant, "a deleted tenant is cleared");
    Ok(())
}
