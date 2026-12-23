// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deleting accounts and tenants for good (KPR 0024, 4), put together for the APIs, the command line and the worker: the
//! identity decides and frees the names ([`kernoid_accounts`]), privacy refuses what is held and erases what was kept
//! (KPR 0020, 4.3), and the worker clears what a tenant leaves behind. There is no second way to erase: an account that is
//! deleted goes through the same request and the same stores as one whose person asked for it.
//!
//! A deletion is accepted in one transaction, with the job that carries it out. What a crash interrupts goes on with the
//! next run of the schedule, since everything still to do can be read from the database.

use std::collections::{BTreeMap, BTreeSet};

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

use crate::{AppState, errors::Answer, jobs::stores::PRIVACY_REQUESTS, stores::Stores};

/// Who the worker's own steps are written by.
const WORKER: &str = "system";
/// Accounts of a deleted tenant whose erasure begins in one round.
const ACCOUNTS: i64 = 500;
/// Tenants looked at in one go.
const TENANTS: i64 = 1000;

/// A refusal of privacy as the command it is part of tells it.
fn passed(error: PrivacyError) -> Error {
    match error {
        PrivacyError::Refused(reason) => Error::Refused(Box::new(IdentityError::Refused(reason))),
        PrivacyError::Events(error) => error,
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

/// Has the worker look at the privacy requests now, after one was made or a hold lifted. If it cannot be asked, the
/// schedule does it a few minutes later.
pub async fn carry_on(db: &PgPool) {
    let woken = async { wake_worker(&mut *db.acquire().await?, db).await };
    if let Err(error) = woken.await {
        tracing::warn!(%error, "the worker was not woken for a privacy request");
    }
}

/// What runs last in the transaction that deletes an account: refused while a hold covers something of it, and its
/// erasure begins.
fn erasing(
    identity: &Identity,
    privacy: &Privacy,
    (instance, tenant): (Uuid, Uuid),
    account: Uuid,
    by: &str,
) -> impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static {
    let (db, privacy, by) = (identity.events().pool().clone(), privacy.clone(), by.to_owned());
    move |connection| {
        let (db, privacy, by) = (db.clone(), privacy.clone(), by.clone());
        Box::pin(async move {
            let subject = account.to_string();
            privacy.refuse_held(&mut *connection, instance, tenant, Some(&subject)).await.map_err(passed)?;
            privacy.begin_erasure(&mut *connection, instance, tenant, &subject, &by).await.map_err(passed)?;
            wake_worker(connection, &db).await
        })
    }
}

/// Refuses to delete the tenant the relay is open for.
fn refuse_open(tenant: Uuid, open_for: Option<Uuid>) -> Result<(), IdentityError> {
    if open_for != Some(tenant) {
        return Ok(());
    }
    let reason = "the relay is open for this tenant: change relay.open_for_tenant in the configuration and restart \
                  kernoid first";
    Err(IdentityError::Refused(reason.into()))
}

/// The same for a tenant: any hold in it refuses, and so does a relay that keeps the spaces anyone founds for it
/// (`open_for`) – they would go on being founded for a tenant that is gone. The erasures of its accounts begin with the
/// worker's next round.
fn clearing(
    identity: &Identity,
    privacy: &Privacy,
    instance: Uuid,
    tenant: Uuid,
    open_for: Option<Uuid>,
) -> impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static {
    let (db, privacy) = (identity.events().pool().clone(), privacy.clone());
    move |connection| {
        let (db, privacy) = (db.clone(), privacy.clone());
        Box::pin(async move {
            refuse_open(tenant, open_for).map_err(|refused| Error::Refused(Box::new(refused)))?;
            privacy.refuse_held(&mut *connection, instance, tenant, None).await.map_err(passed)?;
            // Restored from an older backup, it is known as deleted.
            privacy.note_deleted_tenant(&mut *connection, instance, tenant).await.map_err(passed)?;
            wake_worker(connection, &db).await
        })
    }
}

/// Deletes an account of the tenant administered – with `service`, only a service account.
pub(crate) async fn admin_remove_account(state: &AppState, admin: &Admin, account: Uuid, service: bool) -> Answer<()> {
    let (identity, privacy) = (&state.identity, crate::privacy::needed(state, admin, Permission::AccountsManage)?);
    let begin = erasing(identity, privacy, (admin.instance(), admin.tenant()), account, &admin.creator());
    if service {
        identity.admin_remove_service_account(admin, account, begin).await?;
    } else {
        identity.admin_remove_account(admin, account, begin).await?;
    }
    Ok(())
}

/// Deletes a tenant of the instance administered.
pub(crate) async fn admin_remove_tenant(
    state: &AppState,
    admin: &Admin,
    tenant: Uuid,
    with_content: bool,
) -> Answer<()> {
    let (identity, privacy) = (&state.identity, crate::privacy::needed(state, admin, Permission::TenantsManage)?);
    #[cfg(feature = "relay")]
    let open_for = state.relay.as_ref().and_then(kernoid_relay::Relay::open_for);
    #[cfg(not(feature = "relay"))]
    let open_for = None;
    privacy.prepare(admin.instance()).await.map_err(|error| IdentityError::from(passed(error)))?;
    let begin = clearing(identity, privacy, admin.instance(), tenant, open_for);
    Ok(identity.admin_remove_tenant(admin, tenant, with_content, begin).await?)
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
    identity.remove_account(account, by, erasing(identity, privacy, (instance, tenant), account, by)).await
}

/// Deletes a tenant, for the operator. `open_for` is the one the relay is open for ([`Stores::open_tenant`]).
pub async fn remove_tenant(
    identity: &Identity,
    privacy: &Privacy,
    open_for: Option<Uuid>,
    tenant: Uuid,
    with_content: bool,
    by: &str,
) -> Result<(), IdentityError> {
    let instance = identity.tenant_instance(tenant).await?;
    privacy.prepare(instance).await.map_err(passed)?;
    let begin = clearing(identity, privacy, instance, tenant, open_for);
    identity.remove_tenant(instance, tenant, with_content, by, begin).await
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
    #[cfg(feature = "relay")]
    #[error(transparent)]
    Relay(#[from] kernoid_relay::kernoid_db::Error),
}

/// One run of the worker: the accounts of deleted tenants are given to privacy, every request that is due goes on, and
/// tenants of which nothing is left to erase are cleared.
pub async fn run(stores: &Stores, privacy: &Privacy) -> Result<Progress, ClearError> {
    remove_restored(stores, privacy).await?;
    while erase_accounts(stores, privacy).await? == ACCOUNTS as usize {}
    kernoid_store::holds::forget_ended(&stores.db).await?;
    let progress = privacy.run_due(Timestamp::now()).await?;
    let ready = sqlx::query!(
        "SELECT t.id, t.instance_id FROM tenants t
         WHERE t.removed_at IS NOT NULL AND t.cleared_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.tenant_id = t.id
                             AND NOT EXISTS (SELECT 1 FROM privacy_requests r
                                             WHERE r.owner = t.id AND r.subject = a.id::text AND r.kind = 'erase'
                                               AND r.state = 'done'))
         ORDER BY t.id",
    )
    .fetch_all(&stores.db)
    .await?;
    // Whom only the database knows as deleted would be back after a restore.
    let instances: BTreeSet<Uuid> = ready.iter().map(|tenant| tenant.instance_id).collect();
    for instance in instances {
        privacy.store_erased_list(instance).await?;
    }
    for tenant in ready {
        let (instance, tenant) = (tenant.instance_id, tenant.id);
        // The others are not to wait for one that fails.
        if let Err(error) = clear_tenant(stores, privacy, instance, tenant).await {
            tracing::warn!(%tenant, %error, "clearing a deleted tenant failed; it is tried again");
        }
    }
    Ok(progress)
}

/// After a restore, before the installation serves (`kernoid migrate`) and before the worker works: what the lists of
/// erased subjects know is entered in the database, and who is on them is erased again. Returns how many were; tenants
/// that were deleted follow with the worker's first round.
pub async fn after_restore(stores: &Stores, privacy: &Privacy) -> Result<usize, ClearError> {
    for instance in sqlx::query_scalar!("SELECT id FROM instances").fetch_all(&stores.db).await? {
        privacy.adopt_erased_list(instance).await?;
    }
    let again = privacy.apply_erased_list(Timestamp::now()).await?;
    // Deleted tenants are not to be served until the schedule comes round.
    carry_on(&stores.db).await;
    Ok(again)
}

/// Deletes the tenants again that were deleted since the backup that was restored (KPR 0020, 4.4).
async fn remove_restored(stores: &Stores, privacy: &Privacy) -> Result<(), ClearError> {
    let mut last = Uuid::nil();
    loop {
        let tenants = sqlx::query!(
            "SELECT id, instance_id FROM tenants WHERE removed_at IS NULL AND id > $1 ORDER BY id LIMIT $2",
            last,
            TENANTS,
        )
        .fetch_all(&stores.db)
        .await?;
        let mut of: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
        for tenant in &tenants {
            of.entry(tenant.instance_id).or_default().push(tenant.id);
        }
        for (instance, tenants) in of {
            for tenant in privacy.deleted_tenants(instance, &tenants).await? {
                match remove_again(stores, privacy, instance, tenant).await {
                    Ok(()) => tracing::warn!(%tenant, "a tenant deleted after the backup was taken is deleted again"),
                    // By a hold the restore brought back, or as the last that can be administered.
                    Err(error) => {
                        tracing::warn!(%tenant, %error, "a tenant deleted before is back and stays; it is tried again");
                    }
                }
            }
        }
        match tenants.last() {
            Some(tenant) if tenants.len() == TENANTS as usize => last = tenant.id,
            _ => return Ok(()),
        }
    }
}

async fn remove_again(stores: &Stores, privacy: &Privacy, instance: Uuid, tenant: Uuid) -> Result<(), IdentityError> {
    let identity = stores.identity();
    // Asked first: a tenant that is kept is to stay as it is.
    let open_for = stores.open_tenant().ok().flatten();
    refuse_open(tenant, open_for)?;
    let mut tx = stores.db.begin().await?;
    privacy.refuse_held(&mut tx, instance, tenant, None).await.map_err(passed)?;
    tx.rollback().await?;
    if identity.instance_registration_tenant(instance).await? == Some(tenant) {
        identity.set_registration_tenant(instance, None, WORKER).await?;
    }
    identity.set_tenant_active(instance, tenant, false, WORKER).await?;
    remove_tenant(&identity, privacy, open_for, tenant, true, WORKER).await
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
async fn clear_tenant(stores: &Stores, privacy: &Privacy, instance: Uuid, tenant: Uuid) -> Result<(), ClearError> {
    let db = &stores.db;
    #[cfg(feature = "relay")]
    {
        let relay = stores.relay().map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
        for space in relay.spaces(tenant).await? {
            relay.remove_space(tenant, &space.space).await?;
        }
    }
    #[cfg(feature = "data")]
    stores.mail().remove_queue(tenant).await.map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    let mut tx = db.begin().await?;
    sqlx::query!("DELETE FROM dkim_keys WHERE tenant_id = $1", tenant).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM jitsi_rooms WHERE tenant_id = $1", tenant).execute(&mut *tx).await?;
    privacy.forget_owner(&mut tx, instance, tenant).await?;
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
