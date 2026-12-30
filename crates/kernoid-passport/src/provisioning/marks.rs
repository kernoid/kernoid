// SPDX-License-Identifier: AGPL-3.0-or-later
//! What has to be looked at again at connected services (KPR 0023, 9.2): a projection of the events of accounts, groups
//! and services that marks objects, in the transaction that also moves its cursor. A mark says that something may be
//! different, not what: what is sent is worked out from the state when it is sent.

use std::time::Duration;

use jiff::Timestamp;
use kernoid_jobs::NewJob;
use kernoid_platform::jobs::Queue;
use kernoid_store::{
    PgPool,
    events::{Error, Event, projection::Projection},
};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

/// The kind of the job that works on one service.
pub const SYNC: &str = "kernoid.scim.sync";
/// Changes that come together become one request.
const TOGETHER: Duration = Duration::from_secs(1);

/// Events of accounts that change what a service is told of a person, or whether they go there at all.
const OF_ACCOUNTS: [&str; 14] = [
    "account.added",
    "account.external_added",
    "account.renamed",
    "account.language_set",
    "account.username_set",
    "account.email_set",
    "account.external_id_set",
    "account.primary_address_changed",
    "account.deactivated",
    "account.reactivated",
    "account.restricted",
    "account.restriction_lifted",
    "account.erased",
    "account.removed",
];

/// Marks what the events concern.
#[derive(Debug, Clone)]
pub struct Marks {
    queue: Queue,
}

impl Marks {
    pub fn new(pool: PgPool) -> Self {
        Self { queue: Queue::new(pool) }
    }
}

impl Projection for Marks {
    fn name(&self) -> &'static str {
        "scim_targets"
    }

    async fn apply(&self, connection: &mut PgConnection, event: &Event) -> Result<(), Error> {
        let kind = event.event_type.as_str();
        let (of, what) = kind.split_once('.').unwrap_or((kind, ""));
        let concerns = match of {
            "account" => OF_ACCOUNTS.contains(&kind),
            "group" => ["renamed", "member_added", "member_removed", "removed"].contains(&what),
            "scim_target" => what != "removed",
            "tenant" => what == "removed",
            _ => false,
        };
        let Some(id) = concerns.then(|| Uuid::parse_str(&event.aggregate.aggregate_id).ok()).flatten() else {
            return Ok(());
        };
        // Most tenants have none.
        let targets = sqlx::query_scalar!(
            "SELECT id FROM scim_targets WHERE tenant_id = $1 AND state IN ('on', 'held', 'failing') ORDER BY id",
            event.owner
        )
        .fetch_all(&mut *connection)
        .await?;
        for target in targets {
            let marked = match (of, what) {
                ("account", _) => account(connection, target, id).await?,
                // Services may be told the names of a person's groups.
                ("group", "renamed") => members(connection, target, id).await? + group(connection, target, id).await?,
                ("group", "member_added" | "member_removed") => {
                    let member = event.payload.get("account").and_then(Value::as_str);
                    let member = member.and_then(|member| Uuid::parse_str(member).ok()).unwrap_or_default();
                    account(connection, target, member).await? + group(connection, target, id).await?
                }
                // Whose groups they were is gone: whoever is told of groups is looked at.
                ("group", _) => {
                    let all = tells_groups(connection, target).await?;
                    refresh(connection, target, all).await?
                }
                // An assignment moves some; new settings, and being switched on again, may concern everyone.
                ("scim_target", "assigned" | "unassigned" | "removal_confirmed") if target == id => {
                    refresh(connection, target, false).await?
                }
                ("scim_target", _) if target == id => refresh(connection, target, true).await?,
                ("tenant", _) => refresh(connection, target, true).await?,
                _ => 0,
            };
            if marked > 0 || target == id {
                wake(&self.queue, connection, target, TOGETHER).await?;
            }
        }
        Ok(())
    }
}

/// Has the worker look at a service; one job waits at most, however many ask.
pub(super) async fn wake(
    queue: &Queue,
    connection: &mut PgConnection,
    target: Uuid,
    after: Duration,
) -> Result<(), Error> {
    let at = Timestamp::now().saturating_add(after).unwrap_or(Timestamp::MAX);
    let job = NewJob::new(SYNC, serde_json::json!({ "target": target })).at(at).dedupe(format!("scim_target:{target}"));
    queue.add(connection, job).await.map_err(|error| Error::Refused(Box::new(error)))?;
    Ok(())
}

async fn account(connection: &mut PgConnection, target: Uuid, account: Uuid) -> Result<u64, Error> {
    let known = sqlx::query!(
        "UPDATE scim_target_objects SET marked = marked + 1, state = 'waiting', attempts = 0, next_attempt_at = now()
         WHERE target_id = $1 AND kind = 'user' AND object_id = $2",
        target,
        account,
    )
    .execute(&mut *connection)
    .await?;
    let new = sqlx::query!(
        "INSERT INTO scim_target_objects (target_id, kind, object_id, next_attempt_at)
         SELECT target_id, 'user', account_id, now() FROM scim_target_people WHERE target_id = $1 AND account_id = $2
         ON CONFLICT DO NOTHING",
        target,
        account,
    )
    .execute(&mut *connection)
    .await?;
    Ok(known.rows_affected() + new.rows_affected())
}

async fn members(connection: &mut PgConnection, target: Uuid, group: Uuid) -> Result<u64, Error> {
    let marked = sqlx::query!(
        "UPDATE scim_target_objects SET marked = marked + 1, state = 'waiting', attempts = 0, next_attempt_at = now()
         WHERE target_id = $1 AND kind = 'user'
           AND object_id IN (SELECT account_id FROM group_members WHERE group_id = $2)",
        target,
        group,
    )
    .execute(&mut *connection)
    .await?;
    Ok(marked.rows_affected())
}

async fn group(connection: &mut PgConnection, target: Uuid, group: Uuid) -> Result<u64, Error> {
    let marked = sqlx::query!(
        "UPDATE scim_target_objects SET marked = marked + 1, state = 'waiting', attempts = 0, next_attempt_at = now()
         WHERE target_id = $1 AND kind = 'group' AND object_id = $2",
        target,
        group,
    )
    .execute(&mut *connection)
    .await?;
    Ok(marked.rows_affected())
}

async fn tells_groups(connection: &mut PgConnection, target: Uuid) -> Result<bool, Error> {
    let tells = sqlx::query_scalar!(
        r#"SELECT mapping @> '[{"source": "groups"}]' AS "tells!" FROM scim_targets WHERE id = $1"#,
        target
    )
    .fetch_optional(connection)
    .await?;
    Ok(tells.unwrap_or(false))
}

/// Marks whoever is there and does not belong there, or belongs there and is not, and what went wrong before; `all`:
/// everyone.
pub(super) async fn refresh(connection: &mut PgConnection, target: Uuid, all: bool) -> Result<u64, Error> {
    let known = sqlx::query!(
        "UPDATE scim_target_objects o
         SET marked = marked + 1, state = 'waiting', attempts = 0, next_attempt_at = now()
         FROM (SELECT object_id, kind, (kind = 'user' AND EXISTS (SELECT 1 FROM scim_target_people p
                                            WHERE p.target_id = $1 AND p.account_id = object_id)
                                        OR kind = 'group' AND EXISTS (SELECT 1 FROM scim_target_groups g
                                            WHERE g.target_id = $1 AND g.group_id = object_id)) AS wanted
               FROM scim_target_objects WHERE target_id = $1) n
         WHERE o.target_id = $1 AND o.kind = n.kind AND o.object_id = n.object_id
           AND ($2 OR n.wanted <> o.present OR o.state IN ('failed', 'conflict'))",
        target,
        all,
    )
    .execute(&mut *connection)
    .await?;
    let new = sqlx::query!(
        "INSERT INTO scim_target_objects (target_id, kind, object_id, next_attempt_at)
         SELECT target_id, 'user', account_id, now() FROM scim_target_people WHERE target_id = $1
         UNION ALL SELECT target_id, 'group', group_id, now() FROM scim_target_groups WHERE target_id = $1
         ON CONFLICT DO NOTHING",
        target,
    )
    .execute(&mut *connection)
    .await?;
    Ok(known.rows_affected() + new.rows_affected())
}
