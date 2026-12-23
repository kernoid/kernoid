// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the holds in force keep of an account (KPR 0020, 5.3): one place that every store asks before it deletes anything
//! for good. A store learns with the row it locks for a change whether its tenant has any hold at all, and asks here only
//! then – once per change, however much it deletes.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// What a store answers when a hold keeps what was to be deleted: that, and nothing about the hold.
pub const REFUSAL: &str = "a hold is in force: this cannot be deleted for good";

/// The kind of what a relay keeps of the spaces of vaults (KPR 0006, 10).
pub const SPACES: &str = "spaces";

/// What the holds of a tenant keep of one of its accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    /// Everything of the account.
    account: bool,
    kinds: Vec<String>,
    /// Objects of the stores, and what left them since the hold was set ([`left`]).
    objects: Vec<Uuid>,
    /// Objects with other ids: spaces.
    others: Vec<String>,
}

impl Held {
    /// What holds in force keep of `account` in `tenant`.
    pub async fn read(connection: &mut PgConnection, tenant: Uuid, account: Uuid) -> Result<Self, sqlx::Error> {
        let rows = sqlx::query!(
            r#"SELECT covers_type AS "covers_type!", covers_id AS "covers_id!" FROM privacy_holds_in_force
               WHERE owner = $1 AND (covers_type <> 'subject' OR covers_id = $2)"#,
            tenant,
            account.to_string(),
        )
        .fetch_all(connection)
        .await?;
        let mut held = Self::default();
        for row in rows {
            match row.covers_type.as_str() {
                "subject" => held.account = true,
                "kind" => held.kinds.push(row.covers_id),
                _ => match row.covers_id.parse() {
                    Ok(id) => held.objects.push(id),
                    Err(_) => held.others.push(row.covers_id),
                },
            }
        }
        Ok(held)
    }

    /// The same for an account whose tenant is not at hand.
    pub async fn of(pool: &PgPool, account: Uuid) -> Result<Self, sqlx::Error> {
        let mut connection = pool.acquire().await?;
        let tenant = sqlx::query_scalar!(
            r#"SELECT tenant_id FROM accounts a WHERE id = $1
                 AND EXISTS (SELECT 1 FROM privacy_holds h WHERE h.owner = a.tenant_id AND h.lifted_at IS NULL)"#,
            account,
        )
        .fetch_optional(&mut *connection)
        .await?;
        match tenant {
            Some(tenant) => Self::read(&mut connection, tenant, account).await,
            None => Ok(Self::default()),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether everything of `kind` the account has is kept.
    pub fn all_of(&self, kind: &str) -> bool {
        self.account || self.kinds.iter().any(|held| held == kind)
    }

    /// Whether one of these objects is held as such.
    pub fn one_of(&self, ids: &[Uuid]) -> bool {
        !self.objects.is_empty() && ids.iter().any(|id| self.objects.contains(id))
    }

    /// The objects held.
    pub fn objects(&self) -> &[Uuid] {
        &self.objects
    }

    /// Whether the space with this id is kept.
    pub fn space(&self, space: &str) -> bool {
        self.all_of(SPACES) || self.others.iter().any(|held| held == space)
    }

    /// Notes that `object` leaves `from`, which may hold it: what lay in something held stays held wherever it goes –
    /// into the trash, too – until the hold ends.
    pub async fn left(
        &self,
        connection: &mut PgConnection,
        tenant: Uuid,
        object: Uuid,
        from: &[Uuid],
    ) -> Result<(), sqlx::Error> {
        if !self.one_of(from) {
            return Ok(());
        }
        sqlx::query!(
            "INSERT INTO privacy_held_objects (hold_id, object_id)
             SELECT hold_id, $2 FROM privacy_holds_in_force
             WHERE owner = $1 AND covers_type = 'object' AND covers_id = ANY($3)
             ON CONFLICT DO NOTHING",
            tenant,
            object,
            &from.iter().map(Uuid::to_string).collect::<Vec<_>>(),
        )
        .execute(connection)
        .await?;
        Ok(())
    }
}

/// Forgets what left something held once the hold has ended; how many. For the worker.
pub async fn forget_ended(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query!(
        "DELETE FROM privacy_held_objects o USING privacy_holds h
         WHERE h.id = o.hold_id AND (h.lifted_at IS NOT NULL OR h.ends_at <= now())"
    )
    .execute(pool)
    .await?
    .rows_affected())
}
