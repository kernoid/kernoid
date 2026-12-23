// SPDX-License-Identifier: AGPL-3.0-or-later
//! Whom the stores of an account mean by a subject (KPR 0020): one place that every holder asks before it exports or
//! erases anything, so that none of them can be sent to somebody else's data.

use kernoid_privacy::holder::{HolderError, Subject};
use sqlx::PgPool;
use uuid::Uuid;

/// A person's account and its tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person {
    pub tenant: Uuid,
    pub account: Uuid,
}

/// The person `subject` names: an account of the tenant it says, and of a person – also one erased already, whose
/// other holders are still to finish. An account of another tenant, a shared mailbox, a drive and a service account are
/// refused: what is in them belongs to the tenant – until the tenant deleted them, or was deleted itself.
pub async fn person(pool: &PgPool, subject: &Subject) -> Result<Person, HolderError> {
    let (Ok(tenant), Ok(account)) = (Uuid::parse_str(&subject.owner), Uuid::parse_str(&subject.id)) else {
        return Err(HolderError::new("the subject is not an account"));
    };
    let found = sqlx::query!(
        r#"SELECT kind, a.removed_at IS NOT NULL OR t.removed_at IS NOT NULL AS "deleted!"
           FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1 AND a.tenant_id = $2"#,
        account,
        tenant,
    )
    .fetch_optional(pool)
    .await
    .map_err(HolderError::new)?;
    match found {
        Some(found) if found.deleted || found.kind == "person" => Ok(Person { tenant, account }),
        Some(_) => Err(HolderError::new("not the account of a person")),
        None => Err(HolderError::new("no such account in the tenant")),
    }
}

/// The ids among `ids` that are UUIDs – for `Holder::objects` of a store whose objects have such ids.
pub fn uuids(ids: &[String]) -> Vec<Uuid> {
    ids.iter().filter_map(|id| id.parse().ok()).collect()
}
