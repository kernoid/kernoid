// SPDX-License-Identifier: AGPL-3.0-or-later
//! Identity's part in privacy (KPR 0020): what account events said of a person is sealed under the account's subject
//! key ([`ERASABLE`](crate::account::ERASABLE)); [`migrate`] rewrites the events written before, and
//! [`AccountHolder`] is the identity's [`Holder`] – its inventory, the export of an account, erasing and restricting it.

use kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, HeldBack, Holder, HolderError, Location, Scope, Subject,
};
use kernoid_store::events::{
    AggregateId,
    erasure::{self, Erasure, Rewritten},
};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{Identity, IdentityError, account::AccountEvent};

/// The kind of data of an account: its names, addresses, logins and what its events say of it.
pub const KIND: &str = "account";

/// Who an erasure or restriction is written by in the events.
pub const CREATOR: &str = "system:privacy";

/// Rewrites stored account events in their current revision with their erasable members sealed (KPR 0020, 2.3): run by
/// `kernoid migrate` with the owner's connection; `erasure` keeps its keys on a pool of its own.
pub async fn migrate(owner: &PgPool, erasure: &dyn Erasure) -> Result<Rewritten, kernoid_store::events::Error> {
    erasure::rewrite::<AccountEvent>(owner, erasure, "account").await
}

/// What was noted for a short while under the account's names: counts of failed logins, and answers kept for repeated
/// requests that show the account. Before the names are free again: afterwards nobody knows whose they were.
pub(crate) async fn forget_attempts(
    connection: &mut PgConnection,
    instance: Uuid,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query!(
        r#"DELETE FROM login_failures f
           WHERE instance_id = $1
             AND EXISTS (SELECT 1 FROM (SELECT address AS name FROM addresses WHERE account_id = $2
                                        UNION SELECT username FROM accounts WHERE id = $2
                                        UNION SELECT email FROM accounts WHERE id = $2
                                        UNION SELECT $2::uuid::text) n
                         WHERE n.name <> '' AND right(f.key, length(n.name) + 1) = ':' || lower(n.name))"#,
        instance,
        account,
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query!(
        "DELETE FROM idempotent_requests
         WHERE instance_id = $1 AND position(convert_to($2::text, 'UTF8') IN body) > 0",
        instance,
        account.to_string(),
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// The identity as a holder of personal data.
#[derive(Debug, Clone)]
pub struct AccountHolder {
    identity: Identity,
}

impl AccountHolder {
    pub fn new(identity: Identity) -> Self {
        Self { identity }
    }

    fn account(subject: &Subject) -> Result<Uuid, HolderError> {
        Uuid::parse_str(&subject.id).map_err(|_| HolderError::new("the subject is not an account"))
    }

    async fn export_account(&self, subject: &Subject, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        let (instance, _, account) = self.owned(subject).await?;
        let row = sqlx::query!(
            "SELECT id, tenant_id, display_name, primary_address, active, created_at, external_id, kind, username,
                    email, email_verified, language,
                    ARRAY(SELECT address FROM addresses WHERE account_id = a.id ORDER BY address) AS \"addresses!\"
             FROM accounts a WHERE id = $1",
            account,
        )
        .fetch_one(self.identity.pool())
        .await
        .map_err(HolderError::new)?;
        let summary = json!({
            "id": row.id,
            "tenant": row.tenant_id,
            "kind": row.kind,
            "display_name": row.display_name,
            "primary_address": row.primary_address,
            "addresses": row.addresses,
            "username": row.username,
            "email": row.email,
            "email_verified": row.email_verified,
            "external_id": row.external_id,
            "language": row.language,
            "active": row.active,
            "created_at": row.created_at.to_jiff(),
        });
        let events = self
            .identity
            .events()
            .events(&AggregateId::new(instance, "account", account.to_string()))
            .await
            .map_err(HolderError::new)?;
        let events: Vec<_> = events
            .into_iter()
            .map(|event| {
                json!({
                    "sequence": event.sequence,
                    "type": event.event_type,
                    "revision": event.revision,
                    "data": event.payload,
                    "by": event.creator,
                    "at": event.created_at,
                })
            })
            .collect();
        let write = |out: &mut dyn ArchiveWriter, path: &str, value: &serde_json::Value| {
            let bytes = serde_json::to_vec_pretty(value).map_err(HolderError::new)?;
            out.entry(path, &bytes).map_err(HolderError::new)
        };
        write(out, "account.json", &summary)?;
        write(out, "events.json", &serde_json::Value::Array(events))
    }

    /// The account the subject names, in the tenant it says: the id of an account of another tenant names nobody.
    async fn owned(&self, subject: &Subject) -> Result<(Uuid, Uuid, Uuid), HolderError> {
        let account = Self::account(subject)?;
        let (instance, tenant) = self.identity.account_owner(account).await.map_err(HolderError::new)?;
        if subject.owner != tenant.to_string() {
            return Err(HolderError::new(IdentityError::NotFound("the account")));
        }
        Ok((instance, tenant, account))
    }

    /// Only people are erased – a shared mailbox, a drive and a service account belong to the tenant –, and never the
    /// last who can administer. What was deleted objects to nothing: that was decided then (`crate::removal`).
    async fn objection_to(&self, subject: &Subject) -> Result<Option<HeldBack>, HolderError> {
        let (_, _, account) = self.owned(subject).await?;
        let mut connection = self.identity.pool().acquire().await.map_err(HolderError::new)?;
        let found = sqlx::query!(
            r#"SELECT kind, a.removed_at IS NOT NULL OR t.removed_at IS NOT NULL AS "deleted!"
               FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1"#,
            account,
        )
        .fetch_one(&mut *connection)
        .await
        .map_err(HolderError::new)?;
        if found.deleted {
            return Ok(None);
        }
        let reason = if found.kind != "person" {
            "not the account of a person: it belongs to the tenant"
        } else if crate::guard::last_admin(&mut connection, account).await.map_err(HolderError::new)? {
            "the last administrator"
        } else {
            return Ok(None);
        };
        Ok(Some(HeldBack { kind: KIND.into(), reason: reason.into(), until: None }))
    }

    async fn erase_account(&self, subject: &Subject, scope: &Scope) -> Result<Erased, HolderError> {
        if !scope.includes(KIND) {
            return Ok(Erased::default());
        }
        let (instance, tenant, account) = self.owned(subject).await?;
        if self.objection_to(subject).await?.is_some() {
            return Err(HolderError::new("this account is not erased"));
        }
        let mut connection = self.identity.pool().acquire().await.map_err(HolderError::new)?;
        forget_attempts(&mut connection, instance, account).await.map_err(HolderError::new)?;
        drop(connection);
        let identity = self.identity.under(|c| {
            c.instance = Some(instance);
            c.keep_admin.get_or_insert_default().insert(tenant);
        });
        let erased = identity
            .account_command(instance, tenant, account, CREATOR, None, |state| {
                Ok(if state.exists && !state.removed { vec![AccountEvent::Erased] } else { Vec::new() })
            })
            .await;
        match erased {
            Ok(()) => {}
            // The only refusal of this command: nobody would be left to administer.
            Err(IdentityError::Refused(_)) => {
                return Ok(Erased {
                    erased: Vec::new(),
                    held: vec![HeldBack { kind: KIND.into(), reason: "the last administrator".into(), until: None }],
                });
            }
            Err(other) => return Err(HolderError::new(other)),
        }
        Ok(Erased { erased: vec![KIND.into()], held: Vec::new() })
    }
}

impl Holder for AccountHolder {
    fn name(&self) -> &str {
        "identity"
    }

    fn inventory(&self) -> Vec<DataKind> {
        vec![DataKind {
            kind: KIND.into(),
            purpose: "logging in, addressing and the directory".into(),
            basis: "the use of the service".into(),
            location: Location::Server,
            retention: "while the account exists".into(),
        }]
    }

    fn objection<'a>(&'a self, subject: &'a Subject) -> BoxFuture<'a, Result<Option<HeldBack>, HolderError>> {
        Box::pin(self.objection_to(subject))
    }

    /// The account itself.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async move {
            Ok(ids.iter().filter(|id| **id == subject.id).map(|id| (id.clone(), KIND.to_owned())).collect())
        })
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(self.export_account(subject, out))
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(self.erase_account(subject, scope))
    }

    fn restrict<'a>(&'a self, subject: &'a Subject, on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let (_, _, account) = self.owned(subject).await?;
            self.identity.set_account_restricted(account, on, CREATOR).await.map_err(HolderError::new)
        })
    }
}
