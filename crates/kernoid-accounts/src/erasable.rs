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
use sqlx::PgPool;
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
        let account = Self::account(subject)?;
        let (instance, _) = self.identity.account_owner(account).await.map_err(HolderError::new)?;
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

    async fn erase_account(&self, subject: &Subject, scope: &Scope) -> Result<Erased, HolderError> {
        if !scope.includes(KIND) {
            return Ok(Erased::default());
        }
        let account = Self::account(subject)?;
        let (instance, tenant) = self.identity.account_owner(account).await.map_err(HolderError::new)?;
        let identity = self.identity.under(|c| {
            c.instance = Some(instance);
            c.keep_admin.get_or_insert_default().insert(tenant);
        });
        let erased = identity
            .account_command(instance, tenant, account, CREATOR, None, |state| {
                Ok(if state.exists { vec![AccountEvent::Erased] } else { Vec::new() })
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
            let account = Self::account(subject)?;
            // OPEN: a restriction lifted reactivates the account even if an administrator had deactivated it before.
            self.identity.set_account_active(account, !on, CREATOR).await.map_err(HolderError::new)
        })
    }
}
