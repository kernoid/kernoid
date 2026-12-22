// SPDX-License-Identifier: AGPL-3.0-or-later
//! The event store's [`Erasure`]: erasable members of kernoid's events sealed under their subject's key, the sealed
//! bytes kept in `privacy_payloads`, opened again on reading – or read as erased once the subject's key is gone.

use std::collections::{BTreeSet, HashMap};

use kernoid_privacy::erasable;
use kernoid_store::events::{
    Error,
    erasure::{Erasure, ErasureFuture, Place, Sealed, erased},
};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::privacy::{PrivacyError, keys::SubjectKeys};

impl From<PrivacyError> for Error {
    fn from(error: PrivacyError) -> Self {
        match error {
            PrivacyError::Database(error) => Self::Database(error),
            other => Self::Erasure(other.to_string()),
        }
    }
}

/// Seals and opens the erasable members of kernoid's events (set on every `EventStore` of a process).
#[derive(Debug, Clone)]
pub struct EventErasure {
    keys: SubjectKeys,
}

impl EventErasure {
    pub fn new(keys: SubjectKeys) -> Self {
        Self { keys }
    }

    async fn seal_members(
        &self,
        connection: &mut PgConnection,
        place: Place<'_>,
        members: Vec<(String, Value)>,
    ) -> Result<Vec<Value>, PrivacyError> {
        let (number, key) = self.keys.current(connection, place.instance, place.owner, place.subject).await?;
        let log = place.instance.to_string();
        let mut references = Vec::with_capacity(members.len());
        for (name, value) in members {
            let at = erasable::Place { log: &log, entry: place.entry, name: &name };
            let (reference, sealed) = erasable::seal(&key, place.subject, number, at, &value)?;
            sqlx::query!(
                "INSERT INTO privacy_payloads (instance_id, hash, subject, sealed) VALUES ($1, $2, $3, $4)
                 ON CONFLICT DO NOTHING",
                place.instance,
                reference.hash,
                place.subject,
                sealed,
            )
            .execute(&mut *connection)
            .await?;
            references.push(reference.to_value());
        }
        Ok(references)
    }

    async fn open_members(
        &self,
        connection: &mut PgConnection,
        members: Vec<Sealed>,
    ) -> Result<Vec<Value>, PrivacyError> {
        let mut values = vec![Value::Null; members.len()];
        let instances: BTreeSet<Uuid> = members.iter().map(|member| member.instance).collect();
        for instance in instances {
            let indexes: Vec<usize> = (0..members.len()).filter(|&i| members[i].instance == instance).collect();
            let subjects: Vec<String> = indexes
                .iter()
                .map(|&i| members[i].reference.subject.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let hashes: Vec<String> = indexes.iter().map(|&i| members[i].reference.hash.clone()).collect();
            let keys = self.keys.existing_on(connection, instance, &subjects).await?;
            let payloads: HashMap<String, Vec<u8>> = sqlx::query!(
                "SELECT hash, sealed FROM privacy_payloads WHERE instance_id = $1 AND hash = ANY($2)",
                instance,
                &hashes,
            )
            .fetch_all(&mut *connection)
            .await?
            .into_iter()
            .map(|row| (row.hash, row.sealed))
            .collect();
            let log = instance.to_string();
            for i in indexes {
                let member = &members[i];
                let reference = &member.reference;
                let key = keys.get(&(reference.subject.clone(), reference.key));
                let sealed = payloads.get(&reference.hash);
                values[i] = match (key, sealed) {
                    (Some(key), Some(sealed)) => {
                        let at = erasable::Place { log: &log, entry: &member.entry, name: &member.name };
                        erasable::open(key, &reference.subject, reference.key, reference, at, sealed)?
                    }
                    // The key or the payload is gone: the subject was erased.
                    _ => erased(),
                };
            }
        }
        Ok(values)
    }
}

impl Erasure for EventErasure {
    fn seal<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        place: Place<'a>,
        members: Vec<(String, Value)>,
    ) -> ErasureFuture<'a, Vec<Value>> {
        Box::pin(async move { self.seal_members(connection, place, members).await.map_err(Error::from) })
    }

    fn open<'a>(&'a self, members: Vec<Sealed>) -> ErasureFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let mut connection = self.keys.pool().acquire().await.map_err(Error::Database)?;
            self.open_members(&mut connection, members).await.map_err(Error::from)
        })
    }

    fn open_on<'a>(&'a self, connection: &'a mut PgConnection, members: Vec<Sealed>) -> ErasureFuture<'a, Vec<Value>> {
        Box::pin(async move { self.open_members(connection, members).await.map_err(Error::from) })
    }
}
