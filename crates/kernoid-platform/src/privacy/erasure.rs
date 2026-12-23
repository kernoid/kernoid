// SPDX-License-Identifier: AGPL-3.0-or-later
//! The event store's [`Erasure`]: erasable members of kernoid's events sealed under their subject's key, the sealed
//! bytes kept in `privacy_payloads`, opened again on reading – or read as erased once the subject's key is gone.

use std::collections::{BTreeSet, HashMap};

use kernoid_db::{
    Object, Tx,
    op::{is, one_of},
};
use kernoid_privacy::erasable;
use kernoid_store::events::{
    Error,
    erasure::{Erasure, ErasureFuture, Place, Sealed, erased},
};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::privacy::{
    PrivacyError,
    keys::SubjectKeys,
    tables::{self, Reader, payloads},
};

impl From<PrivacyError> for Error {
    fn from(error: PrivacyError) -> Self {
        match error {
            PrivacyError::Database(error) => Self::Database(tables::database(error)),
            PrivacyError::Events(error) => error,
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

    pub(super) async fn seal_members(
        &self,
        tx: &mut Tx<'_>,
        place: Place<'_>,
        members: Vec<(String, Value)>,
    ) -> Result<Vec<Value>, PrivacyError> {
        let (number, key) = self.keys.current(tx, place.instance, place.owner, place.subject).await?;
        let log = place.instance.to_string();
        let mut references = Vec::with_capacity(members.len());
        for (name, value) in members {
            let at = erasable::Place { log: &log, entry: place.entry, name: &name };
            let (reference, sealed) = erasable::seal(&key, place.subject, number, at, &value)?;
            let payload = Object::new()
                .set("instance_id", place.instance)
                .set("hash", &reference.hash)
                .set("subject", place.subject)
                .set("sealed", sealed);
            tx.insert(payloads(), payload).await?;
            references.push(reference.to_value());
        }
        Ok(references)
    }

    pub(super) async fn open_members(
        &self,
        reader: &mut Reader<'_, '_>,
        members: Vec<Sealed>,
    ) -> Result<Vec<Value>, PrivacyError> {
        let mut values = vec![Value::Null; members.len()];
        let instances: BTreeSet<Uuid> = members.iter().map(|member| member.instance).collect();
        for instance in instances {
            let indexes: Vec<usize> = (0..members.len()).filter(|&i| members[i].instance == instance).collect();
            let subjects: BTreeSet<&String> = indexes.iter().map(|&i| &members[i].reference.subject).collect();
            let subjects: Vec<String> = subjects.into_iter().cloned().collect();
            let hashes: Vec<&String> = indexes.iter().map(|&i| &members[i].reference.hash).collect();
            let keys = self.keys.existing_in(reader, instance, &subjects).await?;
            let mut sealed: HashMap<String, Vec<u8>> = HashMap::with_capacity(hashes.len());
            for some in hashes.chunks(1000) {
                let named = payloads().all().when(is("instance_id", instance));
                for mut row in reader.find(named.when(one_of("hash", some.iter().copied()))).await? {
                    sealed.insert(row.take("hash")?, row.take("sealed")?);
                }
            }
            let log = instance.to_string();
            for i in indexes {
                let member = &members[i];
                let reference = &member.reference;
                let key = keys.get(&(reference.subject.clone(), reference.key));
                values[i] = match (key, sealed.get(&reference.hash)) {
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

/// `connection` lent to privacy.
fn lent<'c>(keys: &SubjectKeys, connection: &'c mut PgConnection) -> Result<Tx<'c>, Error> {
    keys.db().lend(connection).map_err(|error| Error::Database(tables::database(error)))
}

impl Erasure for EventErasure {
    fn seal<'a>(
        &'a self,
        connection: &'a mut PgConnection,
        place: Place<'a>,
        members: Vec<(String, Value)>,
    ) -> ErasureFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let mut tx = lent(&self.keys, connection)?;
            self.seal_members(&mut tx, place, members).await.map_err(Error::from)
        })
    }

    fn open<'a>(&'a self, members: Vec<Sealed>) -> ErasureFuture<'a, Vec<Value>> {
        Box::pin(async move { self.open_members(&mut Reader::Db(self.keys.db()), members).await.map_err(Error::from) })
    }

    fn open_on<'a>(&'a self, connection: &'a mut PgConnection, members: Vec<Sealed>) -> ErasureFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let mut tx = lent(&self.keys, connection)?;
            self.open_members(&mut Reader::Tx(&mut tx), members).await.map_err(Error::from)
        })
    }
}
