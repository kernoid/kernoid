// SPDX-License-Identifier: AGPL-3.0-or-later
//! Subject keys (KPR 0020, 2.2): 32 random bytes per subject and number, sealed with the owner's tenant key – in a
//! program without kernoid, which has no tenant keys, with the main key – in `privacy_subject_keys`, never in events; and
//! the sealed payloads of erasable members in `privacy_payloads`. Destroying both is the erasure. And the instance's
//! secret for keyed hashes of subjects, sealed with the main key.

use std::{collections::HashMap, sync::Arc};

use kernoid_crypt::{seal, secret};
use kernoid_db::{
    Changes, Db, Isolation, Object, One, Row, Tx, Value,
    op::{is, one_of},
    transaction,
};
use kernoid_privacy::erasable::SubjectKey;
use kernoid_store::{
    MainKeys, Purpose, TenantKeys,
    rewrap::{Again, Place, RewrapError, Sealed},
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::privacy::{
    PrivacyError, Result,
    tables::{Reader, payloads, secrets, subject_keys},
};

/// The number of the key that seals where it is the main key: there is one.
const MAIN: u32 = 1;
/// Subject keys sealed again in one go.
const PAGE: u32 = 500;

/// The context subject keys are sealed in: the label, the instance, the subject, the number.
fn key_context(instance: Uuid, subject: &str, number: u32) -> Vec<u8> {
    let mut context = b"kernoid subject key v1\0".to_vec();
    context.extend_from_slice(instance.as_bytes());
    context.extend_from_slice(&number.to_be_bytes());
    context.extend_from_slice(subject.as_bytes());
    context
}

fn secret_context(instance: Uuid) -> Vec<u8> {
    let mut context = b"kernoid privacy secret v1\0".to_vec();
    context.extend_from_slice(instance.as_bytes());
    context
}

/// What seals subject keys.
#[derive(Debug, Clone)]
enum Wrapping {
    /// The key of the tenant that owns them (kernoid).
    Tenants(Arc<TenantKeys>),
    /// The main key.
    Main,
}

/// The keys of subjects of one installation.
#[derive(Debug, Clone)]
pub struct SubjectKeys {
    db: Db,
    wrapping: Wrapping,
    main: MainKeys,
}

impl SubjectKeys {
    /// In kernoid's database: sealed with the keys of the tenants.
    pub fn new(pool: PgPool, main: MainKeys) -> Self {
        let tenants = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
        Self { db: pool.into(), wrapping: Wrapping::Tenants(tenants), main }
    }

    /// In a program without kernoid: sealed with the main key.
    pub fn alone(db: impl Into<Db>, main: MainKeys) -> Self {
        Self { db: db.into(), wrapping: Wrapping::Main, main }
    }

    pub(super) fn db(&self) -> &Db {
        &self.db
    }

    pub(super) fn main(&self) -> &MainKeys {
        &self.main
    }

    /// The subject's newest key and its number, made – sealed for `owner` – if the subject has none, in `tx`, so that it
    /// commits with what it seals.
    pub async fn current(
        &self,
        tx: &mut Tx<'_>,
        instance: Uuid,
        owner: Uuid,
        subject: &str,
    ) -> Result<(u32, SubjectKey)> {
        loop {
            let newest = subject_keys().all().when(is("instance_id", instance)).when(is("subject", subject));
            if let Some(row) = tx.first(newest.backwards()).await? {
                return Ok((row.get("number")?, self.unseal(instance, &row).await?));
            }
            let key = SubjectKey::generate();
            let (tenant_key, sealed) = self.seal(instance, owner, subject, 1, &key).await?;
            let made = Object::new()
                .set("instance_id", instance)
                .set("subject", subject)
                .set("number", 1)
                .set("owner", owner)
                .set("tenant_key", tenant_key)
                .set("sealed", sealed)
                .set("created_at", kernoid_db::op::now());
            if tx.insert(subject_keys(), made).await? {
                return Ok((1, key));
            }
            // Another writer was faster: take its key.
        }
    }

    async fn seal(
        &self,
        instance: Uuid,
        owner: Uuid,
        subject: &str,
        number: u32,
        key: &SubjectKey,
    ) -> Result<(u32, Vec<u8>)> {
        let context = key_context(instance, subject, number);
        Ok(match &self.wrapping {
            Wrapping::Tenants(tenants) => {
                let (tenant_key, sealing) = tenants.current(owner).await?;
                (tenant_key, seal::seal(&sealing, &context, key.as_bytes())?)
            }
            Wrapping::Main => (MAIN, self.main.seal_secret(Purpose::SubjectKey, &context, key.as_bytes())?),
        })
    }

    async fn unseal(&self, instance: Uuid, row: &Row) -> Result<SubjectKey> {
        let subject: String = row.get("subject")?;
        let sealed: Vec<u8> = row.get("sealed")?;
        let context = key_context(instance, &subject, row.get("number")?);
        let opened = match &self.wrapping {
            Wrapping::Tenants(tenants) => {
                let wrapping = tenants.get(row.get("owner")?, row.get("tenant_key")?).await?;
                SubjectKey::from_slice(&seal::open(&wrapping, &context, &sealed)?)
            }
            Wrapping::Main => SubjectKey::from_slice(&self.main.open_secret(&context, &sealed)?.0),
        };
        opened.ok_or(PrivacyError::Corrupt("a subject key of the wrong length"))
    }

    /// The keys of `subjects` in `instance` that still exist: (subject, number) → key.
    pub async fn existing(&self, instance: Uuid, subjects: &[String]) -> Result<HashMap<(String, u32), SubjectKey>> {
        self.existing_in(&mut Reader::Db(&self.db), instance, subjects).await
    }

    pub(super) async fn existing_in(
        &self,
        reader: &mut Reader<'_, '_>,
        instance: Uuid,
        subjects: &[String],
    ) -> Result<HashMap<(String, u32), SubjectKey>> {
        let mut keys = HashMap::new();
        for some in subjects.chunks(1000) {
            let theirs = subject_keys().all().when(is("instance_id", instance)).when(one_of("subject", some));
            for row in reader.find(theirs).await? {
                keys.insert((row.get("subject")?, row.get("number")?), self.unseal(instance, &row).await?);
            }
        }
        Ok(keys)
    }

    /// Destroys every key and sealed payload of `subject` in `instance`; returns how many keys there were.
    pub async fn destroy(&self, tx: &mut Tx<'_>, instance: Uuid, subject: &str) -> Result<u64> {
        let of = |find: kernoid_db::Find| find.when(is("instance_id", instance)).when(is("subject", subject));
        tx.remove_all(of(payloads().by("by_subject"))).await?;
        Ok(tx.remove_all(of(subject_keys().all())).await?)
    }

    /// The instance's secret for keyed hashes; made on first use.
    pub async fn secret(&self, instance: Uuid) -> Result<Vec<u8>> {
        if let Some(row) = self.db.get(secrets().at([instance])).await? {
            return self.open(instance, &row.get::<Vec<u8>>("sealed")?);
        }
        transaction!(self.db, Isolation::Locked, |tx| self.secret_on(tx, instance).await)
    }

    /// Whether the instance has a secret already.
    pub(super) async fn has_secret(&self, instance: Uuid) -> Result<bool> {
        Ok(self.db.get(secrets().at([instance])).await?.is_some())
    }

    /// As [`secret`](Self::secret), in `tx`.
    pub(super) async fn secret_on(&self, tx: &mut Tx<'_>, instance: Uuid) -> Result<Vec<u8>> {
        loop {
            if let Some(row) = tx.get(secrets().at([instance])).await? {
                return self.open(instance, &row.get::<Vec<u8>>("sealed")?);
            }
            let made = SubjectKey::generate();
            let sealed = self.main.seal_secret(Purpose::PrivacySecret, &secret_context(instance), made.as_bytes())?;
            tx.insert(secrets(), secret_row(instance, &sealed)).await?;
        }
    }

    fn open(&self, instance: Uuid, sealed: &[u8]) -> Result<Vec<u8>> {
        Ok(self.main.open_secret(&secret_context(instance), sealed)?.0.to_vec())
    }

    /// The secret sealed as it is stored, to keep a copy beside the list of erased subjects.
    pub async fn sealed_secret(&self, instance: Uuid) -> Result<Vec<u8>> {
        self.secret(instance).await?;
        let row = self.db.get(secrets().at([instance])).await?;
        Ok(row.ok_or(PrivacyError::Corrupt("the secret of an instance is gone"))?.get("sealed")?)
    }

    /// Takes a sealed secret (from the copy beside the list of erased subjects) if the instance has none – after a
    /// restore from a backup older than the secret. Refuses one the main keys do not open. Returns it opened.
    pub async fn adopt_secret(&self, instance: Uuid, sealed: &[u8]) -> Result<Vec<u8>> {
        let opened = self.open(instance, sealed)?;
        self.db.insert(secrets(), secret_row(instance, sealed)).await?;
        Ok(opened)
    }

    /// The keyed hash of `subject` in `instance` (HMAC-SHA256 with the instance's secret): it names an erased subject
    /// without personal data, and cannot be computed from a guessed identifier without the secret.
    pub async fn subject_hash(&self, instance: Uuid, subject: &str) -> Result<Vec<u8>> {
        let secret = self.secret(instance).await?;
        Ok(secret::keyed(&secret, subject.as_bytes()).to_vec())
    }

    /// Whether a previous main key sealed `sealed`, the secret of `instance`.
    pub(super) fn is_previous(&self, instance: Uuid, sealed: &[u8]) -> Result<bool> {
        Ok(self.main.open_secret(&secret_context(instance), sealed)?.1)
    }

    /// What the main key seals here: the secrets of instances and, in a program without kernoid, the subject keys. Under a
    /// tenant's key those stay as they are: that key is sealed again.
    pub(super) fn under_main_key(&self) -> Vec<Place> {
        let mut places = vec![Place::rows(
            &self.db,
            Purpose::PrivacySecret,
            |db| async move {
                let rows = db.find(secrets().all()).await.map_err(RewrapError::other)?;
                rows.iter().map(secret_of).collect::<Result<_>>().map_err(RewrapError::other)
            },
            |db, again: Again<Uuid>| async move {
                let same = secrets().at([again.key]).when(is("sealed", again.old));
                replaced(&db, same, again.new).await
            },
        )];
        if matches!(self.wrapping, Wrapping::Main) {
            places.push(Place::rows(
                &self.db,
                Purpose::SubjectKey,
                |db| async move { all_subject_keys(&db).await.map_err(RewrapError::other) },
                |db, again: Again<Vec<Value>>| async move {
                    // Only as it was read: destroyed meanwhile, it stays so.
                    let same = subject_keys().at(again.key).when(is("sealed", again.old));
                    replaced(&db, same, again.new).await
                },
            ));
        }
        places
    }
}

fn secret_of(row: &Row) -> Result<Sealed<Uuid>> {
    let instance: Uuid = row.get("instance_id")?;
    Ok(Sealed { key: instance, context: secret_context(instance), sealed: row.get("sealed")? })
}

async fn replaced(db: &Db, same: One, new: Vec<u8>) -> std::result::Result<u64, RewrapError> {
    let changed = db.change(same, Changes::new().set("sealed", new)).await.map_err(RewrapError::other)?;
    Ok(u64::from(changed.is_some()))
}

async fn all_subject_keys(db: &Db) -> Result<Vec<Sealed<Vec<Value>>>> {
    let mut found = Vec::new();
    let mut after: Option<Vec<Value>> = None;
    loop {
        let mut page = subject_keys().all().limit(PAGE);
        page.after = after.take();
        let rows = db.find(page).await?;
        let Some(last) = rows.last() else { return Ok(found) };
        after = Some(last.key()?);
        for row in &rows {
            let context = key_context(row.get("instance_id")?, &row.get::<String>("subject")?, row.get("number")?);
            found.push(Sealed { key: row.key()?, context, sealed: row.get("sealed")? });
        }
    }
}

fn secret_row(instance: Uuid, sealed: &[u8]) -> Object {
    Object::new().set("instance_id", instance).set("sealed", sealed).set("created_at", kernoid_db::op::now())
}

#[cfg(test)]
mod tests {
    /// Erased subjects recorded before are named by the same keyed hash: HMAC-SHA-256 of the subject.
    #[test]
    fn keyed_hashes_stay_as_they_were() {
        let hash = super::secret::keyed(b"instance-secret", b"urn:example:subject");
        assert_eq!(
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "f5ef4ebce2974054188c2690403ebdd316fb5ca9515e08765cda1a057d6fb77e"
        );
    }
}
