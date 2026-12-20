// SPDX-License-Identifier: AGPL-3.0-or-later
//! Subject keys (KPR 0020, 2.2): 32 random bytes per subject and number, sealed with the owner's tenant key in
//! `privacy_subject_keys` – never in events – and the sealed payloads of erasable members in `privacy_payloads`.
//! Destroying both is the erasure. And the instance's secret for keyed hashes of subjects, sealed with the main key.

use std::{collections::HashMap, sync::Arc};

use aws_lc_rs::hmac;
use kernoid_crypt::seal;
use kernoid_privacy::erasable::SubjectKey;
use kernoid_store::{MainKeys, TenantKeys};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::privacy::{PrivacyError, Result};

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

/// The keys of subjects of one installation.
#[derive(Debug, Clone)]
pub struct SubjectKeys {
    pool: PgPool,
    tenants: Arc<TenantKeys>,
    main: MainKeys,
}

impl SubjectKeys {
    pub fn new(pool: PgPool, main: MainKeys) -> Self {
        let tenants = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
        Self { pool, tenants, main }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The subject's newest key and its number, made (sealed with `owner`'s tenant key) if the subject has none – on
    /// `connection`, so that it commits with what it seals.
    pub async fn current(
        &self,
        connection: &mut PgConnection,
        instance: Uuid,
        owner: Uuid,
        subject: &str,
    ) -> Result<(u32, SubjectKey)> {
        if let Some(row) = sqlx::query!(
            "SELECT number, owner, tenant_key, sealed FROM privacy_subject_keys
             WHERE instance_id = $1 AND subject = $2 ORDER BY number DESC LIMIT 1",
            instance,
            subject,
        )
        .fetch_optional(&mut *connection)
        .await?
        {
            let number = row.number as u32;
            return Ok((
                number,
                self.unseal(instance, subject, number, row.owner, row.tenant_key as u32, &row.sealed).await?,
            ));
        }
        let key = SubjectKey::generate();
        let (tenant_key, sealing) = self.tenants.current(owner).await?;
        let sealed = seal::seal(&sealing, &key_context(instance, subject, 1), key.as_bytes())?;
        let inserted = sqlx::query!(
            "INSERT INTO privacy_subject_keys (instance_id, subject, number, owner, tenant_key, sealed)
             VALUES ($1, $2, 1, $3, $4, $5) ON CONFLICT DO NOTHING",
            instance,
            subject,
            owner,
            tenant_key as i32,
            sealed,
        )
        .execute(&mut *connection)
        .await?;
        if inserted.rows_affected() == 0 {
            // Another writer was faster: take its key.
            return Box::pin(self.current(connection, instance, owner, subject)).await;
        }
        Ok((1, key))
    }

    async fn unseal(
        &self,
        instance: Uuid,
        subject: &str,
        number: u32,
        owner: Uuid,
        tenant_key: u32,
        sealed: &[u8],
    ) -> Result<SubjectKey> {
        let wrapping = self.tenants.get(owner, tenant_key).await?;
        let opened = seal::open(&wrapping, &key_context(instance, subject, number), sealed)?;
        SubjectKey::from_slice(&opened).ok_or(PrivacyError::Corrupt("a subject key of the wrong length"))
    }

    /// The keys of `subjects` in `instance` that still exist: (subject, number) → key.
    pub async fn existing(&self, instance: Uuid, subjects: &[String]) -> Result<HashMap<(String, u32), SubjectKey>> {
        let mut connection = self.pool.acquire().await?;
        self.existing_on(&mut connection, instance, subjects).await
    }

    /// As [`existing`](Self::existing), on `connection`.
    pub async fn existing_on(
        &self,
        connection: &mut PgConnection,
        instance: Uuid,
        subjects: &[String],
    ) -> Result<HashMap<(String, u32), SubjectKey>> {
        let rows = sqlx::query!(
            "SELECT subject, number, owner, tenant_key, sealed FROM privacy_subject_keys
             WHERE instance_id = $1 AND subject = ANY($2)",
            instance,
            subjects,
        )
        .fetch_all(&mut *connection)
        .await?;
        let mut keys = HashMap::with_capacity(rows.len());
        for row in rows {
            let number = row.number as u32;
            let key =
                self.unseal(instance, &row.subject, number, row.owner, row.tenant_key as u32, &row.sealed).await?;
            keys.insert((row.subject, number), key);
        }
        Ok(keys)
    }

    /// Destroys every key and sealed payload of `subject` in `instance`; returns how many keys there were.
    pub async fn destroy(&self, connection: &mut PgConnection, instance: Uuid, subject: &str) -> Result<u64> {
        sqlx::query!("DELETE FROM privacy_payloads WHERE instance_id = $1 AND subject = $2", instance, subject)
            .execute(&mut *connection)
            .await?;
        let keys =
            sqlx::query!("DELETE FROM privacy_subject_keys WHERE instance_id = $1 AND subject = $2", instance, subject)
                .execute(&mut *connection)
                .await?;
        Ok(keys.rows_affected())
    }

    /// The instance's secret for keyed hashes; made on first use.
    pub async fn secret(&self, instance: Uuid) -> Result<Vec<u8>> {
        let context = secret_context(instance);
        if let Some(sealed) = sqlx::query_scalar!("SELECT sealed FROM privacy_secrets WHERE instance_id = $1", instance)
            .fetch_optional(&self.pool)
            .await?
        {
            let (secret, _) = self.main.open_secret(&context, &sealed)?;
            return Ok(secret.to_vec());
        }
        let secret = kernoid_privacy::erasable::SubjectKey::generate();
        let sealed = self.main.seal_secret(&context, secret.as_bytes())?;
        self.adopt_secret(instance, &sealed).await?;
        Box::pin(self.secret(instance)).await
    }

    /// The secret sealed as it is stored, to keep a copy beside the list of erased subjects.
    pub async fn sealed_secret(&self, instance: Uuid) -> Result<Vec<u8>> {
        self.secret(instance).await?;
        Ok(sqlx::query_scalar!("SELECT sealed FROM privacy_secrets WHERE instance_id = $1", instance)
            .fetch_one(&self.pool)
            .await?)
    }

    /// Takes a sealed secret (from the copy beside the list of erased subjects) if the instance has none – after a
    /// restore from a backup older than the secret. Refuses one the main keys do not open.
    pub async fn adopt_secret(&self, instance: Uuid, sealed: &[u8]) -> Result<()> {
        self.main.open_secret(&secret_context(instance), sealed)?;
        sqlx::query!(
            "INSERT INTO privacy_secrets (instance_id, sealed) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            instance,
            sealed,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The keyed hash of `subject` in `instance` (HMAC-SHA256 with the instance's secret): it names an erased subject
    /// without personal data, and cannot be computed from a guessed identifier without the secret.
    pub async fn subject_hash(&self, instance: Uuid, subject: &str) -> Result<Vec<u8>> {
        let secret = self.secret(instance).await?;
        Ok(keyed_hash(&secret, subject))
    }
}

/// HMAC-SHA256 of `subject` under `secret`.
pub fn keyed_hash(secret: &[u8], subject: &str) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::sign(&key, subject.as_bytes()).as_ref().to_vec()
}

#[cfg(test)]
mod tests {
    /// Erased subjects recorded before are named by the same keyed hash: HMAC-SHA-256 of the subject.
    #[test]
    fn keyed_hashes_stay_as_they_were() {
        let hash = super::keyed_hash(b"instance-secret", "urn:example:subject");
        assert_eq!(hash.iter().map(|b| format!("{b:02x}")).collect::<String>(), "f5ef4ebce2974054188c2690403ebdd316fb5ca9515e08765cda1a057d6fb77e");
    }
}
