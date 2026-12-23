// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as a SAML service provider: its metadata and its keys.

use kernoid_accounts::InstanceInfo;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::refused;
use crate::{Oidc, Result, internal};
use kernoid_store::{
    PgPool, Purpose,
    rewrap::{Again, Place, Sealed},
};

/// One of kernoid's SAML keys of an instance (KPR 0023, 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlKeyInfo {
    pub id: Uuid,
    /// `next` (in the metadata, not signing), `active` (signing) or `retired` (only decrypting).
    pub state: String,
    pub created_at: jiff::Timestamp,
    pub state_since: jiff::Timestamp,
    /// SHA-256 of the certificate, in hex – what providers show.
    pub fingerprint: String,
}

impl Oidc {
    /// kernoid's SAML service provider metadata for an instance, with its SAML keys – the active one and, while a
    /// key changes, the next one.
    pub async fn saml_metadata(&self, instance: &InstanceInfo) -> Result<String> {
        self.saml_sp_key(instance).await?;
        let certificates: Vec<Vec<u8>> = self
            .saml_sp_keys(instance.id)
            .await?
            .into_iter()
            .filter(|(info, _)| info.state != "retired")
            .map(|(_, key)| key.certificate)
            .collect();
        let domain = &instance.primary_domain;
        Ok(crate::saml::metadata(
            &self.saml_entity_id(domain),
            &self.saml_acs_url(domain),
            &self.saml_slo_url(domain),
            &certificates,
        ))
    }

    /// kernoid's SAML keys of an instance, the active one first, then the next, then retired ones (newest first).
    pub(super) async fn saml_sp_keys(&self, instance: Uuid) -> Result<Vec<(SamlKeyInfo, crate::saml::SpKey)>> {
        let context = context(instance);
        let rows = sqlx::query!(
            "SELECT id, state, created_at, state_since, private_sealed, certificate FROM saml_sp_keys
             WHERE instance_id = $1
             ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'next' THEN 1 ELSE 2 END, created_at DESC",
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let mut keys = Vec::new();
        for row in rows {
            let (private, _) = self.main.open_secret(&context, &row.private_sealed).map_err(internal)?;
            let fingerprint = Sha256::digest(&row.certificate).iter().map(|byte| format!("{byte:02X}")).collect();
            let info = SamlKeyInfo {
                id: row.id,
                state: row.state,
                created_at: row.created_at.to_jiff(),
                state_since: row.state_since.to_jiff(),
                fingerprint,
            };
            let key =
                crate::saml::SpKey { private: zeroize::Zeroizing::new(private.to_vec()), certificate: row.certificate };
            keys.push((info, key));
        }
        Ok(keys)
    }

    /// Makes a SAML key for the instance and stores it in `state`; false if another one in that state was quicker.
    async fn make_saml_key(&self, instance: &InstanceInfo, state: &str) -> Result<bool> {
        let context = context(instance.id);
        let entity = self.saml_entity_id(&instance.primary_domain);
        let key = tokio::task::spawn_blocking(move || crate::saml::SpKey::generate(&entity))
            .await
            .map_err(internal)?
            .map_err(internal)?;
        let sealed = self.main.seal_secret(Purpose::SamlKey, &context, &key.private).map_err(internal)?;
        let inserted = sqlx::query!(
            "INSERT INTO saml_sp_keys (id, instance_id, state, private_sealed, certificate) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT DO NOTHING",
            Uuid::now_v7(),
            instance.id,
            state,
            sealed,
            key.certificate,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(inserted.rows_affected() == 1)
    }

    /// kernoid's active SAML key of the instance – made at first use, sealed with the main key.
    pub async fn saml_sp_key(&self, instance: &InstanceInfo) -> Result<crate::saml::SpKey> {
        for _ in 0..2 {
            if let Some((info, key)) = self.saml_sp_keys(instance.id).await?.into_iter().next()
                && info.state == "active"
            {
                return Ok(key);
            }
            // Another process may make one at the same time; the first one stays, and both read it.
            self.make_saml_key(instance, "active").await?;
        }
        Err(internal("kernoid's SAML key could not be stored"))
    }

    /// kernoid's SAML keys of the instance, as administrators see them.
    pub async fn saml_keys(&self, instance: Uuid) -> Result<Vec<SamlKeyInfo>> {
        Ok(self.saml_sp_keys(instance).await?.into_iter().map(|(info, _)| info).collect())
    }

    /// Starts a change of kernoid's SAML key: a new key, `next` – in the metadata and decrypting, not signing yet –
    /// until it is activated, once the providers have taken in the new metadata. Returns its id; if a key waits
    /// already, that one's.
    pub async fn add_saml_key(&self, instance: &InstanceInfo) -> Result<Uuid> {
        self.saml_sp_key(instance).await?;
        for _ in 0..2 {
            let keys = self.saml_sp_keys(instance.id).await?;
            if let Some((info, _)) = keys.into_iter().find(|(info, _)| info.state == "next") {
                return Ok(info.id);
            }
            self.make_saml_key(instance, "next").await?;
        }
        Err(internal("kernoid's SAML key could not be stored"))
    }

    /// Signs with the waiting key `key` from now on; the key active so far is retired: it leaves the metadata and only
    /// decrypts what providers still encrypt for it.
    pub async fn activate_saml_key(&self, instance: Uuid, key: Uuid) -> Result<()> {
        let mut transaction = self.pool().begin().await.map_err(internal)?;
        let waiting = sqlx::query_scalar!(
            "SELECT id FROM saml_sp_keys WHERE id = $1 AND instance_id = $2 AND state = 'next' FOR UPDATE",
            key,
            instance,
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(internal)?;
        if waiting.is_none() {
            return Err(refused("only the waiting key can be activated"));
        }
        sqlx::query!(
            "UPDATE saml_sp_keys SET state = 'retired', state_since = now() WHERE instance_id = $1 AND state = 'active'",
            instance,
        )
        .execute(&mut *transaction)
        .await
        .map_err(internal)?;
        sqlx::query!("UPDATE saml_sp_keys SET state = 'active', state_since = now() WHERE id = $1", key)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }
}

fn context(instance: Uuid) -> Vec<u8> {
    format!("kernoid/saml-sp-key/v1/{instance}").into_bytes()
}

/// The SAML keys of instances, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::SamlKey,
        |pool| async move {
            let rows =
                sqlx::query!("SELECT id, instance_id, private_sealed FROM saml_sp_keys").fetch_all(&pool).await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed { key: row.id, context: context(row.instance_id), sealed: row.private_sealed })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE saml_sp_keys SET private_sealed = $2 WHERE id = $1 AND private_sealed = $3",
                again.key,
                again.new,
                again.old
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}
