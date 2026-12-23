// SPDX-License-Identifier: AGPL-3.0-or-later
//! The instance's keys for credentials (KPR 0022, 9.3 and 10.4): the **access** key signs the requests kernoid sends to
//! wallets – its certificate is the access certificate –, the **issuing** key signs credentials and status lists.
//!
//! A key is ES256 (P-256), sealed with the main key and bound to instance and key. kernoid certifies a new key itself:
//! it makes a certification authority of its own for it and keeps that as the key's `anchor` – enough for development
//! and for wallets and verifiers told to trust it. For production the operator hands in the key's certificate request
//! (`signing_request`) and imports the chain it gets back (`import_chain`); the anchor is then the CA's.
//!
//! Like kernoid's SAML keys, these are not events: the instance's first key of each kind is made at first use.

use jiff::Timestamp;
use kernoid_accounts::InstanceInfo;
use kernoid_crypt::jose::SigningKey;
use kernoid_crypt::pki::{
    issue::{Algorithm as CertAlgorithm, KeyPair, Params, signing_request},
    x509::Certificate,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{not_found, refused};
use crate::{Oidc, Result, internal};
use kernoid_store::{
    PgPool, Purpose,
    rewrap::{Again, Place, Sealed},
};

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyPurpose {
    /// Signs requests to wallets (the access certificate).
    Access,
    /// Signs credentials and status lists.
    Issuing,
}

impl KeyPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Issuing => "issuing",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "access" => Some(Self::Access),
            "issuing" => Some(Self::Issuing),
            _ => None,
        }
    }
}

/// A key as administrators see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialKeyInfo {
    pub id: Uuid,
    pub purpose: KeyPurpose,
    pub active: bool,
    pub created_at: Timestamp,
    /// The subjects of the chain, leaf first.
    pub chain: Vec<String>,
    /// PEM: the chain, leaf first.
    pub chain_pem: String,
    /// PEM: the certification authority kernoid made for the key, when it certified it itself.
    pub anchor_pem: Option<String>,
    /// SHA-256 of the leaf certificate, base64url – what `x509_hash:` names.
    pub leaf_hash: String,
}

/// A key to sign with, its chain and its anchor.
#[derive(Debug)]
pub struct ActiveKey {
    pub id: Uuid,
    pub key: SigningKey,
    pub chain: Vec<Vec<u8>>,
    pub anchor: Option<Vec<u8>>,
}

fn context(instance: Uuid, key: Uuid) -> Vec<u8> {
    format!("kernoid/credential-key/v1/{instance}/{key}").into_bytes()
}

fn pem(der: &[u8]) -> String {
    kernoid_codec::x509::pem::encode("CERTIFICATE", der)
}

fn subject(der: &[u8]) -> String {
    Certificate::read_pem_or_der(der).map(|c| c.subject().to_string()).unwrap_or_else(|_| "?".into())
}

/// A new key, certified by a certification authority made for it.
fn make(domain: &str, purpose: KeyPurpose) -> Result<(KeyPair, Vec<u8>, Vec<u8>)> {
    let ca_key = KeyPair::generate(CertAlgorithm::EcdsaP256).map_err(internal)?;
    let ca = Params::authority(&format!("kernoid {} CA {domain}", purpose.as_str()))
        .self_signed(&ca_key)
        .map_err(internal)?;
    let key = KeyPair::generate(CertAlgorithm::EcdsaP256).map_err(internal)?;
    let leaf = Params {
        common_name: Some(format!("kernoid {} {domain}", purpose.as_str())),
        ..Params::new([domain.to_owned()])
    }
    .signed_by(&key, &ca, &ca_key)
    .map_err(internal)?;
    Ok((key, leaf.der().to_vec(), ca.der().to_vec()))
}

impl Oidc {
    /// Makes a key for `purpose`, certified by kernoid itself; active when `active` (and no other is).
    async fn make_credential_key(&self, instance: &InstanceInfo, purpose: KeyPurpose, active: bool) -> Result<Uuid> {
        let domain = instance.primary_domain.clone();
        let (key, leaf, ca) = tokio::task::spawn_blocking(move || make(&domain, purpose)).await.map_err(internal)??;
        let id = Uuid::now_v7();
        let sealed = self
            .main
            .seal_secret(Purpose::CredentialKey, &context(instance.id, id), key.pkcs8_der())
            .map_err(internal)?;
        sqlx::query!(
            "INSERT INTO credential_keys (id, instance_id, purpose, sealed, chain, anchor, active)
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            id,
            instance.id,
            purpose.as_str(),
            sealed,
            &[leaf],
            ca,
            active,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(id)
    }

    /// The active key for `purpose` – made at first use.
    pub async fn active_credential_key(&self, instance: &InstanceInfo, purpose: KeyPurpose) -> Result<ActiveKey> {
        for _ in 0..2 {
            let row = sqlx::query!(
                "SELECT id, sealed, chain, anchor FROM credential_keys
                 WHERE instance_id = $1 AND purpose = $2 AND active",
                instance.id,
                purpose.as_str(),
            )
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?;
            if let Some(row) = row {
                let (pkcs8, _) = self.main.open_secret(&context(instance.id, row.id), &row.sealed).map_err(internal)?;
                let key = SigningKey::from_pkcs8(&pkcs8).map_err(internal)?;
                return Ok(ActiveKey { id: row.id, key, chain: row.chain, anchor: row.anchor });
            }
            // Another process may be quicker: the unique index keeps one active key, and both read it.
            self.make_credential_key(instance, purpose, true).await?;
        }
        Err(internal("the credential key could not be stored"))
    }

    pub async fn credential_keys(&self, instance: Uuid) -> Result<Vec<CredentialKeyInfo>> {
        let rows = sqlx::query!(
            "SELECT id, purpose, active, created_at, chain, anchor FROM credential_keys
             WHERE instance_id = $1 ORDER BY purpose, created_at DESC",
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|row| CredentialKeyInfo {
                id: row.id,
                purpose: KeyPurpose::parse(&row.purpose).unwrap_or(KeyPurpose::Access),
                active: row.active,
                created_at: row.created_at.to_jiff(),
                chain: row.chain.iter().map(|c| subject(c)).collect(),
                chain_pem: row.chain.iter().map(|c| pem(c)).collect(),
                anchor_pem: row.anchor.as_deref().map(pem),
                leaf_hash: row.chain.first().map(|c| kernoid_credentials::trust::x509_hash(c)).unwrap_or_default(),
            })
            .collect())
    }

    /// A new key for `purpose`, not active yet, certified by kernoid until a chain is imported.
    pub async fn add_credential_key(&self, instance: &InstanceInfo, purpose: KeyPurpose) -> Result<Uuid> {
        self.make_credential_key(instance, purpose, false).await
    }

    async fn credential_key_pair(&self, instance: Uuid, key: Uuid) -> Result<(KeyPair, String)> {
        let row = sqlx::query!(
            "SELECT sealed, purpose FROM credential_keys WHERE id = $1 AND instance_id = $2",
            key,
            instance,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the credential key"))?;
        let (pkcs8, _) = self.main.open_secret(&context(instance, key), &row.sealed).map_err(internal)?;
        Ok((KeyPair::from_pkcs8(&pkcs8).map_err(internal)?, row.purpose))
    }

    /// The key's certificate request (PKCS #10, PEM) for the instance's primary domain – what the operator hands to a CA.
    pub async fn credential_key_request(&self, instance: &InstanceInfo, key: Uuid) -> Result<String> {
        let (pair, _) = self.credential_key_pair(instance.id, key).await?;
        let request = signing_request(std::slice::from_ref(&instance.primary_domain), &pair).map_err(internal)?;
        Ok(kernoid_codec::x509::pem::encode("CERTIFICATE REQUEST", &request))
    }

    /// Takes the chain a CA gave for the key (PEM, leaf first, without the anchor): the leaf must certify the key.
    pub async fn import_credential_chain(&self, instance: Uuid, key: Uuid, chain_pem: &str) -> Result<()> {
        let chain = kernoid_codec::x509::pem::decode_all(chain_pem.as_bytes(), "CERTIFICATE")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| refused("the chain is not PEM certificates"))?;
        let leaf = Certificate::read_pem_or_der(&chain[0]).map_err(|e| refused(format!("the leaf: {e}")))?;
        let certified = kernoid_crypt::jose::PublicKey::from_certificate(&leaf)
            .map_err(|e| refused(format!("the leaf's key: {e}")))?;
        let (pair, _) = self.credential_key_pair(instance, key).await?;
        let own = SigningKey::from_pkcs8(pair.pkcs8_der()).map_err(internal)?.public_key();
        if certified != own {
            return Err(refused("the leaf certifies another key"));
        }
        for der in &chain[1..] {
            Certificate::read_pem_or_der(der).map_err(|e| refused(format!("a certificate of the chain: {e}")))?;
        }
        sqlx::query!(
            "UPDATE credential_keys SET chain = $3, anchor = NULL WHERE id = $1 AND instance_id = $2",
            key,
            instance,
            &chain,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(())
    }

    /// Signs with `key` from now on; the key of the same purpose active so far stays until it is removed.
    pub async fn activate_credential_key(&self, instance: Uuid, key: Uuid) -> Result<()> {
        let mut transaction = self.pool().begin().await.map_err(internal)?;
        let purpose = sqlx::query_scalar!(
            "SELECT purpose FROM credential_keys WHERE id = $1 AND instance_id = $2 FOR UPDATE",
            key,
            instance,
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the credential key"))?;
        sqlx::query!(
            "UPDATE credential_keys SET active = false WHERE instance_id = $1 AND purpose = $2 AND active",
            instance,
            purpose,
        )
        .execute(&mut *transaction)
        .await
        .map_err(internal)?;
        sqlx::query!("UPDATE credential_keys SET active = true WHERE id = $1", key)
            .execute(&mut *transaction)
            .await
            .map_err(internal)?;
        transaction.commit().await.map_err(internal)
    }

    /// Removes a key that is not active.
    pub async fn remove_credential_key(&self, instance: Uuid, key: Uuid) -> Result<()> {
        let removed = sqlx::query!(
            "DELETE FROM credential_keys WHERE id = $1 AND instance_id = $2 AND NOT active",
            key,
            instance,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        if removed.rows_affected() == 0 {
            return Err(refused("only a key that is not active can be removed"));
        }
        Ok(())
    }
}

/// SHA-256 of `der`, hex – for display.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect()
}

/// The keys for digital credentials, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::CredentialKey,
        |pool| async move {
            let rows = sqlx::query!("SELECT id, instance_id, sealed FROM credential_keys").fetch_all(&pool).await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed { key: row.id, context: context(row.instance_id, row.id), sealed: row.sealed })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE credential_keys SET sealed = $2 WHERE id = $1 AND sealed = $3",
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
