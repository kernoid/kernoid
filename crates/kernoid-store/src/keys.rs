// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tenant keys: created on a tenant's first write, kept wrapped in `tenant_keys`, held unwrapped in memory.
//!
//! **Rotation.** A tenant key is rotated by adding the next number ([`TenantKeys::rotate`]); new content is sealed
//! with it, older content stays readable through the number in its header. The main key is rotated by configuring a
//! new one, keeping the old ones as previous keys until everything sealed with them is sealed again ([`crate::rewrap`]) –
//! by the owner of the schema, since the runtime role may not change keys.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use futures_util::future::BoxFuture;
use sqlx::{Connection, PgConnection, PgPool, Postgres, pool::PoolConnection};
use tokio::sync::{Mutex, MutexGuard};
use uuid::Uuid;

use crate::{
    crypto::{self, Key, SealError},
    rewrap::{Again, Place, Purpose, Sealed},
};
use kernoid_crypt::{seal, secret};

/// How long a process keeps using the tenant key it knows as current; after a rotation in another process, new
/// content uses the new key at the latest after this time.
const CURRENT_FOR: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("tenant key {number} of {tenant}: {source}")]
    Crypto { tenant: Uuid, number: u32, source: SealError },
    #[error("tenant key {number} of {tenant} does not exist")]
    Missing { tenant: Uuid, number: u32 },
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// The configured main keys: the current one wraps, previous ones only unwrap until everything is rewrapped.
#[derive(Debug, Clone)]
pub struct MainKeys {
    current: Key,
    previous: Vec<Key>,
}

impl MainKeys {
    pub fn new(current: Key, previous: Vec<Key>) -> Self {
        Self { current, previous }
    }

    /// Seals a secret with the current main key, bound to `context` – what it is and whose it is – so that it cannot
    /// be used for something else (`kernoid_crypt::seal::seal`: nonce followed by ciphertext and tag). What a purpose
    /// seals is found again when the main key changes ([`crate::rewrap`]); its contexts all begin alike.
    pub fn seal_secret(&self, purpose: Purpose, context: &[u8], secret: &[u8]) -> Result<Vec<u8>, SealError> {
        debug_assert!(context.starts_with(purpose.prefix()), "not a context of {purpose:?}");
        seal::seal(&self.current, context, secret)
    }

    /// Opens a secret sealed with the current or a previous main key; tells whether it was a previous one (as
    /// long as `kernoid keys rewrap` has not sealed it again).
    pub fn open_secret(&self, context: &[u8], sealed: &[u8]) -> Result<(zeroize::Zeroizing<Vec<u8>>, bool), SealError> {
        if let Ok(secret) = seal::open(&self.current, context, sealed) {
            return Ok((secret, false));
        }
        self.previous
            .iter()
            .find_map(|key| seal::open(key, context, sealed).ok())
            .map(|secret| (secret, true))
            .ok_or(SealError::Authentication)
    }

    /// Keyed hashes of `message` for `context`, to recognise it again without keeping it: the first is the one to keep,
    /// the others are those earlier main keys gave.
    pub fn digests(&self, context: &str, message: &[u8]) -> Vec<[u8; 32]> {
        let bound = [&(context.len() as u64).to_be_bytes(), context.as_bytes(), message].concat();
        std::iter::once(&self.current)
            .chain(&self.previous)
            // A key of its own, so that the main key itself only wraps and seals.
            .map(|main| secret::keyed(&secret::keyed(main.as_bytes(), b"kernoid digests"), &bound))
            .collect()
    }

    /// The main keys to try for a tenant key wrapped by the key with `fingerprint` (all of them if unknown).
    fn candidates(&self, fingerprint: Option<&[u8]>) -> Vec<&Key> {
        let all = std::iter::once(&self.current).chain(&self.previous);
        match fingerprint {
            Some(fingerprint) => all.filter(|key| crypto::fingerprint(key) == fingerprint).collect(),
            None => all.collect(),
        }
    }

    fn unwrap(&self, tenant: Uuid, number: u32, wrapped: &[u8], fingerprint: Option<&[u8]>) -> Result<Key, KeyError> {
        let candidates = self.candidates(fingerprint);
        let found = candidates.iter().find_map(|main| crypto::unwrap(main, tenant, number, wrapped).ok());
        found.ok_or(KeyError::Crypto { tenant, number, source: SealError::Authentication })
    }
}

#[derive(Debug)]
pub struct TenantKeys {
    pool: PgPool,
    main: MainKeys,
    keys: RwLock<HashMap<(Uuid, u32), Arc<Key>>>,
    current: RwLock<HashMap<Uuid, (u32, Instant)>>,
    /// Held by whoever has the one connection beside the pool ([`TenantKeys::connection`]).
    beside: Mutex<()>,
}

/// A connection that nobody waited for.
enum Free<'a> {
    Pooled(PoolConnection<Postgres>),
    Beside { connection: PgConnection, _turn: MutexGuard<'a, ()> },
}

impl Free<'_> {
    fn get(&mut self) -> &mut PgConnection {
        match self {
            Self::Pooled(connection) => connection,
            Self::Beside { connection, .. } => connection,
        }
    }
}

impl TenantKeys {
    pub fn new(pool: PgPool, main: Key) -> Self {
        Self::with_main_keys(pool, MainKeys::new(main, Vec::new()))
    }

    pub fn with_main_keys(pool: PgPool, main: MainKeys) -> Self {
        Self { pool, main, keys: RwLock::default(), current: RwLock::default(), beside: Mutex::default() }
    }

    /// A connection for looking a key up. Content is sealed and opened inside transactions, whose callers hold a
    /// connection already: waiting for a second one of the pool would block all of them for good once they hold every
    /// one. So it is an idle one, or else one of its own, closed after use; one such at a time.
    ///
    /// Boxed, since every call that seals holds its future: a new connection's is large.
    fn connection(&self) -> BoxFuture<'_, Result<Free<'_>, sqlx::Error>> {
        Box::pin(async move {
            if let Some(mut idle) = self.pool.try_acquire()
                && idle.ping().await.is_ok()
            {
                return Ok(Free::Pooled(idle));
            }
            let turn = self.beside.lock().await;
            let connection = PgConnection::connect_with(&self.pool.connect_options()).await?;
            Ok(Free::Beside { connection, _turn: turn })
        })
    }

    /// The main keys that wrap the tenant keys.
    pub fn main_keys(&self) -> &MainKeys {
        &self.main
    }

    /// The key new content of `tenant` is sealed with; created if the tenant has none.
    pub async fn current(&self, tenant: Uuid) -> Result<(u32, Arc<Key>), KeyError> {
        let cached = self.current.read().expect("lock").get(&tenant).copied();
        let number = match cached {
            Some((number, since)) if since.elapsed() < CURRENT_FOR => number,
            _ => {
                let number = match self.newest(tenant).await? {
                    Some(number) => number,
                    None => self.add(tenant, 1).await?,
                };
                self.current.write().expect("lock").insert(tenant, (number, Instant::now()));
                number
            }
        };
        Ok((number, self.get(tenant, number).await?))
    }

    /// Adds the tenant's next key and makes it current; returns its number.
    pub async fn rotate(&self, tenant: Uuid) -> Result<u32, KeyError> {
        let next = self.newest(tenant).await?.unwrap_or(0) + 1;
        self.add(tenant, next).await?;
        // Another process may have rotated at the same time; the newest key is current either way.
        let newest = self.newest(tenant).await?.unwrap_or(next);
        self.current.write().expect("lock").insert(tenant, (newest, Instant::now()));
        Ok(newest)
    }

    /// Key `number` of `tenant`.
    pub async fn get(&self, tenant: Uuid, number: u32) -> Result<Arc<Key>, KeyError> {
        if let Some(key) = self.keys.read().expect("lock").get(&(tenant, number)) {
            return Ok(key.clone());
        }
        let row = sqlx::query!(
            "SELECT wrapped, main_key FROM tenant_keys WHERE tenant_id = $1 AND number = $2",
            tenant,
            i32::try_from(number).map_err(|_| KeyError::Missing { tenant, number })?,
        )
        .fetch_optional(self.connection().await?.get())
        .await?
        .ok_or(KeyError::Missing { tenant, number })?;
        let key = Arc::new(self.main.unwrap(tenant, number, &row.wrapped, row.main_key.as_deref())?);
        self.keys.write().expect("lock").insert((tenant, number), key.clone());
        Ok(key)
    }

    async fn newest(&self, tenant: Uuid) -> Result<Option<u32>, KeyError> {
        let number = sqlx::query_scalar!("SELECT max(number) FROM tenant_keys WHERE tenant_id = $1", tenant)
            .fetch_one(self.connection().await?.get())
            .await?;
        Ok(number.map(|n| n as u32))
    }

    /// Adds key `number` – unless another process was faster, whose key is then used.
    async fn add(&self, tenant: Uuid, number: u32) -> Result<u32, KeyError> {
        let crypto_error = |source| KeyError::Crypto { tenant, number, source };
        let key = Key::random().map_err(crypto_error)?;
        let wrapped = crypto::wrap(&self.main.current, tenant, number, &key).map_err(crypto_error)?;
        sqlx::query!(
            "INSERT INTO tenant_keys (tenant_id, number, wrapped, main_key) VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
            tenant,
            number as i32,
            wrapped,
            &crypto::fingerprint(&self.main.current)[..],
        )
        .execute(self.connection().await?.get())
        .await?;
        Ok(number)
    }
}

/// The tenant keys, as something the main key seals. Sealing them again needs the owner of the schema: the runtime role
/// may not change keys.
pub fn under_main_key(pool: &PgPool, main: &MainKeys) -> Place {
    let current = crypto::fingerprint(&main.current);
    Place::rows(
        pool,
        Purpose::TenantKey,
        |pool| async move {
            let rows = sqlx::query!("SELECT tenant_id, number, wrapped FROM tenant_keys ORDER BY tenant_id, number")
                .fetch_all(&pool)
                .await?;
            let sealed = |tenant, number: i32, sealed| Sealed {
                key: (tenant, number),
                context: crypto::wrap_aad(tenant, number as u32),
                sealed,
            };
            Ok(rows.into_iter().map(|row| sealed(row.tenant_id, row.number, row.wrapped)).collect())
        },
        move |pool, again: Again<(Uuid, i32)>| async move {
            let (tenant, number) = again.key;
            Ok(sqlx::query!(
                "UPDATE tenant_keys SET wrapped = $3, main_key = $4
                 WHERE tenant_id = $1 AND number = $2 AND wrapped = $5",
                tenant,
                number,
                again.new,
                &current[..],
                again.old,
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_outlive_a_change_of_the_main_key() {
        let (old, new) = (Key::random().unwrap(), Key::random().unwrap());
        let kept = MainKeys::new(old.clone(), Vec::new()).digests("requests", b"asked");
        assert_eq!(kept.len(), 1);
        let after = MainKeys::new(new.clone(), vec![old]).digests("requests", b"asked");
        assert_eq!((after.len(), after[1]), (2, kept[0]));
        assert_ne!(after[0], kept[0]);
        let keys = MainKeys::new(new, Vec::new());
        assert_eq!(keys.digests("requests", b"asked")[0], after[0]);
        // Another message or context gives another one, also where the two together read the same.
        assert_ne!(keys.digests("requests", b"other")[0], after[0]);
        assert_ne!(keys.digests("requestsa", b"sked")[0], after[0]);
    }
}
