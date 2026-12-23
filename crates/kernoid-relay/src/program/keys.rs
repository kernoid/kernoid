// SPDX-License-Identifier: AGPL-3.0-or-later
//! Founding keys: `krf1.<identity>.<secret>`. The relay keeps the SHA-256 of a key and compares it in constant time;
//! the key itself is shown once, when it is made.

use std::sync::{Arc, LazyLock};

use axum::http::{Extensions, HeaderMap};
use kernoid_crypt::secret;
use kernoid_db::{
    Changes, Collection, Db, Field, Object, Part, Row, Step,
    op::{self, empty},
};
use uuid::Uuid;

use super::{TENANT, config::Founding};
use crate::{BoxFuture, FOUNDER_HEADER, Founder, Founders};

const PREFIX: &str = "krf1";
const MAX_NAME: usize = 200;

fn part() -> &'static Part {
    static PART: LazyLock<Part> = LazyLock::new(|| {
        let keys = Collection::new("relay_founding_keys")
            .field(Field::id("id"))
            .field(Field::text("name").max(MAX_NAME))
            .field(Field::bytes("hash").max(32))
            .field(Field::time("created_at"))
            .field(Field::time("revoked_at").optional())
            .key(&["id"]);
        Part::declare("relay_program", vec![vec![Step::Create(keys)]]).expect("the declaration is sound")
    });
    &PART
}

fn table() -> &'static Arc<Collection> {
    part().of("relay_founding_keys")
}

#[derive(Debug, thiserror::Error)]
pub(super) enum KeyError {
    #[error(transparent)]
    Database(#[from] kernoid_db::Error),
    #[error(transparent)]
    NoRandomness(#[from] secret::NoRandomness),
    #[error("a key's name has 1 to {MAX_NAME} characters, none of them a control character")]
    Name,
}

/// A founding key as it is kept.
pub(super) struct Key {
    pub id: Uuid,
    pub name: String,
    hash: Vec<u8>,
    pub created_at: jiff::Timestamp,
    pub revoked_at: Option<jiff::Timestamp>,
}

impl Key {
    fn of(row: &Row) -> Result<Self, kernoid_db::Error> {
        Ok(Self {
            id: row.get("id")?,
            name: row.get("name")?,
            hash: row.get("hash")?,
            created_at: row.get("created_at")?,
            revoked_at: row.get("revoked_at")?,
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct Keys {
    db: Db,
}

impl Keys {
    pub async fn open(db: Db) -> Result<Self, kernoid_db::Error> {
        db.migrate(part()).await?;
        Ok(Self { db })
    }

    /// Makes a key; the text is nowhere else.
    pub async fn add(&self, name: &str) -> Result<String, KeyError> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
            return Err(KeyError::Name);
        }
        let id = Uuid::now_v7();
        let key = format!("{PREFIX}.{}.{}", id.simple(), secret::token()?);
        let kept = Object::new()
            .set("id", id)
            .set("name", name)
            .set("hash", secret::lookup_hash(&key).to_vec())
            .set("created_at", op::now());
        self.db.insert(table(), kept).await?;
        Ok(key)
    }

    /// All keys, oldest first.
    pub async fn all(&self) -> Result<Vec<Key>, kernoid_db::Error> {
        self.db.find(table().all()).await?.iter().map(Key::of).collect()
    }

    /// Revokes a key; false if there is none that is valid.
    pub async fn revoke(&self, id: Uuid) -> Result<bool, kernoid_db::Error> {
        let one = table().at([id]).when(empty("revoked_at"));
        Ok(self.db.change(one, Changes::new().set("revoked_at", op::now())).await?.is_some())
    }

    /// The identity of a key that is valid.
    async fn valid(&self, key: &str) -> Result<Option<Uuid>, kernoid_db::Error> {
        let mut parts = key.splitn(3, '.');
        let (Some(PREFIX), Some(id), Some(_)) = (parts.next(), parts.next(), parts.next()) else { return Ok(None) };
        let Ok(id) = Uuid::try_parse(id) else { return Ok(None) };
        let Some(row) = self.db.get(table().at([id])).await? else { return Ok(None) };
        let kept = Key::of(&row)?;
        let same = secret::eq(&kept.hash, &secret::lookup_hash(key));
        Ok((same && kept.revoked_at.is_none()).then_some(id))
    }
}

/// Whoever holds a founding key, unless nobody founds.
#[derive(Debug)]
pub(super) struct ByKey {
    pub keys: Keys,
    pub founding: Founding,
}

impl Founders for ByKey {
    fn founder<'a>(&'a self, _: &'a Extensions, headers: &'a HeaderMap) -> BoxFuture<'a, Option<Founder>> {
        Box::pin(async move {
            if self.founding == Founding::Nobody {
                return None;
            }
            let key = headers.get(FOUNDER_HEADER)?.to_str().ok()?;
            match self.keys.valid(key).await {
                Ok(id) => id.map(|account| Founder { tenant: TENANT, account }),
                Err(error) => {
                    tracing::error!(%error, "looking a founding key up failed");
                    None
                }
            }
        })
    }

    fn refusal(&self) -> &'static str {
        match self.founding {
            Founding::Nobody => "no new spaces are founded on this relay",
            _ => "founding a space on this relay needs one of its founding keys",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_key_is_valid_until_it_is_revoked() {
        let db: Db = kernoid_db::sqlite::SqliteDb::in_memory().await.unwrap().into();
        let keys = Keys::open(db).await.unwrap();
        let key = keys.add("Ada").await.unwrap();
        let other = keys.add("Grace").await.unwrap();
        let id = keys.valid(&key).await.unwrap().expect("valid");
        let secret_of = |key: &str| key.rsplit_once('.').unwrap().1.to_owned();
        let mixed = format!("krf1.{}.{}", id.simple(), secret_of(&other));
        for wrong in ["", "krf1", "krf1..", &key[..key.len() - 1], &mixed, &secret_of(&key)] {
            assert_eq!(keys.valid(wrong).await.unwrap(), None, "{wrong}");
        }
        let kept = keys.all().await.unwrap();
        assert_eq!(kept.iter().map(|key| key.name.as_str()).collect::<Vec<_>>(), ["Ada", "Grace"]);
        assert!(!kept.iter().any(|kept| key.as_bytes().windows(8).any(|part| kept.hash.starts_with(part))));
        assert!(keys.revoke(id).await.unwrap());
        assert!(!keys.revoke(id).await.unwrap());
        assert_eq!(keys.valid(&key).await.unwrap(), None);
        assert!(keys.valid(&other).await.unwrap().is_some());
        assert!(keys.add(" ").await.is_err());
        assert!(keys.add("a\tb").await.is_err());
    }
}
