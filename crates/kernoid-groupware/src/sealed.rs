// SPDX-License-Identifier: AGPL-3.0-or-later
//! Encrypted calendars and address books (KPR 0006, 7): a collection made with a key of its own. Its entries are
//! OpenPGP messages the members' apps write – an event or a contact as the apps describe it –, which kernoid keeps,
//! counts against the quota and tells of (the store's modseq moves), but cannot read: no CalDAV or CardDAV, no
//! free/busy, no invitations by the server. The collection's secret key is wrapped for each member, as a vault's is.

use jiff::Timestamp;
use kernoid_mail::StoreChange;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Groupware, GroupwareError, Result,
    changes::{self, Change, Entry, ObjectType},
    holder::{CALENDARS, CONTACTS},
    keep,
};

/// The largest entry taken (the table's limit).
const MAX_ITEM: usize = 1_048_576;
/// The largest public or wrapped key taken.
const MAX_KEY: usize = 65_536;

/// One entry of an encrypted collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedItem {
    pub id: Uuid,
    pub data: Vec<u8>,
    pub updated: Timestamp,
}

/// Who has the key of an encrypted collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectionKeys {
    /// Wrapped for the member asked about.
    pub sealed: Option<Vec<u8>>,
    pub members: Vec<Uuid>,
}

/// Whether a collection of the account is encrypted, and whether it is one at all.
async fn sealed_collection(connection: &mut PgConnection, account: Uuid, collection: Uuid) -> Result<bool> {
    let row = sqlx::query_scalar!(
        r#"SELECT collection_key IS NOT NULL AS "sealed!" FROM calendars WHERE id = $1 AND account_id = $2
           UNION ALL
           SELECT collection_key IS NOT NULL AS "sealed!" FROM addressbooks WHERE id = $1 AND account_id = $2"#,
        collection,
        account,
    )
    .fetch_optional(connection)
    .await?;
    row.ok_or(GroupwareError::NotFound("the collection"))
}

/// Plain iCalendar or vCard never goes into an encrypted collection – CalDAV, CardDAV, JMAP, invitations, imports.
pub(crate) async fn refuse_plain(connection: &mut PgConnection, collection: Uuid) -> Result<()> {
    let sealed = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM calendars WHERE id = $1 AND collection_key IS NOT NULL)
               OR EXISTS (SELECT 1 FROM addressbooks WHERE id = $1 AND collection_key IS NOT NULL) AS "sealed!""#,
        collection,
    )
    .fetch_one(connection)
    .await?;
    if sealed { Err(GroupwareError::Invalid("the collection is end-to-end encrypted".into())) } else { Ok(()) }
}

/// An encrypted entry, without its content.
pub(crate) struct Item {
    pub id: Uuid,
    pub size: i64,
}

/// A collection's encrypted entries, with the sizes that destroying it frees.
pub(crate) async fn items(connection: &mut PgConnection, collection: Uuid) -> Result<Vec<Item>> {
    Ok(sqlx::query_as!(
        Item,
        r#"SELECT id, length(data)::bigint AS "size!" FROM sealed_items WHERE collection_id = $1"#,
        collection
    )
    .fetch_all(connection)
    .await?)
}

/// Removes a collection's encrypted entries and wrapped keys, as the collection goes.
pub(crate) async fn remove_collection(connection: &mut PgConnection, collection: Uuid) -> Result<()> {
    sqlx::query!("DELETE FROM sealed_items WHERE collection_id = $1", collection).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM collection_keys WHERE collection_id = $1", collection).execute(&mut *connection).await?;
    Ok(())
}

/// Tells of a change in an encrypted collection: by the store's state, and of a task list by the journal too, which
/// says whether tasks moved (`changes::changed_types`).
async fn changed(change: &mut StoreChange, collection: Uuid) -> Result<()> {
    let modseq = change.next_modseq().await?;
    let account = change.account();
    let list = sqlx::query_scalar!(
        r#"SELECT 1 AS "one!" FROM calendars WHERE id = $1 AND 'VTODO' = ANY(components)"#,
        collection
    );
    if list.fetch_optional(change.connection()).await?.is_some() {
        let entry = Entry::new(ObjectType::TaskList, collection, Change::Updated);
        changes::record(change.connection(), account, modseq, entry).await?;
    }
    Ok(())
}

impl Groupware {
    /// Makes a new, empty calendar or address book encrypted: its public key, and its secret key wrapped for `member`
    /// (the creator). A collection with entries, or the default one, stays as it is.
    pub async fn seal_collection(
        &self,
        account: Uuid,
        collection: Uuid,
        public_key: &[u8],
        member: Uuid,
        sealed: &[u8],
    ) -> Result<()> {
        if public_key.is_empty() || public_key.len() > MAX_KEY || sealed.is_empty() || sealed.len() > MAX_KEY {
            return Err(GroupwareError::Invalid("a key has 1 to 65536 bytes".into()));
        }
        let mut change = self.change(account).await?;
        let calendar = sqlx::query!(
            r#"UPDATE calendars c SET collection_key = $3 WHERE c.id = $1 AND c.account_id = $2 AND NOT c.is_default
                 AND c.collection_key IS NULL AND NOT EXISTS (SELECT 1 FROM calendar_events e WHERE e.calendar_id = c.id)"#,
            collection,
            account,
            public_key,
        )
        .execute(change.connection())
        .await?
        .rows_affected();
        let addressbook = sqlx::query!(
            r#"UPDATE addressbooks b SET collection_key = $3 WHERE b.id = $1 AND b.account_id = $2 AND NOT b.is_default
                 AND b.collection_key IS NULL AND NOT EXISTS (SELECT 1 FROM contacts c WHERE c.addressbook_id = b.id)"#,
            collection,
            account,
            public_key,
        )
        .execute(change.connection())
        .await?
        .rows_affected();
        if calendar + addressbook == 0 {
            return Err(GroupwareError::Invalid(
                "only a new, empty collection that is not the default is encrypted".into(),
            ));
        }
        sqlx::query!(
            "INSERT INTO collection_keys (collection_id, account_id, sealed) VALUES ($1, $2, $3)",
            collection,
            member,
            sealed,
        )
        .execute(change.connection())
        .await?;
        changed(&mut change, collection).await?;
        change.commit().await?;
        Ok(())
    }

    /// The entries of an encrypted collection of `account`, oldest first.
    pub async fn sealed_items(&self, account: Uuid, collection: Uuid) -> Result<Vec<SealedItem>> {
        let mut read = self.read(account).await?;
        if !sealed_collection(read.connection(), account, collection).await? {
            return Err(GroupwareError::Invalid("the collection is not encrypted".into()));
        }
        let rows = sqlx::query!(
            "SELECT id, data, updated_at FROM sealed_items WHERE account_id = $1 AND collection_id = $2 ORDER BY id",
            account,
            collection,
        )
        .fetch_all(read.connection())
        .await?;
        read.finish().await?;
        Ok(rows
            .into_iter()
            .map(|row| SealedItem { id: row.id, data: row.data, updated: row.updated_at.to_jiff() })
            .collect())
    }

    /// Stores an entry – new, or replacing `id` – and counts it against the quota; returns its id.
    pub async fn put_sealed_item(
        &self,
        account: Uuid,
        collection: Uuid,
        id: Option<Uuid>,
        data: &[u8],
    ) -> Result<Uuid> {
        if data.is_empty() || data.len() > MAX_ITEM {
            return Err(GroupwareError::TooLarge { limit: MAX_ITEM as u64 });
        }
        let mut change = self.change(account).await?;
        if !sealed_collection(change.connection(), account, collection).await? {
            return Err(GroupwareError::Invalid("the collection is not encrypted".into()));
        }
        let old = match id {
            Some(id) => Some(
                sqlx::query_scalar!(
                    r#"SELECT length(data)::bigint AS "size!" FROM sealed_items
                       WHERE id = $1 AND account_id = $2 AND collection_id = $3 FOR UPDATE"#,
                    id,
                    account,
                    collection,
                )
                .fetch_optional(change.connection())
                .await?
                .ok_or(GroupwareError::NotFound("the entry"))?,
            ),
            None => None,
        };
        change.charge(data.len() as i64 - old.unwrap_or(0)).await?;
        let id = id.unwrap_or_else(Uuid::now_v7);
        sqlx::query!(
            "INSERT INTO sealed_items (id, account_id, collection_id, data) VALUES ($1, $2, $3, $4)
             ON CONFLICT (id) DO UPDATE SET data = $4, updated_at = now()",
            id,
            account,
            collection,
            data,
        )
        .execute(change.connection())
        .await?;
        changed(&mut change, collection).await?;
        change.commit().await?;
        Ok(id)
    }

    pub async fn destroy_sealed_item(&self, account: Uuid, collection: Uuid, id: Uuid) -> Result<()> {
        let mut change = self.change(account).await?;
        let held = change.held().await?;
        if !held.is_empty() {
            let calendar =
                sqlx::query_scalar!(r#"SELECT EXISTS (SELECT 1 FROM calendars WHERE id = $1) AS "is!""#, collection)
                    .fetch_one(change.connection())
                    .await?;
            keep(&held, if calendar { CALENDARS } else { CONTACTS }, &[id, collection])?;
        }
        let size = sqlx::query_scalar!(
            r#"DELETE FROM sealed_items WHERE id = $1 AND account_id = $2 AND collection_id = $3
               RETURNING length(data)::bigint AS "size!""#,
            id,
            account,
            collection,
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the entry"))?;
        change.charge(-size).await?;
        changed(&mut change, collection).await?;
        change.commit().await?;
        Ok(())
    }

    /// The keys of a collection of `account`: its secret key wrapped for `member`, if it was given to them, and the
    /// accounts that have it. A plain collection has none.
    pub async fn collection_keys(&self, account: Uuid, collection: Uuid, member: Uuid) -> Result<CollectionKeys> {
        let mut read = self.read(account).await?;
        sealed_collection(read.connection(), account, collection).await?;
        let rows = sqlx::query!(
            r#"SELECT account_id, CASE WHEN account_id = $2 THEN sealed END AS sealed
               FROM collection_keys WHERE collection_id = $1 ORDER BY account_id"#,
            collection,
            member,
        )
        .fetch_all(read.connection())
        .await?;
        read.finish().await?;
        let mut keys = CollectionKeys::default();
        for row in rows {
            keys.members.push(row.account_id);
            keys.sealed = row.sealed.or(keys.sealed);
        }
        Ok(keys)
    }

    /// Gives members the key of an encrypted collection of `account` (or replaces it); `None` takes it away. All of it
    /// or nothing, and the store's state moves: a new member hears that its key is there. Whether the caller
    /// administers the collection – owns it, or shares it at `admin` – it has checked.
    pub async fn set_collection_keys(
        &self,
        account: Uuid,
        collection: Uuid,
        members: &[(Uuid, Option<Vec<u8>>)],
    ) -> Result<()> {
        if members.iter().any(|(_, key)| key.as_ref().is_some_and(|key| key.is_empty() || key.len() > MAX_KEY)) {
            return Err(GroupwareError::Invalid("a wrapped key has 1 to 65536 bytes".into()));
        }
        let mut change = self.change(account).await?;
        if !sealed_collection(change.connection(), account, collection).await? {
            return Err(GroupwareError::Invalid("the collection is not encrypted".into()));
        }
        for (member, key) in members {
            match key {
                Some(sealed) => {
                    sqlx::query!(
                        "INSERT INTO collection_keys (collection_id, account_id, sealed) VALUES ($1, $2, $3)
                         ON CONFLICT (collection_id, account_id) DO UPDATE SET sealed = $3, created_at = now()",
                        collection,
                        member,
                        sealed,
                    )
                    .execute(change.connection())
                    .await?
                }
                None => {
                    sqlx::query!(
                        "DELETE FROM collection_keys WHERE collection_id = $1 AND account_id = $2",
                        collection,
                        member
                    )
                    .execute(change.connection())
                    .await?
                }
            };
        }
        if !members.is_empty() {
            changed(&mut change, collection).await?;
        }
        change.commit().await?;
        Ok(())
    }
}
