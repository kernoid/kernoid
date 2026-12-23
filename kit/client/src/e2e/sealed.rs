// SPDX-License-Identifier: MIT
//! Encrypted collections (KPR 0006, 7): calendars, task lists and address books with an OpenPGP key of their own, whose
//! secret lies on the server wrapped for each member (`CollectionKey/get`). Their entries are JSON objects encrypted to
//! the collection's key and signed with the account's (`SealedItem`), the same as the web app writes them; what they say
//! is up to who reads them ([`crate::tasks::sealed`]).

use kernoid_codec::base64::STANDARD;
use kernoid_crypt::openpgp::{Kind, SecretKey, message};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{E2e, OPENPGP, decode, list, random_uuid};
use crate::{Client, Error, Result};

/// How often a change is made again because another device was faster.
const TRIES: usize = 5;

/// An encrypted collection: the capability its kind belongs to, its account, its id.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Collection<'a> {
    pub using: &'static str,
    pub account: &'a str,
    pub id: &'a str,
}

#[derive(Deserialize)]
struct Item {
    id: String,
    #[serde(default)]
    data: String,
}

/// An entry: its id on the server, and what it says.
pub(crate) type Entry = (String, Map<String, Value>);

fn open(key: &SecretKey, data: &str) -> Option<Map<String, Value>> {
    let opened = message::decrypt(&decode(data).ok()?, &[key], &[]).ok()?;
    serde_json::from_slice(&opened.data).ok()
}

impl E2e {
    /// Whether encrypted collections can be made here: the server has them and the tenant does not forbid them.
    pub fn collections_allowed(&self) -> bool {
        self.available && self.settings.policy.collections != "forbidden"
    }

    /// The collection's key: fetched once and unwrapped with the account's. `None` while the account's key is locked,
    /// or while nobody gave this account a copy it can open.
    async fn collection_key(&mut self, client: &Client, of: Collection<'_>) -> Result<Option<SecretKey>> {
        #[derive(Deserialize)]
        struct Wrapped {
            #[serde(default)]
            sealed: Option<String>,
        }
        if !self.is_unlocked() {
            return Ok(None);
        }
        if let Some(key) = self.collections.get(of.id) {
            return Ok(Some(key.clone()));
        }
        let get = json!({ "accountId": of.account, "ids": [of.id] });
        let result = client.call(&[of.using, OPENPGP], "CollectionKey/get", get).await?;
        let Some(sealed) = list::<Wrapped>(&result)?.into_iter().next().and_then(|found| found.sealed) else {
            return Ok(None);
        };
        let Ok(opened) = message::decrypt(&decode(&sealed)?, &self.secrets(), &[]) else { return Ok(None) };
        let key = SecretKey::import(&opened.data)?;
        self.collections.insert(of.id.to_owned(), key.clone());
        Ok(Some(key))
    }

    async fn need_collection_key(&mut self, client: &Client, of: Collection<'_>) -> Result<SecretKey> {
        self.need_unlocked()?;
        self.collection_key(client, of).await?.ok_or_else(|| Error::E2e("you were not given its key yet".into()))
    }

    /// What a collection holds, or only the entry `id`, with the state it was read in; `None` if it cannot be read
    /// here. Entries that do not open with its key are left out.
    pub(crate) async fn sealed_entries(
        &mut self,
        client: &Client,
        of: Collection<'_>,
        id: Option<&str>,
    ) -> Result<Option<(String, Vec<Entry>)>> {
        let Some(key) = self.collection_key(client, of).await? else { return Ok(None) };
        let mut get = json!({ "accountId": of.account, "collectionId": of.id });
        if let Some(id) = id {
            get["ids"] = json!([id]);
        }
        let result = client.call(&[of.using, OPENPGP], "SealedItem/get", get).await?;
        let state = result["state"].as_str().unwrap_or_default().to_owned();
        let items = list::<Item>(&result)?;
        // Post-quantum decryption of many entries takes a moment; it does not hold the runtime's other work.
        let entries = tokio::task::spawn_blocking(move || {
            items.into_iter().filter_map(|item| Some((item.id, open(&key, &item.data)?))).collect()
        })
        .await
        .map_err(|error| Error::E2e(error.to_string()))?;
        Ok(Some((state, entries)))
    }

    /// Stores an entry – new, or in place of `id` –; its id. With `state`, only if nothing changed since.
    pub(crate) async fn put_sealed(
        &mut self,
        client: &Client,
        of: Collection<'_>,
        id: Option<&str>,
        value: &Map<String, Value>,
        state: Option<&str>,
    ) -> Result<String> {
        let key = self.need_collection_key(client, of).await?;
        let text = serde_json::to_vec(value).map_err(|error| Error::E2e(error.to_string()))?;
        let data = message::encrypt(&text, &[&key.public()], Some(self.need_unlocked()?), false)?;
        let data = json!({ "data": STANDARD.encode(data) });
        let change = match id {
            Some(id) => json!({ "update": { id: data } }),
            None => json!({ "create": { "e": data } }),
        };
        let mut extra = json!({ "collectionId": of.id });
        if let Some(state) = state {
            extra["ifInState"] = json!(state);
        }
        let result = client.set(&[of.using, OPENPGP], "SealedItem", of.account, change, extra).await?;
        match id {
            Some(id) => Ok(id.to_owned()),
            None => created(&result, "e"),
        }
    }

    /// Changes an entry as it is now – if another device was faster, again on what that one made of it.
    pub(crate) async fn change_sealed(
        &mut self,
        client: &Client,
        of: Collection<'_>,
        id: &str,
        change: impl Fn(&mut Map<String, Value>) -> Result<()>,
    ) -> Result<()> {
        self.need_collection_key(client, of).await?;
        let mut tries = 0;
        loop {
            let found = self.sealed_entries(client, of, Some(id)).await?;
            let (state, entries) = found.ok_or_else(|| Error::E2e("unlock your key first".into()))?;
            let Some((_, mut value)) = entries.into_iter().find(|(found, _)| found == id) else {
                return Err(Error::Set { kind: "notFound".into(), description: None });
            };
            change(&mut value)?;
            tries += 1;
            match self.put_sealed(client, of, Some(id), &value, Some(&state)).await {
                Err(Error::Method { kind, .. }) if kind == "stateMismatch" && tries < TRIES => {}
                done => return done.map(drop),
            }
        }
    }

    /// Makes an encrypted collection of `kind` (`TaskList`, `Calendar`, `AddressBook`) with these properties: its key
    /// here, the secret wrapped for the account's own key. Its id.
    pub(crate) async fn create_sealed(
        &mut self,
        client: &Client,
        using: &'static str,
        kind: &str,
        account: &str,
        mut properties: Map<String, Value>,
    ) -> Result<String> {
        let own = self.need_unlocked()?.public();
        let address = format!("collection-{}@vault.invalid", random_uuid());
        let key = tokio::task::spawn_blocking(move || SecretKey::generate(Kind::Pqc, &[&address]))
            .await
            .map_err(|error| Error::E2e(error.to_string()))??;
        let sealed = message::encrypt(key.export()?.as_bytes(), &[&own], None, false)?;
        let public = STANDARD.encode(key.public().to_bytes()?);
        properties
            .insert("kernoid:newEncrypted".into(), json!({ "publicKey": public, "sealed": STANDARD.encode(sealed) }));
        let change = json!({ "create": { "c": properties } });
        let id = created(&client.set(&[using, OPENPGP], kind, account, change, json!({})).await?, "c")?;
        self.collections.insert(id.clone(), key);
        Ok(id)
    }
}

fn created(result: &Value, name: &str) -> Result<String> {
    let id = result["created"][name]["id"].as_str();
    id.map(str::to_owned).ok_or_else(|| Error::Protocol("what was made has no id".into()))
}

pub(crate) async fn destroy(client: &Client, of: Collection<'_>, ids: &[String]) -> Result<()> {
    let extra = json!({ "collectionId": of.id });
    client.set(&[of.using, OPENPGP], "SealedItem", of.account, json!({ "destroy": ids }), extra).await?;
    Ok(())
}

/// How many entries a collection has, readable here or not.
pub(crate) async fn count(client: &Client, of: Collection<'_>) -> Result<usize> {
    let get = json!({ "accountId": of.account, "collectionId": of.id, "properties": ["id"] });
    let result = client.call(&[of.using, OPENPGP], "SealedItem/get", get).await?;
    Ok(result["list"].as_array().map_or(0, Vec::len))
}
