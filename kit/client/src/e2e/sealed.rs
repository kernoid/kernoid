// SPDX-License-Identifier: MIT
//! Encrypted calendars, task lists and address books (KPR 0006, 7): collections with an OpenPGP key of their own, whose
//! secret lies on the server only wrapped for each member's key (`CollectionKey`). An entry (`SealedItem`) is a JSON
//! object encrypted to the collection's key and signed by who wrote it; the server stores it blind. The same as the web
//! app writes. What the entries mean is said by [`tasks::sealed`](crate::tasks::sealed) and
//! [`calendars::sealed`](crate::calendars::sealed).

use kernoid_codec::base64::STANDARD;
use kernoid_crypt::openpgp::{Kind, PublicKey, SecretKey, message};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{E2e, OPENPGP, decode, list, random_uuid};
use crate::{Client, Error, Result};

/// The properties of an entry.
pub type Object = Map<String, Value>;

/// An encrypted collection: the capability its type belongs to ([`TASKS`](crate::TASKS),
/// [`CALENDARS`](crate::CALENDARS) …), the account it is in, its id.
#[derive(Debug, Clone, Copy)]
pub struct Collection<'a> {
    pub capability: &'a str,
    pub account: &'a str,
    pub id: &'a str,
}

/// Why an encrypted collection cannot be read here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shut {
    /// The account's own key is not unlocked.
    Locked,
    /// No member has given the account the collection's key.
    NotGiven,
}

impl From<Shut> for Error {
    fn from(shut: Shut) -> Self {
        Self::E2e(match shut {
            Shut::Locked => "unlock your key first".into(),
            Shut::NotGiven => "no member gave you the key of this collection yet".into(),
        })
    }
}

/// An entry read: its id on the server and what it says.
#[derive(Debug, Clone, PartialEq)]
pub struct SealedEntry {
    pub id: String,
    pub value: Object,
}

#[derive(Deserialize)]
struct Wrapped {
    #[serde(default)]
    sealed: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    id: String,
    #[serde(default)]
    data: String,
}

/// How often a change is tried again when another device was faster.
const ATTEMPTS: usize = 5;

fn open(data: &str, key: &SecretKey) -> Option<Object> {
    let opened = message::decrypt(&decode(data).ok()?, &[key], &[]).ok()?;
    serde_json::from_slice(&opened.data).ok()
}

fn seal(value: &Object, to: &PublicKey, signer: &SecretKey) -> Result<String> {
    let text = serde_json::to_vec(value).map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(STANDARD.encode(message::encrypt(&text, &[to], Some(signer), false)?))
}

fn stopped(error: tokio::task::JoinError) -> Error {
    Error::E2e(error.to_string())
}

impl E2e {
    /// Whether encrypted collections can be made here: the server has them and the tenant does not forbid them.
    pub fn collections_allowed(&self) -> bool {
        self.available && self.settings.policy.collections != "forbidden"
    }

    /// A collection's key out of what a member wrapped for the account; none if it is for another key.
    fn unwrap_key(&self, sealed: &str) -> Result<Option<SecretKey>> {
        let Ok(opened) = message::decrypt(&decode(sealed)?, &self.secrets(), &[]) else { return Ok(None) };
        Ok(Some(SecretKey::import(&opened.data)?))
    }

    /// The collection's key: its wrapped secret fetched once and opened with the account's key.
    async fn collection_key(
        &mut self,
        client: &Client,
        of: Collection<'_>,
    ) -> Result<std::result::Result<SecretKey, Shut>> {
        if self.current.is_none() {
            return Ok(Err(Shut::Locked));
        }
        if let Some(key) = self.collections.get(of.id) {
            return Ok(Ok(key.clone()));
        }
        let arguments = json!({ "accountId": of.account, "ids": [of.id] });
        let result = client.call(&[of.capability, OPENPGP], "CollectionKey/get", arguments).await?;
        let Some(sealed) = list::<Wrapped>(&result)?.into_iter().next().and_then(|wrapped| wrapped.sealed) else {
            return Ok(Err(Shut::NotGiven));
        };
        // Given to a key the account has no more: as if it was not given.
        let Some(key) = self.unwrap_key(&sealed)? else { return Ok(Err(Shut::NotGiven)) };
        self.collections.insert(of.id.to_owned(), key.clone());
        Ok(Ok(key))
    }

    /// Why an encrypted collection cannot be read here; none if it can.
    pub async fn shut(&mut self, client: &Client, of: Collection<'_>) -> Result<Option<Shut>> {
        Ok(self.collection_key(client, of).await?.err())
    }

    /// What an encrypted collection holds, or why it cannot be read here. An entry that is damaged or encrypted to
    /// another key is left out.
    pub async fn sealed_entries(
        &mut self,
        client: &Client,
        of: Collection<'_>,
    ) -> Result<std::result::Result<Vec<SealedEntry>, Shut>> {
        let key = match self.collection_key(client, of).await? {
            Ok(key) => key,
            Err(shut) => return Ok(Err(shut)),
        };
        let arguments = json!({ "accountId": of.account, "collectionId": of.id });
        let result = client.call(&[of.capability, OPENPGP], "SealedItem/get", arguments).await?;
        let items = list::<Item>(&result)?;
        let entries = tokio::task::spawn_blocking(move || {
            let read = |item: Item| Some(SealedEntry { value: open(&item.data, &key)?, id: item.id });
            items.into_iter().filter_map(read).collect()
        });
        Ok(Ok(entries.await.map_err(stopped)?))
    }

    /// One entry as it is now, with the state of the collection; none if it is gone.
    async fn sealed_entry_in(
        &mut self,
        client: &Client,
        of: Collection<'_>,
        id: &str,
    ) -> Result<Option<(Object, Value)>> {
        let key = self.collection_key(client, of).await??;
        let arguments = json!({ "accountId": of.account, "collectionId": of.id, "ids": [id] });
        let result = client.call(&[of.capability, OPENPGP], "SealedItem/get", arguments).await?;
        let Some(item) = list::<Item>(&result)?.into_iter().next() else { return Ok(None) };
        let value = tokio::task::spawn_blocking(move || open(&item.data, &key)).await.map_err(stopped)?;
        let value = value.ok_or_else(|| Error::E2e("this entry cannot be read with the collection's key".into()))?;
        Ok(Some((value, result["state"].clone())))
    }

    /// One entry as it is now; none if it is gone.
    pub async fn sealed_entry(&mut self, client: &Client, of: Collection<'_>, id: &str) -> Result<Option<Object>> {
        Ok(self.sealed_entry_in(client, of, id).await?.map(|(value, _)| value))
    }

    /// How many entries a collection has, readable here or not.
    pub async fn count_sealed(client: &Client, of: Collection<'_>) -> Result<usize> {
        let arguments = json!({ "accountId": of.account, "collectionId": of.id, "properties": ["id"] });
        let result = client.call(&[of.capability, OPENPGP], "SealedItem/get", arguments).await?;
        Ok(list::<Item>(&result)?.len())
    }

    /// An entry as it is stored: encrypted to the collection's key, signed with the account's, base64.
    async fn seal_entry(&mut self, client: &Client, of: Collection<'_>, value: &Object) -> Result<String> {
        let public = self.collection_key(client, of).await??.public();
        let signer = self.need_unlocked()?.clone();
        let value = value.clone();
        tokio::task::spawn_blocking(move || seal(&value, &public, &signer)).await.map_err(stopped)?
    }

    async fn set_sealed(client: &Client, of: Collection<'_>, change: Value) -> Result<Value> {
        let more = json!({ "collectionId": of.id });
        client.set(&[of.capability, OPENPGP], "SealedItem", of.account, change, more).await
    }

    /// Stores a new entry; its id.
    pub async fn add_sealed(&mut self, client: &Client, of: Collection<'_>, value: &Object) -> Result<String> {
        let data = self.seal_entry(client, of, value).await?;
        let result = Self::set_sealed(client, of, json!({ "create": { "e": { "data": data } } })).await?;
        let id = result.pointer("/created/e/id").and_then(Value::as_str);
        id.map(str::to_owned).ok_or_else(|| Error::Protocol("the entry has no id".into()))
    }

    /// Changes an entry as it is now, not as it was read before; if another device changes something in between, again.
    pub async fn change_sealed(
        &mut self,
        client: &Client,
        of: Collection<'_>,
        id: &str,
        change: impl Fn(&mut Object) -> Result<()>,
    ) -> Result<()> {
        for attempt in 1.. {
            let gone = || Error::Set { kind: "notFound".into(), description: Some("the entry is gone".into()) };
            let (mut value, state) = self.sealed_entry_in(client, of, id).await?.ok_or_else(gone)?;
            change(&mut value)?;
            let data = self.seal_entry(client, of, &value).await?;
            let update = json!({ "ifInState": state, "update": { id: { "data": data } } });
            match Self::set_sealed(client, of, update).await {
                Err(Error::Method { kind, .. }) if kind == "stateMismatch" && attempt < ATTEMPTS => {}
                other => return other.map(drop),
            }
        }
        unreachable!("the last attempt returns")
    }

    /// Removes entries.
    pub async fn remove_sealed(client: &Client, of: Collection<'_>, ids: &[String]) -> Result<()> {
        Self::set_sealed(client, of, json!({ "destroy": ids })).await.map(drop)
    }

    /// Makes an encrypted collection of a type – `TaskList`, `Calendar`, `AddressBook` – with `properties` (`name` …):
    /// its key here, the secret wrapped for the account's own. Its id.
    pub async fn create_sealed(
        &mut self,
        client: &Client,
        capability: &str,
        kind: &str,
        mut properties: Object,
    ) -> Result<String> {
        let own = self.need_unlocked()?.public();
        let account = client.primary(capability)?;
        let name = format!("collection-{}@vault.invalid", random_uuid());
        let made = tokio::task::spawn_blocking(move || -> Result<_> {
            let key = SecretKey::generate(Kind::Pqc, &[name.as_str()])?;
            let sealed = message::encrypt(key.export()?.as_bytes(), &[&own], None, false)?;
            let public = key.public().to_bytes()?;
            Ok((key, public, sealed))
        });
        let (key, public, sealed) = made.await.map_err(stopped)??;
        let keys = json!({ "publicKey": STANDARD.encode(public), "sealed": STANDARD.encode(sealed) });
        properties.insert("kernoid:newEncrypted".into(), keys);
        let change = json!({ "create": { "c": properties } });
        let result = client.set(&[capability, OPENPGP], kind, &account, change, json!({})).await?;
        let id = result.pointer("/created/c/id").and_then(Value::as_str);
        let id = id.ok_or_else(|| Error::Protocol("the collection has no id".into()))?.to_owned();
        self.collections.insert(id.clone(), key);
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(key: SecretKey) -> E2e {
        E2e { available: true, current: Some(key.clone()), unlocked: vec![key], ..E2e::default() }
    }

    fn entries(key: &SecretKey, items: &Value) -> Vec<Object> {
        let items = items.as_array().unwrap().iter();
        items.map(|item| open(item["data"].as_str().unwrap(), key).unwrap()).collect()
    }

    /// The file is made by the web app's own code, `web/app/src/e2e/sealed.ts` and `web/app/src/tasks/sealed.ts`.
    #[test]
    fn what_the_web_app_stores_is_read() {
        let stored: Value = serde_json::from_str(include_str!("../../tests/data/sealed-by-the-web-app.json")).unwrap();
        let e2e = with(SecretKey::import(stored["own"].as_str().unwrap().as_bytes()).unwrap());
        let key = e2e.unwrap_key(stored["tasks"]["sealed"].as_str().unwrap()).unwrap().unwrap();
        let tasks = entries(&key, &stored["tasks"]["items"]);
        assert_eq!((&tasks[0]["title"], &tasks[0]["priority"]), (&json!("Straße fegen"), &json!(1)));
        assert!(tasks[0]["uid"].is_string() && !tasks[0].contains_key("taskListIds"));
        assert_eq!(tasks[1]["recurrenceOverrides"], json!({ "2026-11-05T18:00:00": { "progress": "completed" } }));

        let key = e2e.unwrap_key(stored["calendar"]["sealed"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(entries(&key, &stored["calendar"]["items"])[0]["title"], "Lunch");
        // Another list's key opens none of it.
        assert!(open(stored["tasks"]["items"][0]["data"].as_str().unwrap(), &key).is_none());
        let other = with(SecretKey::generate(Kind::Compatible, &["bob@example.org"]).unwrap());
        assert!(other.unwrap_key(stored["tasks"]["sealed"].as_str().unwrap()).unwrap().is_none());
    }

    #[test]
    fn an_entry_goes_there_and_back() {
        let own = SecretKey::generate(Kind::Pqc, &["alice@example.org"]).unwrap();
        let key = SecretKey::generate(Kind::Pqc, &["collection@vault.invalid"]).unwrap();
        let Value::Object(value) = json!({ "@type": "Task", "title": "Gießen" }) else { panic!() };
        let sealed = seal(&value, &key.public(), &own).unwrap();
        assert_eq!(open(&sealed, &key), Some(value));
        // Signed by who wrote it.
        let read = message::decrypt(&decode(&sealed).unwrap(), &[&key], &[&own.public()]).unwrap();
        assert!(read.verified_by.is_some());
    }
}
