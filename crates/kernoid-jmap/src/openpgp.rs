// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's JMAP extension for end-to-end encryption (`https://kernoid.dev/jmap/openpgp`, KPR 0006, 4.3): the
//! caller's own keys with the protected copies of their secret keys (`OpenPgpKey/get`, `/set`), the public keys of
//! others (`OpenPgpKey/lookup`: local accounts from the directory, others through their domain's Web Key Directory),
//! and the account's settings with its tenant's policy (`E2eSettings/get`, `/set`). Secret keys are never here
//! unprotected: the client makes them and protects them before they come.

use std::{
    future::Future,
    hash::{DefaultHasher, Hash, Hasher},
    pin::Pin,
};

use kernoid_accounts::{
    Address, Identity, IdentityError,
    openpgp::{E2eSettings, KeyCopy, OpenPgpKeyInfo},
    tenant::E2eRule,
};
use kernoid_codec::base64::STANDARD;
use kernoid_groupware::{GroupwareError, Level};
use serde_json::{Map, Value, json};

use crate::{
    method::{Found, Object, SINGLETON, Set, SetError, account_id, bad, members, respond, strings},
    request::{Context, MethodError, MethodResult},
};

pub const OPENPGP: &str = "https://kernoid.dev/jmap/openpgp";
/// Addresses one lookup may ask for.
const MAX_LOOKUP: usize = 50;

/// Where keys of addresses outside the instance come from: their domain's Web Key Directory, asked by the server
/// (through its outbound client – public addresses over HTTPS only). The public keys found, binary.
pub trait KeyDirectory: Send + Sync {
    fn lookup<'a>(&'a self, address: &'a str) -> Pin<Box<dyn Future<Output = Vec<Vec<u8>>> + Send + 'a>>;
}

fn b64(bytes: &[u8]) -> Value {
    json!(STANDARD.encode(bytes))
}

pub(crate) fn b64_or_null(bytes: Option<&[u8]>) -> Value {
    bytes.map_or(Value::Null, b64)
}

/// The keys of a calendar or address book that is to be made encrypted.
pub(crate) struct NewKeys {
    public: Vec<u8>,
    /// The secret key wrapped for the creator.
    sealed: Vec<u8>,
}

/// `kernoid:newEncrypted` (`publicKey`, `sealed`) of a collection to be made (KPR 0006, 7).
pub(crate) fn new_encrypted(object: &Object) -> Result<Option<NewKeys>, SetError> {
    const NAME: &str = "kernoid:newEncrypted";
    let Some(encrypted) = object.get(NAME).filter(|value| !value.is_null()) else { return Ok(None) };
    let encrypted = members(NAME, encrypted, &["publicKey", "sealed"])?;
    let field = |key: &str| {
        let decoded = encrypted.get(key).and_then(Value::as_str).and_then(|text| STANDARD.decode(text).ok());
        decoded.ok_or_else(|| bad(&format!("{NAME}/{key}"), "is base64"))
    };
    Ok(Some(NewKeys { public: field("publicKey")?, sealed: field("sealed")? }))
}

/// Makes a calendar or address book just made encrypted, if it has `keys`. If that fails, the collection goes again.
pub(crate) async fn seal_new(
    groupware: &kernoid_groupware::Groupware,
    owner: uuid::Uuid,
    creator: uuid::Uuid,
    id: uuid::Uuid,
    keys: Option<NewKeys>,
) -> Result<uuid::Uuid, kernoid_groupware::GroupwareError> {
    let Some(keys) = keys else { return Ok(id) };
    if let Err(error) = groupware.seal_collection(owner, id, &keys.public, creator, &keys.sealed).await {
        let _ = groupware.destroy_calendar(kernoid_groupware::Viewer::owner(owner), id, true).await;
        let _ = groupware.destroy_addressbook(owner, id, true).await;
        return Err(error);
    }
    Ok(id)
}

fn bytes(value: &Value, what: &str) -> Result<Vec<u8>, SetError> {
    value
        .as_str()
        .and_then(|text| STANDARD.decode(text).ok())
        .ok_or_else(|| SetError::invalid(format!("{what} is base64")))
}

fn copy_object(copy: &KeyCopy) -> Value {
    json!({ "protected": b64(&copy.protected), "salt": copy.salt.as_deref().map(b64) })
}

fn key_object(key: &OpenPgpKeyInfo) -> Value {
    let copies: Map<String, Value> = key.copies.iter().map(|c| (c.label.clone(), copy_object(c))).collect();
    json!({
        "id": key.fingerprint,
        "kind": key.kind,
        "publicKey": b64(&key.public_key),
        "created": format!("{:.0}", key.created_at),
        "retired": key.retired_at.map(|at| format!("{:.0}", at)),
        "copies": copies,
    })
}

fn copy_from(label: &str, value: &Value) -> Result<KeyCopy, SetError> {
    let object = value.as_object().ok_or_else(|| SetError::invalid("a copy is an object"))?;
    if object.keys().any(|key| key != "protected" && key != "salt") {
        return Err(bad("copies", "have protected and salt"));
    }
    let protected = bytes(object.get("protected").unwrap_or(&Value::Null), "protected")?;
    let salt = match object.get("salt") {
        None | Some(Value::Null) => None,
        Some(salt) => Some(bytes(salt, "salt")?),
    };
    Ok(KeyCopy { label: label.to_owned(), protected, salt })
}

fn rule(rule: E2eRule) -> &'static str {
    rule.as_str()
}

fn settings_object(settings: &E2eSettings) -> Value {
    json!({
        "id": SINGLETON,
        "mail": settings.mail,
        "policy": {
            "mail": rule(settings.policy.mail),
            "vaults": rule(settings.policy.vaults),
            "collections": rule(settings.policy.collections),
            "recovery": settings.policy.recovery,
        },
        "recoveryKey": settings.recovery_key.as_ref().map(|(id, key)| json!({ "id": id, "publicKey": b64(key) })),
    })
}

fn state_of(value: &Value) -> String {
    let mut hasher = DefaultHasher::new();
    value.to_string().hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

impl From<IdentityError> for SetError {
    fn from(error: IdentityError) -> Self {
        match error {
            IdentityError::At { error, .. } => (*error).into(),
            IdentityError::Refused(text) => Self::invalid(text),
            IdentityError::NotFound(_) => Self::not_found(),
            IdentityError::Exists(_) => Self::of("alreadyExists"),
            IdentityError::Store(_) => Self::internal(&error),
            other => Self::forbidden(other.to_string()),
        }
    }
}

/// An account and the key wrapped for it, `None` to take it away.
type MemberKey = (uuid::Uuid, Option<Vec<u8>>);

/// The accounts a patch gives a wrapped key, or takes it from: `members/<account id>` with the key in base64 or null.
pub(crate) fn member_keys(patch: &Object) -> Result<Vec<MemberKey>, SetError> {
    patch
        .iter()
        .map(|(key, value)| {
            let member = key
                .strip_prefix("members/")
                .and_then(|member| uuid::Uuid::parse_str(member).ok())
                .ok_or_else(|| SetError::invalid(format!("{key} cannot be set")))?;
            let sealed = if value.is_null() { None } else { Some(bytes(value, "a wrapped key")?) };
            Ok((member, sealed))
        })
        .collect()
}

impl Context<'_> {
    /// The identity, for the caller's own account only: keys belong to the account that holds them.
    fn keys_of_own(&self, args: &Object) -> Result<&Identity, MethodError> {
        let identity = self.jmap.identity.as_ref().ok_or_else(|| MethodError::new("unknownMethod", "no keys here"))?;
        if account_id(args)? != self.caller.account {
            return Err(MethodError::new("accountNotSupportedByMethod", "keys are in the caller's own account"));
        }
        Ok(identity)
    }

    fn creator(&self) -> String {
        format!("account:{}", self.caller.account)
    }

    async fn keys_state(&self, identity: &Identity) -> Result<(Vec<OpenPgpKeyInfo>, String), MethodError> {
        let keys = identity.openpgp_keys(self.caller.account).await.map_err(MethodError::server_fail)?;
        let state = state_of(&Value::Array(keys.iter().map(key_object).collect()));
        Ok((keys, state))
    }

    pub async fn openpgp_key_get(&self, args: Object) -> MethodResult {
        let (keys, state) = self.keys_state(self.keys_of_own(&args)?).await?;
        self.get(&args)?.choose(&keys, |key| key.fingerprint.clone(), |key| key_object(key)).answer(
            "OpenPgpKey/get",
            self.caller.account,
            state,
        )
    }

    /// `create`: `publicKey` and `copies` (`{ label: { protected, salt } }`); the key in use until then is retired.
    /// `update`: `retired: true`, or `copies/<label>` set to a copy or `null`. Keys are never destroyed – what was
    /// encrypted to them would be lost.
    pub async fn openpgp_key_set(&mut self, args: Object) -> MethodResult {
        let identity = self.keys_of_own(&args)?.clone();
        let account = self.caller.account;
        let creator = self.creator();
        let mut set = Set::new(&args, account, self.keys_state(&identity).await?.1)?;
        for (creation, object) in set.creates() {
            let result = async {
                SetError::only(&object, &["publicKey", "copies"])?;
                let public = bytes(object.get("publicKey").unwrap_or(&Value::Null), "publicKey")?;
                let copies = object
                    .get("copies")
                    .and_then(Value::as_object)
                    .ok_or_else(|| SetError::invalid("copies is an object"))?
                    .iter()
                    .map(|(label, copy)| copy_from(label, copy))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(json!({ "id": identity.add_openpgp_key(account, &public, copies, &creator).await? }))
            };
            let result = result.await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let fingerprint = self.created_or(&id);
            let result = async {
                for (property, value) in &patch {
                    if property == "retired" {
                        if value != &Value::Bool(true) {
                            return Err(SetError::invalid("a retired key stays retired"));
                        }
                        identity.retire_openpgp_key(account, &fingerprint, &creator).await?;
                    } else if let Some(label) = property.strip_prefix("copies/") {
                        if value.is_null() {
                            identity.remove_openpgp_key_copy(account, &fingerprint, label, &creator).await?;
                        } else {
                            let copy = copy_from(label, value)?;
                            identity.set_openpgp_key_copy(account, &fingerprint, copy, &creator).await?;
                        }
                    } else {
                        return Err(SetError::invalid(format!("{property} cannot be set")));
                    }
                }
                Ok(())
            };
            let result = result.await;
            set.updated(id, result);
        }
        set.refuse_destroys(&SetError::forbidden("keys are retired, not destroyed"));
        set.finish("OpenPgpKey/set", self.keys_state(&identity).await?.1)
    }

    /// The public keys in use for `emails`: local accounts of the instance first, else the address's Web Key
    /// Directory. Each entry says where its keys came from (`local`, `wkd`); an address without keys has none.
    pub async fn openpgp_key_lookup(&self, args: Object) -> MethodResult {
        let identity = self.keys_of_own(&args)?;
        let emails = strings(&args, "emails")?;
        if emails.len() > MAX_LOOKUP {
            return Err(MethodError::new("requestTooLarge", format!("at most {MAX_LOOKUP} addresses")));
        }
        let instance = identity.tenant_instance(self.caller.tenant).await.map_err(MethodError::server_fail)?;
        let mut list = Vec::new();
        for email in emails {
            let Ok(address) = Address::parse(&email) else {
                list.push(json!({ "email": email, "keys": [] }));
                continue;
            };
            if let Some(key) = identity.published_key(instance, &address).await.map_err(MethodError::server_fail)? {
                list.push(json!({
                    "email": email,
                    "keys": [{ "id": key.fingerprint, "kind": key.kind, "publicKey": b64(&key.public_key), "source": "local" }],
                }));
                continue;
            }
            let mut keys = Vec::new();
            if let Some(directory) = &self.jmap.key_directory {
                for found in directory.lookup(address.as_str()).await {
                    // Only keys that name the address and can be encrypted to.
                    let Ok(key) = kernoid_crypt::openpgp::PublicKey::parse(&found) else { continue };
                    let names = key.addresses().iter().any(|a| a.eq_ignore_ascii_case(address.as_str()));
                    let Some(kind) = key.kind() else { continue };
                    if names && key.can_encrypt() {
                        let kind = match kind {
                            kernoid_crypt::openpgp::Kind::Pqc => "pqc",
                            kernoid_crypt::openpgp::Kind::Compatible => "compatible",
                        };
                        keys.push(
                            json!({ "id": key.fingerprint(), "kind": kind, "publicKey": b64(&found), "source": "wkd" }),
                        );
                    }
                }
            }
            list.push(json!({ "email": email, "keys": keys }));
        }
        respond("OpenPgpKey/lookup", json!({ "accountId": self.caller.account.to_string(), "list": list }))
    }

    async fn e2e_settings(&self, identity: &Identity) -> Result<(Value, String), MethodError> {
        let settings = identity.e2e_settings(self.caller.account).await.map_err(MethodError::server_fail)?;
        let object = settings_object(&settings);
        let state = state_of(&object);
        Ok((object, state))
    }

    pub async fn e2e_settings_get(&self, args: Object) -> MethodResult {
        let (object, state) = self.e2e_settings(self.keys_of_own(&args)?).await?;
        self.get(&args)?.singleton(object).answer("E2eSettings/get", self.caller.account, state)
    }

    /// Only `mail` can be set, as the tenant's policy allows.
    pub async fn e2e_settings_set(&self, args: Object) -> MethodResult {
        let identity = self.keys_of_own(&args)?;
        let account = self.caller.account;
        let mut set = Set::new(&args, account, self.e2e_settings(identity).await?.1)?;
        for (id, patch) in set.updates() {
            let result = async {
                if id != SINGLETON {
                    return Err(SetError::not_found());
                }
                for (property, value) in &patch {
                    match (property.as_str(), value) {
                        ("mail", Value::Bool(on)) => identity.set_mail_e2e(account, *on, &self.creator()).await?,
                        ("id", Value::String(id)) if id == SINGLETON => {}
                        (other, _) => return Err(SetError::invalid(format!("{other} cannot be set"))),
                    }
                }
                Ok(())
            };
            let result = result.await;
            set.updated(id, result);
        }
        let singleton = SetError::new("singleton", "there is one object of settings");
        set.refuse_creates(&singleton);
        set.refuse_destroys(&singleton);
        set.finish("E2eSettings/set", self.e2e_settings(identity).await?.1)
    }

    /// The encrypted collection `collectionId` names and the caller's level on it.
    async fn sealed_collection(&self, args: &Object, wanted: Level) -> Result<(uuid::Uuid, uuid::Uuid), MethodError> {
        let (owner, access) = self.groupware_access(args).await?;
        let collection = args
            .get("collectionId")
            .and_then(Value::as_str)
            .and_then(|id| self.id(id))
            .ok_or_else(|| MethodError::invalid("collectionId is required"))?;
        if !access.allows(collection, wanted) {
            return Err(MethodError::new("forbidden", "not allowed in this collection"));
        }
        Ok((owner, collection))
    }

    /// `SealedItem/get` (KPR 0006, 7): the entries of an encrypted calendar or address book (`collectionId`), with
    /// `data` (an OpenPGP message, base64) and `updated`.
    pub async fn sealed_item_get(&self, args: Object) -> MethodResult {
        let (owner, collection) = self.sealed_collection(&args, Level::Read).await?;
        let groupware = self.groupware()?;
        let items = groupware.sealed_items(owner, collection).await?;
        let state = groupware.state(owner).await?;
        let found = self.get(&args)?.choose(
            &items,
            |item| item.id.to_string(),
            |item| {
                json!({
                    "id": item.id.to_string(),
                    "data": b64(&item.data),
                    "updated": format!("{:.0}", item.updated),
                })
            },
        );
        in_collection(found.answer("SealedItem/get", owner, state), collection)
    }

    /// `SealedItem/set`: `create` and `update` with `data` (base64), `destroy` – in one encrypted collection.
    pub async fn sealed_item_set(&mut self, args: Object) -> MethodResult {
        let (owner, collection) = self.sealed_collection(&args, Level::Write).await?;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        let data = |object: &Object| {
            SetError::only(object, &["data"])?;
            bytes(object.get("data").unwrap_or(&Value::Null), "data")
        };
        for (creation, object) in set.creates() {
            let result = async {
                let id = groupware.put_sealed_item(owner, collection, None, &data(&object)?).await?;
                Ok(json!({ "id": id.to_string() }))
            };
            let result = result.await;
            set.created(&mut self.created, creation, result);
        }
        for (id, object) in set.updates() {
            let result = async {
                let item = self.id(&id).ok_or_else(SetError::not_found)?;
                groupware.put_sealed_item(owner, collection, Some(item), &data(&object)?).await?;
                Ok(())
            };
            let result = result.await;
            set.updated(id, result);
        }
        for id in set.destroys() {
            let result = async {
                let item = self.id(&id).ok_or_else(SetError::not_found)?;
                Ok(groupware.destroy_sealed_item(owner, collection, item).await?)
            };
            let result = result.await;
            set.destroyed(id, result);
        }
        in_collection(set.finish("SealedItem/set", groupware.state(owner).await?), collection)
    }

    /// `CollectionKey/get`: for the collections asked for (`ids`), the caller's wrapped key (or null) and the accounts
    /// that have one.
    pub async fn collection_key_get(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let mut found = Found::default();
        for id in self.get(&args)?.required()? {
            let collection = self.id(&id).filter(|c| access.allows(*c, Level::Read));
            // The level says nothing about whose collection it is: the store does.
            let keys = match collection {
                Some(collection) => groupware.collection_keys(owner, collection, self.caller.account).await,
                None => Err(GroupwareError::NotFound("the collection")),
            };
            let keys = match keys {
                Err(GroupwareError::NotFound(_)) => {
                    found.not_found.push(id);
                    continue;
                }
                keys => keys?,
            };
            found.list.push(json!({
                "id": id,
                "sealed": b64_or_null(keys.sealed.as_deref()),
                "members": keys.members.iter().map(uuid::Uuid::to_string).collect::<Vec<_>>(),
            }));
        }
        found.stateless("CollectionKey/get", owner)
    }

    /// `CollectionKey/set`: `update` of a collection with `members/<account id>` – a wrapped key or null; for whoever may
    /// administer the collection (its owner, or a grant at `admin`).
    pub async fn collection_key_set(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let mut set = Set::stateless(&args, owner)?;
        let only_updates = SetError::forbidden("the keys of a collection are updated, member by member");
        set.refuse_creates(&only_updates);
        set.refuse_destroys(&only_updates);
        for (id, patch) in set.updates() {
            let result = async {
                let collection = self.id(&id).ok_or_else(SetError::not_found)?;
                if !access.allows(collection, Level::Admin) {
                    return Err(SetError::forbidden("only who administers the collection"));
                }
                Ok(groupware.set_collection_keys(owner, collection, &member_keys(&patch)?).await?)
            };
            let result = result.await;
            set.updated(id, result);
        }
        set.finish_stateless("CollectionKey/set")
    }
}

/// An answer about the entries of one collection, which names it.
fn in_collection(answer: MethodResult, collection: uuid::Uuid) -> MethodResult {
    let mut responses = answer?;
    responses[0].1["collectionId"] = json!(collection.to_string());
    Ok(responses)
}
