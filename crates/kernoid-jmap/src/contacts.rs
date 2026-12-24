// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for Contacts (RFC 9610; KPR 0004, 8.2): `AddressBook/get`, `/changes`, `/set`; `ContactCard/get`,
//! `/changes`, `/query`, `/set`. Contacts are stored as vCard and shown as JSContact (`js`).

use std::collections::HashMap;

use kernoid_groupware::{
    AddressBookInfo, AddressBookUpdate, Attempts, CollectionAccess, ContactInfo, Expect, Groupware, GroupwareError,
    Level, NewAddressBook, ObjectType,
};
use kernoid_mail::MailError;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    attached::{Known, Within, show},
    js,
    method::{
        self, Found, Given, Object, Page, Set, SetError, Since, all_ids, bad, comparators, filter, filter_texts,
        matches,
    },
    request::{Context, MethodResult},
    sharing::{Shares, Sharing},
};

impl From<GroupwareError> for SetError {
    fn from(error: GroupwareError) -> Self {
        let kind = match &error {
            GroupwareError::Store(_) | GroupwareError::Mail(MailError::Store(_) | MailError::Blob(_)) => {
                return Self::internal(&error);
            }
            GroupwareError::Changed => return Self::changed(),
            GroupwareError::NotFound(_) => "notFound",
            GroupwareError::Invalid(_) | GroupwareError::Component(_) | GroupwareError::UidConflict(_) => {
                "invalidProperties"
            }
            GroupwareError::OverQuota => "overQuota",
            GroupwareError::TooLarge { .. } => "tooLarge",
            GroupwareError::NotEmpty => "addressBookHasContents",
            // draft-ietf-jmap-calendars, 5.9: no method to send them by.
            GroupwareError::NoMail => "noSupportedScheduleMethods",
            GroupwareError::InvitationTooLarge => {
                return Self::invalid(error.to_string()).with("properties", json!(["links"]));
            }
            GroupwareError::NoAttachment => "blobNotFound",
            GroupwareError::GuestPrivacy => {
                return Self::invalid(error.to_string()).with("properties", json!(["privacy"]));
            }
            _ => "forbidden",
        };
        Self::new(kind, error.to_string())
    }
}

/// The one collection an object lies in, from its `addressBookIds` or `calendarIds` (KPR 0004, 8.2).
pub(crate) fn only_one(value: &Value) -> Result<&str, SetError> {
    value
        .as_object()
        .filter(|collections| collections.len() == 1)
        .and_then(|collections| collections.keys().next())
        .map(String::as_str)
        .ok_or_else(|| SetError::invalid("one calendar or address book per object"))
}

const BOOK_PROPERTIES: [&str; 9] = [
    "id",
    "name",
    "description",
    "sortOrder",
    "isDefault",
    "isSubscribed",
    "shareWith",
    "myRights",
    "kernoid:collectionKey",
];

/// What a level allows in an address book.
fn book_rights(level: Option<Level>, owned: bool) -> Value {
    let at_least = |wanted: Level| level.is_some_and(|level| level >= wanted);
    json!({
        "mayRead": at_least(Level::Read),
        "mayWrite": at_least(Level::Write),
        "mayShare": at_least(Level::Admin),
        "mayDelete": owned,
    })
}

/// The levels an address book is shared at.
const BOOK_LEVELS: [Level; 3] = [Level::Read, Level::Write, Level::Admin];

fn book_object(book: &AddressBookInfo, access: &CollectionAccess, shares: &Shares, properties: &[String]) -> Value {
    let mut out = Map::new();
    for property in properties {
        let value = match property.as_str() {
            "name" => json!(book.name),
            "description" => json!(book.description),
            "sortOrder" => json!(book.sort_order),
            "isDefault" => json!(book.is_default && access.owned),
            "isSubscribed" => json!(book.is_subscribed),
            "shareWith" => shares.of(book.id, access.allows(book.id, Level::Admin)),
            "myRights" => book_rights(access.level(book.id), access.owned),
            "kernoid:collectionKey" => crate::openpgp::b64_or_null(book.collection_key.as_deref()),
            _ => continue,
        };
        out.insert(property.clone(), value);
    }
    out.insert("id".into(), json!(book.id.to_string()));
    Value::Object(out)
}

/// A contact as `ContactCard/get` shows it; `None` if its vCard cannot be read.
fn contact_object(contact: &ContactInfo, text: &str, selected: Option<&[String]>) -> Option<Value> {
    let mut card = js::card_to_json(text)?;
    show(&mut card, Within::Media, Some(contact.id));
    card.insert("id".into(), json!(contact.id.to_string()));
    card.insert("addressBookIds".into(), json!({ contact.addressbook.to_string(): true }));
    if let Some(selected) = selected {
        card.retain(|key, _| key == "id" || selected.contains(key));
    }
    Some(Value::Object(card))
}

/// What a client gives for an address book; `more` are properties it may give besides.
fn book_update(object: &Object, more: &[&str]) -> Result<AddressBookUpdate, SetError> {
    SetError::only(object, &[&["name", "description", "sortOrder", "isSubscribed"], more].concat())?;
    let given = Given(object);
    Ok(AddressBookUpdate {
        name: given.name()?,
        description: given.text("description")?,
        sort_order: given.sort_order()?,
        is_subscribed: given.flag("isSubscribed", true)?,
        ..AddressBookUpdate::default()
    })
}

impl Context<'_> {
    pub async fn addressbook_get(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        let get = self.get(&args)?;
        let properties = get.properties_or(&BOOK_PROPERTIES);
        let shares = self.collection_shares(owner, &properties, book_rights).await;
        let books = groupware.addressbooks(owner).await?;
        get.choose(
            books.into_iter().filter(|book| access.allows(book.id, Level::Read)),
            |book| book.id.to_string(),
            |book| book_object(book, &access, &shares, &properties),
        )
        .answer("AddressBook/get", owner, state)
    }

    pub async fn addressbook_set(&mut self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        for (creation, object) in set.creates() {
            let result = self.create_book(&groupware, &access, object).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = self.update_book(&groupware, &access, &id, patch).await;
            set.updated(id, result);
        }
        let remove = args.get("onDestroyRemoveContents").and_then(Value::as_bool).unwrap_or(false);
        for id in set.destroys() {
            let result = match self.id(&id) {
                None => Err(SetError::not_found()),
                Some(_) if !access.owned => Err(SetError::forbidden("only the owner destroys address books")),
                Some(book) => groupware.destroy_addressbook(owner, book, remove).await.map_err(SetError::from),
            };
            set.destroyed(id, result);
        }
        // onSuccessSetIsDefault: the first created or updated one that asked for it.
        if let Some(target) = args.get("onSuccessSetIsDefault").and_then(Value::as_str)
            && access.owned
            && let Some(book) = self.id(target)
        {
            let _ = groupware
                .update_addressbook(owner, book, AddressBookUpdate { is_default: Some(true), ..Default::default() })
                .await;
        }
        set.finish("AddressBook/set", groupware.state(owner).await?)
    }

    async fn create_book(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        mut object: Object,
    ) -> Result<Value, SetError> {
        let owner = access.owner;
        if !access.owned {
            return Err(SetError::forbidden("only the owner creates address books"));
        }
        let levels = match Sharing::take(&mut object)? {
            Some(sharing) => Some(self.collection_levels(sharing, owner, &[], book_rights, &BOOK_LEVELS).await?),
            None => None,
        };
        let given = book_update(&object, &["kernoid:newEncrypted"])?;
        let new = NewAddressBook {
            resource_name: None,
            name: given.name.ok_or_else(|| bad("name", "is required"))?,
            description: given.description.flatten(),
            sort_order: given.sort_order.unwrap_or(0),
            is_default: false,
        };
        let keys = crate::openpgp::new_encrypted(&object)?;
        let id = groupware.create_addressbook(owner, new).await?;
        let id = crate::openpgp::seal_new(groupware, owner, self.caller.account, id, keys).await?;
        if given.is_subscribed.is_some() {
            let shown = AddressBookUpdate { is_subscribed: given.is_subscribed, ..AddressBookUpdate::default() };
            groupware.update_addressbook(owner, id, shown).await?;
        }
        if let Some(levels) = levels {
            self.write_collection_levels(groupware, owner, id, levels).await?;
        }
        Ok(json!({ "id": id.to_string(), "isDefault": false }))
    }

    async fn update_book(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        id: &str,
        mut patch: Object,
    ) -> Result<(), SetError> {
        let owner = access.owner;
        let book = self.id(id).ok_or_else(SetError::not_found)?;
        if !access.allows(book, Level::Admin) {
            return Err(SetError::forbidden("this needs the right to share"));
        }
        if let Some(sharing) = Sharing::take(&mut patch)? {
            if !groupware.addressbooks(owner).await?.iter().any(|known| known.id == book) {
                return Err(SetError::not_found());
            }
            self.share_collection(groupware, owner, book, sharing, book_rights, &BOOK_LEVELS).await?;
            if patch.is_empty() {
                return Ok(());
            }
        }
        let mut update = book_update(&patch, &["isDefault"])?;
        update.is_default = Given(&patch).flag("isDefault", false)?;
        if update.is_default.is_some() && !access.owned {
            return Err(SetError::forbidden("only the owner says which address book is the default"));
        }
        Ok(groupware.update_addressbook(owner, book, update).await?)
    }

    /// `*/changes` of calendars and contacts.
    pub async fn groupware_changes(&self, args: Object, kind: ObjectType, name: &str) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let since = Since::new(&args)?;
        let groupware = self.groupware()?;
        let changes =
            groupware.changes(access.viewer(), kind, &access.readable(), since.state as i64, since.max).await?;
        match kind {
            ObjectType::Calendar | ObjectType::AddressBook => method::container_changes(name, owner, changes),
            _ => method::changes(name, owner, changes),
        }
    }

    pub async fn contact_get(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        let get = self.get(&args)?;
        let wanted = match &get.ids {
            Some(ids) => ids.clone(),
            None => all_ids(
                groupware
                    .contacts(owner, None)
                    .await?
                    .into_iter()
                    .filter(|contact| access.allows(contact.addressbook, Level::Read))
                    .map(|contact| contact.id),
            )?,
        };
        let uuids: Vec<Uuid> = wanted.iter().filter_map(|id| Uuid::parse_str(id).ok()).collect();
        self.hold_stored(groupware, owner, &uuids).await?;
        let data: HashMap<String, (ContactInfo, String)> = groupware
            .contact_data(owner, &uuids)
            .await?
            .into_iter()
            .filter(|(contact, _)| access.allows(contact.addressbook, Level::Read))
            .map(|(contact, text)| (contact.id.to_string(), (contact, text)))
            .collect();
        let mut found = Found::default();
        for id in wanted {
            let object =
                data.get(&id).and_then(|(contact, text)| contact_object(contact, text, get.properties.as_deref()));
            match object {
                Some(object) => found.hold(&self.budget, object)?,
                None => found.not_found.push(id),
            }
        }
        found.answer("ContactCard/get", owner, state)
    }

    pub async fn contact_query(&self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let groupware = self.groupware()?;
        let state = groupware.state(owner).await?;
        let filter = filter(&args, &["inAddressBook", "uid", "email", "text", "name"])?;
        comparators(&args, &[])?;
        // One book as the only condition of its kind: the store reads no more than that.
        let in_book = filter.get("inAddressBook").and_then(Value::as_str).and_then(|id| self.id(id));
        let contacts: Vec<ContactInfo> = groupware
            .contacts(owner, in_book)
            .await?
            .into_iter()
            .filter(|contact| access.allows(contact.addressbook, Level::Read))
            .collect();
        // Text is in the sealed vCards: they are opened (KPR 0004, 3), and their values searched.
        let mut texts = Vec::new();
        filter_texts(&filter, &["text", "name"], &mut texts);
        let words: HashMap<Uuid, String> = if texts.is_empty() {
            HashMap::new()
        } else {
            let ids: Vec<Uuid> = contacts.iter().map(|contact| contact.id).collect();
            let data = groupware.contact_data(owner, &ids).await?;
            data.into_iter().map(|(contact, card)| (contact.id, js::card_text(&card))).collect()
        };
        let mut ids = Vec::new();
        for contact in &contacts {
            let matched = matches(&filter, &mut |key, value| {
                let wanted = value.as_str().unwrap_or_default();
                Ok(match key {
                    "inAddressBook" => self.id(wanted) == Some(contact.addressbook),
                    "uid" => contact.uid == wanted,
                    "email" => contact.emails.iter().any(|email| email.contains(&wanted.to_lowercase())),
                    _ => words.get(&contact.id).is_some_and(|words| words.contains(&wanted.to_lowercase())),
                })
            })?;
            if matched {
                ids.push(contact.id.to_string());
            }
        }
        Page::new(&args)?.with_total().answer("ContactCard/query", owner, state, &ids)
    }

    pub async fn contact_set(&mut self, args: Object) -> MethodResult {
        let (owner, access) = self.groupware_access(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        let default = groupware.addressbooks(owner).await?.into_iter().find(|book| book.is_default).map(|b| b.id);
        for (creation, object) in set.creates() {
            let result = self.create_contact(&groupware, &access, object, default).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let mut attempts = Attempts::default();
            let result = loop {
                match self.update_contact(&groupware, &access, &id, &patch).await {
                    Err(error) if error.is_changed() && attempts.again().await => {}
                    result => break result,
                }
            };
            set.updated(id, result);
        }
        for id in set.destroys() {
            let mut attempts = Attempts::default();
            let result = loop {
                match self.destroy_contact(&groupware, &access, &id).await {
                    Err(error) if error.is_changed() && attempts.again().await => {}
                    result => break result,
                }
            };
            set.destroyed(id, result);
        }
        set.finish("ContactCard/set", groupware.state(owner).await?)
    }

    async fn create_contact(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        mut object: Object,
        default: Option<Uuid>,
    ) -> Result<Value, SetError> {
        let book = match object.remove("addressBookIds") {
            Some(books) => self.id(only_one(&books)?),
            None => default,
        };
        let book = writable(access, book.ok_or_else(|| SetError::forbidden(NOT_WRITABLE))?)?;
        object.remove("id");
        object.entry("@type").or_insert(json!("Card"));
        object.entry("version").or_insert(json!("1.0"));
        object.entry("uid").or_insert_with(|| json!(format!("urn:uuid:{}", Uuid::now_v7())));
        self.attach(groupware, access.viewer(), Within::Media, &mut object, &Known::new()).await?;
        let card = js::json_to_card(&object).map_err(SetError::invalid)?;
        let contact = groupware.create_contact(access.viewer(), book, &card).await?;
        Ok(json!({ "id": contact.id.to_string(), "uid": contact.uid }))
    }

    async fn update_contact(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        id: &str,
        patch: &Object,
    ) -> Result<(), SetError> {
        let mut patch = patch.clone();
        let owner = access.owner;
        let id = self.id(id).ok_or_else(SetError::not_found)?;
        let (contact, text) = groupware.contact_data(owner, &[id]).await?.pop().ok_or_else(SetError::not_found)?;
        writable(access, contact.addressbook)?;
        let target = match patch.remove("addressBookIds") {
            Some(books) => self.id(only_one(&books)?),
            None => None,
        };
        let target = target.filter(|target| *target != contact.addressbook);
        let target = target.map(|target| writable(access, target)).transpose()?;
        let mut changed = None;
        if !patch.is_empty() {
            let mut card = js::card_to_json(&text).ok_or_else(|| SetError::invalid("unreadable"))?;
            let known = show(&mut card, Within::Media, Some(id));
            js::patch(&mut card, &patch).map_err(SetError::invalid)?;
            self.attach(groupware, access.viewer(), Within::Media, &mut card, &known).await?;
            changed = Some(js::json_to_card(&card).map_err(SetError::invalid)?);
        }
        if changed.is_some() || target.is_some() {
            let read = Expect::Version(contact.modseq);
            groupware.change_contact(access.viewer(), id, changed.as_deref(), target, read).await?;
        }
        Ok(())
    }

    async fn destroy_contact(
        &self,
        groupware: &Groupware,
        access: &CollectionAccess,
        id: &str,
    ) -> Result<(), SetError> {
        let id = self.id(id).ok_or_else(SetError::not_found)?;
        let contact = groupware.contact(access.owner, id).await?;
        writable(access, contact.addressbook)?;
        groupware.destroy_contact(access.owner, id, Expect::Version(contact.modseq)).await?;
        Ok(())
    }
}

const NOT_WRITABLE: &str = "the address book may not be written";

fn writable(access: &CollectionAccess, book: Uuid) -> Result<Uuid, SetError> {
    if access.allows(book, Level::Write) { Ok(book) } else { Err(SetError::forbidden(NOT_WRITABLE)) }
}
