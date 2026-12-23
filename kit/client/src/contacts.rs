// SPDX-License-Identifier: MIT
//! Contacts over JMAP (RFC 9610): the address books of every account the user reaches, and their cards as JSContact –
//! read, made, changed and removed. The cards of encrypted address books ([`AddressBook::is_encrypted`]) are
//! [`sealed`]'s.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{CONTACTS, Client, Error, Result, attachments};

pub mod sealed;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NameComponent {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Name {
    #[serde(default)]
    pub full: Option<String>,
    #[serde(default)]
    pub components: Vec<NameComponent>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EmailEntry {
    pub address: String,
    /// `work`, `private` (RFC 9553, 1.5.1).
    #[serde(default)]
    pub contexts: Option<BTreeMap<String, bool>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Phone {
    pub number: String,
    #[serde(default)]
    pub contexts: Option<BTreeMap<String, bool>>,
    /// `mobile`, `voice`, `fax`, `text` … (RFC 9553, 2.3.3).
    #[serde(default)]
    pub features: Option<BTreeMap<String, bool>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Organization {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Note {
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Card {
    pub id: String,
    #[serde(default)]
    pub address_book_ids: BTreeMap<String, bool>,
    #[serde(default)]
    pub name: Option<Name>,
    #[serde(default)]
    pub emails: Option<BTreeMap<String, EmailEntry>>,
    #[serde(default)]
    pub phones: Option<BTreeMap<String, Phone>>,
    #[serde(default)]
    pub organizations: Option<BTreeMap<String, Organization>>,
    #[serde(default)]
    pub notes: Option<BTreeMap<String, Note>>,
    /// Pictures and sounds, by their ids ([`attachments`]).
    #[serde(default)]
    pub media: Option<BTreeMap<String, attachments::Media>>,
    #[serde(skip)]
    pub account: String,
}

impl Card {
    /// The contact's photo.
    pub fn photo(&self) -> Option<&attachments::Media> {
        self.media.iter().flatten().map(|(_, media)| media).find(|media| media.kind == "photo")
    }

    /// The name to show: the full name, the parts of the name, or the first address.
    pub fn full_name(&self) -> String {
        if let Some(full) = self.name.as_ref().and_then(|name| name.full.clone()).filter(|full| !full.is_empty()) {
            return full;
        }
        let parts: Vec<&str> = self
            .name
            .iter()
            .flat_map(|name| name.components.iter())
            .filter(|part| !part.value.is_empty() && part.kind != "separator")
            .map(|part| part.value.as_str())
            .collect();
        if !parts.is_empty() {
            return parts.join(" ");
        }
        self.emails().into_iter().next().unwrap_or_default()
    }

    pub fn emails(&self) -> Vec<String> {
        self.emails.iter().flat_map(|map| map.values()).map(|entry| entry.address.clone()).collect()
    }

    pub fn phones(&self) -> Vec<String> {
        self.phones.iter().flat_map(|map| map.values()).map(|phone| phone.number.clone()).collect()
    }

    pub fn organization(&self) -> Option<String> {
        let names: Vec<_> =
            self.organizations.iter().flat_map(|map| map.values()).filter_map(|o| o.name.clone()).collect();
        (!names.is_empty()).then(|| names.join(", "))
    }

    pub fn notes(&self) -> Vec<String> {
        self.notes.iter().flat_map(|map| map.values()).map(|note| note.note.clone()).collect()
    }
}

#[derive(Deserialize)]
struct List<T> {
    list: Vec<T>,
}

/// The cards of every account with contacts, `text` searching them; sorted by name.
pub async fn cards(client: &Client, text: &str) -> Result<Vec<Card>> {
    let mut out = Vec::new();
    for (account, _) in client.session.accounts_with(CONTACTS) {
        let mut filter = Map::new();
        if !text.trim().is_empty() {
            filter.insert("text".into(), text.trim().into());
        }
        let query = json!({ "accountId": account, "filter": filter });
        let found = client.find(&[CONTACTS], "ContactCard", query, json!({ "accountId": account })).await?;
        let cards =
            serde_json::from_value::<Vec<Card>>(found.into()).map_err(|error| Error::Protocol(error.to_string()))?;
        out.extend(cards.into_iter().map(|mut card| {
            card.account = account.to_owned();
            card
        }));
    }
    out.sort_by_key(|card| card.full_name().to_lowercase());
    Ok(out)
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BookRights {
    pub may_write: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressBook {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub my_rights: Option<BookRights>,
    /// The public key of an encrypted address book (KPR 0006, 7), whose cards `ContactCard/get` does not tell.
    #[serde(rename = "kernoid:collectionKey", default)]
    pub collection_key: Option<String>,
    #[serde(skip)]
    pub account: String,
    /// The name of the account, for address books shared with the user.
    #[serde(skip)]
    pub shared: Option<String>,
}

impl AddressBook {
    pub fn writable(&self) -> bool {
        self.my_rights.is_none_or(|rights| rights.may_write)
    }

    /// Whether the server holds the cards end-to-end encrypted: [`cards`] finds none in it, whatever it holds, and
    /// [`sealed`] reads them.
    pub fn is_encrypted(&self) -> bool {
        self.collection_key.is_some()
    }
}

/// The address books of every account with contacts; the user's default first.
pub async fn address_books(client: &Client) -> Result<Vec<AddressBook>> {
    let mut out = Vec::new();
    for (id, account) in client.session.accounts_with(CONTACTS) {
        let result = client.call(&[CONTACTS], "AddressBook/get", json!({ "accountId": id })).await?;
        let books =
            serde_json::from_value::<List<AddressBook>>(result).map_err(|error| Error::Protocol(error.to_string()))?;
        out.extend(books.list.into_iter().map(|mut book| {
            book.account = id.to_owned();
            book.shared = (!account.is_personal).then(|| account.name.clone());
            book
        }));
    }
    out.sort_by_key(|book| (book.shared.is_some(), !book.is_default, book.name.to_lowercase()));
    Ok(out)
}

/// The contexts a value may have (RFC 9553, 1.5.1); for phones, other labels are its features.
pub const CONTEXTS: [&str; 2] = ["work", "private"];
/// The features of a phone (RFC 9553, 2.3.3).
pub const FEATURES: [&str; 7] = ["mobile", "voice", "text", "video", "fax", "pager", "textphone"];

/// A value with its labels – contexts, and for a phone its features: `alice@x.example (work)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labelled {
    pub value: String,
    pub labels: Vec<String>,
}

impl Labelled {
    fn of(value: &str, maps: &[&Option<BTreeMap<String, bool>>]) -> Self {
        let labels = maps
            .iter()
            .flat_map(|map| map.iter().flat_map(|map| map.iter()))
            .filter(|(_, on)| **on)
            .map(|(label, _)| label.clone())
            .collect();
        Self { value: value.to_owned(), labels }
    }

    /// As the editor shows it.
    pub fn render(&self) -> String {
        if self.labels.is_empty() { self.value.clone() } else { format!("{} ({})", self.value, self.labels.join(", ")) }
    }

    /// From the editor; `allowed` are the labels it may have.
    pub fn parse(text: &str, allowed: &[&str]) -> std::result::Result<Self, String> {
        let text = text.trim();
        let (value, labels) = match text.strip_suffix(')').and_then(|rest| rest.rsplit_once('(')) {
            Some((value, labels)) => {
                (value.trim(), labels.split(',').map(|label| label.trim().to_lowercase()).collect())
            }
            None => (text, Vec::new()),
        };
        let labels: Vec<String> = labels.into_iter().filter(|label: &String| !label.is_empty()).collect();
        if let Some(unknown) = labels.iter().find(|label| !allowed.contains(&label.as_str())) {
            return Err(format!("unknown label {unknown} – one of {}", allowed.join(", ")));
        }
        Ok(Self { value: value.to_owned(), labels })
    }

    fn set(&self, among: &[&str]) -> Value {
        let on: Map<String, Value> = self
            .labels
            .iter()
            .filter(|label| among.contains(&label.as_str()))
            .map(|label| (label.clone(), json!(true)))
            .collect();
        if on.is_empty() { Value::Null } else { Value::Object(on) }
    }
}

/// A card as the user writes it: every address, phone number and organisation, with their labels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardForm {
    pub name: String,
    pub emails: Vec<Labelled>,
    pub phones: Vec<Labelled>,
    pub organizations: Vec<String>,
    pub note: String,
}

impl CardForm {
    pub fn of(card: &Card) -> Self {
        Self {
            name: card.full_name(),
            emails: card
                .emails
                .iter()
                .flat_map(|map| map.values())
                .map(|entry| Labelled::of(&entry.address, &[&entry.contexts]))
                .collect(),
            phones: card
                .phones
                .iter()
                .flat_map(|map| map.values())
                .map(|phone| Labelled::of(&phone.number, &[&phone.contexts, &phone.features]))
                .collect(),
            organizations: card
                .organizations
                .iter()
                .flat_map(|map| map.values())
                .filter_map(|organization| organization.name.clone())
                .collect(),
            note: card.notes().join("\n"),
        }
    }

    /// The JSContact properties (without `addressBookIds`); empty fields remove what was.
    pub fn object(&self) -> Value {
        let map = |prefix: &str, values: Vec<Value>| -> Value {
            if values.is_empty() {
                return Value::Null;
            }
            Value::Object(
                values.into_iter().enumerate().map(|(n, value)| (format!("{prefix}{}", n + 1), value)).collect(),
            )
        };
        let emails = self
            .emails
            .iter()
            .map(|email| json!({ "@type": "EmailAddress", "address": email.value, "contexts": email.set(&CONTEXTS) }))
            .collect();
        let phones = self
            .phones
            .iter()
            .map(|phone| {
                json!({ "@type": "Phone", "number": phone.value, "contexts": phone.set(&CONTEXTS),
                        "features": phone.set(&FEATURES) })
            })
            .collect();
        let organizations =
            self.organizations.iter().map(|name| json!({ "@type": "Organization", "name": name })).collect();
        json!({
            "name": { "full": self.name },
            "emails": map("e", emails),
            "phones": map("p", phones),
            "organizations": map("o", organizations),
            "notes": if self.note.is_empty() { Value::Null } else { json!({ "n1": { "@type": "Note", "note": self.note } }) },
        })
    }
}

/// An entry of a card as the form says it, by what it is known by: its address, number or name.
struct Entry<'a> {
    value: &'a str,
    /// Its contexts, and for a phone its features: the labels the form knows of each, and those it has.
    labels: Vec<(&'static str, &'static [&'static str], &'a Labelled)>,
}

/// The entries of `stored` with what the form says of them: one that stays, or stands where another value stood, keeps
/// what the form does not know of it – further labels, which one is preferred, what another program wrote –, and so
/// does one the form cannot show. `None` if nothing changes.
fn merged(stored: Option<&Value>, kind: &str, name: &str, prefix: &str, form: &[Entry<'_>]) -> Option<Value> {
    let empty = Map::new();
    let before = stored.and_then(Value::as_object).unwrap_or(&empty);
    let mut out = Map::new();
    // In the order the form shows them.
    let mut shown = Vec::new();
    for (id, entry) in before.iter().collect::<BTreeMap<_, _>>() {
        match entry.get(name).and_then(Value::as_str) {
            Some(value) => shown.push(Some((id, value, entry))),
            None => drop(out.insert(id.clone(), entry.clone())),
        }
    }
    let mut kept: Vec<_> = form
        .iter()
        .map(|entry| shown.iter_mut().find(|one| one.is_some_and(|one| one.1 == entry.value)).and_then(Option::take))
        .collect();
    for (at, one) in kept.iter_mut().enumerate().filter(|(_, one)| one.is_none()) {
        *one = shown.get_mut(at).and_then(Option::take);
    }
    for (entry, stored) in form.iter().zip(&kept) {
        let (id, mut value) = match stored {
            Some((id, _, stored)) => ((*id).clone(), (*stored).clone()),
            None => {
                let free = (1..).map(|n| format!("{prefix}{n}"));
                let mut free = free.filter(|id| !before.contains_key(id) && !out.contains_key(id));
                (free.next().unwrap_or_default(), json!({ "@type": kind }))
            }
        };
        value[name] = entry.value.into();
        for (property, known, labels) in &entry.labels {
            let mut set = value.get(*property).and_then(Value::as_object).cloned().unwrap_or_default();
            set.retain(|label, _| !known.contains(&label.as_str()));
            set.extend(labels.set(known).as_object().cloned().unwrap_or_default());
            match (set.is_empty(), value.as_object_mut()) {
                (true, Some(value)) => drop(value.remove(*property)),
                (false, _) => value[*property] = Value::Object(set),
                _ => {}
            }
        }
        out.insert(id, value);
    }
    (&out != before).then(|| if out.is_empty() { Value::Null } else { Value::Object(out) })
}

impl CardForm {
    /// What the form changes in a card as stored, property by property (`null` takes one away), and nothing else: the
    /// parts of a name that stays, further labels and what another program wrote are kept.
    pub fn changes(&self, stored: &Map<String, Value>) -> Map<String, Value> {
        let mut out = Map::new();
        let mut whole = stored.clone();
        whole.entry("id").or_insert_with(|| "".into());
        let card = serde_json::from_value::<Card>(Value::Object(whole)).ok();
        if card.as_ref().is_none_or(|card| card.full_name() != self.name) {
            // The parts of another name are not known.
            out.insert("name".into(), json!({ "full": self.name }));
        }
        let emails: Vec<_> =
            self.emails.iter().map(|e| Entry { value: &e.value, labels: vec![("contexts", &CONTEXTS, e)] }).collect();
        let phones: Vec<_> = self
            .phones
            .iter()
            .map(|p| Entry { value: &p.value, labels: vec![("contexts", &CONTEXTS, p), ("features", &FEATURES, p)] })
            .collect();
        let named: Vec<_> = self.organizations.iter().map(|name| Entry { value: name, labels: Vec::new() }).collect();
        let mut put = |property: &str, changed: Option<Value>| {
            if let Some(value) = changed {
                out.insert(property.into(), value);
            }
        };
        put("emails", merged(stored.get("emails"), "EmailAddress", "address", "e", &emails));
        put("phones", merged(stored.get("phones"), "Phone", "number", "p", &phones));
        // Shown in one field, several are one text.
        let together = (!self.organizations.is_empty()).then(|| self.organizations.join(", "));
        if card.as_ref().and_then(Card::organization) != together {
            put("organizations", merged(stored.get("organizations"), "Organization", "name", "o", &named));
        }
        let words = |text: &str| text.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        if words(&card.map(|card| card.notes().join("\n")).unwrap_or_default()) != words(&self.note) {
            // The form shows all notes as one text: from now on they are one.
            let note = Entry { value: &self.note, labels: Vec::new() };
            let note = if self.note.is_empty() { &[][..] } else { &[note][..] };
            put("notes", merged(stored.get("notes"), "Note", "note", "n", note));
        }
        out
    }
}

pub async fn create(client: &Client, book: &AddressBook, form: &CardForm) -> Result<()> {
    let mut object = form.object();
    object["@type"] = "Card".into();
    object["version"] = "1.0".into();
    object["addressBookIds"] = json!({ book.id.as_str(): true });
    client.set(&[CONTACTS], "ContactCard", &book.account, json!({ "create": { "c": object } }), json!({})).await?;
    Ok(())
}

/// Changes a card, and moves it to `book` (of the same account). What the form does not show of it stays.
pub async fn update(client: &Client, book: &AddressBook, id: &str, form: &CardForm) -> Result<()> {
    let stored = client.call(&[CONTACTS], "ContactCard/get", json!({ "accountId": book.account, "ids": [id] })).await?;
    let stored = stored.pointer("/list/0").and_then(Value::as_object);
    let stored = stored.ok_or_else(|| Error::Protocol("the contact is gone".into()))?;
    let mut object = Value::Object(form.changes(stored));
    object["addressBookIds"] = json!({ book.id.as_str(): true });
    client.set(&[CONTACTS], "ContactCard", &book.account, json!({ "update": { id: object } }), json!({})).await?;
    Ok(())
}

/// Cards as stored – every property, and pictures in them –, for writing them to a file.
pub async fn raw_cards(client: &Client, account: &str, ids: &[String]) -> Result<Vec<Map<String, Value>>> {
    let mut out = Vec::with_capacity(ids.len());
    for ids in ids.chunks(client.objects_in_get()) {
        let result = client.call(&[CONTACTS], "ContactCard/get", json!({ "accountId": account, "ids": ids })).await?;
        let cards = result.get("list").and_then(Value::as_array).into_iter().flatten();
        for card in cards.filter_map(|card| card.as_object().cloned()) {
            out.push(attachments::embedded(client, account, card).await?);
        }
    }
    Ok(out)
}

/// Makes the cards read from a file in `book`; how many were made, and why the others were not.
pub async fn import(
    client: &Client,
    book: &AddressBook,
    cards: Vec<Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    let mut cards: Vec<_> = cards
        .into_iter()
        .map(|mut card| {
            card.insert("addressBookIds".into(), json!({ book.id.as_str(): true }));
            card
        })
        .collect();
    attachments::uploaded(client, &book.account, &mut cards).await?;
    crate::calendars::make_all(client, CONTACTS, "ContactCard", json!({ "accountId": book.account }), cards).await
}

pub async fn destroy(client: &Client, account: &str, id: &str) -> Result<()> {
    client.set(&[CONTACTS], "ContactCard", account, json!({ "destroy": [id] }), json!({})).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored() -> Map<String, Value> {
        let card = json!({
            "id": "c", "name": { "components": [
                { "kind": "given", "value": "Dora" }, { "kind": "surname", "value": "Beispiel" }], "isOrdered": true },
            "emails": {
                "a": { "address": "dora@x.example", "contexts": { "work": true, "x.example:club": true }, "pref": 1 },
                "b": { "address": "dora@home.example", "label": "Garden" },
            },
            "phones": { "t": { "number": "+49 1", "features": { "mobile": true, "main-number": true } } },
            "organizations": {
                "o": { "name": "Firma", "units": [{ "name": "Research" }] }, "u": { "units": [{ "name": "Choir" }] },
                "v": { "name": "Verein" },
            },
            "notes": { "n": { "note": "Chess", "author": { "name": "Bob" } }, "m": { "note": "Cake" } },
            "anniversaries": { "y": { "kind": "birth" } },
        });
        card.as_object().cloned().unwrap()
    }

    fn form() -> CardForm {
        CardForm::of(&serde_json::from_value(Value::Object(stored())).unwrap())
    }

    #[test]
    fn a_form_saved_as_it_was_changes_nothing() {
        assert_eq!(form().changes(&stored()), Map::new());
        // An app with one field for organizations, that knows no labels of others.
        let mut one = form();
        one.organizations = vec!["Firma, Verein".into()];
        one.note = "Cake\nChess ".into();
        one.emails[0].labels.retain(|label| CONTEXTS.contains(&label.as_str()));
        one.phones[0].labels.retain(|label| FEATURES.contains(&label.as_str()));
        assert_eq!(one.changes(&stored()), Map::new());
    }

    #[test]
    fn only_what_the_form_says_changes() {
        let mut form = form();
        form.emails[0].value = "dora@new.example".into();
        form.emails.push(Labelled { value: "third@x.example".into(), labels: vec!["private".into()] });
        form.phones[0].labels = vec!["work".into(), "fax".into()];
        form.organizations.remove(1);
        form.note = "Go".into();
        let changes = form.changes(&stored());
        assert!(!changes.contains_key("name") && !changes.contains_key("anniversaries"));
        assert_eq!(
            changes["emails"],
            json!({
                "a": { "address": "dora@new.example", "contexts": { "work": true, "x.example:club": true }, "pref": 1 },
                "b": { "address": "dora@home.example", "label": "Garden" },
                "e1": { "@type": "EmailAddress", "address": "third@x.example", "contexts": { "private": true } },
            })
        );
        let phone = json!({ "number": "+49 1", "contexts": { "work": true }, "features": { "fax": true, "main-number": true } });
        assert_eq!(changes["phones"]["t"], phone);
        // One without a name is not shown, and so not removed.
        let left = json!({ "o": { "name": "Firma", "units": [{ "name": "Research" }] }, "u": { "units": [{ "name": "Choir" }] } });
        assert_eq!(changes["organizations"], left);
        assert_eq!(changes["notes"].as_object().unwrap().len(), 1);

        form.emails.clear();
        form.name = "Dora Muster".into();
        let changes = form.changes(&stored());
        assert_eq!((&changes["emails"], &changes["name"]), (&Value::Null, &json!({ "full": "Dora Muster" })));
    }

    #[test]
    fn an_entry_removed_leaves_the_others_theirs() {
        let mut form = form();
        form.emails.remove(0);
        let changes = form.changes(&stored());
        assert_eq!(changes["emails"], json!({ "b": { "address": "dora@home.example", "label": "Garden" } }));
    }
}
