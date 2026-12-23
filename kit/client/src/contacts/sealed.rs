// SPDX-License-Identifier: MIT
//! The cards of encrypted address books (KPR 0006, 7): entries only the members read, each with its key unlocked. The
//! server neither searches them nor shows them over CardDAV. The web app writes the same
//! (`web/app/src/contacts/model.ts`): a JSContact `Card` without `id` and `addressBookIds`.

use serde_json::{Map, Value, json};

use super::{AddressBook, Card, CardForm};
use crate::{
    CONTACTS, Client, Error, Result,
    e2e::{Collection, E2e, Object, Shut},
    instances,
};

fn of(book: &AddressBook) -> Collection<'_> {
    Collection { capability: CONTACTS, account: &book.account, id: &book.id }
}

/// Why an encrypted address book cannot be read here; none if it can.
pub async fn shut(client: &Client, e2e: &mut E2e, book: &AddressBook) -> Result<Option<Shut>> {
    e2e.shut(client, of(book)).await
}

fn read(book: &AddressBook, object: Object) -> Result<Card> {
    let mut card: Card =
        serde_json::from_value(Value::Object(object)).map_err(|error| Error::Protocol(error.to_string()))?;
    card.address_book_ids = [(book.id.clone(), true)].into();
    book.account.clone_into(&mut card.account);
    Ok(card)
}

/// Whether a card says `text` somewhere a person would look for it.
fn holds(card: &Card, text: &str) -> bool {
    let text = text.trim().to_lowercase();
    let said = [vec![card.full_name()], card.emails(), card.phones(), card.organization().into_iter().collect()];
    text.is_empty() || said.iter().flatten().chain(&card.notes()).any(|value| value.to_lowercase().contains(&text))
}

/// The cards of an encrypted address book that hold `text`, by name, or why they cannot be read here.
pub async fn cards(
    client: &Client,
    e2e: &mut E2e,
    book: &AddressBook,
    text: &str,
) -> Result<std::result::Result<Vec<Card>, Shut>> {
    let entries = match e2e.sealed_entries(client, of(book)).await? {
        Ok(entries) => entries,
        Err(shut) => return Ok(Err(shut)),
    };
    // What another program wrote and nobody can make sense of does not hide the rest.
    let cards = entries.into_iter().filter_map(|entry| read(book, instances::object(&entry.id, entry.value)).ok());
    let mut cards: Vec<Card> = cards.filter(|card| holds(card, text)).collect();
    cards.sort_by_key(|card| card.full_name().to_lowercase());
    Ok(Ok(cards))
}

/// Cards as stored – every property –, for writing them to a file.
pub async fn raw_cards(
    client: &Client,
    e2e: &mut E2e,
    book: &AddressBook,
    ids: &[String],
) -> Result<Vec<Map<String, Value>>> {
    let entries = e2e.sealed_entries(client, of(book)).await??;
    let wanted = entries.into_iter().filter(|entry| ids.contains(&entry.id));
    Ok(wanted.map(|entry| instances::object(&entry.id, entry.value)).collect())
}

/// Writes a form into a card: what the form does not know stays, what is empty goes.
fn write(card: &mut Object, form: &CardForm) {
    if let Value::Object(object) = form.object() {
        card.extend(object);
    }
    card.retain(|name, value| !value.is_null() && name != "id" && name != "addressBookIds");
}

/// Makes a card in an encrypted address book; its id.
pub async fn create(client: &Client, e2e: &mut E2e, book: &AddressBook, form: &CardForm) -> Result<String> {
    let mut card = Object::new();
    card.insert("@type".into(), json!("Card"));
    card.insert("version".into(), json!("1.0"));
    write(&mut card, form);
    e2e.add_sealed(client, of(book), &card).await
}

/// Changes a card.
pub async fn update(client: &Client, e2e: &mut E2e, book: &AddressBook, id: &str, form: &CardForm) -> Result<()> {
    let change = |card: &mut Object| {
        write(card, form);
        Ok(())
    };
    e2e.change_sealed(client, of(book), id, change).await
}

pub async fn destroy(client: &Client, book: &AddressBook, id: &str) -> Result<()> {
    E2e::remove_sealed(client, of(book), &[id.to_owned()]).await
}

/// Makes an encrypted address book among the user's own, for which the account's key has to be unlocked; its id.
pub async fn create_book(client: &Client, e2e: &mut E2e, name: &str) -> Result<String> {
    let properties = [("name".to_owned(), json!(name))].into_iter().collect();
    e2e.create_sealed(client, CONTACTS, "AddressBook", properties).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_the_web_app_wrote_is_read_searched_and_changed() {
        // As `web/app/src/contacts/model.ts` writes it, with something of another program's.
        let Value::Object(mut stored) = json!({
            "@type": "Card", "version": "1.0", "name": { "full": "Dora Beispiel" },
            "emails": { "e1": { "@type": "EmailAddress", "address": "dora@x.example" } }, "phones": null,
            "organizations": null, "notes": { "n1": { "@type": "Note", "note": "Chess" } },
            "anniversaries": { "a1": { "kind": "birth" } },
        }) else {
            panic!()
        };
        let book: AddressBook = serde_json::from_value(json!({ "id": "b", "name": "Private" })).unwrap();
        let card = read(&book, instances::object("c", stored.clone())).unwrap();
        assert_eq!((card.id.as_str(), card.full_name().as_str()), ("c", "Dora Beispiel"));
        assert!(holds(&card, "DORA@") && holds(&card, " chess ") && holds(&card, "") && !holds(&card, "Emil"));
        let mut form = CardForm::of(&card);
        form.note.clear();
        form.organizations.push("Chess club".into());
        write(&mut stored, &form);
        assert_eq!(stored["organizations"]["o1"]["name"], "Chess club");
        assert!(stored.contains_key("anniversaries"));
        assert!(!stored.contains_key("notes") && !stored.contains_key("phones") && !stored.contains_key("id"));
    }
}
