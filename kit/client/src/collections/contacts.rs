// SPDX-License-Identifier: MIT
//! Address books in spaces: [`crate::contacts`], on [`Collections`].

use serde_json::{Map, Value};

use super::{Collections, Kind, Opened, changed, typed, without_nulls};
use crate::Result;
use crate::contacts::{AddressBook, BookRights, Card, CardForm};

pub(super) fn card_of(object: Map<String, Value>, account: &str, book: &str) -> Option<Card> {
    let mut card: Card = typed(object, Kind::Card, "addressBookIds", book)?;
    account.clone_into(&mut card.account);
    Some(card)
}

/// The address books of every space, by name.
pub async fn address_books(collections: &Collections) -> Result<Vec<AddressBook>> {
    let found = collections.list(Kind::Card).await?.into_iter();
    let mut books: Vec<AddressBook> = found
        .map(|(account, collection)| AddressBook {
            id: collection.stream.to_string(),
            name: collection.properties.name,
            is_default: false,
            collection_key: None,
            my_rights: Some(BookRights { may_write: collection.writable }),
            account,
            shared: None,
        })
        .collect();
    books.sort_by_key(|book| book.name.to_lowercase());
    Ok(books)
}

/// The cards of every address book, `text` searching their names, addresses, numbers, organisations and notes; by name.
pub async fn cards(collections: &Collections, text: &str) -> Result<Vec<Card>> {
    let text = text.trim().to_lowercase();
    let mut out = Vec::new();
    for book in address_books(collections).await? {
        let contents = collections.contents(&book.account, &book.id).await?;
        out.extend(contents.items().filter_map(|item| card_of(item.object.clone(), &book.account, &book.id)));
    }
    out.retain(|card| {
        let own = [Some(card.full_name()), card.organization()].into_iter().flatten();
        let mut all = own.chain(card.emails()).chain(card.phones()).chain(card.notes());
        text.is_empty() || all.any(|value| value.to_lowercase().contains(&text))
    });
    out.sort_by_key(|card| card.full_name().to_lowercase());
    Ok(out)
}

pub async fn create(collections: &Collections, book: &AddressBook, form: &CardForm) -> Result<()> {
    collections.create(&book.account, &book.id, without_nulls(form.object())).await.map(drop)
}

fn difference(card: Option<&Card>, form: &CardForm) -> Map<String, Value> {
    changed(card.map(|card| CardForm::of(card).object()), form.object())
}

/// Changes a card as it is now, and moves it to `book` (of the same space), where it has another id.
pub async fn update(collections: &Collections, book: &AddressBook, id: &str, form: &CardForm) -> Result<()> {
    let now = collections.open(&book.account, id).await?.and_then(|opened| opened.card());
    collections.patch(&book.account, id, difference(now.as_ref(), form), Some(&book.id)).await
}

/// Changes a card from how it was opened: what others changed since stays.
pub async fn update_opened(collections: &Collections, opened: &Opened, form: &CardForm) -> Result<()> {
    collections.change(opened, difference(opened.card().as_ref(), form)).await
}

/// Cards – every property –, for writing them to a file or making them on a server.
pub async fn raw_cards(collections: &Collections, account: &str, ids: &[String]) -> Result<Vec<Map<String, Value>>> {
    let mut out = Vec::with_capacity(ids.len());
    for book in address_books(collections).await?.iter().filter(|book| book.account == account) {
        let contents = collections.contents(account, &book.id).await?;
        out.extend(ids.iter().filter_map(|id| contents.item(id)).map(|item| item.plain()));
    }
    Ok(out)
}

/// Makes the cards read from a file or a server in `book`; how many were made, and why the others were not.
pub async fn import(
    collections: &Collections,
    book: &AddressBook,
    cards: Vec<Map<String, Value>>,
) -> Result<(usize, Vec<String>)> {
    collections.import(&book.account, &book.id, cards).await
}

pub async fn destroy(collections: &Collections, account: &str, id: &str) -> Result<()> {
    collections.destroy(account, &[id.to_owned()]).await
}
