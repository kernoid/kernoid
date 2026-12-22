// SPDX-License-Identifier: AGPL-3.0-or-later
//! Contacts: address books and cards, writing, import and export – state and keys.

use std::path::PathBuf;

use ratatui::{
    crossterm::event::{KeyCode, KeyEvent},
    widgets::ListState,
};

use kernoid_tui::{
    block,
    compose::Kind,
    jmap::{
        self,
        contacts::{self, AddressBook, Card, CardForm},
        mail, transfer,
    },
};

use super::{
    App, Edit, Tab,
    dialogs::{Destroy, Popup, Prompt},
    disk::write_new,
    select, step,
};

#[derive(Debug, Default)]
pub struct ContactsState {
    pub books: Vec<AddressBook>,
    pub cards: Vec<Card>,
    pub list: ListState,
    pub search: String,
    pub loaded: bool,
}

/// An address book as the editor names it.
pub fn book_name(book: &AddressBook) -> String {
    match &book.shared {
        Some(owner) => format!("{} ({owner})", book.name),
        None => book.name.clone(),
    }
}

impl App {
    pub(super) fn load_contacts(&mut self) {
        self.contacts.loaded = true;
        if let Some(books) = self.attempt(|app| block(contacts::address_books(&app.client))) {
            self.contacts.books = books;
        }
        self.load_cards();
    }

    pub(super) fn load_cards(&mut self) {
        let search = self.contacts.search.clone();
        let selected = self.selected_card().map(|c| c.id.clone());
        if let Some(cards) = self.attempt(|app| block(contacts::cards(&app.client, &search))) {
            self.contacts.cards = cards;
            let index = selected.and_then(|id| self.contacts.cards.iter().position(|c| c.id == id)).unwrap_or(0);
            select(&mut self.contacts.list, self.contacts.cards.len(), index);
        }
    }

    pub fn selected_card(&self) -> Option<&Card> {
        self.contacts.list.selected().and_then(|i| self.contacts.cards.get(i))
    }

    pub fn writable_books(&self) -> Vec<&AddressBook> {
        self.contacts.books.iter().filter(|b| b.writable()).collect()
    }

    pub(super) fn book_named(&self, name: &str, current: usize) -> Result<usize, String> {
        if name.trim().is_empty() {
            return Ok(current);
        }
        self.contacts
            .books
            .iter()
            .position(|b| {
                b.writable()
                    && (book_name(b).eq_ignore_ascii_case(name.trim()) || b.name.eq_ignore_ascii_case(name.trim()))
            })
            .ok_or_else(|| format!("no address book {name} that you may write"))
    }

    pub(super) fn export_cards(&mut self, path: PathBuf) {
        let mut cards = Vec::new();
        let mut accounts: Vec<String> = self.contacts.cards.iter().map(|card| card.account.clone()).collect();
        // The cards are sorted by name, those of one account not next to each other.
        accounts.sort_unstable();
        accounts.dedup();
        for account in accounts {
            let ids: Vec<String> =
                self.contacts.cards.iter().filter(|card| card.account == account).map(|card| card.id.clone()).collect();
            let Some(found) = self.attempt(|app| block(contacts::raw_cards(&app.client, &account, &ids))) else {
                return;
            };
            cards.extend(found);
        }
        if cards.is_empty() {
            return self.fail("no contacts listed");
        }
        match transfer::vcf_from_cards(&cards).and_then(|text| write_new(&path, &text)) {
            Ok(()) => self.info(format!("{} contacts saved as {}", cards.len(), path.display())),
            Err(error) => self.fail(error),
        }
    }

    pub(super) fn import_cards(&mut self, path: PathBuf) {
        let Some(book) = self.contacts.books.iter().find(|b| b.writable()).cloned() else {
            self.fail("no address book you may write");
            return;
        };
        let cards = match std::fs::read_to_string(&path)
            .map_err(|error| error.to_string())
            .and_then(|text| transfer::cards_from_vcf(&text))
        {
            Ok(cards) => cards,
            Err(error) => return self.fail(format!("{}: {error}", path.display())),
        };
        if let Some((made, refused)) = self.attempt(|app| block(contacts::import(&app.client, &book, cards))) {
            self.report_import(made, &refused, &book_name(&book));
            self.load_cards();
        }
    }

    fn new_card(&mut self) {
        let Some(index) = self.contacts.books.iter().position(AddressBook::writable) else {
            self.fail("no address book you may write");
            return;
        };
        self.edit = Some(Edit::Card { form: CardForm::default(), book: index, id: None });
    }

    fn edit_card(&mut self) {
        let Some(card) = self.selected_card().cloned() else { return };
        let Some(index) = self
            .contacts
            .books
            .iter()
            .position(|b| b.account == card.account && card.address_book_ids.contains_key(&b.id))
        else {
            self.fail("its address book is not known");
            return;
        };
        if !self.contacts.books[index].writable() {
            self.fail("this address book may not be written");
            return;
        }
        let id = Some((card.account.clone(), card.id.clone()));
        self.edit = Some(Edit::Card { form: CardForm::of(&card), book: index, id });
    }

    pub(super) fn save_card(&mut self, form: CardForm, index: usize, id: Option<(String, String)>) {
        let Some(book) = self.contacts.books.get(index).cloned() else { return };
        let result = match &id {
            Some((account, card)) if *account == book.account => {
                block(contacts::update(&self.client, &book, card, &form)).map(|()| "contact changed")
            }
            Some(_) => Err(jmap::Error::Protocol("a contact moves only between address books of one account".into())),
            None => block(contacts::create(&self.client, &book, &form)).map(|()| "contact made"),
        };
        match result {
            Ok(done) => {
                self.info(done);
                self.load_cards();
                if let Some(index) = self.contacts.cards.iter().position(|c| c.full_name() == form.name) {
                    self.contacts.list.select(Some(index));
                }
            }
            Err(error) => {
                self.popup =
                    Some(Popup::Unsaved { edit: Edit::Card { form, book: index, id }, error: error.to_string() })
            }
        }
    }

    pub(super) fn contacts_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => step(&mut self.contacts.list, self.contacts.cards.len(), -1),
            KeyCode::Down | KeyCode::Char('j') => step(&mut self.contacts.list, self.contacts.cards.len(), 1),
            KeyCode::Char('/') => self.prompt(Prompt::SearchContacts, "Search", self.contacts.search.clone()),
            KeyCode::Char('c') => {
                let Some(card) = self.contacts.list.selected().and_then(|i| self.contacts.cards.get(i)) else { return };
                let Some(email) = card.emails().into_iter().next() else {
                    self.fail("no address");
                    return;
                };
                let name = card.full_name();
                self.tab = Tab::Mail;
                self.load_tab();
                self.write(Kind::New);
                if let Some(Edit::Message(message)) = self.edit.as_mut() {
                    message.draft.to = vec![mail::EmailAddress { name: (name != email).then_some(name), email }];
                }
            }
            KeyCode::Char('n') => self.new_card(),
            KeyCode::Char('X') => {
                self.prompt(Prompt::ExportCards, "Save the contacts listed as", "~/contacts.vcf".into())
            }
            KeyCode::Char('I') => self.prompt(Prompt::ImportCards, "Import the contacts of", "~/".into()),
            KeyCode::Char('e') | KeyCode::Enter => self.edit_card(),
            KeyCode::Char('D') | KeyCode::Delete => {
                if let Some(card) = self.selected_card().cloned() {
                    let name = card.full_name();
                    self.popup = Some(Popup::Confirm {
                        text: format!("Delete {name} for good? (y/n)"),
                        what: Destroy::Card { account: card.account, id: card.id, name },
                    });
                }
            }
            _ => {}
        }
    }
}
