// SPDX-License-Identifier: MIT
//! Encrypted task lists, calendars and address books behind the same calls as the others (KPR 0006, 7): what is known
//! of which collections are encrypted, and where the entries read from them are – the app names a task, an event or a
//! contact by its id.

use std::collections::HashMap;
use std::sync::Arc;

use kernoid_client::{
    self as client, Client,
    calendars::{self, Calendar},
    contacts::AddressBook,
    e2e::E2e,
    tasks::{self, sealed},
};
use tokio::sync::Mutex;

/// By account and id: whether a collection is encrypted; and the encrypted collection an entry is in.
#[derive(Debug, Default)]
pub(crate) struct Known {
    collections: HashMap<(String, String), bool>,
    entries: HashMap<(String, String), String>,
}

/// The id of the whole a task's or an event's instance is of; of anything else its own.
pub(crate) fn whole(id: &str) -> &str {
    id.split_once('_').map_or(id, |(whole, _)| whole)
}

impl Known {
    pub(crate) fn collection(&mut self, account: &str, id: &str, encrypted: bool) {
        self.collections.insert((account.to_owned(), id.to_owned()), encrypted);
    }

    /// Whether a collection is encrypted; none if it was not told yet.
    pub(crate) fn is_encrypted(&self, account: &str, id: &str) -> Option<bool> {
        self.collections.get(&(account.to_owned(), id.to_owned())).copied()
    }

    pub(crate) fn entry(&mut self, account: &str, id: &str, collection: &str) {
        self.entries.insert((account.to_owned(), whole(id).to_owned()), collection.to_owned());
    }

    /// The encrypted collection an entry – or the instance of one – was read from; none for what the server can read.
    pub(crate) fn place(&self, account: &str, id: &str) -> Option<String> {
        self.entries.get(&(account.to_owned(), whole(id).to_owned())).cloned()
    }
}

/// What a call needs of an account, to work on after the call has returned to Dart.
#[derive(Debug, Clone)]
pub(crate) struct Here {
    pub(crate) client: Client,
    pub(crate) e2e: Arc<Mutex<E2e>>,
    pub(crate) sealed: Arc<std::sync::Mutex<Known>>,
}

/// What the SDK needs of a list to work with it.
pub(crate) fn list_of(account_id: String, id: String) -> tasks::TaskList {
    tasks::TaskList { id, account: account_id, ..tasks::TaskList::default() }
}

impl Here {
    /// Whether a list is encrypted; asks if the lists were not told yet.
    pub(crate) async fn is_sealed_list(&self, account_id: &str, list_id: &str) -> client::Result<bool> {
        let known = self.sealed.lock().unwrap().is_encrypted(account_id, list_id);
        if let Some(encrypted) = known {
            return Ok(encrypted);
        }
        let lists = tasks::lists(&self.client).await?;
        let mut known = self.sealed.lock().unwrap();
        for list in &lists {
            known.collection(&list.account, &list.id, list.is_encrypted());
        }
        Ok(known.is_encrypted(account_id, list_id).unwrap_or_default())
    }

    /// The encrypted list a task was read from.
    pub(crate) fn sealed_list_of(&self, account_id: &str, id: &str) -> Option<tasks::TaskList> {
        let list = self.sealed.lock().unwrap().place(account_id, id)?;
        Some(list_of(account_id.to_owned(), list))
    }

    /// The tasks named, by the encrypted list they are in; those of other lists under none.
    pub(crate) fn by_list(&self, account_id: &str, ids: Vec<String>) -> Vec<(Option<tasks::TaskList>, Vec<String>)> {
        let mut out: Vec<(Option<tasks::TaskList>, Vec<String>)> = Vec::new();
        for id in ids {
            let list = self.sealed_list_of(account_id, &id);
            let same = |one: &Option<tasks::TaskList>| one.as_ref().map(|l| &l.id) == list.as_ref().map(|l| &l.id);
            match out.iter_mut().find(|(one, _)| same(one)) {
                Some((_, ids)) => ids.push(id),
                None => out.push((list, vec![id])),
            }
        }
        out
    }

    pub(crate) async fn one_task(&self, account_id: &str, id: &str) -> client::Result<Option<tasks::Task>> {
        match self.sealed_list_of(account_id, id) {
            Some(list) => sealed::task(&self.client, &mut *self.e2e.lock().await, &list, id).await,
            None => tasks::task(&self.client, account_id, id).await,
        }
    }

    /// The encrypted calendar an event was read from.
    pub(crate) fn sealed_calendar_of(&self, account_id: &str, id: &str) -> Option<Calendar> {
        let calendar = self.sealed.lock().unwrap().place(account_id, id)?;
        Some(Calendar { id: calendar, account: account_id.to_owned(), ..Calendar::default() })
    }

    /// The encrypted address book a contact was read from.
    pub(crate) fn sealed_book_of(&self, account_id: &str, id: &str) -> Option<AddressBook> {
        let book = self.sealed.lock().unwrap().place(account_id, id)?;
        Some(AddressBook { id: book, account: account_id.to_owned(), ..AddressBook::default() })
    }

    /// An event as a whole.
    pub(crate) async fn one_event(&self, account_id: &str, id: &str) -> client::Result<Option<calendars::Event>> {
        match self.sealed_calendar_of(account_id, id) {
            Some(calendar) => calendars::sealed::event(&self.client, &mut *self.e2e.lock().await, &calendar, id).await,
            None => calendars::event(&self.client, account_id, id).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_instance_is_where_its_series_is() {
        let mut known = Known::default();
        known.collection("a", "l", true);
        known.entry("a", "t_20261102T180000", "l");
        assert_eq!(known.place("a", "t_20261103T180000").as_deref(), Some("l"));
        assert_eq!((known.place("b", "t"), known.is_encrypted("a", "m")), (None, None));
        assert_eq!(known.is_encrypted("a", "l"), Some(true));
    }
}
