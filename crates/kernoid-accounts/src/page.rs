// SPDX-License-Identifier: AGPL-3.0-or-later
//! Lists a page at a time (KPR 0024, 4). A page goes on after a key: the id of the last object seen – ids are UUIDs of
//! version 7, so their order is that of creation – or, where objects have a name instead of an id, the name. What is
//! added or removed meanwhile moves nothing else, so whoever follows the cursors sees everything that was there all
//! along exactly once.

use kernoid_codec::base64::URL_SAFE_NO_PAD;
use uuid::Uuid;

use crate::{IdentityError, Result};

/// Objects a page holds if the caller does not say.
pub const DEFAULT_LIMIT: u32 = 100;
/// The most a page holds.
pub const MAX_LIMIT: u32 = 500;
/// The longest key a cursor may hold.
const MAX_KEY: usize = 1024;

/// Which part of a list is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// `None`: everything – for kernoid's own use, never for a caller from outside.
    limit: Option<u32>,
    after: Option<String>,
}

impl Page {
    /// The page a caller asks for: at most [`MAX_LIMIT`] objects after `cursor`, the `next` of an earlier page.
    pub fn new(limit: Option<u32>, cursor: Option<&str>) -> Result<Self> {
        let limit = limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(IdentityError::Refused(format!("a page holds 1 to {MAX_LIMIT} objects")).at("limit"));
        }
        let after = match cursor {
            Some(cursor) => Some(
                URL_SAFE_NO_PAD
                    .decode(cursor)
                    .ok()
                    .filter(|key| key.len() <= MAX_KEY)
                    .and_then(|key| String::from_utf8(key).ok())
                    .ok_or_else(invalid)?,
            ),
            None => None,
        };
        Ok(Self { limit: Some(limit), after })
    }

    /// The whole list.
    pub fn all() -> Self {
        Self { limit: None, after: None }
    }

    /// The id after which the page begins.
    pub fn after_id(&self) -> Result<Option<Uuid>> {
        self.after.as_deref().map(|key| Uuid::parse_str(key).map_err(|_| invalid())).transpose()
    }

    /// The number after which the page begins, for lists numbered by the database.
    pub fn after_number(&self) -> Result<Option<i64>> {
        self.after.as_deref().map(|key| key.parse().map_err(|_| invalid())).transpose()
    }

    /// The id and the text after which the page begins, for lists whose objects are told apart by both.
    pub fn after_pair(&self) -> Result<Option<(Uuid, String)>> {
        let pair = |key: &str| {
            let (id, text) = key.split_once('/').ok_or_else(invalid)?;
            Ok((Uuid::parse_str(id).map_err(|_| invalid())?, text.to_owned()))
        };
        self.after.as_deref().map(pair).transpose()
    }

    /// How many rows to read: one more than the page holds tells whether another follows.
    pub fn rows(&self) -> i64 {
        self.limit.map_or(i64::MAX, |limit| i64::from(limit) + 1)
    }

    /// The page from the rows read for it: at most [`rows`](Self::rows), in the order of their keys.
    pub fn of<T>(&self, mut rows: Vec<T>, key: impl Fn(&T) -> String) -> Paged<T> {
        let more = self.limit.is_some_and(|limit| rows.len() > limit as usize);
        if let (true, Some(limit)) = (more, self.limit) {
            rows.truncate(limit as usize);
        }
        let next = if more { rows.last().map(|last| URL_SAFE_NO_PAD.encode(key(last))) } else { None };
        Paged { items: rows, next }
    }

    /// The page of a list that is read whole because it is short by nature: a tenant's roles, an account's secrets.
    /// Ordered by the key, which no two objects of the list share.
    pub fn slice<T>(&self, mut list: Vec<T>, key: impl Fn(&T) -> String) -> Paged<T> {
        if self.limit.is_none() {
            return Paged { items: list, next: None };
        }
        list.sort_by_cached_key(&key);
        if let Some(after) = &self.after {
            let start = list.partition_point(|item| key(item) <= *after);
            list.drain(..start);
        }
        self.of(list, key)
    }
}

fn invalid() -> IdentityError {
    IdentityError::Refused("this is not a cursor of this list".into()).at("cursor")
}

/// A page of a list, and where the next one begins.
#[derive(Debug, Clone)]
pub struct Paged<T> {
    pub items: Vec<T>,
    /// The cursor of the next page; `None` at the end.
    pub next: Option<String>,
}

impl<T> Paged<T> {
    pub fn map<U>(self, change: impl FnMut(T) -> U) -> Paged<U> {
        Paged { items: self.items.into_iter().map(change).collect(), next: self.next }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(list: &mut Vec<u32>, limit: u32, mut meanwhile: impl FnMut(&mut Vec<u32>)) -> Vec<u32> {
        let (mut seen, mut cursor) = (Vec::new(), None::<String>);
        loop {
            let page = Page::new(Some(limit), cursor.as_deref()).unwrap();
            let found = page.slice(list.clone(), |n| format!("{n:04}"));
            assert!(found.items.len() <= limit as usize);
            seen.extend(found.items);
            match found.next {
                Some(next) => cursor = Some(next),
                None => return seen,
            }
            meanwhile(list);
        }
    }

    #[test]
    fn following_the_cursors_sees_everything_once() {
        let mut list: Vec<u32> = (0..10).rev().collect();
        for limit in [1, 3, 5, 10, 11] {
            assert_eq!(walk(&mut list, limit, |_| {}), (0..10).collect::<Vec<_>>());
        }
        // The last one seen goes away, others come: nothing that stayed is skipped or repeated.
        let mut list: Vec<u32> = (0..100).step_by(10).collect();
        let seen = walk(&mut list, 2, |list| {
            list.retain(|n| *n != 10);
            list.push(5);
            list.dedup();
        });
        assert_eq!(seen, (0..100).step_by(10).collect::<Vec<_>>());
    }

    #[test]
    fn limits_and_cursors_are_checked() {
        assert_eq!(Page::new(None, None).unwrap().rows(), 101);
        for limit in [0, 501, u32::MAX] {
            assert!(Page::new(Some(limit), None).is_err());
        }
        assert!(Page::new(None, Some("not base64!")).is_err());
        let text = URL_SAFE_NO_PAD.encode("text");
        assert!(Page::new(None, Some(&text)).unwrap().after_id().is_err());
        assert_eq!(Page::all().of(vec![1; 1000], ToString::to_string).items.len(), 1000);
    }
}
