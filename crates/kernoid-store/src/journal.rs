// SPDX-License-Identifier: AGPL-3.0-or-later
//! Journals of changes (KPR 0002, 6): every store writes one row per changed object and modification sequence, and
//! answers from it what changed between two states (RFC 8620, 5.2). The rows live in tables of the stores; what they
//! mean, how many are told at once and where a page may end is here, once for all of them.

use std::collections::BTreeMap;

use uuid::Uuid;

/// What happened to an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Created,
    Updated,
    Destroyed,
}

impl Change {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Destroyed => "destroyed",
        }
    }

    /// The change a row of a journal names; `None` for anything else.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Created, Self::Updated, Self::Destroyed].into_iter().find(|change| change.as_str() == text)
    }
}

/// What changed between two states, as JMAP's `*/changes` answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub old_state: u64,
    pub new_state: u64,
    /// More changes follow after `new_state`.
    pub has_more_changes: bool,
    pub created: Vec<Uuid>,
    pub updated: Vec<Uuid>,
    pub destroyed: Vec<Uuid>,
}

/// A journal's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub modseq: i64,
    pub id: Uuid,
    pub change: Change,
}

/// Most objects told of at once, whatever the caller asks for.
pub const MOST: usize = 5000;

/// A page of a journal: the changes after the state `since`, up to the store's `state`.
#[derive(Debug, Clone, Copy)]
pub struct Page {
    since: i64,
    state: i64,
    max: usize,
}

impl Page {
    /// `None` where the journal does not reach: before its `floor` (pruned), or after the store's `state`.
    #[must_use]
    pub fn new(since: i64, floor: i64, state: i64, max: Option<usize>) -> Option<Self> {
        (since >= floor && since <= state && since >= 0).then(|| Self {
            since,
            state,
            max: max.unwrap_or(MOST).clamp(1, MOST),
        })
    }

    /// How many rows to read, ordered by modification sequence: one more than are told, to see whether more follow.
    #[must_use]
    pub fn rows(&self) -> i64 {
        self.max as i64 + 1
    }

    /// Folds the rows read – `modseq > since AND modseq <= state`, ordered by it, the first [`Self::rows`] of them –
    /// into what changed. A page ends between two modification sequences, never inside one. `None` if the first one
    /// alone holds more than the page: there is no state between to answer with, and the caller has to say that the
    /// changes cannot be calculated (RFC 8620, 5.2: never more than `maxChanges`) – the client reads everything anew.
    #[must_use]
    pub fn fold(self, mut rows: Vec<Row>) -> Option<Changes> {
        let mut changes = Changes { old_state: self.since as u64, new_state: self.state as u64, ..Changes::default() };
        if rows.len() > self.max {
            // The last modification sequence read may be incomplete.
            let last = rows[self.max].modseq;
            if rows[0].modseq == last {
                return None;
            }
            rows.retain(|row| row.modseq < last);
            changes.new_state = (last - 1) as u64;
            changes.has_more_changes = true;
        }
        // The first and the last change of each object count.
        let mut seen: BTreeMap<Uuid, (Change, Change)> = BTreeMap::new();
        for row in rows {
            seen.entry(row.id).and_modify(|(_, last)| *last = row.change).or_insert((row.change, row.change));
        }
        for (id, change) in seen {
            match change {
                (Change::Created, Change::Destroyed) => {}
                (Change::Created, _) => changes.created.push(id),
                (_, Change::Destroyed) => changes.destroyed.push(id),
                _ => changes.updated.push(id),
            }
        }
        Some(changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(modseq: i64, id: u128, change: Change) -> Row {
        Row { modseq, id: Uuid::from_u128(id), change }
    }

    /// Reads a journal page by page, as a store does, and returns what was told – or `None` if a page was refused.
    fn follow(journal: &[Row], state: i64, max: usize) -> Option<Vec<Changes>> {
        let mut since = 0;
        let mut told = Vec::new();
        loop {
            let page = Page::new(since, 0, state, Some(max)).unwrap();
            let rows = journal.iter().filter(|row| row.modseq > since).take(page.rows() as usize).copied().collect();
            let changes = page.fold(rows)?;
            assert!(changes.created.len() + changes.updated.len() + changes.destroyed.len() <= max);
            let more = changes.has_more_changes;
            assert!(!more || changes.new_state as i64 > since, "every page gets further");
            since = changes.new_state as i64;
            told.push(changes);
            if !more {
                assert_eq!(since, state);
                return Some(told);
            }
        }
    }

    #[test]
    fn a_page_never_ends_inside_a_change() {
        use Change::{Created, Destroyed, Updated};
        let journal = [
            row(1, 1, Created),
            row(2, 2, Created),
            row(2, 3, Created),
            row(5, 1, Updated),
            row(6, 2, Destroyed),
            row(6, 3, Updated),
        ];
        for max in 2..8 {
            let told = follow(&journal, 7, max).unwrap();
            let created: Vec<Uuid> = told.iter().flat_map(|changes| changes.created.clone()).collect();
            assert!(created.contains(&Uuid::from_u128(1)) && created.contains(&Uuid::from_u128(3)), "{max}: {told:?}");
        }
        // Two objects changed at once do not fit one: nothing is told rather than half of it.
        assert_eq!(follow(&journal, 7, 1), None);
    }

    #[test]
    fn a_change_of_exactly_the_page_fits() {
        let journal = [row(1, 1, Change::Created), row(1, 2, Change::Created), row(2, 3, Change::Created)];
        let told = follow(&journal, 2, 2).unwrap();
        assert_eq!((told.len(), told[0].created.len(), told[0].new_state), (2, 2, 1));
    }

    #[test]
    fn first_and_last_change_count() {
        use Change::{Created, Destroyed, Updated};
        let page = Page::new(0, 0, 9, None).unwrap();
        let changes = page
            .fold(vec![
                row(1, 1, Created),
                row(1, 2, Created),
                row(2, 1, Updated),
                row(2, 3, Updated),
                row(3, 2, Destroyed),
                row(4, 3, Destroyed),
            ])
            .unwrap();
        assert_eq!(changes.created, [Uuid::from_u128(1)]);
        assert!(changes.updated.is_empty());
        assert_eq!(changes.destroyed, [Uuid::from_u128(3)]);
        assert!(!changes.has_more_changes);
    }

    #[test]
    fn a_journal_answers_for_what_it_holds() {
        assert!(Page::new(3, 4, 9, None).is_none(), "pruned");
        assert!(Page::new(10, 4, 9, None).is_none(), "not yet");
        assert!(Page::new(4, 4, 9, None).is_some() && Page::new(9, 4, 9, None).is_some());
        assert_eq!(Page::new(4, 4, 9, Some(1_000_000)).unwrap().rows(), MOST as i64 + 1);
    }
}
