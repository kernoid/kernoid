// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a WebDAV request says about what it changes (KPR 0005, 9): the lock tokens it names, the nodes as they were when
//! its conditions (`If-Match`, `If-None-Match`, `If`) were found to hold, and that it cannot know of vaults. All of it is
//! checked in the transaction that makes the change, with the store's row in hand.

use std::sync::Arc;

use sqlx::PgConnection;
use uuid::Uuid;

use crate::{FileAccess, Files, FilesError, Locked, NodeInfo, Result, locks, node};

/// A WebDAV request's conditions.
#[derive(Debug, Clone, Default)]
pub struct Guard {
    /// The lock tokens it names.
    pub tokens: Vec<String>,
    /// The nodes its conditions were checked against, as they were, with the account whose store they are in.
    pub seen: Vec<(Uuid, NodeInfo)>,
}

impl Files {
    /// The same store for one WebDAV request: locks of others are honoured ([`FilesError::Locked`]), what it saw is still
    /// so ([`FilesError::Changed`]), and nothing goes that holds a vault ([`FilesError::HoldsVault`]).
    #[must_use]
    pub fn guarded(&self, guard: Guard) -> Self {
        Self { guard: Some(Arc::new(guard)), ..self.clone() }
    }
}

impl Guard {
    /// Whether the nodes of `account` that were seen are still as they were.
    pub(crate) async fn check(&self, connection: &mut PgConnection, account: Uuid) -> Result<()> {
        for (_, seen) in self.seen.iter().filter(|(owner, _)| *owner == account) {
            match node::load(connection, account, &[seen.id]).await?.pop() {
                Some(now) if now.content == seen.content && (now.content.is_some() || now.changed == seen.changed) => {}
                _ => return Err(FilesError::Changed),
            }
        }
        Ok(())
    }
}

impl Locked {
    /// Locks on a node – and on what lies below it, if that goes or moves along.
    pub(crate) async fn guard_node(
        &self,
        connection: &mut PgConnection,
        access: &FileAccess,
        node: Uuid,
        below: bool,
    ) -> Result<()> {
        let Some(guard) = &self.guard else { return Ok(()) };
        locks::unlocked(connection, access, node, below, &guard.tokens).await
    }

    /// Locks on a directory something is added to or taken from: they keep its members (RFC 4918, 7.4).
    pub(crate) async fn guard_members(
        &self,
        connection: &mut PgConnection,
        access: &FileAccess,
        directory: Option<Uuid>,
    ) -> Result<()> {
        match directory {
            Some(directory) => self.guard_node(connection, access, directory, false).await,
            None => Ok(()),
        }
    }
}
