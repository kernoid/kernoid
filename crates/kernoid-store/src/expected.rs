// SPDX-License-Identifier: AGPL-3.0-or-later
//! The state a call wants to find its account's store in (JMAP's `ifInState`, RFC 8620, 5.3), checked where nobody can
//! come in between: in the transaction of the call's first change, with the store's row in hand. No lock is held longer
//! than that one change needs it.

use std::sync::{Arc, Mutex, PoisonError};

use sqlx::PgConnection;
use uuid::Uuid;

/// A state one account's store has to be in when a call makes its first change. Clones are the same expectation.
#[derive(Debug, Clone)]
pub struct Expected {
    account: Uuid,
    state: i64,
    progress: Arc<Mutex<Progress>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Progress {
    /// Nothing is changed yet.
    Waiting,
    /// This transaction (its id) made the first change – if it was committed.
    Changing(String),
    /// The first change is made: what others do now came after the call began.
    Met,
    /// Somebody else was faster: the call may change nothing.
    Missed,
}

/// The store moved on before the call's first change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the state moved on")]
pub struct Missed;

impl Expected {
    pub fn new(account: Uuid, state: i64) -> Self {
        Self { account, state, progress: Arc::new(Mutex::new(Progress::Waiting)) }
    }

    /// The account whose state is expected.
    pub fn account(&self) -> Uuid {
        self.account
    }

    fn progress(&self) -> Progress {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set(&self, progress: Progress) {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner) = progress;
    }

    /// Whether the call has to change nothing, as somebody else was faster.
    pub fn is_missed(&self) -> bool {
        self.progress() == Progress::Missed
    }

    /// Checks the store of `account`, whose row `connection` holds and whose last change is `modseq`. Another account's
    /// is none of its business.
    pub async fn check<E>(&self, connection: &mut PgConnection, account: Uuid, modseq: i64) -> Result<(), E>
    where
        E: From<sqlx::Error> + From<Missed>,
    {
        if account != self.account {
            return Ok(());
        }
        match self.progress() {
            Progress::Met => return Ok(()),
            Progress::Missed => return Err(Missed.into()),
            Progress::Waiting => {}
            Progress::Changing(transaction) => {
                // The sequence alone does not tell: rolled back, its number may be another's now.
                let status = sqlx::query_scalar!(r#"SELECT pg_xact_status($1::text::xid8) AS "status""#, transaction)
                    .fetch_one(connection)
                    .await?;
                match status.as_deref() {
                    Some("aborted") => self.set(Progress::Waiting),
                    // With the row in hand only one transaction can be: this one, which was checked before.
                    Some("in progress") => return Ok(()),
                    _ => {
                        self.set(Progress::Met);
                        return Ok(());
                    }
                }
            }
        }
        if modseq == self.state {
            return Ok(());
        }
        self.set(Progress::Missed);
        Err(Missed.into())
    }

    /// The transaction of `connection` changes the store of `account`, after [`Expected::check`].
    pub async fn changing(&self, connection: &mut PgConnection, account: Uuid) -> Result<(), sqlx::Error> {
        if account == self.account && self.progress() == Progress::Waiting {
            let transaction =
                sqlx::query_scalar!(r#"SELECT pg_current_xact_id()::text AS "id!""#).fetch_one(connection).await?;
            self.set(Progress::Changing(transaction));
        }
        Ok(())
    }
}
