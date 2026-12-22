// SPDX-License-Identifier: AGPL-3.0-or-later
//! Changes as they happen (KPR 0002, 11.1): whoever changes something an account sees – its mail, files, calendars,
//! contacts, notifications – [`publish`]es the account's id in its transaction, and one PostgreSQL connection per
//! process hands the ids on to whoever waits: JMAP's push, IMAP's `IDLE`. An id says that something changed, not what:
//! the state of each type tells that.

use std::time::Duration;

use sqlx::{
    PgConnection, PgPool,
    postgres::{PgListener, PgNotification},
};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The PostgreSQL channel, with an account's id as payload.
pub const CHANNEL: &str = "kernoid_feed";
/// What processes until 0.9 announce changes on: heard too, so that nothing is missed while they are replaced.
const UNTIL_0_9: &str = "kernoid_mail";

/// Notifications not taken yet before the slowest listener misses some (it then reads the state anew).
const BUFFER: usize = 4096;

/// Announces a change of `account`, at the commit of the transaction `connection` is in. An id that is no kernoid
/// account's, as a program may have, reaches nobody.
pub async fn publish(connection: &mut PgConnection, account: impl ToString) -> sqlx::Result<()> {
    sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL, account.to_string()).execute(connection).await?;
    Ok(())
}

/// The changes of every process, as this one hears of them.
#[derive(Debug, Clone)]
pub struct Feed {
    sender: broadcast::Sender<Uuid>,
}

impl Default for Feed {
    fn default() -> Self {
        Self { sender: broadcast::channel(BUFFER).0 }
    }
}

impl Feed {
    /// Accounts that changed from now on. A receiver that lags gets `Lagged` and should treat every account as changed.
    pub fn subscribe(&self) -> broadcast::Receiver<Uuid> {
        self.sender.subscribe()
    }

    /// Tells the listeners of this process that `account` changed – for changes PostgreSQL does not announce, and for
    /// tests.
    pub fn announce(&self, account: Uuid) {
        let _ = self.sender.send(account);
    }

    /// Listens on PostgreSQL until `stop`, connecting again when the connection drops.
    pub async fn listen(self, pool: PgPool, stop: CancellationToken) {
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                Err(error) = self.hear(&pool) => {
                    tracing::warn!(%error, "listening for changes; trying again");
                }
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }

    async fn hear(&self, pool: &PgPool) -> sqlx::Result<std::convert::Infallible> {
        let mut listener = PgListener::connect_with(pool).await?;
        listener.listen_all([CHANNEL, UNTIL_0_9]).await?;
        loop {
            let notification: PgNotification = listener.recv().await?;
            if let Ok(account) = Uuid::parse_str(notification.payload()) {
                self.announce(account);
            }
        }
    }
}
