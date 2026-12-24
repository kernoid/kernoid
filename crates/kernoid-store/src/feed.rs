// SPDX-License-Identifier: AGPL-3.0-or-later
//! Changes as they happen (KPR 0002, 11.1): whoever changes something an account sees – its mail, files, calendars,
//! contacts, notifications – [`publish`]es the account's id in its transaction, and one PostgreSQL connection per
//! process hands the ids on to whoever waits: JMAP's push, IMAP's `IDLE`. An id says that something changed, not what:
//! the state of each type tells that. What is no state but happens once – the alert of a task (KPR 0004, 15) – goes the
//! same way as a message ([`tell`]).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{
    PgConnection, PgPool,
    postgres::{PgListener, PgNotification},
};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The PostgreSQL channel, with an account's id as payload.
pub const CHANNEL: &str = "kernoid_feed";
/// The channel of messages for an account, as JSON.
const MESSAGES: &str = "kernoid_messages";
/// The longest message: PostgreSQL takes less than 8000 bytes.
const MAX_MESSAGE: usize = 7900;
/// What processes until 0.9 announce changes on: heard too, so that nothing is missed while they are replaced.
const UNTIL_0_9: &str = "kernoid_mail";

/// The channel of notices (KPR 0019) before `_` and the schema, as `kernoid-db` names it: whose inbox changed.
pub const NOTICES: &str = "kernoid_notices";

/// Notifications not taken yet before the slowest listener misses some (it then reads the state anew).
const BUFFER: usize = 4096;

/// Announces a change of `account`, at the commit of the transaction `connection` is in. An id that is no kernoid
/// account's, as a program may have, reaches nobody.
pub async fn publish(connection: &mut PgConnection, account: impl ToString) -> sqlx::Result<()> {
    sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL, account.to_string()).execute(connection).await?;
    Ok(())
}

/// Something `account` is told once, as JSON: whoever listens for it now hears it, nobody later.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub account: Uuid,
    pub message: Value,
}

/// Tells `account` something, at the commit of the transaction `connection` is in. False: it is too long to be told.
pub async fn tell(connection: &mut PgConnection, account: Uuid, message: &Value) -> sqlx::Result<bool> {
    let text = json!({ "account": account, "message": message }).to_string();
    if text.len() > MAX_MESSAGE {
        return Ok(false);
    }
    sqlx::query!("SELECT pg_notify($1, $2)", MESSAGES, text).execute(connection).await?;
    Ok(true)
}

/// The changes of every process, as this one hears of them.
#[derive(Debug, Clone)]
pub struct Feed {
    sender: broadcast::Sender<Uuid>,
    messages: broadcast::Sender<Message>,
}

impl Default for Feed {
    fn default() -> Self {
        Self { sender: broadcast::channel(BUFFER).0, messages: broadcast::channel(BUFFER).0 }
    }
}

impl Feed {
    /// Accounts that changed from now on. A receiver that lags gets `Lagged` and should treat every account as changed.
    pub fn subscribe(&self) -> broadcast::Receiver<Uuid> {
        self.sender.subscribe()
    }

    /// What accounts are told from now on ([`tell`]). A receiver that lags has missed some for good.
    pub fn messages(&self) -> broadcast::Receiver<Message> {
        self.messages.subscribe()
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

    /// Has every listener take all accounts as changed ([`Feed::subscribe`]): nobody knows what was missed.
    fn missed(&self) {
        for _ in 0..=self.sender.receiver_count().min(1) * BUFFER {
            self.announce(Uuid::nil());
        }
    }

    async fn hear(&self, pool: &PgPool) -> sqlx::Result<std::convert::Infallible> {
        let mut listener = PgListener::connect_with(pool).await?;
        let schema = sqlx::query_scalar!("SELECT current_schema()::text").fetch_one(pool).await?.unwrap_or_default();
        listener.listen_all([CHANNEL, MESSAGES, UNTIL_0_9, &format!("{NOTICES}_{schema}")]).await?;
        // The first time as well: whoever listens in this process may have begun before the connection was there.
        self.missed();
        loop {
            // None: the connection was lost and is made again. What was announced in between is told to nobody.
            let Some(notification): Option<PgNotification> = listener.try_recv().await? else {
                self.missed();
                continue;
            };
            if notification.channel() == MESSAGES {
                if let Ok(message) = serde_json::from_str(notification.payload()) {
                    let _ = self.messages.send(message);
                }
            } else if let Ok(account) = Uuid::parse_str(notification.payload()) {
                self.announce(account);
            }
        }
    }
}
