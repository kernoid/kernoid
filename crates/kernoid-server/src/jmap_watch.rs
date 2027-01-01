// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the event stream (`jmap`) and the WebSocket (`jmap_ws`) tell a client (RFC 8620, 7.1; KPR 0019, 10.4): first
//! the states of all it reaches, then whatever moved. What is shared with the caller is read again with every change it
//! may hear of and once a minute, so that a new share is heard of and a withdrawn one is not; a login that
//! ended – logged out, revoked, run out – and an account that is deactivated or loses JMAP's services end the stream.
//! While the database cannot be asked, the stream stays and tells nothing – whether the login still stands is not known
//! either –, and what moved meanwhile is told afterwards.

use std::{collections::BTreeSet, time::Duration};

use kernoid_jmap::{
    Caller, Jmap,
    states::{Reach, States},
};
use kernoid_store::feed::{EVERY_ACCOUNT, Feed, Message};
use serde_json::Value;
use tokio::{
    sync::broadcast::{
        Receiver,
        error::{RecvError, TryRecvError},
    },
    time::Instant,
};
use uuid::Uuid;

use crate::jmap::Callers;

/// How often the caller and what is shared with it are read again without a change.
const AGAIN: Duration = Duration::from_secs(60);
/// How long after a look that failed the next one is made; twice as long after each more, up to [`AGAIN`].
const RETRY: Duration = Duration::from_secs(1);

/// One listening client.
pub(crate) struct Watcher {
    jmap: Jmap,
    callers: Callers,
    caller: Caller,
    receiver: Receiver<Uuid>,
    messages: Receiver<Message>,
    /// The types wanted; none: all.
    types: Option<Vec<String>>,
    reach: Reach,
    /// What the client was told.
    told: States,
    /// Accounts that changed and were not looked at yet.
    changed: BTreeSet<Uuid>,
    /// Everything is to be looked at: at the start, after missed changes, and once a minute.
    all: bool,
    /// The first change is sent even if it says nothing: the client knows then that it is heard.
    first: bool,
    read: Instant,
    /// After looks that failed: when the next one is made, and how long is waited after that one.
    retry: Option<(Instant, Duration)>,
}

enum Look {
    Moved(Value),
    Same,
    /// The login ended, or the account is not active any more or without JMAP's services.
    Gone,
}

impl Watcher {
    pub(crate) fn new(jmap: Jmap, callers: Callers, caller: Caller, events: &Feed, types: Option<Vec<String>>) -> Self {
        Self {
            jmap,
            callers,
            caller,
            // Before the first states are read: nothing falls in between.
            receiver: events.subscribe(),
            messages: events.messages(),
            types,
            reach: Reach::default(),
            told: States::default(),
            changed: BTreeSet::new(),
            all: true,
            first: true,
            read: Instant::now(),
            retry: None,
        }
    }

    /// The next `StateChange` or, once the first was told, `TaskAlert` (KPR 0004, 15); none when the client is to be
    /// hung up on. It may be dropped at any point and called again: what was heard stays noted until it is told.
    pub(crate) async fn next(&mut self) -> Option<Value> {
        loop {
            while !self.all && self.changed.is_empty() {
                tokio::select! {
                    heard = self.receiver.recv() => match heard {
                        Ok(account) => self.heard(account),
                        Err(RecvError::Lagged(_)) => self.all = true,
                        Err(RecvError::Closed) => return None,
                    },
                    told = self.messages.recv() => match told {
                        Ok(told) if self.is_for(&told) => return Some(told.message),
                        Ok(_) => {}
                        Err(RecvError::Lagged(missed)) => tracing::warn!(missed, "JMAP: messages not told"),
                        Err(RecvError::Closed) => return None,
                    },
                    () = tokio::time::sleep_until(self.read + AGAIN) => self.all = true,
                }
            }
            // What is heard meanwhile waits in the receivers; if it gets too much for them, all is looked at.
            if let Some((at, _)) = self.retry {
                tokio::time::sleep_until(at).await;
            }
            loop {
                match self.receiver.try_recv() {
                    Ok(account) => self.heard(account),
                    Err(TryRecvError::Lagged(_)) => self.all = true,
                    Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                }
            }
            match self.look().await {
                Ok(Look::Moved(change)) => return Some(change),
                Ok(Look::Same) => {}
                Ok(Look::Gone) => return None,
                Err(error) => {
                    let wait = self.retry.map_or(RETRY, |(_, next)| next);
                    self.retry = Some((Instant::now() + wait, (wait * 2).min(AGAIN)));
                    tracing::warn!(%error, account = %self.caller.account, ?wait, "JMAP: the states to tell");
                }
            }
        }
    }

    /// Whether a message is for this client: for its account, and of a type it wants.
    fn is_for(&self, told: &Message) -> bool {
        told.account == self.caller.account
            && self.types.as_ref().is_none_or(|types| types.iter().any(|kind| told.message["@type"] == kind.as_str()))
    }

    fn heard(&mut self, account: Uuid) {
        if account == EVERY_ACCOUNT {
            self.all = true;
        } else if self.reach.contains(account) {
            self.changed.insert(account);
        }
    }

    /// Reads the states of what changed; what the client does not know yet.
    async fn look(&mut self) -> Result<Look, crate::web_push::PushError> {
        let Some(caller) = self.callers.again(&self.caller).await? else { return Ok(Look::Gone) };
        let reach = self.jmap.heard(&caller).await?;
        let only = (!self.all).then(|| &self.changed | &reach.beyond(&self.told));
        let now = self.jmap.states(&reach, only.as_ref()).await?;
        let change = self.jmap.moved(caller.account, &now, &self.told).await?.of_types(self.types.as_deref());
        // Nothing is awaited from here on: told and noted are one.
        self.told.update(now, &reach);
        (self.caller, self.reach, self.read) = (caller, reach, Instant::now());
        self.changed.clear();
        self.all = false;
        self.retry = None;
        let first = std::mem::take(&mut self.first);
        Ok(if first || !change.is_empty() { Look::Moved(change.change()) } else { Look::Same })
    }
}
