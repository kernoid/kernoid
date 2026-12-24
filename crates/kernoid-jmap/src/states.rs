// SPDX-License-Identifier: AGPL-3.0-or-later
//! The states of what a caller reaches (RFC 8620, 7.1; KPR 0019, 10): per account and type, for the own stores and
//! those shared with it. The event stream, the WebSocket and push subscriptions all compare two of these to know what
//! to tell; the string of a type is the one its `/get` answers.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use kernoid_groupware::{CollectionType, Level, Side};

use crate::{Caller, Jmap, SessionError, TASK_TYPES};

/// The types of mail whose state is the store's. `EmailDelivery` is apart: it moves only with new mail.
pub const MAIL_TYPES: &[&str] = &["Mailbox", "Email", "Thread", "EmailSubmission"];
/// New mail in the inbox (RFC 8621, 1.5). Its state is the inbox's next UID, which grows exactly then.
pub const EMAIL_DELIVERY: &str = "EmailDelivery";
pub const CALENDAR_TYPES: &[&str] = &["Calendar", "CalendarEvent", "CalendarEventNotification"];
pub const CONTACT_TYPES: &[&str] = &["AddressBook", "ContactCard"];
pub const FILE_TYPES: &[&str] = &["FileNode"];
/// The own inbox of notices (KPR 0019, 5).
pub const NOTIFICATION: &str = "Notification";

/// Whether a type's state is that of the mail store.
fn in_mail_store(kind: &str) -> bool {
    [MAIL_TYPES, CALENDAR_TYPES, CONTACT_TYPES, &TASK_TYPES].iter().any(|kinds| kinds.contains(&kind))
}

/// What a caller sees of one account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Seen {
    mail: bool,
    /// The inbox itself, whose new mail is `EmailDelivery`.
    inbox: bool,
    calendars: bool,
    contacts: bool,
    /// Task lists (KPR 0004, 13).
    tasks: bool,
    files: bool,
    notices: bool,
}

/// The accounts a caller hears of, and what of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach(BTreeMap<Uuid, Seen>);

impl Reach {
    pub fn contains(&self, account: Uuid) -> bool {
        self.0.contains_key(&account)
    }

    /// The accounts that `known` says nothing of.
    pub fn beyond(&self, known: &States) -> BTreeSet<Uuid> {
        self.0.keys().filter(|account| !known.0.contains_key(account)).copied().collect()
    }
}

/// Account → type → state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct States(BTreeMap<Uuid, BTreeMap<String, String>>);

impl States {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether it says anything of `kind`, in any account.
    pub fn names(&self, kind: &str) -> bool {
        self.0.values().any(|types| types.contains_key(kind))
    }

    /// Only the types `wanted` (none: all).
    pub fn of_types(mut self, wanted: Option<&[String]>) -> Self {
        if let Some(wanted) = wanted {
            for types in self.0.values_mut() {
                types.retain(|kind, _| wanted.iter().any(|name| name == kind));
            }
            self.0.retain(|_, types| !types.is_empty());
        }
        self
    }

    /// Without the type `kind`.
    pub fn without_type(mut self, kind: &str) -> Self {
        for types in self.0.values_mut() {
            types.remove(kind);
        }
        self
    }

    /// Without what it says of `accounts`.
    pub fn without(mut self, accounts: &BTreeSet<Uuid>) -> Self {
        self.0.retain(|account, _| !accounts.contains(account));
        self
    }

    /// What of this is not in `before`: the types whose state moved, and those `before` does not know.
    pub fn since(&self, before: &Self) -> Self {
        let mut moved = BTreeMap::new();
        for (account, types) in &self.0 {
            let known = before.0.get(account);
            let types: BTreeMap<_, _> = types
                .iter()
                .filter(|(kind, state)| known.and_then(|known| known.get(*kind)) != Some(*state))
                .map(|(kind, state)| (kind.clone(), state.clone()))
                .collect();
            if !types.is_empty() {
                moved.insert(*account, types);
            }
        }
        Self(moved)
    }

    /// Takes over `now`, account by account, and forgets the accounts `reach` no longer has.
    pub fn update(&mut self, now: Self, reach: &Reach) {
        self.0.extend(now.0);
        self.0.retain(|account, _| reach.contains(*account));
    }

    /// The `StateChange` (RFC 8620, 7.1) that says this.
    pub fn change(&self) -> Value {
        json!({ "@type": "StateChange", "changed": self.0 })
    }
}

impl Jmap {
    /// The accounts whose changes `caller` hears of: its own and those with mail, calendars, task lists, address
    /// books or files shared with it. A login for tasks alone (KPR 0004, 13.6) hears of tasks alone.
    pub async fn heard(&self, caller: &Caller) -> Result<Reach, SessionError> {
        let mut reach: BTreeMap<Uuid, Seen> = BTreeMap::new();
        let own = Seen {
            mail: caller.mail,
            inbox: caller.mail,
            calendars: !caller.tasks_only && caller.calendars && self.groupware.is_some(),
            contacts: !caller.tasks_only && caller.calendars && self.groupware.is_some(),
            tasks: caller.calendars && self.groupware.is_some(),
            files: caller.files && self.files.is_some(),
            notices: !caller.tasks_only && self.notify.is_some(),
        };
        if own != Seen::default() {
            reach.insert(caller.account, own);
        }
        if caller.mail {
            for store in self.mail.shared_with(caller.account).await? {
                let access = self.mail.access(caller.account, store.owner).await?;
                if !access.any() {
                    continue;
                }
                let inbox = self.inbox(store.owner).await?.map(|(id, _)| access.mailbox(id));
                let seen = reach.entry(store.owner).or_default();
                seen.mail = true;
                seen.inbox = inbox.is_some_and(|rights| rights.contains(kernoid_mail::Rights::READ));
            }
        }
        if caller.calendars
            && let Some(groupware) = &self.groupware
        {
            for shared in groupware.shared_with(caller.account).await? {
                let whole = !caller.tasks_only;
                let (calendars, contacts) = match shared.collection_type {
                    CollectionType::Calendar => (whole && shared.takes(Side::Events), false),
                    CollectionType::AddressBook => (false, whole),
                };
                // A task list is seen by who may read it, not by who may see only when its owner is busy.
                let tasks = shared.takes(Side::Tasks) && shared.level >= Level::Read;
                if calendars || contacts || tasks {
                    let seen = reach.entry(shared.owner).or_default();
                    seen.calendars |= calendars;
                    seen.contacts |= contacts;
                    seen.tasks |= tasks;
                }
            }
        }
        if caller.shared_files
            && let Some(files) = &self.files
        {
            for store in files.shared_with(caller.account).await? {
                if files.access(caller.account, store.owner).await?.any() {
                    reach.entry(store.owner).or_default().files = true;
                }
            }
        }
        Ok(Reach(reach))
    }

    /// The states of what is in `reach` – of the accounts in `only`, or of all.
    pub async fn states(&self, reach: &Reach, only: Option<&BTreeSet<Uuid>>) -> Result<States, SessionError> {
        let mut states = BTreeMap::new();
        for (account, seen) in &reach.0 {
            if only.is_some_and(|only| !only.contains(account)) {
                continue;
            }
            let mut types = BTreeMap::new();
            let mut say = |kinds: &[&str], state: &str| {
                types.extend(kinds.iter().map(|kind| ((*kind).to_owned(), state.to_owned())));
            };
            if seen.mail || seen.calendars || seen.contacts || seen.tasks {
                // One modification sequence for all that lives in the mail store (KPR 0004, 2).
                let state = self.mail.state(*account).await?.to_string();
                for (seen, kinds) in [
                    (seen.mail, MAIL_TYPES),
                    (seen.calendars, CALENDAR_TYPES),
                    (seen.contacts, CONTACT_TYPES),
                    (seen.tasks, &TASK_TYPES),
                ] {
                    if seen {
                        say(kinds, &state);
                    }
                }
            }
            if seen.inbox
                && let Some((_, next)) = self.inbox(*account).await?
            {
                say(&[EMAIL_DELIVERY], &next.to_string());
            }
            if seen.files
                && let Some(files) = &self.files
            {
                say(FILE_TYPES, &files.state(*account).await?.to_string());
            }
            if seen.notices
                && let Some(notify) = &self.notify
            {
                say(&[NOTIFICATION], &notify.state(&account.to_string()).await?.to_string());
            }
            states.insert(*account, types);
        }
        Ok(States(states))
    }

    /// What of `now` a person was not told in `before`. All that lives in the mail store has one state (KPR 0004, 2),
    /// which every change there moves: a type is told only if the journal has a change of it. So an app for calendars is
    /// not woken by mail, and a login for tasks alone learns nothing of the rest, not even when it happens (KPR 0004,
    /// 13.6).
    pub async fn moved(&self, person: Uuid, now: &States, before: &States) -> Result<States, SessionError> {
        let mut moved = now.since(before);
        for (account, types) in &mut moved.0 {
            let Some(known) = before.0.get(account) else { continue };
            // One query for each state told before, of which there is one unless a type came into sight later.
            let mut journaled: BTreeMap<i64, Option<BTreeSet<&str>>> = BTreeMap::new();
            for kind in types.keys().filter(|kind| in_mail_store(kind)) {
                if let Some(told) = known.get(kind).and_then(|told| told.parse().ok())
                    && let Entry::Vacant(entry) = journaled.entry(told)
                {
                    entry.insert(self.journaled(*account, person, told).await?);
                }
            }
            types.retain(|kind, _| {
                let told = known.get(kind).filter(|_| in_mail_store(kind)).and_then(|told| told.parse().ok());
                match told.and_then(|told: i64| journaled.get(&told)) {
                    Some(Some(changed)) => changed.contains(kind.as_str()),
                    // Never told, not of this store, or older than the journal.
                    _ => true,
                }
            });
        }
        moved.0.retain(|_, types| !types.is_empty());
        Ok(moved)
    }

    /// The types of the mail store that changed in `account` after `since`, as far as `person` is told; `None` if the
    /// journal does not reach back that far.
    async fn journaled(
        &self,
        account: Uuid,
        person: Uuid,
        since: i64,
    ) -> Result<Option<BTreeSet<&'static str>>, SessionError> {
        use kernoid_groupware::ObjectType as Groupware;
        use kernoid_mail::ObjectType as Mail;
        let Some(mail) = self.mail.changed_types(account, since).await? else { return Ok(None) };
        let groupware = kernoid_groupware::changed_types(self.mail.pool(), account, person, since).await?;
        let Some(groupware) = groupware else { return Ok(None) };
        // Submissions are not in the journal: what is sent is told of with the email that was moved after it.
        let submission = (!mail.is_empty()).then_some("EmailSubmission");
        let mail = mail.into_iter().map(|kind| match kind {
            Mail::Mailbox => "Mailbox",
            Mail::Email => "Email",
            Mail::Thread => "Thread",
        });
        let groupware = groupware.into_iter().map(|kind| match kind {
            Groupware::Calendar => "Calendar",
            Groupware::Event => "CalendarEvent",
            Groupware::Notification => "CalendarEventNotification",
            Groupware::TaskList => "TaskList",
            Groupware::Task => "Task",
            Groupware::TaskNotification => "TaskNotification",
            Groupware::AddressBook => "AddressBook",
            Groupware::Contact => "ContactCard",
        });
        Ok(Some(mail.chain(groupware).chain(submission).collect()))
    }

    /// The account's inbox and its next UID.
    async fn inbox(&self, account: Uuid) -> Result<Option<(Uuid, i64)>, SessionError> {
        Ok(sqlx::query!("SELECT id, uid_next FROM mailboxes WHERE account_id = $1 AND role = 'inbox'", account)
            .fetch_optional(self.mail.pool())
            .await?
            .map(|row| (row.id, row.uid_next)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(value: Value) -> States {
        serde_json::from_value(value).unwrap()
    }

    const A: &str = "00000000-0000-0000-0000-00000000000a";
    const B: &str = "00000000-0000-0000-0000-00000000000b";

    #[test]
    fn only_what_moved_is_told() {
        let before = states(json!({ A: { "Email": "5", "EmailDelivery": "3" } }));
        assert!(before.since(&before).is_empty());
        // Read on another device: the state moves, the inbox does not.
        let read = states(json!({ A: { "Email": "6", "EmailDelivery": "3" } }));
        assert_eq!(read.since(&before), states(json!({ A: { "Email": "6" } })));
        assert!(read.since(&before).of_types(Some(&["EmailDelivery".into()])).is_empty());
        // New mail.
        let new = states(json!({ A: { "Email": "7", "EmailDelivery": "4" } }));
        let change = new.since(&read).of_types(Some(&["EmailDelivery".into()]));
        assert_eq!(change.change(), json!({ "@type": "StateChange", "changed": { A: { "EmailDelivery": "4" } } }));
        // The first mail of an inbox that did not exist before.
        let without = states(json!({ A: { "Email": "1" } }));
        assert!(new.since(&without).names(EMAIL_DELIVERY));
    }

    #[test]
    fn accounts_come_into_sight_and_go() {
        let before = states(json!({ A: { "Email": "5" } }));
        let now = states(json!({ B: { "Email": "9", "FileNode": "2" } }));
        assert_eq!(now.since(&before), now);
        let reach = Reach(BTreeMap::from([(B.parse().unwrap(), Seen { files: true, ..Seen::default() })]));
        let new = reach.beyond(&before);
        assert_eq!(new, BTreeSet::from([B.parse().unwrap()]));
        assert!(now.clone().without(&new).is_empty());
        let mut sent = before;
        sent.update(now.clone(), &reach);
        assert_eq!(sent, now, "what is no longer reached is forgotten");
    }
}
