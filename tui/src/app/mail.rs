// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mail: mailboxes, conversations, the reader, writing and sending, the key for end-to-end encryption – state and keys.

use ratatui::{
    crossterm::event::{KeyCode, KeyEvent},
    widgets::ListState,
};

use kernoid_tui::{
    block,
    compose::{self, Kind, Message},
    jmap::{
        self, MAIL,
        e2e::{E2e, Outgoing, Plan},
        mail::{self, Conversation, Email, EmailSummary, Identity, Mailbox},
    },
};

use super::{
    App, Edit, Tab,
    dialogs::{Destroy, Popup, Prompt},
    select, step,
};

/// Emails loaded at once; more come when the selection reaches the end.
const PAGE: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailFocus {
    Mailboxes,
    List,
    Reader,
}

#[derive(Debug, Default)]
pub struct MailState {
    /// The accounts with mail: the own first, then shared mailboxes.
    pub accounts: Vec<(String, String)>,
    pub account: usize,
    pub mailboxes: Vec<Mailbox>,
    pub boxes: ListState,
    /// The rows of the list: conversations, or – without threads – single emails.
    pub emails: Vec<Conversation>,
    pub total: u64,
    pub list: ListState,
    pub search: String,
    /// Show conversations (threads) rather than single emails.
    pub threads: bool,
    /// The emails open in the reader, oldest first, and their text.
    pub open: Vec<Email>,
    pub texts: Vec<String>,
    pub scroll: u16,
    pub identities: Vec<Identity>,
    pub loaded: bool,
}

impl App {
    pub fn mail_account(&self) -> Option<&str> {
        self.mail.accounts.get(self.mail.account).map(|(id, _)| id.as_str())
    }

    pub fn mailbox(&self) -> Option<&Mailbox> {
        self.mail.boxes.selected().and_then(|i| self.mail.mailboxes.get(i))
    }

    pub fn selected_conversation(&self) -> Option<&Conversation> {
        self.mail.list.selected().and_then(|i| self.mail.emails.get(i))
    }

    /// What identifies a row of the list across loads: the thread, or the email.
    fn row_key(&self, conversation: &Conversation) -> String {
        if self.mail.threads { conversation.latest.thread_id.clone() } else { conversation.latest.id.clone() }
    }

    pub(super) fn load_mail(&mut self) {
        self.mail.accounts = self
            .client
            .session
            .accounts_with(MAIL)
            .into_iter()
            .map(|(id, account)| (id.to_owned(), account.name.clone()))
            .collect();
        self.mail.loaded = true;
        if self.mail.accounts.is_empty() {
            self.info("this account has no mail");
            return;
        }
        self.load_keys();
        self.switch_mail_account(0);
    }

    /// The account's keys for end-to-end encryption; unlocked with `KERNOID_RECOVERY_CODE` if it is set.
    pub(super) fn load_keys(&mut self) {
        if self.keys_loaded {
            return;
        }
        match block(E2e::load(&self.client)) {
            Ok(e2e) => {
                self.e2e = e2e;
                self.keys_loaded = true;
            }
            Err(error) => self.fail(format!("the keys for end-to-end encryption: {error}")),
        }
        if let Some(code) = self.recovery.take()
            && self.e2e.has_key()
            && let Err(error) = self.e2e.unlock(&code)
        {
            self.fail(format!("KERNOID_RECOVERY_CODE: {error}"));
        }
    }

    /// Asks for the recovery code; `reopen` the emails open once the key is unlocked.
    pub(super) fn ask_unlock(&mut self, reopen: bool) {
        self.prompt_secret(Prompt::Unlock { reopen }, "Recovery code (unlocks your key for this run)");
    }

    /// `K`: unlocks the key, or locks it again.
    pub(super) fn toggle_lock(&mut self) {
        self.load_keys();
        if !self.e2e.has_key() {
            self.info("your account has no key for end-to-end encryption (made in the web app)");
        } else if self.e2e.is_unlocked() {
            self.e2e.lock();
            self.close_reader();
            self.load_emails(false);
            self.collections_readable();
            self.info("your key is locked again");
        } else {
            self.ask_unlock(false);
        }
    }

    pub(super) fn unlocked(&mut self, code: &str, reopen: bool) {
        if let Err(error) = self.e2e.unlock(code) {
            self.fail(error);
            return;
        }
        let e2e = &self.e2e;
        for email in self.mail.emails.iter_mut().flat_map(|c| c.emails.iter_mut().chain(std::iter::once(&mut c.latest)))
        {
            e2e.open_summary(email);
        }
        if reopen && !self.mail.open.is_empty() {
            self.open_email();
        }
        self.collections_readable();
        self.info("your key is unlocked – for this run only");
    }

    /// The key was unlocked or locked: other events, contacts and tasks can be read.
    fn collections_readable(&mut self) {
        (self.calendar.loaded, self.contacts.loaded, self.tasks.loaded) = (false, false, false);
        if matches!(self.tab, Tab::Calendar | Tab::Contacts | Tab::Tasks) {
            self.load_tab();
        }
    }

    /// Whether an encrypted collection can be made now; else says what is missing, or asks for the recovery code.
    pub(super) fn may_encrypt(&mut self, what: &str) -> bool {
        self.load_keys();
        if !self.e2e.collections_allowed() {
            self.fail(format!("encrypted {what} are not to be had here"));
        } else if !self.e2e.has_key() {
            self.fail("your account has no key for end-to-end encryption (made in the web app)");
        } else if !self.e2e.is_unlocked() {
            self.ask_unlock(false);
        } else {
            return true;
        }
        false
    }

    fn switch_mail_account(&mut self, index: usize) {
        self.mail.account = index;
        self.mail.mailboxes.clear();
        self.mail.boxes.select(None);
        self.close_reader();
        self.load_mailboxes();
        let inbox = self.mail.mailboxes.iter().position(|m| m.role.as_deref() == Some("inbox")).unwrap_or(0);
        select(&mut self.mail.boxes, self.mail.mailboxes.len(), inbox);
        self.load_emails(true);
        let Some(account) = self.mail_account().map(str::to_owned) else { return };
        self.mail.identities = block(mail::identities(&self.client, &account)).unwrap_or_default();
    }

    pub(super) fn load_mailboxes(&mut self) {
        let Some(account) = self.mail_account().map(str::to_owned) else { return };
        let selected = self.mailbox().map(|m| m.id.clone());
        if let Some(list) = self.attempt(|app| block(mail::mailboxes(&app.client, &account))) {
            self.mail.mailboxes = list;
            let index = selected.and_then(|id| self.mail.mailboxes.iter().position(|m| m.id == id)).unwrap_or(0);
            select(&mut self.mail.boxes, self.mail.mailboxes.len(), index);
        }
    }

    /// A page of the selected mailbox: conversations, or single emails.
    fn fetch_emails(&mut self, position: u64, limit: u64) -> Option<(Vec<Conversation>, u64)> {
        let mut found = self.fetch_rows(position, limit)?;
        for email in found.0.iter_mut().flat_map(|c| c.emails.iter_mut().chain(std::iter::once(&mut c.latest))) {
            self.e2e.open_summary(email);
        }
        Some(found)
    }

    fn fetch_rows(&mut self, position: u64, limit: u64) -> Option<(Vec<Conversation>, u64)> {
        let account = self.mail_account()?.to_owned();
        let mailbox = self.mailbox()?.id.clone();
        let search = self.mail.search.clone();
        if self.mail.threads {
            self.attempt(|app| {
                block(mail::conversations(&app.client, &account, Some(&mailbox), &search, position, limit))
            })
        } else {
            self.attempt(|app| block(mail::emails(&app.client, &account, Some(&mailbox), &search, position, limit)))
                .map(|(list, total)| {
                    let list = list
                        .into_iter()
                        .map(|email| Conversation { latest: email.clone(), emails: vec![email] })
                        .collect();
                    (list, total)
                })
        }
    }

    /// Loads the first page of the selected mailbox; `reset` selects the first row, else the selected one stays.
    pub(super) fn load_emails(&mut self, reset: bool) {
        if self.mail_account().is_none() || self.mailbox().is_none() {
            self.mail.emails.clear();
            return;
        }
        let selected = if reset { None } else { self.selected_conversation().map(|c| self.row_key(c)) };
        let limit = if reset { PAGE } else { (self.mail.emails.len() as u64).max(PAGE) };
        if let Some((list, total)) = self.fetch_emails(0, limit) {
            self.mail.emails = list;
            self.mail.total = total;
            let index =
                selected.and_then(|key| self.mail.emails.iter().position(|c| self.row_key(c) == key)).unwrap_or(0);
            select(&mut self.mail.list, self.mail.emails.len(), index);
        }
    }

    pub(super) fn load_more_emails(&mut self) {
        let loaded = self.mail.emails.len() as u64;
        if loaded >= self.mail.total {
            return;
        }
        if let Some((list, total)) = self.fetch_emails(loaded, PAGE) {
            self.mail.emails.extend(list);
            self.mail.total = total;
        }
    }

    pub(super) fn close_reader(&mut self) {
        self.mail.open.clear();
        self.mail.texts.clear();
        if self.mail_focus == MailFocus::Reader {
            self.mail_focus = MailFocus::List;
        }
    }

    /// Opens the selected row: all emails of the conversation, oldest first; the unread ones become read.
    pub(super) fn open_email(&mut self) {
        let (Some(account), Some(conversation)) =
            (self.mail_account().map(str::to_owned), self.selected_conversation().cloned())
        else {
            return;
        };
        let ids: Vec<&str> = conversation.emails.iter().map(|e| e.id.as_str()).collect();
        let Some(emails) = self.attempt(|app| {
            let list = block(mail::full(&app.client, &account, &ids))?;
            // Encrypted ones are decrypted here, if the key is unlocked.
            list.into_iter()
                .map(|email| block(app.e2e.open(&app.client, &account, email)))
                .collect::<jmap::Result<Vec<_>>>()
        }) else {
            return;
        };
        if emails.is_empty() {
            return;
        }
        let locked = emails.iter().any(|e| e.sealed.is_some_and(|s| s.locked));
        let width = self.reader_width.saturating_sub(2);
        self.mail.texts = emails.iter().map(|email| email.text(width)).collect();
        self.mail.scroll = 0;
        let unread: Vec<String> =
            emails.iter().filter(|e| !e.summary.is_seen()).map(|e| e.summary.id.clone()).collect();
        if !unread.is_empty()
            && self.attempt(|app| block(mail::set_keywords(&app.client, &account, &unread, "$seen", true))).is_some()
        {
            if let Some(row) = self.mail.list.selected().and_then(|i| self.mail.emails.get_mut(i)) {
                for email in row.emails.iter_mut().chain(std::iter::once(&mut row.latest)) {
                    if unread.contains(&email.id) {
                        email.keywords.insert("$seen".into(), true);
                    }
                }
            }
            self.load_mailboxes();
        }
        self.mail.open = emails;
        self.mail_focus = MailFocus::Reader;
        if locked && self.e2e.has_key() && !self.e2e.is_unlocked() {
            self.ask_unlock(true);
        }
    }

    /// The emails keys act on: in the reader those open (of the mailbox shown), else the selected conversation's
    /// emails in the mailbox shown.
    fn target_emails(&self) -> Vec<String> {
        let mailbox = self.mailbox().map(|m| m.id.clone()).unwrap_or_default();
        if self.mail_focus == MailFocus::Reader && !self.mail.open.is_empty() {
            let here: Vec<String> = self
                .mail
                .open
                .iter()
                .filter(|e| e.summary.mailbox_ids.get(&mailbox).copied().unwrap_or(false))
                .map(|e| e.summary.id.clone())
                .collect();
            if !here.is_empty() {
                return here;
            }
            return self.mail.open.iter().map(|e| e.summary.id.clone()).collect();
        }
        self.selected_conversation().map(|c| c.ids_in(&mailbox)).unwrap_or_default()
    }

    fn toggle_keyword(&mut self, keyword: &str) {
        let (Some(account), ids) = (self.mail_account().map(str::to_owned), self.target_emails()) else { return };
        if ids.is_empty() {
            return;
        }
        let has = |email: &EmailSummary| email.keywords.get(keyword).copied().unwrap_or(false);
        let all = self
            .mail
            .emails
            .iter()
            .flat_map(|c| c.emails.iter().chain(std::iter::once(&c.latest)))
            .filter(|e| ids.contains(&e.id))
            .all(has);
        let on = !all;
        if self.attempt(|app| block(mail::set_keywords(&app.client, &account, &ids, keyword, on))).is_some() {
            for email in
                self.mail.emails.iter_mut().flat_map(|c| c.emails.iter_mut().chain(std::iter::once(&mut c.latest)))
            {
                if ids.contains(&email.id) {
                    email.keywords.insert(keyword.into(), on);
                }
            }
            self.load_mailboxes();
        }
    }

    fn delete_email(&mut self) {
        let (Some(account), ids) = (self.mail_account().map(str::to_owned), self.target_emails()) else { return };
        if ids.is_empty() {
            return;
        }
        let trash = self.mail.mailboxes.iter().find(|m| m.role.as_deref() == Some("trash")).map(|m| m.id.clone());
        let mailbox = self.mailbox().map(|m| m.id.clone());
        let in_trash = mailbox.is_some() && mailbox == trash;
        match trash {
            Some(trash) if !in_trash => {
                // Further mailboxes an email is in keep it.
                let from = mailbox.as_deref();
                if self.attempt(|app| block(mail::move_from(&app.client, &account, &ids, from, &trash))).is_some() {
                    self.info(if ids.len() == 1 {
                        "moved to the trash".to_owned()
                    } else {
                        format!("{} emails moved to the trash", ids.len())
                    });
                    self.after_email_left(&ids);
                }
            }
            _ => {
                let text = if ids.len() == 1 {
                    "Delete this email for good? (y/n)".to_owned()
                } else {
                    format!("Delete these {} emails for good? (y/n)", ids.len())
                };
                self.popup = Some(Popup::Confirm { what: Destroy::Emails { ids, mailbox }, text })
            }
        }
    }

    /// Emails left the mailbox shown.
    pub(super) fn after_email_left(&mut self, ids: &[String]) {
        if self.mail.open.iter().any(|e| ids.contains(&e.summary.id)) {
            self.close_reader();
        }
        self.load_mailboxes();
        self.load_emails(false);
    }

    pub(super) fn move_email(&mut self, to: usize) {
        let (Some(account), Some(Popup::Move { emails, .. })) =
            (self.mail_account().map(str::to_owned), self.popup.take())
        else {
            return;
        };
        let Some(mailbox) = self.mail.mailboxes.get(to).cloned() else { return };
        let from = self.mailbox().map(|m| m.id.clone());
        let moved =
            self.attempt(|app| block(mail::move_from(&app.client, &account, &emails, from.as_deref(), &mailbox.id)));
        if moved.is_some() {
            self.info(format!("moved to {}", mailbox.name));
            self.after_email_left(&emails);
        }
    }

    pub(super) fn write(&mut self, kind: Kind) {
        // A reply answers the newest message of the conversation.
        let original = if kind == Kind::New { None } else { self.mail.open.last().cloned() };
        if kind != Kind::New && original.is_none() {
            self.fail("open an email first");
            return;
        }
        let identity = compose::identity_for(original.as_ref(), &self.mail.identities).cloned();
        if identity.is_none() {
            self.fail("this account may not send");
            return;
        }
        let text = self.mail.texts.last().cloned().unwrap_or_default();
        let mut message = compose::start(
            kind,
            original.as_ref().map(|e| (e, text.as_str())),
            identity.as_ref(),
            &self.mail.identities,
        );
        message.from_sealed = original.as_ref().is_some_and(|original| original.sealed.is_some());
        if let Some(original) = original.filter(|_| kind == Kind::Forward) {
            // What was attached to an encrypted message is in memory only.
            let Some(inline) = self.attempt(|_| original.decrypted_attachments()) else { return };
            message.inline = inline;
        }
        self.edit = Some(Edit::Message(message));
    }

    /// Opens a draft to go on writing it: the open one, or the selected.
    fn edit_draft(&mut self) {
        if self.mail.open.is_empty() || self.mail_focus != MailFocus::Reader {
            self.open_email();
        }
        let is_draft = |email: &&Email| email.summary.keywords.get("$draft").copied().unwrap_or(false);
        let Some(email) = self.mail.open.iter().rev().find(is_draft).cloned() else {
            return self.fail("this is no draft");
        };
        let Some(account) = self.mail_account().map(str::to_owned) else { return };
        if email.sealed.is_some_and(|sealed| sealed.locked) {
            // Opening it asked for the code, if there is a key; then `e` again.
            return;
        }
        let Some(draft) = self.attempt(|app| block(mail::draft(&app.client, &account, &email))) else { return };
        let Some(inline) = self.attempt(|_| email.decrypted_attachments()) else { return };
        let identity = compose::identity_for(None, &self.mail.identities);
        let from = draft.from.as_ref().map(ToString::to_string).or(identity.map(compose::sender)).unwrap_or_default();
        let replaces = Some(email.summary.id.clone());
        let from_sealed = email.sealed.is_some();
        self.edit = Some(Edit::Message(Message { from, draft, inline, files: Vec::new(), from_sealed, replaces }));
    }

    /// What was written of a draft is stored or sent: the draft it was goes.
    fn drop_replaced(&mut self, account: &str, message: &Message) {
        let Some(id) = &message.replaces else { return };
        self.close_reader();
        self.attempt(|app| block(mail::destroy(&app.client, account, id)));
    }

    /// Opens the vacation response in the editor.
    fn edit_vacation(&mut self) {
        match self.attempt(|app| block(mail::vacation(&app.client))) {
            Some(Some(vacation)) => self.edit = Some(Edit::Vacation(vacation)),
            Some(None) => self.fail("this server has no vacation response for you"),
            None => {}
        }
    }

    /// The popup asking what to do with a message written: with whether it would go out end-to-end encrypted.
    pub(super) fn written(&mut self, message: Message, error: Option<String>) -> Popup {
        let encryption = self.e2e.available.then(|| {
            let account = self.mail_account().map(str::to_owned).unwrap_or_default();
            match compose::chosen(&message.from, &self.mail.identities).cloned() {
                Some(identity) => match block(self.e2e.plan(&self.client, &account, &identity, &message.draft)) {
                    Plan::Sealed(_) => "end-to-end encrypted and signed".to_owned(),
                    Plan::Plain(reason) => format!("not end-to-end encrypted: {reason}"),
                },
                None => "not end-to-end encrypted".to_owned(),
            }
        });
        Popup::Written { message, error, encryption }
    }

    /// Sends a message, or keeps it as a draft: encrypted where it can be. The text and the attachments of an encrypted
    /// message leave unencrypted only `plainly` – asked for in a question of its own.
    pub(super) fn send(&mut self, message: Message, keep: bool, plainly: bool) {
        let Some(account) = self.mail_account().map(str::to_owned) else { return };
        let identity = compose::chosen(&message.from, &self.mail.identities).cloned();
        let mut draft = message.draft.clone();
        if !keep && draft.to.is_empty() && draft.cc.is_empty() && draft.bcc.is_empty() {
            self.popup = Some(self.written(message, Some("no recipients".into())));
            return;
        }
        let Some(identity) = identity else {
            self.popup = Some(self.written(message, Some("you may not send as this From address".into())));
            return;
        };
        let boxes = self.mail.mailboxes.clone();
        // End-to-end encrypted where it can be: built here, the files read here, nothing uploaded as it is.
        let plan = if keep {
            self.e2e.draft_plan(&self.client, &account, &identity, &draft)
        } else {
            block(self.e2e.plan(&self.client, &account, &identity, &draft))
        };
        let keys = match plan {
            Plan::Sealed(keys) => Some(keys),
            Plan::Plain(reason) if message.was_sealed() && !plainly => {
                self.popup = Some(Popup::Unencrypted { message, keep, reason });
                return;
            }
            Plan::Plain(_) => None,
        };
        if let Some(keys) = keys {
            let outgoing = Outgoing {
                account: &account,
                identity: &identity,
                draft: &draft,
                files: &message.files,
                boxes: &boxes,
            };
            let result = if keep {
                block(self.e2e.keep_with(&self.client, outgoing, &message.inline, &keys))
                    .map(|()| "kept in Drafts, end-to-end encrypted")
            } else {
                block(self.e2e.send_with(&self.client, outgoing, &message.inline, &keys))
                    .map(|()| "sent end-to-end encrypted")
            };
            match result {
                Ok(done) => {
                    self.info(done);
                    self.drop_replaced(&account, &message);
                    self.load_mailboxes();
                    self.load_emails(false);
                }
                Err(error) => self.popup = Some(self.written(message, Some(error.to_string()))),
            }
            return;
        }
        // Not encrypted – the dialog said so –, and what is of an encrypted message only as asked for.
        for file in &message.inline {
            match block(mail::attach_bytes(&self.client, &account, file)) {
                Ok(attachment) => draft.attachments.push(attachment),
                Err(error) => {
                    let error = format!("{}: {error}", file.name);
                    self.popup = Some(self.written(message, Some(error)));
                    return;
                }
            }
        }
        for path in &message.files {
            match block(mail::attach(&self.client, &account, path)) {
                Ok(attachment) => draft.attachments.push(attachment),
                Err(error) => {
                    let error = format!("{}: {error}", path.display());
                    self.popup = Some(self.written(message, Some(error)));
                    return;
                }
            }
        }
        let result = if keep {
            draft.from = compose::chosen(&message.from, &self.mail.identities).map(|identity| mail::EmailAddress {
                name: (!identity.name.is_empty()).then(|| identity.name.clone()),
                email: identity.email.clone(),
            });
            block(mail::save_draft(&self.client, &account, &draft, &boxes)).map(|_| "kept in Drafts")
        } else {
            block(mail::send(&self.client, &account, &identity, &draft, &boxes)).map(|_| "sent")
        };
        match result {
            Ok(done) => {
                self.info(done);
                self.drop_replaced(&account, &message);
                self.load_mailboxes();
                self.load_emails(false);
            }
            Err(error) => self.popup = Some(self.written(message, Some(error.to_string()))),
        }
    }

    /// The attachments of the open emails, with the account they are in.
    pub fn attachments(&self) -> Vec<mail::BodyPart> {
        self.mail.open.iter().flat_map(|e| e.attachments.iter().cloned()).collect()
    }

    pub(super) fn mail_key(&mut self, key: KeyEvent) {
        let up = matches!(key.code, KeyCode::Up | KeyCode::Char('k'));
        let down = matches!(key.code, KeyCode::Down | KeyCode::Char('j'));
        match (self.mail_focus, key.code) {
            (_, KeyCode::Char('c')) => self.write(Kind::New),
            (_, KeyCode::Char('V')) => self.edit_vacation(),
            (_, KeyCode::Char('K')) => self.toggle_lock(),
            (_, KeyCode::Char('/')) => self.prompt(Prompt::SearchMail, "Search", self.mail.search.clone()),
            (_, KeyCode::Char('a')) if self.mail.accounts.len() > 1 && self.mail_focus == MailFocus::Mailboxes => {
                let next = (self.mail.account + 1) % self.mail.accounts.len();
                self.switch_mail_account(next);
            }
            (MailFocus::Mailboxes, _) if up || down => {
                step(&mut self.mail.boxes, self.mail.mailboxes.len(), if up { -1 } else { 1 });
                self.close_reader();
                self.load_emails(true);
            }
            (MailFocus::Mailboxes, KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')) => {
                self.mail_focus = MailFocus::List
            }
            (MailFocus::List, KeyCode::Left | KeyCode::Char('h')) => self.mail_focus = MailFocus::Mailboxes,
            (_, KeyCode::Char('t')) => {
                self.mail.threads = !self.mail.threads;
                self.close_reader();
                self.load_emails(true);
                self.info(if self.mail.threads { "conversations" } else { "single emails" });
            }
            (MailFocus::List, _) if up || down => {
                step(&mut self.mail.list, self.mail.emails.len(), if up { -1 } else { 1 });
                if self.mail.list.selected().is_some_and(|i| i + 1 >= self.mail.emails.len()) {
                    self.load_more_emails();
                }
            }
            (MailFocus::List, KeyCode::PageDown | KeyCode::PageUp) => {
                let delta = if key.code == KeyCode::PageDown { 20 } else { -20 };
                step(&mut self.mail.list, self.mail.emails.len(), delta);
                if self.mail.list.selected().is_some_and(|i| i + 1 >= self.mail.emails.len()) {
                    self.load_more_emails();
                }
            }
            (MailFocus::List, KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')) => self.open_email(),
            (MailFocus::Reader, KeyCode::Esc | KeyCode::Left | KeyCode::Char('h')) => self.close_reader(),
            (MailFocus::Reader, _) if up || down => {
                self.mail.scroll =
                    if up { self.mail.scroll.saturating_sub(1) } else { self.mail.scroll.saturating_add(1) };
            }
            (MailFocus::Reader, KeyCode::PageDown | KeyCode::Char(' ')) => {
                self.mail.scroll = self.mail.scroll.saturating_add(20)
            }
            (MailFocus::Reader, KeyCode::PageUp) => self.mail.scroll = self.mail.scroll.saturating_sub(20),
            (MailFocus::Reader, KeyCode::Char('n')) => {
                step(&mut self.mail.list, self.mail.emails.len(), 1);
                self.open_email();
            }
            (MailFocus::Reader, KeyCode::Char('p')) => {
                step(&mut self.mail.list, self.mail.emails.len(), -1);
                self.open_email();
            }
            (MailFocus::Reader, KeyCode::Char('A')) => {
                if !self.attachments().is_empty() {
                    self.popup = Some(Popup::Attachments { selected: 0 });
                } else {
                    self.info("no attachments");
                }
            }
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('r')) => self.reply(Kind::Reply),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('R')) => self.reply(Kind::ReplyAll),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('f')) => self.reply(Kind::Forward),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('e')) => self.edit_draft(),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('u')) => self.toggle_keyword("$seen"),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('s')) => self.toggle_keyword("$flagged"),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('d') | KeyCode::Delete) => self.delete_email(),
            (MailFocus::List | MailFocus::Reader, KeyCode::Char('m')) => {
                let emails = self.target_emails();
                if !emails.is_empty() {
                    let selected = self.mail.boxes.selected().unwrap_or(0);
                    self.popup = Some(Popup::Move { emails, selected });
                }
            }
            _ => {}
        }
    }

    /// Replies to or forwards the open email – or the selected one, opened first.
    fn reply(&mut self, kind: Kind) {
        if self.mail.open.is_empty() || self.mail_focus != MailFocus::Reader {
            self.open_email();
        }
        self.write(kind);
    }
}
