// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the app shows and how keys change it. Calls to the server run while the screen waits – they are short –;
//! downloads and uploads run in the background on the SDK's runtime and report how far they got; push tells what to load again.
//!
//! This file holds what all share – the app, what arrives from the background, what the editor gives back, which keys
//! go where –; each area has its state and keys in a file of its own.

mod calendar;
mod contacts;
mod dialogs;
mod disk;
mod files;
mod mail;
mod mouse;
mod notices;
mod sharing;
mod tasks;
#[cfg(test)]
mod tests;
mod text;
mod transfers;
mod vaults;

use std::{path::PathBuf, sync::mpsc::Sender};

use ratatui::{
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    widgets::ListState,
};

use kernoid_tui::{
    block,
    compose::{self, Message},
    forms,
    jmap::{
        self, Client, MAIL, TASKS,
        calendars::EventForm,
        contacts::CardForm,
        e2e::{E2e, Shut, Vaults},
        mail::Vacation,
        push::{Push, TaskAlert},
    },
};

use self::{
    calendar::{CalendarState, calendar_name},
    contacts::{ContactsState, book_name},
    dialogs::Input,
    files::FilesState,
    mail::MailState,
    tasks::{TaskEdit, TasksState},
    transfers::Transfer,
};
pub use self::{
    dialogs::{Popup, Saving},
    files::{FilesFocus, store_title},
    mail::MailFocus,
    mouse::{Pane, PopupRegion, Regions},
    notices::notice_title,
    tasks::TasksFocus,
    text::{exact_time_text, local, size_text, time_text, utc_date},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Mail,
    Files,
    Calendar,
    Contacts,
    /// Only where the server has them.
    Tasks,
}

impl Tab {
    pub fn title(self) -> &'static str {
        match self {
            Tab::Mail => "Mail",
            Tab::Files => "Files",
            Tab::Calendar => "Calendar",
            Tab::Contacts => "Contacts",
            Tab::Tasks => "Tasks",
        }
    }
}

/// What arrives from the background.
#[derive(Debug)]
pub enum Background {
    Push(Push),
    /// A reminder of a task.
    Alert(TaskAlert),
    Progress {
        id: u64,
        done: u64,
        total: Option<u64>,
    },
    Finished {
        id: u64,
        result: Result<String, String>,
    },
}

/// What is open in the user's editor.
#[derive(Debug, Clone)]
pub enum Edit {
    Message(Message),
    /// An event in the calendar of that index; `id` (account, event) when it exists already; `instance` the recurrence
    /// id of the one instance of the series changed alone.
    Event {
        form: EventForm,
        calendar: usize,
        id: Option<(String, String)>,
        instance: Option<String>,
    },
    /// A contact in the address book of that index; `id` (account, card) when it exists already.
    Card {
        form: CardForm,
        book: usize,
        id: Option<(String, String)>,
    },
    Task(Box<TaskEdit>),
    /// The vacation response.
    Vacation(Vacation),
}

pub struct App {
    pub client: Client,
    pub tab: Tab,
    pub status: String,
    pub error: bool,
    pub online: bool,
    pub input: Option<Input>,
    pub popup: Option<Popup>,
    pub mail: MailState,
    pub mail_focus: MailFocus,
    pub files: FilesState,
    pub files_focus: FilesFocus,
    pub calendar: CalendarState,
    pub contacts: ContactsState,
    pub tasks: TasksState,
    pub tasks_focus: TasksFocus,
    pub unread_notices: u64,
    pub transfers: Vec<Transfer>,
    pub downloads: PathBuf,
    pub quit: bool,
    /// What to open in the editor; the main loop does it, as it owns the terminal.
    pub edit: Option<Edit>,
    /// Width of the reading pane, for HTML turned into text.
    pub reader_width: usize,
    /// Where the last frame drew what a click can reach.
    pub regions: Regions,
    /// End-to-end encryption: the account's keys, those unlocked in this run, the keys of others looked up.
    pub e2e: E2e,
    /// Whether `e2e` was read: once, or what is unlocked would be locked again.
    keys_loaded: bool,
    /// The recovery code from the environment, until it unlocked the key.
    recovery: Option<String>,
    /// Vaults on spaces on this computer, their store opened at the first use.
    vaults: Option<Vaults>,
    background: Sender<Background>,
    next_transfer: u64,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App").field("tab", &self.tab).finish_non_exhaustive()
    }
}

fn select(state: &mut ListState, len: usize, index: usize) {
    state.select(if len == 0 { None } else { Some(index.min(len - 1)) });
}

/// Why several encrypted collections could not be read, one more being shut: locked says more, as it is what one can
/// change.
fn also_shut(shut: Option<Shut>, why: Shut) -> Option<Shut> {
    shut.filter(|shut| *shut == Shut::Locked).or(Some(why))
}

/// Moves a selection by `delta`, staying in the list.
fn step(state: &mut ListState, len: usize, delta: isize) {
    let current = state.selected().unwrap_or(0) as isize;
    select(state, len, (current + delta).max(0) as usize);
}

impl App {
    pub fn new(client: Client, downloads: PathBuf, background: Sender<Background>, recovery: Option<String>) -> Self {
        let mut app = Self {
            client,
            tab: Tab::Mail,
            status: String::new(),
            error: false,
            online: false,
            input: None,
            popup: None,
            mail: MailState { threads: true, ..MailState::default() },
            mail_focus: MailFocus::List,
            files: FilesState::default(),
            files_focus: FilesFocus::Nodes,
            calendar: CalendarState::default(),
            contacts: ContactsState::default(),
            tasks: TasksState::default(),
            tasks_focus: TasksFocus::default(),
            unread_notices: 0,
            transfers: Vec::new(),
            downloads,
            quit: false,
            edit: None,
            reader_width: 80,
            regions: Regions::default(),
            e2e: E2e::default(),
            keys_loaded: false,
            recovery,
            vaults: None,
            background,
            next_transfer: 0,
        };
        if !app.has(MAIL) && app.has(jmap::FILENODE) {
            app.tab = Tab::Files;
        }
        app.load_tab();
        app.count_notices(true);
        app
    }

    /// Whether an account of the session has this.
    fn has(&self, capability: &str) -> bool {
        self.client.session.accounts.values().any(|a| a.account_capabilities.contains_key(capability))
    }

    /// The areas there are, in order: tasks only where the server has them.
    pub fn tabs(&self) -> Vec<Tab> {
        let mut tabs = vec![Tab::Mail, Tab::Files, Tab::Calendar, Tab::Contacts];
        if self.has(TASKS) {
            tabs.push(Tab::Tasks);
        }
        tabs
    }

    fn info(&mut self, text: impl Into<String>) {
        self.status = text.into();
        self.error = false;
    }

    fn fail(&mut self, error: impl std::fmt::Display) {
        self.status = error.to_string();
        self.error = true;
    }

    /// Runs `f`; its error goes to the status line.
    fn attempt<T>(&mut self, f: impl FnOnce(&mut Self) -> jmap::Result<T>) -> Option<T> {
        match f(self) {
            Ok(value) => Some(value),
            Err(error) => {
                self.fail(error);
                None
            }
        }
    }

    /// Loads what the current tab shows, the first time.
    pub fn load_tab(&mut self) {
        self.status.clear();
        match self.tab {
            Tab::Mail if !self.mail.loaded => self.load_mail(),
            Tab::Files if !self.files.loaded => self.load_files(),
            Tab::Calendar if !self.calendar.loaded => self.load_calendar(),
            Tab::Contacts if !self.contacts.loaded => self.load_contacts(),
            Tab::Tasks if !self.tasks.loaded => self.load_tasks(),
            _ => {}
        }
    }

    /// Loads the current tab again.
    pub fn reload(&mut self) {
        match self.tab {
            Tab::Mail => {
                self.load_mailboxes();
                self.load_emails(false);
            }
            Tab::Files => {
                // Stores shared since the login appear in a new session.
                let store = self.store().map(|s| s.id.clone());
                if self.attempt(|app| block(app.client.refresh_session())).is_some() {
                    self.files.stores = jmap::files::stores(&self.client);
                    match store.and_then(|id| self.files.stores.iter().position(|s| s.id == id)) {
                        Some(index) => self.files.store_list.select(Some(index)),
                        None => {
                            select(&mut self.files.store_list, self.files.stores.len(), 0);
                            self.files.path.clear();
                        }
                    }
                }
                self.load_nodes();
            }
            Tab::Calendar => self.load_events(),
            Tab::Contacts => self.load_cards(),
            Tab::Tasks => self.load_tasks(),
        }
    }

    /// The text the editor opens with.
    pub fn edit_text(&self, edit: &Edit) -> String {
        match edit {
            Edit::Message(message) => compose::render(message),
            Edit::Event { form, calendar, .. } => {
                let names: Vec<String> = self.writable_calendars().iter().map(|c| calendar_name(c)).collect();
                let name = self.calendar.calendars.get(*calendar).map(calendar_name).unwrap_or_default();
                forms::render_event(form, &name, &names)
            }
            Edit::Card { form, book, .. } => {
                let names: Vec<String> = self.writable_books().iter().map(|b| book_name(b)).collect();
                let name = self.contacts.books.get(*book).map(book_name).unwrap_or_default();
                forms::render_card(form, &name, &names)
            }
            Edit::Task(edit) => self.task_edit_text(edit),
            Edit::Vacation(vacation) => forms::render_vacation(vacation),
        }
    }

    /// The editor closed with `text`, written from `edit`.
    pub fn edited(&mut self, edit: Edit, text: Result<String, String>) {
        match edit {
            Edit::Message(message) => {
                let popup = match text.and_then(|text| compose::parse(&text, &message)) {
                    Ok(message) => self.written(message, None),
                    Err(error) => self.written(message, Some(error)),
                };
                self.popup = Some(popup);
            }
            Edit::Event { form, calendar, id, instance } => {
                let parsed = text.and_then(|text| forms::parse_event(&text, &form));
                match parsed.and_then(|(new, name)| {
                    let index = self.calendar_named(&name, calendar, id.is_some())?;
                    Ok((new, index))
                }) {
                    Ok((new, index)) => self.save_event(new, index, id, instance),
                    Err(error) => {
                        self.popup = Some(Popup::Unsaved { edit: Edit::Event { form, calendar, id, instance }, error })
                    }
                }
            }
            Edit::Card { form, book, id } => {
                let parsed = text.and_then(|text| forms::parse_card(&text));
                match parsed.and_then(|(new, name)| Ok((new, self.book_named(&name, book, id.is_some())?))) {
                    Ok((new, index)) => self.save_card(new, index, id),
                    Err(error) => self.popup = Some(Popup::Unsaved { edit: Edit::Card { form, book, id }, error }),
                }
            }
            Edit::Task(edit) => self.task_edited(edit, text),
            Edit::Vacation(vacation) => match text.and_then(|text| forms::parse_vacation(&text)) {
                Ok(new) => match block(jmap::mail::set_vacation(&self.client, &new)) {
                    Ok(()) => {
                        self.info(if new.on { "the vacation response is on" } else { "the vacation response is off" })
                    }
                    Err(error) => {
                        self.popup = Some(Popup::Unsaved { edit: Edit::Vacation(new), error: error.to_string() })
                    }
                },
                Err(error) => self.popup = Some(Popup::Unsaved { edit: Edit::Vacation(vacation), error }),
            },
        }
    }

    fn report_import(&mut self, made: usize, refused: &[String], into: &str) {
        match refused.first() {
            None => self.info(format!("{made} imported into {into}")),
            Some(first) => self.fail(format!("{made} imported into {into}, {} not: {first}", refused.len())),
        }
    }

    pub fn background(&mut self, event: Background) {
        match event {
            Background::Alert(alert) => self.remind(&alert),
            Background::Push(Push::Connected) => self.online = true,
            Background::Push(Push::Lost(_)) => self.online = false,
            Background::Push(Push::Changed(types)) => {
                let has = |name: &str| types.contains(name);
                if self.mail.loaded && (has("Email") || has("Mailbox")) {
                    if self.tab == Tab::Mail {
                        self.load_mailboxes();
                        self.load_emails(false);
                    } else {
                        self.mail.loaded = false;
                    }
                }
                if self.files.loaded && has("FileNode") {
                    if self.tab == Tab::Files {
                        self.load_nodes();
                    } else {
                        self.files.loaded = false;
                    }
                }
                if self.calendar.loaded && (has("CalendarEvent") || has("Calendar")) {
                    if self.tab == Tab::Calendar { self.load_events() } else { self.calendar.loaded = false }
                }
                if self.contacts.loaded && (has("ContactCard") || has("AddressBook")) {
                    if self.tab == Tab::Contacts { self.load_cards() } else { self.contacts.loaded = false }
                }
                if self.tasks.loaded && (has("Task") || has("TaskList")) {
                    match self.tab {
                        Tab::Tasks if has("TaskList") => self.load_tasks(),
                        Tab::Tasks => self.read_tasks(),
                        _ => self.tasks.loaded = false,
                    }
                }
                if has("Notification") {
                    self.count_notices(false);
                }
            }
            Background::Progress { id, done, total } => {
                if let Some(transfer) = self.transfers.iter_mut().find(|t| t.id == id) {
                    transfer.done = done;
                    transfer.total = total;
                }
            }
            Background::Finished { id, result } => {
                let Some(index) = self.transfers.iter().position(|t| t.id == id) else { return };
                let transfer = self.transfers.remove(index);
                match result {
                    Ok(text) => self.info(text),
                    Err(error) => self.fail(format!("{}: {error}", transfer.label)),
                }
                if transfer.reload_files && self.tab == Tab::Files {
                    self.load_nodes();
                }
            }
        }
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return;
        }
        if self.input.is_some() {
            self.input_key(key);
            return;
        }
        if self.popup.is_some() {
            self.popup_key(key);
            return;
        }
        match key.code {
            KeyCode::Char('q') => {
                self.quit = true;
                return;
            }
            KeyCode::Char('?') => {
                self.popup = Some(Popup::Help);
                return;
            }
            KeyCode::Char('!') => {
                self.show_notices(0);
                return;
            }
            KeyCode::Char(c @ '1'..='5') => {
                if let Some(tab) = self.tabs().get((c as u8 - b'1') as usize) {
                    self.tab = *tab;
                    self.load_tab();
                }
                return;
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let tabs = self.tabs();
                let index = tabs.iter().position(|t| *t == self.tab).unwrap_or(0);
                let next = if key.code == KeyCode::Tab { index + 1 } else { index + tabs.len() - 1 };
                self.tab = tabs[next % tabs.len()];
                self.load_tab();
                return;
            }
            KeyCode::F(5) | KeyCode::Char('g') => {
                self.reload();
                self.info("loaded again");
                return;
            }
            _ => {}
        }
        match self.tab {
            Tab::Mail => self.mail_key(key),
            Tab::Files => self.files_key(key),
            Tab::Calendar => self.calendar_key(key),
            Tab::Contacts => self.contacts_key(key),
            Tab::Tasks => self.tasks_key(key),
        }
    }
}
