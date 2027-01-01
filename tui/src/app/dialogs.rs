// SPDX-License-Identifier: AGPL-3.0-or-later
//! Dialogs: the line of input and the windows over the rest – what they hold, their keys, what follows from them.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use kernoid_tui::{
    block,
    compose::{Message, expand},
    forms::TaskText,
    jmap::{
        self,
        calendars::{self, Calendar, EventForm},
        contacts::{self, AddressBook},
        files::{self, FileNode, Level, NewLink, Principal, Version},
        mail,
        notifications::Notification,
        tasks::{Task, TaskList},
    },
};

use super::{
    App, Edit, Tab,
    disk::{free_path, write_new_bytes},
    files::Destination,
    sharing::{Linking, Sharing, link_expiry},
    tasks::TaskEdit,
    text::stamp_text,
};

/// What a line of input is for.
#[derive(Debug, Clone)]
pub enum Prompt {
    SearchMail,
    SearchContacts,
    SearchFiles,
    /// Save a blob to the path typed.
    Download {
        account: String,
        blob: String,
        name: String,
        kind: String,
    },
    /// Upload the local file typed into the current directory.
    Upload,
    /// Save a file of the vault on a space open, decrypted here, to the path typed.
    VaultSave {
        id: String,
        name: String,
    },
    NewFolder,
    Rename {
        id: String,
    },
    /// Find people or groups to share with.
    SharePrincipal(Sharing),
    /// Until when a new link works: a date, or nothing.
    LinkExpiry(Linking),
    /// The password of a new link, or nothing; `expires` from the step before.
    LinkPassword {
        linking: Linking,
        expires: Option<String>,
    },
    /// Write the event to the `.ics` file typed.
    ExportEvent {
        account: String,
        id: String,
        /// The encrypted calendar it is in.
        sealed: Option<Box<Calendar>>,
    },
    /// The name of a new encrypted calendar.
    NewCalendar,
    /// The name of a new encrypted address book.
    NewBook,
    /// Read the `.ics` file typed into the first calendar the user may write.
    ImportEvents,
    /// Write the contacts listed to the `.vcf` file typed.
    ExportCards,
    /// Read the `.vcf` file typed into the first address book the user may write.
    ImportCards,
    /// A task of one line for this list – below the one of the uid `parent`.
    AddTask {
        list: Box<TaskList>,
        parent: Option<String>,
    },
    NewTaskList {
        encrypted: bool,
    },
    RenameTaskList(Box<TaskList>),
    /// The recovery code that unlocks the account's key; `reopen` the emails open once it is unlocked.
    Unlock {
        reopen: bool,
    },
    /// Save a part decrypted here to the path typed.
    SavePart {
        name: String,
        data: Vec<u8>,
    },
}

#[derive(Clone)]
pub struct Input {
    pub prompt: Prompt,
    pub label: String,
    pub text: String,
    /// Shown as dots: a password.
    pub secret: bool,
}

impl std::fmt::Debug for Input {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Input")
            .field("prompt", &self.prompt)
            .field("label", &self.label)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub enum Destroy {
    Emails {
        ids: Vec<String>,
        /// The mailbox they are shown in: only from there they go, where they are in others too.
        mailbox: Option<String>,
    },
    Node {
        id: String,
        name: String,
    },
    /// An event – or, with `instance`, one instance of a series (`o`), the series being `y`.
    Event {
        account: String,
        id: String,
        title: String,
        instance: Option<String>,
        /// The encrypted calendar it is in.
        sealed: Option<Box<Calendar>>,
    },
    Card {
        account: String,
        id: String,
        name: String,
        /// The encrypted address book it is in.
        sealed: Option<Box<AddressBook>>,
    },
    /// A task – as a whole, with those below it – or, with `instance`, one of a series (`o`).
    Tasks {
        list: Box<TaskList>,
        ids: Vec<String>,
        title: String,
        instance: Option<String>,
    },
    /// A task list with so many tasks in it.
    TaskList {
        list: Box<TaskList>,
        tasks: usize,
    },
}

/// A window over the rest.
#[derive(Debug, Clone)]
pub enum Popup {
    Help,
    /// Choose the mailbox to move the open or selected emails to.
    Move {
        emails: Vec<String>,
        selected: usize,
    },
    /// Choose the list to move a task to.
    MoveTask {
        task: Box<Task>,
        lists: Vec<TaskList>,
        selected: usize,
    },
    /// The inbox of notices: Enter marks one read or unread, `a` archives it, `x` removes it.
    Notices {
        list: Vec<Notification>,
        selected: usize,
    },
    /// The attachments of the open email; Enter saves one.
    Attachments {
        selected: usize,
    },
    /// The versions of a file; Enter saves one, `r` makes it current.
    Versions {
        node: FileNode,
        list: Vec<Version>,
        selected: usize,
    },
    /// A message written in the editor: send, keep as draft, edit again or drop.
    Written {
        message: Message,
        error: Option<String>,
        /// Whether it goes out end-to-end encrypted, or why not (only where the server has the extension).
        encryption: Option<String>,
    },
    /// What is of an encrypted message – its text, its attachments – would leave, or be kept, unencrypted, and why.
    Unencrypted {
        message: Message,
        keep: bool,
        reason: String,
    },
    Confirm {
        what: Destroy,
        text: String,
    },
    /// An event or contact the server did not take, or that could not be read: edit again or drop.
    Unsaved {
        edit: Edit,
        error: String,
    },
    /// A series saved with another date or repetition: what single instances have of their own would be lost, where there
    /// is no such instance any more.
    Loses {
        saving: Saving,
        changes: usize,
        /// And how many tasks ticked off are to do again.
        ticks: usize,
    },
    /// With whom a directory is shared: add, change the level, remove, save.
    Share(Sharing),
    /// The links to a file or folder: make one (in a mode), remove one.
    Links(Linking),
    /// Where to copy or move a file or folder.
    Destination(Destination),
    /// People and groups found for sharing: choose one.
    Pick {
        sharing: Sharing,
        found: Vec<Principal>,
        selected: usize,
    },
    /// Text to read (details of an event, of a file).
    Info {
        title: String,
        text: String,
    },
}

/// A series as written, before it is saved: an event by its account and id in the calendar of that index, or a task in the
/// list it goes to.
#[derive(Debug, Clone)]
pub enum Saving {
    Event { form: Box<EventForm>, calendar: usize, id: (String, String) },
    Task { edit: Box<TaskEdit>, new: Box<TaskText>, list: Box<TaskList> },
}

/// The row chosen in a popup with a list.
pub(super) fn popup_selected(popup: &Popup) -> usize {
    match popup {
        Popup::Move { selected, .. }
        | Popup::MoveTask { selected, .. }
        | Popup::Notices { selected, .. }
        | Popup::Attachments { selected }
        | Popup::Versions { selected, .. }
        | Popup::Pick { selected, .. } => *selected,
        Popup::Share(sharing) => sharing.selected,
        Popup::Links(linking) => linking.selected,
        Popup::Destination(destination) => destination.selected,
        _ => 0,
    }
}

impl App {
    pub(super) fn prompt(&mut self, prompt: Prompt, label: &str, text: String) {
        self.input = Some(Input { prompt, label: label.to_owned(), text, secret: false });
    }

    pub(super) fn prompt_secret(&mut self, prompt: Prompt, label: &str) {
        self.input = Some(Input { prompt, label: label.to_owned(), text: String::new(), secret: true });
    }

    pub(super) fn input_key(&mut self, key: KeyEvent) {
        let Some(input) = self.input.as_mut() else { return };
        match key.code {
            KeyCode::Esc => {
                let input = self.input.take();
                // Esc on a search clears it.
                match input.map(|i| i.prompt) {
                    Some(Prompt::SearchMail) if !self.mail.search.is_empty() => {
                        self.mail.search.clear();
                        self.load_emails(true);
                    }
                    Some(Prompt::SearchContacts) if !self.contacts.search.is_empty() => {
                        self.contacts.search.clear();
                        self.load_cards();
                    }
                    Some(Prompt::SearchFiles) if !self.files.search.is_empty() => {
                        self.files.search.clear();
                        self.load_nodes();
                    }
                    _ => {}
                }
            }
            KeyCode::Backspace => {
                input.text.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => input.text.clear(),
            KeyCode::Char(c) => input.text.push(c),
            KeyCode::Enter => {
                if let Some(input) = self.input.take() {
                    self.submit(input);
                }
            }
            _ => {}
        }
    }

    fn submit(&mut self, input: Input) {
        let text = input.text.trim().to_owned();
        match input.prompt {
            Prompt::SearchMail => {
                self.mail.search = text;
                self.close_reader();
                self.load_emails(true);
            }
            Prompt::SearchContacts => {
                self.contacts.search = text;
                self.load_cards();
            }
            Prompt::SearchFiles => {
                self.files.search = text;
                self.files.list.select(None);
                self.load_nodes();
            }
            Prompt::Download { account, blob, name, kind } if !text.is_empty() => {
                let mut path = expand(&text);
                if path.is_dir() {
                    path = free_path(&path, &name);
                }
                self.download(account, blob, name, kind, path);
            }
            Prompt::Upload if !text.is_empty() && self.files.vault.is_some() => self.upload_into_vault(expand(&text)),
            Prompt::Upload if !text.is_empty() => self.upload(expand(&text)),
            Prompt::VaultSave { id, name } if !text.is_empty() => {
                let mut path = expand(&text);
                if path.is_dir() {
                    path = free_path(&path, &name);
                }
                let Some((vault, _)) = self.vault_here() else { return };
                let Some(vaults) = self.vaults() else { return };
                if let Some(data) = self.attempt(|_| block(vaults.read_file(&vault, &id))) {
                    match write_new_bytes(&path, &data) {
                        Ok(()) => self.info(format!("saved to {} (decrypted here)", path.display())),
                        Err(error) => self.fail(error),
                    }
                }
            }
            Prompt::NewFolder if !text.is_empty() && self.files.vault.is_some() => {
                let (Some((vault, directory)), Some(vaults)) = (self.vault_here(), self.vaults()) else { return };
                if self.attempt(|_| block(vaults.make_directory(&vault, directory.as_deref(), &text))).is_some() {
                    self.load_nodes();
                }
            }
            Prompt::Rename { id } if !text.is_empty() && self.files.vault.is_some() => {
                let (Some((vault, directory)), Some(vaults)) = (self.vault_here(), self.vaults()) else { return };
                if self.attempt(|_| block(vaults.rename(&vault, directory.as_deref(), &id, &text))).is_some() {
                    self.load_nodes();
                }
            }
            Prompt::ExportEvent { account, id, sealed } if !text.is_empty() => {
                self.export_event(&account, &id, sealed.as_deref(), expand(&text))
            }
            Prompt::ImportEvents if !text.is_empty() => self.import_events(expand(&text)),
            Prompt::ExportCards if !text.is_empty() => self.export_cards(expand(&text)),
            Prompt::ImportCards if !text.is_empty() => self.import_cards(expand(&text)),
            Prompt::NewFolder if !text.is_empty() => {
                let Some(store) = self.store().map(|s| s.id.clone()) else { return };
                let parent = self.files.path.last().map(|n| n.id.clone());
                if self
                    .attempt(|app| block(files::create_directory(&app.client, &store, parent.as_deref(), &text)))
                    .is_some()
                {
                    self.load_nodes();
                    if let Some(index) = self.files.nodes.iter().position(|n| n.name == text) {
                        self.files.list.select(Some(index));
                    }
                }
            }
            Prompt::LinkExpiry(linking) => match link_expiry(&text) {
                Ok(expires) => {
                    self.prompt_secret(Prompt::LinkPassword { linking, expires }, "Password for the link (empty: none)")
                }
                Err(error) => {
                    self.fail(&error);
                    self.popup = Some(Popup::Links(linking));
                }
            },
            Prompt::LinkPassword { mut linking, expires } => {
                // Not trimmed: a password is taken as typed.
                let password = Some(input.text.as_str()).filter(|password| !password.is_empty());
                let (account, node, mode) = (linking.account.clone(), linking.node.id.clone(), linking.mode);
                if let Some(url) = self.attempt(|app| {
                    block(files::create_link(
                        &app.client,
                        &account,
                        &node,
                        NewLink { mode, may_download: None, expires: expires.as_deref(), password },
                    ))
                }) {
                    linking.made = Some(url);
                    if let Some(list) = self.attempt(|app| block(files::links(&app.client, &account, &node))) {
                        linking.list = list;
                    }
                    self.info("link made – copy its address now; it is not shown again");
                }
                self.popup = Some(Popup::Links(linking));
            }
            Prompt::SharePrincipal(sharing) => {
                if text.is_empty() {
                    self.popup = Some(Popup::Share(sharing));
                } else {
                    self.find_people(sharing, &text);
                }
            }
            Prompt::AddTask { list, parent } if !text.is_empty() => self.add_task(&list, parent, &text),
            Prompt::NewCalendar if !text.is_empty() => self.add_calendar(&text),
            Prompt::NewBook if !text.is_empty() => self.add_book(&text),
            Prompt::NewTaskList { encrypted } if !text.is_empty() => self.add_task_list(&text, encrypted),
            Prompt::RenameTaskList(list) if !text.is_empty() && text != list.name => {
                self.rename_task_list(&list, &text)
            }
            // Not trimmed: the code is read as typed (separators and case do not matter).
            Prompt::Unlock { reopen } if !text.is_empty() => self.unlocked(&input.text, reopen),
            Prompt::SavePart { name, data } if !text.is_empty() => {
                let mut path = expand(&text);
                if path.is_dir() {
                    path = free_path(&path, &name);
                }
                match write_new_bytes(&path, &data) {
                    Ok(()) => self.info(format!("saved to {}", path.display())),
                    Err(error) => self.fail(error),
                }
            }
            Prompt::Rename { id } if !text.is_empty() => {
                let Some(store) = self.store().map(|s| s.id.clone()) else { return };
                if self.attempt(|app| block(files::rename(&app.client, &store, &id, &text))).is_some() {
                    self.load_nodes();
                }
            }
            _ => {}
        }
    }

    pub(super) fn popup_key(&mut self, key: KeyEvent) {
        let Some(popup) = self.popup.take() else { return };
        let up = matches!(key.code, KeyCode::Up | KeyCode::Char('k'));
        let down = matches!(key.code, KeyCode::Down | KeyCode::Char('j'));
        let delta = if up {
            -1
        } else if down {
            1
        } else {
            0
        };
        let moved =
            |selected: usize, len: usize| ((selected as isize + delta).max(0) as usize).min(len.saturating_sub(1));
        match popup {
            Popup::Help => {}
            // The keys of the calendar act on the event whose details are shown.
            Popup::Info { .. }
                if self.tab == Tab::Calendar && matches!(key.code, KeyCode::Char('a' | 'm' | 'x' | 'e' | 'D')) =>
            {
                self.calendar_key(key)
            }
            // So do those of the tasks.
            Popup::Info { .. }
                if self.tab == Tab::Tasks
                    && matches!(key.code, KeyCode::Char(' ' | 'x' | 'e' | 'E' | 's' | 'm' | 'D')) =>
            {
                self.tasks_key(key)
            }
            Popup::Info { .. } => {}
            Popup::MoveTask { task, lists, selected } => match key.code {
                KeyCode::Enter => {
                    if let Some(list) = lists.get(selected) {
                        self.move_task(&task, list);
                    }
                }
                KeyCode::Esc | KeyCode::Char('q') => {}
                _ => {
                    let selected = moved(selected, lists.len());
                    self.popup = Some(Popup::MoveTask { task, lists, selected });
                }
            },
            Popup::Notices { list, selected } => match key.code {
                KeyCode::Enter | KeyCode::Char('a' | 'x') | KeyCode::Delete => self.notices_key(key, &list, selected),
                KeyCode::Esc | KeyCode::Char('q' | '!') => {}
                _ => {
                    let selected = moved(selected, list.len());
                    self.popup = Some(Popup::Notices { list, selected });
                }
            },
            Popup::Move { emails, selected } => match key.code {
                KeyCode::Enter => {
                    self.popup = Some(Popup::Move { emails, selected });
                    self.move_email(selected);
                }
                KeyCode::Esc | KeyCode::Char('q') => {}
                _ => self.popup = Some(Popup::Move { emails, selected: moved(selected, self.mail.mailboxes.len()) }),
            },
            Popup::Attachments { selected } => {
                let attachments = self.attachments();
                match key.code {
                    KeyCode::Enter => {
                        let (Some(part), Some(account)) =
                            (attachments.get(selected), self.mail_account().map(str::to_owned))
                        else {
                            return;
                        };
                        let name = part.name.clone().unwrap_or_else(|| "attachment".into());
                        // A part decrypted here is saved from memory; it never went to the server as it is.
                        let email =
                            self.mail.open.iter().flat_map(|e| e.attachments.iter().map(move |_| e)).nth(selected);
                        if let Some(data) = email.and_then(|email| email.part(part)) {
                            match data {
                                Ok(data) => {
                                    let path = free_path(&self.downloads, &name);
                                    self.prompt(Prompt::SavePart { name, data }, "Save as", path.display().to_string());
                                }
                                Err(error) => self.fail(error),
                            }
                            return;
                        }
                        let Some(blob) = part.blob_id.clone() else { return };
                        let path = free_path(&self.downloads, &name);
                        let kind = part.kind.clone();
                        self.prompt(
                            Prompt::Download { account, blob, name, kind },
                            "Save as",
                            path.display().to_string(),
                        );
                    }
                    KeyCode::Esc | KeyCode::Char('q') => {}
                    _ => self.popup = Some(Popup::Attachments { selected: moved(selected, attachments.len()) }),
                }
            }
            Popup::Versions { node, list, selected } => match key.code {
                KeyCode::Enter | KeyCode::Char('d') => {
                    let (Some(version), Some(store)) = (list.get(selected), self.store().map(|s| s.id.clone())) else {
                        return;
                    };
                    let name = if version.is_current {
                        node.name.clone()
                    } else {
                        let stamp = version.modified.as_deref().map(stamp_text).unwrap_or_default();
                        match node.name.rsplit_once('.') {
                            Some((stem, extension)) => format!("{stem} ({stamp}).{extension}"),
                            None => format!("{} ({stamp})", node.name),
                        }
                    };
                    let kind = version
                        .media_type
                        .clone()
                        .or(node.media_type.clone())
                        .unwrap_or_else(|| "application/octet-stream".into());
                    let path = free_path(&self.downloads, &name);
                    let download = Prompt::Download { account: store, blob: version.blob_id.clone(), name, kind };
                    self.prompt(download, "Save as", path.display().to_string());
                }
                KeyCode::Char('r') => {
                    let (Some(version), Some(store)) =
                        (list.get(selected).cloned(), self.store().map(|s| s.id.clone()))
                    else {
                        return;
                    };
                    if version.is_current {
                        self.popup = Some(Popup::Versions { node, list, selected });
                        self.info("this is the current version");
                    } else if self
                        .attempt(|app| block(files::restore(&app.client, &store, &node.id, &version)))
                        .is_some()
                    {
                        self.info(format!("{} restored", node.name));
                        self.load_nodes();
                    }
                }
                KeyCode::Esc | KeyCode::Char('q') => {}
                _ => {
                    let selected = moved(selected, list.len());
                    self.popup = Some(Popup::Versions { node, list, selected });
                }
            },
            Popup::Written { message, error, encryption } => match key.code {
                KeyCode::Char('s') | KeyCode::Char('y') => self.send(message, false, false),
                KeyCode::Char('d') => self.send(message, true, false),
                KeyCode::Char('e') => self.edit = Some(Edit::Message(message)),
                KeyCode::Char('c') | KeyCode::Char('n') | KeyCode::Esc => self.info("dropped"),
                _ => self.popup = Some(Popup::Written { message, error, encryption }),
            },
            // Any key but this one leaves it unsent.
            Popup::Unencrypted { message, keep, reason: _ } => match key.code {
                KeyCode::Char('u') => self.send(message, keep, true),
                _ => self.popup = Some(self.written(message, None)),
            },
            Popup::Unsaved { edit, error } => match key.code {
                KeyCode::Char('e') | KeyCode::Enter => self.edit = Some(edit),
                KeyCode::Char('c') | KeyCode::Char('n') | KeyCode::Esc => self.info("dropped"),
                _ => self.popup = Some(Popup::Unsaved { edit, error }),
            },
            Popup::Loses { saving, changes, ticks } => match key.code {
                KeyCode::Char('s') => match saving {
                    Saving::Event { form, calendar, id } => self.store_event(*form, calendar, Some(id), None),
                    Saving::Task { edit, new, list } => self.store_task(edit, *new, &list),
                },
                KeyCode::Char('e') | KeyCode::Enter => {
                    self.edit = Some(match saving {
                        Saving::Event { form, calendar, id } => {
                            Edit::Event { form: *form, calendar, id: Some(id), instance: None }
                        }
                        Saving::Task { edit, new, .. } => Edit::Task(Box::new(TaskEdit { text: *new, ..*edit })),
                    })
                }
                KeyCode::Char('c') | KeyCode::Char('n') | KeyCode::Esc => self.info("dropped"),
                _ => self.popup = Some(Popup::Loses { saving, changes, ticks }),
            },
            Popup::Share(mut sharing) => match key.code {
                KeyCode::Char('a') | KeyCode::Char('+') => {
                    self.prompt(Prompt::SharePrincipal(sharing), "Share with (name or address)", String::new())
                }
                KeyCode::Enter | KeyCode::Char('l') | KeyCode::Char(' ') => {
                    if let Some((_, level)) = sharing.entries.get_mut(sharing.selected) {
                        *level = level.next();
                    }
                    self.popup = Some(Popup::Share(sharing));
                }
                KeyCode::Char('x') | KeyCode::Char('-') | KeyCode::Delete => {
                    if sharing.selected < sharing.entries.len() {
                        sharing.entries.remove(sharing.selected);
                        sharing.selected = sharing.selected.min(sharing.entries.len().saturating_sub(1));
                    }
                    self.popup = Some(Popup::Share(sharing));
                }
                KeyCode::Char('s') => self.save_sharing(sharing),
                KeyCode::Esc | KeyCode::Char('q') => self.info("not changed"),
                _ => {
                    sharing.selected = moved(sharing.selected, sharing.entries.len());
                    self.popup = Some(Popup::Share(sharing));
                }
            },
            Popup::Links(mut linking) => match key.code {
                KeyCode::Char('m') => {
                    linking.mode = linking.mode.next(linking.node.is_directory());
                    self.popup = Some(Popup::Links(linking));
                }
                KeyCode::Char('n') | KeyCode::Char('a') | KeyCode::Char('+') => {
                    linking.made = None;
                    self.prompt(
                        Prompt::LinkExpiry(linking),
                        "Valid until (YYYY-MM-DD, empty: no expiry)",
                        String::new(),
                    )
                }
                KeyCode::Char('x') | KeyCode::Char('-') | KeyCode::Delete => {
                    if let Some(link) = linking.list.get(linking.selected).cloned() {
                        let account = linking.account.clone();
                        if self.attempt(|app| block(files::remove_link(&app.client, &account, &link.id))).is_some() {
                            linking.list.remove(linking.selected);
                            linking.selected = linking.selected.min(linking.list.len().saturating_sub(1));
                            self.info("link removed – its address no longer works");
                        }
                    }
                    self.popup = Some(Popup::Links(linking));
                }
                KeyCode::Esc | KeyCode::Char('q') => {}
                _ => {
                    linking.selected = moved(linking.selected, linking.list.len());
                    self.popup = Some(Popup::Links(linking));
                }
            },
            Popup::Destination(mut destination) => match key.code {
                KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                    if let Some(folder) = destination.folders.get(destination.selected).cloned() {
                        destination.path.push(folder);
                        destination.selected = 0;
                        self.load_folders(&mut destination);
                    }
                    self.popup = Some(Popup::Destination(destination));
                }
                KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                    if let Some(left) = destination.path.pop() {
                        self.load_folders(&mut destination);
                        destination.selected = destination.folders.iter().position(|f| f.id == left.id).unwrap_or(0);
                    }
                    self.popup = Some(Popup::Destination(destination));
                }
                KeyCode::Tab => {
                    destination.store = (destination.store + 1) % self.files.stores.len().max(1);
                    destination.path.clear();
                    destination.selected = 0;
                    self.load_folders(&mut destination);
                    self.popup = Some(Popup::Destination(destination));
                }
                KeyCode::Char('m') => self.put_there(destination, true),
                KeyCode::Char('c') => self.put_there(destination, false),
                KeyCode::Esc | KeyCode::Char('q') => {}
                _ => {
                    destination.selected = moved(destination.selected, destination.folders.len());
                    self.popup = Some(Popup::Destination(destination));
                }
            },
            Popup::Pick { mut sharing, found, selected } => match key.code {
                KeyCode::Enter => {
                    if let Some(principal) = found.get(selected) {
                        sharing.entries.push((principal.clone(), Level::Read));
                        sharing.selected = sharing.entries.len() - 1;
                    }
                    self.popup = Some(Popup::Share(sharing));
                }
                KeyCode::Esc | KeyCode::Char('q') => self.popup = Some(Popup::Share(sharing)),
                _ => {
                    let selected = moved(selected, found.len());
                    self.popup = Some(Popup::Pick { sharing, found, selected });
                }
            },
            Popup::Confirm { what, text } => match key.code {
                KeyCode::Char('o') if matches!(what, Destroy::Event { instance: Some(_), .. }) => {
                    let Destroy::Event { account, id, title, instance: Some(recurrence_id), sealed } = what else {
                        return;
                    };
                    let removed = self.attempt(|app| {
                        if let Some(calendar) = &sealed {
                            let (client, e2e) = (&app.client, &mut app.e2e);
                            return block(calendars::sealed::destroy_instance(
                                client,
                                e2e,
                                calendar,
                                &id,
                                &recurrence_id,
                            ));
                        }
                        let series = block(calendars::event(&app.client, &account, &id))?
                            .ok_or_else(|| jmap::Error::Protocol("the series is gone".into()))?;
                        block(calendars::destroy_instance(&app.client, &series, &recurrence_id))
                    });
                    if removed.is_some() {
                        self.info(format!("{title}: this event of the series deleted"));
                        self.load_events();
                    }
                }
                KeyCode::Char('o') if matches!(what, Destroy::Tasks { instance: Some(_), .. }) => {
                    let Destroy::Tasks { list, title, instance: Some(id), .. } = what else { return };
                    self.delete_tasks(&list, &[id], format!("{title}: this task of the series deleted"));
                }
                KeyCode::Char('y') | KeyCode::Char('j') => match what {
                    Destroy::Tasks { list, ids, title, .. } => {
                        self.delete_tasks(&list, &ids, format!("{title} deleted"))
                    }
                    Destroy::TaskList { list, tasks } => self.delete_task_list(&list, tasks),
                    Destroy::Emails { ids, mailbox } => {
                        let Some(account) = self.mail_account().map(str::to_owned) else { return };
                        let removed = self.attempt(|app| match &mailbox {
                            Some(mailbox) => block(mail::remove_from(&app.client, &account, &ids, mailbox)),
                            None => block(mail::destroy_all(&app.client, &account, &ids)),
                        });
                        if removed.is_some() {
                            self.info("deleted");
                            self.after_email_left(&ids);
                        }
                    }
                    Destroy::Event { account, id, title, sealed, .. } => {
                        let removed = self.attempt(|app| match &sealed {
                            Some(calendar) => block(calendars::sealed::destroy(&app.client, calendar, &id)),
                            None => block(calendars::destroy(&app.client, &account, &id)),
                        });
                        if removed.is_some() {
                            self.info(format!("{title} deleted"));
                            self.load_events();
                        }
                    }
                    Destroy::Card { account, id, name, sealed } => {
                        let removed = self.attempt(|app| match &sealed {
                            Some(book) => block(contacts::sealed::destroy(&app.client, book, &id)),
                            None => block(contacts::destroy(&app.client, &account, &id)),
                        });
                        if removed.is_some() {
                            self.info(format!("{name} deleted"));
                            self.load_cards();
                        }
                    }
                    Destroy::Node { id, name } => {
                        let Some(store) = self.store().map(|s| s.id.clone()) else { return };
                        if self.attempt(|app| block(files::destroy(&app.client, &store, &id))).is_some() {
                            self.info(format!("{name} deleted"));
                            self.load_nodes();
                        }
                    }
                },
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => {}
                _ => self.popup = Some(Popup::Confirm { what, text }),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secrets() {
        let input =
            Input { prompt: Prompt::Upload, label: "Password".into(), text: "secret-text".into(), secret: true };
        assert!(!format!("{input:?}").contains("secret-text"));
    }
}
