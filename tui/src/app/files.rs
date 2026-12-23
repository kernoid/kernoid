// SPDX-License-Identifier: AGPL-3.0-or-later
//! Files: stores, folders, versions, copying and moving – state and keys. Vaults on spaces, sharing and transfers have
//! files of their own.

use ratatui::{
    crossterm::event::{KeyCode, KeyEvent},
    widgets::ListState,
};

use kernoid_tui::{
    block,
    jmap::files::{self, FileNode, Found, Store},
};

use super::{
    App,
    dialogs::{Destroy, Popup, Prompt},
    disk::free_path,
    select, step,
    text::{size_text, time_text},
};

/// Where a file or folder is copied or moved to: a store and a folder in it, chosen like in the files.
#[derive(Debug, Clone)]
pub struct Destination {
    pub node: FileNode,
    /// The store it is in.
    pub from: String,
    /// The store chosen, by its index in the stores.
    pub store: usize,
    /// The folders from the top of that store down to the one shown.
    pub path: Vec<FileNode>,
    pub folders: Vec<FileNode>,
    pub selected: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesFocus {
    Stores,
    Nodes,
}

#[derive(Debug, Default)]
pub struct FilesState {
    pub stores: Vec<Store>,
    pub store_list: ListState,
    /// The directories from the top of the store down to the one shown.
    pub path: Vec<FileNode>,
    pub nodes: Vec<FileNode>,
    pub list: ListState,
    pub loaded: bool,
    /// What the store is searched for; while set, `nodes` are the hits and `found` where they are.
    pub search: String,
    pub found: Vec<Found>,
    /// A vault on a space open (KPR 0006, 10): its directory, in `path` too; what `nodes` lists then is its entries.
    pub vault: Option<FileNode>,
    /// In that vault, reading only: what would change it is refused here already.
    pub vault_reader: bool,
}

/// The name a store is shown with.
pub fn store_title(store: &Store) -> String {
    if store.kind == files::StoreKind::Own { "My files".to_owned() } else { store.name.clone() }
}

impl App {
    pub fn store(&self) -> Option<&Store> {
        self.files.store_list.selected().and_then(|i| self.files.stores.get(i))
    }

    pub fn selected_node(&self) -> Option<&FileNode> {
        self.files.list.selected().and_then(|i| self.files.nodes.get(i))
    }

    pub(super) fn load_files(&mut self) {
        self.files.stores = files::stores(&self.client);
        self.files.loaded = true;
        select(&mut self.files.store_list, self.files.stores.len(), 0);
        if self.files.stores.is_empty() {
            self.info("this account has no files");
        }
        self.files.path.clear();
        self.files.vault = None;
        self.load_nodes();
    }

    pub(super) fn load_nodes(&mut self) {
        if let Some((vault, directory)) = self.vault_here() {
            let Some(vaults) = self.vaults() else { return };
            let selected = self.selected_node().map(|n| n.id.clone());
            if let Some(entries) = self.attempt(|_| block(vaults.list(&vault, directory.as_deref()))) {
                self.files.nodes = entries
                    .into_iter()
                    .filter(|e| !e.trashed)
                    .map(|e| FileNode {
                        kind: if e.directory { "Directory" } else { "File" }.into(),
                        id: e.id,
                        parent_id: directory.clone().or_else(|| Some(vault.id.clone())),
                        name: e.name,
                        size: (!e.directory).then_some(e.size),
                        media_type: e.media_type,
                        modified: e.modified,
                        vault: Some(vault.id.clone()),
                        space: vault.space.clone(),
                        ..FileNode::default()
                    })
                    .collect();
                let index = selected.and_then(|id| self.files.nodes.iter().position(|n| n.id == id)).unwrap_or(0);
                select(&mut self.files.list, self.files.nodes.len(), index);
            }
            return;
        }
        let Some(store) = self.store().map(|s| s.id.clone()) else {
            self.files.nodes.clear();
            return;
        };
        let selected = self.selected_node().map(|n| n.id.clone());
        if !self.files.search.is_empty() {
            let text = self.files.search.clone();
            if let Some(found) = self.attempt(|app| block(files::search(&app.client, &store, &text))) {
                self.files.nodes = found.iter().map(|hit| hit.node.clone()).collect();
                self.files.found = found;
                let index = selected.and_then(|id| self.files.nodes.iter().position(|n| n.id == id)).unwrap_or(0);
                select(&mut self.files.list, self.files.nodes.len(), index);
            }
            return;
        }
        self.files.found.clear();
        let parent = self.files.path.last().map(|n| n.id.clone());
        if let Some(mut nodes) = self.attempt(|app| block(files::children(&app.client, &store, parent.as_deref()))) {
            // A vault on a space is named in its space: known once this computer has it.
            if nodes.iter().any(|n| n.space.is_some() && n.vault.as_deref() == Some(n.id.as_str()))
                && let Some(vaults) = self.vaults()
            {
                for node in nodes.iter_mut().filter(|n| n.space.is_some()) {
                    node.name = match block(vaults.name(node)) {
                        Ok(Some(name)) => name,
                        _ => "(vault)".into(),
                    };
                }
            }
            self.files.nodes = nodes;
            let index = selected.and_then(|id| self.files.nodes.iter().position(|n| n.id == id)).unwrap_or(0);
            select(&mut self.files.list, self.files.nodes.len(), index);
        }
    }

    fn enter_node(&mut self) {
        let Some(node) = self.selected_node().cloned() else { return };
        // A hit of a search: open where it is, the search done.
        if !self.files.search.is_empty() {
            let index = self.files.list.selected().unwrap_or(0);
            let Some(hit) = self.files.found.get(index).cloned() else { return };
            self.files.search.clear();
            self.files.path = hit.path;
            if node.is_directory() {
                self.files.path.push(node);
                self.files.list.select(None);
                self.load_nodes();
            } else {
                self.load_nodes();
                if let Some(index) = self.files.nodes.iter().position(|n| n.id == node.id) {
                    self.files.list.select(Some(index));
                }
            }
            return;
        }
        if node.space.is_some() && self.files.vault.is_none() {
            self.open_vault(node);
        } else if node.is_directory() {
            self.files.path.push(node);
            self.files.list.select(None);
            self.load_nodes();
            select(&mut self.files.list, self.files.nodes.len(), 0);
        } else if self.files.vault.is_some() {
            self.save_from_vault(&node);
        } else {
            self.show_versions();
        }
    }

    fn leave_directory(&mut self) {
        if !self.files.search.is_empty() {
            self.files.search.clear();
            self.load_nodes();
            return;
        }
        if let Some(left) = self.files.path.pop() {
            if self.files.vault.as_ref().is_some_and(|vault| vault.id == left.id) {
                self.files.vault = None;
            }
            self.load_nodes();
            if let Some(index) = self.files.nodes.iter().position(|n| n.id == left.id) {
                self.files.list.select(Some(index));
            }
        }
    }

    fn show_versions(&mut self) {
        let (Some(store), Some(node)) = (self.store().map(|s| s.id.clone()), self.selected_node().cloned()) else {
            return;
        };
        if node.is_directory() {
            return;
        }
        if let Some(list) = self.attempt(|app| block(files::versions(&app.client, &store, &node.id))) {
            self.popup = Some(Popup::Versions { node, list, selected: 0 });
        }
    }

    fn node_info(&mut self) {
        let Some(node) = self.selected_node().cloned() else { return };
        let mut text = format!("Name: {}\n", node.name);
        if let Some(size) = node.size {
            text.push_str(&format!("Size: {}\n", size_text(size)));
        }
        if let Some(kind) = &node.media_type {
            text.push_str(&format!("Type: {kind}\n"));
        }
        if let Some(modified) = &node.modified {
            text.push_str(&format!("Modified: {}\n", time_text(modified)));
        }
        // Rights are a directory's (draft-ietf-jmap-filenode, 3); a file has those of the directory it is in.
        let rights = node.my_rights.or_else(|| self.files.path.last().and_then(|parent| parent.my_rights));
        let mut may = Vec::new();
        let rights = rights.unwrap_or_default();
        for (on, name) in [
            (rights.may_read, "read"),
            (rights.may_add_children, "add"),
            (rights.may_rename, "rename"),
            (rights.may_delete, "delete"),
            (rights.may_modify_content, "change"),
            (rights.may_share, "share"),
        ] {
            if on {
                may.push(name);
            }
        }
        if !may.is_empty() {
            text.push_str(&format!("You may: {}\n", may.join(", ")));
        }
        if let Some(shared) = node.share_with.as_ref().filter(|s| !s.is_empty()) {
            let ids: Vec<&str> = shared.keys().map(String::as_str).collect();
            let people = block(files::principals(&self.client, &ids)).unwrap_or_default();
            text.push_str("Shared with:\n");
            for (id, rights) in shared {
                let who = people
                    .iter()
                    .find(|p| &p.id == id)
                    .map(|p| match &p.email {
                        Some(email) => format!("{} <{email}>", p.name),
                        None => p.name.clone(),
                    })
                    .unwrap_or_else(|| id.clone());
                let level = if rights.may_share {
                    "full"
                } else if rights.may_modify_content || rights.may_add_children {
                    "edit"
                } else {
                    "read"
                };
                text.push_str(&format!("  {who}: {level}\n"));
            }
        }
        self.popup = Some(Popup::Info { title: node.name, text });
    }

    fn delete_node(&mut self) {
        let (Some(store), Some(node)) = (self.store().map(|s| s.id.clone()), self.selected_node().cloned()) else {
            return;
        };
        let in_trash = self.files.path.iter().any(|n| n.role.as_deref() == Some("trash"));
        if !in_trash && node.role.is_none() {
            let Some(trashed) = self.attempt(|app| block(files::to_trash(&app.client, &store, &node.id))) else {
                return;
            };
            match trashed {
                files::Trashed::Moved { .. } | files::Trashed::OutOfSight => {
                    self.info(format!("{} moved to the trash", node.name));
                    self.load_nodes();
                    return;
                }
                files::Trashed::NotAllowed => return self.fail(format!("you may not delete {} here", node.name)),
                // For good, then – only when asked.
                files::Trashed::NoTrash => {}
            }
        }
        self.popup = Some(Popup::Confirm {
            text: format!("Delete {} and all it holds for good? (y/n)", node.name),
            what: Destroy::Node { id: node.id, name: node.name },
        });
    }

    /// Opens where to copy or move the selected file or folder: at first the folder shown.
    fn choose_destination(&mut self) {
        let (Some(store), Some(node)) = (self.store().cloned(), self.selected_node().cloned()) else { return };
        if node.role.is_some() {
            self.fail("the trash stays where it is");
            return;
        }
        let index = self.files.store_list.selected().unwrap_or(0);
        let path = if self.files.search.is_empty() {
            self.files.path.clone()
        } else {
            self.files
                .found
                .get(self.files.list.selected().unwrap_or(0))
                .map(|hit| hit.path.clone())
                .unwrap_or_default()
        };
        let mut destination =
            Destination { node, from: store.id, store: index, path, folders: Vec::new(), selected: 0 };
        self.load_folders(&mut destination);
        self.popup = Some(Popup::Destination(destination));
    }

    /// The folders a node may go into, in the folder the destination shows – not the node itself, not the trash.
    pub(super) fn load_folders(&mut self, destination: &mut Destination) {
        let Some(store) = self.files.stores.get(destination.store).map(|s| s.id.clone()) else { return };
        let parent = destination.path.last().map(|n| n.id.clone());
        if let Some(nodes) = self.attempt(|app| block(files::children(&app.client, &store, parent.as_deref()))) {
            destination.folders = nodes
                .into_iter()
                .filter(|n| n.is_directory() && n.role.is_none() && n.id != destination.node.id)
                .collect();
            destination.selected = destination.selected.min(destination.folders.len().saturating_sub(1));
        }
    }

    /// Copies or moves the node into the folder the destination shows.
    pub(super) fn put_there(&mut self, destination: Destination, move_it: bool) {
        let Some(to) = self.files.stores.get(destination.store).map(|s| s.id.clone()) else { return };
        let parent = destination.path.last().map(|n| n.id.clone());
        let node = &destination.node;
        let same = to == destination.from;
        if same && !move_it {
            self.fail("within a store a file or folder is moved (m), not copied");
            self.popup = Some(Popup::Destination(destination));
            return;
        }
        if same && destination.path.iter().any(|folder| folder.id == node.id) {
            self.fail("a folder cannot go into itself");
            self.popup = Some(Popup::Destination(destination));
            return;
        }
        let done = self.attempt(|app| {
            if same {
                block(files::move_to(&app.client, &to, &node.id, parent.as_deref()))
            } else {
                block(files::copy_to(&app.client, &destination.from, &to, &node.id, parent.as_deref(), move_it))
            }
        });
        match done {
            Some(()) => {
                let place = destination.path.last().map_or_else(
                    || self.files.stores.get(destination.store).map(store_title).unwrap_or_default(),
                    |folder| folder.name.clone(),
                );
                let verb = if move_it { "moved" } else { "copied" };
                self.info(format!("{} {verb} to {place}", node.name));
                self.load_nodes();
            }
            None => self.popup = Some(Popup::Destination(destination)),
        }
    }

    pub(super) fn files_key(&mut self, key: KeyEvent) {
        let up = matches!(key.code, KeyCode::Up | KeyCode::Char('k'));
        let down = matches!(key.code, KeyCode::Down | KeyCode::Char('j'));
        match (self.files_focus, key.code) {
            (FilesFocus::Stores, _) if up || down => {
                step(&mut self.files.store_list, self.files.stores.len(), if up { -1 } else { 1 });
                self.files.path.clear();
                self.files.vault = None;
                self.files.list.select(None);
                self.load_nodes();
            }
            (FilesFocus::Stores, KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')) => {
                self.files_focus = FilesFocus::Nodes
            }
            (FilesFocus::Nodes, _) if up || down => {
                step(&mut self.files.list, self.files.nodes.len(), if up { -1 } else { 1 })
            }
            (FilesFocus::Nodes, KeyCode::PageDown) => step(&mut self.files.list, self.files.nodes.len(), 20),
            (FilesFocus::Nodes, KeyCode::PageUp) => step(&mut self.files.list, self.files.nodes.len(), -20),
            (FilesFocus::Nodes, KeyCode::Enter | KeyCode::Right | KeyCode::Char('l')) => self.enter_node(),
            (FilesFocus::Nodes, KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h')) => {
                if self.files.path.is_empty() && self.files.search.is_empty() {
                    self.files_focus = FilesFocus::Stores;
                } else {
                    self.leave_directory();
                }
            }
            (FilesFocus::Nodes, KeyCode::Char('d')) if self.files.vault.is_some() => {
                if let Some(node) = self.selected_node().cloned().filter(|n| !n.is_directory()) {
                    self.save_from_vault(&node);
                }
            }
            (FilesFocus::Nodes, KeyCode::Char('v' | 'S' | 'L' | 'm')) if self.files.vault.is_some() => {
                self.fail("not in a vault on a space – share the vault itself from where it lies");
            }
            (_, KeyCode::Char('u' | 'n' | 'R' | 'D') | KeyCode::Delete)
                if self.files.vault_reader && self.files.vault.is_some() =>
            {
                self.fail("you may only read this vault");
            }
            (FilesFocus::Nodes, KeyCode::Char('D') | KeyCode::Delete) if self.files.vault.is_some() => {
                self.trash_in_vault();
            }
            (FilesFocus::Nodes, KeyCode::Char('d')) => {
                let (Some(store), Some(node)) = (self.store().map(|s| s.id.clone()), self.selected_node().cloned())
                else {
                    return;
                };
                let Some(blob) = node.blob_id.clone().filter(|_| !node.is_directory()) else {
                    self.fail("only files can be downloaded");
                    return;
                };
                let path = free_path(&self.downloads, &node.name);
                let kind = node.media_type.clone().unwrap_or_else(|| "application/octet-stream".into());
                let download = Prompt::Download { account: store, blob, name: node.name.clone(), kind };
                self.prompt(download, "Save as", path.display().to_string());
            }
            (FilesFocus::Nodes, KeyCode::Char('v')) => self.show_versions(),
            (FilesFocus::Nodes, KeyCode::Char('i')) => self.node_info(),
            (FilesFocus::Nodes, KeyCode::Char('S')) => self.share_node(),
            (FilesFocus::Nodes, KeyCode::Char('L')) => self.link_node(),
            (FilesFocus::Nodes, KeyCode::Char('m')) => self.choose_destination(),
            (_, KeyCode::Char('/')) => {
                self.prompt(Prompt::SearchFiles, "Search names and contents", self.files.search.clone())
            }
            (_, KeyCode::Char('u')) => self.prompt(Prompt::Upload, "Upload file", String::new()),
            (_, KeyCode::Char('n')) => self.prompt(Prompt::NewFolder, "New folder", String::new()),
            (FilesFocus::Nodes, KeyCode::Char('R')) => {
                if let Some(node) = self.selected_node().cloned() {
                    self.prompt(Prompt::Rename { id: node.id }, "Rename to", node.name);
                }
            }
            (FilesFocus::Nodes, KeyCode::Char('D') | KeyCode::Delete) => self.delete_node(),
            _ => {}
        }
    }
}
