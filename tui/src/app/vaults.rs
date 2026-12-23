// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vaults on spaces: their store on this computer, and what the files do inside one.

use std::path::PathBuf;

use jiff::Timestamp;

use kernoid_tui::{
    block, config,
    jmap::{
        e2e::Vaults,
        files::{self, FileNode},
    },
    vault_store::{self, SystemKeys},
};

use super::{App, dialogs::Prompt, disk::free_path, select};

impl App {
    /// The store of vaults on spaces of this account on this computer – in `$XDG_STATE_HOME/kernoid` (or
    /// `~/.local/state/kernoid`), one file per account and server, sealed under a key of the system's key store –,
    /// opened at the first use.
    pub(super) fn vaults(&mut self) -> Option<Vaults> {
        if let Some(vaults) = &self.vaults {
            return Some(vaults.clone());
        }
        let directory = config::state_directory()?;
        if let Err(error) = std::fs::create_dir_all(&directory) {
            self.fail(format!("{}: {error}", directory.display()));
            return None;
        }
        let username = &self.client.session.username;
        match vault_store::open(&directory, self.client.origin(), username, &SystemKeys) {
            Ok((vaults, note)) => {
                if let Some(note) = note {
                    self.fail(note);
                }
                self.vaults = Some(vaults.clone());
                Some(vaults)
            }
            Err(error) => {
                self.fail(format!("the vaults on this computer: {error}"));
                None
            }
        }
    }

    /// The vault on a space open, and the directory of it shown – `None`: its top.
    pub(super) fn vault_here(&self) -> Option<(FileNode, Option<String>)> {
        let vault = self.files.vault.clone()?;
        let directory = self.files.path.last().map(|n| n.id.clone()).filter(|id| *id != vault.id);
        Some((vault, directory))
    }

    /// Opens a vault on a space: this computer comes in with the account's code (the key unlocked) the first time.
    pub(super) fn open_vault(&mut self, node: FileNode) {
        let Some(store) = self.store().map(|s| s.id.clone()) else { return };
        let Some(vaults) = self.vaults() else { return };
        let entered = {
            let (client, e2e) = (&self.client, &mut self.e2e);
            block(vaults.enter(client, e2e, &store, &node))
        };
        if matches!(entered, Ok(true)) {
            // Shares changed elsewhere reach the members – where this computer may add members.
            let (client, e2e) = (&self.client, &mut self.e2e);
            let _ = block(vaults.reconcile(client, e2e, &store, &node));
        }
        match entered {
            Ok(true) => {
                let mut node = node;
                if let Ok(Some(name)) = block(vaults.name(&node)) {
                    node.name = name;
                }
                self.files.vault_reader =
                    matches!(block(vaults.level(&node)), Ok(kernoid_tui::jmap::e2e::Level::Read) | Err(_));
                self.files.vault = Some(node.clone());
                self.files.path.push(node);
                self.files.list.select(None);
                self.load_nodes();
                select(&mut self.files.list, self.files.nodes.len(), 0);
            }
            Ok(false) => self.info("no member has given you this vault yet"),
            Err(_) if self.e2e.has_key() && !self.e2e.is_unlocked() => {
                self.info("unlock your key (K) to open the vault the first time");
            }
            Err(error) => self.fail(error),
        }
    }

    /// Asks where a file of the vault goes, decrypted here.
    pub(super) fn save_from_vault(&mut self, node: &FileNode) {
        let path = free_path(&self.downloads, &node.name);
        self.prompt(
            Prompt::VaultSave { id: node.id.clone(), name: node.name.clone() },
            "Save as",
            path.display().to_string(),
        );
    }

    /// Moves what is selected in the vault into the vault's trash, from where an app brings it back.
    pub(super) fn trash_in_vault(&mut self) {
        let (Some((vault, directory)), Some(node), Some(vaults)) =
            (self.vault_here(), self.selected_node().cloned(), self.vaults())
        else {
            return;
        };
        if self.attempt(|_| block(vaults.set_trashed(&vault, directory.as_deref(), &node.id, true))).is_some() {
            self.info(format!("{} moved to the vault's trash", node.name));
            self.load_nodes();
        }
    }

    /// Puts a file of this computer into the vault's directory shown – a file of the same name gets a new version.
    pub(super) fn upload_into_vault(&mut self, path: PathBuf) {
        let (Some((vault, directory)), Some(vaults)) = (self.vault_here(), self.vaults()) else { return };
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(error) => {
                self.fail(format!("{}: {error}", path.display()));
                return;
            }
        };
        let existing = self.files.nodes.iter().find(|n| n.name == name && !n.is_directory()).map(|n| n.id.clone());
        let kind = files::media_type(&name);
        let modified = std::fs::metadata(&path)
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| Timestamp::try_from(time).ok())
            .map(|time| format!("{time:.0}"));
        if self
            .attempt(|_| {
                let (parent, modified) = (directory.as_deref(), modified.as_deref());
                block(vaults.put_file(&vault, parent, &name, data, Some(kind), modified, existing.as_deref()))
            })
            .is_some()
        {
            self.info(format!("uploaded {name} into the vault"));
            self.load_nodes();
        }
    }
}
