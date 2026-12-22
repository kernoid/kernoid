// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vaults on spaces: their store on this computer, and what the files do inside one.

use std::path::PathBuf;

use jiff::Timestamp;

use kernoid_tui::{
    block,
    jmap::{
        e2e::Vaults,
        files::{self, FileNode},
    },
};

use super::{App, dialogs::Prompt, disk::free_path, select};

/// The key the vaults on spaces of `account` are sealed with on this computer: 32 random bytes, made the first time
/// and kept in the system's key store (Keychain, Credential Manager, Secret Service) – never in a file.
fn vaults_key(account: &str) -> Result<[u8; 32], String> {
    const SERVICE: &str = "kernoid-tui vaults";
    match kernoid_tui::jmap::keystore::get(SERVICE, account)? {
        Some(kept) => {
            let bytes: Vec<u8> = (0..kept.len())
                .step_by(2)
                .filter_map(|i| {
                    kept.get(i..i + 2).and_then(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
                })
                .collect();
            bytes.try_into().map_err(|_| "a key that is not one in the key store".to_owned())
        }
        None => {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).map_err(|e| e.to_string())?;
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            kernoid_tui::jmap::keystore::set(SERVICE, account, hex.as_bytes())?;
            Ok(key)
        }
    }
}

impl App {
    /// The store of vaults on spaces of this account on this computer – in `$XDG_STATE_HOME/kernoid` (or
    /// `~/.local/state/kernoid`), one file per account, sealed under a key of the system's key store –, opened at the
    /// first use.
    pub(super) fn vaults(&mut self) -> Option<Vaults> {
        if let Some(vaults) = &self.vaults {
            return Some(vaults.clone());
        }
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))?;
        let directory = base.join("kernoid");
        if let Err(error) = std::fs::create_dir_all(&directory) {
            self.fail(format!("{}: {error}", directory.display()));
            return None;
        }
        let name: String =
            self.client.session.username.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
        let key = match vaults_key(&self.client.session.username) {
            Ok(key) => key,
            Err(error) => {
                self.fail(format!("no key store for the vaults on this computer: {error}"));
                return None;
            }
        };
        let path = directory.join(format!("vaults-{name}.sealed"));
        let vaults = match Vaults::open_sealed(&path, key, "terminal") {
            Ok(vaults) => vaults,
            // Sealed under a key the key store no longer has: nothing in it is lost – the vaults come again from
            // their relay, with the account's code.
            Err(_) if path.exists() => {
                let _ = std::fs::remove_file(&path);
                self.attempt(|_| Vaults::open_sealed(&path, key, "terminal"))?
            }
            Err(error) => {
                self.fail(error);
                return None;
            }
        };
        self.vaults = Some(vaults.clone());
        Some(vaults)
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
