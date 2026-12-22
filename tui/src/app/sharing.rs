// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sharing a folder with people and groups, and links to files and folders.

use jiff::{Timestamp, civil};

use kernoid_tui::{
    block,
    jmap::files::{self, FileLink, FileNode, Level, LinkMode, Principal},
};

use super::{App, dialogs::Popup, text::instant};

/// With whom a directory is being shared, before it is saved.
#[derive(Debug, Clone)]
pub struct Sharing {
    pub node: FileNode,
    pub entries: Vec<(Principal, Level)>,
    pub selected: usize,
}

/// The links to a file or folder, and the mode of the next one.
#[derive(Debug, Clone)]
pub struct Linking {
    pub account: String,
    pub node: FileNode,
    pub list: Vec<FileLink>,
    pub selected: usize,
    pub mode: LinkMode,
    /// The address of the link just made – shown this once.
    pub made: Option<String>,
}

/// A date typed for a link's expiry: the end of that day here, as a UTCDate; nothing for none.
pub(super) fn link_expiry(text: &str) -> Result<Option<String>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    let day = civil::Date::strptime("%Y-%m-%d", text).map_err(|_| format!("not a date: {text} (YYYY-MM-DD)"))?;
    let end = instant(day.at(23, 59, 59, 0)).ok_or_else(|| format!("not a time here: {text}"))?;
    if end <= Timestamp::now() {
        return Err("the day has passed".into());
    }
    Ok(Some(format!("{end:.0}")))
}

impl App {
    /// Opens with whom the selected directory is shared.
    pub(super) fn share_node(&mut self) {
        let (Some(store), Some(node)) = (self.store().cloned(), self.selected_node().cloned()) else { return };
        if !node.is_directory() || node.role.is_some() {
            self.fail("folders are shared, not files – share the folder it is in");
            return;
        }
        let may = store.kind == files::StoreKind::Own || node.my_rights.is_some_and(|r| r.may_share);
        if !may {
            self.fail("you may not share this folder");
            return;
        }
        let shared = node.share_with.clone().unwrap_or_default();
        let ids: Vec<&str> = shared.keys().map(String::as_str).collect();
        let Some(people) = self.attempt(|app| block(files::principals(&app.client, &ids))) else { return };
        let entries = shared
            .iter()
            .map(|(id, rights)| {
                let principal = people.iter().find(|p| &p.id == id).cloned().unwrap_or(Principal {
                    id: id.clone(),
                    kind: String::new(),
                    name: id.clone(),
                    ..Principal::default()
                });
                (principal, Level::of(rights))
            })
            .collect();
        self.popup = Some(Popup::Share(Sharing { node, entries, selected: 0 }));
    }

    /// Opens the links to the selected file or folder.
    pub(super) fn link_node(&mut self) {
        let (Some(store), Some(node)) = (self.store().cloned(), self.selected_node().cloned()) else { return };
        if !files::links_available(&self.client) {
            self.fail("this server makes no links");
            return;
        }
        if node.role.is_some() {
            self.fail("the trash has no links");
            return;
        }
        let may = store.kind == files::StoreKind::Own || node.my_rights.is_some_and(|r| r.may_share);
        if !may {
            self.fail("you may not share this");
            return;
        }
        let Some(list) = self.attempt(|app| block(files::links(&app.client, &store.id, &node.id))) else { return };
        self.popup = Some(Popup::Links(Linking {
            account: store.id,
            node,
            list,
            selected: 0,
            mode: LinkMode::View,
            made: None,
        }));
    }

    pub(super) fn find_people(&mut self, mut sharing: Sharing, text: &str) {
        let Some(found) = self.attempt(|app| block(files::find_principals(&app.client, text))) else {
            self.popup = Some(Popup::Share(sharing));
            return;
        };
        let own = self.client.session.username.to_lowercase();
        let found: Vec<Principal> = found
            .into_iter()
            .filter(|p| p.email.as_deref().is_none_or(|e| e.to_lowercase() != own))
            .filter(|p| !sharing.entries.iter().any(|(known, _)| known.id == p.id))
            .collect();
        match found.len() {
            0 => {
                self.fail(format!("nobody found for “{text}”"));
                self.popup = Some(Popup::Share(sharing));
            }
            1 => {
                sharing.entries.push((found[0].clone(), Level::Read));
                sharing.selected = sharing.entries.len() - 1;
                self.popup = Some(Popup::Share(sharing));
            }
            _ => self.popup = Some(Popup::Pick { sharing, found, selected: 0 }),
        }
    }

    pub(super) fn save_sharing(&mut self, sharing: Sharing) {
        let Some(store) = self.store().map(|s| s.id.clone()) else { return };
        let with: Vec<(String, Level)> = sharing.entries.iter().map(|(p, level)| (p.id.clone(), *level)).collect();
        match block(files::share(&self.client, &store, &sharing.node.id, &with)) {
            Ok(()) => {
                self.info(if with.is_empty() {
                    format!("{} is shared with nobody", sharing.node.name)
                } else {
                    format!("{} is shared with {}", sharing.node.name, with.len())
                });
                self.load_nodes();
            }
            Err(error) => {
                self.fail(error);
                self.popup = Some(Popup::Share(sharing));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_expires_at_the_end_of_the_day_typed() {
        assert_eq!(link_expiry(""), Ok(None));
        let expires = link_expiry("2099-12-31").unwrap().unwrap();
        assert!(expires.starts_with("2099-12-31T") || expires.starts_with("2100-01-01T"), "{expires}");
        assert!(expires.ends_with('Z'));
        assert!(link_expiry("2001-01-01").is_err());
        assert!(link_expiry("tomorrow").is_err());
    }
}
