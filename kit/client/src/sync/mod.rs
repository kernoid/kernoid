// SPDX-License-Identifier: MIT
//! A folder kept in step with a file store of kernoid (KPR 0005) – the logic every one of kernoid's apps
//! shares, whatever shows the files (a folder, the system's file manager through a native shell).
//!
//! One round ([`Folder::sync`]): the store's changes since the state last read (`FileNode/changes`; the whole store
//! when there is no state or it is too old), the folder scanned (size and modification time tell a change), both
//! compared with what they were when they last agreed ([`plan`]), and the actions carried out. A change on both sides
//! keeps both: the server's version takes the name, the local one becomes a copy beside it. The local state is a
//! SQLite database outside the folder ([`state`]).
//!
//! Moves are carried over as moves ([`plan`]). A download that breaks off goes on where it stopped (an HTTP range); a
//! large upload goes in pieces of 8 MiB joined on the server (`Blob/upload`, RFC 9404), and one that breaks off goes on
//! with the pieces not sent yet. Vaults (KPR 0006, 6) are kept in step through [`Vaults`]
//! ([`Folder::sync_all`]): names and contents are decrypted here and encrypted before they go; one this device cannot
//! open is left as it is on both sides, with what is in it. Names a file system cannot hold – on
//! Windows its reserved names and characters, and where case does not tell names apart a second name that differs
//! only in case – are left out ([`Names`]).
//!
//! What is not in the folder was deleted here – as long as it is the folder: one that is gone, another one or empty
//! ends the round before anything is done ([`Error::Refused`], [`home`]) until the person says what it means
//! ([`Folder::confirm`]). A folder that cannot be read whole ends it too.
//!
//! The scan is as old as the round: what changed since is neither replaced nor deleted but left for the next round,
//! nothing is written through a link, and of a deleted directory only what the scan saw goes. What is deleted here goes
//! into the store's trash; where that is not at hand – in files shared by others – it stays in the store and is
//! reported ([`Report::failed`]). A file that is on both sides without being known is fetched and compared: a copy is
//! kept only of what differs.
//!
//! OPEN: content hashes to tell a change that keeps size and time; vault contents in pieces (a file there is encrypted
//! in memory, as in the web app); file ids on Windows (moves there are a deletion and a creation).

#[cfg(all(feature = "peer", unix))]
mod control;
#[cfg(feature = "peer")]
pub mod device;
mod disk;
pub mod home;
#[cfg(feature = "peer")]
pub mod keys;
pub mod plan;
#[cfg(feature = "peer")]
pub mod room;
#[cfg(feature = "peer")]
pub mod space;
pub mod state;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{Duration, Instant, UNIX_EPOCH},
};

use crate::{
    Client, FILENODE,
    e2e::{E2e, HeldBack, Vaults},
    files::{self, FileNode, Trashed},
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

pub use home::{Confirm, Refusal, Why};
use plan::{Action, Base, Local, RelPath, Remote};
use state::{Node, Pieces, State};

use crate::uploads;

/// Changes asked for at once.
const MAX_CHANGES: u64 = 500;
/// The suffix of a download not finished yet; such files are not part of the folder.
const PARTIAL: &str = ".kernoid-part";
/// Files larger than this go up in pieces of this size, each of which can be sent again alone.
pub const PIECE: u64 = 8 << 20;
/// Pieces older than this are sent again: the server keeps uploads for a day.
const PIECES_KEPT: i64 = 20 * 3600;
/// How often a round writes down what is in step already, should it be interrupted.
const SAVE_EVERY: Duration = Duration::from_secs(5);

/// Which names the folder's file system can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Names {
    /// Windows' rules: no `<>:"|?*` or control characters, no name ending in a dot or space, none of its reserved
    /// names (`CON`, `NUL`, `COM1` …, with any extension).
    pub windows: bool,
    /// Names that differ only in case are the same name (Windows, macOS by default): of two such, the second is left
    /// out.
    pub ignore_case: bool,
}

impl Names {
    /// The rules of the system this runs on, as its file systems are by default.
    pub fn of_this_system() -> Names {
        Names { windows: cfg!(windows), ignore_case: cfg!(any(windows, target_os = "macos", target_os = "ios")) }
    }

    /// Whether a name of the store can be a name in the folder.
    pub fn usable(&self, name: &str) -> bool {
        if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
            return false;
        }
        if name.contains(['/', '\\', '\0']) || name.ends_with(PARTIAL) || name.eq_ignore_ascii_case(home::MARK) {
            return false;
        }
        if self.windows {
            if name.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c)) || name.ends_with(['.', ' ']) {
                return false;
            }
            let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
            let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                    && stem.len() == 4
                    && stem.as_bytes()[3].is_ascii_digit()
                    && stem.as_bytes()[3] != b'0');
            if reserved {
                return false;
            }
        }
        true
    }
}

impl Default for Names {
    fn default() -> Names {
        Names::of_this_system()
    }
}

#[derive(Debug)]
pub enum Error {
    /// Talking to kernoid.
    Client(crate::Error),
    /// The local state.
    State(String),
    /// The folder.
    Io(std::io::Error),
    /// The folder is gone, another one or empty: nothing was done ([`Folder::confirm`]).
    Refused(Refusal),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(error) => write!(f, "{error}"),
            Self::State(error) => write!(f, "the local state: {error}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Refused(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Client(error)
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// What a round did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub downloaded: usize,
    pub uploaded: usize,
    pub deleted_here: usize,
    pub deleted_there: usize,
    pub directories: usize,
    /// Moved here because they were moved on the server, or the other way round.
    pub moved: usize,
    /// Local files kept as copies beside the server's version.
    pub conflicts: Vec<RelPath>,
    /// Actions that failed, with why; the next round tries them again.
    pub failed: Vec<(RelPath, String)>,
    /// Nodes of the store left out: names a folder cannot hold.
    pub skipped: Vec<String>,
    /// Vaults left as they are, their key not at hand (their ids).
    pub locked: Vec<String>,
    /// Files whose content has not arrived on this device yet: on a space without a server ([`space`]).
    pub waiting: Vec<RelPath>,
    /// What stays here as it was, as its vault holds back what it was agreed on by: dated too far ahead
    /// ([`kernoid_spaces::streams::StreamLog`]). For others it seems to be missing or changed back.
    pub held_back: Vec<RelPath>,
}

/// A folder kept in step with one store (an account's own files, a drive, or files shared with the user).
#[derive(Debug)]
pub struct Folder {
    root: PathBuf,
    store: String,
    state: State,
    /// Given by the app; else the system's.
    names: Option<Names>,
    confirmed: Option<Confirm>,
}

/// What one round knows and did besides what is in step.
#[derive(Default)]
struct Round {
    /// The folder as scanned, moved along with what the round moves here.
    local: BTreeMap<RelPath, Local>,
    /// Files here the store has another of, under the same path: kept as copies if they differ from it.
    rivals: BTreeSet<RelPath>,
    /// The copies made.
    copies: Vec<RelPath>,
    /// Paths found to be called on disk as they should ([`disk::spelled`]).
    spelled: BTreeSet<RelPath>,
    /// The store's trash, once asked for.
    trash: Option<Option<String>>,
    /// Paths changed on the server by this round: their node is read again at the end.
    touched: Vec<RelPath>,
}

impl Folder {
    /// The folder at `root` for the store `store` (a JMAP account id), with its state in `state` (made if missing). The
    /// folder is made only for a new state.
    pub fn open(root: impl Into<PathBuf>, store: &str, state: &Path) -> Result<Folder> {
        let root = root.into();
        // Without a state nothing counts as deleted, so that a place made here takes nothing away.
        if let Some(beside) = state.parent().filter(|beside| !beside.as_os_str().is_empty()) {
            std::fs::create_dir_all(beside)?;
        }
        let state = State::open(state)?;
        match state.meta("store")? {
            Some(known) if known != store => {
                return Err(Error::State(format!("this state belongs to the store {known}, not {store}")));
            }
            Some(_) => {}
            None => state.set_meta("store", store)?,
        }
        home::set_up(&root, &state)?;
        Ok(Folder { root, store: store.to_owned(), state, names: None, confirmed: None })
    }

    /// The person's answer to [`Error::Refused`], for the next round alone.
    pub fn confirm(&mut self, answer: Confirm) {
        self.confirmed = Some(answer);
    }

    /// Other rules for names than the system's (a file system of another kind).
    pub fn set_names(&mut self, names: Names) {
        self.names = Some(names);
    }

    /// The rules for names in this round: the app's or the system's – and whether capitals tell names apart as it is
    /// found on this disk. Taken for apart where they are not, one file would be written over another.
    fn names(&self) -> Names {
        let found = disk::ignores_case(&self.root);
        match self.names {
            Some(names) => Names { ignore_case: names.ignore_case || found == Some(true), ..names },
            None => {
                let names = Names::of_this_system();
                Names { ignore_case: found.unwrap_or(names.ignore_case), ..names }
            }
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// One round: reads what changed on both sides and brings them into step. Vaults are left as they are.
    pub async fn sync(&mut self, client: &Client) -> Result<Report> {
        self.sync_all(client, None, None).await
    }

    /// One round with vaults too (KPR 0006, 6): those this device has – or comes into with the account's
    /// key – are kept in step through `vaults`; the others are left as they are.
    pub async fn sync_all(
        &mut self,
        client: &Client,
        mut e2e: Option<&mut E2e>,
        vaults: Option<&Vaults>,
    ) -> Result<Report> {
        // Told without a server, too.
        if self.confirmed.is_none() {
            self.look()?;
        }
        let mut report = Report::default();
        let names = self.names();
        // Of names that are one here, the one in step already stays.
        let known: BTreeSet<String> = self.state.base()?.into_values().map(|entry| entry.remote.id).collect();
        let mut nodes = self.read_store(client).await?;
        // Vaults: their names from the space, what is in them below them; locked where not at hand.
        let mut spaces: BTreeMap<String, String> = BTreeMap::new();
        for node in nodes.values_mut().filter(|node| node.space.is_some()) {
            let opened = match vaults {
                Some(vaults) => open_space(client, e2e.as_deref_mut(), &self.store, vaults, node).await,
                None => None,
            };
            match opened {
                Some(name) => {
                    node.name = name;
                    node.locked = false;
                    spaces.insert(node.id.clone(), node.space.clone().unwrap_or_default());
                }
                None => node.locked = true,
            }
        }
        let mut remote = tree_knowing(&nodes, names, &known, &mut report.skipped);
        if let Some(vaults) = vaults {
            let roots: Vec<(RelPath, Node)> = remote
                .iter()
                .filter(|(_, (node, _))| spaces.contains_key(&node.id))
                .map(|(path, (node, _))| (path.clone(), node.clone()))
                .collect();
            for (path, root) in roots {
                space_tree(vaults, &root, (None, &path), names, &known, &mut remote, &mut report.skipped).await?;
                let file = FileNode { id: root.id.clone(), space: root.space.clone(), ..FileNode::default() };
                let held = vaults.held_back(&file).await?;
                if !(held.entries.is_empty() && held.versions.is_empty()) {
                    let base = self.state.base()?;
                    let kept = keep_held(vaults, &root, &held, &base, names, &mut remote, &mut report.skipped).await?;
                    report.held_back.extend(kept);
                }
            }
        }
        let (mut local, mut base) = self.look()?;
        // Vaults whose key is not at hand stay as they are on both sides: what was known of them is kept, nothing
        // in them is compared.
        let frozen = frozen(&nodes, &base, &mut report.locked);
        let kept: BTreeMap<RelPath, Base> = base.extract_if(.., |path, _| inside(path, &frozen)).collect();
        local.retain(|path, _| !inside(path, &frozen));
        let fold = |path: &str| names.fold(path);
        let actions = plan::plan_folded(&base, &paths(&remote), &local, Some(&fold));
        let mut round = Round { local, ..Round::default() };
        let mut saved = Instant::now();
        let mut downloading = Vec::new();
        for action in actions {
            let path = action_path(&action).to_owned();
            if let Action::Download { path, .. } = &action {
                downloading.push(path.clone());
            }
            // What lies in a vault goes to its space; so does renaming the vault's directory (its name is
            // there). Everything else about that directory is the store's.
            let in_space = match &action {
                Action::MoveRemote { id, .. } if spaces.contains_key(id) => Some(id.clone()),
                Action::MakeRemoteDirectory(_)
                | Action::Upload { .. }
                | Action::Download { .. }
                | Action::DeleteRemote { .. }
                | Action::MoveRemote { .. } => vault_of(plan::parent(action_path(&action)), &remote, &base),
                // What happens here only is the same as elsewhere.
                _ => None,
            }
            .and_then(|vault| spaces.get(&vault).map(|space| (vault, space.clone())));
            let result = match (in_space, vaults) {
                (Some((vault, space)), Some(vaults)) => {
                    self.run_in_space(client, vaults, &vault, &space, &action, &remote, &mut base, &mut round).await
                }
                _ => self.run(client, &action, names, &remote, &mut base, &mut round).await,
            };
            match result {
                // Told by the copies made.
                Ok(()) if matches!(action, Action::KeepLocalCopy(_)) => {}
                Ok(()) => count(&mut report, &action),
                Err(error) => report.failed.push((path, error.to_string())),
            }
            if saved.elapsed() > SAVE_EVERY {
                self.save(&base, &kept)?;
                saved = Instant::now();
            }
        }
        report.conflicts = std::mem::take(&mut round.copies);
        // Partial downloads nothing wants any more.
        for path in self.state.downloads()? {
            if !downloading.contains(&path) {
                let _ = std::fs::remove_file(disk::partial_of(&self.local(&path)));
                self.state.set_download(&path, None)?;
            }
        }
        self.save(&base, &kept)?;
        // Read the store again: what this round made there gets the server's word. Where others changed it in the
        // meantime, what this round wrote stays the base, so the next round sees their change.
        if !round.touched.is_empty() {
            nodes = self.read_store(client).await?;
            let known = base.values().map(|entry| entry.remote.id.clone()).collect();
            let after = tree_knowing(&nodes, names, &known, &mut Vec::new());
            for path in round.touched {
                if let (Some((_, now)), Some(entry)) = (after.get(&path), base.get_mut(&path))
                    && as_written(now, &entry.remote)
                {
                    entry.remote = now.clone();
                }
            }
            self.save(&base, &kept)?;
        }
        Ok(report)
    }

    /// Writes down what is in step: what this round knows, and what it left alone.
    fn save(&mut self, base: &BTreeMap<RelPath, Base>, kept: &BTreeMap<RelPath, Base>) -> Result<()> {
        if kept.is_empty() {
            return self.state.set_base(base);
        }
        let mut whole = base.clone();
        whole.extend(kept.iter().map(|(path, entry)| (path.clone(), entry.clone())));
        self.state.set_base(&whole)
    }

    /// The folder as it is and what was agreed on – or [`Error::Refused`].
    fn look(&mut self) -> Result<(BTreeMap<RelPath, Local>, BTreeMap<RelPath, Base>)> {
        home::look(&self.root, &mut self.state, self.confirmed.take())
    }

    /// The store's tree, brought up to date with its changes – or read whole.
    async fn read_store(&mut self, client: &Client) -> Result<BTreeMap<String, Node>> {
        let mut nodes = self.state.remote()?;
        let mut since = self.state.meta("state")?.filter(|state| !state.is_empty());
        let state = loop {
            let Some(state) = since.clone() else {
                let snapshot = files::snapshot(client, &self.store).await?;
                nodes = snapshot.nodes.iter().map(|node| (node.id.clone(), node_of(node))).collect();
                break snapshot.state;
            };
            match files::changes(client, &self.store, &state, MAX_CHANGES).await {
                Ok(changes) => {
                    for id in &changes.destroyed {
                        nodes.remove(id);
                    }
                    for node in &changes.changed {
                        nodes.insert(node.id.clone(), node_of(node));
                    }
                    if !changes.has_more_changes {
                        break changes.new_state;
                    }
                    self.state.set_remote(&nodes, &changes.new_state)?;
                    since = Some(changes.new_state);
                }
                Err(crate::Error::Method { kind, .. }) if kind == "cannotCalculateChanges" => since = None,
                Err(error) => return Err(error.into()),
            }
        };
        self.state.set_remote(&nodes, &state)?;
        Ok(nodes)
    }

    /// An action on what the store itself keeps.
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &self,
        client: &Client,
        action: &Action,
        names: Names,
        remote: &BTreeMap<RelPath, (Node, Remote)>,
        base: &mut BTreeMap<RelPath, Base>,
        round: &mut Round,
    ) -> Result<()> {
        match action {
            Action::KeepLocalCopy(path) => {
                let two_files = round.local.get(path).is_some_and(|here| !here.directory)
                    && remote.get(path).is_some_and(|(node, _)| !node.directory);
                if two_files {
                    // Once the store's is here and turns out to be another ([`Folder::place`]).
                    round.rivals.insert(path.clone());
                    return Ok(());
                }
                let from = disk::inside(&self.root, path)?;
                tokio::fs::rename(&from, conflict_copy(&from)).await?;
                round.copies.push(path.clone());
                forget(&mut round.local, path);
                forget(base, path);
            }
            Action::DeleteLocal(path) => {
                // Downloads begun in it are the sync's own.
                for begun in self.state.downloads()?.iter().filter(|begun| inside(begun, std::slice::from_ref(path))) {
                    let _ = std::fs::remove_file(disk::partial_of(&self.local(begun)));
                }
                let mut gone = Vec::new();
                let result = disk::remove(&self.root, &round.local, path, |path| gone.push(path.clone()));
                for path in gone {
                    base.remove(&path);
                    round.local.remove(&path);
                }
                result?;
                forget(base, path);
            }
            Action::MakeLocalDirectory(path) => {
                let at = self.place_for(round, path)?;
                tokio::fs::create_dir_all(&at).await?;
                let (_, node) = remote.get(path).ok_or_else(|| gone(path))?;
                base.insert(path.clone(), Base { remote: node.clone(), local: stat(&at)? });
            }
            Action::Download { path, id, blob } => {
                let (_, known) = remote.get(path).filter(|(n, _)| &n.id == id).ok_or_else(|| gone(path))?;
                let at = self.place_for(round, path)?;
                self.download(client, path, blob, &at).await?;
                let placed = place(round, path, &at);
                self.state.set_download(path, None)?;
                base.insert(path.clone(), Base { remote: known.clone(), local: placed? });
            }
            Action::MakeRemoteDirectory(path) => {
                let (parent, name) = self.parent_and_name(path, remote, base)?;
                outside_vaults(plan::parent(path), remote, base)?;
                let create = json!({ "create": { "d": { "@type": "Directory", "parentId": parent, "name": name } } });
                let result = client.set(&[FILENODE], "FileNode", &self.store, create, json!({})).await?;
                let id = created_id(&result)?;
                let local = stat(&self.local(path))?;
                let remote = Remote { id, directory: true, blob: None, size: 0, vault: None };
                base.insert(path.clone(), Base { remote, local });
                round.touched.push(path.clone());
            }
            Action::Upload { path, id } => {
                let at = disk::inside(&self.root, path)?;
                // The state of the file before it is read: a change while it travels shows in the next round.
                let local = stat(&at)?;
                let name = path.rsplit('/').next().unwrap_or(path).to_owned();
                let kind = files::media_type(&name);
                outside_vaults(plan::parent(path), remote, base)?;
                let upload = self.upload(client, path, &at, &local, kind).await?;
                let (node_id, blob) = match id {
                    Some(id) => {
                        let update =
                            json!({ "update": { id.as_str(): { "blobId": upload.blob_id, "mediaType": kind } } });
                        let result = client.set(&[FILENODE], "FileNode", &self.store, update, json!({})).await?;
                        (id.clone(), blob_in(&result["updated"][id.as_str()]))
                    }
                    None => {
                        let (parent, _) = self.parent_and_name(path, remote, base)?;
                        let create = json!({ "create": { "f": {
                            "@type": "File", "parentId": parent, "name": name, "blobId": upload.blob_id,
                            "mediaType": kind,
                        } } });
                        let result = client.set(&[FILENODE], "FileNode", &self.store, create, json!({})).await?;
                        (created_id(&result)?, blob_in(&result["created"]["f"]))
                    }
                };
                // The file's blob as the server calls it from now on.
                let blob = Some(blob.unwrap_or(upload.blob_id));
                let remote = Remote { id: node_id, directory: false, blob, size: upload.size, vault: None };
                base.insert(path.clone(), Base { remote, local });
                round.touched.push(path.clone());
            }
            Action::DeleteRemote { path, id } => {
                self.still_gone(round, path)?;
                if round.trash.is_none() && !files::trashes_unseen(client, &self.store) {
                    round.trash = Some(files::trash(client, &self.store).await?.map(|node| node.id));
                }
                let seen = round.trash.as_ref().and_then(Option::as_deref);
                match files::to_trash_seen(client, &self.store, id, seen).await? {
                    // Where it lies now, and under what name, is no concern of the folder: the tree leaves the trash out.
                    Trashed::Moved { .. } | Trashed::OutOfSight => {}
                    Trashed::NotAllowed => return Err(Error::State(NOT_ALLOWED.into())),
                    // Never for good: no one could bring it back.
                    Trashed::NoTrash => return Err(Error::State(NO_TRASH.into())),
                }
                forget(base, path);
            }
            Action::Adopt(path) => {
                let (_, node) = remote.get(path).ok_or_else(|| gone(path))?;
                // As scanned: a change since then shows in the next round.
                let local = round.local.get(path).cloned().ok_or_else(|| gone(path))?;
                base.insert(path.clone(), Base { remote: node.clone(), local });
            }
            Action::MoveLocal { from, to } => {
                let source = disk::inside(&self.root, from)?;
                self.place_for(round, plan::parent(to))?;
                let target = disk::inside(&self.root, to)?;
                if round.local.get(from).is_none_or(|seen| !seen.directory) {
                    disk::unchanged(&source, round.local.get(from))?;
                }
                if std::fs::symlink_metadata(&target).is_ok() {
                    // Its own old name in another spelling, or something in the way.
                    let same = names.fold(from) == names.fold(to) && stat(&source)?.file == stat(&target)?.file;
                    if !same {
                        return Err(Error::State("changed meanwhile: there is something of its new name".into()));
                    }
                }
                if let Some(parent) = target.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::rename(&source, &target).await?;
                plan::rename(&mut round.local, from, to);
                plan::rename(base, from, to);
            }
            Action::MoveRemote { from, to, id } => {
                let (parent, name) = self.parent_and_name(to, remote, base)?;
                outside_vaults(from, remote, base)?;
                let update = json!({ "update": { id.as_str(): { "parentId": parent, "name": name } } });
                client.set(&[FILENODE], "FileNode", &self.store, update, json!({})).await?;
                plan::rename(base, from, to);
                round.touched.push(to.clone());
            }
        }
        Ok(())
    }

    /// An action on what lies in a vault – or on the vault's directory itself, which the store keeps.
    #[allow(clippy::too_many_arguments, reason = "one action with all it needs")]
    async fn run_in_space(
        &self,
        client: &Client,
        vaults: &Vaults,
        vault: &str,
        space: &str,
        action: &Action,
        remote: &BTreeMap<RelPath, (Node, Remote)>,
        base: &mut BTreeMap<RelPath, Base>,
        round: &mut Round,
    ) -> Result<()> {
        let node = FileNode { id: vault.to_owned(), space: Some(space.to_owned()), ..FileNode::default() };
        // The stream of the directory a path lies in: none for the vault's top.
        let parent_of = |path: &str, base: &BTreeMap<RelPath, Base>| -> Result<Option<String>> {
            let parent = plan::parent(path);
            let id = base
                .get(parent)
                .map(|entry| entry.remote.id.clone())
                .or_else(|| remote.get(parent).map(|(node, _)| node.id.clone()))
                .ok_or_else(|| gone(parent))?;
            Ok((id != vault).then_some(id))
        };
        let name_of = |path: &str| path.rsplit('/').next().unwrap_or(path).to_owned();
        match action {
            Action::MakeRemoteDirectory(path) => {
                let parent = parent_of(path, base)?;
                let id = vaults.make_directory(&node, parent.as_deref(), &name_of(path)).await?;
                let remote = Remote { id, directory: true, blob: None, size: 0, vault: Some(vault.to_owned()) };
                base.insert(path.clone(), Base { remote, local: stat(&self.local(path))? });
            }
            Action::Upload { path, id } => {
                let at = disk::inside(&self.root, path)?;
                let local = stat(&at)?;
                let data = tokio::fs::read(&at).await?;
                let size = data.len() as u64;
                let parent = parent_of(path, base)?;
                let name = name_of(path);
                let modified = std::fs::metadata(&at)
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|time| jiff::Timestamp::try_from(time).ok())
                    .map(|time| format!("{time:.0}"));
                let kind = files::media_type(&name);
                let stream = vaults
                    .put_file(&node, parent.as_deref(), &name, data, Some(kind), modified.as_deref(), id.as_deref())
                    .await?;
                let version = vaults
                    .list(&node, parent.as_deref())
                    .await?
                    .into_iter()
                    .find(|entry| entry.id == stream)
                    .map(|entry| entry.version);
                let remote =
                    Remote { id: stream, directory: false, blob: version, size, vault: Some(vault.to_owned()) };
                base.insert(path.clone(), Base { remote, local });
            }
            Action::Download { path, id, .. } => {
                let (_, known) = remote.get(path).filter(|(n, _)| &n.id == id).ok_or_else(|| gone(path))?;
                let at = self.place_for(round, path)?;
                let data = vaults.read_file(&node, id).await?;
                let partial = disk::partial_of(&at);
                let mut file = tokio::fs::File::create(&partial).await?;
                file.write_all(&data).await?;
                file.sync_all().await?;
                drop(file);
                let local = place(round, path, &at)?;
                base.insert(path.clone(), Base { remote: known.clone(), local });
            }
            Action::DeleteRemote { path, id } if id != vault => {
                self.still_gone(round, path)?;
                // Into the vault's own trash, from where an app can bring it back.
                let parent = parent_of(path, base)?;
                vaults.set_trashed(&node, parent.as_deref(), id, true).await?;
                forget(base, path);
            }
            Action::MoveRemote { from, to, id } if id != vault => {
                let (old, new) = (parent_of(from, base)?, parent_of(to, base)?);
                if old != new {
                    vaults.move_to(&node, old.as_deref(), id, new.as_deref()).await?;
                }
                if name_of(from) != name_of(to) {
                    vaults.rename(&node, new.as_deref(), id, &name_of(to)).await?;
                }
                plan::rename(base, from, to);
            }
            Action::MoveRemote { from, to, id } => {
                // The vault's directory: moved in the store (its name there stays an id), renamed in the space.
                if plan::parent(from) != plan::parent(to) {
                    let (parent, _) = self.parent_and_name(to, remote, base)?;
                    let update = json!({ "update": { id.as_str(): { "parentId": parent } } });
                    client.set(&[FILENODE], "FileNode", &self.store, update, json!({})).await?;
                }
                if name_of(from) != name_of(to) {
                    vaults.rename_vault(&node, &name_of(to)).await?;
                }
                plan::rename(base, from, to);
            }
            // What happens here only is the same as elsewhere.
            _ => return Err(Error::State("not an action in a vault".into())),
        }
        Ok(())
    }

    /// Where something of the store goes here: not through a link, and not onto something of nearly the same name.
    fn place_for(&self, round: &mut Round, path: &str) -> Result<PathBuf> {
        let same = |one: &str, other: &str| disk::compose(one) == disk::compose(other);
        disk::spelled(&self.root, &round.local, &mut round.spelled, path, same)?;
        if path.is_empty() { Ok(self.root.clone()) } else { disk::inside(&self.root, path) }
    }

    /// Fails if there is something again where a path was gone, or something the scan leaves out, a link: that is no
    /// deletion. A directory in place of a file is.
    fn still_gone(&self, round: &Round, path: &str) -> Result<()> {
        let replaced = round.local.get(path).is_some_and(|here| here.directory);
        match std::fs::symlink_metadata(self.local(path)) {
            Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(()),
            Err(error) => Err(error.into()),
            Ok(meta) if replaced && meta.is_dir() => Ok(()),
            Ok(meta) if meta.is_symlink() => Err(Error::State("a link is in its place: it stays in the store".into())),
            Ok(_) => Err(Error::State("changed meanwhile".into())),
        }
    }

    /// Downloads a blob into the partial file of a path – going on with one that broke off for the same blob.
    async fn download(&self, client: &Client, path: &str, blob: &str, at: &Path) -> Result<()> {
        let partial = disk::partial_of(at);
        let resume = self.state.download(path)?.as_deref() == Some(blob);
        let from = if resume { tokio::fs::metadata(&partial).await.map(|m| m.len()).unwrap_or(0) } else { 0 };
        let mut file = if from > 0 {
            tokio::fs::OpenOptions::new().append(true).open(&partial).await?
        } else {
            tokio::fs::File::create(&partial).await?
        };
        self.state.set_download(path, Some(blob))?;
        let name = path.rsplit('/').next().unwrap_or(path);
        let result = client
            .download_from(&self.store, blob, name, "application/octet-stream", from, &mut file, &mut |_, _| {})
            .await;
        match result {
            Ok(_) => {}
            // The range was not served (the server's content changed under the same blob, or it does not do
            // ranges): from the start next time.
            Err(error @ crate::Error::Status(..)) if from > 0 => {
                drop(file);
                let _ = tokio::fs::remove_file(&partial).await;
                self.state.set_download(path, None)?;
                return Err(error.into());
            }
            Err(error) => {
                // What came is kept for the next round.
                let _ = file.flush().await;
                return Err(error.into());
            }
        }
        file.sync_all().await?;
        Ok(())
    }

    /// Uploads a file: at once when small, else in pieces – those of an upload that broke off are not sent again
    /// while the file is unchanged and they are fresh.
    async fn upload(&self, client: &Client, path: &str, at: &Path, local: &Local, kind: &str) -> Result<crate::Upload> {
        if local.size <= PIECE {
            let file = tokio::fs::File::open(at).await?;
            return Ok(client.upload(&self.store, kind, file, local.size, |_, _| {}).await?);
        }
        let now = jiff::Timestamp::now().as_second();
        let before = self.state.upload(path)?;
        let unchanged = |p: &Pieces| p.size == local.size && p.modified == local.modified;
        let mut file = tokio::fs::File::open(at).await?;
        // What was begun in pieces is finished so.
        let in_pieces =
            before.as_ref().is_some_and(|p| p.session.is_none() && unchanged(p) && now - p.started < PIECES_KEPT);
        if !in_pieces && client.has_upload_sessions(&self.store) {
            let session = before.as_ref().and_then(|p| Some((p.session.as_deref()?, unchanged(p))));
            if let Some(upload) = self.upload_in_session(client, path, &mut file, local, kind, session).await? {
                return Ok(upload);
            }
        }
        let mut pieces = before.filter(|_| in_pieces).unwrap_or(Pieces {
            size: local.size,
            modified: local.modified,
            blobs: Vec::new(),
            started: now,
            session: None,
        });
        let count = local.size.div_ceil(PIECE);
        while (pieces.blobs.len() as u64) < count {
            let start = pieces.blobs.len() as u64 * PIECE;
            let length = PIECE.min(local.size - start);
            file.seek(std::io::SeekFrom::Start(start)).await?;
            let mut piece = Vec::with_capacity(length as usize);
            (&mut file).take(length).read_to_end(&mut piece).await?;
            if piece.len() as u64 != length {
                return Err(Error::Io(std::io::Error::other("the file changed while it was sent")));
            }
            let sent = client
                .upload(&self.store, "application/octet-stream", std::io::Cursor::new(piece), length, |_, _| {})
                .await?;
            pieces.blobs.push(sent.blob_id);
            self.state.set_upload(path, Some(&pieces))?;
        }
        let joined = client.join(&self.store, kind, &pieces.blobs).await;
        // Joined or not, these pieces are done with: a failure (pieces gone) starts afresh next round.
        self.state.set_upload(path, None)?;
        Ok(joined?)
    }

    /// Uploads a file in an upload session (KPR 0005, 5.1) – the one of a round that broke off (`before`: its id, and
    /// whether the file is still the same), if the server still has it; what came is not sent again. `None` if there is no
    /// room for a session.
    async fn upload_in_session(
        &self,
        client: &Client,
        path: &str,
        file: &mut tokio::fs::File,
        local: &Local,
        kind: &str,
        before: Option<(&str, bool)>,
    ) -> Result<Option<crate::Upload>> {
        let known = match before {
            Some((id, true)) => client.upload_session(&self.store, id).await?.filter(|s| s.size == local.size),
            // Of the file as it was: its room is wanted for what is there now.
            Some((id, false)) => {
                let _ = client.discard_upload(&self.store, id).await;
                None
            }
            None => None,
        };
        let session = match known {
            Some(session) => session,
            None => match client.open_upload(&self.store, kind, local.size).await {
                Ok(session) => session,
                Err(error) if uploads::no_room(&error) => return Ok(None),
                Err(error) => return Err(error.into()),
            },
        };
        let pieces = Pieces {
            size: local.size,
            modified: local.modified,
            blobs: Vec::new(),
            started: jiff::Timestamp::now().as_second(),
            session: Some(session.id.clone()),
        };
        self.state.set_upload(path, Some(&pieces))?;
        match client.continue_upload(&self.store, &session, file, |_, _| {}).await {
            Ok(upload) => {
                self.state.set_upload(path, None)?;
                Ok(Some(upload))
            }
            Err(error) => {
                // A connection that broke: the next round goes on. Anything else starts afresh.
                if uploads::over(&error) || matches!(error, crate::Error::Io(_)) {
                    self.state.set_upload(path, None)?;
                    let _ = client.discard_upload(&self.store, &session.id).await;
                }
                Err(error.into())
            }
        }
    }

    fn local(&self, path: &str) -> PathBuf {
        disk::at(&self.root, path)
    }

    /// The id of a path's parent in the store – `None` at the top – and its name.
    fn parent_and_name(
        &self,
        path: &str,
        remote: &BTreeMap<RelPath, (Node, Remote)>,
        base: &BTreeMap<RelPath, Base>,
    ) -> Result<(Option<String>, String)> {
        let Some((parent, name)) = path.rsplit_once('/') else { return Ok((None, path.to_owned())) };
        let id = base
            .get(parent)
            .map(|entry| entry.remote.id.clone())
            .or_else(|| remote.get(parent).map(|(node, _)| node.id.clone()))
            .ok_or_else(|| gone(parent))?;
        Ok((Some(id), name.to_owned()))
    }
}

/// Why a deletion is not carried over.
const NOT_ALLOWED: &str = "it stays in the store: this account may not delete it there";
const NO_TRASH: &str = "it stays in the store: the trash of these files is not at hand, and without it, it would be \
                        deleted for good";

/// Puts what was fetched into the partial file of `at` in its place – unless what is there changed since the scan. A file
/// here the store has another of becomes a copy first, or stays if both are the same.
fn place(round: &mut Round, path: &str, at: &Path) -> Result<Local> {
    let partial = disk::partial_of(at);
    let discard = |error: Error| {
        let _ = std::fs::remove_file(&partial);
        error
    };
    if round.rivals.remove(path) && std::fs::symlink_metadata(at).is_ok() {
        let here = stat(at)?;
        if !here.directory && disk::same_content(at, &partial)? {
            std::fs::remove_file(&partial)?;
            return Ok(here);
        }
        std::fs::rename(at, conflict_copy(at)).map_err(|error| discard(error.into()))?;
        round.copies.push(path.to_owned());
    } else {
        disk::unchanged(at, round.local.get(path)).map_err(discard)?;
    }
    // Before it has its name: a change after that shows in the next round.
    let local = stat(&partial)?;
    std::fs::rename(&partial, at)?;
    Ok(local)
}

/// Whether the server's node is as this round left it: no one changed it since.
fn as_written(now: &Remote, written: &Remote) -> bool {
    now.id == written.id && now.directory == written.directory && now.blob == written.blob
}

/// A file's blob as the answer to a change names it.
fn blob_in(node: &Value) -> Option<String> {
    node["blobId"].as_str().map(str::to_owned)
}

/// Brings this device into a vault (with the account's key, where it is not in yet) and reads what is new;
/// its name, or `None` where it is not at hand.
async fn open_space(
    client: &Client,
    e2e: Option<&mut E2e>,
    store: &str,
    vaults: &Vaults,
    node: &Node,
) -> Option<String> {
    let file = FileNode { id: node.id.clone(), space: node.space.clone(), ..FileNode::default() };
    let entered = match e2e {
        Some(e2e) => vaults.enter(client, e2e, store, &file).await.ok()?,
        None => vaults.sync(&file).await.is_ok(),
    };
    if !entered {
        return None;
    }
    vaults.name(&file).await.ok().flatten()
}

/// What lies in a vault, below a directory of it (`None`: its top) at a path: its streams as nodes of the tree (trashed
/// ones left out), a file's version as its blob.
async fn space_tree(
    vaults: &Vaults,
    root: &Node,
    (from, at): (Option<String>, &str),
    names: Names,
    known: &BTreeSet<String>,
    tree: &mut BTreeMap<RelPath, (Node, Remote)>,
    skipped: &mut Vec<String>,
) -> Result<()> {
    let file = FileNode { id: root.id.clone(), space: root.space.clone(), ..FileNode::default() };
    let mut pending: Vec<(Option<String>, String)> = vec![(from, at.to_owned())];
    while let Some((directory, at)) = pending.pop() {
        let mut seen: Vec<String> = Vec::new();
        let mut entries = vaults.list(&file, directory.as_deref()).await?;
        entries.sort_by_key(|entry| !known.contains(&entry.id));
        for entry in entries {
            let key = names.fold(&entry.name);
            if entry.trashed || !names.usable(&entry.name) || seen.contains(&key) {
                if !entry.trashed {
                    skipped.push(entry.name.clone());
                }
                continue;
            }
            seen.push(key);
            let path = format!("{at}/{}", entry.name);
            let node = Node {
                id: entry.id.clone(),
                parent: Some(directory.clone().unwrap_or_else(|| root.id.clone())),
                name: entry.name.clone(),
                directory: entry.directory,
                blob: (!entry.directory).then(|| entry.version.clone()),
                size: entry.size,
                role: None,
                vault: Some(root.id.clone()),
                locked: false,
                space: root.space.clone(),
            };
            let remote = remote_of(&node);
            if entry.directory {
                pending.push((Some(entry.id.clone()), path.clone()));
            }
            tree.insert(path, (node, remote));
        }
    }
    Ok(())
}

/// What was agreed on of a vault and is held back there now – dated too far ahead, by a version that still took it –
/// stays in the tree as it was: it only looks deleted, or changed back, until its time has come. What is changed here goes
/// to the vault as ever. Returns the paths.
async fn keep_held(
    vaults: &Vaults,
    root: &Node,
    held: &HeldBack,
    base: &BTreeMap<RelPath, Base>,
    names: Names,
    tree: &mut BTreeMap<RelPath, (Node, Remote)>,
    skipped: &mut Vec<String>,
) -> Result<Vec<RelPath>> {
    let known: BTreeSet<String> = base.values().map(|entry| entry.remote.id.clone()).collect();
    let mut kept = Vec::new();
    // From the top down: what lies in a directory that is kept is looked up there.
    for (path, entry) in base {
        let remote = &entry.remote;
        let old_version = remote.blob.as_ref().is_some_and(|version| held.versions.contains(version));
        let is_held = old_version || held.entries.contains(&remote.id);
        if remote.vault.as_ref() != Some(&root.id) || remote.id == root.id || !is_held {
            continue;
        }
        // A version made since counts, also where only the place of the file is held back.
        let shown = tree.values().map(|(_, shown)| shown).find(|shown| shown.id == remote.id);
        let remote = &shown.filter(|_| !old_version).unwrap_or(remote).clone();
        if tree.get(path).is_some_and(|(_, shown)| shown == remote) {
            continue;
        }
        let elsewhere: Vec<RelPath> =
            tree.iter().filter(|(_, (node, _))| node.id == remote.id).map(|(path, _)| path.clone()).collect();
        for path in &elsewhere {
            forget(tree, path);
        }
        // Something else has the name now.
        if tree.contains_key(path) {
            continue;
        }
        let parent = base.get(plan::parent(path)).map_or_else(|| root.id.clone(), |above| above.remote.id.clone());
        let node = Node {
            id: remote.id.clone(),
            parent: Some(parent),
            name: path.rsplit('/').next().unwrap_or(path).to_owned(),
            directory: remote.directory,
            blob: remote.blob.clone(),
            size: remote.size,
            role: None,
            vault: Some(root.id.clone()),
            locked: false,
            space: root.space.clone(),
        };
        tree.insert(path.clone(), (node, remote.clone()));
        kept.push(path.clone());
        if remote.directory {
            space_tree(vaults, root, (Some(remote.id.clone()), path), names, &known, tree, skipped).await?;
        }
    }
    Ok(kept)
}

fn gone(path: &str) -> Error {
    Error::State(format!("{path}: not in the store (any more)"))
}

/// Fails for a place in a vault: what goes there goes to its space or nowhere, never into the store as it is.
fn outside_vaults(
    path: &str,
    remote: &BTreeMap<RelPath, (Node, Remote)>,
    base: &BTreeMap<RelPath, Base>,
) -> Result<()> {
    match vault_of(path, remote, base) {
        Some(_) => Err(Error::Client(crate::Error::E2e("the vault is not at hand".into()))),
        None => Ok(()),
    }
}

/// The vault a path lies in, from what this round knows: what it made (`base`) or what the store has.
fn vault_of(
    mut path: &str,
    remote: &BTreeMap<RelPath, (Node, Remote)>,
    base: &BTreeMap<RelPath, Base>,
) -> Option<String> {
    while !path.is_empty() {
        if let Some(entry) = base.get(path) {
            return entry.remote.vault.clone();
        }
        if let Some((_, node)) = remote.get(path) {
            return node.vault.clone();
        }
        path = plan::parent(path);
    }
    None
}

/// The paths (as last agreed) of vaults, and of what lies in them, whose names are not open: their key not at hand.
fn frozen(nodes: &BTreeMap<String, Node>, base: &BTreeMap<RelPath, Base>, locked: &mut Vec<String>) -> Vec<RelPath> {
    let mut vaults: Vec<&str> =
        nodes.values().filter(|node| node.locked).filter_map(|node| node.vault.as_deref()).collect();
    vaults.sort_unstable();
    vaults.dedup();
    locked.extend(vaults.iter().map(|vault| (*vault).to_owned()));
    // A vault's root as known before, by its id.
    base.iter().filter(|(_, entry)| vaults.contains(&entry.remote.id.as_str())).map(|(path, _)| path.clone()).collect()
}

/// Whether a path is one of `roots` or lies below one.
fn inside(path: &str, roots: &[RelPath]) -> bool {
    roots.iter().any(|root| path == root || path.strip_prefix(root.as_str()).is_some_and(|rest| rest.starts_with('/')))
}

fn action_path(action: &Action) -> &str {
    match action {
        Action::MakeLocalDirectory(path)
        | Action::MakeRemoteDirectory(path)
        | Action::DeleteLocal(path)
        | Action::KeepLocalCopy(path)
        | Action::Adopt(path) => path,
        Action::Download { path, .. } | Action::Upload { path, .. } | Action::DeleteRemote { path, .. } => path,
        Action::MoveLocal { to, .. } | Action::MoveRemote { to, .. } => to,
    }
}

fn count(report: &mut Report, action: &Action) {
    match action {
        Action::Download { .. } => report.downloaded += 1,
        Action::Upload { .. } => report.uploaded += 1,
        Action::DeleteLocal(_) => report.deleted_here += 1,
        Action::DeleteRemote { .. } => report.deleted_there += 1,
        Action::MakeLocalDirectory(_) | Action::MakeRemoteDirectory(_) => report.directories += 1,
        Action::KeepLocalCopy(path) => report.conflicts.push(path.clone()),
        Action::MoveLocal { .. } | Action::MoveRemote { .. } => report.moved += 1,
        Action::Adopt(_) => {}
    }
}

/// Forgets a path and what lies below it.
fn forget<T>(map: &mut BTreeMap<RelPath, T>, path: &str) {
    let prefix = format!("{path}/");
    map.retain(|known, _| known != path && !known.starts_with(&prefix));
}

fn created_id(result: &Value) -> Result<String> {
    result
        .get("created")
        .and_then(Value::as_object)
        .and_then(|created| created.values().next())
        .and_then(|node| node.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Error::Client(crate::Error::Protocol("no id for what was made".into())))
}

fn node_of(node: &FileNode) -> Node {
    Node {
        id: node.id.clone(),
        parent: node.parent_id.clone(),
        name: node.name.clone(),
        directory: node.is_directory(),
        blob: node.blob_id.clone(),
        size: node.size.unwrap_or_default(),
        role: node.role.clone(),
        vault: node.space.as_ref().map(|_| node.id.clone()),
        // Every round finds out ([`Folder::sync_all`]).
        locked: false,
        space: node.space.clone(),
    }
}

fn remote_of(node: &Node) -> Remote {
    Remote {
        id: node.id.clone(),
        directory: node.directory,
        blob: node.blob.clone(),
        size: node.size,
        vault: node.vault.clone(),
    }
}

/// The store's nodes by path – without the trash and what is in it, without vaults whose names are not open, and
/// without names the folder cannot hold (they go to `skipped`, with what is below them).
pub fn tree(nodes: &BTreeMap<String, Node>, skipped: &mut Vec<String>) -> BTreeMap<RelPath, (Node, Remote)> {
    tree_with(nodes, Names::default(), skipped)
}

/// [`tree`] with the rules for names of another file system.
pub fn tree_with(
    nodes: &BTreeMap<String, Node>,
    names: Names,
    skipped: &mut Vec<String>,
) -> BTreeMap<RelPath, (Node, Remote)> {
    tree_knowing(nodes, names, &BTreeSet::new(), skipped)
}

/// [`tree_with`] for a folder that has some nodes already (`known`, by id): of names that are one in the folder, theirs
/// comes first.
fn tree_knowing(
    nodes: &BTreeMap<String, Node>,
    names: Names,
    known: &BTreeSet<String>,
    skipped: &mut Vec<String>,
) -> BTreeMap<RelPath, (Node, Remote)> {
    // Where the file system does not tell names apart, one of a parent's children keeps a name – one in the folder
    // already, else the first by id; the others are left out.
    let mut taken: BTreeMap<(Option<&str>, String), &str> = BTreeMap::new();
    for first in [true, false] {
        for node in nodes.values().filter(|node| known.contains(&node.id) == first && node.role.is_none()) {
            taken.entry((node.parent.as_deref(), names.fold(&node.name))).or_insert(node.id.as_str());
        }
    }
    let fits = |node: &Node| {
        names.usable(&node.name)
            && (node.role.is_some()
                || taken.get(&(node.parent.as_deref(), names.fold(&node.name))) == Some(&node.id.as_str()))
    };
    let mut out = BTreeMap::new();
    for node in nodes.values() {
        let mut parts = Vec::new();
        let mut at = Some(node);
        let mut ok = true;
        while let Some(current) = at {
            if current.role.as_deref() == Some("trash") || current.locked || !fits(current) || parts.len() > 64 {
                ok = false;
                if !current.locked && !fits(current) && current.id == node.id {
                    skipped.push(node.name.clone());
                }
                break;
            }
            parts.push(current.name.as_str());
            at = current.parent.as_ref().and_then(|parent| nodes.get(parent));
            if at.is_none() && current.parent.is_some() {
                // A parent the user cannot see: the node is not reachable from the top.
                ok = false;
            }
        }
        if ok {
            parts.reverse();
            out.insert(parts.join("/"), (node.clone(), remote_of(node)));
        }
    }
    out
}

fn paths(tree: &BTreeMap<RelPath, (Node, Remote)>) -> BTreeMap<RelPath, Remote> {
    tree.iter().map(|(path, (_, remote))| (path.clone(), remote.clone())).collect()
}

fn stat(path: &Path) -> Result<Local> {
    Ok(local_of(&std::fs::symlink_metadata(path)?))
}

fn local_of(meta: &std::fs::Metadata) -> Local {
    let nanos = |time: std::io::Result<std::time::SystemTime>| {
        time.ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map_or(0, |since| since.as_nanos() as i128)
    };
    Local {
        directory: meta.is_dir(),
        size: if meta.is_dir() { 0 } else { meta.len() },
        modified: nanos(meta.modified()),
        file: file_id(meta),
        made: nanos(meta.created()),
    }
}

/// The file's id on its file system: the inode on Unix; none elsewhere yet (**OPEN**: Windows' file index).
#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

#[cfg(not(unix))]
fn file_id(_: &std::fs::Metadata) -> u64 {
    0
}

/// The files and directories of a folder by path; links, unfinished downloads and other kinds are left out, and what
/// goes while it is looked at. A directory that cannot be read is an error: what is in it is not gone.
pub fn scan(root: &Path) -> Result<BTreeMap<RelPath, Local>> {
    // `None` for what is not there any more.
    fn there<T>(result: std::io::Result<T>) -> Result<Option<T>> {
        match result {
            Ok(found) => Ok(Some(found)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    let mut out = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            // Deleted since it was listed – not the folder itself.
            Err(error) if error.kind() == ErrorKind::NotFound && !prefix.is_empty() => {
                if there(std::fs::symlink_metadata(&dir))?.is_some() || !root.is_dir() {
                    return Err(error.into());
                }
                forget(&mut out, &prefix);
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
            if name.is_empty() || name.ends_with(PARTIAL) || name.eq_ignore_ascii_case(home::MARK) {
                continue;
            }
            let Some(kind) = there(entry.file_type())? else { continue };
            if !kind.is_dir() && !kind.is_file() {
                continue;
            }
            let Some(meta) = there(std::fs::symlink_metadata(entry.path()))? else { continue };
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            out.insert(path.clone(), local_of(&meta));
            if kind.is_dir() {
                stack.push((entry.path(), path));
            }
        }
    }
    Ok(out)
}

/// `report (conflict 2026-10-30 1412).txt` beside `report.txt` – a name not taken yet.
pub fn conflict_copy(path: &Path) -> PathBuf {
    disk::conflict_copy(path, |_| false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, parent: Option<&str>, name: &str, directory: bool) -> (String, Node) {
        (
            id.into(),
            Node {
                id: id.into(),
                parent: parent.map(Into::into),
                name: name.into(),
                directory,
                blob: (!directory).then(|| format!("b-{id}")),
                size: 1,
                role: None,
                vault: None,
                locked: false,
                space: None,
            },
        )
    }

    /// A folder with files, as scanned.
    fn folder(files: &[(&str, &str)]) -> (PathBuf, Round) {
        let root = std::env::temp_dir().join(format!("kernoid-round-{}", kernoid_crypt::secret::token_of(8).unwrap()));
        std::fs::create_dir_all(&root).unwrap();
        for (path, text) in files {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }
        let local = scan(&root).unwrap();
        (root, Round { local, ..Round::default() })
    }

    fn text(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn what_changed_during_the_round_is_not_replaced() {
        let (root, mut round) = folder(&[("a.txt", "old"), ("b.txt", "old")]);
        let (a, b, new) = (root.join("a.txt"), root.join("b.txt"), root.join("new.txt"));
        for at in [&a, &b, &new] {
            std::fs::write(disk::partial_of(at), "from the store").unwrap();
        }
        std::fs::write(&a, "saved while it was fetched").unwrap();
        std::fs::write(&new, "made while it was fetched").unwrap();
        assert!(place(&mut round, "a.txt", &a).is_err() && place(&mut round, "new.txt", &new).is_err());
        place(&mut round, "b.txt", &b).unwrap();
        assert_eq!(text(&a), "saved while it was fetched");
        assert_eq!(text(&new), "made while it was fetched");
        assert_eq!(text(&b), "from the store");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 3, "nothing half fetched stays");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_rival_becomes_a_copy_only_if_it_differs() {
        let (root, mut round) = folder(&[("same", "text"), ("other", "here")]);
        round.rivals = ["same".to_owned(), "other".to_owned()].into();
        for name in ["same", "other"] {
            std::fs::write(disk::partial_of(&root.join(name)), "text").unwrap();
        }
        let before = round.local["same"];
        assert_eq!(place(&mut round, "same", &root.join("same")).unwrap(), before, "left as it was");
        place(&mut round, "other", &root.join("other")).unwrap();
        assert_eq!(round.copies, ["other"]);
        assert_eq!(text(&root.join("other")), "text");
        let names: Vec<String> = scan(&root).unwrap().into_keys().collect();
        assert_eq!(names.len(), 3, "{names:?}");
        let copy = names.iter().find(|name| name.contains("(conflict ")).unwrap();
        assert_eq!(text(&root.join(copy)), "here");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_what_the_scan_saw_is_deleted() {
        let (root, round) = folder(&[("D/known.txt", "x"), ("D/in/deep.txt", "x"), ("D/changed.txt", "x")]);
        std::fs::write(root.join("D/new.txt"), "made since").unwrap();
        std::fs::write(root.join("D/changed.txt"), "changed since").unwrap();
        let mut gone = Vec::new();
        assert!(disk::remove(&root, &round.local, "D", |path| gone.push(path.clone())).is_err(), "changed meanwhile");
        std::fs::write(root.join("D/changed.txt"), "x").unwrap();
        let round = Round { local: scan(&root).unwrap(), ..Round::default() };
        std::fs::write(root.join("D/late.txt"), "made since").unwrap();
        disk::remove(&root, &round.local, "D", |_| {}).unwrap();
        assert_eq!(scan(&root).unwrap().into_keys().collect::<Vec<_>>(), ["D", "D/late.txt"]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_deletion_is_one_only_while_nothing_is_there() {
        let (root, round) = folder(&[("D/x", "x")]);
        let folder = Folder::open(&root, "x", &root.with_extension("db")).unwrap();
        assert!(folder.still_gone(&round, "gone.txt").is_ok() && folder.still_gone(&round, "gone/too.txt").is_ok());
        assert!(folder.still_gone(&round, "D").is_ok(), "a file replaced by a directory");
        std::fs::write(root.join("again.txt"), "saved anew").unwrap();
        assert!(folder.still_gone(&round, "again.txt").is_err());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_file(root.with_extension("db")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn nothing_goes_through_a_link() {
        let (root, mut round) = folder(&[("a", "x")]);
        let (outside, _) = folder(&[("precious.txt", "x")]);
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let folder = Folder::open(&root, "x", &root.with_extension("db")).unwrap();
        for path in ["link", "link/new.txt", "link/precious.txt"] {
            assert!(folder.place_for(&mut round, path).is_err(), "{path}");
        }
        assert!(folder.still_gone(&round, "link").is_err(), "a link in its place is no deletion");
        assert!(disk::inside(&root, "link/precious.txt").is_err());
        assert!(folder.place_for(&mut round, "b/c.txt").is_ok());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
        std::fs::remove_file(root.with_extension("db")).unwrap();
    }

    #[test]
    fn of_names_that_are_one_here_the_one_in_the_folder_stays() {
        let nodes: BTreeMap<String, Node> =
            [node("1", None, "a.txt", false), node("2", None, "A.txt", false)].into_iter().collect();
        let names = Names { windows: false, ignore_case: true };
        let mut skipped = Vec::new();
        let tree = tree_knowing(&nodes, names, &["2".to_owned()].into(), &mut skipped);
        assert_eq!(
            (tree.keys().map(String::as_str).collect::<Vec<_>>(), skipped),
            (vec!["A.txt"], vec!["a.txt".to_owned()])
        );
    }

    #[test]
    fn what_others_changed_meanwhile_is_not_taken_for_this_rounds() {
        let written = Remote { id: "1".into(), directory: false, blob: Some("mine".into()), size: 1, vault: None };
        assert!(as_written(&Remote { size: 2, ..written.clone() }, &written));
        assert!(!as_written(&Remote { blob: Some("theirs".into()), ..written.clone() }, &written));
        assert!(!as_written(&Remote { id: "2".into(), ..written.clone() }, &written));
    }

    #[test]
    fn a_round_runs_on_any_thread() {
        fn send<T: Send>(_: T) {}
        fn shared<T: Send + Sync>() {}
        shared::<Folder>();
        let client: Option<&Client> = None;
        if let Some(client) = client {
            let mut folder = Folder::open(std::env::temp_dir(), "x", Path::new("unused.db")).unwrap();
            send(async move { folder.sync_all(client, None, None).await });
        }
    }

    #[test]
    fn the_tree_by_path_without_the_trash_and_bad_names() {
        let mut nodes: BTreeMap<String, Node> = [
            node("1", None, "Projects", true),
            node("2", Some("1"), "plan.txt", false),
            node("3", None, "Trash", true),
            node("4", Some("3"), "old.txt", false),
            node("5", None, "..", false),
            node("6", Some("9"), "orphan.txt", false),
        ]
        .into_iter()
        .collect();
        nodes.get_mut("3").unwrap().role = Some("trash".into());
        let mut skipped = Vec::new();
        let tree = tree_with(&nodes, Names { windows: false, ignore_case: false }, &mut skipped);
        assert_eq!(tree.keys().collect::<Vec<_>>(), ["Projects", "Projects/plan.txt"]);
        assert_eq!(skipped, [".."]);
    }

    #[test]
    fn names_a_file_system_cannot_hold_are_left_out() {
        let nodes: BTreeMap<String, Node> = [
            node("1", None, "Notes.txt", false),
            node("2", None, "notes.TXT", false),
            node("3", None, "a:b.txt", false),
            node("4", None, "CON.txt", false),
            node("5", None, "trailing.", false),
            node("6", None, "COM0", false),
        ]
        .into_iter()
        .collect();
        let mut skipped = Vec::new();
        let unix = tree_with(&nodes, Names { windows: false, ignore_case: false }, &mut skipped);
        assert_eq!(unix.len(), 6);
        let mut skipped = Vec::new();
        let windows = tree_with(&nodes, Names { windows: true, ignore_case: true }, &mut skipped);
        assert_eq!(windows.keys().collect::<Vec<_>>(), ["COM0", "Notes.txt"]);
        assert_eq!(skipped, ["notes.TXT", "a:b.txt", "CON.txt", "trailing."]);
        let names = Names { windows: true, ignore_case: true };
        assert!(!names.usable("lpt1") && !names.usable("aux.tar.gz") && !names.usable("a\u{1}b"));
        assert!(names.usable("COM10") && names.usable("console.txt"));
    }

    /// After an update the vault no longer shows what is dated too far ahead: nothing of it is deleted here, or changed back.
    #[cfg(feature = "peer")]
    #[tokio::test]
    async fn what_a_vault_holds_back_stays_in_the_folder() {
        let vaults = Vaults::with_originals("laptop");
        let vault = vaults.found_here("v").await;
        let put = |parent: Option<String>, name: &'static str| {
            let (vaults, vault) = (&vaults, &vault);
            async move { vaults.put_file(vault, parent.as_deref(), name, b"x".to_vec(), None, None, None).await.unwrap() }
        };
        let directory = vaults.make_directory(&vault, None, "Plans").await.unwrap();
        let inner = put(Some(directory.clone()), "inner.txt").await;
        let (gone, deleted) = (put(None, "gone.txt").await, put(None, "deleted.txt").await);
        let (older, moved) = (put(None, "older.txt").await, put(None, "before.txt").await);
        let root = Node { space: vault.space.clone(), ..node("v", None, "Vault", true).1 };
        let root = Node { vault: Some("v".into()), ..root };
        let mut base: BTreeMap<RelPath, Base> = BTreeMap::new();
        let versions: BTreeMap<String, String> =
            vaults.list(&vault, None).await.unwrap().into_iter().map(|entry| (entry.id, entry.version)).collect();
        for (path, id, version) in [
            ("Vault/Plans", &directory, None),
            ("Vault/gone.txt", &gone, Some(versions[&gone].clone())),
            ("Vault/deleted.txt", &deleted, Some(versions[&deleted].clone())),
            ("Vault/older.txt", &older, Some("held".to_owned())),
            ("Vault/after.txt", &moved, Some(versions[&moved].clone())),
        ] {
            let directory = version.is_none();
            let remote = Remote { id: id.clone(), directory, blob: version, size: 1, vault: Some("v".into()) };
            let local = Local { directory, size: 1, modified: 0, file: 0, made: 0 };
            base.insert(path.into(), Base { remote, local });
        }
        // As if the directory had never said it: that is held back. One file was deleted in truth.
        for id in [&gone, &deleted] {
            vaults.remove(&vault, None, id).await.unwrap();
        }
        // To remove a directory throws away what is in it; in the trash it is only not shown.
        vaults.set_trashed(&vault, None, &directory, true).await.unwrap();
        let held = vaults.held_back(&vault).await.unwrap();
        assert!(held.entries.is_empty() && held.versions.is_empty(), "nobody vouches for a clock without a relay");
        let mut held = held;
        held.entries.extend([directory.clone(), gone.clone(), moved.clone()]);
        held.versions.insert("held".into());

        let (mut tree, mut skipped) = (BTreeMap::new(), Vec::new());
        let known = BTreeSet::new();
        space_tree(&vaults, &root, (None, "Vault"), Names::default(), &known, &mut tree, &mut skipped).await.unwrap();
        assert_eq!(tree.keys().collect::<Vec<_>>(), ["Vault/before.txt", "Vault/older.txt"]);
        let told = keep_held(&vaults, &root, &held, &base, Names::default(), &mut tree, &mut skipped).await.unwrap();
        assert_eq!(told, ["Vault/Plans", "Vault/after.txt", "Vault/gone.txt", "Vault/older.txt"]);
        let kept = ["Vault/Plans", "Vault/Plans/inner.txt", "Vault/after.txt", "Vault/gone.txt", "Vault/older.txt"];
        assert_eq!(tree.keys().collect::<Vec<_>>(), kept);
        assert_eq!(tree["Vault/Plans/inner.txt"].1.id, inner);
        let local = base.iter().map(|(path, entry)| (path.clone(), entry.local)).collect();
        let actions = plan::plan(&base, &paths(&tree), &local);
        let fetched = Action::Download {
            path: "Vault/Plans/inner.txt".into(),
            id: inner,
            blob: tree["Vault/Plans/inner.txt"].1.blob.clone().unwrap(),
        };
        assert_eq!(actions.len(), 2, "{actions:?}");
        assert!(actions.contains(&fetched) && actions.contains(&Action::DeleteLocal("Vault/deleted.txt".into())));
    }

    #[test]
    fn a_locked_vault_is_left_out() {
        let mut nodes: BTreeMap<String, Node> =
            [node("1", None, "k-1", true), node("3", None, "open.txt", false)].into_iter().collect();
        let vault = nodes.get_mut("1").unwrap();
        vault.vault = Some("1".into());
        vault.locked = true;
        let tree = tree_with(&nodes, Names { windows: false, ignore_case: false }, &mut Vec::new());
        assert_eq!(tree.keys().collect::<Vec<_>>(), ["open.txt"]);
        let base = BTreeMap::from([(
            "Vault".to_owned(),
            Base {
                remote: Remote { id: "1".into(), directory: true, blob: None, size: 0, vault: Some("1".into()) },
                local: Local { directory: true, size: 0, modified: 0, file: 0, made: 0 },
            },
        )]);
        let mut locked = Vec::new();
        assert_eq!(frozen(&nodes, &base, &mut locked), ["Vault"]);
        assert_eq!(locked, ["1"]);
        assert!(inside("Vault/a", &["Vault".into()]) && !inside("Vaults", &["Vault".into()]));
    }

    #[test]
    fn a_folder_scanned_and_a_conflict_copy_named() {
        let root = std::env::temp_dir().join(format!("kernoid-sync-scan-{}", std::process::id()));
        std::fs::create_dir_all(root.join("D")).unwrap();
        std::fs::write(root.join("D/a.txt"), "abc").unwrap();
        std::fs::write(root.join(format!("b.txt{PARTIAL}")), "half").unwrap();
        let found = scan(&root).unwrap();
        assert_eq!(found.keys().collect::<Vec<_>>(), ["D", "D/a.txt"]);
        assert_eq!((found["D/a.txt"].size, found["D"].directory), (3, true));
        let copy = conflict_copy(&root.join("D/a.txt"));
        let name = copy.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("a (conflict ") && name.ends_with(").txt"), "{name}");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
