// SPDX-License-Identifier: MIT
//! Whether the folder a round finds is the one it kept in step before. What is not in it counts as deleted here, and is
//! deleted in the store – so a folder that is gone, a disk that is not there, or another folder in its place must not
//! be taken for one its owner emptied.
//!
//! The folder is known by two things, either of which is enough: its id on the file system with the time it was made,
//! which stay when it is moved, and a mark in it (the file [`MARK`]), which stays where ids do not – a file system
//! that makes them up at every mount, a copy, a backup restored. Known by its mark alone, it can lack what the folder
//! before had (an older backup): what is not in it is then fetched again, never deleted, and what differs is kept beside
//! what the store has, never put over it.

use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use crate::sync::{
    Error, Result,
    plan::{self, Base, Local, RelPath},
    scan,
    state::State,
};

/// The file by which a folder is known; not part of what is kept in step.
pub const MARK: &str = ".kernoid-folder";

/// The most that is read of a mark.
const MARK_SIZE: u64 = 64 << 10;

/// Files the system leaves in a folder by itself: with nothing but these it is empty.
const LEFT_BY_SYSTEMS: [&str; 3] = [".DS_Store", "Thumbs.db", "desktop.ini"];

/// Why a round does not go on: what it found would be taken for deletions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub why: Why,
    pub folder: PathBuf,
    /// Files and directories that were in step.
    pub entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The folder is not there: moved, deleted, or on a disk that is not.
    Missing,
    /// Another folder is in its place.
    Other,
    /// Nothing is left in it.
    Empty,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self.why {
            Why::Missing => "is gone",
            Why::Other => "is not the folder it was",
            Why::Empty => "is empty",
        };
        write!(f, "{} {what}, with {} entries in step: nothing is deleted", self.folder.display(), self.entries)
    }
}

/// What the person says to a [`Refusal`] ([`super::Folder::confirm`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// What is not in the folder was deleted: it is deleted in the store too.
    Deleted,
    /// This is the folder from now on; what is not in it comes from the store again.
    FetchAgain,
}

enum Known {
    /// The very folder.
    Same,
    /// By its mark or its contents alone.
    Marked,
    Other,
}

/// Makes the folder of a state that never had one; later a folder that is not there stays so.
pub(super) fn set_up(root: &Path, state: &State) -> Result<()> {
    if state.meta("folder_mark")?.is_none() && state.base()?.is_empty() {
        fs::create_dir_all(root)?;
    }
    Ok(())
}

/// The folder as it is now and what both sides last agreed on – or why nothing may be concluded from it.
pub(super) fn look(
    root: &Path,
    state: &mut State,
    confirmed: Option<Confirm>,
) -> Result<(BTreeMap<RelPath, Local>, BTreeMap<RelPath, Base>)> {
    let mut base = state.base()?;
    let entries = base.len();
    let refuse = |why| Err(Error::Refused(Refusal { why, folder: root.to_owned(), entries }));
    let found = match place(root)? {
        Some(found) => found,
        None if confirmed.is_some() => {
            fs::create_dir_all(root)?;
            place(root)?.unwrap_or_default()
        }
        None => return refuse(Why::Missing),
    };
    let local = scan(root)?;
    // Unmounted, or replaced, while it was read.
    if place(root)?.as_ref() != Some(&found) {
        return refuse(Why::Missing);
    }
    let known = known(root, state, &found, &base, &local)?;
    if confirmed.is_none() {
        if matches!(known, Known::Other) {
            return refuse(Why::Other);
        }
        let counts = |path: &RelPath| !LEFT_BY_SYSTEMS.contains(&path.as_str());
        if base.keys().any(counts) && !local.keys().any(counts) {
            return refuse(Why::Empty);
        }
    }
    let again = match confirmed {
        Some(Confirm::Deleted) => false,
        Some(Confirm::FetchAgain) => true,
        None => matches!(known, Known::Marked),
    };
    if again {
        base.retain(|path, entry| {
            // An older content must not go over what the store has: as if never seen, both are kept.
            let Some(here) = local.get(path).filter(|here| plan::unchanged(here, &entry.local)) else { return false };
            // Ids of another file system would show moves that were none.
            entry.local = *here;
            true
        });
        // Kept before the folder is known by its new id: a break in between leaves nothing to be taken for deleted.
        state.set_base(&base)?;
    }
    remember(root, state, &found)?;
    Ok((local, base))
}

/// The folder's id on its file system and the time it was made, as far as they are told; `None` if there is none.
fn place(root: &Path) -> Result<Option<String>> {
    let meta = match fs::metadata(root) {
        Ok(meta) if meta.is_dir() => meta,
        Ok(_) => return Ok(None),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let made = meta.created().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map_or(0, |t| t.as_nanos());
    let id = super::file_id(&meta);
    Ok(Some(if (id, made) == (0, 0) { String::new() } else { format!("{id} {made}") }))
}

fn known(
    root: &Path,
    state: &State,
    found: &str,
    base: &BTreeMap<RelPath, Base>,
    local: &BTreeMap<RelPath, Local>,
) -> Result<Known> {
    let Some(mark) = state.meta("folder_mark")? else {
        // Looked at for the first time.
        return Ok(Known::Same);
    };
    let before = state.meta("folder_place")?.unwrap_or_default();
    if !before.is_empty() && before == found {
        return Ok(Known::Same);
    }
    if marks(root)?.lines().any(|line| line == mark) {
        return Ok(Known::Marked);
    }
    // Neither told by the file system nor to be marked: by what is in it.
    let shares = || base.keys().any(|path| local.contains_key(path));
    Ok(if before.is_empty() && found.is_empty() && shares() { Known::Marked } else { Known::Other })
}

/// What the folder's mark says; nothing where there is none.
fn marks(root: &Path) -> Result<String> {
    let mut text = Vec::new();
    match fs::File::open(root.join(MARK)) {
        Ok(file) => file.take(MARK_SIZE).read_to_end(&mut text)?,
        Err(error) if error.kind() == ErrorKind::NotFound => 0,
        Err(error) => return Err(error.into()),
    };
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// Notes the folder's id, and leaves the state's mark in it – beside those of others, where several keep it in step.
fn remember(root: &Path, state: &State, found: &str) -> Result<()> {
    let mark = match state.meta("folder_mark")? {
        Some(mark) => mark,
        None => {
            let mark = kernoid_crypt::secret::token_of(16).map_err(|_| Error::State("no randomness".into()))?;
            state.set_meta("folder_mark", &mark)?;
            mark
        }
    };
    // A folder that cannot be written to is known by its id alone.
    if marks(root).is_ok_and(|text| !text.lines().any(|line| line == mark)) {
        let _ = write_mark(root, &mark);
    }
    if state.meta("folder_place")?.as_deref() != Some(found) {
        state.set_meta("folder_place", found)?;
    }
    Ok(())
}

fn write_mark(root: &Path, mark: &str) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new().append(true).create(true).open(root.join(MARK))?;
    if file.metadata()?.len() == 0 {
        writeln!(file, "# kernoid knows this folder by this file; without it a restored copy is not recognised.")?;
    }
    writeln!(file, "{mark}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{
        Folder,
        plan::{Action, Remote},
        stat,
    };

    struct Case {
        work: PathBuf,
        remote: BTreeMap<RelPath, Remote>,
    }

    impl Case {
        /// A folder with `D/a.txt`, `D/b.txt` and `c.txt`, in step with a store that has the same.
        fn new(name: &str) -> Case {
            let work = std::env::temp_dir().join(format!("kernoid-sync-home-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&work);
            fs::create_dir_all(work.join("f/D")).unwrap();
            for path in ["D/a.txt", "D/b.txt", "c.txt"] {
                fs::write(work.join("f").join(path), path).unwrap();
            }
            let node = |id: u32, directory: bool| Remote {
                id: id.to_string(),
                directory,
                blob: (!directory).then(|| format!("b{id}")),
                size: 7,
                vault: None,
            };
            let remote = [("D", 1, true), ("D/a.txt", 2, false), ("D/b.txt", 3, false), ("c.txt", 4, false)]
                .map(|(path, id, directory)| (path.to_owned(), node(id, directory)));
            let case = Case { work, remote: remote.into() };
            let mut folder = case.open();
            folder.look().unwrap();
            let base = case.remote.iter().map(|(path, remote)| {
                let local = stat(&case.root().join(path)).unwrap();
                (path.clone(), Base { remote: remote.clone(), local })
            });
            folder.state.set_base(&base.collect()).unwrap();
            case
        }

        fn root(&self) -> PathBuf {
            self.work.join("f")
        }

        fn open(&self) -> Folder {
            Folder::open(self.root(), "store", &self.work.join("state.db")).unwrap()
        }

        /// What a round would do, or why it does nothing.
        fn round(&self, folder: &mut Folder) -> std::result::Result<Vec<Action>, Why> {
            match folder.look() {
                Ok((local, base)) => Ok(plan::plan(&base, &self.remote, &local)),
                Err(Error::Refused(refusal)) => {
                    assert_eq!(refusal.folder, self.root());
                    Err(refusal.why)
                }
                Err(error) => panic!("{error}"),
            }
        }
    }

    impl Drop for Case {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.work);
        }
    }

    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), &target).unwrap();
                let modified = entry.metadata().unwrap().modified().unwrap();
                fs::File::options().write(true).open(&target).unwrap().set_modified(modified).unwrap();
            }
        }
    }

    fn deletes(actions: &[Action]) -> bool {
        actions.iter().any(|action| matches!(action, Action::DeleteRemote { .. } | Action::MoveRemote { .. }))
    }

    #[test]
    fn a_folder_that_is_gone_deletes_nothing_and_is_not_made_again() {
        let case = Case::new("gone");
        fs::rename(case.root(), case.work.join("elsewhere")).unwrap();
        let mut folder = case.open();
        assert_eq!(case.round(&mut folder), Err(Why::Missing));
        assert!(!case.root().exists());
        // A disk that is back: as if nothing had been.
        fs::rename(case.work.join("elsewhere"), case.root()).unwrap();
        assert_eq!(case.round(&mut folder), Ok(vec![]));
    }

    #[test]
    fn an_empty_place_where_the_folder_was_deletes_nothing() {
        let case = Case::new("place");
        fs::rename(case.root(), case.work.join("elsewhere")).unwrap();
        fs::create_dir(case.root()).unwrap();
        assert_eq!(case.round(&mut case.open()), Err(Why::Other));
        // Asked again, the answer is the same.
        assert_eq!(case.round(&mut case.open()), Err(Why::Other));
    }

    #[test]
    fn another_folder_in_its_place_deletes_nothing() {
        let case = Case::new("other");
        fs::rename(case.root(), case.work.join("elsewhere")).unwrap();
        fs::create_dir(case.root()).unwrap();
        fs::write(case.root().join("something.txt"), "else").unwrap();
        assert_eq!(case.round(&mut case.open()), Err(Why::Other));
    }

    #[test]
    fn a_folder_emptied_waits_for_a_word() {
        let case = Case::new("emptied");
        fs::remove_dir_all(case.root().join("D")).unwrap();
        fs::remove_file(case.root().join("c.txt")).unwrap();
        fs::write(case.root().join(".DS_Store"), "").unwrap();
        let mut folder = case.open();
        assert_eq!(case.round(&mut folder), Err(Why::Empty));
        folder.confirm(Confirm::Deleted);
        let actions = case.round(&mut folder).unwrap();
        assert_eq!(actions.iter().filter(|a| matches!(a, Action::DeleteRemote { .. })).count(), 2, "{actions:?}");
        // The word was for one round.
        assert_eq!(case.round(&mut folder), Err(Why::Empty));
        // The other word: everything comes again.
        folder.confirm(Confirm::FetchAgain);
        let actions = case.round(&mut folder).unwrap();
        assert!(!deletes(&actions));
        assert_eq!(actions.iter().filter(|a| matches!(a, Action::Download { .. })).count(), 3, "{actions:?}");
        // Broken off here, the next round goes on with it.
        assert!(!deletes(&case.round(&mut case.open()).unwrap()));
    }

    #[test]
    fn a_folder_gone_for_good_can_be_filled_again() {
        let case = Case::new("again");
        fs::remove_dir_all(case.root()).unwrap();
        let mut folder = case.open();
        assert_eq!(case.round(&mut folder), Err(Why::Missing));
        folder.confirm(Confirm::FetchAgain);
        let actions = case.round(&mut folder).unwrap();
        assert!(case.root().is_dir() && !deletes(&actions) && actions.len() == 4, "{actions:?}");
    }

    #[test]
    fn a_healthy_folder_goes_on_deletions_and_all() {
        let case = Case::new("healthy");
        assert_eq!(case.round(&mut case.open()), Ok(vec![]));
        fs::remove_file(case.root().join("c.txt")).unwrap();
        let gone = Action::DeleteRemote { path: "c.txt".into(), id: "4".into() };
        assert_eq!(case.round(&mut case.open()), Ok(vec![gone.clone()]));
        // Its mark deleted, it is still known, and marked again.
        fs::remove_file(case.root().join(MARK)).unwrap();
        assert_eq!(case.round(&mut case.open()), Ok(vec![gone]));
        assert!(case.root().join(MARK).exists());
    }

    #[test]
    fn a_backup_restored_is_known_and_what_it_lacks_is_fetched() {
        let case = Case::new("backup");
        copy(&case.root(), &case.work.join("backup"));
        fs::remove_file(case.work.join("backup/D/b.txt")).unwrap();
        fs::remove_dir_all(case.root()).unwrap();
        copy(&case.work.join("backup"), &case.root());
        let fetched = Action::Download { path: "D/b.txt".into(), id: "3".into(), blob: "b3".into() };
        assert_eq!(case.round(&mut case.open()), Ok(vec![fetched.clone()]));
        // The round broke off: the next one, which knows the folder, does not take it for deleted either.
        assert_eq!(case.round(&mut case.open()), Ok(vec![fetched]));
    }

    #[test]
    fn what_a_backup_has_of_old_goes_over_nothing() {
        let mut case = Case::new("backup-old");
        fs::write(case.root().join("c.txt"), "of old").unwrap();
        // In step again before the disk broke: the state knows newer contents than the backup has.
        copy(&case.root(), &case.work.join("backup"));
        fs::write(case.root().join("c.txt"), "of today").unwrap();
        let mut folder = case.open();
        folder.look().unwrap();
        case.remote.get_mut("c.txt").unwrap().blob = Some("b5".into());
        let mut base = folder.state.base().unwrap();
        let local = stat(&case.root().join("c.txt")).unwrap();
        base.insert("c.txt".into(), Base { remote: case.remote["c.txt"].clone(), local });
        folder.state.set_base(&base).unwrap();
        drop(folder);
        fs::remove_dir_all(case.root()).unwrap();
        copy(&case.work.join("backup"), &case.root());
        let both = vec![
            Action::KeepLocalCopy("c.txt".into()),
            Action::Download { path: "c.txt".into(), id: "4".into(), blob: "b5".into() },
        ];
        assert_eq!(case.round(&mut case.open()), Ok(both.clone()));
        assert_eq!(case.round(&mut case.open()), Ok(both), "after a break, too");
    }

    #[test]
    fn two_states_know_one_folder() {
        let case = Case::new("two");
        let mut other = Folder::open(case.root(), "other", &case.work.join("other.db")).unwrap();
        other.look().unwrap();
        copy(&case.root(), &case.work.join("copy"));
        fs::remove_dir_all(case.root()).unwrap();
        copy(&case.work.join("copy"), &case.root());
        assert_eq!(case.round(&mut case.open()), Ok(vec![]));
        other.look().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_read_ends_the_round() {
        use std::os::unix::fs::PermissionsExt;
        let case = Case::new("unreadable");
        let at = case.root().join("D");
        fs::set_permissions(&at, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads everything.
        let readable = fs::read_dir(&at).is_ok();
        let result = case.open().look();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(readable || matches!(result, Err(Error::Io(_))));
    }

    #[test]
    fn the_mark_is_not_part_of_the_folder() {
        let case = Case::new("mark");
        assert!(case.root().join(MARK).exists());
        assert!(!scan(&case.root()).unwrap().contains_key(MARK));
        assert!(!crate::sync::Names::default().usable(MARK));
    }
}
