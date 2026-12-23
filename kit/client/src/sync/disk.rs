// SPDX-License-Identifier: MIT
//! What is done to a folder on disk, the same for a folder in step with a store and with a space: nothing is written
//! through a link, nothing that changed since it was looked at is replaced or deleted, and nothing the scan did not
//! see goes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

use crate::sync::{
    Error, Names, PARTIAL, Result,
    plan::{Local, RelPath},
    stat,
};

/// The longest name file systems take, in bytes.
const NAME: usize = 255;

/// A path in the folder.
pub(super) fn at(root: &Path, path: &str) -> PathBuf {
    path.split('/').fold(root.to_path_buf(), |at, part| at.join(part))
}

/// A path in the folder for writing: nothing on the way may be a link that leads elsewhere.
pub(super) fn inside(root: &Path, path: &str) -> Result<PathBuf> {
    let mut at = root.to_path_buf();
    for part in path.split('/') {
        at.push(part);
        if std::fs::symlink_metadata(&at).is_ok_and(|meta| meta.is_symlink()) {
            return Err(Error::State(format!("{} is a link: nothing is written there", at.display())));
        }
    }
    Ok(at)
}

/// Fails if what is at a path is not what was `seen` there when the round began. Nothing is as good as that: moved
/// away by this round, or by someone else.
pub(super) fn unchanged(at: &Path, seen: Option<&Local>) -> Result<()> {
    match std::fs::symlink_metadata(at) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) if seen == Some(&stat(at)?) => return Ok(()),
        Ok(_) => {}
    }
    Err(Error::State("changed meanwhile".into()))
}

/// Deletes what was seen at a path and below it, and only that: a directory with anything else in it stays. Tells
/// each path that is gone.
pub(super) fn remove(
    root: &Path,
    local: &BTreeMap<RelPath, Local>,
    path: &str,
    mut gone: impl FnMut(&RelPath),
) -> Result<()> {
    let prefix = format!("{path}/");
    for (known, seen) in local.iter().rev().filter(|(known, _)| *known == path || known.starts_with(&prefix)) {
        let at = inside(root, known)?;
        let result = if seen.directory {
            std::fs::remove_dir(&at)
        } else {
            unchanged(&at, Some(seen))?;
            std::fs::remove_file(&at)
        };
        match result {
            Ok(()) => gone(known),
            Err(error) if error.kind() == ErrorKind::NotFound => gone(known),
            // Something the scan did not see, or that came since.
            Err(_) if seen.directory => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Fails if a path leads to something of another name. File systems that tell fewer names apart (letters composed or
/// not, capitals) find it all the same: two directories would become one here, and what is not seen under its own name
/// would be taken as deleted. `known` are the paths found to be called as they should.
pub(super) fn spelled(
    root: &Path,
    local: &BTreeMap<RelPath, Local>,
    known: &mut BTreeSet<RelPath>,
    path: &str,
    same: impl Fn(&str, &str) -> bool,
) -> Result<()> {
    let mut here = String::new();
    for name in path.split('/').filter(|name| !name.is_empty()) {
        let parent = at(root, &here);
        here = if here.is_empty() { name.to_owned() } else { format!("{here}/{name}") };
        if local.contains_key(&here) || known.contains(&here) {
            continue;
        }
        if std::fs::symlink_metadata(at(root, &here)).is_err() {
            return Ok(());
        }
        let found = std::fs::read_dir(parent)?
            .any(|entry| entry.is_ok_and(|entry| entry.file_name().to_str().is_some_and(|other| same(other, name))));
        if !found {
            return Err(Error::State(
                "there is something of nearly the same name, which this disk takes for it".into(),
            ));
        }
        known.insert(here.clone());
    }
    Ok(())
}

/// Whether two files hold the same.
pub(super) fn same_content(one: &Path, other: &Path) -> std::io::Result<bool> {
    let (mut one, mut other) = (File::open(one)?, File::open(other)?);
    if one.metadata()?.len() != other.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (Vec::new(), Vec::new());
    loop {
        a.clear();
        b.clear();
        (&mut one).take(1 << 20).read_to_end(&mut a)?;
        (&mut other).take(1 << 20).read_to_end(&mut b)?;
        if a != b {
            return Ok(false);
        }
        if a.is_empty() {
            return Ok(true);
        }
    }
}

/// Where a download of a file is kept until it is whole: beside it, under a name that says so.
pub(super) fn partial_of(at: &Path) -> PathBuf {
    let name = at.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
    if name.len() + PARTIAL.len() <= NAME {
        return PathBuf::from(format!("{}{PARTIAL}", at.display()));
    }
    let hash = kernoid_base::Sha256Hash::of(name.as_bytes()).hex();
    let start = cut(&name, 100);
    at.with_file_name(format!("{start}-{}{PARTIAL}", &hash[..32]))
}

/// The beginning of a name, of at most so many bytes.
fn cut(name: &str, bytes: usize) -> &str {
    let end = (0..=bytes.min(name.len())).rev().find(|end| name.is_char_boundary(*end)).unwrap_or(0);
    &name[..end]
}

/// `report (conflict 2026-10-30 1412).txt` beside `report.txt` – a name not taken yet, here or elsewhere (`taken`).
pub(super) fn conflict_copy(path: &Path, taken: impl Fn(&Path) -> bool) -> PathBuf {
    let text =
        |part: Option<&std::ffi::OsStr>| part.map(|part| part.to_string_lossy().into_owned()).unwrap_or_default();
    let (stem, extension) = match path.extension() {
        // Longer, it is none.
        Some(extension) if extension.len() <= 32 => {
            (text(path.file_stem()), format!(".{}", extension.to_string_lossy()))
        }
        _ => (text(path.file_name()), String::new()),
    };
    let when = jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H%M").to_string();
    let mut n = 1;
    loop {
        let mark = if n == 1 { format!(" (conflict {when})") } else { format!(" (conflict {when} {n})") };
        let stem = cut(&stem, NAME.saturating_sub(mark.len() + extension.len()));
        let candidate = path.with_file_name(format!("{stem}{mark}{extension}"));
        if std::fs::symlink_metadata(&candidate).is_err() && !taken(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

/// Whether the folder's file system takes names that differ only in case for one – asked with the mark in it; `None`
/// where there is none.
pub(super) fn ignores_case(root: &Path) -> Option<bool> {
    let mark = super::home::MARK;
    std::fs::symlink_metadata(root.join(mark)).ok()?;
    let names = std::fs::read_dir(root).ok()?.flatten().map(|entry| entry.file_name());
    let upper = mark.to_uppercase();
    // Both there: it tells them apart.
    let both = names.filter(|name| name.to_str().is_some_and(|name| name == mark || name == upper)).count() > 1;
    Some(!both && std::fs::symlink_metadata(root.join(upper)).is_ok())
}

impl Names {
    /// A name or path as the folder's file system compares it: names that differ and fold to the same are one there.
    pub(super) fn fold(&self, path: &str) -> String {
        let composed = compose(path);
        if self.ignore_case { composed.to_lowercase() } else { composed }
    }
}

/// Apple's file systems take letters composed or not for the same; elsewhere they are told apart.
pub(super) fn compose(path: &str) -> String {
    if cfg!(target_vendor = "apple") { kernoid_codec::idna::nfc(path) } else { path.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_near_the_limit_have_room_for_what_is_added() {
        for name in [format!("{}.txt", "ä".repeat(125)), "x".repeat(255), format!("a.{}", "y".repeat(253))] {
            let at = Path::new("/f").join(&name);
            for made in [partial_of(&at), conflict_copy(&at, |_| false)] {
                let made = made.file_name().unwrap().to_str().unwrap().to_owned();
                assert!(made.len() <= NAME && made != name, "{made}");
            }
            assert!(partial_of(&at).to_str().unwrap().ends_with(PARTIAL));
        }
        assert_eq!(partial_of(Path::new("/f/a.txt")), Path::new("/f/a.txt.kernoid-part"));
        let twins = ["y", "z"].map(|end| partial_of(&Path::new("/f").join(format!("{}{end}", "x".repeat(250)))));
        assert_ne!(twins[0], twins[1]);
    }
}
