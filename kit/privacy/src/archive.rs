// SPDX-License-Identifier: MIT
//! The export archive (KPR 0020, 4.2): one ZIP with every holder's entries below a directory of the holder's name and,
//! at the top, `manifest.json` – every entry with its size and SHA-256, the holders asked, what each kept back and why.
//! The manifest is canonical JSON, so that its hash names it; a server signs it into an evidence package (KPR 0015),
//! a device may hand it over as it is. Devices write the same format from their spaces.

use std::io::{self, Read, Write};

use jiff::Timestamp;
use kernoid_base::to_canonical_vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    holder::{ArchiveWriter, DataKind, HeldBack},
    zip::ZipWriter,
};

/// The name of the manifest in the archive.
pub const MANIFEST: &str = "manifest.json";
/// How many bytes of a name an entry's path keeps.
const MAX_NAME: usize = 180;

/// Paths for entries named by what a person named: mailboxes, calendars, scripts. Each part is made one that every
/// system can unpack, and two entries never get the same path.
#[derive(Debug, Default)]
pub struct Paths(std::collections::BTreeSet<String>);

impl Paths {
    /// `<directory>/<name><extension>`, with a number behind the name if that is taken.
    pub fn take(&mut self, directory: &str, name: &str, extension: &str) -> String {
        let name = file_name(name);
        let mut path = format!("{directory}/{name}{extension}");
        let mut number = 2;
        // Compared without case: some systems do not tell the two apart either.
        while !self.0.insert(path.to_lowercase()) {
            path = format!("{directory}/{name} ({number}){extension}");
            number += 1;
        }
        path
    }
}

/// `name` as one part of a path.
fn file_name(name: &str) -> String {
    let mut out: String =
        name.chars().map(|c| if c.is_control() || "/\\<>:\"|?*".contains(c) { '_' } else { c }).collect();
    let mut end = out.len().min(MAX_NAME);
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    out.truncate(end);
    match out.trim_end_matches(['.', ' ']) {
        "" => "_".to_owned(),
        kept => kept.to_owned(),
    }
}

/// The manifest's `type`.
pub const TYPE: &str = "kernoid-export";

/// One entry of the archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    /// SHA-256 of the entry's bytes, lower-case hexadecimal.
    pub sha256: String,
}

/// One holder asked for its entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderReport {
    pub name: String,
    /// What it keeps (its inventory).
    pub kinds: Vec<DataKind>,
    /// What it kept back from the export, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<HeldBack>,
    /// Why it could not give its entries, when it could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What an archive holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(rename = "type")]
    pub kind: String,
    pub version: u32,
    /// The subject as the exporter names it (a server names the subject by its id in the tenant).
    pub subject: String,
    pub created: Timestamp,
    pub holders: Vec<HolderReport>,
    pub entries: Vec<Entry>,
}

/// Checks an export archive whole: it reads, its manifest is canonical and of a type kernoid knows, and its entries are
/// exactly those the manifest lists, each with its size and SHA-256. Returns the manifest – whose hash
/// ([`hash_hex`](crate::erasable::hash_hex) of [`Manifest::to_canonical`]) an evidence package signs.
pub fn verify(archive: &[u8]) -> Result<Manifest, String> {
    let entries = crate::zip::read::entries(archive)?;
    // The manifest is written last, once every entry is known.
    let (manifest_entry, rest) = entries.split_last().ok_or("an empty archive")?;
    if manifest_entry.name != MANIFEST {
        return Err("the manifest is not the last entry".into());
    }
    let manifest = Manifest::read(&manifest_entry.content)?;
    if manifest.to_canonical() != manifest_entry.content {
        return Err("the manifest is not canonical".into());
    }
    if rest.len() != manifest.entries.len() {
        return Err("the archive holds other entries than the manifest lists".into());
    }
    for (entry, listed) in rest.iter().zip(&manifest.entries) {
        if entry.name != listed.path || !manifest.check(&entry.name, &entry.content) {
            return Err(format!("{}: not as the manifest lists it", entry.name));
        }
    }
    Ok(manifest)
}

impl Manifest {
    /// The canonical bytes, as they stand in the archive.
    pub fn to_canonical(&self) -> Vec<u8> {
        // Sizes are below 2^53 for any archive that exists; a larger one would not be canonical JSON.
        to_canonical_vec(self).unwrap_or_default()
    }

    /// Reads a manifest; refuses one of another type or version.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if manifest.kind != TYPE || manifest.version != 1 {
            return Err(format!("not a manifest kernoid knows: {} {}", manifest.kind, manifest.version));
        }
        Ok(manifest)
    }

    /// Whether `bytes` are the entry `path` as the manifest lists it.
    pub fn check(&self, path: &str, bytes: &[u8]) -> bool {
        self.entries.iter().any(|entry| {
            entry.path == path
                && entry.size == bytes.len() as u64
                && entry.sha256 == kernoid_codec::hex::encode(Sha256::digest(bytes))
        })
    }
}

/// An export archive being written: holders write their entries through [`ArchiveWriter`] after
/// [`begin`](ExportWriter::begin); [`finish`](ExportWriter::finish) adds the manifest.
pub struct ExportWriter<W: Write> {
    zip: ZipWriter<W>,
    manifest: Manifest,
    /// The directory of the holder writing now.
    current: Option<String>,
    /// The entry being written in pieces: its path, its size and hash so far.
    open: Option<(String, u64, Sha256)>,
}

impl<W: Write> std::fmt::Debug for ExportWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportWriter").field("manifest", &self.manifest).finish_non_exhaustive()
    }
}

impl<W: Write + Send> ExportWriter<W> {
    pub fn new(out: W, subject: impl Into<String>, created: Timestamp) -> Self {
        ExportWriter {
            zip: ZipWriter::new(out, created),
            manifest: Manifest {
                kind: TYPE.to_owned(),
                version: 1,
                subject: subject.into(),
                created,
                holders: Vec::new(),
                entries: Vec::new(),
            },
            current: None,
            open: None,
        }
    }

    /// The next holder's entries follow, below the directory `name`.
    pub fn begin(&mut self, name: &str, kinds: Vec<DataKind>) {
        self.manifest.holders.push(HolderReport { name: name.to_owned(), kinds, held: Vec::new(), error: None });
        self.current = Some(name.to_owned());
    }

    /// The current holder kept this back.
    pub fn held(&mut self, held: HeldBack) {
        if let Some(report) = self.manifest.holders.last_mut() {
            report.held.push(held);
        }
    }

    /// The current holder could not give its entries. One it was writing in pieces ends where it is, listed as what it
    /// holds.
    pub fn failed(&mut self, error: impl Into<String>) {
        if self.open.is_some() {
            // Writing to the archive failed too, then: `finish` says so.
            let _ = ArchiveWriter::end(self);
        }
        if let Some(report) = self.manifest.holders.last_mut() {
            report.error = Some(error.into());
        }
    }

    fn path(&self, path: &str) -> io::Result<String> {
        let holder = self.current.as_deref().ok_or_else(|| io::Error::other("an entry before the first holder"))?;
        Ok(format!("{holder}/{path}"))
    }

    /// Writes the manifest; gives the writer and the manifest back.
    pub fn finish(mut self) -> io::Result<(W, Manifest)> {
        self.zip.add(MANIFEST, &self.manifest.to_canonical())?;
        Ok((self.zip.finish()?, self.manifest))
    }
}

impl<W: Write + Send> ArchiveWriter for ExportWriter<W> {
    fn entry(&mut self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let path = self.path(path)?;
        self.zip.add(&path, bytes)?;
        self.manifest.entries.push(Entry {
            path,
            size: bytes.len() as u64,
            sha256: kernoid_codec::hex::encode(Sha256::digest(bytes)),
        });
        Ok(())
    }

    fn entry_from(&mut self, path: &str, reader: &mut dyn Read) -> io::Result<()> {
        let path = self.path(path)?;
        let mut hash = Sha256::new();
        let size = self.zip.add_from_with(&path, reader, |piece| hash.update(piece))?;
        self.manifest.entries.push(Entry { path, size, sha256: kernoid_codec::hex::encode(hash.finalize()) });
        Ok(())
    }

    fn start(&mut self, path: &str) -> io::Result<()> {
        let path = self.path(path)?;
        self.zip.start(&path)?;
        self.open = Some((path, 0, Sha256::new()));
        Ok(())
    }

    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        let (_, size, hash) = self.open.as_mut().ok_or_else(|| io::Error::other("no entry was started"))?;
        *size += bytes.len() as u64;
        hash.update(bytes);
        self.zip.push(bytes)
    }

    fn end(&mut self) -> io::Result<()> {
        let (path, size, hash) = self.open.take().ok_or_else(|| io::Error::other("no entry was started"))?;
        self.zip.end()?;
        self.manifest.entries.push(Entry { path, size, sha256: kernoid_codec::hex::encode(hash.finalize()) });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holder::Location;

    #[test]
    fn paths_are_safe_and_never_the_same() {
        let mut paths = Paths::default();
        assert_eq!(paths.take("mail", "Inbox", ".mbox"), "mail/Inbox.mbox");
        assert_eq!(paths.take("mail", "INBOX", ".mbox"), "mail/INBOX (2).mbox");
        assert_eq!(paths.take("mail", "../../etc", ""), "mail/.._.._etc");
        assert_eq!(paths.take("mail", "..", ""), "mail/_");
        assert_eq!(paths.take("mail", "a\\b\0c", ""), "mail/a_b_c");
        assert!(paths.take("mail", &"ä".repeat(400), "").len() <= 5 + MAX_NAME);
    }

    #[test]
    fn the_manifest_lists_every_entry() {
        let created: Timestamp = "2026-12-19T12:00:00Z".parse().unwrap();
        let mut export = ExportWriter::new(Vec::new(), "tenant/account", created);
        let kind = DataKind {
            kind: "identity.account".into(),
            purpose: "logging in".into(),
            basis: "the account".into(),
            location: Location::Server,
            retention: "while the account exists".into(),
        };
        export.begin("identity", vec![kind]);
        export.entry("account.json", b"{}").unwrap();
        export.held(HeldBack { kind: "identity.audit".into(), reason: "kept for the audit log".into(), until: None });
        export.begin("mail", Vec::new());
        export.entry_from("Inbox.mbox", &mut &b"From x\n\nHallo\n"[..]).unwrap();
        assert!(export.entry("../escape", b"").is_err());
        export.start("Sent.mbox").unwrap();
        export.push(b"From x\n\n").unwrap();
        assert!(export.start("Drafts.mbox").is_err());
        export.push(b"Welt\n").unwrap();
        export.end().unwrap();
        assert!(export.push(b"").is_err());
        let (bytes, manifest) = export.finish().unwrap();
        assert_eq!(manifest.entries.len(), 3);
        assert!(manifest.check("mail/Sent.mbox", b"From x\n\nWelt\n"));
        assert!(manifest.check("identity/account.json", b"{}"));
        assert!(manifest.check("mail/Inbox.mbox", b"From x\n\nHallo\n"));
        assert!(!manifest.check("mail/Inbox.mbox", b"changed"));
        assert_eq!(manifest.holders[0].held.len(), 1);
        assert_eq!(Manifest::read(&manifest.to_canonical()).unwrap(), manifest);
        // The archive ends with the end of central directory record.
        assert_eq!(&bytes[bytes.len() - 22..bytes.len() - 18], &0x0605_4b50u32.to_le_bytes());
        // The archive checks against its own manifest, and not once an entry changed.
        assert_eq!(verify(&bytes).unwrap(), manifest);
        let mut changed = bytes.clone();
        // The first entry is stored (two bytes do not deflate to fewer): its content follows its local header's name.
        let name = b"identity/account.json";
        let at = changed.windows(name.len()).position(|window| window == name).unwrap() + name.len();
        assert_eq!(&changed[at..at + 2], b"{}");
        changed[at + 1] = b']';
        assert!(verify(&changed).is_err());
    }
}
