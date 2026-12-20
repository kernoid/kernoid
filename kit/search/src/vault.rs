// SPDX-License-Identifier: MIT
//! kernoid's vaults on spaces as documents (KPR 0017, 3.1): every directory and file of a vault, by name and path, a
//! text file also by its content – the source and the indexer in one ([`Vault`]).
//!
//! A document's id is `<space>/<stream>` (as [`crate::spaces::id`]), its scope the vault's space. Fields: `name`
//! (high), `path` – the names of the directories it lies in – (normal), `content` (low, text files up to
//! [`MAX_CONTENT`]). Facets: `kind` (`file`, `directory`), `type` (the media type), `trashed` (`yes`, `no`). Its date is
//! the newest version's time of change.
//!
//! A round first compares the digest of the space's streams with the cursor: a vault that did not change costs one
//! query. Otherwise the vault is walked and every entry gets a stamp of its name, place, state and version – only
//! those whose stamp changed are read again. When a vault is deleted or left, [`crate::Index::remove_scope`] with its
//! space removes it from the index (a round of a [`crate::spaces::StreamSource`] does too).

use std::cell::RefCell;
use std::collections::BTreeMap;

use kernoid_base::{Sha256Hash, SpaceId};
use kernoid_spaces::streams::Streams;
use kernoid_spaces::vault::Entry;

use crate::source::{Change, Changes, Document, Field, Indexer, Source, SourceError, Weight};
use crate::{IndexError, Language, query};

/// The largest file whose content is indexed, in bytes.
pub const MAX_CONTENT: u64 = 1 << 20;

/// What a walk found of an entry.
#[derive(Debug, Clone)]
struct Found {
    entry: Entry,
    path: Vec<String>,
}

/// A vault of a device, to be indexed.
#[derive(Debug)]
pub struct Vault<'a> {
    streams: &'a Streams,
    space: SpaceId,
    /// The language of names and contents; `None`: every language of the index.
    language: Option<Language>,
    found: RefCell<BTreeMap<String, Found>>,
}

impl<'a> Vault<'a> {
    pub fn new(streams: &'a Streams, space: SpaceId, language: Option<Language>) -> Self {
        Vault { streams, space, language, found: RefCell::new(BTreeMap::new()) }
    }

    /// The scope of the vault's documents: its space.
    pub fn scope(&self) -> &str {
        self.space.as_str()
    }

    fn walk(&self) -> Result<BTreeMap<String, Found>, SourceError> {
        let failed = |e: kernoid_spaces::SyncError| SourceError(e.to_string());
        let mut out = BTreeMap::new();
        let mut pending: Vec<(Option<kernoid_crypt::stream::StreamId>, Vec<String>)> = vec![(None, Vec::new())];
        while let Some((directory, path)) = pending.pop() {
            for entry in kernoid_spaces::vault::list(self.streams, &self.space, directory).map_err(failed)? {
                let stream = kernoid_spaces::vault::stream_id(&entry.id).map_err(failed)?;
                if entry.directory && out.len() < 1_000_000 {
                    let mut below = path.clone();
                    below.push(entry.name.clone());
                    pending.push((Some(stream.clone()), below));
                }
                out.insert(crate::spaces::id(&self.space, &stream), Found { entry, path: path.clone() });
            }
        }
        Ok(out)
    }
}

fn stamp(found: &Found) -> String {
    let e = &found.entry;
    let text =
        serde_json::json!([e.name, e.directory, e.trashed, found.path, e.version, e.modified, e.media_type, e.size]);
    Sha256Hash::of(text.to_string().as_bytes()).to_string()
}

impl Source for Vault<'_> {
    /// The digest of the space's streams when the vault was last walked.
    type Cursor = String;

    fn changes(&self, cursor: Option<&String>, _limit: usize) -> Result<Changes<String>, SourceError> {
        if !self.streams.has_space(&self.space).map_err(|e| SourceError(e.to_string()))? {
            // The vault is gone from the device: so is everything of it.
            return Ok(Changes {
                changes: vec![],
                cursor: String::new(),
                more: false,
                complete: vec![self.scope().into()],
            });
        }
        let (_, digest) = crate::spaces::stamps(self.streams, &self.space)?;
        if cursor == Some(&digest) {
            return Ok(Changes { changes: vec![], cursor: digest, more: false, complete: vec![] });
        }
        let found = self.walk()?;
        let changes = found.iter().map(|(id, f)| Change { id: id.clone(), stamp: Some(stamp(f)) }).collect();
        *self.found.borrow_mut() = found;
        Ok(Changes { changes, cursor: digest, more: false, complete: vec![self.scope().into()] })
    }
}

/// Whether a file's content is text to index, by its media type or name.
fn is_text(entry: &Entry) -> bool {
    let media = entry.media_type.as_deref().unwrap_or_default().to_ascii_lowercase();
    if media.starts_with("text/")
        || ["application/json", "application/xml", "application/javascript", "application/x-yaml", "application/toml"]
            .iter()
            .any(|m| media.starts_with(m))
        || media.ends_with("+xml")
        || media.ends_with("+json")
    {
        return true;
    }
    let extension = entry.name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    [
        "txt", "md", "markdown", "csv", "tsv", "json", "xml", "html", "htm", "yaml", "yml", "toml", "ini", "log",
        "ics", "vcf", "eml", "rst", "tex", "rs", "py", "js", "ts", "sh", "c", "h", "java", "go", "kt", "swift", "dart",
        "sql", "css", "svg",
    ]
    .contains(&extension.as_str())
}

impl Indexer for Vault<'_> {
    fn document(&self, id: &str) -> Result<Option<Document>, IndexError> {
        let Some(found) = self.found.borrow().get(id).cloned() else { return Ok(None) };
        let entry = &found.entry;
        let mut fields = vec![Field::new("name", entry.name.clone(), Weight::High, self.language)];
        if !found.path.is_empty() {
            fields.push(Field::new("path", found.path.join(" / "), Weight::Normal, self.language));
        }
        if !entry.directory && entry.size <= MAX_CONTENT && is_text(entry) {
            let (_, stream) =
                crate::spaces::parse_id(id).ok_or_else(|| IndexError::Indexer(format!("not an id: {id}")))?;
            // Content the device does not have (an original not loaded) or that is not UTF-8: indexed by name alone.
            if let Ok(bytes) = kernoid_spaces::vault::read_file(self.streams, &self.space, &stream)
                && let Ok(text) = String::from_utf8(bytes)
            {
                fields.push(Field::new("content", text, Weight::Low, self.language));
            }
        }
        let mut facets = vec![
            ("kind".to_owned(), if entry.directory { "directory" } else { "file" }.to_owned()),
            ("trashed".to_owned(), if entry.trashed { "yes" } else { "no" }.to_owned()),
        ];
        if let Some(media) = &entry.media_type {
            facets.push(("type".to_owned(), media.clone()));
        }
        Ok(Some(Document {
            id: id.to_owned(),
            scope: self.scope().to_owned(),
            fields,
            facets,
            date: entry.modified.as_deref().and_then(query::instant),
        }))
    }
}
