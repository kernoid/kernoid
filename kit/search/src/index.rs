// SPDX-License-Identifier: MIT
//! The index in the device's database (RFC 0017, 7).
//!
//! | Table | Holds |
//! |---|---|
//! | `search_meta` | per index: its format, languages, the classes its fields were seen in, the cursor (JSON) |
//! | `search_docs` | rowid, index, id, scope, stamp, date |
//! | `search_fields` | the fields' texts as given, for snippets |
//! | `search_facets` | rowid of the document, name, value, value folded |
//! | `search_text` | FTS5, contentless (`contentless_delete`): per weight class a column of folded words and one of stems |
//!
//! FTS5's `unicode61` tokenizer gets text kernoid has cut, folded and stemmed already – words separated by spaces, of
//! letters, digits and marks only (`categories 'L* N* Co M*'`), fields of one class kept apart by a private-use
//! character no word holds. Phrases and prefixes match the words, terms also the stems.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value};
use serde::{Deserialize, Serialize};

use crate::query::{ClauseKind, Query, date_range};
use crate::source::{Changes, Document, Indexer, Source, Weight};
use crate::{IndexError, Language, text};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS search_meta (
    name TEXT PRIMARY KEY,
    format INTEGER NOT NULL,
    languages TEXT NOT NULL,
    fields TEXT NOT NULL DEFAULT '{}',
    cursor TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS search_docs (
    rowid INTEGER PRIMARY KEY,
    idx TEXT NOT NULL,
    id TEXT NOT NULL,
    scope TEXT NOT NULL,
    stamp TEXT NOT NULL,
    date INTEGER,
    UNIQUE (idx, id)
) STRICT;
CREATE INDEX IF NOT EXISTS search_docs_scope ON search_docs (idx, scope);
CREATE TABLE IF NOT EXISTS search_fields (
    doc INTEGER NOT NULL,
    field TEXT NOT NULL,
    weight TEXT NOT NULL,
    language TEXT,
    text TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS search_fields_doc ON search_fields (doc);
CREATE TABLE IF NOT EXISTS search_facets (
    doc INTEGER NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    folded TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS search_facets_value ON search_facets (name, folded);
CREATE INDEX IF NOT EXISTS search_facets_doc ON search_facets (doc);
CREATE VIRTUAL TABLE IF NOT EXISTS search_text USING fts5(
    high_w, high_s, normal_w, normal_s, low_w, low_s,
    content = '', contentless_delete = 1,
    tokenize = \"unicode61 remove_diacritics 0 categories 'L* N* Co M*'\"
);
";

/// Between the fields of one class, so that no phrase runs from one into the next.
const FIELD_GAP: &str = "\u{E000}";

/// The longest a field's text is indexed, in bytes; beyond, it is cut.
pub const MAX_FIELD: usize = 1 << 20;

/// The order hits come in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Sort {
    /// Best matches first (BM25 over the weighted columns), then the newest.
    #[default]
    Rank,
    DateNewest,
    DateOldest,
}

/// What to search and how much to give back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SearchOptions {
    /// The scopes to search; none: all.
    pub scopes: Vec<String>,
    pub limit: usize,
    pub offset: usize,
    pub sort: Sort,
    /// The facets to count values of over all hits.
    pub facets: Vec<String>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions { scopes: Vec::new(), limit: 20, offset: 0, sort: Sort::Rank, facets: Vec::new() }
    }
}

/// A piece of a field's text around a match; `marks` are the matched words' bytes in `text`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snippet {
    pub field: String,
    pub text: String,
    pub marks: Vec<(usize, usize)>,
    /// Whether text was left out before or after it.
    pub cut_before: bool,
    pub cut_after: bool,
}

/// A document found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hit {
    pub id: String,
    pub scope: String,
    /// Higher is better; 0 when the query has no words.
    pub rank: f64,
    pub date: Option<i64>,
    pub snippets: Vec<Snippet>,
}

/// A page of hits: the total and the facets' counts are over every hit that passed.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Results {
    pub hits: Vec<Hit>,
    pub total: u64,
    pub facets: BTreeMap<String, Vec<(String, u64)>>,
}

/// What one round did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Round {
    pub indexed: usize,
    pub removed: usize,
    pub unchanged: usize,
    /// Whether more changes wait: call [`Index::update`] again.
    pub more: bool,
}

/// An index in the device's database.
#[derive(Debug)]
pub struct Index<'db> {
    db: &'db Connection,
    name: String,
    languages: Vec<Language>,
    /// The classes each field was seen in.
    fields: RefCell<BTreeMap<String, BTreeSet<Weight>>>,
}

fn languages_text(languages: &[Language]) -> String {
    languages.iter().map(|l| l.code()).collect::<Vec<_>>().join(",")
}

/// Runs `work` in a savepoint: all of it or nothing, also inside a transaction of the caller.
fn atomically<T>(db: &Connection, work: impl FnOnce() -> Result<T, IndexError>) -> Result<T, IndexError> {
    db.execute_batch("SAVEPOINT kernoid_search")?;
    match work() {
        Ok(value) => {
            db.execute_batch("RELEASE kernoid_search")?;
            Ok(value)
        }
        Err(error) => {
            db.execute_batch("ROLLBACK TO kernoid_search; RELEASE kernoid_search")?;
            Err(error)
        }
    }
}

fn quote(word: &str) -> String {
    format!("\"{}\"", word.replace('"', "\"\""))
}

/// The words and stems a query term or phrase asks for.
#[derive(Debug, Default)]
struct Wanted {
    exact: HashSet<String>,
    prefixes: Vec<String>,
    stems: HashSet<String>,
}

impl<'db> Index<'db> {
    /// The index `name` in `db`, made if it is not there; one of another `format` or other `languages` is emptied, its
    /// cursor forgotten – the next rounds build it anew.
    pub fn open(db: &'db Connection, name: &str, format: u32, languages: &[Language]) -> Result<Self, IndexError> {
        // What is removed is overwritten, not left in free pages: the index holds the plaintext of encrypted data.
        db.execute_batch("PRAGMA secure_delete = ON")?;
        db.execute_batch(SCHEMA)?;
        // FTS5 removes a deleted document's words from its segments, instead of marking them deleted (a setting of the
        // table, kept with it).
        db.execute("INSERT INTO search_text (search_text, rank) VALUES ('secure-delete', 1)", [])?;
        let mut languages = languages.to_vec();
        languages.sort();
        languages.dedup();
        let index = Index { db, name: name.to_owned(), languages, fields: RefCell::new(BTreeMap::new()) };
        let stored: Option<(i64, String, String)> = db
            .query_row("SELECT format, languages, fields FROM search_meta WHERE name = ?1", [name], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let wanted = languages_text(&index.languages);
        match stored {
            Some((f, l, fields)) if f == i64::from(format) && l == wanted => {
                *index.fields.borrow_mut() = serde_json::from_str(&fields).unwrap_or_default();
            }
            Some(_) => {
                atomically(db, || {
                    index.clear()?;
                    db.execute(
                        "UPDATE search_meta SET format = ?2, languages = ?3, fields = '{}', cursor = NULL WHERE name = ?1",
                        params![name, format, wanted],
                    )?;
                    Ok(())
                })?;
            }
            None => {
                db.execute(
                    "INSERT INTO search_meta (name, format, languages) VALUES (?1, ?2, ?3)",
                    params![name, format, wanted],
                )?;
            }
        }
        Ok(index)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn languages(&self) -> &[Language] {
        &self.languages
    }

    /// How many documents the index holds.
    pub fn len(&self) -> Result<u64, IndexError> {
        let count: i64 =
            self.db.query_row("SELECT count(*) FROM search_docs WHERE idx = ?1", [&self.name], |r| r.get(0))?;
        Ok(count.unsigned_abs())
    }

    pub fn is_empty(&self) -> Result<bool, IndexError> {
        Ok(self.len()? == 0)
    }

    /// The stamp a document was indexed with.
    pub fn stamp(&self, id: &str) -> Result<Option<String>, IndexError> {
        Ok(self
            .db
            .query_row("SELECT stamp FROM search_docs WHERE idx = ?1 AND id = ?2", params![self.name, id], |r| r.get(0))
            .optional()?)
    }

    /// One round: at most `limit` changes of `source` indexed through `indexer`, in one transaction.
    pub fn update<S: Source>(&self, source: &S, indexer: &dyn Indexer, limit: usize) -> Result<Round, IndexError> {
        let limit = limit.max(1);
        atomically(self.db, || {
            let cursor: Option<String> =
                self.db.query_row("SELECT cursor FROM search_meta WHERE name = ?1", [&self.name], |r| r.get(0))?;
            let cursor: Option<S::Cursor> = cursor.and_then(|c| serde_json::from_str(&c).ok());
            let Changes { changes, cursor, more, complete } =
                source.changes(cursor.as_ref(), limit).map_err(IndexError::Source)?;
            let mut round = Round::default();
            let mut stopped = false;
            let mut seen: HashSet<&str> = HashSet::new();
            for change in &changes {
                seen.insert(&change.id);
                let Some(stamp) = &change.stamp else {
                    if self.remove_one(&change.id)? {
                        round.removed += 1;
                    }
                    continue;
                };
                if self.stamp(&change.id)?.as_ref() == Some(stamp) {
                    round.unchanged += 1;
                    continue;
                }
                if round.indexed >= limit {
                    stopped = true;
                    continue;
                }
                round.indexed += 1;
                match indexer.document(&change.id)? {
                    Some(mut document) => {
                        document.id.clone_from(&change.id);
                        self.put_one(&document, stamp)?;
                    }
                    None => {
                        self.remove_one(&change.id)?;
                    }
                }
            }
            if !stopped {
                for scope in &complete {
                    let ids: Vec<String> = self
                        .db
                        .prepare("SELECT id FROM search_docs WHERE idx = ?1 AND scope = ?2")?
                        .query_map(params![self.name, scope], |r| r.get(0))?
                        .collect::<Result<_, _>>()?;
                    for id in ids.iter().filter(|id| !seen.contains(id.as_str())) {
                        self.remove_one(id)?;
                        round.removed += 1;
                    }
                }
                let cursor = serde_json::to_string(&cursor).map_err(IndexError::Cursor)?;
                self.db.execute("UPDATE search_meta SET cursor = ?2 WHERE name = ?1", params![self.name, cursor])?;
            }
            round.more = stopped || more;
            if round.removed > 0 {
                self.optimize()?;
            }
            Ok(round)
        })
    }

    /// Indexes a document as it is now, made from `stamp` – for programs that index without a source.
    pub fn put(&self, document: &Document, stamp: &str) -> Result<(), IndexError> {
        atomically(self.db, || self.put_one(document, stamp))
    }

    /// Removes a document.
    pub fn remove(&self, id: &str) -> Result<(), IndexError> {
        atomically(self.db, || if self.remove_one(id)? { self.optimize() } else { Ok(()) })
    }

    /// Removes every document of a scope – a vault deleted, a space left.
    pub fn remove_scope(&self, scope: &str) -> Result<(), IndexError> {
        atomically(self.db, || {
            let rows: Vec<i64> = self
                .db
                .prepare("SELECT rowid FROM search_docs WHERE idx = ?1 AND scope = ?2")?
                .query_map(params![self.name, scope], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            for row in rows {
                self.remove_row(row)?;
            }
            self.optimize()
        })
    }

    /// Merges FTS5's segments into one: of what was removed nothing is left in them – not even its words with empty
    /// lists, which `secure-delete` leaves.
    fn optimize(&self) -> Result<(), IndexError> {
        self.db.execute("INSERT INTO search_text (search_text) VALUES ('optimize')", [])?;
        Ok(())
    }

    /// Empties the index and forgets its cursor: the next rounds build it anew.
    pub fn rebuild(&self) -> Result<(), IndexError> {
        atomically(self.db, || {
            self.clear()?;
            self.db.execute("UPDATE search_meta SET cursor = NULL, fields = '{}' WHERE name = ?1", [&self.name])?;
            self.fields.borrow_mut().clear();
            Ok(())
        })
    }

    /// Removes the index from the database altogether.
    pub fn drop_index(self) -> Result<(), IndexError> {
        atomically(self.db, || {
            self.clear()?;
            self.db.execute("DELETE FROM search_meta WHERE name = ?1", [&self.name])?;
            Ok(())
        })
    }

    fn clear(&self) -> Result<(), IndexError> {
        let rows: Vec<i64> = self
            .db
            .prepare("SELECT rowid FROM search_docs WHERE idx = ?1")?
            .query_map([&self.name], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for row in rows {
            self.remove_row(row)?;
        }
        self.optimize()
    }

    fn remove_row(&self, row: i64) -> Result<(), IndexError> {
        self.db.execute("DELETE FROM search_text WHERE rowid = ?1", [row])?;
        self.db.execute("DELETE FROM search_fields WHERE doc = ?1", [row])?;
        self.db.execute("DELETE FROM search_facets WHERE doc = ?1", [row])?;
        self.db.execute("DELETE FROM search_docs WHERE rowid = ?1", [row])?;
        Ok(())
    }

    fn remove_one(&self, id: &str) -> Result<bool, IndexError> {
        let row: Option<i64> = self
            .db
            .query_row("SELECT rowid FROM search_docs WHERE idx = ?1 AND id = ?2", params![self.name, id], |r| r.get(0))
            .optional()?;
        match row {
            Some(row) => self.remove_row(row).map(|()| true),
            None => Ok(false),
        }
    }

    fn field_languages(&self, language: Option<Language>) -> Vec<Language> {
        match language {
            Some(language) => vec![language],
            None => self.languages.clone(),
        }
    }

    fn put_one(&self, document: &Document, stamp: &str) -> Result<(), IndexError> {
        let existing: Option<i64> = self
            .db
            .query_row(
                "SELECT rowid FROM search_docs WHERE idx = ?1 AND id = ?2",
                params![self.name, document.id],
                |r| r.get(0),
            )
            .optional()?;
        let row = match existing {
            Some(row) => {
                self.db.execute("DELETE FROM search_text WHERE rowid = ?1", [row])?;
                self.db.execute("DELETE FROM search_fields WHERE doc = ?1", [row])?;
                self.db.execute("DELETE FROM search_facets WHERE doc = ?1", [row])?;
                self.db.execute(
                    "UPDATE search_docs SET scope = ?2, stamp = ?3, date = ?4 WHERE rowid = ?1",
                    params![row, document.scope, stamp, document.date],
                )?;
                row
            }
            None => {
                self.db.execute(
                    "INSERT INTO search_docs (idx, id, scope, stamp, date) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![self.name, document.id, document.scope, stamp, document.date],
                )?;
                self.db.last_insert_rowid()
            }
        };
        let mut columns: BTreeMap<Weight, (Vec<String>, Vec<String>)> = BTreeMap::new();
        let mut new_fields = false;
        for field in &document.fields {
            let text = cut(&field.text, MAX_FIELD);
            let (words, stems) = columns.entry(field.weight).or_default();
            if !words.is_empty() {
                words.push(FIELD_GAP.to_owned());
            }
            let languages = self.field_languages(field.language);
            for word in text::words(text) {
                let folded = text::fold(word.text);
                if folded.is_empty() {
                    continue;
                }
                words.push(folded);
                let mut own: Vec<String> = languages.iter().map(|&l| text::stem(word.text, l)).collect();
                own.sort();
                own.dedup();
                stems.extend(own.into_iter().filter(|s| !s.is_empty()));
            }
            self.db.execute(
                "INSERT INTO search_fields (doc, field, weight, language, text) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![row, field.name, field.weight.column(), field.language.map(Language::code), text],
            )?;
            new_fields |= self.fields.borrow_mut().entry(field.name.to_lowercase()).or_default().insert(field.weight);
        }
        let column = |weight: Weight, stems: bool| {
            columns.get(&weight).map(|(w, s)| if stems { s.join(" ") } else { w.join(" ") }).unwrap_or_default()
        };
        self.db.execute(
            "INSERT INTO search_text (rowid, high_w, high_s, normal_w, normal_s, low_w, low_s)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row,
                column(Weight::High, false),
                column(Weight::High, true),
                column(Weight::Normal, false),
                column(Weight::Normal, true),
                column(Weight::Low, false),
                column(Weight::Low, true),
            ],
        )?;
        for (name, value) in &document.facets {
            self.db.execute(
                "INSERT INTO search_facets (doc, name, value, folded) VALUES (?1, ?2, ?3, ?4)",
                params![row, name.to_lowercase(), value, text::fold_value(value)],
            )?;
        }
        if new_fields {
            let fields = serde_json::to_string(&*self.fields.borrow()).map_err(IndexError::Cursor)?;
            self.db.execute("UPDATE search_meta SET fields = ?2 WHERE name = ?1", params![self.name, fields])?;
        }
        Ok(())
    }

    /// Searches: one page of hits.
    pub fn search(&self, query: &Query, options: &SearchOptions) -> Result<Results, IndexError> {
        self.search_filtered(query, options, |_| true)
    }

    /// Searches, keeping only the hits `allowed` passes – the program's permissions (RFC 0016, through
    /// `kernoid-access`'s check). Every hit is asked before the page is cut, so that the page is full, the total and the
    /// facets count only what passed and the offset counts passed hits.
    pub fn search_filtered(
        &self,
        query: &Query,
        options: &SearchOptions,
        mut allowed: impl FnMut(&Hit) -> bool,
    ) -> Result<Results, IndexError> {
        let mut plan = Plan { index: self, params: vec![Value::Text(self.name.clone())], ranker: Vec::new() };
        let filter = plan.query(query, false)?;
        let ranker = (!plan.ranker.is_empty()).then(|| plan.ranker.join(" OR "));
        let mut sql = String::from("SELECT d.rowid, d.id, d.scope, d.date, ");
        match ranker {
            Some(ranker) => {
                sql.push_str(
                    "r.rank AS r_rank FROM search_docs d LEFT JOIN (SELECT rowid AS rid, \
                     bm25(search_text, 10.0, 10.0, 3.0, 3.0, 1.0, 1.0) AS rank FROM search_text \
                     WHERE search_text MATCH ?2) r ON r.rid = d.rowid",
                );
                plan.params.insert(1, Value::Text(ranker));
            }
            None => {
                // ?2 unused but bound: the plan's parameters count from 3.
                sql.push_str("CAST(?2 AS REAL) AS r_rank FROM search_docs d");
                plan.params.insert(1, Value::Null);
            }
        }
        sql.push_str(" WHERE d.idx = ?1");
        if !options.scopes.is_empty() {
            sql.push_str(" AND d.scope IN (");
            for (i, scope) in options.scopes.iter().enumerate() {
                if i > 0 {
                    sql.push_str(", ");
                }
                plan.params.push(Value::Text(scope.clone()));
                sql.push_str(&format!("?{}", plan.params.len()));
            }
            sql.push(')');
        }
        if let Some(filter) = filter {
            sql.push_str(" AND ");
            sql.push_str(&filter);
        }
        sql.push_str(match options.sort {
            Sort::Rank => " ORDER BY r_rank IS NULL, r_rank, d.date IS NULL, d.date DESC, d.rowid",
            Sort::DateNewest => " ORDER BY d.date IS NULL, d.date DESC, d.rowid",
            Sort::DateOldest => " ORDER BY d.date IS NULL, d.date, d.rowid",
        });
        let mut statement = self.db.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(plan.params.iter()), |r| {
            let rank: Option<f64> = r.get(4)?;
            Ok((
                r.get::<_, i64>(0)?,
                Hit {
                    id: r.get(1)?,
                    scope: r.get(2)?,
                    date: r.get(3)?,
                    rank: rank.map(|rank| -rank).unwrap_or(0.0),
                    snippets: Vec::new(),
                },
            ))
        })?;
        let mut passed: Vec<(i64, Hit)> = Vec::new();
        for row in rows {
            let (row, hit) = row?;
            if allowed(&hit) {
                passed.push((row, hit));
            }
        }
        let mut results = Results { total: passed.len() as u64, ..Results::default() };
        if !options.facets.is_empty() {
            let rows: HashSet<i64> = passed.iter().map(|(row, _)| *row).collect();
            for name in &options.facets {
                let mut counts: BTreeMap<String, u64> = BTreeMap::new();
                let mut statement = self.db.prepare(
                    "SELECT f.doc, f.value FROM search_facets f JOIN search_docs d ON d.rowid = f.doc
                     WHERE d.idx = ?1 AND f.name = ?2",
                )?;
                let values = statement.query_map(params![self.name, name.to_lowercase()], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })?;
                for value in values {
                    let (doc, value) = value?;
                    if rows.contains(&doc) {
                        *counts.entry(value).or_default() += 1;
                    }
                }
                let mut counts: Vec<(String, u64)> = counts.into_iter().collect();
                counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                counts.truncate(100);
                results.facets.insert(name.clone(), counts);
            }
        }
        let wanted = self.wanted(query);
        for (row, mut hit) in passed.into_iter().skip(options.offset).take(options.limit) {
            hit.snippets = self.snippets(row, &wanted)?;
            results.hits.push(hit);
        }
        Ok(results)
    }

    /// The words, prefixes and stems a query asks for (not negated), for snippets.
    fn wanted(&self, query: &Query) -> Wanted {
        fn walk(index: &Index<'_>, query: &Query, out: &mut Wanted) {
            for clause in query.alternatives.iter().flatten().filter(|c| !c.negated) {
                match &clause.kind {
                    ClauseKind::Term { text, prefix } => index.want(text, *prefix, true, out),
                    ClauseKind::Phrase { text } => index.want(text, false, false, out),
                    ClauseKind::Named { name, value, quoted } => match index.resolve(name, value) {
                        Named::Field(_) => index.want(value, false, !quoted, out),
                        Named::Words => index.want(&format!("{name} {value}"), false, false, out),
                        _ => {}
                    },
                    ClauseKind::Group(inner) => walk(index, inner, out),
                }
            }
        }
        let mut out = Wanted::default();
        walk(self, query, &mut out);
        out
    }

    fn want(&self, text: &str, prefix: bool, loose: bool, out: &mut Wanted) {
        let words = text::words(text);
        let single = words.len() == 1;
        for word in words {
            let folded = text::fold(word.text);
            if folded.is_empty() {
                continue;
            }
            if loose && single {
                if prefix || folded.chars().count() >= 4 {
                    out.prefixes.push(folded.clone());
                }
                if self.languages.contains(&Language::German) {
                    out.exact.insert(text::fold_umlaut_spelling(&folded));
                }
                if !prefix {
                    out.stems.extend(self.languages.iter().map(|&l| text::stem(word.text, l)));
                }
            }
            out.exact.insert(folded);
        }
    }

    fn snippets(&self, row: i64, wanted: &Wanted) -> Result<Vec<Snippet>, IndexError> {
        if wanted.exact.is_empty() && wanted.prefixes.is_empty() && wanted.stems.is_empty() {
            return Ok(Vec::new());
        }
        let mut statement = self.db.prepare(
            "SELECT field, language, text FROM search_fields WHERE doc = ?1
             ORDER BY CASE weight WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, rowid",
        )?;
        let fields = statement.query_map([row], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut out = Vec::new();
        for field in fields {
            let (name, language, text) = field?;
            let languages = self.field_languages(language.as_deref().and_then(Language::from_code));
            let words = text::words(&text);
            let hits: Vec<usize> = words
                .iter()
                .enumerate()
                .filter(|(_, w)| {
                    let folded = text::fold(w.text);
                    !folded.is_empty()
                        && (wanted.exact.contains(&folded)
                            || wanted.prefixes.iter().any(|p| folded.starts_with(p.as_str()))
                            || languages.iter().any(|&l| wanted.stems.contains(&text::stem(w.text, l))))
                })
                .map(|(i, _)| i)
                .collect();
            let Some(&first) = hits.first() else { continue };
            let from = first.saturating_sub(6);
            let to = (first + 12).min(words.len() - 1);
            let (start, end) = (words[from].start, words[to].end);
            let marks = hits
                .iter()
                .filter(|&&i| i >= from && i <= to)
                .map(|&i| (words[i].start - start, words[i].end - start))
                .collect();
            out.push(Snippet {
                field: name,
                text: text[start..end].to_owned(),
                marks,
                cut_before: start > 0 && text[..start].chars().any(char::is_alphanumeric),
                cut_after: text[end..].chars().any(char::is_alphanumeric),
            });
            if out.len() == 3 {
                break;
            }
        }
        Ok(out)
    }

    fn resolve(&self, name: &str, value: &str) -> Named {
        let lower = name.to_lowercase();
        if lower == "date"
            && let Some(range) = date_range(value)
        {
            return Named::Date(range.from, range.to);
        }
        let facet: bool = self
            .db
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM search_facets f JOIN search_docs d ON d.rowid = f.doc WHERE d.idx = ?1 AND f.name = ?2)",
                params![self.name, lower],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if facet {
            return Named::Facet(lower);
        }
        if let Some(weights) = self.fields.borrow().get(&lower) {
            return Named::Field(weights.iter().copied().collect());
        }
        Named::Words
    }
}

enum Named {
    Date(Option<i64>, Option<i64>),
    Facet(String),
    Field(Vec<Weight>),
    Words,
}

fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A query turned into SQL over `search_docs d`, with its parameters, and the FTS5 expression that ranks.
struct Plan<'a, 'db> {
    index: &'a Index<'db>,
    params: Vec<Value>,
    ranker: Vec<String>,
}

impl Plan<'_, '_> {
    fn param(&mut self, value: Value) -> String {
        self.params.push(value);
        // ?2 is the ranker's, put in front once the plan is made: count from 3.
        format!("?{}", self.params.len() + 1)
    }

    /// SQL that holds for the matching documents; `None`: every document.
    fn query(&mut self, query: &Query, negated: bool) -> Result<Option<String>, IndexError> {
        let mut alternatives = Vec::new();
        for alternative in &query.alternatives {
            let mut all = Vec::new();
            for clause in alternative {
                let inner_negated = negated ^ clause.negated;
                let condition = match &clause.kind {
                    ClauseKind::Term { text, prefix } => self.text(text, *prefix, true, &Weight::ALL, inner_negated),
                    ClauseKind::Phrase { text } => self.text(text, false, false, &Weight::ALL, inner_negated),
                    ClauseKind::Named { name, value, quoted } => match self.index.resolve(name, value) {
                        Named::Date(from, to) => {
                            let mut parts = vec!["d.date IS NOT NULL".to_owned()];
                            if let Some(from) = from {
                                parts.push(format!("d.date >= {}", self.param(Value::Integer(from))));
                            }
                            if let Some(to) = to {
                                parts.push(format!("d.date < {}", self.param(Value::Integer(to))));
                            }
                            Some(format!("({})", parts.join(" AND ")))
                        }
                        Named::Facet(name) => {
                            let name = self.param(Value::Text(name));
                            let value = self.param(Value::Text(text::fold_value(value)));
                            Some(format!(
                                "d.rowid IN (SELECT doc FROM search_facets WHERE name = {name} AND folded = {value})"
                            ))
                        }
                        Named::Field(weights) => self.text(value, false, !quoted, &weights, inner_negated),
                        Named::Words => {
                            self.text(&format!("{name} {value}"), false, false, &Weight::ALL, inner_negated)
                        }
                    },
                    ClauseKind::Group(inner) => self.query(inner, inner_negated)?,
                };
                if let Some(condition) = condition {
                    all.push(if clause.negated { format!("NOT {condition}") } else { condition });
                }
            }
            if all.is_empty() {
                // An alternative that asks nothing matches everything, and so does the query.
                return Ok(None);
            }
            alternatives.push(format!("({})", all.join(" AND ")));
        }
        Ok(match alternatives.len() {
            0 => None,
            1 => alternatives.pop(),
            _ => Some(format!("({})", alternatives.join(" OR "))),
        })
    }

    /// Words of a term (`loose`: stems, prefixes and other spellings too) or a phrase, in the columns of `weights`.
    fn text(&mut self, text: &str, prefix: bool, loose: bool, weights: &[Weight], negated: bool) -> Option<String> {
        let words: Vec<(String, &str)> = text::words(text)
            .into_iter()
            .map(|w| (text::fold(w.text), w.text))
            .filter(|(f, _)| !f.is_empty())
            .collect();
        if words.is_empty() {
            return None;
        }
        let columns = |suffix: &str| {
            format!("{{{}}}", weights.iter().map(|w| format!("{}_{suffix}", w.column())).collect::<Vec<_>>().join(" "))
        };
        let (word_columns, stem_columns) = (columns("w"), columns("s"));
        let expression = if words.len() > 1 || !loose {
            let mut phrase = words.iter().map(|(f, _)| quote(f)).collect::<Vec<_>>().join(" + ");
            if prefix {
                phrase.push_str(" *");
            }
            format!("{word_columns} : {phrase}")
        } else {
            let (folded, original) = &words[0];
            let mut alternatives = Vec::new();
            if prefix {
                alternatives.push(format!("{word_columns} : {} *", quote(folded)));
            } else {
                alternatives.push(format!("{word_columns} : {}", quote(folded)));
                if folded.chars().count() >= 4 {
                    alternatives.push(format!("{word_columns} : {} *", quote(folded)));
                }
                if self.index.languages.contains(&Language::German) {
                    let other = text::fold_umlaut_spelling(folded);
                    if other != *folded {
                        alternatives.push(format!("{word_columns} : {}", quote(&other)));
                    }
                }
                let mut stems: Vec<String> = self.index.languages.iter().map(|&l| text::stem(original, l)).collect();
                stems.sort();
                stems.dedup();
                for stem in stems.iter().filter(|s| !s.is_empty()) {
                    alternatives.push(format!("{stem_columns} : {}", quote(stem)));
                }
            }
            format!("({})", alternatives.join(" OR "))
        };
        if !negated {
            self.ranker.push(expression.clone());
        }
        let parameter = self.param(Value::Text(expression));
        Some(format!("d.rowid IN (SELECT rowid FROM search_text WHERE search_text MATCH {parameter})"))
    }
}
