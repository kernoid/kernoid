<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0017 – Search on the device

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines full-text search over data only a device can read – spaces of streams (KPR 0012), vaults on
spaces (KPR 0010) and end-to-end encrypted mail (KPR 0006). It defines the document model, the interfaces of sources
and indexers, how text is cut, folded and stemmed, a query language, and the storage of the index inside the device's
sealed store. The kit crate `kernoid-search` (MIT) implements it on SQLite FTS5; it is **experimental**: none of
kernoid's programs uses it yet. Server-side search of plaintext data
(KPR 0002, KPR 0005) is not affected.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

## 1. Principles

- **The index is a view.** It is made from its sources and MAY be dropped at any time. A change of its format or
  languages rebuilds it.
- **It is as protected as the data.** It lives in the device's database – the sealed store a vault is kept in, in the
  browser IndexedDB – and MUST NOT be kept beside it unencrypted.
- **It forgets with the data.** A purge, a forgotten person, a `gone` entry or an erased subject (KPR 0020) removes the
  document's rows in the same step that removes the data.
- **It shows only what may be read.** Results pass the program's permissions (KPR 0016) before they are shown.

## 2. Model

A **document** is what a hit names:

| Field | Meaning |
|---|---|
| `id` | the program's identity of the thing found (a document, a file, an email), unique per index |
| `scope` | where it lives: a space, a vault, a mail account – queries name the scopes to search |
| `fields` | named texts, each with a weight (`title` 10, `body` 1 …) and a language |
| `facets` | named values to filter and count by (`kind`, `label`, `from`, `folder`) – exact, several per name |
| `date` | one instant to filter and sort by |
| `stamp` | what the document was made from (a hash, a modseq); an unchanged stamp means nothing to do |

A **source** says what changed since a cursor. An **indexer** – the program's – turns a changed thing into a document
or into its removal. The index keeps the cursor and the stamps, runs rounds and answers queries.

## 3. Interface

```rust
pub trait Source {
    type Cursor: Serialize + DeserializeOwned;
    /// What changed after `cursor` – ids with their stamps, or removed – and the cursor after them.
    fn changes(&self, cursor: Option<&Self::Cursor>, limit: usize) -> Result<Changes<Self::Cursor>, SourceError>;
}
pub struct Changes<C> { pub changes: Vec<Change>, pub cursor: C, pub more: bool,
                        /// scopes whose every document is in `changes`: the rest of them is gone
                        pub complete: Vec<String> }
pub struct Change { pub id: String, pub stamp: Option<String> /* None: removed */ }

pub trait Indexer {
    /// The document for `id`, or `None` when it is no longer to be found.
    fn document(&self, id: &str) -> Result<Option<Document>, IndexError>;
}

impl<'db> Index<'db> {
    pub fn open(db: &'db Connection, name: &str, format: u32, languages: &[Language]) -> Result<Self, IndexError>;
    /// One round: at most `limit` documents of `source` indexed through `indexer`. `Round::more`: call again.
    pub fn update<S: Source>(&self, source: &S, indexer: &dyn Indexer, limit: usize) -> Result<Round, IndexError>;
    pub fn put(&self, document: &Document, stamp: &str) -> Result<(), IndexError>;   // without a source
    pub fn remove(&self, id: &str) -> Result<(), IndexError>;
    pub fn remove_scope(&self, scope: &str) -> Result<(), IndexError>;
    pub fn rebuild(&self) -> Result<(), IndexError>;
    pub fn drop_index(self) -> Result<(), IndexError>;
    pub fn search(&self, query: &Query, options: &SearchOptions) -> Result<Results, IndexError>;
    pub fn search_filtered(&self, query: &Query, options: &SearchOptions,
                           allowed: impl FnMut(&Hit) -> bool) -> Result<Results, IndexError>;
}

pub struct SearchOptions { pub scopes: Vec<String>, pub limit: usize, pub offset: usize,
                           pub sort: Sort /* Rank | DateNewest | DateOldest */, pub facets: Vec<String> }
pub struct Hit { pub id: String, pub scope: String, pub rank: f64, pub date: Option<i64>, pub snippets: Vec<Snippet> }
pub struct Snippet { pub field: String, pub text: String, pub marks: Vec<(usize, usize)>,
                     pub cut_before: bool, pub cut_after: bool }
pub struct Results { pub hits: Vec<Hit>, pub total: u64, pub facets: BTreeMap<String, Vec<(String, u64)>> }
```

- An `Index` borrows a connection of the device's store; it is opened for a round or a search.
- A round runs in a savepoint: it is all or nothing, also inside a caller's transaction.
- A source that lists whole scopes MAY give more changes than `limit`: the index reads at most `limit` documents,
  compares the rest by their stamps, and keeps the new cursor only once everything is done.
- `Query::parse(text)` reads the syntax of section 5. Stemming happens when the index answers, in its languages.
- `search_filtered` asks `allowed` for every hit before the page is cut, so the page is full and `total` and the facets
  count only what passed.

### 3.1 Sources and indexers

- **Streams** (`spaces::StreamSource`, feature `spaces`, default): the streams a device follows. Each stream is a
  document `<space>/<stream>` in the scope of its space; its stamp is the number of events the device holds of it and
  the newest one's place (`Store::stream_stamps`); the cursor is a digest per space, so a space without changes costs
  one query. A space the device left is removed with everything in it. Programs index the events through their indexer.
- **Vaults** (`vault::Vault`, feature `vault`): source and indexer of a vault on a space (`kernoid_spaces::vault`).
  Every directory and file is indexed by `name` (high weight), `path` (normal) and, for text files up to 1 MiB,
  `content` (low); facets `kind`, `type`, `trashed`; the date of the newest version. The vault is walked only when the
  space's digest changed; each entry is stamped by its name, place, state and version. A file whose original the
  device has not loaded is indexed by name.
- **Mail** (`mail::MailSource`, feature `mail`): source and indexer of decrypted end-to-end encrypted mail, read with
  kernoid-mime: `subject` (high), `from`, `to`, `cc`, `attachments` (normal), `body` (low); facets `from`, `to`,
  `mailbox`, `keyword`, `attachment`; the date of `Date`. What the device has decrypted comes through the trait
  `DecryptedMail`; only that is indexed.

## 4. Text

### 4.1 Words

Words are cut at word boundaries following the rules of UAX #29 for letters and digits: WB4 (marks and format
characters stay with what they follow), WB5–WB12 (letters and digits together; joined across one MidLetter or
MidNumLet character between letters, and one MidNum or MidNumLet character between digits), WB13 (katakana). Letters
are `char::is_alphabetic`, digits `char::is_numeric`, marks from UnicodeData, on the Unicode version of Rust's `char`.
Ideographs and hiragana are one word each. Not followed: WB13a/b (underscores join nothing), emoji, regional
indicators, WB7a–c. Numbers stay whole: `2026-12-19` is three words, `19,99` one. Words are cut at 64 characters,
fields at 1 MiB.

### 4.2 Folding

Every word is indexed folded: lowercased; nonspacing marks removed after canonical decomposition (`é` → `e`,
`ä` → `a`); `ß` → `ss`; punctuation inside a word dropped (`19,99` → `1999`, `don't` → `dont`). The decomposition
table is generated from UnicodeData.txt. Facet values are folded the same way but keep their punctuation.

German spellings: when German is a language of the index, `Müller`, `Mueller` and `Muller` find each other without
indexing two forms of a word: the German stemmer reads `ae`, `oe`, `ue` as umlauts and writes stems without umlauts,
and a query word is also looked up with `ae`, `oe`, `ue` read as `a`, `o`, `u` (not after `q`).

### 4.3 Stems

German and English stemmers follow the Snowball algorithms "german" and "english". A field is indexed with the stems of
its language; a field without a language with the stems of every language of the index. A query word is stemmed in
every language of the index, and the stems are OR-ed.

### 4.4 Prefixes

German compounds are not split. A term ending in `*` matches as a prefix of a word, and every query word of four
letters or more is also tried as a prefix – `rechnung` finds `Rechnungsnummer`. Prefix matches rank as whole words.
Infixes are not found.

### 4.5 Handing words to FTS5

The crate cuts, folds and stems; FTS5 stores and ranks (BM25) with its `unicode61` tokenizer (`remove_diacritics 0`,
`categories 'L* N* Co M*'`), fed the prepared words separated by spaces.

## 5. Query syntax

```ebnf
query       = alternative , { "OR" , alternative } ;        (* at the top as in a group *)
alternative = { clause } ;                                   (* clauses are AND-ed *)
clause      = [ "-" ] , ( group | phrase | named | term ) ;
group       = "(" , query , ")" ;
phrase      = '"' , { any - '"' } , [ '"' ] ;               (* an open phrase runs to the end *)
named       = name , ":" , ( phrase | value ) ;
value       = { any - space - "(" - ")" } ;                  (* dates: 2026-01-01..2026-03-31; ..2026; 2026-03 *)
term        = { any - space - "(" - ")" - '"' } ;            (* cut into words; "*" at the end: a prefix *)
name        = letter , { letter | digit | "_" } ;
```

- Clauses are AND-ed; `OR` (upper case, a word of its own) binds weaker: `a OR b -c` is `a OR (b AND NOT c)`. `-`
  excludes. Phrases match words in order, exactly (no stems, no prefixes). A term of several words (`2026-12-19`) is a
  phrase.
- `name:` filters by a facet when the index has one of that name (`kind:invoice`, exact after folding); restricts to a
  field when it has one (`title:` – the columns of the field's weight class, so fields of one class are not told
  apart); takes a date range when it is `date:` (each end the whole year, month or day it names). Other names are
  words: `ratio:1` searches the phrase `ratio 1`.
- At most 32 clauses and nesting depth 4; beyond that, and for an unbalanced parenthesis, the query is refused with its
  position in characters. Everything else is accepted.
- The parser never passes text to FTS5's own syntax: FTS5 expressions are built from folded words alone, each quoted;
  facets and dates are bound SQL parameters.

## 6. Storage

All indexes of a database share five tables; their rows carry the index's name.

| Table | Holds |
|---|---|
| `search_meta` | name, format, languages, the weight classes each field was seen in, the cursor (JSON) |
| `search_docs` | rowid, index, id, scope, stamp, date |
| `search_fields` | the fields' texts as given, with weight and language – for snippets |
| `search_facets` | the document's rowid, name, value, value folded |
| `search_text` | FTS5, contentless (`contentless_delete`): per weight class one column of folded words and one of stems; fields of one class are separated by a private-use character no word holds |

A change of `format` or of the languages empties the index and forgets its cursor; the next rounds build it anew.

What is removed MUST be gone, not marked: the index sets `PRAGMA secure_delete` on the connection, FTS5's
`secure-delete` on its table, and merges FTS5's segments (`optimize`) after a round, a removal or a scope's removal took
documents out.

## 7. Test vectors

- The stemmers MUST produce Snowball's expected output for every word of Snowball's German and English vocabularies
  (35 053 and 42 650 words).
- Word boundaries MUST agree with UAX #29's WordBreakTest.txt on every line whose characters all belong to the
  classes followed here and where Rust's tables agree with WordBreakProperty.txt.
- The folding table MUST equal the one generated from UnicodeData.txt of the Unicode version in use.

## Security considerations

- The index holds plaintext of encrypted data. It never leaves the device, is part of the sealed store, and is removed
  with its scope (a vault deleted, a space left, a device removed).
- After a scope is removed, none of its words may remain anywhere in the sealed store's bytes (section 6).
- Snippets come from the index's own content, never from the network.
- A query is untrusted input (for example from a URL): it is bounded, its values are bound parameters, and no FTS5
  syntax is passed through.
- How long a query takes says something about the index; nothing is sent anywhere.

## Open questions

- Whether the browser's SQLite build includes FTS5 with `contentless_delete` and `secure-delete`.
- The size of an index on phones and the cost of `optimize` on large indexes; possibly low-weight text only for the
  newest documents.
- Infix matches in compounds; prefix matches ranking lower than whole words.
- Further stemming languages.
- An adapter from `search_filtered` to `kernoid-access` (KPR 0016).
- Search in the clients (app kit, web app through WebAssembly, terminal app) and feeding `MailSource` from the SDK.
- Indexing a vault file's content once its original is loaded, not only when its version changes.

## References

- RFC 2119, RFC 8174 – key words.
- Unicode Standard Annex #29, *Unicode Text Segmentation*; UnicodeData.txt, WordBreakProperty.txt, WordBreakTest.txt
  of the Unicode Character Database.
- Snowball stemming algorithms "german" and "english", snowballstem.org, and their vocabularies.
- SQLite FTS5.
- KPR 0002 – Mail; KPR 0005 – Files; KPR 0006 – End-to-end encryption; KPR 0010 – The foundation; KPR 0012 – Streams;
  KPR 0016 – Access; KPR 0020 – Privacy.
