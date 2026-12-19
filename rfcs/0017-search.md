<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# RFC 0017 – Search on the device

- **Status:** proposed; accepted in discussion with the maintainer on 2026-12-19, not yet implemented.
- **Scope:** building block C of [0014](0014-building-blocks-for-programs.md): full-text search over what only a device can read –
  spaces of streams ([0012](0012-streams.md)), vaults on spaces ([0010](0010-foundation.md), 5), end-to-end
  encrypted mail ([0006](0006-end-to-end-encryption.md)) – as the kit's crate `kernoid-search` (MIT). The server's
  search (mail in PostgreSQL, [0002](0002-mail-data-model.md); file contents, [0005](0005-files.md)) does not change.

## 1. Why

What is end-to-end encrypted the server cannot search. Today:

- **aktujo** has its own index: SQLite FTS5 beside the store of kernoid-spaces, over title, folder names, kind, field
  values and the text of the newest version, filters by space, kind, label, date and bin; rebuilt from events, kept
  up to date per document by a stamp, a format version that rebuilds it (`aktujo/crates/aktujo-sdk/src/search.rs`,
  its RFC 0004, decisions 2 and 3).
- **kernoid** has none for vaults on spaces and for end-to-end encrypted mail in the apps; the web app and the apps
  search vaults by name only.

Two users, one technique. The building block takes aktujo's approach – it works – and makes it generic: any source of
documents on a device, any program's fields, kernoid's languages.

Not this: **birdokulo**'s search is a geocoder over public address data on a server – streets, house numbers, search
as you type, distances (`birdokulo/crates/birdokulo-core/src/index.rs`). Nothing of it is private or on a device; it
shares at most the folding of letters (section 5), which is too little for a common crate.

## 2. Principles

- **No new dependency.** SQLite is in the kit already (rusqlite, bundled; in the browser sqlite-wasm-rs) and brings
  FTS5 with BM25 ranking and snippets. No tantivy: a large library for what FTS5 does (kernoid/CLAUDE.md, *Own code
  before dependencies*). What FTS5 does not do – stemming, folding, the query language – is kernoid's own.
- **The index is a view.** Nothing in it is needed to rebuild it; it is made from the source and can be dropped at any
  time. A change of its format (section 4) rebuilds it.
- **It is as protected as the data.** It lives in the device's database – the store a vault is kept sealed in
  (`kernoid_vault::sealed`), in the browser IndexedDB as the store is – never beside it unencrypted.
- **It forgets with the data.** A purge, a forgotten person, a `gone` entry, an erased subject ([0020](0020-privacy.md))
  remove the document's rows in the same step that removes the data.
- **It shows only what may be read.** Results pass the program's permissions ([0016](0016-access.md)) before they
  are shown; the index of a device holds only what the device can open in the first place.

## 3. Model

A **document** is what a hit names:

| Field | Meaning |
|---|---|
| `id` | the program's identity of the thing found (a document, a file, an email), unique per index |
| `scope` | where it lives: a space, a vault, a mail account – queries name the scopes to search |
| `fields` | named texts with a weight (`title` 10, `body` 1 …) and a language |
| `facets` | named values to filter and count by (`kind`, `label`, `from`, `folder`) – exact, several per name |
| `date` | one instant to filter and sort by |
| `stamp` | what the document was made from (a hash, a modseq) – unchanged stamp, nothing to do |

A **source** says what changed since a cursor; an **indexer** – the program's – turns a changed thing into a
document or into its removal. The crate keeps the cursor and the stamps, runs the rounds and answers queries.

## 4. API (sketch)

```rust
pub trait Source {
    type Cursor: Serialize + DeserializeOwned;
    /// What changed after `cursor` – ids with their stamps, or removed – and the cursor after them.
    fn changes(&self, cursor: Option<&Self::Cursor>, limit: usize) -> Result<Changes<Self::Cursor>, SourceError>;
}

pub trait Indexer {
    /// The document for `id`, or `None` when it is no longer to be found.
    fn document(&self, id: &str) -> Result<Option<Document>, IndexError>;
}

pub struct Index { /* a connection of the device's store, tables `search_*` */ }

impl Index {
    pub fn open(db: &Connection, name: &str, format: u32, languages: &[Language]) -> Result<Self, IndexError>;
    /// One round: at most `limit` changes of `source`, indexed through `indexer`. Returns whether more wait.
    pub fn update<S: Source>(&self, source: &S, indexer: &dyn Indexer, limit: usize) -> Result<Round, IndexError>;
    pub fn remove(&self, id: &str) -> Result<(), IndexError>;
    pub fn remove_scope(&self, scope: &str) -> Result<(), IndexError>;
    pub fn rebuild(&self) -> Result<(), IndexError>;
    pub fn search(&self, query: &Query, options: &SearchOptions) -> Result<Results, IndexError>;
}

pub struct SearchOptions { pub scopes: Vec<String>, pub limit: usize, pub offset: usize,
                           pub sort: Sort /* Rank | DateNewest | DateOldest */, pub facets: Vec<String> }
pub struct Hit { pub id: String, pub scope: String, pub rank: f64, pub snippets: Vec<Snippet> }
pub struct Results { pub hits: Vec<Hit>, pub total: u64, pub facets: BTreeMap<String, Vec<(String, u64)>> }
```

`Query::parse(text, &languages)` reads the syntax of section 6. Filtering by permissions is the program's: it passes
the hits through `kernoid_access::Engine::check` (or a set from `list_objects`) and asks for the next page while too
few remain – the crate offers `search_filtered(query, options, |hit| allowed)` for that loop.

Sources in the kit:

- `kernoid_search::spaces::StreamSource` – the events of the streams a device follows (`kernoid_spaces::streams`),
  cursor = positions per stream; programs index their events through their indexer.
- `kernoid_search::vault::VaultIndexer` – names and text contents of a vault's files (`kernoid-vault`).
- `kernoid_search::mail::MailSource` – decrypted end-to-end encrypted mail in the SDK (`kernoid_client::e2e`), cursor
  = the mailbox state; only what the device has decrypted is indexed.

## 5. Text

**Tokens.** Words are cut at Unicode word boundaries (UAX #29, the rules for letters and digits only – kernoid's own,
on the tables of the Unicode version Rust's `char` uses) and lowercased. Numbers stay whole (`2026-12-19` is three
tokens, `19,99` one).

**Folding.** Every token is indexed folded: diacritics removed after canonical decomposition (`é` → `e`), `ß` → `ss`,
and for German `ä ö ü` → `ae oe ue` *and* `a o u` – both forms indexed, so `Müller`, `Mueller` and `Muller` find each
other. The decomposition table is generated from UnicodeData at build time into the crate (a test checks it against
the file), no dependency.

**Stems.** German and English stemmers following the Snowball algorithms (snowballstem.org, the algorithm descriptions
"german" and "english"), written from the descriptions and tested against Snowball's published vocabularies and their
expected outputs (test data in `kit/search/tests/data/`, licence of the lists checked before they are taken – OPEN).
A field is indexed with the stems of its language; a query is stemmed in every language of the index and the stems
are OR-ed. Further languages come one by one, each with its vocabulary test.

**Compounds.** German compounds are not split (no dictionary). A term matches as a prefix of a token when it ends in
`*`, and every query term of four letters or more is also tried as a prefix with a lower weight – `rechnung` finds
`Rechnungsnummer`. Infixes (`nummer` in `Rechnungsnummer`) are not found – OPEN, a trigram table if it is missed.

FTS5 gets the prepared tokens through an external-content table: the crate tokenises, FTS5 stores and ranks (its
`unicode61` tokenizer with `remove_diacritics 0`, fed text already cut and folded, separated by spaces).

## 6. Query syntax

```ebnf
query      = { space } , [ clause , { space , clause } ] , { space } ;
clause     = [ "-" ] , ( group | phrase | field_term | term ) ;
group      = "(" , query_or , ")" ;
query_or   = query , { space , "OR" , space , query } ;
phrase     = '"' , { any - '"' } , '"' ;
field_term = name , ":" , ( phrase | term | range ) ;
range      = [ value ] , ".." , [ value ] ;           (* dates: 2026-01-01..2026-03-31; ..2026 *)
term       = word , [ "*" ] ;
name       = letter , { letter | digit | "_" } ;
word       = ( letter | digit ) , { letter | digit | "-" | "." | "," | "'" } ;
```

- Clauses are AND-ed; `OR` (upper case) between groups; `-` excludes; phrases match words in order.
- `name:` restricts a term to a field (`title:`) or filters by a facet (`kind:invoice`, exact after folding); `date:`
  takes a range. Unknown names are words: `ratio:1` searches the text `ratio 1`.
- At most 32 clauses and depth 4; beyond, the query is refused with its position (a query is input).
- The parser never panics and never sends text to FTS5's own syntax: it builds the FTS5 expression from tokens alone,
  each quoted.

## 7. Storage

Per index (`name`), in the device's database:

| Table | Holds |
|---|---|
| `search_meta` | name, format, languages, the cursor (JSON) |
| `search_docs` | rowid, id, scope, stamp, date |
| `search_text` | FTS5, external content from `search_docs`: one column per weight class (`high`, `normal`, `low`) – fields map to classes, so the schema stays fixed |
| `search_facets` | rowid, name, value (indexed on name, value) |

A change of `format` or of the languages drops and rebuilds the index. Rounds run in one transaction each (at most
`limit` documents), so an index is never half a document.

## 8. Apps

- **Flutter:** `KSearchField` in `kernoid_ui` – the query line, facet chips from `Results::facets`, a result list with
  snippets (matches marked); the bridge exposes `search` per scope.
- **Web app:** the vault worker (`web/app/src/files/space.worker.ts`) holds the index beside the store; the WASM build
  of `kernoid-vault` gains `search`. The search field of files searches vaults on spaces by content too.
- **Terminal app:** `/` in a vault searches its index (today: names).
- **aktujo** replaces `aktujo-sdk/src/search.rs` by `kernoid-search` with its own indexer (title, folders, fields,
  text read from documents) – a delivery noted in aktujo's plan as for streams.

## 9. Security

- The index holds plaintext of encrypted data: it never leaves the device, is part of the sealed store, and is removed
  with the scope (a vault deleted, a space left, a device removed).
- Snippets come from the index's own content, never from the network.
- Timing: how long a query takes says something about the index; nothing on the device that matters, nothing sent.
- A query is untrusted input (from a URL in the web app): bounded (section 6), parameters bound, no FTS5 syntax
  passed through.

## 10. Tests

- Stemmers against Snowball's vocabularies; folding against UnicodeData; tokens against UAX #29's test file for the
  word rules kernoid uses.
- The parser: every rule, the bounds, random input (no panic, no FTS5 error).
- The index: update, remove, rebuild, format change; a purge removes rows; results equal a naive scan over the same
  documents (a property test).
- The vault: index, search by content, delete the vault, nothing left.
- WASM: the same tests in the browser build (in CI's job `kit`).

## 11. Not part of it

- Server-side search of plaintext data (mail, files) – it stays as it is.
- Reading text out of PDFs and office files – documents are aktujo's ([0008](0008-suite-and-building-blocks.md), 1.5);
  kernoid indexes text a program hands over, and the plain-text files of vaults itself.
- Search across devices or on the relay (searchable encryption): not planned.

## 12. Implementation plan

1. `kit/search`: tokens, folding, stemmers with their tests.
2. Query parser, index tables, `update`/`search`, the property test.
3. Sources for streams, vaults and E2E mail; `search_filtered` with `kernoid-access`.
4. WASM build, web app, terminal app, `KSearchField` and the bridge.
5. aktujo moves over (in aktujo).

## 13. Open

- **OPEN:** that FTS5 is compiled into both builds – rusqlite's bundled SQLite in the kit (aktujo's index shows it is
  on the native side) and sqlite-wasm-rs in the browser; checked when building, a feature flag otherwise.
- **OPEN:** the size of an index on phones – measured with a large space; if needed, low-weight text (bodies) only
  for the newest N documents, names and facets always.
- **OPEN:** infix matches in German compounds (section 5).
- **OPEN:** the licence of Snowball's vocabulary lists for the tests.
