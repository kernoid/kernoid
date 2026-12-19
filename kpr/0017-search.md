<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0017 – Search on the device

- **Status:** accepted in discussion with the maintainer on 2026-12-19. Steps 1–3 of section 12 implemented on
  2026-12-19 (`kit/search`); step 4 – the apps – is OPEN, step 5 is aktujo's.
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

## 4. API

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

pub struct Index<'db> { /* a connection of the device's store, tables `search_*` */ }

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

An `Index` borrows the connection: it is cheap to open, and a program opens it for a round or a search – a device's
`Streams` keep their store, and writing to them while an index holds the connection does not borrow. A round runs in a
savepoint, so it is all or nothing inside a transaction of the caller too. A source that lists whole scopes (the
vault, decrypted mail) may give more changes than `limit`: the index reads at most `limit` documents, compares the rest
by their stamps and keeps the cursor only once everything is done.

`Query::parse(text)` reads the syntax of section 6; stemming happens when the index answers, in its languages.
Filtering by permissions is the program's: `search_filtered` asks `allowed` for every hit before the page is cut, so
the page is full and the total and the facets count only what passed. A program on `kernoid-access`
([0016](0016-access.md)) passes `|hit| engine.check(subject, "read", object_of(&hit.id))`; an adapter in the crate
waits for `kernoid-access` – OPEN.

Sources and indexers in the kit:

- `kernoid_search::spaces::StreamSource` (feature `spaces`, default) – the streams a device follows
  (`kernoid_spaces::streams`): each stream a document `<space>/<stream>` in the scope of its space, its stamp the events
  the device holds of it (`Store::stream_stamps`, the number of events and the newest one's place), the cursor a
  digest per space – a space without changes costs one query; a space the device left is removed with all of it.
  Programs index the events through their indexer.
- `kernoid_search::vault::Vault` (feature `vault`) – source and indexer of a vault on a space (`kernoid-vault`): every
  directory and file by `name` (high), `path` (normal) and, for text files up to 1 MiB, `content` (low); facets `kind`,
  `type`, `trashed`; the date of the newest version. Walked only when the space's digest changed; each entry stamped
  by its name, place, state and version.
- `kernoid_search::mail::MailSource` (feature `mail`) – source and indexer of decrypted end-to-end encrypted mail, read
  with kernoid-mime: `subject` (high), `from`, `to`, `cc`, `attachments` (normal), `body` (low); facets `from`, `to`,
  `mailbox`, `keyword`, `attachment`; the date of `Date`. The device's list of what it has decrypted comes through the
  trait `DecryptedMail`; only that is indexed. Feeding it from the SDK (`kernoid_client::e2e`, async) in the apps is
  OPEN with step 4.

## 5. Text

**Words.** Words are cut at Unicode word boundaries following UAX #29's rules for letters and digits – WB4 (marks and
format characters stay with what they follow), WB5–WB12 (letters and digits together, joined across one `'`, `.`, `:`
or the like between letters and one `,`, `.`, `;` or the like between digits), WB13 (katakana) – kernoid's own, on the
tables of the Unicode version Rust's `char` uses (letters: `char::is_alphabetic`, digits: `char::is_numeric`, marks
from UnicodeData). Ideographs and hiragana are a word each. Not followed: WB13a/b (underscores join nothing), emoji,
regional indicators, Hebrew's WB7a–c. Numbers stay whole: `2026-12-19` is three words, `19,99` one. Words are cut at
64 characters, fields at 1 MiB.

**Folding.** Every word is indexed folded: lowercased, nonspacing marks removed after canonical decomposition (`é` →
`e`, `ä` → `a`), `ß` → `ss`, the punctuation inside a word dropped (`19,99` → `1999`, `don't` → `dont`). The
decomposition table is generated from UnicodeData.txt into the crate (`src/text/tables.rs`); a test generates it
again from the file and compares. Facet values fold the same way but keep their punctuation.

**German spellings.** `Müller`, `Mueller` and `Muller` find each other in two ways, without indexing two forms of a
word (which would break phrases): the German stemmer reads `ae`, `oe`, `ue` as umlauts and writes stems without
umlauts, so all three stem to `mull`; and a query word is also looked up with `ae`, `oe`, `ue` read as `a`, `o`, `u`
(not after `q`) when German is a language of the index.

**Stems.** German and English stemmers following the Snowball algorithms (snowballstem.org, "german" and "english",
written from their descriptions and Snowball sources at snowballstem/snowball `ae7477951f04`), tested against Snowball's
vocabularies and their expected outputs (snowballstem/snowball-data `1ac166d3b223`, BSD-3-Clause, in
`kit/search/tests/data/snowball/`, not packaged): all 35 053 German and 42 650 English words. A field is indexed with
the stems of its language – a field without one with the stems of every language of the index; a query word is
stemmed in every language of the index and the stems are OR-ed. Further languages come one by one, each with its
vocabulary test.

**Compounds.** German compounds are not split (no dictionary). A term matches as a prefix of a word when it ends in
`*`, and every query word of four letters or more is also tried as a prefix – `rechnung` finds `Rechnungsnummer`.
Prefix matches do not rank lower than whole words: FTS5's BM25 weighs columns, not terms – OPEN. Infixes (`nummer` in
`Rechnungsnummer`) are not found – OPEN, a trigram table if it is missed.

FTS5 gets the prepared words: the crate cuts, folds and stems, FTS5 stores and ranks with its `unicode61` tokenizer
(`remove_diacritics 0`, `categories 'L* N* Co M*'`), fed words separated by spaces.

## 6. Query syntax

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

- Clauses are AND-ed; `OR` (upper case, a word of its own) is weaker: `a OR b -c` is `a OR (b AND NOT c)`; `-`
  excludes; phrases match words in order, exactly (no stems, no prefixes). A term of several words (`2026-12-19`) is a
  phrase.
- `name:` filters by a facet when the index has one of that name (`kind:invoice`, exact after folding), restricts to a
  field when it has one (`title:` – the columns of the field's weight class, so fields of one class are not told
  apart), takes a range when it is `date:` (each end the whole year, month or day it names). Other names are words:
  `ratio:1` searches the phrase `ratio 1`.
- At most 32 clauses and depth 4; beyond, the query is refused with its position (in characters), as is a `)` without
  its `(` or a `(` without its `)`. Everything else is taken: a query is typed as one searches.
- The parser never panics and never sends text to FTS5's own syntax: the index builds FTS5 expressions from folded
  words alone, each quoted; facets and dates are bound parameters of SQL.

## 7. Storage

All indexes of a database share five tables, their rows carrying the index's name:

| Table | Holds |
|---|---|
| `search_meta` | name, format, languages, the weight classes each field was seen in, the cursor (JSON) |
| `search_docs` | rowid, index, id, scope, stamp, date |
| `search_fields` | the fields' texts as given, with their weight and language – for snippets |
| `search_facets` | the document's rowid, name, value, value folded |
| `search_text` | FTS5, contentless (`contentless_delete`): per weight class a column of folded words and one of stems; fields of one class kept apart by a private-use character no word holds |

A change of `format` or of the languages empties the index and forgets its cursor; the next rounds build it anew.
Rounds run in one savepoint each, so an index is never half a document.

What is removed is gone, not marked: the index sets `PRAGMA secure_delete` on the connection (freed pages are
overwritten), FTS5's `secure-delete` on its table, and merges FTS5's segments (`optimize`) after a round, a removal or a
scope's removal took documents out – `secure-delete` alone leaves a removed word's empty entry. A test reads the whole
sealed store of a vault after it was forgotten and finds none of its words. The cost of `optimize` on large indexes is
OPEN (section 13).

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

- Stemmers against Snowball's vocabularies (all words); folding: the tables against UnicodeData.txt of Unicode 17.0;
  words against UAX #29's WordBreakTest.txt – the lines whose characters are all of the classes kernoid follows and
  where Rust's tables agree with Word_Break (WordBreakProperty.txt).
- The parser: every rule, the bounds; 5000 random queries – each refused with a position or answered, never an error
  of the database.
- The index: rounds with a limit, unchanged stamps, removal, complete scopes, rebuild, a change of format beside another
  index; ranking by weight, snippets, facets, dates, scopes, pages, permissions; results equal a naive scan over the
  same documents (300 random queries over 60 documents).
- Streams as a source: new events, a forgotten space.
- The vault: index, search by name, path, content, facets and date; rename, trash, new version, removal; the space
  forgotten – nothing of it in the index nor anywhere in the sealed store's bytes.
- Mail: subject, people, body, attachments, facets, date; a message gone.
- WASM: the same tests in the browser build – OPEN with step 4.

## 11. Not part of it

- Server-side search of plaintext data (mail, files) – it stays as it is.
- Reading text out of PDFs and office files – documents are aktujo's ([0008](0008-suite-and-building-blocks.md), 1.5);
  kernoid indexes text a program hands over, and the plain-text files of vaults itself.
- Search across devices or on the relay (searchable encryption): not planned.

## 12. Implementation plan

1. `kit/search`: tokens, folding, stemmers with their tests – done (2026-12-19).
2. Query parser, index tables, `update`/`search`, the property test – done.
3. Sources for streams, vaults and E2E mail; `search_filtered` – done, the adapter to `kernoid-access` OPEN.
4. WASM build, web app, terminal app, `KSearchField` and the bridge – OPEN.
5. aktujo moves over (in aktujo).

## 13. Open

- Settled: FTS5 is in the kit's native build (rusqlite's bundled SQLite 3.54, with `contentless_delete` and
  `secure-delete`). **OPEN:** that sqlite-wasm-rs builds it into the browser's SQLite – checked with step 4, a feature
  flag otherwise.
- Settled: Snowball's vocabularies are BSD-3-Clause, taken as test data (`LICENSES/BSD-3-Clause.txt`, `REUSE.toml`);
  the Unicode files Unicode-3.0.
- **OPEN:** the size of an index on phones – measured with a large space; if needed, low-weight text (bodies) only
  for the newest N documents, names and facets always. With it the cost of `optimize` after removals.
- **OPEN:** infix matches in German compounds; prefix matches ranking lower than whole words (section 5).
- **OPEN:** an adapter from `search_filtered` to `kernoid-access` ([0016](0016-access.md)) once its crate is there.
- **OPEN:** the apps (section 8): `KSearchField`, the bridge's `search`, the web app's worker, the terminal app's `/`,
  and feeding `MailSource` from what the SDK decrypts.
- **OPEN:** a vault's file whose original the device has not loaded is indexed by name; its content comes only when
  its version changes again.
