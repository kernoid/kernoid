// SPDX-License-Identifier: MIT
//! The index end to end: rounds from a source, removal, rebuilding, searching with every part of the query language,
//! permissions, snippets – and results against a naive scan over the same documents.

use std::cell::RefCell;
use std::collections::BTreeMap;

use kernoid_search::{
    Change, Changes, Document, Field, Index, IndexError, Indexer, Language, Query, SearchOptions, Sort, Source,
    SourceError, Weight, text,
};
use rusqlite::Connection;

fn doc(id: &str, scope: &str, title: &str, body: &str) -> Document {
    Document {
        id: id.into(),
        scope: scope.into(),
        fields: vec![
            Field::new("title", title, Weight::High, None),
            Field::new("body", body, Weight::Low, Some(Language::German)),
        ],
        facets: vec![],
        date: None,
    }
}

fn ids(index: &Index<'_>, query: &str) -> Vec<String> {
    let query = Query::parse(query).unwrap();
    let options = SearchOptions { limit: 100, ..SearchOptions::default() };
    let mut found: Vec<String> = index.search(&query, &options).unwrap().hits.into_iter().map(|h| h.id).collect();
    found.sort();
    found
}

fn languages() -> [Language; 2] {
    [Language::German, Language::English]
}

#[test]
fn terms_phrases_prefixes_stems_and_spellings() {
    let db = Connection::open_in_memory().unwrap();
    let index = Index::open(&db, "docs", 1, &languages()).unwrap();
    index
        .put(&doc("1", "a", "Rechnungsnummer 2026-12-19", "Die Rechnung von Herrn Müller über 19,99 €"), "s1")
        .unwrap();
    index.put(&doc("2", "a", "Running notes", "Mr Mueller was running late"), "s2").unwrap();
    index.put(&doc("3", "b", "Straße und Häuser", "nichts weiter"), "s3").unwrap();

    assert_eq!(ids(&index, "rechnung"), ["1"]);
    // A term of four letters or more is a prefix too: Rechnungsnummer.
    assert_eq!(ids(&index, "rechnungsnummer"), ["1"]);
    assert_eq!(ids(&index, "rechn*"), ["1"]);
    // Müller, Mueller, Muller find each other.
    assert_eq!(ids(&index, "müller"), ["1", "2"]);
    assert_eq!(ids(&index, "mueller"), ["1", "2"]);
    assert_eq!(ids(&index, "muller"), ["1", "2"]);
    assert_eq!(ids(&index, "strasse"), ["3"]);
    assert_eq!(ids(&index, "haus"), ["3"]);
    // Stems: runs → run.
    assert_eq!(ids(&index, "runs"), ["2"]);
    assert_eq!(ids(&index, "19,99"), ["1"]);
    assert_eq!(ids(&index, "2026-12-19"), ["1"]);
    // Phrases: in order, exactly.
    assert_eq!(ids(&index, "\"running late\""), ["2"]);
    assert!(ids(&index, "\"late running\"").is_empty());
    // AND, OR, NOT, groups.
    assert_eq!(ids(&index, "müller rechnung"), ["1"]);
    assert_eq!(ids(&index, "müller -rechnung"), ["2"]);
    assert_eq!(ids(&index, "strasse OR rechnung"), ["1", "3"]);
    assert_eq!(ids(&index, "(strasse OR rechnung) -(müller)"), ["3"]);
    // Fields.
    assert_eq!(ids(&index, "title:running"), ["2"]);
    assert!(ids(&index, "title:müller").is_empty());
    // An empty query finds everything.
    assert_eq!(ids(&index, ""), ["1", "2", "3"]);
    // Nothing of FTS5's own syntax goes through.
    assert!(ids(&index, "NEAR(a b) title : \"x\" ^ * {high_w}: AND NOT").is_empty());
}

#[test]
fn facets_dates_scopes_sorting_and_counts() {
    let db = Connection::open_in_memory().unwrap();
    let index = Index::open(&db, "docs", 1, &languages()).unwrap();
    let day = 86_400;
    for (id, kind, label, days) in
        [("1", "invoice", "Paid", 20_454), ("2", "invoice", "open", 20_500), ("3", "letter", "Paid", 20_600)]
    {
        let mut d = doc(id, if id == "3" { "b" } else { "a" }, "Dokument", "Text");
        d.facets = vec![("kind".into(), kind.into()), ("label".into(), label.into())];
        d.date = Some(days * day);
        index.put(&d, "s").unwrap();
    }
    assert_eq!(ids(&index, "kind:invoice"), ["1", "2"]);
    assert_eq!(ids(&index, "label:paid"), ["1", "3"]);
    assert_eq!(ids(&index, "-kind:invoice"), ["3"]);
    // 20454 days: 2026-01-01.
    assert_eq!(ids(&index, "date:2026-01-01"), ["1"]);
    assert_eq!(ids(&index, "date:2026-01..2026-02"), ["1", "2"]);
    assert_eq!(ids(&index, "date:..2025"), Vec::<String>::new());
    // An unknown name is words: "ratio 1".
    assert!(ids(&index, "ratio:1").is_empty());

    let query = Query::parse("dokument").unwrap();
    let options = SearchOptions {
        scopes: vec!["a".into()],
        sort: Sort::DateOldest,
        facets: vec!["kind".into(), "label".into()],
        ..SearchOptions::default()
    };
    let results = index.search(&query, &options).unwrap();
    assert_eq!(results.total, 2);
    assert_eq!(results.hits.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["1", "2"]);
    assert_eq!(results.facets["kind"], [("invoice".to_owned(), 2)]);
    assert_eq!(results.facets["label"].len(), 2);
    let newest = index.search(&query, &SearchOptions { sort: Sort::DateNewest, ..SearchOptions::default() }).unwrap();
    assert_eq!(newest.hits[0].id, "3");
    // Pages.
    let page = index
        .search(&query, &SearchOptions { limit: 1, offset: 1, sort: Sort::DateOldest, ..SearchOptions::default() })
        .unwrap();
    assert_eq!((page.total, page.hits.len(), page.hits[0].id.as_str()), (3, 1, "2"));
}

#[test]
fn rank_snippets_and_permissions() {
    let db = Connection::open_in_memory().unwrap();
    let index = Index::open(&db, "docs", 1, &languages()).unwrap();
    index
        .put(&doc("body", "a", "Etwas", "Hier steht weit hinten im Text etwas über den Vertrag, sonst nichts."), "s")
        .unwrap();
    index.put(&doc("title", "a", "Vertrag", "Inhalt"), "s").unwrap();
    let query = Query::parse("vertrag").unwrap();
    let results = index.search(&query, &SearchOptions::default()).unwrap();
    // A match in the title counts more.
    assert_eq!(results.hits[0].id, "title");
    assert!(results.hits[0].rank > results.hits[1].rank);
    let snippet = &results.hits[1].snippets[0];
    assert_eq!(snippet.field, "body");
    let (a, b) = snippet.marks[0];
    assert_eq!(&snippet.text[a..b], "Vertrag");
    // Permissions: what may not be read is neither shown nor counted.
    let results = index.search_filtered(&query, &SearchOptions::default(), |hit| hit.id != "title").unwrap();
    assert_eq!((results.total, results.hits.len(), results.hits[0].id.as_str()), (1, 1, "body"));
}

/// A source over documents in memory: every round lists them all with their stamps (a complete scope).
struct Memory {
    docs: RefCell<BTreeMap<String, (String, Document)>>,
    asked: RefCell<usize>,
}

impl Source for Memory {
    type Cursor = u64;
    fn changes(&self, cursor: Option<&u64>, _limit: usize) -> Result<Changes<u64>, SourceError> {
        let changes = self
            .docs
            .borrow()
            .iter()
            .map(|(id, (stamp, _))| Change { id: id.clone(), stamp: Some(stamp.clone()) })
            .collect();
        Ok(Changes { changes, cursor: cursor.copied().unwrap_or(0) + 1, more: false, complete: vec!["a".into()] })
    }
}

impl Indexer for Memory {
    fn document(&self, id: &str) -> Result<Option<Document>, IndexError> {
        *self.asked.borrow_mut() += 1;
        Ok(self.docs.borrow().get(id).map(|(_, d)| d.clone()))
    }
}

#[test]
fn rounds_removal_rebuild_and_format() {
    let db = Connection::open_in_memory().unwrap();
    let memory = Memory { docs: RefCell::new(BTreeMap::new()), asked: RefCell::new(0) };
    for i in 0..5 {
        memory
            .docs
            .borrow_mut()
            .insert(format!("d{i}"), ("1".into(), doc(&format!("d{i}"), "a", &format!("Titel {i}"), "Inhalt")));
    }
    let index = Index::open(&db, "docs", 1, &languages()).unwrap();
    // Two at a time: three rounds.
    let round = index.update(&memory, &memory, 2).unwrap();
    assert!(round.more && round.indexed == 2);
    let round = index.update(&memory, &memory, 2).unwrap();
    assert!(round.more && round.unchanged == 2);
    let round = index.update(&memory, &memory, 2).unwrap();
    assert!(!round.more && round.indexed == 1);
    assert_eq!(index.len().unwrap(), 5);
    assert_eq!(*memory.asked.borrow(), 5);
    // Unchanged stamps: nothing to do.
    let round = index.update(&memory, &memory, 10).unwrap();
    assert_eq!((round.indexed, round.unchanged), (0, 5));
    // A change, and one gone from its complete scope.
    memory.docs.borrow_mut().get_mut("d1").unwrap().0 = "2".into();
    memory.docs.borrow_mut().get_mut("d1").unwrap().1.fields[0].text = "Neuer Name".into();
    memory.docs.borrow_mut().remove("d2");
    let round = index.update(&memory, &memory, 10).unwrap();
    assert_eq!((round.indexed, round.removed), (1, 1));
    assert_eq!(ids(&index, "neuer"), ["d1"]);
    assert!(ids(&index, "titel").iter().all(|id| id != "d2"));
    assert_eq!(db.query_row("SELECT count(*) FROM search_fields", [], |r| r.get::<_, i64>(0)).unwrap(), 8);

    // Removal leaves nothing behind.
    index.remove("d0").unwrap();
    index.remove_scope("a").unwrap();
    assert!(index.is_empty().unwrap());
    for table in ["search_docs", "search_fields", "search_facets"] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_, i64>(0)).unwrap(),
            0,
            "{table}"
        );
    }
    assert!(ids(&index, "titel").is_empty());

    // Rebuild: everything indexed again.
    index.update(&memory, &memory, 10).unwrap();
    assert_eq!(index.len().unwrap(), 4);
    index.rebuild().unwrap();
    assert!(index.is_empty().unwrap());
    index.update(&memory, &memory, 10).unwrap();
    assert_eq!(index.len().unwrap(), 4);
    // Another format empties it; another index beside it is left alone.
    let other = Index::open(&db, "other", 1, &[Language::English]).unwrap();
    other.put(&doc("x", "a", "Other", ""), "s").unwrap();
    let index = Index::open(&db, "docs", 2, &languages()).unwrap();
    assert!(index.is_empty().unwrap());
    assert_eq!(other.len().unwrap(), 1);
    assert_eq!(ids(&other, "other"), ["x"]);
}

/// A small generator of random numbers (xorshift), so that the tests need nothing more.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[(self.next() % of.len() as u64) as usize]
    }
}

#[test]
fn any_query_is_answered_or_refused() {
    let db = Connection::open_in_memory().unwrap();
    let index = Index::open(&db, "docs", 1, &languages()).unwrap();
    index.put(&doc("1", "a", "Haus", "Garten"), "s").unwrap();
    let pieces = [
        "a", "Haus", "\"", "(", ")", "-", "*", ":", "OR", "AND", "NOT", "NEAR", "^", "{", "}", "+", " ", "title:",
        "date:", "..", "2026", "kind:", "'", "\\", "\u{0}", "ß", "é", "日", "\u{301}", ",", ".", "--", "x*y", "%",
    ];
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..5000 {
        let length = random.next() % 12;
        let text: String = (0..length).map(|_| *random.pick(&pieces)).collect();
        // Refused with a position, or answered – never an error of the database.
        if let Ok(query) = Query::parse(&text) {
            index.search(&query, &SearchOptions::default()).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        }
    }
}

/// What the index should find, scanned naively: does a document match a single word term?
fn naive_term(document: &Document, term: &str, languages: &[Language]) -> bool {
    let folded = text::fold(term);
    let other = text::fold_umlaut_spelling(&folded);
    let stems: Vec<String> = languages.iter().map(|&l| text::stem(term, l)).collect();
    document.fields.iter().any(|field| {
        let field_languages: Vec<Language> = field.language.map(|l| vec![l]).unwrap_or_else(|| languages.to_vec());
        text::words(&field.text).into_iter().any(|w| {
            let f = text::fold(w.text);
            f == folded
                || f == other
                || (folded.chars().count() >= 4 && f.starts_with(&folded))
                || field_languages.iter().any(|&l| stems.contains(&text::stem(w.text, l)))
        })
    })
}

#[test]
fn results_equal_a_naive_scan() {
    type Expected = Box<dyn Fn(&Document) -> bool>;
    let words = [
        "Haus",
        "Häuser",
        "Hausboot",
        "Garten",
        "Gärten",
        "Rechnung",
        "Rechnungen",
        "Müller",
        "Mueller",
        "running",
        "runs",
        "ran",
        "Straße",
        "strasse",
        "Vertrag",
        "Verträge",
        "Buch",
        "Bücher",
        "cat",
        "cats",
        "Zahl",
        "2026",
    ];
    let languages = languages();
    let mut random = Random(42);
    let db = Connection::open_in_memory().unwrap();
    let index = Index::open(&db, "docs", 1, &languages).unwrap();
    let mut documents = Vec::new();
    for i in 0..60 {
        let mut text = || (0..1 + random.next() % 5).map(|_| *random.pick(&words)).collect::<Vec<_>>().join(" ");
        let d = doc(&format!("{i:02}"), "a", &text(), &text());
        index.put(&d, "s").unwrap();
        documents.push(d);
    }
    for _ in 0..300 {
        let (a, b, c) = (*random.pick(&words), *random.pick(&words), *random.pick(&words));
        let (query, expected): (String, Expected) = match random.next() % 4 {
            0 => (a.into(), Box::new(move |d| naive_term(d, a, &languages))),
            1 => (format!("{a} {b}"), Box::new(move |d| naive_term(d, a, &languages) && naive_term(d, b, &languages))),
            // OR is weaker than AND: a OR (b AND NOT c).
            2 => (
                format!("{a} OR {b} -{c}"),
                Box::new(move |d| {
                    naive_term(d, a, &languages) || (naive_term(d, b, &languages) && !naive_term(d, c, &languages))
                }),
            ),
            _ => (
                format!("-({a} OR {b})"),
                Box::new(move |d| !(naive_term(d, a, &languages) || naive_term(d, b, &languages))),
            ),
        };
        let mut wanted: Vec<String> = documents.iter().filter(|d| expected(d)).map(|d| d.id.clone()).collect();
        wanted.sort();
        let got = ids(&index, &query);
        if got != wanted {
            for d in documents.iter().filter(|d| got.contains(&d.id) != wanted.contains(&d.id)) {
                eprintln!("{}: {:?} / {:?}", d.id, d.fields[0].text, d.fields[1].text);
            }
        }
        assert_eq!(got, wanted, "{query}");
    }
}
