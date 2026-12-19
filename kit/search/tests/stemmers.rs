// SPDX-License-Identifier: MIT
//! The stemmers against Snowball's vocabularies and their expected outputs (snowballstem/snowball-data at
//! 1ac166d3b223, BSD-3-Clause, `tests/data/snowball/COPYING`).

use kernoid_search::Language;

fn check(language: Language, dir: &str) {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/snowball/");
    let words = std::fs::read_to_string(format!("{base}{dir}/voc.txt")).unwrap();
    let stems = std::fs::read_to_string(format!("{base}{dir}/output.txt")).unwrap();
    let mut wrong = Vec::new();
    let mut count = 0;
    for (word, expected) in words.lines().zip(stems.lines()) {
        count += 1;
        let got = language.stem(word);
        if got != expected {
            wrong.push(format!("{word}: {got}, not {expected}"));
        }
    }
    assert!(count > 30_000, "{count} words");
    assert!(
        wrong.is_empty(),
        "{} of {count} wrong:\n{}",
        wrong.len(),
        wrong.iter().take(40).cloned().collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn english_against_snowballs_vocabulary() {
    check(Language::English, "english");
}

#[test]
fn german_against_snowballs_vocabulary() {
    check(Language::German, "german");
}
