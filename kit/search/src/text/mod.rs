// SPDX-License-Identifier: MIT
//! Text as the index sees it (KPR-0017, 5): words cut at Unicode word boundaries, folded, stemmed.
//!
//! **Words** follow UAX #29's rules for letters and digits – WB4 (marks and format characters stay with what they
//! follow), WB5–WB12 (letters and digits together, joined across one apostrophe, full stop, colon or the like between
//! letters, across one comma, full stop or the like between digits), WB13 (katakana) – on the tables of the Unicode
//! version Rust's `char` uses: a letter is what `char::is_alphabetic` says, a digit what `char::is_numeric` says.
//! Ideographs and hiragana are a word each. What UAX #29 joins otherwise – underscores (WB13a/b), emoji, regional
//! indicators – is not a word here. `2026-12-19` is three words, `19,99` one.
//!
//! **Folding** lowercases, removes nonspacing marks after canonical decomposition (`é` → `e`, `ä` → `a`), writes `ß` as
//! `ss` and drops the punctuation inside a word (`19,99` → `1999`, `don't` → `dont`) – the index and the query fold
//! alike. The decomposition table is generated from UnicodeData.txt (`tables.rs`, checked by `tests/unicode.rs`).

mod tables;

use crate::Language;

/// The longest word kept, in characters; longer ones are cut there.
pub const MAX_WORD: usize = 64;

/// A word of a text: its bytes there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word<'a> {
    pub text: &'a str,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Letter,
    Digit,
    /// A word of its own: ideographs, hiragana.
    Single,
    Katakana,
    MidLetter,
    MidNum,
    /// Between letters as between digits: full stop, apostrophe.
    MidNumLet,
    /// Marks and format characters: part of what they follow.
    Extend,
    Other,
}

fn in_ranges(table: &[(u32, u32)], c: char) -> bool {
    let c = c as u32;
    table
        .binary_search_by(|&(a, b)| {
            if b < c {
                std::cmp::Ordering::Less
            } else if a > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn class(c: char) -> Class {
    match c {
        '\'' | '.' | '\u{2018}' | '\u{2019}' | '\u{2024}' | '\u{FE52}' | '\u{FF07}' | '\u{FF0E}' => Class::MidNumLet,
        ':' | '\u{00B7}' | '\u{0387}' | '\u{055F}' | '\u{05F4}' | '\u{2027}' | '\u{FE13}' | '\u{FE55}' | '\u{FF1A}' => {
            Class::MidLetter
        }
        ',' | ';' | '\u{037E}' | '\u{0589}' | '\u{060C}' | '\u{060D}' | '\u{066C}' | '\u{07F8}' | '\u{2044}'
        | '\u{FE10}' | '\u{FE14}' | '\u{FE50}' | '\u{FE54}' | '\u{FF0C}' | '\u{FF1B}' => Class::MidNum,
        '\u{00AD}' | '\u{200C}' | '\u{200D}' | '\u{200E}' | '\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' => {
            Class::Extend
        }
        '\u{3041}'..='\u{309F}'
        | '\u{3400}'..='\u{4DBF}'
        | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}'
        | '\u{20000}'..='\u{3FFFF}' => Class::Single,
        '\u{30A0}'..='\u{30FF}' | '\u{31F0}'..='\u{31FF}' | '\u{FF66}'..='\u{FF9F}' => Class::Katakana,
        c if in_ranges(tables::MARKS, c) => Class::Extend,
        c if c.is_numeric() => Class::Digit,
        c if c.is_alphabetic() => Class::Letter,
        _ => Class::Other,
    }
}

/// The words of a text, in order.
pub fn words(text: &str) -> Vec<Word<'_>> {
    // Characters with their classes, marks folded into what they follow (WB4).
    let mut chars: Vec<(usize, usize, Class)> = Vec::new();
    for (at, c) in text.char_indices() {
        let class = class(c);
        let end = at + c.len_utf8();
        match (class, chars.last_mut()) {
            (Class::Extend, Some(last)) if last.1 == at => last.1 = end,
            _ => chars.push((at, end, class)),
        }
    }
    let is_letter = |i: usize| chars.get(i).is_some_and(|c| c.2 == Class::Letter);
    let is_digit = |i: usize| chars.get(i).is_some_and(|c| c.2 == Class::Digit);
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let (start, _, first) = chars[i];
        match first {
            Class::Single => {
                out.push(word(text, start, chars[i].1));
                i += 1;
            }
            Class::Katakana => {
                let mut j = i + 1;
                while j < chars.len() && chars[j].2 == Class::Katakana {
                    j += 1;
                }
                out.push(word(text, start, chars[j - 1].1));
                i = j;
            }
            Class::Letter | Class::Digit => {
                let mut j = i + 1;
                while let Some(&(_, _, class)) = chars.get(j) {
                    let previous = chars[j - 1].2;
                    match class {
                        Class::Letter | Class::Digit => j += 1,
                        // WB6/7: letter (MidLetter | MidNumLet) letter; WB11/12: digit (MidNum | MidNumLet) digit.
                        Class::MidLetter if previous == Class::Letter && is_letter(j + 1) => j += 2,
                        Class::MidNum if previous == Class::Digit && is_digit(j + 1) => j += 2,
                        Class::MidNumLet
                            if (previous == Class::Letter && is_letter(j + 1))
                                || (previous == Class::Digit && is_digit(j + 1)) =>
                        {
                            j += 2
                        }
                        _ => break,
                    }
                }
                out.push(word(text, start, chars[j - 1].1));
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

fn word(text: &str, start: usize, end: usize) -> Word<'_> {
    Word { text: &text[start..end], start, end }
}

fn base(c: char) -> Option<Option<char>> {
    let cp = c as u32;
    tables::BASE
        .binary_search_by_key(&cp, |&(from, _)| from)
        .ok()
        .map(|i| char::from_u32(tables::BASE[i].1).filter(|&b| b != '\0'))
}

/// A word lowercased, with the punctuation inside it gone, and nothing else changed: what the stemmers read.
pub fn lower(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for c in word.chars() {
        if matches!(class(c), Class::MidLetter | Class::MidNum | Class::MidNumLet) || c == '\u{00AD}' {
            continue;
        }
        out.extend(c.to_lowercase());
        if out.chars().count() >= MAX_WORD {
            break;
        }
    }
    out
}

/// A word folded: lowercase, without nonspacing marks, `ß` as `ss`, without punctuation inside.
pub fn fold(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for c in lower(word).chars() {
        match c {
            'ß' => out.push_str("ss"),
            c if in_ranges(tables::NONSPACING, c) => {}
            c if matches!(class(c), Class::Extend) && !in_ranges(tables::MARKS, c) => {}
            c => match base(c) {
                Some(Some(b)) => out.extend(b.to_lowercase()),
                Some(None) => {}
                None => out.push(c),
            },
        }
    }
    out
}

/// A facet's value folded: lowercase, without nonspacing marks, `ß` as `ss` – nothing else changed, punctuation kept.
pub fn fold_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.trim().chars().flat_map(char::to_lowercase) {
        match c {
            'ß' => out.push_str("ss"),
            c if in_ranges(tables::NONSPACING, c) => {}
            c => match base(c) {
                Some(Some(b)) => out.extend(b.to_lowercase()),
                Some(None) => {}
                None => out.push(c),
            },
        }
    }
    out
}

/// German's other spellings of umlauts: `ae`, `oe`, `ue` (not after `q`) as `a`, `o`, `u` – a folded word as it
/// would be had it been written with umlauts.
pub fn fold_umlaut_spelling(folded: &str) -> String {
    let chars: Vec<char> = folded.chars().collect();
    let mut out = String::with_capacity(folded.len());
    let mut i = 0;
    while i < chars.len() {
        out.push(chars[i]);
        if matches!(chars[i], 'a' | 'o' | 'u')
            && chars.get(i + 1) == Some(&'e')
            && !(chars[i] == 'u' && i > 0 && chars[i - 1] == 'q')
        {
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// A word's stem in a language, folded.
pub fn stem(word: &str, language: Language) -> String {
    match language {
        // German's stemmer reads umlauts and ß and writes none.
        Language::German => fold(&language.stem(&lower(word))),
        Language::English => language.stem(&fold(word)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(text: &str) -> Vec<&str> {
        words(text).into_iter().map(|w| w.text).collect()
    }

    #[test]
    fn words_and_numbers() {
        assert_eq!(texts("Am 2026-12-19 kostet's 19,99 €."), ["Am", "2026", "12", "19", "kostet's", "19,99"]);
        assert_eq!(texts("e.g. don't U.S.A."), ["e.g", "don't", "U.S.A"]);
        assert_eq!(texts("ratio:1 a:b"), ["ratio", "1", "a:b"]);
        assert_eq!(texts("日本語テキスト"), ["日", "本", "語", "テキスト"]);
        assert_eq!(texts("e\u{301}te\u{301}"), ["e\u{301}te\u{301}"]);
        assert_eq!(texts("  "), Vec::<&str>::new());
    }

    #[test]
    fn folding() {
        assert_eq!(fold("Müller"), "muller");
        assert_eq!(fold("Straße"), "strasse");
        assert_eq!(fold("Ångström"), "angstrom");
        assert_eq!(fold("e\u{301}te\u{301}"), "ete");
        assert_eq!(fold("19,99"), "1999");
        assert_eq!(fold("don't"), "dont");
        assert_eq!(fold_umlaut_spelling("mueller"), "muller");
        assert_eq!(fold_umlaut_spelling("quelle"), "quelle");
    }

    #[test]
    fn stems_fold() {
        assert_eq!(stem("Müllers", Language::German), "mull");
        assert_eq!(stem("Muellers", Language::German), "mull");
        assert_eq!(stem("Rechnungen", Language::German), "rechnung");
        assert_eq!(stem("running", Language::English), "run");
        assert_eq!(stem("Café", Language::English), "cafe");
    }
}
