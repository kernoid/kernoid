// SPDX-License-Identifier: MIT
//! The English stemmer of Snowball ("english", also called Porter2), written from its description at
//! snowballstem.org and the algorithm's Snowball source (snowballstem/snowball `algorithms/english.sbl` at
//! ae7477951f04) – not from a generated stemmer. Tested against Snowball's vocabulary and its expected output
//! (`tests/stemmers.rs`).
//!
//! The word is a vector of characters; regions R1 and R2 are character positions computed once, as Snowball's
//! integers are, and not moved when a suffix changes.

/// Words left alone or replaced as a whole.
const EXCEPTIONS: &[(&str, &str)] = &[
    ("skis", "ski"),
    ("skies", "sky"),
    ("idly", "idl"),
    ("gently", "gentl"),
    ("ugly", "ugli"),
    ("early", "earli"),
    ("only", "onli"),
    ("singly", "singl"),
    ("sky", "sky"),
    ("news", "news"),
    ("howe", "howe"),
    ("atlas", "atlas"),
    ("cosmos", "cosmos"),
    ("bias", "bias"),
    ("andes", "andes"),
];

/// Beginnings whose R1 starts right after them.
const PREFIXES: &[&str] = &["gener", "commun", "arsen", "past", "univers", "later", "emerg", "organ", "inter"];

fn is_v(c: char) -> bool {
    matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y')
}

fn is_v_wxy(c: char) -> bool {
    is_v(c) || matches!(c, 'w' | 'x' | 'Y')
}

fn ends(w: &[char], suffix: &str) -> bool {
    let n = suffix.chars().count();
    w.len() >= n && w[w.len() - n..].iter().copied().eq(suffix.chars())
}

fn is(w: &[char], word: &str) -> bool {
    w.iter().copied().eq(word.chars())
}

/// The longest of `suffixes` that `w` ends with.
fn longest<'a>(w: &[char], suffixes: &[&'a str]) -> Option<&'a str> {
    suffixes.iter().copied().filter(|s| ends(w, s)).max_by_key(|s| s.chars().count())
}

fn replace(w: &mut Vec<char>, suffix: &str, by: &str) {
    let n = suffix.chars().count();
    w.truncate(w.len() - n);
    w.extend(by.chars());
}

/// A short syllable ending at `end`.
fn short_v(w: &[char], end: usize) -> bool {
    let w = &w[..end];
    let n = w.len();
    (n >= 3 && !is_v_wxy(w[n - 1]) && is_v(w[n - 2]) && !is_v(w[n - 3]))
        || (n == 2 && !is_v(w[1]) && is_v(w[0]))
        || ends(w, "past")
}

/// The stem of a lowercase English word.
pub fn stem(word: &str) -> String {
    if let Some((_, to)) = EXCEPTIONS.iter().find(|(from, _)| *from == word) {
        return (*to).to_owned();
    }
    let mut w: Vec<char> = word.chars().collect();
    if w.len() < 3 {
        return word.to_owned();
    }
    // Prelude: an initial apostrophe goes; a y at the start or after a vowel is a consonant, Y.
    if w[0] == '\'' {
        w.remove(0);
    }
    let mut y_found = false;
    if w.first() == Some(&'y') {
        w[0] = 'Y';
        y_found = true;
    }
    for i in 1..w.len() {
        if w[i] == 'y' && is_v(w[i - 1]) {
            w[i] = 'Y';
            y_found = true;
        }
    }
    // Regions.
    let n = w.len();
    let (mut p1, mut p2) = (n, n);
    'regions: {
        let start =
            match PREFIXES.iter().filter(|p| w.starts_with(&p.chars().collect::<Vec<_>>())).max_by_key(|p| p.len()) {
                Some(prefix) => prefix.chars().count(),
                None => match past_vowel_consonant(&w, 0) {
                    Some(at) => at,
                    None => break 'regions,
                },
            };
        p1 = start;
        if let Some(at) = past_vowel_consonant(&w, p1) {
            p2 = at;
        }
    }

    step_1a(&mut w);
    step_1b(&mut w, p1);
    step_1c(&mut w);
    step_2(&mut w, p1);
    step_3(&mut w, p1, p2);
    step_4(&mut w, p2);
    step_5(&mut w, p1, p2);

    if y_found {
        for c in &mut w {
            if *c == 'Y' {
                *c = 'y';
            }
        }
    }
    w.into_iter().collect()
}

/// The position after the first non-vowel that follows a vowel, from `from` on.
fn past_vowel_consonant(w: &[char], from: usize) -> Option<usize> {
    let vowel = (from..w.len()).find(|&i| is_v(w[i]))?;
    let consonant = (vowel + 1..w.len()).find(|&i| !is_v(w[i]))?;
    Some(consonant + 1)
}

fn step_1a(w: &mut Vec<char>) {
    if let Some(suffix) = longest(w, &["'s'", "'s", "'"]) {
        replace(w, suffix, "");
    }
    let Some(suffix) = longest(w, &["sses", "ied", "ies", "s", "us", "ss"]) else { return };
    let start = w.len() - suffix.len();
    match suffix {
        "sses" => replace(w, suffix, "ss"),
        "ied" | "ies" => replace(w, suffix, if start >= 2 { "i" } else { "ie" }),
        // The letter before the s does not count; a vowel before it does.
        "s" if start >= 1 && w[..start - 1].iter().any(|&c| is_v(c)) => w.truncate(start),
        _ => {}
    }
}

fn step_1b(w: &mut Vec<char>, p1: usize) {
    let Some(suffix) = longest(w, &["eed", "eedly", "ed", "edly", "ing", "ingly"]) else { return };
    let start = w.len() - suffix.len();
    match suffix {
        "eed" | "eedly" => {
            if start >= p1 {
                let stem = &w[..start];
                if !(is(stem, "proc") || is(stem, "exc") || is(stem, "succ")) {
                    replace(w, suffix, "ee");
                }
            }
            return;
        }
        "ing" => {
            let stem = &w[..start];
            if ends(stem, "y") {
                // dying → die, lying → lie: one consonant before the y.
                if stem.len() == 2 && !is_v(stem[0]) {
                    w.truncate(start - 1);
                    w.extend(['i', 'e']);
                    return;
                }
            } else if let Some(word) = longest(stem, &["inn", "out", "cann", "herr", "earr", "even"])
                && stem.len() == word.len()
            {
                return;
            }
        }
        _ => {}
    }
    // ed, edly, ing, ingly with a vowel before them.
    if !w[..start].iter().any(|&c| is_v(c)) {
        return;
    }
    w.truncate(start);
    let n = w.len();
    if longest(w, &["at", "bl", "iz"]).is_some() {
        w.push('e');
    } else if longest(w, &["bb", "dd", "ff", "gg", "mm", "nn", "pp", "rr", "tt"]).is_some() {
        if !(n == 3 && matches!(w[0], 'a' | 'e' | 'o')) {
            w.pop();
        }
    } else if n == p1 && short_v(w, n) {
        w.push('e');
    }
}

fn step_1c(w: &mut [char]) {
    let n = w.len();
    if n >= 3 && matches!(w[n - 1], 'y' | 'Y') && !is_v(w[n - 2]) {
        w[n - 1] = 'i';
    }
}

const STEP_2: &[(&str, &str)] = &[
    ("tional", "tion"),
    ("enci", "ence"),
    ("anci", "ance"),
    ("abli", "able"),
    ("entli", "ent"),
    ("izer", "ize"),
    ("ization", "ize"),
    ("ational", "ate"),
    ("ation", "ate"),
    ("ator", "ate"),
    ("alism", "al"),
    ("aliti", "al"),
    ("alli", "al"),
    ("fulness", "ful"),
    ("ousli", "ous"),
    ("ousness", "ous"),
    ("iveness", "ive"),
    ("iviti", "ive"),
    ("biliti", "ble"),
    ("bli", "ble"),
    ("ogist", "og"),
    ("ogi", "og"),
    ("fulli", "ful"),
    ("lessli", "less"),
    ("li", ""),
];

fn table_suffix(w: &[char], table: &[(&'static str, &'static str)]) -> Option<(&'static str, &'static str)> {
    table.iter().copied().filter(|(s, _)| ends(w, s)).max_by_key(|(s, _)| s.len())
}

fn step_2(w: &mut Vec<char>, p1: usize) {
    let Some((suffix, by)) = table_suffix(w, STEP_2) else { return };
    let start = w.len() - suffix.len();
    if start < p1 {
        return;
    }
    let before = start.checked_sub(1).map(|i| w[i]);
    match suffix {
        "ogi" if before != Some('l') => {}
        "li" if !before.is_some_and(|c| "cdeghkmnrt".contains(c)) => {}
        _ => replace(w, suffix, by),
    }
}

const STEP_3: &[(&str, &str)] = &[
    ("tional", "tion"),
    ("ational", "ate"),
    ("alize", "al"),
    ("icate", "ic"),
    ("iciti", "ic"),
    ("ical", "ic"),
    ("ful", ""),
    ("ness", ""),
    ("ative", ""),
];

fn step_3(w: &mut Vec<char>, p1: usize, p2: usize) {
    let Some((suffix, by)) = table_suffix(w, STEP_3) else { return };
    let start = w.len() - suffix.len();
    if start < p1 || (suffix == "ative" && start < p2) {
        return;
    }
    replace(w, suffix, by);
}

const STEP_4: &[&str] = &[
    "al", "ance", "ence", "er", "ic", "able", "ible", "ant", "ement", "ment", "ent", "ism", "ate", "iti", "ous", "ive",
    "ize", "ion",
];

fn step_4(w: &mut Vec<char>, p2: usize) {
    let Some(suffix) = longest(w, STEP_4) else { return };
    let start = w.len() - suffix.len();
    if start < p2 {
        return;
    }
    if suffix == "ion" && !(start >= 1 && matches!(w[start - 1], 's' | 't')) {
        return;
    }
    w.truncate(start);
}

fn step_5(w: &mut Vec<char>, p1: usize, p2: usize) {
    let n = w.len();
    match w.last() {
        Some('e') => {
            let start = n - 1;
            if start >= p2 || (start >= p1 && !short_v(w, start)) {
                w.pop();
            }
        }
        Some('l') => {
            let start = n - 1;
            if start >= p2 && start >= 1 && w[start - 1] == 'l' {
                w.pop();
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::stem;

    #[test]
    fn examples_of_the_description() {
        for (word, expected) in [
            ("consign", "consign"),
            ("consigned", "consign"),
            ("consigning", "consign"),
            ("consignment", "consign"),
            ("generously", "generous"),
            ("dying", "die"),
            ("inning", "inning"),
            ("proceed", "proceed"),
            ("hopping", "hop"),
            ("hoped", "hope"),
            ("skies", "sky"),
            ("cries", "cri"),
            ("ties", "tie"),
        ] {
            assert_eq!(stem(word), expected, "{word}");
        }
    }
}
