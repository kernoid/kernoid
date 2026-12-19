// SPDX-License-Identifier: MIT
//! The German stemmer of Snowball ("german"), written from its description at snowballstem.org and the algorithm's
//! Snowball source (snowballstem/snowball `algorithms/german.sbl` at ae7477951f04, which takes `ae`, `oe`, `ue` as
//! umlauts) – not from a generated stemmer. Tested against Snowball's vocabulary and its expected output
//! (`tests/stemmers.rs`). Its stems carry no umlauts: `Müller`, `Mueller` and `Muller` stem alike.

fn is_v(c: char) -> bool {
    matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y' | 'ä' | 'ö' | 'ü')
}

fn s_ending(c: char) -> bool {
    "bdfghklmnrt".contains(c)
}

fn st_ending(c: char) -> bool {
    "bdfghklmnt".contains(c)
}

fn et_ending(c: char) -> bool {
    "dfgklmnrstUzä".contains(c)
}

fn ends(w: &[char], suffix: &str) -> bool {
    let n = suffix.chars().count();
    w.len() >= n && w[w.len() - n..].iter().copied().eq(suffix.chars())
}

fn longest<'a>(w: &[char], suffixes: &[&'a str]) -> Option<&'a str> {
    suffixes.iter().copied().filter(|s| ends(w, s)).max_by_key(|s| s.chars().count())
}

fn cut(w: &mut Vec<char>, suffix: &str) {
    w.truncate(w.len() - suffix.chars().count());
}

/// The stem of a lowercase German word.
pub fn stem(word: &str) -> String {
    let mut w: Vec<char> = word.chars().collect();
    // Prelude: u and y between vowels are consonants (U, Y); ß is ss; ae, oe, ue are umlauts, but not in qu.
    let mut i = 0;
    while i + 2 < w.len() {
        if is_v(w[i]) && matches!(w[i + 1], 'u' | 'y') && is_v(w[i + 2]) {
            w[i + 1] = if w[i + 1] == 'u' { 'U' } else { 'Y' };
            i += 2;
        } else {
            i += 1;
        }
    }
    let mut prepared = Vec::with_capacity(w.len());
    let mut i = 0;
    while i < w.len() {
        let next = w.get(i + 1).copied();
        match (w[i], next) {
            ('ß', _) => {
                prepared.extend(['s', 's']);
                i += 1;
            }
            ('a', Some('e')) => {
                prepared.push('ä');
                i += 2;
            }
            ('o', Some('e')) => {
                prepared.push('ö');
                i += 2;
            }
            ('u', Some('e')) => {
                prepared.push('ü');
                i += 2;
            }
            ('q', Some('u')) => {
                prepared.extend(['q', 'u']);
                i += 2;
            }
            (c, _) => {
                prepared.push(c);
                i += 1;
            }
        }
    }
    let mut w = prepared;

    // Regions: R1 after the first non-vowel following a vowel, at least 3 letters in; R2 the same after R1.
    let n = w.len();
    let (mut p1, mut p2) = (n, n);
    if n >= 3
        && let Some(at) = past_vowel_consonant(&w, 0)
    {
        p1 = at.max(3);
        if let Some(at2) = past_vowel_consonant(&w, at) {
            p2 = at2;
        }
    }

    step_1(&mut w, p1);
    step_2(&mut w, p1);
    step_3(&mut w, p1, p2);
    step_4(&mut w);

    w.into_iter()
        .map(|c| match c {
            'Y' => 'y',
            'U' | 'ü' => 'u',
            'ä' => 'a',
            'ö' => 'o',
            c => c,
        })
        .collect()
}

fn past_vowel_consonant(w: &[char], from: usize) -> Option<usize> {
    let vowel = (from..w.len()).find(|&i| is_v(w[i]))?;
    let consonant = (vowel + 1..w.len()).find(|&i| !is_v(w[i]))?;
    Some(consonant + 1)
}

fn step_1(w: &mut Vec<char>, p1: usize) {
    let suffixes = ["em", "ern", "er", "erin", "erinnen", "e", "en", "es", "s", "ln", "lns"];
    let Some(suffix) = longest(w, &suffixes) else { return };
    let start = w.len() - suffix.chars().count();
    if start < p1 {
        return;
    }
    match suffix {
        "em" => {
            if !ends(&w[..start], "syst") {
                cut(w, suffix);
            }
        }
        "ern" | "er" | "erin" | "erinnen" => cut(w, suffix),
        "e" | "en" | "es" => {
            cut(w, suffix);
            if ends(w, "niss") {
                w.pop();
            }
        }
        "s" => {
            if start >= 1 && s_ending(w[start - 1]) {
                cut(w, suffix);
            }
        }
        _ => {
            cut(w, suffix);
            w.push('l');
        }
    }
}

fn step_2(w: &mut Vec<char>, p1: usize) {
    let Some(suffix) = longest(w, &["en", "er", "est", "st", "et"]) else { return };
    let start = w.len() - suffix.chars().count();
    if start < p1 {
        return;
    }
    match suffix {
        "st" => {
            // An st-ending with at least three letters before it.
            if start >= 4 && st_ending(w[start - 1]) {
                cut(w, suffix);
            }
        }
        "et" => {
            let stem = &w[..start];
            if start >= 1
                && et_ending(w[start - 1])
                && longest(stem, &["geordn", "intern", "plan", "tick", "tr"]).is_none()
            {
                cut(w, suffix);
            }
        }
        _ => cut(w, suffix),
    }
}

fn step_3(w: &mut Vec<char>, p1: usize, p2: usize) {
    let Some(suffix) = longest(w, &["end", "ung", "ig", "ik", "isch", "lich", "heit", "keit"]) else { return };
    let start = w.len() - suffix.chars().count();
    if start < p2 {
        return;
    }
    let e_before = |w: &[char], at: usize| at >= 1 && w[at - 1] == 'e';
    match suffix {
        "end" | "ung" => {
            cut(w, suffix);
            if ends(w, "ig") {
                let at = w.len() - 2;
                if !e_before(w, at) && at >= p2 {
                    w.truncate(at);
                }
            }
        }
        "ig" | "ik" | "isch" => {
            if !e_before(w, start) {
                cut(w, suffix);
            }
        }
        "lich" | "heit" => {
            cut(w, suffix);
            if let Some(more) = longest(w, &["er", "en"])
                && w.len() - 2 >= p1
            {
                cut(w, more);
            }
        }
        _ => {
            cut(w, suffix);
            if let Some(more) = longest(w, &["lich", "ig"])
                && w.len() - more.len() >= p2
            {
                cut(w, more);
            }
        }
    }
}

fn step_4(w: &mut Vec<char>) {
    let Some(suffix) = longest(w, &["'s", "'sch", "'"]) else { return };
    let start = w.len() - suffix.chars().count();
    if start >= 2 {
        cut(w, suffix);
    }
}

#[cfg(test)]
mod tests {
    use super::stem;

    #[test]
    fn spellings_of_umlauts_stem_alike() {
        assert_eq!(stem("müller"), stem("mueller"));
        assert_eq!(stem("müller"), stem("muller"));
        assert_eq!(stem("straße"), stem("strasse"));
        assert_eq!(stem("rechnungen"), stem("rechnung"));
    }
}
