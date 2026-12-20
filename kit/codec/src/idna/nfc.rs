// SPDX-License-Identifier: MIT
//! Normalization Form C (UAX #15) for IDNA: canonical decomposition, canonical ordering, canonical composition –
//! on the tables generated from UnicodeData.txt and CompositionExclusions.txt, Hangul syllables by their arithmetic.

use super::tables::{CCC, COMPOSITION, DECOMPOSITION};

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// The canonical combining class of `c`.
pub(crate) fn ccc(c: char) -> u8 {
    let c = u32::from(c);
    match CCC.binary_search_by(|&(start, end, _)| {
        if end < c {
            std::cmp::Ordering::Less
        } else if start > c {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(index) => CCC[index].2,
        Err(_) => 0,
    }
}

fn decompose(c: char, out: &mut Vec<char>) {
    let cp = u32::from(c);
    if (S_BASE..S_BASE + S_COUNT).contains(&cp) {
        let index = cp - S_BASE;
        let l = L_BASE + index / N_COUNT;
        let v = V_BASE + (index % N_COUNT) / T_COUNT;
        let t = T_BASE + index % T_COUNT;
        out.extend([l, v].map(|cp| char::from_u32(cp).expect("a jamo")));
        if t != T_BASE {
            out.push(char::from_u32(t).expect("a jamo"));
        }
        return;
    }
    match DECOMPOSITION.binary_search_by_key(&cp, |&(cp, _)| cp) {
        Ok(index) => out.extend(DECOMPOSITION[index].1.iter().map(|&cp| char::from_u32(cp).expect("a character"))),
        Err(_) => out.push(c),
    }
}

fn compose(first: char, second: char) -> Option<char> {
    let (a, b) = (u32::from(first), u32::from(second));
    if (L_BASE..L_BASE + L_COUNT).contains(&a) && (V_BASE..V_BASE + V_COUNT).contains(&b) {
        return char::from_u32(S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&a)
        && (a - S_BASE).is_multiple_of(T_COUNT)
        && (T_BASE + 1..T_BASE + T_COUNT).contains(&b)
    {
        return char::from_u32(a + (b - T_BASE));
    }
    COMPOSITION
        .binary_search_by_key(&(a, b), |&(a, b, _)| (a, b))
        .ok()
        .map(|index| char::from_u32(COMPOSITION[index].2).expect("a character"))
}

/// `text` in Normalization Form C.
pub(crate) fn nfc(text: &str) -> String {
    if text.is_ascii() {
        return text.to_owned();
    }
    let mut decomposed = Vec::with_capacity(text.len());
    for c in text.chars() {
        decompose(c, &mut decomposed);
    }
    // Canonical ordering: marks between starters sorted by their class, stably.
    let mut start = 0;
    while start < decomposed.len() {
        if ccc(decomposed[start]) == 0 {
            start += 1;
            continue;
        }
        let end = decomposed[start..].iter().position(|&c| ccc(c) == 0).map_or(decomposed.len(), |at| start + at);
        decomposed[start..end].sort_by_key(|&c| ccc(c));
        start = end;
    }
    // Canonical composition: each character with the last starter, unless something between blocks it.
    let mut out: Vec<char> = Vec::with_capacity(decomposed.len());
    let mut starter: Option<usize> = None;
    for c in decomposed {
        let class = ccc(c);
        if let Some(at) = starter {
            let blocked = out.len() > at + 1 && {
                let last = ccc(*out.last().expect("a character after the starter"));
                last == 0 || last >= class
            };
            if !blocked && let Some(composite) = compose(out[at], c) {
                out[at] = composite;
                continue;
            }
        }
        if class == 0 {
            starter = Some(out.len());
        }
        out.push(c);
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composes_and_orders() {
        assert_eq!(nfc("a\u{0300}"), "à");
        assert_eq!(nfc("A\u{030A}"), "Å");
        assert_eq!(nfc("\u{212B}"), "Å", "a singleton decomposes and stays decomposed");
        assert_eq!(nfc("\u{0958}"), "\u{0915}\u{093C}", "an exclusion stays decomposed");
        assert_eq!(nfc("a\u{0323}\u{0302}"), "\u{1EAD}");
        assert_eq!(nfc("a\u{0302}\u{0323}"), "\u{1EAD}", "marks in canonical order first");
        assert_eq!(nfc("\u{1100}\u{1161}\u{11A8}"), "\u{AC01}");
        assert_eq!(nfc("\u{AC00}\u{11A8}"), "\u{AC01}");
        assert_eq!(nfc("\u{AC01}"), "\u{AC01}");
        assert_eq!(nfc("e\u{0301}\u{0301}"), "é\u{0301}", "a second mark of the same class is blocked");
        assert_eq!(nfc("\u{0301}e"), "\u{0301}e");
        assert_eq!(nfc("abc"), "abc");
    }
}
