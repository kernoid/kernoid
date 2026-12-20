// SPDX-License-Identifier: MIT
//! Scanners shared by blocks and inlines: characters, entity and numeric character references, backslash escapes,
//! link labels, destinations and titles, autolinks and raw HTML – each from its definition in CommonMark 0.31.2.
//! Every scanner looks at bytes from a position and returns where it ended, never more.

use super::tables::{ENTITIES, PUNCTUATION};

pub(super) fn is_space_or_tab(b: Option<u8>) -> bool {
    matches!(b, Some(b' ' | b'\t'))
}

/// Spaces, tabs and line endings.
pub(super) fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

pub(super) fn is_ascii_punct(b: u8) -> bool {
    b.is_ascii_punctuation()
}

/// A Unicode whitespace character: the category Zs, tab, line feed, form feed, carriage return.
pub(super) fn is_unicode_ws(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\x0c' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// A Unicode punctuation character: ASCII punctuation or the categories P and S.
pub(super) fn is_unicode_punct(c: char) -> bool {
    if c.is_ascii() {
        return (c as u8).is_ascii_punctuation();
    }
    let c = c as u32;
    PUNCTUATION
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                std::cmp::Ordering::Less
            } else if lo > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// The character before byte `pos` of `s` (a line ending at the start).
pub(super) fn char_before(s: &str, pos: usize) -> char {
    s[..pos].chars().next_back().unwrap_or('\n')
}

/// The character at byte `pos` of `s` (a line ending at the end).
pub(super) fn char_at(s: &str, pos: usize) -> char {
    s[pos..].chars().next().unwrap_or('\n')
}

/// An entity or numeric character reference at `s[pos]` (`&`): what it stands for and where it ends.
pub(super) fn entity(s: &str, pos: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    let mut i = pos + 1;
    if b.get(i) == Some(&b'#') {
        i += 1;
        let hex = matches!(b.get(i), Some(b'x' | b'X'));
        if hex {
            i += 1;
        }
        let start = i;
        let max = if hex { 6 } else { 7 };
        while i < b.len() && i - start < max && (if hex { b[i].is_ascii_hexdigit() } else { b[i].is_ascii_digit() }) {
            i += 1;
        }
        if i == start || b.get(i) != Some(&b';') {
            return None;
        }
        let value = u32::from_str_radix(&s[start..i], if hex { 16 } else { 10 }).ok()?;
        let c = if value == 0 { '\u{fffd}' } else { char::from_u32(value).unwrap_or('\u{fffd}') };
        return Some((c.to_string(), i + 1));
    }
    let start = i;
    while i < b.len() && i - start < 32 && b[i].is_ascii_alphanumeric() {
        i += 1;
    }
    if i == start || b.get(i) != Some(&b';') || !b[start].is_ascii_alphabetic() {
        return None;
    }
    let name = &s[start..i];
    let at = ENTITIES.binary_search_by(|&(n, _)| n.cmp(name)).ok()?;
    Some((ENTITIES[at].1.to_string(), i + 1))
}

/// Backslash escapes and references replaced, as in destinations, titles and info strings.
pub(super) fn unescape(s: &str) -> String {
    if !s.contains(['\\', '&']) {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut plain = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if b.get(i + 1).is_some_and(|&c| is_ascii_punct(c)) => {
                out.push_str(&s[plain..i]);
                out.push(b[i + 1] as char);
                i += 2;
                plain = i;
            }
            b'&' => {
                if let Some((text, end)) = entity(s, i) {
                    out.push_str(&s[plain..i]);
                    out.push_str(&text);
                    i = end;
                    plain = i;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out.push_str(&s[plain..]);
    out
}

/// A link label at `s[pos]` (`[`): the end after `]` and the label's inside. At most 999 characters, no unescaped
/// brackets; the caller checks it is not blank where that matters.
pub(super) fn link_label(s: &str, pos: usize) -> Option<(usize, &str)> {
    let b = s.as_bytes();
    if b.get(pos) != Some(&b'[') {
        return None;
    }
    let mut i = pos + 1;
    let mut chars = 0;
    while i < b.len() {
        match b[i] {
            b'[' => return None,
            b']' => return Some((i + 1, &s[pos + 1..i])),
            b'\\' if b.get(i + 1).is_some_and(|&c| is_ascii_punct(c)) => i += 2,
            c => i += utf8_len(c),
        }
        chars += 1;
        if chars > 999 {
            return None;
        }
    }
    None
}

/// Whether `text` – the inside of brackets – is a link label: not too long, no unescaped brackets, not blank.
pub(super) fn is_label(text: &str) -> bool {
    if text.len() > 999 * 4 || text.chars().count() > 999 || text.chars().all(char::is_whitespace) {
        return false;
    }
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'[' | b']' => return false,
            b'\\' if b.get(i + 1).is_some_and(|&c| is_ascii_punct(c)) => i += 2,
            _ => i += 1,
        }
    }
    true
}

fn utf8_len(first: u8) -> usize {
    match first {
        0..0x80 => 1,
        0xc0..0xe0 => 2,
        0xe0..0xf0 => 3,
        _ => 4,
    }
}

/// A label normalized for matching: case folded, inner whitespace collapsed, trimmed.
pub(super) fn normalize_label(label: &str) -> String {
    let collapsed = label.split([' ', '\t', '\n', '\r']).filter(|w| !w.is_empty());
    let mut out = String::with_capacity(label.len());
    for (i, word) in collapsed.enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    // Lower, then upper: folds `ẞ` and `SS` alike, as Unicode's case folding does.
    out.to_lowercase().to_uppercase()
}

/// Spaces, tabs and at most one line ending from `pos`; where they end.
pub(super) fn skip_ws_one_line(s: &[u8], mut pos: usize) -> usize {
    let mut newline = false;
    while pos < s.len() {
        match s[pos] {
            b' ' | b'\t' => pos += 1,
            b'\n' if !newline => {
                newline = true;
                pos += 1;
            }
            _ => break,
        }
    }
    pos
}

/// How deep parentheses may nest in a destination without `<…>` (the specification allows a limit).
const MAX_PARENS: usize = 32;

/// A link destination at `pos`: its raw text and where it ends.
pub(super) fn link_destination(s: &str, pos: usize) -> Option<(&str, usize)> {
    let b = s.as_bytes();
    if b.get(pos) == Some(&b'<') {
        let mut i = pos + 1;
        while i < b.len() {
            match b[i] {
                b'>' => return Some((&s[pos + 1..i], i + 1)),
                b'<' | b'\n' | b'\r' => return None,
                b'\\' if b.get(i + 1).is_some_and(|&c| is_ascii_punct(c)) => i += 2,
                _ => i += 1,
            }
        }
        return None;
    }
    let mut i = pos;
    let mut depth = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if b.get(i + 1).is_some_and(|&c| is_ascii_punct(c)) => i += 2,
            b'(' => {
                depth += 1;
                if depth > MAX_PARENS {
                    return None;
                }
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                i += 1;
            }
            c if c <= b' ' || c == 0x7f => break,
            _ => i += 1,
        }
    }
    if i == pos || depth != 0 {
        return None;
    }
    Some((&s[pos..i], i))
}

/// A link title at `pos`: its raw inside and where it ends.
pub(super) fn link_title(s: &str, pos: usize) -> Option<(&str, usize)> {
    let b = s.as_bytes();
    let close = match b.get(pos)? {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    let mut i = pos + 1;
    while i < b.len() {
        match b[i] {
            c if c == close => return Some((&s[pos + 1..i], i + 1)),
            b'(' if close == b')' => return None,
            b'\\' if b.get(i + 1).is_some_and(|&c| is_ascii_punct(c)) => i += 2,
            b'\n' if b.get(i + 1) == Some(&b'\n') => return None,
            _ => i += 1,
        }
    }
    None
}

/// A link reference definition at the start of `s`: its end (after its line), label, destination and title.
pub(super) fn reference_definition(s: &str) -> Option<(usize, String, String, String)> {
    let b = s.as_bytes();
    let (mut i, label) = link_label(s, 0)?;
    if label.trim().is_empty() || b.get(i) != Some(&b':') {
        return None;
    }
    i = skip_ws_one_line(b, i + 1);
    let (dest, after_dest) = link_destination(s, i)?;
    i = after_dest;
    let before_title = i;
    let j = skip_ws_one_line(b, i);
    let end_of_line = |mut k: usize| -> Option<usize> {
        while k < b.len() && matches!(b[k], b' ' | b'\t') {
            k += 1;
        }
        match b.get(k) {
            None => Some(k),
            Some(b'\n') => Some(k + 1),
            _ => None,
        }
    };
    if j > before_title
        && let Some((title, after)) = link_title(s, j)
        && let Some(end) = end_of_line(after)
    {
        return Some((end, label.to_string(), unescape(dest), unescape(title)));
    }
    let end = end_of_line(before_title)?;
    Some((end, label.to_string(), unescape(dest), String::new()))
}

/// A URI autolink's inside at `pos` (after `<`): its end after `>`.
pub(super) fn uri_autolink(s: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    if !s.get(i)?.is_ascii_alphabetic() {
        return None;
    }
    i += 1;
    while i < s.len() && (s[i].is_ascii_alphanumeric() || matches!(s[i], b'+' | b'.' | b'-')) {
        i += 1;
    }
    if !(2..=32).contains(&(i - pos)) || s.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    while i < s.len() {
        match s[i] {
            b'>' => return Some(i + 1),
            b'<' => return None,
            c if c <= b' ' || c == 0x7f => return None,
            _ => i += 1,
        }
    }
    None
}

/// An email autolink's inside at `pos` (after `<`): its end after `>`.
pub(super) fn email_autolink(s: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    while i < s.len() && (s[i].is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&s[i])) {
        i += 1;
    }
    if i == pos || s.get(i) != Some(&b'@') {
        return None;
    }
    i += 1;
    loop {
        // A label: alphanumeric at both ends, hyphens inside, at most 63 characters.
        let start = i;
        while i < s.len() && (s[i].is_ascii_alphanumeric() || s[i] == b'-') && i - start < 63 {
            i += 1;
        }
        if i == start || s[start] == b'-' || s[i - 1] == b'-' {
            return None;
        }
        match s.get(i) {
            Some(b'.') => i += 1,
            Some(b'>') => return Some(i + 1),
            _ => return None,
        }
    }
}

/// Where the next `needle` starts at or after `from`, remembered so that searches from ascending positions take
/// linear time in all.
#[derive(Debug, Default)]
pub(super) struct Finder {
    from: usize,
    found: Option<Option<usize>>,
}

impl Finder {
    pub fn find(&mut self, s: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        if let Some(found) = self.found
            && from >= self.from
            && found.is_none_or(|at| from <= at)
        {
            return found;
        }
        let found = find(&s[from.min(s.len())..], needle).map(|at| at + from);
        self.from = from;
        self.found = Some(found);
        found
    }
}

pub(super) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        i += haystack[i..haystack.len() - needle.len() + 1].iter().position(|&c| c == first)?;
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finders for the raw HTML of one paragraph, whose constructs end in fixed strings.
#[derive(Debug, Default)]
pub(super) struct HtmlFinders {
    comment: Finder,
    instruction: Finder,
    declaration: Finder,
    cdata: Finder,
}

/// Whitespace inside tags: spaces, tabs and at most one line ending.
fn tag_ws(s: &[u8], pos: usize) -> usize {
    skip_ws_one_line(s, pos)
}

fn tag_name(s: &[u8], pos: usize) -> Option<usize> {
    if !s.get(pos)?.is_ascii_alphabetic() {
        return None;
    }
    let mut i = pos + 1;
    while i < s.len() && (s[i].is_ascii_alphanumeric() || s[i] == b'-') {
        i += 1;
    }
    Some(i)
}

/// An open tag at `pos` (`<`): its end. In a block only one line is given, so it cannot span lines there.
pub(super) fn open_tag(s: &[u8], pos: usize) -> Option<usize> {
    let mut i = tag_name(s, pos + 1)?;
    loop {
        let after_ws = tag_ws(s, i);
        // An attribute needs whitespace before it.
        if after_ws > i && s.get(after_ws).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b':') {
            let mut j = after_ws + 1;
            while j < s.len() && (s[j].is_ascii_alphanumeric() || matches!(s[j], b'_' | b'.' | b':' | b'-')) {
                j += 1;
            }
            i = j;
            // An optional value.
            let k = tag_ws(s, j);
            if s.get(k) == Some(&b'=') {
                let v = tag_ws(s, k + 1);
                match s.get(v)? {
                    &q @ (b'"' | b'\'') => {
                        let close = s[v + 1..].iter().position(|&c| c == q)?;
                        i = v + 1 + close + 1;
                    }
                    _ => {
                        let mut e = v;
                        while e < s.len() && !is_ws(s[e]) && !b"\"'=<>`".contains(&s[e]) {
                            e += 1;
                        }
                        if e == v {
                            return None;
                        }
                        i = e;
                    }
                }
            }
            continue;
        }
        i = after_ws;
        break;
    }
    if s.get(i) == Some(&b'/') {
        i += 1;
    }
    (s.get(i) == Some(&b'>')).then_some(i + 1)
}

/// A closing tag at `pos` (`<`): its end.
pub(super) fn closing_tag(s: &[u8], pos: usize) -> Option<usize> {
    if s.get(pos + 1) != Some(&b'/') {
        return None;
    }
    let i = tag_ws(s, tag_name(s, pos + 2)?);
    (s.get(i) == Some(&b'>')).then_some(i + 1)
}

/// Raw HTML at `pos` (`<`): an open or closing tag, a comment, a processing instruction, a declaration or a CDATA
/// section; its end.
pub(super) fn raw_html(s: &[u8], pos: usize, finders: &mut HtmlFinders) -> Option<usize> {
    let rest = &s[pos..];
    if rest.starts_with(b"<!--") {
        if rest.starts_with(b"<!-->") {
            return Some(pos + 5);
        }
        if rest.starts_with(b"<!--->") {
            return Some(pos + 6);
        }
        return finders.comment.find(s, b"-->", pos + 4).map(|at| at + 3);
    }
    if rest.starts_with(b"<?") {
        return finders.instruction.find(s, b"?>", pos + 2).map(|at| at + 2);
    }
    if rest.starts_with(b"<![CDATA[") {
        return finders.cdata.find(s, b"]]>", pos + 9).map(|at| at + 3);
    }
    if rest.starts_with(b"<!") && rest.get(2).is_some_and(|c| c.is_ascii_alphabetic()) {
        return finders.declaration.find(s, b">", pos + 2).map(|at| at + 1);
    }
    if rest.starts_with(b"</") {
        return closing_tag(s, pos);
    }
    open_tag(s, pos)
}
