// SPDX-License-Identifier: MIT
//! Style sheets written anew so that they load nothing: read into tokens (CSS Syntax Level 3, 4) – with their escapes
//! decoded, so that nothing hides in them –, and each written out again in one plain form. What is left out leaves a
//! blank: nothing that was apart becomes one.

use std::fmt::Write;

use super::safe::{is_font, is_picture, plain_address};

/// Functions that take an address as a string – also one that comes from elsewhere, with `var()`.
const TAKE_STRINGS: [&str; 4] = ["image-set", "-webkit-image-set", "image", "src"];

/// `css` without what loads something: no `@import`, and an address only where it holds a picture or a font itself, or
/// where `image` gives such a one for it. What is written never holds `</`.
pub(super) fn to_safe_css(css: &str, image: &mut dyn FnMut(&str) -> Option<String>) -> String {
    // As browsers do before they read anything (3.3).
    let css = css.replace('\0', "\u{FFFD}");
    let mut out = String::with_capacity(css.len());
    let mut rest = css.as_str();
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        if let Some(comment) = rest.strip_prefix("/*") {
            rest = comment.find("*/").map_or("", |end| &comment[end + 2..]);
            out.push(' ');
        } else if let Some(next) = rest.strip_prefix("<!--").or_else(|| rest.strip_prefix("-->")) {
            rest = next;
            out.push(' ');
        } else if matches!(c, '"' | '\'') {
            let (text, next) = string(after, c);
            rest = next;
            write_string(&mut out, if leads_away(&text) { "" } else { &text });
        } else if c == '@' && starts_name(after) {
            let (name, next) = name(after);
            rest = next;
            out.push('@');
            // An at-rule no browser knows is passed over, with what follows it.
            let lower = name.to_ascii_lowercase();
            let loads = ["import", "namespace", "charset"].iter().any(|rule| lower.starts_with(rule));
            write_name(&mut out, if loads { "none" } else { &name }, false);
        } else if starts_name(rest) {
            // An escape that began a name after a number still does: `1\65 3` is not 1e3.
            let escaped = c == '\\' && out.ends_with(|c: char| c.is_ascii_digit());
            let (name, next) = name(rest);
            rest = next;
            let Some(inside) = rest.strip_prefix('(') else {
                write_name(&mut out, &name, escaped);
                // No `-->`.
                if name == "--" && rest.starts_with('>') {
                    out.push(' ');
                }
                continue;
            };
            let takes_string = TAKE_STRINGS.iter().any(|function| name.eq_ignore_ascii_case(function));
            write_name(&mut out, if takes_string { "none" } else { &name }, escaped);
            if !name.eq_ignore_ascii_case("url") {
                continue;
            }
            let inside = inside.trim_start_matches(is_space);
            let (address, next) = match inside.chars().next() {
                Some(quote @ ('"' | '\'')) => string(&inside[1..], quote),
                _ => unquoted(inside),
            };
            // The bracket is closed here, whatever is left of the one that was read.
            rest = if inside.starts_with(['"', '\'']) {
                next.trim_start_matches(is_space).strip_prefix(')').unwrap_or(next)
            } else {
                next
            };
            out.push('(');
            write_string(&mut out, &address_of(&address, image).unwrap_or_default());
            out.push(')');
        } else {
            rest = after;
            match c {
                '<' if after.starts_with(|c| c == '=' || is_space(c)) => out.push('<'),
                '<' => out.push_str("< "),
                // One that escapes nothing.
                '\\' => out.push(' '),
                // Neither an address nor a comment begins outside a string.
                '/' | '*' if out.ends_with('/') => {
                    out.push(' ');
                    out.push(c);
                }
                c => out.push(c),
            }
        }
    }
    out
}

/// The address to write for one in `url()`.
fn address_of(address: &str, image: &mut dyn FnMut(&str) -> Option<String>) -> Option<String> {
    let address = plain_address(address);
    if is_picture(&address) || is_font(&address) || (address.starts_with('#') && !leads_away(&address)) {
        return Some(address);
    }
    image(&address).filter(|found| is_picture(found))
}

/// Whether a string could be an address elsewhere: some functions take one without `url()`, and a browser that looks
/// ahead for `@import` finds it in strings, too.
fn leads_away(text: &str) -> bool {
    let text = plain_address(text).to_ascii_lowercase();
    let slashes = text.as_bytes().windows(2).any(|two| two.iter().all(|c| matches!(c, b'/' | b'\\')));
    (slashes && !is_picture(&text)) || ["http:", "https:", "ftp:", "ws:", "wss:"].iter().any(|s| text.contains(s))
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C')
}

fn is_newline(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\x0C')
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_') || !c.is_ascii()
}

/// Whether a character beyond ASCII is one of a name for every browser: the standard once had all of them, and now these
/// (4.2). Others end a name for some and are written as escapes, which say the same to all.
fn in_every_name(c: char) -> bool {
    matches!(c, '\u{B7}' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}'
        | '\u{200C}' | '\u{200D}' | '\u{203F}' | '\u{2040}' | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}'
        | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..)
}

/// Whether a name starts here (4.3.9); a `-` alone counts, too, and is written as it is.
fn starts_name(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some('\\') => chars.next().is_some_and(|c| !is_newline(c)),
        Some(c) => in_name(c) && !c.is_ascii_digit(),
        None => false,
    }
}

/// The character an escape stands for, and the length of it; `text` is after its `\`.
fn escape(text: &str) -> (char, usize) {
    let digits = text.bytes().take(6).take_while(u8::is_ascii_hexdigit).count();
    if digits == 0 {
        return text.chars().next().map_or(('\u{FFFD}', 0), |c| (c, c.len_utf8()));
    }
    let value = u32::from_str_radix(&text[..digits], 16).unwrap_or(0);
    let c = char::from_u32(value).filter(|c| *c != '\0').unwrap_or('\u{FFFD}');
    let after = &text[digits..];
    let space = if after.starts_with("\r\n") { 2 } else { usize::from(after.starts_with(is_space)) };
    (c, digits + space)
}

fn name(text: &str) -> (String, &str) {
    let mut out = String::new();
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        if in_name(c) {
            out.push(c);
            at += c.len_utf8();
        } else if c == '\\' && starts_name(&text[at..]) {
            let (decoded, length) = escape(&text[at + 1..]);
            out.push(decoded);
            at += 1 + length;
        } else {
            break;
        }
    }
    (out, &text[at..])
}

fn string(text: &str, quote: char) -> (String, &str) {
    let mut out = String::new();
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        if c == quote {
            return (out, &text[at + 1..]);
        }
        if is_newline(c) {
            break;
        }
        at += c.len_utf8();
        if c != '\\' {
            out.push(c);
        } else if let Some(next) = text[at..].chars().next() {
            if is_newline(next) {
                // The line goes on.
                at += if text[at..].starts_with("\r\n") { 2 } else { 1 };
            } else {
                let (decoded, length) = escape(&text[at..]);
                out.push(decoded);
                at += length;
            }
        }
    }
    (out, &text[at..])
}

/// The address in `url(…)` without quotation marks, and what is after its `)`.
fn unquoted(text: &str) -> (String, &str) {
    let mut out = String::new();
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        at += c.len_utf8();
        match c {
            ')' => return (out, &text[at..]),
            '\\' if text[at..].chars().next().is_some_and(|next| !is_newline(next)) => {
                let (decoded, length) = escape(&text[at..]);
                out.push(decoded);
                at += length;
            }
            c => out.push(c),
        }
    }
    (out, "")
}

fn write_escape(out: &mut String, c: char) {
    let _ = write!(out, "\\{:x} ", u32::from(c));
}

/// Writes a name; with `escaped`, its first character as an escape.
fn write_name(out: &mut String, name: &str, escaped: bool) {
    for (at, c) in name.chars().enumerate() {
        let plain = if c.is_ascii() { in_name(c) } else { in_every_name(c) };
        if plain && !(at == 0 && (escaped || c.is_ascii_digit())) { out.push(c) } else { write_escape(out, c) }
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        if matches!(c, '"' | '\\' | '<' | '@') || c.is_ascii_control() { write_escape(out, c) } else { out.push(c) }
    }
    out.push('"');
}
