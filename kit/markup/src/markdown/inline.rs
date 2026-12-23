// SPDX-License-Identifier: MIT
//! Inlines – the second phase: the raw text of a paragraph, heading or table cell becomes text, code spans,
//! emphasis, links, images, autolinks, raw HTML and breaks. Emphasis and links follow the specification's
//! algorithm (its appendix) with a delimiter stack and a bracket stack; every search is bounded or remembered, so that
//! no input takes more than near-linear time.

use std::cell::Cell;
use std::collections::HashMap;

use super::Options;
use super::block::References;
use super::scan::{self, HtmlFinders};
use super::tree::{Id, Kind, NONE, Tree};

#[derive(Debug)]
struct Delimiter {
    node: Id,
    ch: u8,
    count: usize,
    orig: usize,
    can_open: bool,
    can_close: bool,
    prev: usize,
    next: usize,
}

#[derive(Debug)]
struct Bracket {
    node: Id,
    image: bool,
    /// Where the link text starts (after `[`).
    text_start: usize,
    /// Delimiters at or above this index came after the bracket.
    delimiters: usize,
}

pub(super) struct InlineParser<'a> {
    tree: &'a mut Tree,
    refs: &'a References,
    /// How many bytes references may still add to the document.
    expansion: &'a Cell<usize>,
    options: &'a Options,
    s: &'a str,
    pos: usize,
    parent: Id,
    delimiters: Vec<Delimiter>,
    top: usize,
    brackets: Vec<Bracket>,
    /// Brackets below this index that are not images can no longer open a link: a link was made after them (no
    /// links in links). One index instead of a flag on each keeps that linear.
    link_floor: usize,
    last_text: Id,
    /// Positions of the maximal runs of backticks, by their length – made at the first backtick.
    backticks: Option<HashMap<usize, Vec<usize>>>,
    html: HtmlFinders,
}

impl<'a> InlineParser<'a> {
    /// Parses `s` into the children of `parent`.
    pub fn parse(
        tree: &'a mut Tree,
        refs: &'a References,
        expansion: &'a Cell<usize>,
        options: &'a Options,
        parent: Id,
        s: &'a str,
    ) {
        let mut parser = InlineParser {
            tree,
            refs,
            expansion,
            options,
            s,
            pos: 0,
            parent,
            delimiters: Vec::new(),
            top: NONE,
            brackets: Vec::new(),
            link_floor: 0,
            last_text: NONE,
            backticks: None,
            html: HtmlFinders::default(),
        };
        parser.run();
    }

    fn run(&mut self) {
        let b = self.s.as_bytes();
        while self.pos < b.len() {
            match b[self.pos] {
                b'\n' => self.line_ending(),
                b'\\' => self.backslash(),
                b'`' => self.code_span(),
                b'&' => self.entity(),
                b'<' => self.angle(),
                b'*' | b'_' => self.delimiter_run(),
                b'~' if self.options.strikethrough => self.delimiter_run(),
                b'[' => {
                    let node = self.add_special("[");
                    self.push_bracket(node, false, self.pos + 1);
                    self.pos += 1;
                }
                b'!' if b.get(self.pos + 1) == Some(&b'[') => {
                    let node = self.add_special("![");
                    self.push_bracket(node, true, self.pos + 2);
                    self.pos += 2;
                }
                b']' => self.close_bracket(),
                _ => {
                    let start = self.pos;
                    let mut end = start + 1;
                    while end < b.len() && !self.is_special(b[end]) {
                        end += 1;
                    }
                    self.add_text(&self.s[start..end]);
                    self.pos = end;
                }
            }
        }
        self.process_emphasis(0);
    }

    fn is_special(&self, c: u8) -> bool {
        matches!(c, b'\n' | b'\\' | b'`' | b'&' | b'<' | b'*' | b'_' | b'[' | b']' | b'!')
            || (c == b'~' && self.options.strikethrough)
    }

    fn append(&mut self, kind: Kind) -> Id {
        let id = self.tree.add(kind, 0);
        self.tree[id].open = false;
        self.tree.append(self.parent, id);
        id
    }

    /// Plain text, joined to the text before it where that is plain text too.
    fn add_text(&mut self, text: &str) {
        if self.last_text != NONE
            && self.tree[self.parent].last == self.last_text
            && let Kind::Text(t) = &mut self.tree[self.last_text].kind
        {
            t.push_str(text);
            return;
        }
        self.last_text = self.append(Kind::Text(text.to_string()));
    }

    /// Text that the algorithm may change later: delimiters and brackets.
    fn add_special(&mut self, text: &str) -> Id {
        self.append(Kind::Text(text.to_string()))
    }

    fn line_ending(&mut self) {
        let last = self.tree[self.parent].last;
        let mut hard = false;
        if last != NONE
            && let Kind::Text(t) = &mut self.tree[last].kind
        {
            let trimmed = t.trim_end_matches(' ').len();
            hard = t.len() - trimmed >= 2;
            t.truncate(trimmed);
        }
        self.append(if hard { Kind::HardBreak } else { Kind::SoftBreak });
        self.pos += 1;
        self.skip_spaces();
    }

    fn skip_spaces(&mut self) {
        let b = self.s.as_bytes();
        while self.pos < b.len() && matches!(b[self.pos], b' ' | b'\t') {
            self.pos += 1;
        }
    }

    fn backslash(&mut self) {
        let b = self.s.as_bytes();
        match b.get(self.pos + 1) {
            Some(b'\n') => {
                self.append(Kind::HardBreak);
                self.pos += 2;
                self.skip_spaces();
            }
            Some(&c) if scan::is_ascii_punct(c) => {
                self.add_text(&self.s[self.pos + 1..self.pos + 2]);
                self.pos += 2;
            }
            _ => {
                self.add_text("\\");
                self.pos += 1;
            }
        }
    }

    fn code_span(&mut self) {
        let b = self.s.as_bytes();
        let start = self.pos;
        let len = b[start..].iter().take_while(|&&c| c == b'`').count();
        let after = start + len;
        let runs = self.backticks.get_or_insert_with(|| {
            let mut runs: HashMap<usize, Vec<usize>> = HashMap::new();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'`' {
                    let n = b[i..].iter().take_while(|&&c| c == b'`').count();
                    runs.entry(n).or_default().push(i);
                    i += n;
                } else {
                    i += 1;
                }
            }
            runs
        });
        let closer = runs.get(&len).and_then(|positions| {
            let at = positions.partition_point(|&p| p < after);
            positions.get(at).copied()
        });
        match closer {
            Some(end) => {
                let raw = &self.s[after..end];
                let mut code: String = raw.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
                if code.len() >= 2 && code.starts_with(' ') && code.ends_with(' ') && code.bytes().any(|c| c != b' ') {
                    code = code[1..code.len() - 1].to_string();
                }
                self.append(Kind::Code(code));
                self.pos = end + len;
            }
            None => {
                self.add_text(&self.s[start..after]);
                self.pos = after;
            }
        }
    }

    fn entity(&mut self) {
        match scan::entity(self.s, self.pos) {
            Some((text, end)) => {
                self.add_text(&text);
                self.pos = end;
            }
            None => {
                self.add_text("&");
                self.pos += 1;
            }
        }
    }

    /// `<`: an autolink, raw HTML or the character.
    fn angle(&mut self) {
        let b = self.s.as_bytes();
        let start = self.pos;
        if let Some(end) = scan::uri_autolink(b, start + 1) {
            let uri = &self.s[start + 1..end - 1];
            self.add_autolink(uri.to_string(), uri);
            self.pos = end;
            return;
        }
        if let Some(end) = scan::email_autolink(b, start + 1) {
            let address = &self.s[start + 1..end - 1];
            self.add_autolink(format!("mailto:{address}"), address);
            self.pos = end;
            return;
        }
        if let Some(end) = scan::raw_html(b, start, &mut self.html) {
            self.append(Kind::Html(self.s[start..end].to_string()));
            self.pos = end;
            return;
        }
        self.add_text("<");
        self.pos += 1;
    }

    fn add_autolink(&mut self, url: String, text: &str) {
        let link = self.append(Kind::Link { url, title: String::new() });
        let child = self.tree.add(Kind::Text(text.to_string()), 0);
        self.tree.append(link, child);
    }

    fn delimiter_run(&mut self) {
        let b = self.s.as_bytes();
        let ch = b[self.pos];
        let start = self.pos;
        let count = b[start..].iter().take_while(|&&c| c == ch).count();
        self.pos += count;
        let text = &self.s[start..self.pos];
        if ch == b'~' && count > 2 {
            self.add_text(text);
            return;
        }
        let before = scan::char_before(self.s, start);
        let after = scan::char_at(self.s, self.pos);
        let (ws_before, ws_after) = (scan::is_unicode_ws(before), scan::is_unicode_ws(after));
        let (p_before, p_after) = (scan::is_unicode_punct(before), scan::is_unicode_punct(after));
        let left = !ws_after && (!p_after || ws_before || p_before);
        let right = !ws_before && (!p_before || ws_after || p_after);
        let (can_open, can_close) =
            if ch == b'_' { (left && (!right || p_before), right && (!left || p_after)) } else { (left, right) };
        let node = self.add_special(text);
        if !can_open && !can_close {
            return;
        }
        let index = self.delimiters.len();
        self.delimiters.push(Delimiter {
            node,
            ch,
            count,
            orig: count,
            can_open,
            can_close,
            prev: self.top,
            next: NONE,
        });
        if self.top != NONE {
            self.delimiters[self.top].next = index;
        }
        self.top = index;
    }

    fn remove_delimiter(&mut self, i: usize) {
        let (prev, next) = (self.delimiters[i].prev, self.delimiters[i].next);
        if prev != NONE {
            self.delimiters[prev].next = next;
        }
        if next != NONE {
            self.delimiters[next].prev = prev;
        }
        if self.top == i {
            self.top = prev;
        }
    }

    fn set_count(&mut self, i: usize, count: usize) {
        self.delimiters[i].count = count;
        let node = self.delimiters[i].node;
        if let Kind::Text(t) = &mut self.tree[node].kind {
            t.truncate(count);
        }
    }

    /// Emphasis and strikethrough among the delimiters at or above `bottom` – the specification's
    /// `process emphasis`; afterwards they are gone from the stack.
    fn process_emphasis(&mut self, bottom: usize) {
        // Where the search for an opener stopped before, by the closer's character, whether it can open and its
        // length modulo 3: no opener below can match such a closer.
        let mut openers_bottom = [bottom; 18];
        let mut first = NONE;
        let mut d = self.top;
        while d != NONE && d >= bottom {
            first = d;
            d = self.delimiters[d].prev;
        }
        let mut current = first;
        while current != NONE {
            let closer = &self.delimiters[current];
            if !closer.can_close {
                current = closer.next;
                continue;
            }
            let ch_index = match closer.ch {
                b'*' => 0,
                b'_' => 1,
                _ => 2,
            };
            let key = ch_index * 6 + usize::from(closer.can_open) * 3 + closer.orig % 3;
            let lower = openers_bottom[key].max(bottom);
            let mut opener = closer.prev;
            let mut found = false;
            while opener != NONE && opener >= lower {
                let o = &self.delimiters[opener];
                if o.ch == closer.ch && o.can_open {
                    if closer.ch == b'~' {
                        if o.count == closer.count {
                            found = true;
                            break;
                        }
                    } else {
                        let odd = (closer.can_open || o.can_close)
                            && (o.orig + closer.orig).is_multiple_of(3)
                            && !(o.orig.is_multiple_of(3) && closer.orig.is_multiple_of(3));
                        if !odd {
                            found = true;
                            break;
                        }
                    }
                }
                opener = o.prev;
            }
            if !found {
                openers_bottom[key] = current;
                let next = self.delimiters[current].next;
                if !self.delimiters[current].can_open {
                    self.remove_delimiter(current);
                }
                current = next;
                continue;
            }
            let (o, c) = (&self.delimiters[opener], &self.delimiters[current]);
            let used = if c.ch == b'~' {
                c.count
            } else if o.count >= 2 && c.count >= 2 {
                2
            } else {
                1
            };
            let kind = match (c.ch, used) {
                (b'~', _) => Kind::Strike,
                (_, 2) => Kind::Strong,
                _ => Kind::Emph,
            };
            let (opener_node, closer_node) = (o.node, c.node);
            let (opener_count, closer_count) = (o.count - used, c.count - used);
            self.set_count(opener, opener_count);
            self.set_count(current, closer_count);
            let wrapper = self.tree.add(kind, 0);
            self.tree[wrapper].open = false;
            self.tree.wrap_after(opener_node, closer_node, wrapper);
            // The delimiters between them are gone.
            self.delimiters[opener].next = current;
            self.delimiters[current].prev = opener;
            if opener_count == 0 {
                self.tree.unlink(opener_node);
                self.remove_delimiter(opener);
            }
            if closer_count == 0 {
                let next = self.delimiters[current].next;
                self.tree.unlink(closer_node);
                self.remove_delimiter(current);
                current = next;
            }
        }
        while self.top != NONE && self.top >= bottom {
            let top = self.top;
            self.remove_delimiter(top);
        }
    }

    fn push_bracket(&mut self, node: Id, image: bool, text_start: usize) {
        self.brackets.push(Bracket { node, image, text_start, delimiters: self.delimiters.len() });
    }

    /// `]`: a link or image if the bracket before it opens one, else the character.
    fn close_bracket(&mut self) {
        let close = self.pos;
        self.pos += 1;
        let Some(bracket) = self.brackets.last() else {
            self.add_text("]");
            return;
        };
        if !bracket.image && self.brackets.len() - 1 < self.link_floor {
            self.pop_bracket();
            self.add_text("]");
            return;
        }
        let (node, image, text_start, bottom) = (bracket.node, bracket.image, bracket.text_start, bracket.delimiters);
        let Some((url, title, end)) = self.link_tail(text_start, close) else {
            self.pop_bracket();
            self.add_text("]");
            return;
        };
        self.pos = end;
        let link = self.tree.add(if image { Kind::Image { url, title } } else { Kind::Link { url, title } }, 0);
        self.tree[link].open = false;
        self.tree.wrap_after(node, NONE, link);
        self.tree.unlink(node);
        self.last_text = NONE;
        self.process_emphasis(bottom);
        self.pop_bracket();
        if !image {
            self.link_floor = self.brackets.len();
        }
    }

    fn pop_bracket(&mut self) {
        self.brackets.pop();
        self.link_floor = self.link_floor.min(self.brackets.len());
    }

    /// What follows `]` at `close`: an inline link's destination and title, or a reference; the destination, title and
    /// where the link ends.
    fn link_tail(&self, text_start: usize, close: usize) -> Option<(String, String, usize)> {
        let s = self.s;
        let b = s.as_bytes();
        let after = close + 1;
        if b.get(after) == Some(&b'(')
            && let Some(inline) = self.inline_link(after + 1)
        {
            return Some(inline);
        }
        let text = &s[text_start..close];
        let (label, end) = match scan::link_label(s, after) {
            Some((end, inner)) if !inner.is_empty() => {
                if !scan::is_label(inner) {
                    return None;
                }
                (inner, end)
            }
            Some((end, _)) => (text, end),
            None => (text, after),
        };
        if self.refs.is_empty() || !scan::is_label(label) {
            return None;
        }
        let (url, title) = self.refs.get(&scan::normalize_label(label))?;
        self.expansion.set(self.expansion.get().checked_sub(url.len() + title.len())?);
        Some((url.clone(), title.clone(), end))
    }

    /// An inline link's `(destination "title")` from after `(`.
    fn inline_link(&self, pos: usize) -> Option<(String, String, usize)> {
        let s = self.s;
        let b = s.as_bytes();
        let mut i = scan::skip_ws_one_line(b, pos);
        let mut url = String::new();
        if let Some((dest, end)) = scan::link_destination(s, i) {
            url = scan::unescape(dest);
            i = end;
        }
        let before_title = i;
        i = scan::skip_ws_one_line(b, i);
        let mut title = String::new();
        if (i > before_title || before_title == pos)
            && let Some((raw, end)) = scan::link_title(s, i)
        {
            title = scan::unescape(raw);
            i = scan::skip_ws_one_line(b, end);
        }
        (b.get(i) == Some(&b')')).then_some((url, title, i + 1))
    }
}
