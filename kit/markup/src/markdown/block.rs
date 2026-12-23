// SPDX-License-Identifier: MIT
//! The block structure, line by line – the first phase of CommonMark's parsing strategy (its appendix): each line
//! first continues the open blocks it matches, then may open new ones, and what is left goes to a leaf block or
//! continues a paragraph lazily. Leaf blocks keep their raw text for the second phase, the inlines.

use std::collections::HashMap;

use super::Options;
use super::scan::{self, is_space_or_tab};
use super::tree::{Align, CodeData, Id, Kind, ListData, NONE, ROOT, Tree};

/// Link reference definitions by normalized label: destination and title.
pub(super) type References = HashMap<String, (String, String)>;

enum Continuation {
    Matched,
    Failed,
    /// The line is used up (a closing code fence).
    Done,
}

enum Start {
    None,
    Container,
    Leaf,
}

pub(super) struct BlockParser<'o> {
    pub tree: Tree,
    pub refs: References,
    /// How many cells table rows may still be filled up with.
    filling: usize,
    options: &'o Options,
    tip: Id,
    old_tip: Id,
    last_matched: Id,
    all_closed: bool,
    line_number: usize,
    line: String,
    offset: usize,
    column: usize,
    next_nonspace: usize,
    next_nonspace_column: usize,
    indent: usize,
    indented: bool,
    blank: bool,
    partially_consumed_tab: bool,
    /// Per marker of a thematic break (`*`, `-`, `_`): a position in this line from which on another character
    /// rules one out – so that a line of many list markers is not scanned again for each.
    not_a_break: [usize; 3],
}

/// Block names of the HTML start condition 6.
const BLOCK_TAGS: &[&str] = &[
    "address",
    "article",
    "aside",
    "base",
    "basefont",
    "blockquote",
    "body",
    "caption",
    "center",
    "col",
    "colgroup",
    "dd",
    "details",
    "dialog",
    "dir",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "iframe",
    "legend",
    "li",
    "link",
    "main",
    "menu",
    "menuitem",
    "nav",
    "noframes",
    "ol",
    "optgroup",
    "option",
    "p",
    "param",
    "search",
    "section",
    "summary",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "ul",
];

impl<'o> BlockParser<'o> {
    pub fn new(options: &'o Options) -> Self {
        BlockParser {
            tree: Tree::new(),
            refs: HashMap::new(),
            filling: 0,
            options,
            tip: ROOT,
            old_tip: ROOT,
            last_matched: ROOT,
            all_closed: true,
            line_number: 0,
            line: String::new(),
            offset: 0,
            column: 0,
            next_nonspace: 0,
            next_nonspace_column: 0,
            indent: 0,
            indented: false,
            blank: false,
            partially_consumed_tab: false,
            not_a_break: [usize::MAX; 3],
        }
    }

    /// Parses all lines and closes every block.
    pub fn parse(mut self, text: &str) -> (Tree, References) {
        self.filling = text.len().max(super::EXPANSION);
        let b = text.as_bytes();
        let mut start = 0;
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\n' => {
                    self.incorporate_line(&text[start..i]);
                    i += 1;
                    start = i;
                }
                b'\r' => {
                    self.incorporate_line(&text[start..i]);
                    i += if b.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
                    start = i;
                }
                _ => i += 1,
            }
        }
        if start < b.len() {
            self.incorporate_line(&text[start..]);
        }
        while self.tip != NONE {
            let tip = self.tip;
            self.finalize(tip);
        }
        (self.tree, self.refs)
    }

    fn peek(&self, at: usize) -> Option<u8> {
        self.line.as_bytes().get(at).copied()
    }

    fn find_next_nonspace(&mut self) {
        let b = self.line.as_bytes();
        let mut i = self.offset;
        let mut cols = self.column;
        while i < b.len() {
            match b[i] {
                b' ' => cols += 1,
                b'\t' => cols += 4 - cols % 4,
                _ => break,
            }
            i += 1;
        }
        self.blank = i >= b.len();
        self.next_nonspace = i;
        self.next_nonspace_column = cols;
        self.indent = cols - self.column;
        self.indented = self.indent >= 4;
    }

    fn advance_next_nonspace(&mut self) {
        self.offset = self.next_nonspace;
        self.column = self.next_nonspace_column;
        self.partially_consumed_tab = false;
    }

    /// Advances by `count` characters, or by `count` columns – a tab then may be partly consumed.
    fn advance_offset(&mut self, mut count: usize, columns: bool) {
        let len = self.line.len();
        while count > 0 && self.offset < len {
            if self.line.as_bytes()[self.offset] == b'\t' {
                let to_tab = 4 - self.column % 4;
                if columns {
                    self.partially_consumed_tab = to_tab > count;
                    let advance = to_tab.min(count);
                    self.column += advance;
                    if !self.partially_consumed_tab {
                        self.offset += 1;
                    }
                    count -= advance;
                } else {
                    self.partially_consumed_tab = false;
                    self.column += to_tab;
                    self.offset += 1;
                    count -= 1;
                }
            } else {
                self.partially_consumed_tab = false;
                self.offset += 1;
                self.column += 1;
                count -= 1;
            }
        }
    }

    fn advance_to_end(&mut self) {
        let n = self.line.len() - self.offset;
        self.advance_offset(n, false);
    }

    fn incorporate_line(&mut self, line: &str) {
        self.line.clear();
        self.line.push_str(line);
        if self.line.contains('\0') {
            self.line = self.line.replace('\0', "\u{fffd}");
        }
        self.offset = 0;
        self.column = 0;
        self.blank = false;
        self.partially_consumed_tab = false;
        self.line_number += 1;
        self.old_tip = self.tip;
        self.not_a_break = [usize::MAX; 3];

        // 1. The open blocks this line continues.
        let mut container = ROOT;
        loop {
            let last = self.tree[container].last;
            if last == NONE || !self.tree[last].open {
                break;
            }
            self.find_next_nonspace();
            match self.continue_block(last) {
                Continuation::Matched => container = last,
                Continuation::Failed => break,
                Continuation::Done => return,
            }
        }
        self.all_closed = container == self.old_tip;
        self.last_matched = container;

        // 2. New blocks.
        let mut matched_leaf = matches!(self.tree[container].kind, Kind::CodeBlock(_) | Kind::HtmlBlock(_));
        while !matched_leaf {
            self.find_next_nonspace();
            let mut start = Start::None;
            for f in [
                Self::start_block_quote,
                Self::start_atx_heading,
                Self::start_fenced_code,
                Self::start_html_block,
                Self::start_table,
                Self::start_setext_heading,
                Self::start_thematic_break,
                Self::start_list_item,
                Self::start_indented_code,
            ] {
                start = f(self, container);
                if !matches!(start, Start::None) {
                    break;
                }
            }
            match start {
                Start::None => {
                    self.advance_next_nonspace();
                    break;
                }
                Start::Container => container = self.tip,
                Start::Leaf => {
                    container = self.tip;
                    matched_leaf = true;
                }
            }
        }

        // 3. What is left of the line.
        if !self.all_closed && !self.blank && self.tree[self.tip].kind == Kind::Paragraph {
            let tip = self.tip;
            self.add_line(tip);
            return;
        }
        self.close_unmatched();
        match self.tree[container].kind {
            Kind::CodeBlock(ref code) if code.fenced && self.tree[container].start_line == self.line_number => {}
            Kind::CodeBlock(_) | Kind::Paragraph => self.add_line(container),
            Kind::HtmlBlock(kind) => {
                self.add_line(container);
                if (1..=5).contains(&kind) && html_block_ends(kind, &self.line.as_bytes()[self.offset..]) {
                    self.finalize(container);
                }
            }
            Kind::Table(_) if !self.blank && self.offset < self.line.len() => self.add_table_row(container),
            Kind::Heading { .. } | Kind::ThematicBreak | Kind::Table(_) => {}
            _ if self.offset < self.line.len() && !self.blank => {
                let paragraph = self.add_child(Kind::Paragraph);
                self.advance_next_nonspace();
                self.add_line(paragraph);
            }
            _ => {}
        }
    }

    fn continue_block(&mut self, id: Id) -> Continuation {
        match &self.tree[id].kind {
            Kind::BlockQuote => {
                if !self.indented && self.peek(self.next_nonspace) == Some(b'>') {
                    self.advance_next_nonspace();
                    self.advance_offset(1, false);
                    if is_space_or_tab(self.peek(self.offset)) {
                        self.advance_offset(1, true);
                    }
                    self.tree[id].end_line = self.line_number;
                    Continuation::Matched
                } else {
                    Continuation::Failed
                }
            }
            &Kind::Item { marker_offset, padding } => {
                if self.blank {
                    if self.tree[id].first == NONE {
                        Continuation::Failed
                    } else {
                        self.advance_next_nonspace();
                        Continuation::Matched
                    }
                } else if self.indent >= marker_offset + padding {
                    self.advance_offset(marker_offset + padding, true);
                    Continuation::Matched
                } else {
                    Continuation::Failed
                }
            }
            Kind::CodeBlock(code) if code.fenced => {
                let (fence_char, fence_len, fence_offset) = (code.fence_char, code.fence_len, code.fence_offset);
                if !self.indented && self.is_closing_fence(fence_char, fence_len) {
                    self.tree[id].end_line = self.line_number;
                    self.finalize(id);
                    return Continuation::Done;
                }
                let mut i = fence_offset;
                while i > 0 && is_space_or_tab(self.peek(self.offset)) {
                    self.advance_offset(1, true);
                    i -= 1;
                }
                Continuation::Matched
            }
            Kind::CodeBlock(_) => {
                if self.indented {
                    self.advance_offset(4, true);
                    Continuation::Matched
                } else if self.blank {
                    self.advance_next_nonspace();
                    Continuation::Matched
                } else {
                    Continuation::Failed
                }
            }
            &Kind::HtmlBlock(kind) => {
                if self.blank && kind >= 6 {
                    Continuation::Failed
                } else {
                    Continuation::Matched
                }
            }
            Kind::Paragraph | Kind::Table(_) => {
                if self.blank {
                    Continuation::Failed
                } else {
                    Continuation::Matched
                }
            }
            Kind::List(_) | Kind::Document => Continuation::Matched,
            _ => Continuation::Failed,
        }
    }

    fn is_closing_fence(&self, fence_char: u8, fence_len: usize) -> bool {
        let b = &self.line.as_bytes()[self.next_nonspace..];
        let n = b.iter().take_while(|&&c| c == fence_char).count();
        n >= fence_len && b[n..].iter().all(|&c| c == b' ' || c == b'\t')
    }

    /// Closes the blocks the line did not continue.
    fn close_unmatched(&mut self) {
        if self.all_closed {
            return;
        }
        while self.old_tip != self.last_matched {
            let parent = self.tree[self.old_tip].parent;
            let tip = self.old_tip;
            self.finalize(tip);
            self.old_tip = parent;
        }
        self.all_closed = true;
    }

    fn can_contain(parent: &Kind, child: &Kind) -> bool {
        match parent {
            Kind::Document | Kind::BlockQuote | Kind::Item { .. } => !matches!(child, Kind::Item { .. }),
            Kind::List(_) => matches!(child, Kind::Item { .. }),
            _ => false,
        }
    }

    /// Adds a block below the tip, closing what cannot contain it.
    fn add_child(&mut self, kind: Kind) -> Id {
        while !Self::can_contain(&self.tree[self.tip].kind, &kind) {
            let tip = self.tip;
            self.finalize(tip);
        }
        let id = self.tree.add(kind, self.line_number);
        self.tree.append(self.tip, id);
        self.tip = id;
        id
    }

    fn add_line(&mut self, id: Id) {
        let paragraph = self.tree[id].kind == Kind::Paragraph;
        let content = &mut self.tree.nodes[id].content;
        if self.partially_consumed_tab {
            self.offset += 1;
            let to_tab = 4 - self.column % 4;
            content.extend(std::iter::repeat_n(' ', to_tab));
        }
        let rest = &self.line[self.offset.min(self.line.len())..];
        if paragraph {
            content.push_str(rest.trim_start_matches([' ', '\t']));
        } else {
            content.push_str(rest);
        }
        content.push('\n');
        if !self.blank {
            self.tree[id].end_line = self.line_number;
        }
    }

    /// Closes a block: its raw text is settled, a list learns whether it is tight.
    fn finalize(&mut self, id: Id) {
        let parent = self.tree[id].parent;
        self.tree[id].open = false;
        match &self.tree[id].kind {
            Kind::Paragraph => {
                self.extract_references(id);
                if self.tree[id].content.trim().is_empty() {
                    self.tree[id].kind = Kind::Removed;
                }
            }
            Kind::CodeBlock(code) if !code.fenced => {
                let content = &mut self.tree.nodes[id].content;
                let mut keep = 0;
                let mut at = 0;
                for line in content.split_inclusive('\n') {
                    at += line.len();
                    if !line.trim_matches([' ', '\t', '\n']).is_empty() {
                        keep = at;
                    }
                }
                content.truncate(keep);
            }
            Kind::List(_) => self.settle_tightness(id),
            _ => {}
        }
        if parent != NONE {
            let end = self.tree[id].end_line;
            if self.tree[parent].end_line < end {
                self.tree[parent].end_line = end;
            }
        }
        self.tip = parent;
    }

    /// A list is loose when a blank line separates two of its items, or two blocks directly in one item.
    fn settle_tightness(&mut self, list: Id) {
        let mut tight = true;
        let mut item = self.tree[list].first;
        'items: while item != NONE {
            let next = self.tree[item].next;
            if next != NONE && self.tree[next].start_line > self.tree[item].end_line + 1 {
                tight = false;
                break;
            }
            let mut child = self.tree[item].first;
            while child != NONE {
                let sibling = self.tree[child].next;
                if sibling != NONE && self.tree[sibling].start_line > self.tree[child].end_line + 1 {
                    tight = false;
                    break 'items;
                }
                child = sibling;
            }
            item = next;
        }
        if let Kind::List(data) = &mut self.tree[list].kind {
            data.tight = tight;
        }
    }

    /// Takes the link reference definitions from the start of a paragraph.
    fn extract_references(&mut self, id: Id) {
        let content = &self.tree[id].content;
        if !content.starts_with('[') {
            return;
        }
        let mut pos = 0;
        while let Some((end, label, url, title)) = scan::reference_definition(&content[pos..]) {
            pos += end;
            self.refs.entry(scan::normalize_label(&label)).or_insert((url, title));
        }
        if pos > 0 {
            self.tree[id].content.drain(..pos);
        }
    }

    fn start_block_quote(&mut self, _container: Id) -> Start {
        if self.indented || self.peek(self.next_nonspace) != Some(b'>') {
            return Start::None;
        }
        self.advance_next_nonspace();
        self.advance_offset(1, false);
        if is_space_or_tab(self.peek(self.offset)) {
            self.advance_offset(1, true);
        }
        self.close_unmatched();
        self.add_child(Kind::BlockQuote);
        Start::Container
    }

    fn start_atx_heading(&mut self, _container: Id) -> Start {
        if self.indented {
            return Start::None;
        }
        let b = &self.line.as_bytes()[self.next_nonspace..];
        let level = b.iter().take_while(|&&c| c == b'#').count();
        if !(1..=6).contains(&level) || !(b.len() == level || matches!(b[level], b' ' | b'\t')) {
            return Start::None;
        }
        self.advance_next_nonspace();
        self.advance_offset(level, false);
        self.close_unmatched();
        let id = self.add_child(Kind::Heading { level: level as u8 });
        let raw = self.line[self.offset..].trim_matches([' ', '\t']);
        let without_hashes = raw.trim_end_matches('#');
        let content = if without_hashes.is_empty() {
            ""
        } else if without_hashes.ends_with([' ', '\t']) {
            without_hashes.trim_end_matches([' ', '\t'])
        } else {
            raw
        };
        self.tree[id].content = content.to_string();
        self.advance_to_end();
        Start::Leaf
    }

    fn start_fenced_code(&mut self, _container: Id) -> Start {
        if self.indented {
            return Start::None;
        }
        let b = &self.line.as_bytes()[self.next_nonspace..];
        let Some(&fence_char) = b.first().filter(|&&c| c == b'`' || c == b'~') else {
            return Start::None;
        };
        let fence_len = b.iter().take_while(|&&c| c == fence_char).count();
        if fence_len < 3 || (fence_char == b'`' && b[fence_len..].contains(&b'`')) {
            return Start::None;
        }
        let fence_offset = self.indent;
        self.close_unmatched();
        self.advance_next_nonspace();
        self.advance_offset(fence_len, false);
        let info = scan::unescape(self.line[self.offset..].trim_matches([' ', '\t']));
        self.add_child(Kind::CodeBlock(CodeData { fenced: true, fence_char, fence_len, fence_offset, info }));
        self.advance_to_end();
        Start::Leaf
    }

    fn start_html_block(&mut self, container: Id) -> Start {
        if self.indented || self.peek(self.next_nonspace) != Some(b'<') {
            return Start::None;
        }
        let Some(kind) = html_block_start(&self.line.as_bytes()[self.next_nonspace..]) else {
            return Start::None;
        };
        if kind == 7
            && (self.tree[container].kind == Kind::Paragraph
                || (!self.all_closed && !self.blank && self.tree[self.tip].kind == Kind::Paragraph))
        {
            return Start::None;
        }
        self.close_unmatched();
        self.add_child(Kind::HtmlBlock(kind));
        Start::Leaf
    }

    /// A table's delimiter row under a paragraph's last line (GitHub's tables).
    fn start_table(&mut self, container: Id) -> Start {
        if !self.options.tables || self.indented || self.tree[container].kind != Kind::Paragraph {
            return Start::None;
        }
        let row = &self.line[self.next_nonspace..];
        if !row.contains('|') {
            return Start::None;
        }
        let Some(aligns) = delimiter_row(row) else {
            return Start::None;
        };
        self.extract_references(container);
        let content = &self.tree[container].content;
        let body = content.strip_suffix('\n').unwrap_or(content);
        let (before, header) = match body.rfind('\n') {
            Some(at) => (&body[..at + 1], &body[at + 1..]),
            None => ("", body),
        };
        if header.is_empty() {
            return Start::None;
        }
        let cells = split_row(header);
        if cells.len() != aligns.len() {
            return Start::None;
        }
        let before = before.to_string();
        self.close_unmatched();
        let table = if before.is_empty() {
            self.tree[container].kind = Kind::Table(aligns);
            self.tree[container].content.clear();
            container
        } else {
            self.tree[container].content = before;
            self.finalize(container);
            self.add_child(Kind::Table(aligns))
        };
        self.tip = table;
        self.add_row(table, cells, true);
        self.tree[table].end_line = self.line_number;
        self.advance_to_end();
        Start::Leaf
    }

    fn add_table_row(&mut self, table: Id) {
        let cells = split_row(&self.line[self.offset..]);
        self.add_row(table, cells, false);
        self.tree[table].end_line = self.line_number;
    }

    fn add_row(&mut self, table: Id, mut cells: Vec<String>, header: bool) {
        let Kind::Table(aligns) = &self.tree[table].kind else {
            return;
        };
        // A row has as many cells as the table has columns – as long as filling them up is in proportion to the text.
        let columns = aligns.len();
        cells.truncate(columns);
        let missing = (columns - cells.len()).min(self.filling);
        self.filling -= missing;
        cells.resize(cells.len() + missing, String::new());
        let aligns = aligns[..cells.len()].to_vec();
        let row = self.tree.add(Kind::TableRow { header }, self.line_number);
        self.tree[row].open = false;
        self.tree.append(table, row);
        for (text, align) in cells.into_iter().zip(aligns) {
            let cell = self.tree.add(Kind::TableCell(align), self.line_number);
            self.tree[cell].open = false;
            self.tree[cell].content = text;
            self.tree.append(row, cell);
        }
    }

    fn start_setext_heading(&mut self, container: Id) -> Start {
        if self.indented || self.tree[container].kind != Kind::Paragraph {
            return Start::None;
        }
        let b = &self.line.as_bytes()[self.next_nonspace..];
        let Some(&c) = b.first().filter(|&&c| c == b'=' || c == b'-') else {
            return Start::None;
        };
        let n = b.iter().take_while(|&&x| x == c).count();
        if !b[n..].iter().all(|&x| x == b' ' || x == b'\t') {
            return Start::None;
        }
        self.extract_references(container);
        if self.tree[container].content.trim().is_empty() {
            return Start::None;
        }
        self.close_unmatched();
        let content = self.tree[container].content.trim_end().to_string();
        self.tree[container].content = content;
        self.tree[container].kind = Kind::Heading { level: if c == b'=' { 1 } else { 2 } };
        self.tree[container].end_line = self.line_number;
        self.advance_to_end();
        Start::Leaf
    }

    fn start_thematic_break(&mut self, _container: Id) -> Start {
        if self.indented || !self.is_thematic_break() {
            return Start::None;
        }
        self.close_unmatched();
        self.add_child(Kind::ThematicBreak);
        self.advance_to_end();
        Start::Leaf
    }

    fn is_thematic_break(&mut self) -> bool {
        let start = self.next_nonspace;
        let b = &self.line.as_bytes()[start..];
        let Some(marker) = b"*-_".iter().position(|&m| b.first() == Some(&m)) else {
            return false;
        };
        let known = self.not_a_break[marker];
        if known != usize::MAX && known >= start {
            return false;
        }
        let c = b[0];
        let mut n = 0;
        for (i, &x) in b.iter().enumerate() {
            if x == c {
                n += 1;
            } else if x != b' ' && x != b'\t' {
                self.not_a_break[marker] = start + i;
                return false;
            }
        }
        n >= 3
    }

    fn start_list_item(&mut self, container: Id) -> Start {
        if self.indented {
            return Start::None;
        }
        let b = &self.line.as_bytes()[self.next_nonspace..];
        let interrupts = self.tree[container].kind == Kind::Paragraph;
        let (ordered, marker, start, marker_len) = match b.first() {
            Some(&c @ (b'-' | b'+' | b'*')) => (false, c, 1, 1),
            Some(c) if c.is_ascii_digit() => {
                let digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
                if digits > 9 || !matches!(b.get(digits), Some(b'.' | b')')) {
                    return Start::None;
                }
                let start: u32 = self.line[self.next_nonspace..self.next_nonspace + digits].parse().unwrap_or(0);
                if interrupts && start != 1 {
                    return Start::None;
                }
                (true, b[digits], start, digits + 1)
            }
            _ => return Start::None,
        };
        match b.get(marker_len) {
            None | Some(b' ' | b'\t') => {}
            _ => return Start::None,
        }
        if interrupts && b[marker_len..].iter().all(|&c| c == b' ' || c == b'\t') {
            return Start::None;
        }
        let marker_offset = self.indent;
        self.advance_next_nonspace();
        self.advance_offset(marker_len, true);
        let (spaces_offset, spaces_column, spaces_tab) = (self.offset, self.column, self.partially_consumed_tab);
        loop {
            self.advance_offset(1, true);
            if !(self.column - spaces_column < 5 && is_space_or_tab(self.peek(self.offset))) {
                break;
            }
        }
        let blank_item = self.peek(self.offset).is_none();
        let spaces = self.column - spaces_column;
        let padding = if !(1..5).contains(&spaces) || blank_item {
            self.offset = spaces_offset;
            self.column = spaces_column;
            self.partially_consumed_tab = spaces_tab;
            if is_space_or_tab(self.peek(self.offset)) {
                self.advance_offset(1, true);
            }
            marker_len + 1
        } else {
            marker_len + spaces
        };
        self.close_unmatched();
        let same_list = matches!(&self.tree[self.tip].kind,
            Kind::List(data) if data.ordered == ordered && data.marker == marker);
        if !same_list {
            self.add_child(Kind::List(ListData { ordered, marker, start, tight: true }));
        }
        self.add_child(Kind::Item { marker_offset, padding });
        Start::Container
    }

    fn start_indented_code(&mut self, _container: Id) -> Start {
        if !self.indented || self.blank || self.tree[self.tip].kind == Kind::Paragraph {
            return Start::None;
        }
        self.advance_offset(4, true);
        self.close_unmatched();
        self.add_child(Kind::CodeBlock(CodeData {
            fenced: false,
            fence_char: 0,
            fence_len: 0,
            fence_offset: 0,
            info: String::new(),
        }));
        Start::Leaf
    }
}

fn starts_with_ignore_case(b: &[u8], prefix: &[u8]) -> bool {
    b.len() >= prefix.len() && b[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// The start condition (1–7) an HTML block begins with, at `b[0]` (`<`).
fn html_block_start(b: &[u8]) -> Option<u8> {
    for name in [&b"script"[..], b"pre", b"style", b"textarea"] {
        if starts_with_ignore_case(&b[1..], name) {
            match b.get(1 + name.len()) {
                None | Some(b' ' | b'\t' | b'>') => return Some(1),
                _ => {}
            }
        }
    }
    if b.starts_with(b"<!--") {
        return Some(2);
    }
    if b.starts_with(b"<?") {
        return Some(3);
    }
    if b.starts_with(b"<![CDATA[") {
        return Some(5);
    }
    if b.starts_with(b"<!") && b.get(2).is_some_and(|c| c.is_ascii_alphabetic()) {
        return Some(4);
    }
    let name_start = if b.get(1) == Some(&b'/') { 2 } else { 1 };
    let name_len = b[name_start..].iter().take_while(|c| c.is_ascii_alphanumeric()).count();
    let name = &b[name_start..name_start + name_len];
    if name_len > 0 && BLOCK_TAGS.iter().any(|t| t.as_bytes().eq_ignore_ascii_case(name)) {
        let rest = &b[name_start + name_len..];
        match rest.first() {
            None | Some(b' ' | b'\t' | b'>') => return Some(6),
            Some(b'/') if rest.get(1) == Some(&b'>') => return Some(6),
            _ => {}
        }
    }
    let end = if name_start == 2 { scan::closing_tag(b, 0) } else { scan::open_tag(b, 0) }?;
    let lower = name.to_ascii_lowercase();
    if [&b"script"[..], b"style", b"pre", b"textarea"].contains(&lower.as_slice()) {
        return None;
    }
    b[end..].iter().all(|&c| c == b' ' || c == b'\t').then_some(7)
}

/// Whether a line ends an HTML block of the start condition 1–5.
fn html_block_ends(kind: u8, line: &[u8]) -> bool {
    match kind {
        1 => {
            let lower = line.to_ascii_lowercase();
            [&b"</script>"[..], b"</pre>", b"</style>", b"</textarea>"]
                .iter()
                .any(|end| scan::find(&lower, end).is_some())
        }
        2 => scan::find(line, b"-->").is_some(),
        3 => scan::find(line, b"?>").is_some(),
        4 => line.contains(&b'>'),
        5 => scan::find(line, b"]]>").is_some(),
        _ => false,
    }
}

/// A table's row cut into cells at unescaped pipes; `\|` stands for a pipe in a cell.
pub(super) fn split_row(row: &str) -> Vec<String> {
    let row = row.trim_matches([' ', '\t']);
    let row = row.strip_prefix('|').unwrap_or(row);
    let b = row.as_bytes();
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut i = 0;
    let mut plain = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if b.get(i + 1) == Some(&b'|') => {
                cell.push_str(&row[plain..i]);
                cell.push('|');
                i += 2;
                plain = i;
            }
            b'\\' if b.get(i + 1).is_some_and(u8::is_ascii) => i += 2,
            b'|' => {
                cell.push_str(&row[plain..i]);
                cells.push(cell.trim_matches([' ', '\t']).to_string());
                cell.clear();
                i += 1;
                plain = i;
            }
            _ => i += 1,
        }
    }
    let i = i.min(b.len());
    cell.push_str(&row[plain..i]);
    let last = cell.trim_matches([' ', '\t']);
    if !last.is_empty() || plain < b.len() || cells.is_empty() {
        cells.push(last.to_string());
    }
    cells
}

/// The alignments of a delimiter row, if it is one.
fn delimiter_row(row: &str) -> Option<Vec<Align>> {
    let mut aligns = Vec::new();
    for cell in split_row(row) {
        let left = cell.starts_with(':');
        let right = cell.ends_with(':') && cell.len() > 1;
        let dashes = cell.trim_start_matches(':').trim_end_matches(':');
        if dashes.is_empty() || !dashes.bytes().all(|c| c == b'-') {
            return None;
        }
        aligns.push(match (left, right) {
            (true, true) => Align::Center,
            (true, false) => Align::Left,
            (false, true) => Align::Right,
            (false, false) => Align::None,
        });
    }
    (!aligns.is_empty()).then_some(aligns)
}
