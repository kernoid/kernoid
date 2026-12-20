// SPDX-License-Identifier: MIT
//! The document as HTML, in the form of the specification's examples – walked with a stack of its own, not by
//! recursion. Text and attributes are escaped; raw HTML and dangerous URLs only pass when the options say so.

use kernoid_codec::percent::{self, AsciiSet, NON_ALPHANUMERIC};

use super::Options;
use super::tree::{Align, Id, Kind, NONE, ROOT, Tree};

pub(super) fn render(tree: &Tree, options: &Options) -> String {
    let mut r = Renderer { tree, options, out: String::new() };
    r.walk();
    r.out
}

struct Renderer<'a> {
    tree: &'a Tree,
    options: &'a Options,
    out: String,
}

pub(super) fn escape_into(out: &mut String, text: &str) {
    let mut plain = 0;
    for (i, c) in text.bytes().enumerate() {
        let replacement = match c {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            _ => continue,
        };
        out.push_str(&text[plain..i]);
        out.push_str(replacement);
        plain = i + 1;
    }
    out.push_str(&text[plain..]);
}

/// What a URL keeps as it is when it is normalized: letters, digits and `;/?:@&=+$,-_.!~*'()#`. A `%` is encoded
/// too – unless it starts an escape, which [`normalize_url`] keeps.
const URL_KEEPS: AsciiSet = NON_ALPHANUMERIC
    .remove(b';')
    .remove(b'/')
    .remove(b'?')
    .remove(b':')
    .remove(b'@')
    .remove(b'&')
    .remove(b'=')
    .remove(b'+')
    .remove(b'$')
    .remove(b',')
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'#');

/// A URL percent-encoded where it is not already, as the specification's examples show: escapes (`%` and two hex
/// digits) stay, everything else outside [`URL_KEEPS`] is encoded – through kernoid-codec's `percent`.
fn normalize_url(out: &mut String, url: &str) {
    let b = url.as_bytes();
    let mut encoded = String::with_capacity(url.len());
    let mut plain = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
            && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            percent::encode_into(&mut encoded, &b[plain..i], &URL_KEEPS);
            encoded.push_str(&url[i..i + 3]);
            i += 3;
            plain = i;
        } else {
            i += 1;
        }
    }
    percent::encode_into(&mut encoded, &b[plain..], &URL_KEEPS);
    escape_into(out, &encoded);
}

/// Whether a URL may run code or reach where a page must not: `javascript:`, `vbscript:`, `file:`, `data:` – read
/// as a browser reads a scheme, without tabs and line breaks and after leading control characters and spaces.
pub(super) fn is_dangerous(url: &str, image: bool, options: &Options) -> bool {
    let cleaned: String =
        url.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).skip_while(|&c| c <= ' ').take(64).collect();
    let Some(colon) = cleaned.find(':') else {
        return false;
    };
    let scheme = cleaned[..colon].to_ascii_lowercase();
    if !scheme.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')) {
        return false;
    }
    match scheme.as_str() {
        "javascript" | "vbscript" | "file" => true,
        "data" => {
            let rest = cleaned[colon + 1..].to_ascii_lowercase();
            let image_type = ["image/png", "image/gif", "image/jpeg", "image/webp"]
                .iter()
                .any(|t| rest.strip_prefix(t).is_some_and(|after| after.starts_with([';', ','])));
            !(image && options.data_images && image_type)
        }
        _ => false,
    }
}

impl Renderer<'_> {
    fn cr(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn url(&mut self, url: &str, image: bool) {
        if !self.options.unsafe_urls && is_dangerous(url, image, self.options) {
            return;
        }
        normalize_url(&mut self.out, url);
    }

    fn tight(&self, paragraph: Id) -> bool {
        let item = self.tree[paragraph].parent;
        if item == NONE || !matches!(self.tree[item].kind, Kind::Item { .. }) {
            return false;
        }
        matches!(&self.tree[self.tree[item].parent].kind, Kind::List(data) if data.tight)
    }

    fn walk(&mut self) {
        let mut stack: Vec<(Id, bool)> = vec![(ROOT, false)];
        while let Some((id, exiting)) = stack.pop() {
            if exiting {
                self.exit(id);
                continue;
            }
            if self.enter(id) {
                stack.push((id, true));
                let mut child = self.tree[id].last;
                while child != NONE {
                    stack.push((child, false));
                    child = self.tree[child].prev;
                }
            }
        }
    }

    /// Writes what comes before a node's children; whether to walk them (and exit after).
    fn enter(&mut self, id: Id) -> bool {
        let tree = self.tree;
        let node = &tree[id];
        match &node.kind {
            Kind::Document | Kind::Removed => true,
            Kind::BlockQuote => {
                self.cr();
                self.out.push_str("<blockquote>\n");
                true
            }
            Kind::List(data) => {
                self.cr();
                if data.ordered {
                    if data.start == 1 {
                        self.out.push_str("<ol>\n");
                    } else {
                        self.out.push_str(&format!("<ol start=\"{}\">\n", data.start));
                    }
                } else {
                    self.out.push_str("<ul>\n");
                }
                true
            }
            Kind::Item { .. } => {
                self.cr();
                self.out.push_str("<li>");
                true
            }
            Kind::Paragraph => {
                if !self.tight(id) {
                    self.cr();
                    self.out.push_str("<p>");
                }
                true
            }
            Kind::Heading { level } => {
                self.cr();
                self.out.push_str(&format!("<h{level}>"));
                true
            }
            Kind::ThematicBreak => {
                self.cr();
                self.out.push_str("<hr />\n");
                false
            }
            Kind::CodeBlock(code) => {
                self.cr();
                self.out.push_str("<pre><code");
                if let Some(language) = code.info.split([' ', '\t', '\n']).next().filter(|l| !l.is_empty()) {
                    self.out.push_str(" class=\"language-");
                    escape_into(&mut self.out, language);
                    self.out.push('"');
                }
                self.out.push('>');
                escape_into(&mut self.out, &node.content);
                self.out.push_str("</code></pre>\n");
                false
            }
            Kind::HtmlBlock(_) => {
                self.cr();
                if self.options.raw_html {
                    self.out.push_str(&node.content);
                } else {
                    self.out.push_str("<p>");
                    escape_into(&mut self.out, node.content.trim_end_matches('\n'));
                    self.out.push_str("</p>\n");
                }
                false
            }
            Kind::Table(_) => {
                self.cr();
                self.out.push_str("<table>\n");
                true
            }
            Kind::TableRow { header } => {
                if *header {
                    self.out.push_str("<thead>\n");
                } else if tree[tree[id].prev].kind == (Kind::TableRow { header: true }) {
                    self.out.push_str("<tbody>\n");
                }
                self.out.push_str("<tr>\n");
                true
            }
            Kind::TableCell(align) => {
                let header = tree[node.parent].kind == (Kind::TableRow { header: true });
                self.out.push_str(if header { "<th" } else { "<td" });
                self.out.push_str(match align {
                    Align::None => "",
                    Align::Left => " align=\"left\"",
                    Align::Center => " align=\"center\"",
                    Align::Right => " align=\"right\"",
                });
                self.out.push('>');
                true
            }
            Kind::Text(text) => {
                escape_into(&mut self.out, text);
                false
            }
            Kind::Code(code) => {
                self.out.push_str("<code>");
                escape_into(&mut self.out, code);
                self.out.push_str("</code>");
                false
            }
            Kind::Html(html) => {
                if self.options.raw_html {
                    self.out.push_str(html);
                } else {
                    escape_into(&mut self.out, html);
                }
                false
            }
            Kind::SoftBreak => {
                self.out.push('\n');
                false
            }
            Kind::HardBreak => {
                self.out.push_str("<br />\n");
                false
            }
            Kind::Emph => {
                self.out.push_str("<em>");
                true
            }
            Kind::Strong => {
                self.out.push_str("<strong>");
                true
            }
            Kind::Strike => {
                self.out.push_str("<del>");
                true
            }
            Kind::Link { url, title } => {
                self.out.push_str("<a href=\"");
                self.url(url, false);
                self.out.push('"');
                if !title.is_empty() {
                    self.out.push_str(" title=\"");
                    escape_into(&mut self.out, title);
                    self.out.push('"');
                }
                self.out.push('>');
                true
            }
            Kind::Image { url, title } => {
                self.out.push_str("<img src=\"");
                self.url(url, true);
                self.out.push_str("\" alt=\"");
                let alt = plain_text(tree, id);
                escape_into(&mut self.out, &alt);
                self.out.push('"');
                if !title.is_empty() {
                    self.out.push_str(" title=\"");
                    escape_into(&mut self.out, title);
                    self.out.push('"');
                }
                self.out.push_str(" />");
                false
            }
            Kind::Checkbox(checked) => {
                self.out.push_str(if *checked {
                    "<input checked=\"\" disabled=\"\" type=\"checkbox\"> "
                } else {
                    "<input disabled=\"\" type=\"checkbox\"> "
                });
                false
            }
        }
    }

    fn exit(&mut self, id: Id) {
        let tree = self.tree;
        match &tree[id].kind {
            Kind::BlockQuote => {
                self.cr();
                self.out.push_str("</blockquote>\n");
            }
            Kind::List(data) => {
                self.cr();
                self.out.push_str(if data.ordered { "</ol>\n" } else { "</ul>\n" });
            }
            Kind::Item { .. } => self.out.push_str("</li>\n"),
            Kind::Paragraph => {
                if !self.tight(id) {
                    self.out.push_str("</p>\n");
                }
            }
            Kind::Heading { level } => self.out.push_str(&format!("</h{level}>\n")),
            Kind::Table(_) => {
                let last = tree[id].last;
                if last != NONE && tree[last].kind == (Kind::TableRow { header: false }) {
                    self.out.push_str("</tbody>\n");
                }
                self.out.push_str("</table>\n");
            }
            Kind::TableRow { header } => {
                self.out.push_str("</tr>\n");
                if *header {
                    self.out.push_str("</thead>\n");
                }
            }
            Kind::TableCell(_) => {
                let header = tree[tree[id].parent].kind == (Kind::TableRow { header: true });
                self.out.push_str(if header { "</th>\n" } else { "</td>\n" });
            }
            Kind::Emph => self.out.push_str("</em>"),
            Kind::Strong => self.out.push_str("</strong>"),
            Kind::Strike => self.out.push_str("</del>"),
            Kind::Link { .. } => self.out.push_str("</a>"),
            _ => {}
        }
    }
}

/// The text of a node's inlines without markup – an image's description.
pub(super) fn plain_text(tree: &Tree, id: Id) -> String {
    let mut out = String::new();
    let mut stack = Vec::new();
    let mut child = tree[id].last;
    while child != NONE {
        stack.push(child);
        child = tree[child].prev;
    }
    while let Some(node) = stack.pop() {
        match &tree[node].kind {
            Kind::Text(t) | Kind::Code(t) => out.push_str(t),
            Kind::SoftBreak | Kind::HardBreak => out.push('\n'),
            _ => {
                let mut child = tree[node].last;
                while child != NONE {
                    stack.push(child);
                    child = tree[child].prev;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// What the URLs of links and images were before they went through kernoid-codec's percent-encoding.
    #[test]
    fn urls_are_normalized_as_they_were() {
        for (url, normalized) in [
            ("a b%2Gc%41ä\\[%", "a%20b%252Gc%41%C3%A4%5C%5B%25"),
            ("%%41%4", "%25%41%254"),
            ("http://x/ü?q=\"<>`{}|^ %zz%e2%82%ac", "http://x/%C3%BC?q=%22%3C%3E%60%7B%7D%7C%5E%20%25zz%e2%82%ac"),
            (";/?:@&=+$,-_.!~*'()#", ";/?:@&amp;=+$,-_.!~*'()#"),
            ("", ""),
        ] {
            let mut out = String::new();
            super::normalize_url(&mut out, url);
            assert_eq!(out, normalized, "{url:?}");
        }
    }
}
