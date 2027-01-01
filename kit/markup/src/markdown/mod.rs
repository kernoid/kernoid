// SPDX-License-Identifier: MIT
//! Markdown: [CommonMark 0.31.2](https://spec.commonmark.org/0.31.2/), kernoid's own parser, written from the
//! specification and tested against all of its examples – to HTML ([`to_html`]), to plain text ([`to_text`]) or to a
//! preview ([`to_preview`]).
//!
//! The HTML is for showing to people what someone else wrote: by default raw HTML is escaped – shown as the text it
//! is – and links and images to `javascript:`, `vbscript:`, `file:` and `data:` lead nowhere. Only for trusted
//! input do [`Options::raw_html`] and [`Options::unsafe_urls`] let them through. Images from elsewhere stay, and are
//! loaded when the HTML is shown; `html::to_safe_html` takes them out.
//!
//! GitHub's extensions – tables, strikethrough, autolinks without `<…>`, task lists – are options, off by default
//! ([`Options::gfm`] turns all four on).
//!
//! No input takes more than near-linear time or output: what a document writes once and has shown many times – the
//! cells its short table rows lack, the addresses and titles of its references – is shown up to the length of the
//! document, or `EXPANSION` if that is more; past it, rows stay short and references stay text. Nesting
//! thousands of levels deep neither overflows the stack building, rendering or dropping the document.
//!
//! ```
//! use kernoid_markup::markdown::{Options, to_html, to_text};
//!
//! assert_eq!(to_html("Hello *world*", Options::default()), "<p>Hello <em>world</em></p>\n");
//! assert_eq!(to_html("<b>hi</b>", Options::default()), "<p>&lt;b&gt;hi&lt;/b&gt;</p>\n");
//! assert_eq!(to_text("# Title\n\nSome **bold** text.", Options::default()), "Title\n\nSome bold text.");
//! ```

mod autolink;
mod block;
mod html;
mod inline;
mod scan;
mod tables;
mod text;
mod tree;

use tree::{Kind, NONE, Tree};

/// How many cells short table rows are filled up with, and how many bytes the references of a document add to it, at
/// least – longer documents may do with as many as they have bytes.
const EXPANSION: usize = 100_000;

/// What the parser accepts and the renderer lets through. `Default` is CommonMark without extensions, safe to show.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Raw HTML – inline and blocks – goes into the output as it is, instead of being escaped. Only for trusted
    /// input.
    pub raw_html: bool,
    /// Links and images keep every URL, also `javascript:`, `vbscript:`, `file:` and `data:`. Only for trusted
    /// input.
    pub unsafe_urls: bool,
    /// Images may be `data:image/png`, `gif`, `jpeg` or `webp` URLs.
    pub data_images: bool,
    /// GitHub's tables.
    pub tables: bool,
    /// GitHub's strikethrough: `~text~` and `~~text~~`.
    pub strikethrough: bool,
    /// GitHub's autolinks without `<…>`: `www.…`, `http://…`, `https://…`, `ftp://…` and email addresses.
    pub autolinks: bool,
    /// GitHub's task list items: `- [ ]` and `- [x]` become checkboxes (disabled).
    pub task_lists: bool,
}

impl Options {
    /// GitHub's four extensions on, raw HTML and URLs still safe.
    pub fn gfm() -> Self {
        Options { tables: true, strikethrough: true, autolinks: true, task_lists: true, ..Options::default() }
    }
}

/// The document with its inlines.
fn parse(text: &str, options: &Options) -> Tree {
    let (mut tree, refs) = block::BlockParser::new(options).parse(text);
    let expansion = std::cell::Cell::new(text.len().max(EXPANSION));
    let leaves: Vec<_> = (0..tree.nodes.len())
        .filter(|&id| matches!(tree[id].kind, Kind::Paragraph | Kind::Heading { .. } | Kind::TableCell(_)))
        .collect();
    for id in leaves {
        let mut content = std::mem::take(&mut tree[id].content);
        if tree[id].kind == Kind::Paragraph {
            if options.task_lists {
                task_marker(&mut tree, id, &mut content);
            }
            let trimmed = content.trim_end_matches([' ', '\t', '\n']).len();
            content.truncate(trimmed);
        }
        inline::InlineParser::parse(&mut tree, &refs, &expansion, options, id, &content);
        if options.autolinks {
            autolink::extend(&mut tree, id);
        }
    }
    tree
}

/// A paragraph that begins a list item with `[ ]`, `[x]` or `[X]` and whitespace: a task.
fn task_marker(tree: &mut Tree, paragraph: tree::Id, content: &mut String) {
    let item = tree[paragraph].parent;
    if item == NONE || !matches!(tree[item].kind, Kind::Item { .. }) || tree[item].first != paragraph {
        return;
    }
    let b = content.as_bytes();
    if b.len() < 4 || b[0] != b'[' || b[2] != b']' || !matches!(b[3], b' ' | b'\t' | b'\n') {
        return;
    }
    let checked = match b[1] {
        b' ' | b'\t' => false,
        b'x' | b'X' => true,
        _ => return,
    };
    let rest = content[3..].trim_start_matches([' ', '\t', '\n']).to_string();
    *content = rest;
    let checkbox = tree.add(Kind::Checkbox(checked), 0);
    tree[checkbox].open = false;
    tree.append(paragraph, checkbox);
}

/// Markdown as HTML.
pub fn to_html(text: &str, options: Options) -> String {
    let tree = parse(text, &options);
    html::render(&tree, &options)
}

/// Markdown as plain text – the full rendering, for replies, `text/plain` alternatives and search: blocks separated
/// by blank lines, list items with their markers, quotations with `> `, links as `text <url>`, images as their
/// description, raw HTML left out.
pub fn to_text(text: &str, options: Options) -> String {
    let tree = parse(text, &options);
    text::render(&tree, false)
}

/// Markdown as a preview – mail lists, notifications: its readable text only, without list markers, checkboxes,
/// quotation prefixes and link targets, every run of white space one space, on one line. Cut it to the length wanted.
pub fn to_preview(text: &str, options: Options) -> String {
    let tree = parse(text, &options);
    text::render(&tree, true).split_whitespace().collect::<Vec<_>>().join(" ")
}
