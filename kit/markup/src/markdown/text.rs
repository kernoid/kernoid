// SPDX-License-Identifier: MIT
//! The document as plain text: blocks separated by a blank line (items of a tight list by a line break), list items
//! with their markers, quotations with `> `, code as it is, links as `text <url>` (as kernoid-markup's `html` writes
//! them), images as their description, raw HTML left out. A preview leaves out markers, `> ` and link targets.

use super::html::plain_text;
use super::tree::{Id, Kind, NONE, ROOT, Tree};

/// Levels of quotation drawn as `> `; deeper ones are read but not prefixed further.
const MAX_QUOTES: usize = 16;

/// The plain text of `tree`; with `preview`, its readable text only – no list markers, checkboxes, quotation prefixes
/// or link targets (the caller puts it on one line).
pub(super) fn render(tree: &Tree, preview: bool) -> String {
    let mut out = String::new();
    // Per open link: where its text starts in `out`.
    let mut links: Vec<usize> = Vec::new();
    // Per open quotation: where it starts in `out`, and the item marker it may begin with.
    let mut quotes: Vec<(usize, Option<String>)> = Vec::new();
    // Per open list: tight, and the number of its next item (ordered lists).
    let mut lists: Vec<(bool, Option<u64>)> = Vec::new();
    // The marker of an item not yet written, and the line breaks it wants before it.
    let mut prefix: Option<(String, usize)> = None;
    let mut stack: Vec<(Id, bool)> = vec![(ROOT, false)];

    fn separate(out: &mut String, lists: &[(bool, Option<u64>)], prefix: &mut Option<(String, usize)>) {
        if !out.is_empty() {
            let want = match prefix {
                Some((_, want)) => *want,
                None if lists.last().is_some_and(|l| l.0) => 1,
                None => 2,
            };
            let have = out.len() - out.trim_end_matches('\n').len();
            for _ in have..want {
                out.push('\n');
            }
        }
        if let Some((p, _)) = prefix.take() {
            out.push_str(&p);
        }
    }

    while let Some((id, exiting)) = stack.pop() {
        let node = &tree[id];
        if exiting {
            match &node.kind {
                Kind::List(_) => {
                    lists.pop();
                }
                Kind::Item { .. } if prefix.is_some() => {
                    separate(&mut out, &lists, &mut prefix);
                }
                Kind::Link { url, .. } => {
                    let start = links.pop().unwrap_or(out.len());
                    if !preview {
                        link_target(&mut out, start, url);
                    }
                }
                Kind::BlockQuote => {
                    let (start, marker) = quotes.pop().unwrap_or((out.len(), None));
                    // Only the outermost levels are drawn, as kernoid-markup's `html` does: deeper ones would make
                    // every line longer and the work quadratic.
                    if !preview && quotes.len() < MAX_QUOTES {
                        quote(&mut out, start, marker.as_deref());
                    }
                }
                _ => {}
            }
            continue;
        }
        let walk = match &node.kind {
            Kind::Document | Kind::Removed | Kind::Emph | Kind::Strong | Kind::Strike => true,
            Kind::BlockQuote => {
                quotes.push((out.len(), prefix.as_ref().map(|(marker, _)| marker.clone())));
                true
            }
            Kind::Link { .. } => {
                links.push(out.len());
                true
            }
            Kind::List(data) => {
                lists.push((data.tight, data.ordered.then_some(u64::from(data.start))));
                true
            }
            Kind::Item { .. } => {
                let marker = match lists.last_mut() {
                    Some((_, Some(n))) => {
                        *n += 1;
                        format!("{}. ", *n - 1)
                    }
                    _ => "- ".to_string(),
                };
                let marker = if preview { String::new() } else { marker };
                if prefix.is_some() {
                    // An item that began with an empty item before it.
                    separate(&mut out, &lists, &mut prefix);
                }
                // The first item is as far from what came before as its list is; the others as their list says.
                let tight = if node.prev == NONE {
                    lists.len() >= 2 && lists[lists.len() - 2].0
                } else {
                    lists.last().is_some_and(|l| l.0)
                };
                prefix = Some((marker, if tight { 1 } else { 2 }));
                true
            }
            Kind::Paragraph | Kind::Heading { .. } | Kind::Table(_) => {
                separate(&mut out, &lists, &mut prefix);
                true
            }
            Kind::CodeBlock(_) => {
                separate(&mut out, &lists, &mut prefix);
                out.push_str(node.content.trim_end_matches('\n'));
                false
            }
            Kind::ThematicBreak | Kind::HtmlBlock(_) | Kind::Html(_) => false,
            Kind::TableRow { .. } => {
                if node.prev != NONE {
                    out.push('\n');
                }
                true
            }
            Kind::TableCell(_) => {
                if node.prev != NONE {
                    out.push_str(if preview { " " } else { " | " });
                }
                true
            }
            Kind::Text(t) | Kind::Code(t) => {
                out.push_str(t);
                false
            }
            Kind::SoftBreak | Kind::HardBreak => {
                out.push('\n');
                false
            }
            Kind::Image { .. } => {
                out.push_str(&plain_text(tree, id));
                false
            }
            Kind::Checkbox(_) if preview => false,
            Kind::Checkbox(checked) => {
                out.push_str(if *checked { "[x] " } else { "[ ] " });
                false
            }
        };
        if walk {
            stack.push((id, true));
            let mut child = node.last;
            while child != NONE {
                stack.push((child, false));
                child = tree[child].prev;
            }
        }
    }
    let end = out.trim_end().len();
    out.truncate(end);
    out
}

/// After a link's text (from `start` in `out`): its target as ` <url>`, or the target alone for a link without text –
/// not when the text is the target already (autolinks), nor for fragments and `javascript:` URLs.
fn link_target(out: &mut String, start: usize, url: &str) {
    let url = url.trim();
    if url.is_empty() || url.starts_with('#') || url.to_ascii_lowercase().starts_with("javascript:") {
        return;
    }
    let text = out.get(start..).unwrap_or("").trim();
    let bare = url.strip_prefix("mailto:").unwrap_or(url);
    if text == url || text == bare {
        return;
    }
    if text.is_empty() {
        out.push_str(url);
    } else {
        out.push_str(" <");
        out.push_str(url);
        out.push('>');
    }
}

/// A quotation's lines (from `start` in `out`, after the line breaks before it and the item marker it began with)
/// prefixed with `> ` – an empty one with `>`.
fn quote(out: &mut String, start: usize, marker: Option<&str>) {
    let mut start = start.min(out.len());
    start += out[start..].len() - out[start..].trim_start_matches('\n').len();
    if let Some(marker) = marker
        && out[start..].starts_with(marker)
    {
        start += marker.len();
    }
    let quoted: Vec<String> = out[start..]
        .split('\n')
        .map(|line| if line.is_empty() { ">".to_owned() } else { format!("> {line}") })
        .collect();
    out.truncate(start);
    out.push_str(&quoted.join("\n"));
}
