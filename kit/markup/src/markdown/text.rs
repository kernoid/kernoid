// SPDX-License-Identifier: MIT
//! The document as plain text: blocks separated by a blank line (items of a tight list by a line break), list items
//! with their markers, code as it is, links as their text, images as their description, raw HTML left out.

use super::html::plain_text;
use super::tree::{Id, Kind, NONE, ROOT, Tree};

pub(super) fn render(tree: &Tree) -> String {
    let mut out = String::new();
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
                _ => {}
            }
            continue;
        }
        let walk = match &node.kind {
            Kind::Document | Kind::BlockQuote | Kind::Removed | Kind::Emph | Kind::Strong | Kind::Strike => true,
            Kind::Link { .. } => true,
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
                    out.push_str(" | ");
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
