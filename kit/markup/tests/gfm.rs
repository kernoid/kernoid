// SPDX-License-Identifier: MIT
//! The examples of GitHub's extensions in the GitHub Flavored Markdown specification 0.29
//! (`tests/data/gfm-spec-0.29.txt`, CC BY-SA 4.0): tables, strikethrough, autolinks and task lists (marked
//! `disabled` there), rendered with the four options on and raw HTML and every URL allowed. The tag filter is not
//! implemented – kernoid escapes raw HTML unless it is trusted.

use kernoid_markup::markdown::{Options, to_html};

const FENCE: &str = "````````````````````````````````";

/// The examples of the extensions: tag, number, Markdown, HTML.
fn examples() -> Vec<(String, usize, String, String)> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/gfm-spec-0.29.txt")).unwrap();
    let mut out = Vec::new();
    let mut lines = text.lines();
    let mut number = 0;
    while let Some(line) = lines.next() {
        let Some(tag) = line.strip_prefix(FENCE).and_then(|rest| rest.trim().strip_prefix("example")) else {
            continue;
        };
        number += 1;
        let tag = tag.trim().to_string();
        let mut markdown = String::new();
        let mut html = String::new();
        let mut in_html = false;
        for line in lines.by_ref() {
            if line == FENCE {
                break;
            }
            if line == "." && !in_html {
                in_html = true;
                continue;
            }
            let line = line.replace('→', "\t");
            if in_html {
                html.push_str(&line);
                html.push('\n');
            } else {
                markdown.push_str(&line);
                markdown.push('\n');
            }
        }
        if ["table", "strikethrough", "autolink", "disabled"].contains(&tag.as_str()) {
            out.push((tag, number, markdown, html));
        }
    }
    out
}

#[test]
fn the_examples_of_the_extensions_pass() {
    let examples = examples();
    assert_eq!(examples.len(), 23);
    let mut options = Options::gfm();
    options.raw_html = true;
    options.unsafe_urls = true;
    let mut failed = Vec::new();
    for (tag, number, markdown, expected) in &examples {
        let got = to_html(markdown, options);
        if &got != expected {
            failed.push(format!("example {number} ({tag}):\n{markdown:?}\nexpected {expected:?}\n     got {got:?}"));
        }
    }
    assert!(failed.is_empty(), "{} of {} examples failed:\n\n{}", failed.len(), examples.len(), failed.join("\n\n"));
}
