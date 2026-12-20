// SPDX-License-Identifier: MIT
//! GitHub's autolinks without `<…>` (its specification's extension "Autolinks"): `www.`, `http://`, `https://` and
//! `ftp://` followed by a valid domain, and email addresses – found in the text of a block once its inlines are
//! parsed, never inside links, images, code or raw HTML.

use super::tree::{Id, Kind, NONE, Tree};

/// Finds the autolinks in the text below `block`.
pub(super) fn extend(tree: &mut Tree, block: Id) {
    let mut stack = vec![tree[block].first];
    while let Some(start) = stack.pop() {
        let mut id = start;
        while id != NONE {
            let next = tree[id].next;
            match &tree[id].kind {
                Kind::Link { .. } | Kind::Image { .. } => {}
                Kind::Text(_) => {
                    merge_following(tree, id);
                    let after = tree[id].next;
                    split(tree, id);
                    id = after;
                    continue;
                }
                _ => {
                    if tree[id].first != NONE {
                        stack.push(tree[id].first);
                    }
                }
            }
            id = next;
        }
    }
}

fn merge_following(tree: &mut Tree, id: Id) {
    loop {
        let next = tree[id].next;
        if next == NONE {
            return;
        }
        let Kind::Text(more) = &tree[next].kind else {
            return;
        };
        let more = more.clone();
        tree.unlink(next);
        if let Kind::Text(t) = &mut tree[id].kind {
            t.push_str(&more);
        }
    }
}

/// Replaces a text node by text and links.
fn split(tree: &mut Tree, id: Id) {
    let Kind::Text(text) = &tree[id].kind else {
        return;
    };
    let links = find(text);
    if links.is_empty() {
        return;
    }
    let text = text.clone();
    let mut at = 0;
    let mut last = id;
    tree[id].kind = Kind::Text(text[..links[0].0].to_string());
    for (start, end, url) in links {
        if start > at && last != id {
            let t = tree.add(Kind::Text(text[at..start].to_string()), 0);
            tree.insert_after(last, t);
            last = t;
        }
        let link = tree.add(Kind::Link { url, title: String::new() }, 0);
        let child = tree.add(Kind::Text(text[start..end].to_string()), 0);
        tree.append(link, child);
        tree.insert_after(last, link);
        last = link;
        at = end;
    }
    if at < text.len() {
        let t = tree.add(Kind::Text(text[at..].to_string()), 0);
        tree.insert_after(last, t);
    }
    if let Kind::Text(first) = &tree[id].kind
        && first.is_empty()
    {
        tree.unlink(id);
    }
}

/// The autolinks in `s`: start, end and URL.
fn find(s: &str) -> Vec<(usize, usize, String)> {
    let b = s.as_bytes();
    let mut links = Vec::new();
    let mut consumed = 0;
    let mut i = 0;
    while i < b.len() {
        let boundary = i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'*' | b'_' | b'~' | b'(');
        let found = if boundary && (b[i] == b'w' || b[i] == b'h' || b[i] == b'f') {
            url_autolink(s, i)
        } else if b[i] == b'@' {
            email_autolink(s, consumed, i)
        } else {
            None
        };
        match found {
            Some((start, end, url)) => {
                links.push((start, end, url));
                consumed = end;
                i = end;
            }
            None => i += 1,
        }
    }
    links
}

fn url_autolink(s: &str, start: usize) -> Option<(usize, usize, String)> {
    let rest = &s[start..];
    let (domain_start, prefix) = if rest.starts_with("www.") {
        (start, "http://")
    } else {
        let scheme = ["http://", "https://", "ftp://"].into_iter().find(|p| rest.starts_with(p))?;
        (start + scheme.len(), "")
    };
    let b = s.as_bytes();
    let mut end = domain_start;
    while end < b.len() && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'_' | b'-' | b'.')) {
        end += 1;
    }
    if !valid_domain(&s[domain_start..end]) {
        return None;
    }
    while end < b.len() && !matches!(b[end], b' ' | b'\t' | b'\n' | b'\r' | b'<') {
        end += 1;
    }
    let end = trim_trailing(s, domain_start, end);
    if end <= domain_start {
        return None;
    }
    Some((start, end, format!("{prefix}{}", &s[start..end])))
}

/// Segments of letters, digits, `_` and `-` separated by periods, at least one period, no `_` in the last two.
fn valid_domain(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.');
    let segments: Vec<&str> = domain.split('.').collect();
    segments.len() >= 2
        && segments.iter().all(|s| !s.is_empty())
        && segments[segments.len() - 2..].iter().all(|s| !s.contains('_'))
}

/// The end of a link without the punctuation that ends the sentence around it.
fn trim_trailing(s: &str, start: usize, mut end: usize) -> usize {
    let b = s.as_bytes();
    // Parentheses in the link, counted once: trimming never removes `(`.
    let mut parens: Option<(usize, usize)> = None;
    while end > start {
        match b[end - 1] {
            b'?' | b'!' | b'.' | b',' | b':' | b'*' | b'_' | b'~' => end -= 1,
            b')' => {
                let (opens, closes) = parens.get_or_insert_with(|| {
                    let link = &b[start..end];
                    (link.iter().filter(|&&c| c == b'(').count(), link.iter().filter(|&&c| c == b')').count())
                });
                if *closes > *opens {
                    *closes -= 1;
                    end -= 1;
                } else {
                    break;
                }
            }
            b';' => {
                let mut k = end - 1;
                while k > start && b[k - 1].is_ascii_alphanumeric() {
                    k -= 1;
                }
                if k > start && k < end - 1 && b[k - 1] == b'&' {
                    end = k - 1;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    end
}

fn email_autolink(s: &str, consumed: usize, at: usize) -> Option<(usize, usize, String)> {
    let b = s.as_bytes();
    let mut start = at;
    while start > consumed
        && (b[start - 1].is_ascii_alphanumeric() || matches!(b[start - 1], b'.' | b'+' | b'_' | b'-'))
    {
        start -= 1;
    }
    if start == at {
        return None;
    }
    let mut end = at + 1;
    while end < b.len() && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'.' | b'_' | b'-')) {
        end += 1;
    }
    if end > at + 1 && b[end - 1] == b'.' {
        end -= 1;
    }
    let domain = &s[at + 1..end];
    if domain.is_empty() || !domain.contains('.') || domain.ends_with(['-', '_']) {
        return None;
    }
    Some((start, end, format!("mailto:{}", &s[start..end])))
}
