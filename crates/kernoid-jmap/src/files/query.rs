// SPDX-License-Identifier: AGPL-3.0-or-later
//! `FileNode/query` (draft-ietf-jmap-filenode, 3.2): filters and sorts over the nodes the caller sees.

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use kernoid_files::{NodeInfo, NodeType, View};
use serde_json::Value;
use uuid::Uuid;

use super::{parse_date, type_name};
use crate::{
    BlobId,
    method::{Object, Page, comparators, filter, filter_texts, matches, unsupported_filter},
    request::{Context, MethodError, MethodResult},
};

pub(crate) const SORT_PROPERTIES: [&str; 7] = ["name", "size", "mediaType", "created", "modified", "nodeType", "tree"];

/// What `FileNode/query` filters by (draft, 3.2.1).
const CONDITIONS: [&str; 23] = [
    "isTopLevel",
    "parentId",
    "ancestorId",
    "descendantId",
    "nodeType",
    "role",
    "hasAnyRole",
    "blobId",
    "isExecutable",
    "createdBefore",
    "createdAfter",
    "modifiedBefore",
    "modifiedAfter",
    "accessedBefore",
    "accessedAfter",
    "minSize",
    "maxSize",
    "name",
    "nameMatch",
    "mediaType",
    "mediaTypeMatch",
    "text",
    "body",
];

/// The names from the top down to the node, for sorting as a tree.
fn path(view: &View, id: Uuid) -> Vec<String> {
    let name = |id: Uuid| view.node(id).map(|node| node.name.clone());
    let mut path: Vec<String> = view.ancestors(id).iter().rev().filter_map(|id| name(*id)).collect();
    path.extend(name(id));
    path
}

/// A glob as the draft's `nameMatch` reads it: `*`, `?` and brackets, case-insensitive.
fn glob(pattern: &str, value: &str) -> bool {
    /// Whether the pattern's first item – anything but `*` – takes `c`, and what follows it.
    fn item(pattern: &[char], c: char) -> Option<&[char]> {
        let (first, rest) = pattern.split_first()?;
        match first {
            '?' => Some(rest),
            '[' => {
                let Some(close) = rest.iter().skip(1).position(|c| *c == ']').map(|at| at + 1) else {
                    return (c == '[').then_some(rest);
                };
                let (negate, set) = match rest[..close].split_first() {
                    Some(('!' | '^', set)) => (true, set),
                    _ => (false, &rest[..close]),
                };
                let mut found = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == '-' {
                        found |= (set[i]..=set[i + 2]).contains(&c);
                        i += 3;
                    } else {
                        found |= set[i] == c;
                        i += 1;
                    }
                }
                (found != negate).then_some(&rest[close + 1..])
            }
            own => (*own == c).then_some(rest),
        }
    }
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let value: Vec<char> = value.to_lowercase().chars().collect();
    let (mut rest, mut at) = (&pattern[..], 0);
    // What follows the last `*`, and where in the value it was tried last: only that one has to give way, so the work
    // is the pattern's length times the value's, not a power of it.
    let mut star: Option<(&[char], usize)> = None;
    loop {
        if let Some(('*', after)) = rest.split_first() {
            star = Some((after, at));
            rest = after;
        } else if let Some(after) = value.get(at).and_then(|c| item(rest, *c)) {
            rest = after;
            at += 1;
        } else if rest.is_empty() && at == value.len() {
            return true;
        } else if let Some((after, tried)) = star.filter(|(_, tried)| *tried < value.len()) {
            star = Some((after, tried + 1));
            (rest, at) = (after, tried + 1);
        } else {
            return false;
        }
    }
}

/// Files whose content holds a text, by the text (KPR 0005, 8; the worker's index, `kernoid_files::housekeeping`).
type BodyMatches = HashMap<String, HashSet<Uuid>>;

/// Whether a node matches a filter. Conditions on what the user may not read do not match (draft, 3.2.5).
fn filter_matches(view: &View, node: &NodeInfo, filter: &Value, bodies: &BodyMatches) -> Result<bool, MethodError> {
    let readable = view.readable(node.id);
    let file = node.node_type == NodeType::File && readable;
    let directory = node.node_type == NodeType::Directory && readable;
    let id = |value: &Value| value.as_str().and_then(|id| Uuid::parse_str(id).ok());
    let date = |value: &Value| parse_date(value).ok_or_else(|| MethodError::invalid("a date is UTCDate"));
    matches(filter, &mut |key, value| {
        Ok(match key {
            "isTopLevel" => (node.parent.is_none()) == value.as_bool().unwrap_or(false),
            "parentId" => node.parent.is_some() && node.parent == id(value),
            "ancestorId" => id(value).is_some_and(|ancestor| view.ancestors(node.id).contains(&ancestor)),
            "descendantId" => id(value).is_some_and(|descendant| view.ancestors(descendant).contains(&node.id)),
            "nodeType" => value.as_str() == Some(type_name(node.node_type)),
            "role" => directory && node.role.map(|role| role.as_str()) == value.as_str(),
            "hasAnyRole" => directory && node.role.is_some() == value.as_bool().unwrap_or(false),
            "blobId" => {
                file && node.content.map(|content| BlobId::File(content).to_string()).as_deref() == value.as_str()
            }
            "isExecutable" => file && node.executable == value.as_bool(),
            "createdBefore" => readable && node.created < date(value)?,
            "createdAfter" => readable && node.created >= date(value)?,
            "modifiedBefore" => readable && node.modified < date(value)?,
            "modifiedAfter" => readable && node.modified >= date(value)?,
            "accessedBefore" => readable && node.accessed < date(value)?,
            "accessedAfter" => readable && node.accessed >= date(value)?,
            "minSize" => file && node.size >= value.as_u64(),
            "maxSize" => file && value.as_u64().is_some_and(|max| node.size.unwrap_or(0) < max),
            "name" => value.as_str() == Some(node.name.as_str()),
            "nameMatch" => value.as_str().is_some_and(|pattern| glob(pattern, &node.name)),
            "mediaType" => file && node.media_type.as_deref() == value.as_str(),
            "mediaTypeMatch" => {
                file && value
                    .as_str()
                    .zip(node.media_type.as_deref())
                    .is_some_and(|(pattern, kind)| glob(pattern, kind))
            }
            "text" => {
                let needle = value.as_str().unwrap_or_default().to_lowercase();
                let in_body =
                    value.as_str().and_then(|text| bodies.get(text)).is_some_and(|ids| ids.contains(&node.id));
                node.name.to_lowercase().contains(&needle)
                    || (file && node.media_type.as_deref().is_some_and(|kind| kind.contains(&needle)))
                    || (file && in_body)
            }
            "body" => {
                file && value.as_str().and_then(|text| bodies.get(text)).is_some_and(|ids| ids.contains(&node.id))
            }
            other => return Err(unsupported_filter(other)),
        })
    })
}

/// Compares two nodes by one property of a sort; nodes without it come first.
fn compare(view: &View, a: &NodeInfo, b: &NodeInfo, property: &str) -> Ordering {
    let type_rank = |node: &NodeInfo| match node.node_type {
        NodeType::Directory => 0,
        NodeType::File => 2,
    };
    // What the user may not read sorts as absent, first (draft, 3.2.5).
    fn key<'a>(view: &View, node: &'a NodeInfo) -> Option<&'a NodeInfo> {
        view.readable(node.id).then_some(node)
    }
    let key = |node| key(view, node);
    match property {
        "name" => a.name.cmp(&b.name),
        "size" => key(a).and_then(|node| node.size).cmp(&key(b).and_then(|node| node.size)),
        "mediaType" => {
            key(a).and_then(|node| node.media_type.as_ref()).cmp(&key(b).and_then(|node| node.media_type.as_ref()))
        }
        "created" => key(a).map(|node| node.created).cmp(&key(b).map(|node| node.created)),
        "modified" => key(a).map(|node| node.modified).cmp(&key(b).map(|node| node.modified)),
        "nodeType" => type_rank(a).cmp(&type_rank(b)),
        "tree" => path(view, a.id).cmp(&path(view, b.id)),
        _ => Ordering::Equal,
    }
}

impl Context<'_> {
    pub async fn file_query(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let state = files.state(owner).await?;
        let depth = args.get("depth").and_then(Value::as_u64).map(|depth| depth as usize);
        let filter = filter(&args, &CONDITIONS)?;
        let sort = comparators(&args, &SORT_PROPERTIES)?;
        let view = files.view(access).await?;
        let mut texts = Vec::new();
        filter_texts(&filter, &["body", "text"], &mut texts);
        let mut bodies = BodyMatches::new();
        for text in texts {
            if let std::collections::hash_map::Entry::Vacant(slot) = bodies.entry(text) {
                let found = files.body_matches(owner, slot.key()).await?;
                slot.insert(found);
            }
        }
        let mut matched = Vec::new();
        for node in view.nodes() {
            if depth.is_some_and(|depth| view.ancestors(node.id).len() > depth) {
                continue;
            }
            if filter_matches(&view, node, &filter, &bodies)? {
                matched.push(node);
            }
        }
        matched.sort_by(|a, b| {
            sort.iter()
                .map(|by| {
                    let order = compare(&view, a, b, &by.property);
                    if by.ascending { order } else { order.reverse() }
                })
                .find(|order| *order != Ordering::Equal)
                .unwrap_or_else(|| a.id.cmp(&b.id))
        });
        let ids: Vec<String> = matched.iter().map(|node| node.id.to_string()).collect();
        Page::new(&args)?.answer("FileNode/query", owner, state, &ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `*` once tried every place on its own: a power of the name's length.
    #[test]
    fn globs_of_many_stars_come_back() {
        let started = std::time::Instant::now();
        assert!(!glob(&"*a".repeat(100), &format!("{}b", "a".repeat(250))));
        assert!(glob(&"*a".repeat(100), &"a".repeat(250)));
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn globs_match_like_the_draft_says() {
        assert!(glob("*.PDF", "report.pdf"));
        assert!(glob("rep?rt.*", "Report.txt"));
        assert!(glob("[abc]*", "beta"));
        assert!(!glob("[!abc]*", "beta"));
        assert!(glob("[a-c]x", "bx"));
        assert!(!glob("*.pdf", "report.pdf.txt"));
        assert!(glob("[x", "[x"));
        assert!(glob("a*b*c", "aXbXbXc") && glob("**", "") && glob("*[0-9]?", "a12"));
        assert!(!glob("", "a") && !glob("a", "") && !glob("a*b*c", "acb"));
    }
}
