// SPDX-License-Identifier: AGPL-3.0-or-later
//! `FileNode/get`, `FileNode/changes` and kernoid's `FileVersion/get`.

use std::collections::HashSet;

use kernoid_files::{FilesError, NodeInfo};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{node_object, utc};
use crate::{
    BlobId,
    method::{Found, Object, Since, changes, respond},
    request::{Context, MethodError, MethodResult},
};

impl Context<'_> {
    /// Without `ids` every node: a client that syncs starts with the whole tree (KPR 0005, 8).
    pub async fn file_get(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let get = self.get(&args)?;
        let state = files.state(owner).await?;
        let view = files.view(access).await?;
        let shares = self.jmap.file_shares(owner).await;
        let properties: Option<HashSet<String>> = get.properties.map(|list| list.into_iter().collect());
        let fetch_parents = args.get("fetchParents").and_then(Value::as_bool).unwrap_or(false);
        let mut found = Found::default();
        let mut nodes: Vec<&NodeInfo> = Vec::new();
        match get.ids {
            None => {
                nodes.extend(view.nodes());
                nodes.sort_by_key(|node| node.id);
            }
            Some(wanted) => {
                for id in wanted {
                    match Uuid::parse_str(&id).ok().and_then(|id| view.node(id)) {
                        Some(node) => nodes.push(node),
                        None => found.not_found.push(id),
                    }
                }
                if fetch_parents {
                    let mut seen: HashSet<Uuid> = nodes.iter().map(|node| node.id).collect();
                    let parents: Vec<Uuid> = nodes.iter().flat_map(|node| view.ancestors(node.id)).collect();
                    let parents = parents.into_iter().filter(|parent| seen.insert(*parent));
                    nodes.extend(parents.filter_map(|parent| view.node(parent)));
                }
            }
        }
        found.list = nodes.into_iter().map(|node| node_object(node, &view, &shares, properties.as_ref())).collect();
        found.answer("FileNode/get", owner, state)
    }

    pub async fn file_changes(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let since = Since::new(&args)?;
        let mut found = files.changes(owner, since.state as i64, since.max).await?;
        // Someone else's store: what the user cannot see (any more) is gone for them (draft, section 5).
        if !access.owned {
            let view = files.view(access).await?;
            let visible = |id: &Uuid| view.node(*id).is_some();
            // Created and gone again since: the user never needs to know.
            found.created.retain(visible);
            let (updated, hidden): (Vec<Uuid>, Vec<Uuid>) = found.updated.into_iter().partition(visible);
            found.updated = updated;
            found.destroyed.extend(hidden);
        }
        changes("FileNode/changes", owner, found)
    }

    /// kernoid's `FileVersion/get` (KPR 0005, 6): the contents of one file, the current one first, then the earlier
    /// ones, newest first; a version is restored by `FileNode/set` giving the file its `blobId`.
    pub async fn file_versions(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let node = args
            .get("nodeId")
            .and_then(Value::as_str)
            .and_then(|id| self.id(id))
            .ok_or_else(|| MethodError::invalid("nodeId is required"))?;
        let versions = match files.versions(&access, node).await {
            Ok(versions) => versions,
            Err(FilesError::NotFound(_) | FilesError::Forbidden(_)) => {
                return Err(MethodError::invalid("no such file"));
            }
            Err(error) => return Err(error.into()),
        };
        let list: Vec<Value> = versions
            .into_iter()
            .map(|version| {
                json!({
                    "id": version.id.to_string(),
                    "blobId": BlobId::File(version.id).to_string(),
                    "size": version.size,
                    "mediaType": version.media_type,
                    "modified": utc(version.modified),
                    "created": utc(version.created_at),
                    "isCurrent": version.current,
                })
            })
            .collect();
        respond("FileVersion/get", json!({ "accountId": owner.to_string(), "nodeId": node.to_string(), "list": list }))
    }
}
