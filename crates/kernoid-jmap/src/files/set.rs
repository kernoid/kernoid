// SPDX-License-Identifier: AGPL-3.0-or-later
//! `FileNode/set` and `FileNode/copy` (draft-ietf-jmap-filenode, 3.3 and 3.4).

use std::cmp::Reverse;

use jiff::Timestamp;
use kernoid_files::{
    Content, Copying, FileAccess, Files, NewNode, NodeType, NodeUpdate, OnExists, Original, Rights, SetOptions, View,
    Written,
};
use kernoid_store::expected::Expected;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{node_object, parse_date, utc};
use crate::{
    BlobId,
    method::{Object, Set, SetError, parents_first, state_mismatch},
    request::{Context, MethodError, MethodResult},
    sharing::Sharing,
};

const DIRECTORY_PROPERTIES: [&str; 4] = ["role", "isSubscribed", "myRights", "shareWith"];
const FILE_PROPERTIES: [&str; 4] = ["blobId", "size", "mediaType", "executable"];
const COMMON_PROPERTIES: [&str; 8] = ["@type", "id", "parentId", "name", "created", "modified", "accessed", "changed"];
/// kernoid's own (KPR 0006, 6): the vault a node lies in, the vault's public key (on its root), the encrypted name;
/// `kernoid:newVault` (`space`, `sealed`) makes a new directory a vault on a space of the relay (KPR 0006, 10), named on
/// it as `kernoid:space`.
const VAULT_PROPERTIES: [&str; 5] =
    ["kernoid:vault", "kernoid:vaultKey", "kernoid:encryptedName", "kernoid:newVault", "kernoid:space"];
/// kernoid's own (KPR 0005, 4): an update with it alone moves the node into its store's trash, seen or not.
const TRASH: &str = "kernoid:trash";

/// What happens when a node of the name is there already (draft, 3.3).
fn on_exists(args: &Object) -> Result<OnExists, MethodError> {
    match args.get("onExists") {
        None | Some(Value::Null) => Ok(OnExists::Refuse),
        Some(Value::String(value)) if value == "replace" => Ok(OnExists::Replace),
        Some(Value::String(value)) if value == "rename" => Ok(OnExists::Rename),
        Some(_) => Err(MethodError::invalid("onExists is replace, rename or null")),
    }
}

/// The arguments `FileNode/set` and `FileNode/copy` have besides those of every such method.
fn set_options(args: &Object) -> Result<SetOptions, MethodError> {
    let flag = |name: &str| args.get(name).and_then(Value::as_bool).unwrap_or(false);
    Ok(SetOptions {
        on_exists: on_exists(args)?,
        case_insensitive: flag("compareCaseInsensitively"),
        remove_children: flag("onDestroyRemoveChildren"),
    })
}

impl Context<'_> {
    pub async fn file_set(&mut self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let (mut set, files) = Set::of_files(&args, owner, &files).await?;
        let options = set_options(&args)?;
        // Destroys first, so that a node of the same name can be created in the same call (KPR 0005, 8).
        for id in set.destroys() {
            // Gone with a directory destroyed before.
            if set.is_destroyed(&id) {
                continue;
            }
            let result = async {
                let node = self.id(&id).ok_or_else(SetError::not_found)?;
                Ok::<_, SetError>(files.destroy(&access, node, options.remove_children).await?)
            };
            match result.await {
                Ok(gone) => set.also_destroyed(gone.iter().map(Uuid::to_string)),
                Err(error) => set.destroyed(id, Err(error)),
            }
        }
        for (creation, object) in parents_first(set.creates()) {
            let result = self.create_shared(&files, &access, object, &options).await;
            let result = result.map(|(node, replaced)| {
                set.also_destroyed(replaced.iter().map(Uuid::to_string));
                node
            });
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = async {
                let node = self.id(&id).ok_or_else(SetError::not_found)?;
                self.update_shared(&files, &access, node, patch, &options).await
            };
            let result = result.await.map(|(changed, replaced)| {
                set.also_destroyed(replaced.iter().map(Uuid::to_string));
                changed
            });
            set.updated_with(id, result);
        }
        set.finish("FileNode/set", files.state(owner).await?)
    }

    /// A new node with its grants, and the nodes it replaced.
    async fn create_shared(
        &self,
        files: &Files,
        access: &FileAccess,
        mut object: Object,
        options: &SetOptions,
    ) -> Result<(Value, Vec<Uuid>), SetError> {
        // `null` says nothing about a node that is shared with nobody yet.
        let sharing = Sharing::take(&mut object)?.filter(|sharing| !sharing.is_empty());
        if sharing.is_some() && object.get("@type").and_then(Value::as_str) == Some("File") {
            return Err(SetError::invalid("shareWith is not a property of this node"));
        }
        let written = self.create_node(files, access, &object, options).await?;
        if let Some(sharing) = sharing
            && let Err(error) = self.share_node(files, access, written.node.id, sharing).await
        {
            // Not created means that it is not there.
            files.destroy(access, written.node.id, true).await?;
            return Err(error);
        }
        let view = files.view(access.clone()).await?;
        let shares = self.jmap.file_shares(access.owner).await;
        Ok((node_object(&written.node, &view, &shares, None), written.destroyed))
    }

    /// The properties that changed besides, and the nodes a renamed or moved one replaced.
    async fn update_shared(
        &self,
        files: &Files,
        access: &FileAccess,
        node: Uuid,
        mut patch: Object,
        options: &SetOptions,
    ) -> Result<(Value, Vec<Uuid>), SetError> {
        // Sharing first: `shareWith` and `shareWith/<principal>`.
        if let Some(sharing) = Sharing::take(&mut patch)? {
            self.share_node(files, access, node, sharing).await?;
            if patch.is_empty() {
                return Ok((Value::Null, Vec::new()));
            }
        }
        let Written { node, mut destroyed } = self.update_node(files, access, node, &patch, options).await?;
        // Moved out of sight, it is gone for who moved it, and where it is now is not told.
        if !access.owned && files.view(access.clone()).await?.node(node.id).is_none() {
            destroyed.push(node.id);
            return Ok((Value::Null, destroyed));
        }
        let mut changed = json!({ "name": node.name, "changed": utc(node.changed) });
        if patch.contains_key(TRASH) {
            changed["parentId"] = json!(node.parent.map(|parent| parent.to_string()));
        }
        if node.node_type == NodeType::File {
            changed["blobId"] = json!(node.content.map(|content| BlobId::File(content).to_string()));
            changed["size"] = json!(node.size);
            changed["mediaType"] = json!(node.media_type);
            changed["modified"] = utc(node.modified);
        }
        Ok((changed, destroyed))
    }

    /// `FileNode/copy` (RFC 8620, 5.4): nodes of another store – a directory with what it holds – copied into this
    /// one, a file's copy sharing its content; with `onSuccessDestroyOriginal` they are moved, which needs the right
    /// to delete them, and the destroying is answered as a `FileNode/set` of the store they came from.
    pub async fn file_copy(&mut self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let from = args
            .get("fromAccountId")
            .and_then(Value::as_str)
            .ok_or_else(|| MethodError::invalid("fromAccountId is required"))?;
        let from = Uuid::parse_str(from)
            .map_err(|_| MethodError::new("fromAccountNotFound", "no such account to copy from"))?;
        if from == owner {
            return Err(MethodError::invalid("fromAccountId and accountId differ: FileNode/set moves within a store"));
        }
        let (from, _, from_access) = self.file_store_of(from).await?;
        let from_state = files.state(from).await?;
        let wanted_from = args.get("ifFromInState").and_then(Value::as_str);
        if wanted_from.is_some_and(|expected| expected != from_state.to_string()) {
            return Err(state_mismatch());
        }
        if !args.get("create").is_some_and(Value::is_object) {
            return Err(MethodError::invalid("create is required"));
        }
        // A copy is a set that only creates.
        let mut creates = args.clone();
        creates.retain(|key, _| matches!(key.as_str(), "create" | "ifInState"));
        let plain = files;
        let (mut set, files) = Set::of_files(&creates, owner, &plain).await?;
        // The state of the other store is checked where the first of its nodes is read.
        let expected = wanted_from.map(|_| Expected::new(from, from_state));
        let files = expected.iter().fold(files, |files, expected| files.expecting(expected.clone()));
        let move_them = args.get("onSuccessDestroyOriginal").and_then(Value::as_bool).unwrap_or(false);
        let options = set_options(&args)?;
        let view = files.view(from_access.clone()).await?;
        let mut originals = Vec::new();
        for (creation, object) in parents_first(set.creates()) {
            let result = self.copy_node(&files, &access, &view, &object, move_them, &options).await;
            let result = result.map(|(original, copy, replaced)| {
                set.also_destroyed(replaced.iter().map(Uuid::to_string));
                originals.push(original);
                copy
            });
            set.created(&mut self.created, creation, result);
        }
        if expected.is_some_and(|expected| expected.is_missed()) {
            return Err(state_mismatch());
        }
        let mut responses = set.finish("FileNode/copy", files.state(owner).await?)?;
        if let Some(response) = responses[0].1.as_object_mut() {
            response.retain(|key, _| !matches!(key.as_str(), "updated" | "notUpdated" | "notDestroyed"));
            response.insert("fromAccountId".into(), json!(from.to_string()));
        }
        if move_them {
            // The copies are there whatever becomes of the originals.
            match self.destroy_originals(&plain, &from_access, originals, args.get("destroyFromIfInState")).await {
                Ok(more) => responses.extend(more),
                Err(error) => responses.push(("error".into(), error.value())),
            }
        }
        Ok(responses)
    }

    /// The `FileNode/set` that destroys what was copied, if the store it is in has the state `expected` – and each only if
    /// it still is what was copied.
    async fn destroy_originals(
        &self,
        files: &Files,
        access: &FileAccess,
        mut originals: Vec<Original>,
        expected: Option<&Value>,
    ) -> MethodResult {
        let args = Object::from_iter(expected.map(|state| ("ifInState".to_owned(), state.clone())));
        let (mut set, files) = Set::of_files(&args, access.owner, files).await?;
        // One that lies in another goes with it.
        originals.sort_by_key(|original| Reverse(original.size()));
        for original in &originals {
            if set.is_destroyed(&original.id.to_string()) {
                continue;
            }
            match files.destroy_copied(access, original).await {
                Ok(gone) => set.also_destroyed(gone.iter().map(Uuid::to_string)),
                Err(error) => set.destroyed(original.id.to_string(), Err(error.into())),
            }
        }
        set.finish("FileNode/set", files.state(access.owner).await?)
    }

    /// Copies one node of the store `view` shows; what it was, the copy and the nodes it replaced.
    async fn copy_node(
        &self,
        files: &Files,
        access: &FileAccess,
        view: &View,
        object: &Object,
        move_it: bool,
        options: &SetOptions,
    ) -> Result<(Original, Value, Vec<Uuid>), SetError> {
        let id = object.get("id").and_then(Value::as_str).ok_or_else(|| SetError::invalid("id"))?;
        let node = Uuid::parse_str(id)
            .ok()
            .and_then(|id| view.node(id))
            .ok_or_else(|| SetError::new("notFound", "no such node to copy"))?;
        if move_it && !view.rights(node.id).contains(Rights::DELETE) {
            return Err(SetError::forbidden("moving needs the right to delete"));
        }
        let parent = self.parent(object.get("parentId").unwrap_or(&Value::Null))?;
        let name = match object.get("name") {
            Some(Value::String(name)) => name.clone(),
            None | Some(Value::Null) => node.name.clone(),
            Some(_) => return Err(SetError::invalid("name")),
        };
        let copying =
            Copying { from: &view.access, node: node.id, to: access, parent, name, options: *options, alone: false };
        let copied = files.copy(copying).await?;
        let target = files.view(access.clone()).await?;
        let shares = self.jmap.file_shares(access.owner).await;
        Ok((copied.original, node_object(&copied.node, &target, &shares, None), copied.destroyed))
    }

    /// The parent a create or update names: `null`, an id or `#creationId`.
    fn parent(&self, value: &Value) -> Result<Option<Uuid>, SetError> {
        match value {
            Value::Null => Ok(None),
            Value::String(id) => self.id(id).map(Some).ok_or_else(|| SetError::invalid("no such parent")),
            _ => Err(SetError::invalid("parentId is an id or null")),
        }
    }

    /// The content a file takes from `blobId`, checked against `size` if given.
    async fn content(&self, access: &FileAccess, object: &Object) -> Result<Content, SetError> {
        let blob = object.get("blobId").and_then(Value::as_str).ok_or_else(|| SetError::invalid("blobId"))?;
        let content = self
            .jmap
            .blob_for_file(self.caller, access, &self.created_or(blob))
            .await
            .ok_or_else(|| SetError::of("blobNotFound").with("notFound", json!([blob])))?;
        if let Some(size) = object.get("size").filter(|size| !size.is_null())
            && size.as_u64() != Some(content.stored.size)
        {
            return Err(SetError::invalid("size is not the size of the blob"));
        }
        Ok(content)
    }

    async fn create_node(
        &self,
        files: &Files,
        access: &FileAccess,
        object: &Object,
        options: &SetOptions,
    ) -> Result<Written, SetError> {
        let node_type = match object.get("@type").and_then(Value::as_str) {
            Some("Directory") => NodeType::Directory,
            Some("File") => NodeType::File,
            _ => return Err(SetError::invalid("@type is Directory or File")),
        };
        let other_type: &[&str] = match node_type {
            NodeType::Directory => &FILE_PROPERTIES,
            NodeType::File => &DIRECTORY_PROPERTIES,
        };
        for (key, value) in object {
            let known = COMMON_PROPERTIES.contains(&key.as_str())
                || DIRECTORY_PROPERTIES.contains(&key.as_str())
                || FILE_PROPERTIES.contains(&key.as_str())
                || VAULT_PROPERTIES.contains(&key.as_str());
            if !known || (other_type.contains(&key.as_str()) && !value.is_null()) {
                return Err(SetError::invalid(format!("{key} is not a property of this node")));
            }
            if matches!(key.as_str(), "id" | "changed" | "role" | "myRights" | "kernoid:vault" | "kernoid:vaultKey")
                && !value.is_null()
            {
                return Err(SetError::invalid(format!("{key} is set by the server")));
            }
        }
        let name = object.get("name").and_then(Value::as_str).ok_or_else(|| SetError::invalid("name"))?;
        let parent = self.parent(object.get("parentId").unwrap_or(&Value::Null))?;
        let date = |key: &str| match object.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => parse_date(value).map(Some).ok_or_else(|| SetError::invalid(key.to_owned())),
        };
        let mut new = NewNode::directory(parent, name);
        new.node_type = node_type;
        new.created = date("created")?;
        new.modified = date("modified")?;
        new.accessed = date("accessed")?;
        new.is_subscribed = object.get("isSubscribed").and_then(Value::as_bool).unwrap_or(true);
        new.encrypted_name = base64_property(object, "kernoid:encryptedName")?;
        if let Some(vault) = object.get("kernoid:newVault").filter(|value| !value.is_null()) {
            let vault = vault.as_object().ok_or_else(|| SetError::invalid("kernoid:newVault is an object"))?;
            let space = vault.get("space").and_then(Value::as_str).ok_or_else(|| {
                SetError::invalid("kernoid:newVault needs `space`: OpenPGP vaults are no longer made")
            })?;
            let sealed = base64_property(vault, "sealed")?.ok_or_else(|| SetError::invalid("sealed"))?;
            new.vault = Some(kernoid_files::NewVault { space: space.to_owned(), sealed });
        }
        if node_type == NodeType::File {
            new.content = Some(self.content(access, object).await?);
            new.media_type = object.get("mediaType").and_then(Value::as_str).map(str::to_owned);
            new.executable = object.get("executable").and_then(Value::as_bool).unwrap_or(false);
        }
        Ok(files.create(access, new, options).await?)
    }

    async fn update_node(
        &self,
        files: &Files,
        access: &FileAccess,
        id: Uuid,
        patch: &Object,
        options: &SetOptions,
    ) -> Result<Written, SetError> {
        if let Some(value) = patch.get(TRASH) {
            if patch.len() > 1 || value != &Value::Bool(true) {
                return Err(SetError::invalid(format!("{TRASH} is true, and alone")));
            }
            return Ok(Written { node: files.trash(access, id).await?, destroyed: Vec::new() });
        }
        let mut update = NodeUpdate::default();
        let date = |value: &Value| match value {
            // null sets it to now (draft, 3.1.1).
            Value::Null => Ok(Timestamp::now()),
            value => parse_date(value).ok_or_else(|| SetError::invalid("a date is UTCDate")),
        };
        // The blob of one of the file's own versions restores it (KPR 0005, 6).
        if let Some(BlobId::File(version)) = patch.get("blobId").and_then(Value::as_str).and_then(BlobId::parse)
            && let Ok(versions) = files.versions(access, id).await
            && versions.iter().any(|content| content.id == version && !content.current)
        {
            let node = files.restore(access, id, version).await?;
            if patch.len() == 1 || patch.keys().all(|key| matches!(key.as_str(), "blobId" | "size")) {
                return Ok(Written { node, destroyed: Vec::new() });
            }
        }
        for (key, value) in patch {
            match key.as_str() {
                "parentId" => update.parent = Some(self.parent(value)?),
                "name" => {
                    update.name = Some(value.as_str().ok_or_else(|| SetError::invalid("name"))?.to_owned());
                }
                "blobId" => {
                    let restored = files.get(access.owner, &[id]).await.ok().and_then(|mut nodes| nodes.pop());
                    let current =
                        restored.and_then(|node| node.content).map(|content| BlobId::File(content).to_string());
                    if current.as_deref() != value.as_str() {
                        update.content = Some(self.content(access, patch).await?);
                    }
                }
                // Checked with the blob.
                "size" => {}
                "mediaType" => update.media_type = Some(value.as_str().unwrap_or("application/octet-stream").into()),
                "executable" => update.executable = Some(value.as_bool().unwrap_or(false)),
                "modified" => update.modified = Some(date(value)?),
                "accessed" => update.accessed = Some(date(value)?),
                "isSubscribed" => update.is_subscribed = Some(value.as_bool().unwrap_or(true)),
                "kernoid:encryptedName" => update.encrypted_name = base64_property(patch, "kernoid:encryptedName")?,
                other => return Err(SetError::invalid(format!("{other} cannot be changed"))),
            }
        }
        Ok(files.update(access, id, update, options).await?)
    }
}

/// A base64 property of an object: `None` if missing or null.
fn base64_property(object: &Object, key: &str) -> Result<Option<Vec<u8>>, SetError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .and_then(|text| kernoid_codec::base64::STANDARD.decode(text).ok())
            .map(Some)
            .ok_or_else(|| SetError::invalid(format!("{key} is base64"))),
    }
}
