// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP for files (draft-ietf-jmap-filenode-19; KPR 0005, 8): `FileNode/*` on the caller's own file store, on stores
//! shared with it and on the tenant's drives – with the rights of the draft's section 5 and sharing through `shareWith`
//! (11) –, kernoid's `FileVersion/get` for earlier contents (6), `FileLink/*` for links (11.3) and `VaultKey/*` for
//! vaults (KPR 0006, 6). Here: what a node looks like, and the content of files.

mod get;
mod links;
mod query;
mod set;
mod sharing;
mod vault;

use std::collections::HashSet;

use bytes::Bytes;
use futures_util::Stream;
use jiff::Timestamp;
use kernoid_files::{Content, FileAccess, Files, FilesError, MAX_DEPTH, MAX_NAME, NodeInfo, NodeType, Rights, View};
use serde_json::{Map, Value, json};
use uuid::Uuid;

pub(crate) use self::{query::SORT_PROPERTIES, sharing::rights_object};
use crate::{
    BlobId, Caller, Jmap,
    method::{Object, SetError, account_id, account_not_found, state_mismatch},
    request::{Context, MethodError},
    sharing::Shares,
};

/// What the account capability `urn:ietf:params:jmap:filenode` says for one store.
pub(crate) fn capability(access: &FileAccess) -> Value {
    json!({
        "maxFileNodeDepth": MAX_DEPTH,
        "maxSizeFileNodeName": MAX_NAME,
        "forbiddenNameChars": kernoid_files::FORBIDDEN_CHARS,
        "supportedNodeTypes": ["Directory", "File"],
        "fileNodeQuerySortOptions": SORT_PROPERTIES,
        "mayCreateTopLevelFileNode": access.may_create_top_level(),
        "webTrashUrl": null,
        "caseInsensitiveNames": false,
        "webUrlTemplate": null,
        "webWriteUrlTemplate": null,
        // `FileNode/set` knows `kernoid:trash` (KPR 0005, 4).
        "kernoid:trash": true,
    })
}

/// What `FileNode/get` shows of a node the user can discover but not read (draft, section 5) – with its role: whoever still
/// sees what they deleted must be able to tell the trash it lies in from any other directory.
const VISIBLE_UNREADABLE: [&str; 8] =
    ["@type", "id", "name", "parentId", "role", "myRights", "isSubscribed", "shareWith"];

impl From<FilesError> for SetError {
    fn from(error: FilesError) -> Self {
        let kind = match &error {
            FilesError::Store(_) | FilesError::Blob(_) => return Self::internal(&error),
            FilesError::AlreadyExists(existing) => {
                return Self::new("alreadyExists", error.to_string()).with("existingId", json!(existing.to_string()));
            }
            FilesError::NotFound("the node") => "notFound",
            FilesError::NotFound(_) | FilesError::Invalid(_) => "invalidProperties",
            FilesError::HasChildren => "nodeHasChildren",
            FilesError::OverQuota => "overQuota",
            FilesError::TooLarge { .. } => "tooLarge",
            _ => "forbidden",
        };
        Self::new(kind, error.to_string())
    }
}

impl From<FilesError> for MethodError {
    fn from(error: FilesError) -> Self {
        match error {
            FilesError::CannotCalculateChanges => Self::new("cannotCalculateChanges", error.to_string()),
            FilesError::Missed(_) => state_mismatch(),
            FilesError::NotFound(_) | FilesError::Invalid(_) => Self::invalid(error.to_string()),
            other => Self::server_fail(other),
        }
    }
}

fn utc(date: Timestamp) -> Value {
    json!(date.to_string())
}

fn parse_date(value: &Value) -> Option<Timestamp> {
    (value.as_str()?).parse::<jiff::Timestamp>().ok()
}

fn type_name(node_type: NodeType) -> &'static str {
    match node_type {
        NodeType::Directory => "Directory",
        NodeType::File => "File",
    }
}

/// A node as `FileNode/get` shows it to the user of `view`, with `properties` (all if `None`); `@type` and `id`
/// always.
fn node_object(node: &NodeInfo, view: &View, shares: &Shares, properties: Option<&HashSet<String>>) -> Value {
    let readable = view.readable(node.id);
    let rights = view.rights(node.id);
    let wanted = |property: &str| properties.is_none_or(|properties| properties.contains(property));
    let mut out = Map::new();
    out.insert("@type".into(), json!(type_name(node.node_type)));
    out.insert("id".into(), json!(node.id.to_string()));
    let mut put = |property: &str, value: Value| {
        if wanted(property) {
            let shown = readable || VISIBLE_UNREADABLE.contains(&property);
            out.insert(property.into(), if shown { value } else { Value::Null });
        }
    };
    put("parentId", json!(node.parent.map(|parent| parent.to_string())));
    put("name", json!(node.name));
    put("created", utc(node.created));
    put("modified", utc(node.modified));
    put("accessed", utc(node.accessed));
    put("changed", utc(node.changed));
    if node.vault.is_some() {
        let b64 = |bytes: &Option<Vec<u8>>| {
            bytes.as_deref().map_or(Value::Null, |b| json!(kernoid_codec::base64::STANDARD.encode(b)))
        };
        put("kernoid:vault", json!(node.vault.map(|vault| vault.to_string())));
        put("kernoid:vaultKey", b64(&node.vault_key));
        put("kernoid:encryptedName", b64(&node.encrypted_name));
        put("kernoid:space", json!(node.space));
    }
    match node.node_type {
        NodeType::Directory => {
            put("role", json!(node.role.map(|role| role.as_str())));
            put("isSubscribed", json!(node.is_subscribed));
            put("myRights", rights_object(rights));
            put("shareWith", shares.of(node.id, rights.contains(Rights::SHARE)));
        }
        NodeType::File => {
            put("blobId", json!(node.content.map(|content| BlobId::File(content).to_string())));
            put("size", json!(node.size));
            put("mediaType", json!(node.media_type));
            put("executable", json!(node.executable));
        }
    }
    Value::Object(out)
}

/// Content to send: its size, type, digest and the bytes as they are read.
pub struct FileDownload {
    pub size: u64,
    pub start: u64,
    pub end: u64,
    pub media_type: String,
    pub sha256: Vec<u8>,
    pub content: std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, kernoid_store::BlobError>> + Send>>,
}

impl std::fmt::Debug for FileDownload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDownload").field("size", &self.size).field("media_type", &self.media_type).finish()
    }
}

impl Jmap {
    pub fn files(&self) -> Option<&Files> {
        self.files.as_ref()
    }

    /// What the caller may do in `owner`'s file store: its own (with the service `files`), or what it was granted.
    pub async fn file_access(&self, caller: &Caller, owner: Uuid) -> Result<Option<FileAccess>, FilesError> {
        let Some(files) = &self.files else { return Ok(None) };
        if owner == caller.account && !caller.files || owner != caller.account && !caller.shared_files {
            return Ok(None);
        }
        let access = files.access(caller.account, owner).await?;
        Ok(access.any().then_some(access))
    }

    /// Content for a file of `access.owner`'s store from a blob the caller may read there – an upload (whose parts
    /// the file takes over), a file's content (whose parts it shares), an email, one of its parts or what is
    /// attached to an event, task or contact (copied).
    pub(crate) async fn blob_for_file(&self, caller: &Caller, access: &FileAccess, blob: &str) -> Option<Content> {
        let files = self.files.as_ref()?;
        match BlobId::parse(blob)? {
            BlobId::File(content) => Some(files.readable(access, content).await.ok()?.content),
            BlobId::Upload(id) => {
                let upload = self.mail.upload_info(access.owner, caller.account, id).await.ok()?;
                match upload.parts {
                    Some((prefix, stored)) => Some(Content { tenant: upload.tenant, prefix, stored }),
                    None => {
                        let (content, _) = self.mail.upload(access.owner, caller.account, id).await.ok()?;
                        files.store_bytes(access.owner, content).await.ok()
                    }
                }
            }
            BlobId::Email(_) | BlobId::Part(..) if caller.mail && access.owned => {
                let bytes = self.blob_bytes(&kernoid_mail::Access::own(caller.account), blob).await.ok()?;
                files.store_bytes(access.owner, bytes).await.ok()
            }
            BlobId::Email(_) | BlobId::Part(..) => None,
            BlobId::Attachment(_) | BlobId::Inline(..) => {
                let found = self.download(caller, &access.owner.to_string(), blob, None).await.ok()?;
                files.store(access.owner, found.content).await.ok()
            }
        }
    }

    /// A file's content – current or a version – for the caller, or the part `range` asks for (from a start to an
    /// inclusive end, or to the end).
    pub async fn file_content(
        &self,
        caller: &Caller,
        owner: Uuid,
        content: Uuid,
        range: Option<(u64, Option<u64>)>,
    ) -> Result<FileDownload, FilesError> {
        let files = self.files.as_ref().ok_or(FilesError::NotFound("the content"))?;
        let access = self.file_access(caller, owner).await?.ok_or(FilesError::NotFound("the content"))?;
        let readable = files.readable(&access, content).await?;
        let size = readable.info.size;
        let (start, end) = crate::blob::bounds(size, range);
        Ok(FileDownload {
            size,
            start,
            end,
            media_type: readable.info.media_type.clone(),
            sha256: readable.info.sha256.clone(),
            content: Box::pin(files.read(&readable.content, start, end)),
        })
    }

    /// Replaces a file's content as it arrives (the draft's direct write, section 4): the answer's `blobId`, `size`,
    /// `mediaType` and SHA-256.
    pub async fn write_file<S, E>(
        &self,
        caller: &Caller,
        account: &str,
        node: &str,
        media_type: Option<&str>,
        content: S,
    ) -> Result<Value, FilesError>
    where
        S: Stream<Item = Result<Bytes, E>>,
        E: std::fmt::Display,
    {
        let files = self.files.as_ref().ok_or(FilesError::NotFound("the node"))?;
        let owner = Uuid::parse_str(account).map_err(|_| FilesError::NotFound("the node"))?;
        let access = self.file_access(caller, owner).await?.ok_or(FilesError::NotFound("the node"))?;
        let node = Uuid::parse_str(node).map_err(|_| FilesError::NotFound("the node"))?;
        if !files.rights(&access, node).await?.contains(Rights::WRITE) {
            return Err(FilesError::Forbidden("not allowed".into()));
        }
        // Only the type and subtype: parameters such as charset are not kept.
        let media_type = media_type.map(|kind| kind.split(';').next().unwrap_or_default().trim());
        let media_type = media_type.map(kernoid_files::check_media_type).transpose()?;
        let stored = files.store(owner, content).await?;
        let sha256 = stored.stored.sha256;
        let node = files.write(&access, node, stored, media_type.as_deref()).await?;
        Ok(json!({
            "blobId": node.content.map(|content| BlobId::File(content).to_string()),
            "size": node.size,
            "mediaType": node.media_type,
            "digest:sha-256": kernoid_codec::base64::STANDARD.encode(sha256),
        }))
    }
}

impl Context<'_> {
    /// The file store `accountId` names and what the caller may do in it.
    async fn file_store(&self, args: &Object) -> Result<(Uuid, Files, FileAccess), MethodError> {
        self.file_store_of(account_id(args)?).await
    }

    async fn file_store_of(&self, owner: Uuid) -> Result<(Uuid, Files, FileAccess), MethodError> {
        let files = self.jmap.files.clone().ok_or_else(|| MethodError::new("unknownMethod", "no files here"))?;
        if owner == self.caller.account && !self.caller.files {
            return Err(MethodError::new("accountNotSupportedByMethod", "this account has no files"));
        }
        let access = self.jmap.file_access(self.caller, owner).await?.ok_or_else(account_not_found)?;
        Ok((owner, files, access))
    }
}
