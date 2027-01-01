// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP Blob Management (RFC 9404; KPR 0005, 5): `Blob/upload` makes a blob of pieces – other blobs or ranges of
//! them, and inline data – so that a client can upload a large file in pieces, send again only a piece that broke
//! off, and join them; `Blob/get` reads a blob's size, digest and (small) data; `Blob/lookup` tells which emails,
//! mailboxes, threads, files, events, tasks and contacts use a blob. `Blob/copy` is the core's (RFC 8620, 6.3).

use bytes::Bytes;
use futures_util::{Stream, StreamExt, stream};
use kernoid_codec::base64::STANDARD;
use kernoid_files::FilesError;
use kernoid_store::scan::Refused;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    MAX_SIZE_REQUEST,
    blob::{BlobError, BlobId},
    method::{
        Found, Object, Set, SetError, account_id, account_not_found, bad, or_null, properties_or, respond, strings,
    },
    request::{Context, MethodError, MethodResult},
};

pub const BLOB: &str = "urn:ietf:params:jmap:blob";
/// Pieces one `Blob/upload` may join.
pub const MAX_DATA_SOURCES: usize = 1024;
/// What `Blob/lookup` knows.
pub const TYPE_NAMES: [&str; 7] = ["Email", "Mailbox", "Thread", "FileNode", "CalendarEvent", "Task", "ContactCard"];

/// The capability (RFC 9404, 3) for an account of `max_size` bytes per blob.
pub fn capability(max_size: u64) -> Value {
    json!({
        "maxSizeBlobSet": max_size,
        "maxDataSources": MAX_DATA_SOURCES,
        "supportedTypeNames": TYPE_NAMES,
        "supportedDigestAlgorithms": ["sha-256"],
    })
}

type Piece = std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, kernoid_store::BlobError>> + Send>>;

impl From<BlobError> for SetError {
    fn from(error: BlobError) -> Self {
        match error {
            BlobError::NotFound | BlobError::Forbidden => Self::of("blobNotFound"),
            BlobError::TooLarge(description) => Self::new("tooLarge", description),
            BlobError::Refused(refused @ Refused::Infected(_))
            | BlobError::Files(FilesError::Refused(refused @ Refused::Infected(_))) => {
                Self::forbidden(refused.to_string())
            }
            BlobError::Files(error @ FilesError::Policy { .. }) => error.into(),
            BlobError::Refused(refused) => Self::new("serverFail", refused.to_string()),
            _ => Self::of("serverFail"),
        }
    }
}

impl Context<'_> {
    /// The pieces of one blob to make, checked before anything is written: each blob the caller may read.
    async fn pieces(&self, account: &str, data: &[Value]) -> Result<Vec<Piece>, SetError> {
        if data.is_empty() || data.len() > MAX_DATA_SOURCES {
            return Err(SetError::new("tooManyDataSources", "1 to 1024 data sources"));
        }
        let mut pieces: Vec<Piece> = Vec::new();
        for source in data {
            let source = source.as_object().ok_or_else(|| SetError::invalid("a data source is an object"))?;
            if source
                .keys()
                .any(|key| !matches!(key.as_str(), "data:asText" | "data:asBase64" | "blobId" | "offset" | "length"))
            {
                return Err(bad("data", "has a source with a property that is not known"));
            }
            let inline = match (source.get("data:asText"), source.get("data:asBase64")) {
                (Some(Value::String(text)), None) => Some(Bytes::from(text.clone().into_bytes())),
                (None, Some(Value::String(encoded))) => Some(Bytes::from(
                    STANDARD.decode(encoded).map_err(|_| SetError::invalid("data:asBase64 is not base64"))?,
                )),
                (None, None) => None,
                _ => return Err(SetError::invalid("a data source has one kind of data")),
            };
            if let Some(bytes) = inline {
                pieces.push(Box::pin(stream::once(async move { Ok(bytes) })));
                continue;
            }
            let blob = source.get("blobId").and_then(Value::as_str).ok_or_else(|| SetError::invalid("blobId"))?;
            let number = |key: &str| match source.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => value.as_u64().map(Some).ok_or_else(|| SetError::invalid(format!("{key} is a number"))),
            };
            let (offset, length) = (number("offset")?.unwrap_or(0), number("length")?);
            let outside = || SetError::invalid("the range is outside the blob");
            let end = length.map(|length| offset.checked_add(length).ok_or_else(outside)).transpose()?;
            let range = match end {
                _ if length == Some(0) => continue,
                Some(end) => Some((offset, Some(end - 1))),
                None if offset > 0 => Some((offset, None)),
                None => None,
            };
            let blob = self.created_or(blob);
            let download = self.jmap.download(self.caller, account, &blob, range).await?;
            if offset > download.size || end.is_some_and(|end| end > download.size) {
                return Err(outside());
            }
            // What is part of something else is in memory as a whole, until the pieces are joined; the rest is streamed.
            if matches!(BlobId::parse(&blob), Some(BlobId::Email(_) | BlobId::Part(..) | BlobId::Inline(..))) {
                self.budget.hold(usize::try_from(download.size).unwrap_or(usize::MAX))?;
            }
            pieces.push(download.content);
        }
        Ok(pieces)
    }

    /// `Blob/upload` (RFC 9404, 4.1).
    pub async fn blob_upload(&mut self, args: Object) -> MethodResult {
        let account = account_id(&args)?;
        // An upload is a set that only creates.
        let mut uploads = args.clone();
        uploads.retain(|key, _| key == "create");
        let mut set = Set::stateless(&uploads, account)?;
        for (creation, object) in set.creates() {
            let before = self.budget.held();
            let result = self.join(&account.to_string(), &object).await;
            self.budget.back_to(before);
            set.created(&mut self.created, creation, result);
        }
        let mut responses = set.finish_stateless("Blob/upload")?;
        if let Some(response) = responses[0].1.as_object_mut() {
            response.retain(|key, _| matches!(key.as_str(), "accountId" | "created" | "notCreated"));
        }
        Ok(responses)
    }

    async fn join(&self, account: &str, object: &Object) -> Result<Value, SetError> {
        SetError::only(object, &["data", "type"])?;
        let data = object.get("data").and_then(Value::as_array).ok_or_else(|| SetError::invalid("data"))?;
        let kind = object.get("type").and_then(Value::as_str).unwrap_or("application/octet-stream");
        let joined = stream::iter(self.pieces(account, data).await?).flatten();
        let answer = self.jmap.upload(self.caller, account, kind, joined).await?;
        Ok(json!({ "id": answer["blobId"], "type": answer["type"], "size": answer["size"] }))
    }

    /// `Blob/copy` (RFC 8620, 6.3): what the caller may read in one account, as uploads to another they may write in. The
    /// contents go through the server, one part in memory at a time: each part is sealed for the place it is at
    /// (KPR 0002, 7).
    pub async fn blob_copy(&mut self, args: Object) -> MethodResult {
        let account = account_id(&args)?;
        let from = args
            .get("fromAccountId")
            .and_then(Value::as_str)
            .ok_or_else(|| MethodError::invalid("fromAccountId is required"))?;
        let blobs = strings(&args, "blobIds")?;
        let from_not_found = || MethodError::new("fromAccountNotFound", "no such account to copy from");
        let from = Uuid::parse_str(from).map_err(|_| from_not_found())?;
        let unread = |error: BlobError| {
            tracing::warn!(%error, "copying blobs");
            MethodError::new("serverFail", "the account could not be read")
        };
        match self.jmap.takes_uploads(self.caller, account).await {
            Ok(true) => {}
            Ok(false) => return Err(MethodError::new("accountReadOnly", "nothing may be written in this account")),
            Err(BlobError::Forbidden) => return Err(account_not_found()),
            Err(error) => return Err(unread(error)),
        }
        match self.jmap.takes_uploads(self.caller, from).await {
            Ok(_) => {}
            Err(BlobError::Forbidden) => return Err(from_not_found()),
            Err(error) => return Err(unread(error)),
        }
        // Uploads count against no quota until they are used. A copy costs the client nothing, though, so one that could
        // not be used there is not made.
        let mut room = self.jmap.room(account).await.map_err(unread)?;
        let (mut copied, mut not_copied) = (Map::new(), Map::new());
        for blob in blobs {
            if copied.contains_key(&blob) || not_copied.contains_key(&blob) {
                continue;
            }
            match self.copy_blob(from, account, &self.created_or(&blob), &mut room).await {
                Ok(copy) => copied.insert(blob, copy),
                Err(error) => not_copied.insert(blob, error.into()),
            };
        }
        let response = json!({
            "fromAccountId": from.to_string(),
            "accountId": account.to_string(),
            "copied": or_null(copied),
            "notCopied": or_null(not_copied),
        });
        respond("Blob/copy", response)
    }

    async fn copy_blob(&self, from: Uuid, to: Uuid, blob: &str, room: &mut u64) -> Result<Value, SetError> {
        let original = match self.jmap.download(self.caller, &from.to_string(), blob, None).await {
            Ok(original) => original,
            // One that is there but not the caller's to read is answered as one that is not.
            Err(BlobError::NotFound | BlobError::Forbidden) => return Err(SetError::of("notFound")),
            Err(error) => return Err(error.into()),
        };
        if original.size > *room {
            return Err(SetError::of("overQuota"));
        }
        let kind = original.kind.as_deref().unwrap_or("application/octet-stream").to_owned();
        let mut copy = self.jmap.upload(self.caller, &to.to_string(), &kind, original.content).await?;
        *room -= original.size;
        Ok(copy["blobId"].take())
    }

    /// `Blob/get` (RFC 9404, 4.2): `size`, and of the range `offset` and `length` select `digest:sha-256` and the
    /// data – as text where it is UTF-8, else base64 – for at most the request limit of bytes (`isTruncated` beyond).
    pub async fn blob_get(&self, args: Object) -> MethodResult {
        let account = account_id(&args)?;
        // The digests and the forms of the data are asked for by name; what is told is composed here.
        let properties = properties_or(&args, "properties", &["data", "size"])?;
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
        let length = args.get("length").and_then(Value::as_u64);
        let wants = |name: &str| properties.iter().any(|property| property == name);
        let data_wanted = wants("data") || wants("data:asText") || wants("data:asBase64");
        let digest_wanted = wants("digest:sha-256");
        let mut found = Found::default();
        for id in self.get(&args)?.required()? {
            let Ok(download) = self.jmap.download(self.caller, &account.to_string(), &id, None).await else {
                found.not_found.push(id);
                continue;
            };
            let size = download.size;
            let mut object = json!({ "id": id });
            if wants("size") {
                object["size"] = json!(size);
            }
            if data_wanted || digest_wanted {
                let start = offset.min(size);
                let end = length.map_or(size, |length| start.saturating_add(length).min(size));
                let limit = start + (end - start).min(MAX_SIZE_REQUEST as u64);
                if data_wanted {
                    // Read, and as text or in base64 in the answer.
                    let bytes = usize::try_from(limit - start).unwrap_or(usize::MAX);
                    let base64 = !wants("data:asText") || wants("data:asBase64");
                    self.budget.hold(bytes.saturating_mul(if base64 { 3 } else { 2 }))?;
                }
                let mut hasher = Sha256::new();
                let mut data = Vec::new();
                let mut at = 0u64;
                let mut content = download.content;
                while let Some(chunk) = content.next().await {
                    let chunk = chunk.map_err(|_| MethodError::new("serverFail", "the blob could not be read"))?;
                    let (from, to) = (at, at + chunk.len() as u64);
                    let slice = |until: u64| {
                        let (keep_from, keep_to) = (start.max(from), until.min(to));
                        (keep_from < keep_to).then(|| &chunk[(keep_from - from) as usize..(keep_to - from) as usize])
                    };
                    if let Some(range) = slice(end) {
                        hasher.update(range);
                    }
                    if data_wanted && let Some(range) = slice(limit) {
                        data.extend_from_slice(range);
                    }
                    at = to;
                    if at >= if digest_wanted { end } else { limit } {
                        break;
                    }
                }
                if digest_wanted {
                    object["digest:sha-256"] = json!(STANDARD.encode(hasher.finalize()));
                }
                if data_wanted {
                    let text = std::str::from_utf8(&data).ok();
                    if wants("data:asText") || (wants("data") && text.is_some()) {
                        match &text {
                            Some(text) => object["data:asText"] = json!(text),
                            None => {
                                object["data:asText"] = Value::Null;
                                object["isEncodingProblem"] = json!(true);
                            }
                        }
                    }
                    if wants("data:asBase64") || (wants("data") && text.is_none()) {
                        object["data:asBase64"] = json!(STANDARD.encode(&data));
                    }
                    if limit < end {
                        object["isTruncated"] = json!(true);
                    }
                }
            }
            found.list.push(object);
        }
        found.stateless("Blob/get", account)
    }

    /// `Blob/lookup` (RFC 9404, 4.3): the emails, mailboxes and threads an email's or a part's blob belongs to, the
    /// files whose content – current or a version – a file blob is, the events, tasks and contacts something is attached
    /// to. Uploads belong to nothing.
    pub async fn blob_lookup(&self, args: Object) -> MethodResult {
        let owner = account_id(&args)?;
        let type_names = strings(&args, "typeNames")?;
        if let Some(unknown) = type_names.iter().find(|name| !TYPE_NAMES.contains(&name.as_str())) {
            return Err(MethodError::new("unknownDataType", format!("{unknown} is not known")));
        }
        let mut found = Found::default();
        for id in self.get(&args)?.required()? {
            if self.jmap.download(self.caller, &owner.to_string(), &id, Some((0, Some(0)))).await.is_err() {
                found.not_found.push(id);
                continue;
            }
            let mut matched: Map<String, Value> = type_names.iter().map(|name| (name.clone(), json!([]))).collect();
            match BlobId::parse(&id) {
                Some(BlobId::Email(email) | BlobId::Part(email, _)) => {
                    if let Some(info) =
                        self.jmap.mail().emails(owner, &[email]).await.ok().and_then(|found| found.into_iter().next())
                    {
                        let mailboxes: Vec<String> =
                            info.mailboxes.iter().map(|(mailbox, _)| mailbox.to_string()).collect();
                        for (name, value) in matched.iter_mut() {
                            *value = match name.as_str() {
                                "Email" => json!([email.to_string()]),
                                "Thread" => json!([info.thread_id.to_string()]),
                                "Mailbox" => json!(mailboxes),
                                _ => json!([]),
                            };
                        }
                    }
                }
                Some(BlobId::File(content)) => {
                    if let (Some(files), Some(value)) = (self.jmap.files(), matched.get_mut("FileNode"))
                        && let Ok(Some(access)) = self.jmap.file_access(self.caller, owner).await
                        && let Ok(readable) = files.readable(&access, content).await
                    {
                        *value = json!([readable.info.node.to_string()]);
                    }
                }
                Some(BlobId::Attachment(attached)) => {
                    let of = self.jmap.attached_to(self.caller);
                    let groupware = self.groupware()?;
                    for (id, kind) in groupware.attached_to(self.caller.account, owner, attached, of).await? {
                        if let Some(Value::Array(ids)) = matched.get_mut(kind) {
                            ids.push(json!(id.to_string()));
                        }
                    }
                }
                _ => {}
            }
            found.list.push(json!({ "id": id, "matchedIds": matched }));
        }
        found.stateless("Blob/lookup", owner)
    }
}
