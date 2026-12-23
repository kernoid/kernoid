// SPDX-License-Identifier: AGPL-3.0-or-later
//! What is attached to events and tasks, and the pictures of contacts, as blobs (KPR 0004, 20): a `Link` with
//! `rel` `enclosure` and a `Media` object name a `blobId` where the stored text has a URI – that of a content of its own,
//! or the content itself (`data:`). [`show`] puts blob ids in, [`Context::attach`] puts them back.

use std::collections::{BTreeMap, HashMap};

use kernoid_groupware::{
    Groupware, GroupwareError, Level, Viewer,
    attachments::{AttachedTo, Attachment, MAX_ATTACHMENTS, reference, referenced},
};
use kernoid_pim::jmap::pointer_parts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Caller, Jmap,
    blob::{BlobError, BlobId, Download, bounds},
    js,
    method::{Object, SetError},
    request::Context,
};

/// The largest picture a contact has.
pub(crate) const MAX_PICTURE: u64 = 5 * 1024 * 1024;

/// Where an object names blobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Within {
    /// `links` of an Event or Task, and of its overrides.
    Links,
    /// `media` of a Card.
    Media,
}

impl Within {
    fn property(self) -> &'static str {
        if self == Self::Links { "links" } else { "media" }
    }

    /// The property that holds a URI instead of a blob.
    fn uri(self) -> &'static str {
        if self == Self::Links { "href" } else { "uri" }
    }

    fn kind(self) -> &'static str {
        if self == Self::Links { "contentType" } else { "mediaType" }
    }
}

/// What a stored object holds in the place of a blob id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    uri: String,
    kind: Option<String>,
    size: Option<u64>,
}

/// The blobs a stored object names, by id.
pub(crate) type Known = HashMap<String, Held>;

/// Calls `change` with every entry of `links` or `media` – of the object, its overrides and, of a group, its objects.
fn each(object: &mut Object, within: Within, change: &mut impl FnMut(&mut Object)) {
    for (key, value) in object.iter_mut() {
        match value {
            Value::Object(entries) if key == within.property() => {
                entries.values_mut().filter_map(Value::as_object_mut).for_each(&mut *change);
            }
            // In overrides, keys are pointers.
            Value::Object(entry) if pointer_parts(key).len() == 2 && pointer_parts(key)[0] == within.property() => {
                change(entry);
            }
            Value::Object(overrides) if key == "recurrenceOverrides" => {
                for patch in overrides.values_mut().filter_map(Value::as_object_mut) {
                    each(patch, within, change);
                }
            }
            Value::Array(objects) if key == "entries" => {
                for object in objects.iter_mut().filter_map(Value::as_object_mut) {
                    each(object, within, change);
                }
            }
            _ => {}
        }
    }
}

/// The media type and the base64 of a `data:` URI; `None` for one written otherwise, which stays a URI.
fn data_uri(uri: &str) -> Option<(&str, &str)> {
    let (kind, data) = uri.strip_prefix("data:")?.split_once(";base64,")?;
    Some((kind, data))
}

/// The id of a content that is in the text of object `of`. It names the content, too: another in its place is another
/// blob.
fn inline_id(of: Uuid, uri: &str) -> BlobId {
    let digest = Sha256::digest(uri.as_bytes());
    BlobId::Inline(of, digest[..16].try_into().expect("a digest is longer"))
}

fn str_of<'a>(entry: &'a Object, key: &str) -> Option<&'a str> {
    entry.get(key).and_then(Value::as_str)
}

/// Puts blob ids in the place of the contents an object holds, and tells what they stood for. `of` is the object's id;
/// without one – it is not stored – a content in its text stays there.
pub(crate) fn show(object: &mut Object, within: Within, of: Option<Uuid>) -> Known {
    let mut known = Known::new();
    each(object, within, &mut |entry| {
        let Some(uri) = str_of(entry, within.uri()) else { return };
        let uri = uri.to_owned();
        let (blob, kind, size) = match (referenced(&uri), data_uri(&uri), of) {
            (Some(id), ..) => (BlobId::Attachment(id), None, None),
            (None, Some((kind, data)), Some(of)) => {
                let padding = data.bytes().rev().take_while(|byte| *byte == b'=').count();
                let size = (data.len() / 4 * 3).saturating_sub(padding) as u64;
                (inline_id(of, &uri), Some(kind.to_owned()).filter(|kind| !kind.is_empty()), Some(size))
            }
            _ => return,
        };
        let blob = blob.to_string();
        entry.remove(within.uri());
        entry.insert("blobId".into(), json!(blob));
        // RFC 9610, 3: a blob always with its type.
        let kind = kind.unwrap_or_else(|| "application/octet-stream".into());
        let kind = entry.entry(within.kind()).or_insert(json!(kind)).as_str().map(str::to_owned);
        if within == Within::Links
            && let Some(size) = size
        {
            entry.insert("size".into(), json!(size));
        }
        let size = entry.get("size").and_then(Value::as_u64);
        known.insert(blob, Held { uri, kind, size });
    });
    known
}

/// Writes entries an override changes in part – `links/a/blobId` – as a whole, so that each has all it says in one place.
fn whole_entries(object: &mut Object, within: Within) {
    let base = object.get(within.property()).cloned().unwrap_or_default();
    let Some(overrides) = object.get_mut("recurrenceOverrides").and_then(Value::as_object_mut) else { return };
    for patch in overrides.values_mut().filter_map(Value::as_object_mut) {
        let in_part = |key: &String| {
            let parts = pointer_parts(key);
            parts.len() > 2 && parts[0] == within.property()
        };
        let pointers: Vec<String> = patch.keys().filter(|key| in_part(key)).cloned().collect();
        for pointer in pointers {
            let parts = pointer_parts(&pointer);
            let Some(value) = patch.remove(&pointer) else { continue };
            let whole = format!("{}/{}", within.property(), kernoid_pim::jmap::escape_part(&parts[1]));
            let entry = patch.entry(whole).or_insert_with(|| base.get(&parts[1]).cloned().unwrap_or(json!({})));
            if let Some(entry) = entry.as_object_mut() {
                let rest: Vec<String> = parts[2..].iter().map(|part| kernoid_pim::jmap::escape_part(part)).collect();
                // What cannot be applied is refused where the override is applied.
                if js::patch(entry, &Object::from_iter([(rest.join("/"), value.clone())])).is_err() {
                    patch.insert(pointer, value);
                }
            }
        }
    }
}

/// The type of a picture by its first bytes, whatever is said of it: those that people's programs show.
fn picture_type(content: &[u8]) -> Option<&'static str> {
    match content {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        [_, _, _, _, b'f', b't', b'y', b'p', b'a', b'v', b'i', b'f' | b's', ..] => Some("image/avif"),
        [_, _, _, _, b'f', b't', b'y', b'p', b'h', b'e', b'i', b'c' | b'x', ..]
        | [_, _, _, _, b'f', b't', b'y', b'p', b'm', b'i', b'f', b'1', ..] => Some("image/heic"),
        _ => None,
    }
}

/// A media type as it is kept: `type/subtype`, without parameters.
fn media_type(kind: &str) -> Option<String> {
    let kind = kind.split(';').next()?.trim().to_ascii_lowercase();
    let token =
        |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    let (main, sub) = kind.split_once('/')?;
    (kind.len() <= 127 && token(main) && token(sub)).then_some(kind)
}

fn blob_not_found(blob: &str) -> SetError {
    SetError::new("blobNotFound", format!("no blob {blob}")).with("notFound", json!([blob]))
}

impl Context<'_> {
    /// Puts back what an object has in the place of blob ids, before it is stored by `viewer`: what it had already
    /// (`known`), else a content of its own – that of the blob, stored for this object.
    pub(crate) async fn attach(
        &self,
        groupware: &Groupware,
        viewer: Viewer,
        within: Within,
        object: &mut Object,
        known: &Known,
    ) -> Result<(), SetError> {
        let refuse = |why: String| {
            SetError::invalid(format!("{}: {why}", within.property())).with("properties", json!([within.property()]))
        };
        whole_entries(object, within);
        // Each blob once: whether it is a picture somewhere, and the type it is said to have.
        let mut named: BTreeMap<String, (bool, Option<String>)> = BTreeMap::new();
        let mut wrong = None;
        each(object, within, &mut |entry| {
            let blob = entry.get("blobId").cloned().unwrap_or_default();
            let uri = str_of(entry, within.uri());
            match blob {
                Value::Null if uri.is_some_and(|uri| referenced(uri).is_some()) => {
                    wrong = Some(format!("{}: the URI of nothing", within.uri()));
                }
                Value::Null => {}
                Value::String(_) if uri.is_some() => {
                    wrong = Some(format!("an entry has a blobId or a {}, not both", within.uri()));
                }
                Value::String(blob) => {
                    let picture = within == Within::Media && str_of(entry, "kind") != Some("sound");
                    let kind = str_of(entry, within.kind()).map(str::to_owned);
                    let found = named.entry(blob).or_insert((false, kind));
                    found.0 |= picture;
                }
                _ => wrong = Some("blobId: the id of a blob".into()),
            }
        });
        if let Some(wrong) = wrong {
            return Err(refuse(wrong));
        }
        if named.len() > MAX_ATTACHMENTS {
            return Err(refuse(format!("an object has at most {MAX_ATTACHMENTS} attachments")));
        }
        let mut held = Known::new();
        for (blob, (picture, kind)) in named {
            let found = match known.get(&blob) {
                Some(found) => found.clone(),
                None => Box::pin(self.hold(groupware, viewer, within, &blob, picture, kind)).await?,
            };
            held.insert(blob, found);
        }
        each(object, within, &mut |entry| {
            let Some(Value::String(blob)) = entry.remove("blobId") else { return };
            let Some(found) = held.get(&blob) else { return };
            entry.insert(within.uri().into(), json!(found.uri));
            if let Some(kind) = &found.kind {
                match within {
                    // What it is was looked at.
                    Within::Media => entry.insert(within.kind().into(), json!(kind)),
                    Within::Links => Some(entry.entry(within.kind()).or_insert(json!(kind)).clone()),
                };
            }
            if within == Within::Links
                && let Some(size) = found.size
            {
                entry.insert("size".into(), json!(size));
            }
        });
        Ok(())
    }

    /// Makes a blob the caller may read a content of the store `viewer` writes to.
    async fn hold(
        &self,
        groupware: &Groupware,
        viewer: Viewer,
        within: Within,
        named: &str,
        picture: bool,
        kind: Option<String>,
    ) -> Result<Held, SetError> {
        let blob = self.created_or(named);
        let account = viewer.account();
        let held = |id: Uuid, kind: String, size: u64| Held { uri: reference(id), kind: Some(kind), size: Some(size) };
        if let Some(BlobId::Attachment(id)) = BlobId::parse(&blob)
            && !picture
        {
            let found = groupware.attachment(viewer.user(), account, id, self.jmap.attached_to(self.caller)).await;
            let found = found.map_err(|error| match error {
                GroupwareError::NoAttachment => blob_not_found(named),
                error => error.into(),
            })?;
            let taken = groupware.take_attachment(viewer, &found).await?;
            return Ok(held(taken, found.media_type, found.size));
        }
        let limit = if within == Within::Media { MAX_PICTURE } else { self.jmap.max_size };
        let content = self.jmap.download(self.caller, &account.to_string(), &blob, None).await;
        let content = content.map_err(|error| match error {
            BlobError::NotFound | BlobError::Forbidden => blob_not_found(named),
            error => error.into(),
        })?;
        if content.size > limit {
            return Err(SetError::new("tooLarge", format!("{named} is larger than {limit} bytes")));
        }
        let said = kind.or_else(|| content.kind.clone()).and_then(|kind| media_type(&kind));
        let said = said.unwrap_or_else(|| "application/octet-stream".into());
        let stored = if picture {
            let bytes = content.collect().await.map_err(|error| SetError::internal(&error))?;
            let Some(kind) = picture_type(&bytes) else {
                return Err(SetError::invalid(format!("media: {named} is not a picture of a known type"))
                    .with("properties", json!(["media"])));
            };
            let bytes = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(bytes)]);
            groupware.store_attachment(viewer.user(), account, kind, bytes, limit).await
        } else {
            groupware.store_attachment(viewer.user(), account, &said, content.content, limit).await
        };
        let stored = stored.map_err(|error| match error {
            GroupwareError::Mail(kernoid_mail::MailError::Refused(refused)) => BlobError::Refused(refused).into(),
            error => SetError::from(error),
        })?;
        Ok(held(stored.id, stored.media_type, stored.size))
    }

    /// What an object of `reader`'s account names, for a copy of it in `writer`'s.
    pub(crate) async fn taken(
        &self,
        groupware: &Groupware,
        reader: Viewer,
        writer: Viewer,
        known: &Known,
    ) -> Result<Known, SetError> {
        let mut taken = known.clone();
        for (blob, held) in known {
            let Some(id) = referenced(&held.uri) else { continue };
            match groupware.attachment(reader.user(), reader.account(), id, self.jmap.attached_to(self.caller)).await {
                Ok(found) => {
                    let id = groupware.take_attachment(writer, &found).await?;
                    taken.insert(blob.clone(), Held { uri: reference(id), ..held.clone() });
                }
                Err(GroupwareError::NoAttachment) => drop(taken.remove(blob)),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(taken)
    }
}

impl Jmap {
    /// The objects whose attachments the caller reaches: with a login for tasks alone, those of tasks.
    pub(crate) fn attached_to(&self, caller: &Caller) -> AttachedTo {
        if caller.tasks_only { AttachedTo::TASKS } else { AttachedTo::ANY }
    }

    /// The content `blob` – an attachment, or one in an object's text – of an object `user` may read in `owner`'s store.
    pub(crate) async fn attached(
        &self,
        user: Uuid,
        owner: Uuid,
        of: AttachedTo,
        blob: BlobId,
        range: Option<(u64, Option<u64>)>,
    ) -> Result<Download, BlobError> {
        let groupware = self.groupware.as_ref().ok_or(BlobError::NotFound)?;
        let failed = |error: GroupwareError| match error {
            GroupwareError::Store(error) => BlobError::Mail(error.into()),
            GroupwareError::Mail(error) => BlobError::Mail(error),
            _ => BlobError::NotFound,
        };
        match blob {
            BlobId::Attachment(id) => {
                let found: Attachment = groupware.attachment(user, owner, id, of).await.map_err(failed)?;
                let (start, end) = bounds(found.size, range);
                Ok(Download {
                    size: found.size,
                    start,
                    end,
                    content: Box::pin(groupware.read_attachment(&found, start, end)),
                    kind: Some(found.media_type),
                })
            }
            BlobId::Inline(id, _) => {
                let access = groupware.access(user, owner).await.map_err(failed)?;
                let event = groupware.event_data(access.viewer(), &[id]).await.map_err(failed)?.pop();
                let event = event.filter(|(event, _)| {
                    access.allows(event.calendar, Level::Read)
                        && if event.component == "VTODO" { of.tasks } else { of.events }
                });
                let (within, object) = match event {
                    Some((_, text)) => (Within::Links, js::event_to_json(&text)),
                    None => {
                        let card = groupware.contact_data(owner, &[id]).await.map_err(failed)?.pop();
                        let card = card.filter(|(card, _)| of.contacts && access.allows(card.addressbook, Level::Read));
                        (Within::Media, card.and_then(|(_, text)| js::card_to_json(&text)))
                    }
                };
                let known = object.map(|mut object| show(&mut object, within, Some(id))).unwrap_or_default();
                let held = known.get(&blob.to_string()).ok_or(BlobError::NotFound)?;
                let (_, data) = data_uri(&held.uri).ok_or(BlobError::NotFound)?;
                let content = kernoid_codec::base64::STANDARD.decode(data).map_err(|_| BlobError::NotFound)?;
                Ok(Download::whole(content.into(), held.kind.clone(), range))
            }
            _ => Err(BlobError::NotFound),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: Value) -> Object {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn contents_are_shown_as_blobs() {
        let (id, of) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let stored = object(json!({
            "links": {
                "a": { "href": reference(id), "contentType": "text/plain", "size": 7 },
                "b": { "href": "data:text/plain;base64,aGk=" },
                "c": { "href": "https://example.org/a" },
                "d": { "href": "data:,hi" },
            },
            "recurrenceOverrides": { "2026-11-02T10:00:00": { "links": { "a": { "href": reference(id) } } } },
        }));
        let mut shown = stored.clone();
        let known = show(&mut shown, Within::Links, Some(of));
        let links = &shown["links"];
        assert_eq!(links["a"], json!({ "blobId": format!("a-{id}"), "contentType": "text/plain", "size": 7 }));
        assert_eq!(links["b"]["size"], 2);
        assert_eq!(links["b"]["contentType"], "text/plain");
        assert!(links["b"].get("href").is_none());
        assert_eq!(links["c"], stored["links"]["c"]);
        assert_eq!(links["d"], stored["links"]["d"]);
        assert_eq!(shown["recurrenceOverrides"]["2026-11-02T10:00:00"]["links"]["a"]["blobId"], format!("a-{id}"));
        assert_eq!(known.len(), 2);
        assert_eq!(known[links["b"]["blobId"].as_str().unwrap()].uri, "data:text/plain;base64,aGk=");
        // Not stored: what is in it stays in it.
        let mut parsed = stored.clone();
        show(&mut parsed, Within::Links, None);
        assert_eq!(parsed["links"]["b"], stored["links"]["b"]);
    }

    #[test]
    fn overrides_in_part_become_whole_entries() {
        let mut event = object(json!({
            "links": { "a": { "href": "https://example.org/a", "title": "A" } },
            "recurrenceOverrides": { "2026-11-02T10:00:00": { "links/a/href": null, "links/a/blobId": "u-1" } },
        }));
        whole_entries(&mut event, Within::Links);
        let patch = event["recurrenceOverrides"]["2026-11-02T10:00:00"].as_object().unwrap();
        assert_eq!(patch.len(), 1);
        assert_eq!(patch["links/a"], json!({ "blobId": "u-1", "title": "A" }));
    }

    #[test]
    fn types_are_looked_at() {
        assert_eq!(picture_type(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(picture_type(b"<svg xmlns='http://www.w3.org/2000/svg'/>"), None);
        assert_eq!(media_type("Text/Plain; charset=utf-8").as_deref(), Some("text/plain"));
        assert_eq!(media_type("text/plain\r\nX: y"), None);
        assert_eq!(media_type("text"), None);
    }
}
