// SPDX-License-Identifier: MIT
//! What is attached to events and tasks, and the pictures of contacts (KPR 0004, 20): contents the server keeps with
//! the object. One is uploaded first ([`Client::upload`]) and then named by its blob; whoever may read the object
//! downloads it ([`Client::download`]), and it is gone with the last object that names it.
//!
//! ```no_run
//! # async fn example(client: &kernoid_client::Client, account: &str, task: &str) -> kernoid_client::Result<()> {
//! use kernoid_client::attachments::{self, Of};
//!
//! let minutes = b"What we agreed on".as_slice();
//! let uploaded = client.upload(account, "text/plain", minutes, minutes.len() as u64, |_, _| {}).await?;
//! let id = attachments::attach(client, account, Of::Task, task, &uploaded, "Minutes.txt").await?;
//! attachments::detach(client, account, Of::Task, task, &id).await?;
//! # Ok(())
//! # }
//! ```

use kernoid_codec::base64;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{CALENDARS, CONTACTS, Client, Error, Result, TASKS, Upload};

/// Most bytes of contents that [`embedded`] puts into one object.
const MAX_EMBEDDED: u64 = 64 * 1024 * 1024;
/// What is larger than this goes to the server as a blob ([`uploaded`]), not in the object.
const SMALL: usize = 64 * 1024;

/// A link of an event or a task: to somewhere else (`href`) or to what is attached (`blob_id`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    #[serde(default)]
    pub href: Option<String>,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub title: Option<String>,
}

/// A picture or a sound of a contact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Media {
    /// `photo`, `logo` or `sound`.
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub media_type: Option<String>,
}

/// What something is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of {
    Event,
    Task,
}

impl Of {
    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Event => (CALENDARS, "CalendarEvent"),
            Self::Task => (TASKS, "Task"),
        }
    }
}

/// Attaches an upload to an event or a task – or to one task of a series, by its id; the id of the new link. What is
/// attached to one event of a series is in the series' `recurrenceOverrides`: the server changes it only there.
/// Who is invited to an event is sent the change, with what is attached in it.
pub async fn attach(
    client: &Client,
    account: &str,
    of: Of,
    object: &str,
    upload: &Upload,
    title: &str,
) -> Result<String> {
    let link = json!({
        "@type": "Link", "rel": "enclosure", "blobId": upload.blob_id, "contentType": upload.kind, "title": title,
    });
    let (capability, kind) = of.names();
    let there = entries(client, capability, kind, account, object, "links").await?;
    let id = free(there.as_ref(), "a");
    // Into the links there are; a patch reaches only into what is there (RFC 8620, 5.3).
    let patch = match there {
        Some(_) => json!({ format!("links/{id}"): link }),
        None => json!({ "links": { id.as_str(): link } }),
    };
    change(client, of, account, object, patch).await?;
    Ok(id)
}

/// Takes a link – and what is attached with it – from an event or a task.
pub async fn detach(client: &Client, account: &str, of: Of, object: &str, link: &str) -> Result<()> {
    let link = link.replace('~', "~0").replace('/', "~1");
    change(client, of, account, object, json!({ format!("links/{link}"): null })).await
}

async fn change(client: &Client, of: Of, account: &str, object: &str, patch: Value) -> Result<()> {
    let (capability, kind) = of.names();
    let extra = if of == Of::Event {
        json!({ crate::calendars::SCHEDULE: crate::calendars::can_invite(client, account) })
    } else {
        json!({})
    };
    client.set(&[capability], kind, account, json!({ "update": { object: patch } }), extra).await?;
    Ok(())
}

/// Gives a contact a photo that was uploaded, in the place of the one it has; none: takes that away.
pub async fn set_photo(client: &Client, account: &str, card: &str, upload: Option<&Upload>) -> Result<()> {
    let mut media = entries(client, CONTACTS, "ContactCard", account, card, "media").await?.unwrap_or_default();
    media.retain(|_, media| media.get("kind").and_then(Value::as_str) != Some("photo"));
    if let Some(upload) = upload {
        let photo = json!({ "@type": "Media", "kind": "photo", "blobId": upload.blob_id, "mediaType": upload.kind });
        media.insert(free(Some(&media), "p"), photo);
    }
    let media = if media.is_empty() { Value::Null } else { Value::Object(media) };
    let update = json!({ "update": { card: { "media": media } } });
    client.set(&[CONTACTS], "ContactCard", account, update, json!({})).await?;
    Ok(())
}

/// The links or media of an object as they are.
async fn entries(
    client: &Client,
    capability: &str,
    kind: &str,
    account: &str,
    object: &str,
    property: &str,
) -> Result<Option<Map<String, Value>>> {
    let arguments = json!({ "accountId": account, "ids": [object], "properties": [property] });
    let mut result = client.call(&[capability], &format!("{kind}/get"), arguments).await?;
    match result.pointer_mut("/list/0").map(Value::take) {
        Some(Value::Object(mut object)) => Ok(match object.remove(property) {
            Some(Value::Object(entries)) => Some(entries),
            _ => None,
        }),
        _ => Err(Error::Set { kind: "notFound".into(), description: None }),
    }
}

/// An id none of `entries` has.
fn free(entries: Option<&Map<String, Value>>, prefix: &str) -> String {
    let taken = |id: &str| entries.is_some_and(|entries| entries.contains_key(id));
    (1_u32..).map(|n| format!("{prefix}{n}")).find(|id| !taken(id)).unwrap_or_default()
}

/// Calls `change` with each link and media of an object, also those of single instances.
fn each<'a>(value: &'a mut Value, found: &mut Vec<&'a mut Map<String, Value>>) {
    match value {
        Value::Object(object) => {
            let kind = object.get("@type").and_then(Value::as_str);
            if matches!(kind, Some("Link" | "Media")) || object.contains_key("blobId") {
                found.push(object);
            } else {
                object.values_mut().for_each(|value| each(value, found));
            }
        }
        Value::Array(list) => list.iter_mut().for_each(|value| each(value, found)),
        _ => {}
    }
}

fn is_media(entry: &Map<String, Value>) -> bool {
    entry.get("@type").and_then(Value::as_str) == Some("Media")
        || matches!(entry.get("kind").and_then(Value::as_str), Some("photo" | "logo" | "sound"))
}

/// Puts what is attached into the object itself, as `data:` URIs – for a file, or a place without a server's blobs. An
/// object with more than 64 MiB of it is refused.
pub(crate) async fn embedded(client: &Client, account: &str, object: Map<String, Value>) -> Result<Map<String, Value>> {
    let mut object = Value::Object(object);
    let mut found = Vec::new();
    // An object of a calendar or address book has a type of its own; what is asked for is in it.
    if let Value::Object(object) = &mut object {
        object.values_mut().for_each(|value| each(value, &mut found));
    }
    let mut left = MAX_EMBEDDED;
    for entry in found {
        let Some(blob) = entry.get("blobId").and_then(Value::as_str).map(str::to_owned) else { continue };
        let (place, kind) = if is_media(entry) { ("uri", "mediaType") } else { ("href", "contentType") };
        let kind = entry.get(kind).and_then(Value::as_str).unwrap_or("application/octet-stream").to_owned();
        let mut content = Bounded { bytes: Vec::new(), most: left };
        client.download(account, &blob, "attachment", &kind, &mut content, &mut |_, _| {}).await?;
        left -= content.bytes.len() as u64;
        entry.remove("blobId");
        entry.insert(place.into(), format!("data:{kind};base64,{}", base64::STANDARD.encode(content.bytes)).into());
    }
    match object {
        Value::Object(object) => Ok(object),
        _ => unreachable!("it was one"),
    }
}

/// Sends the larger contents that are in objects – read from a file – ahead, each as a blob the object then names: an
/// object's own text has its limits.
pub(crate) async fn uploaded(client: &Client, account: &str, objects: &mut [Map<String, Value>]) -> Result<()> {
    let mut found = Vec::new();
    for object in objects {
        object.values_mut().for_each(|value| each(value, &mut found));
    }
    for entry in found {
        let (place, kind) = if is_media(entry) { ("uri", "mediaType") } else { ("href", "contentType") };
        let data = entry.get(place).and_then(Value::as_str).filter(|uri| uri.len() > SMALL);
        let Some((media_type, data)) =
            data.and_then(|uri| uri.strip_prefix("data:")).and_then(|uri| uri.split_once(";base64,"))
        else {
            continue;
        };
        let Ok(content) = base64::STANDARD.decode(data) else { continue };
        let (media_type, size) = (media_type.to_owned(), content.len() as u64);
        let upload = client.upload(account, &media_type, std::io::Cursor::new(content), size, |_, _| {}).await?;
        entry.remove(place);
        entry.insert(kind.into(), media_type.into());
        entry.insert("blobId".into(), upload.blob_id.into());
    }
    Ok(())
}

/// Takes what is written until it is too much.
struct Bounded {
    bytes: Vec<u8>,
    most: u64,
}

impl tokio::io::AsyncWrite for Bounded {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if (self.bytes.len() + bytes.len()) as u64 > self.most {
            return std::task::Poll::Ready(Err(std::io::Error::other("more is attached than fits in one file")));
        }
        self.bytes.extend_from_slice(bytes);
        std::task::Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_media_are_found_wherever_they_are() {
        let mut object = json!({
            "@type": "Event", "blobId": "whole", "links": { "a": { "@type": "Link", "href": "https://x.example" } },
            "recurrenceOverrides": { "2027-01-08T18:00:00": { "links/b": { "blobId": "b", "title": "B" } } },
            "media": { "p": { "@type": "Media", "kind": "photo", "blobId": "c" } },
        });
        let mut found = Vec::new();
        object.as_object_mut().unwrap().values_mut().for_each(|value| each(value, &mut found));
        assert_eq!(found.len(), 3);
        assert_eq!(found.iter().filter(|entry| is_media(entry)).count(), 1);
        assert_eq!(free(None, "a"), "a1");
        assert_eq!(free(json!({ "a1": {}, "a3": {} }).as_object(), "a"), "a2");
    }
}
