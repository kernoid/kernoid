// SPDX-License-Identifier: AGPL-3.0-or-later
//! Blobs (RFC 8620, 6): an email's raw message (`m-…`), one of its parts (`p-…-n`), an upload (`u-…`), the
//! content of a file (`f-…`, KPR 0005, 8), or what is attached to events, tasks and contacts (`a-…`, `i-…`, KPR 0004, 20).

use std::collections::HashMap;

use bytes::Bytes;
use futures_util::{Stream, stream};
use kernoid_markup::html::to_safe_html;
use kernoid_mime::{Kind, Message, PartRef};
use serde_json::{Value, json};
use uuid::Uuid;

use kernoid_groupware::attachments::AttachedTo;
use kernoid_mail::{Access, EmailInfo, Rights};

use crate::{Caller, Jmap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobId {
    Email(Uuid),
    /// A part of an email, by its index among the message's parts.
    Part(Uuid, usize),
    Upload(Uuid),
    /// The content of a file, by its content id.
    File(Uuid),
    /// What is attached to events, tasks and contacts (KPR 0004, 20).
    Attachment(Uuid),
    /// A content in the text of an event, task or contact, by the object's id and the start of the content's digest.
    Inline(Uuid, [u8; 16]),
}

impl BlobId {
    pub fn parse(value: &str) -> Option<Self> {
        if let Some(id) = value.strip_prefix("m-") {
            return Uuid::parse_str(id).ok().map(Self::Email);
        }
        if let Some(id) = value.strip_prefix("u-") {
            return Uuid::parse_str(id).ok().map(Self::Upload);
        }
        if let Some(id) = value.strip_prefix("f-") {
            return Uuid::parse_str(id).ok().map(Self::File);
        }
        if let Some(id) = value.strip_prefix("a-") {
            return Uuid::parse_str(id).ok().map(Self::Attachment);
        }
        if let Some(rest) = value.strip_prefix("i-") {
            let (id, digest) = rest.rsplit_once('-')?;
            let digest = kernoid_codec::hex::decode(digest).ok()?.try_into().ok()?;
            return Some(Self::Inline(Uuid::parse_str(id).ok()?, digest));
        }
        let rest = value.strip_prefix("p-")?;
        let (id, part) = rest.rsplit_once('-')?;
        Some(Self::Part(Uuid::parse_str(id).ok()?, part.parse().ok()?))
    }
}

impl std::fmt::Display for BlobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Email(id) => write!(f, "m-{id}"),
            Self::Part(id, part) => write!(f, "p-{id}-{part}"),
            Self::Upload(id) => write!(f, "u-{id}"),
            Self::File(id) => write!(f, "f-{id}"),
            Self::Attachment(id) => write!(f, "a-{id}"),
            Self::Inline(id, digest) => write!(f, "i-{id}-{}", kernoid_codec::hex::encode(digest)),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("no such blob")]
    NotFound,
    #[error("no such account")]
    Forbidden,
    #[error("{0}")]
    TooLarge(String),
    #[error(transparent)]
    Mail(#[from] kernoid_mail::MailError),
    #[error(transparent)]
    Files(#[from] kernoid_files::FilesError),
    #[error(transparent)]
    Blob(#[from] kernoid_store::BlobError),
    /// The malware scanner refused it.
    #[error(transparent)]
    Refused(#[from] kernoid_store::scan::Refused),
}

/// Whether an email is in a mailbox the caller may read (KPR 0002, 12.2).
pub(crate) fn readable(email: &EmailInfo, access: &Access) -> bool {
    access.owned || email.mailboxes.iter().any(|(mailbox, _)| access.mailbox(*mailbox).contains(Rights::READ))
}

/// Part `index` of a message: the parts of the message itself in document order, those of messages nested in it
/// not counted.
pub(crate) fn part_at<'x>(message: &'x Message<'_>, index: usize) -> Option<PartRef<'x>> {
    message.root().parts().nth(index)
}

/// The number [`part_at`] gives a part of the message itself.
pub(crate) fn part_index(message: &Message<'_>, part: &PartRef<'_>) -> Option<usize> {
    message.root().parts().position(|other| other.id() == part.id())
}

/// The content of a part: text as UTF-8, other leaves without their transfer encoding, containers as written.
fn content<'x>(part: &PartRef<'x>) -> std::borrow::Cow<'x, [u8]> {
    match part.kind() {
        Kind::Text | Kind::Html => match part.text() {
            Some(std::borrow::Cow::Borrowed(text)) => std::borrow::Cow::Borrowed(text.as_bytes()),
            Some(std::borrow::Cow::Owned(text)) => std::borrow::Cow::Owned(text.into_bytes()),
            None => part.decoded(),
        },
        Kind::Binary | Kind::InlineBinary => part.decoded(),
        Kind::Message | Kind::Multipart => std::borrow::Cow::Borrowed(part.raw_body()),
    }
}

/// The decoded content of part `index` of `raw`.
pub(crate) fn part_content(raw: &[u8], index: usize) -> Option<Bytes> {
    let message = Message::parse(raw)?;
    let part = part_at(&message, index)?;
    Some(Bytes::from(content(&part).into_owned()))
}

/// The largest embedded image an email's view takes, and all of them together – each as often as it is shown.
const MAX_EMBEDDED: usize = 5 * 1024 * 1024;
const MAX_EMBEDDED_ALL: usize = 20 * 1024 * 1024;

/// The web app's page that says where a link leads, and goes there when asked to: `leave.html#<address>`. The fragment
/// stays in the browser.
const LEAVE: &str = "/app/leave.html#";

/// An email's HTML part as a page of its own, for the original view: its text, structure and styles, the images it
/// embeds (`cid:`) as `data:` URLs, links by way of [`LEAVE`]. Nothing else of it reaches the browser
/// (`kernoid_markup::html::to_safe_html`); the server also sends a policy that runs nothing and loads nothing.
fn email_view(raw: &[u8], index: usize) -> Option<String> {
    let message = Message::parse(raw)?;
    let part = part_at(&message, index)?;
    if part.kind() != Kind::Html {
        return None;
    }
    let html = part.text()?;
    let mut embedded = HashMap::new();
    for part in message.root().parts() {
        if let (Some(id), Kind::Binary | Kind::InlineBinary) = (part.content_id(), part.kind()) {
            embedded.entry(id.trim_start_matches('<').trim_end_matches('>').to_owned()).or_insert(part);
        }
    }
    let mut budget = MAX_EMBEDDED_ALL;
    let mut image = |address: &str| {
        let (scheme, id) = address.split_at_checked(4)?;
        let part = embedded.get(id).filter(|_| scheme.eq_ignore_ascii_case("cid:"))?;
        let kind = part.content_type()?;
        let bytes = part.decoded();
        if bytes.len() > MAX_EMBEDDED {
            return None;
        }
        budget = budget.checked_sub(bytes.len())?;
        let data = kernoid_codec::base64::STANDARD.encode(&bytes);
        Some(format!("data:{}/{};base64,{data}", kind.ctype(), kind.subtype()?))
    };
    Some(safe_page(&html, &mut image))
}

/// HTML that others wrote, written anew to be shown: links by way of [`LEAVE`], pictures as `image` gives them.
pub fn safe_page(html: &str, image: &mut dyn FnMut(&str) -> Option<String>) -> String {
    let mut link = |address: &str| {
        Some(format!("{LEAVE}{}", kernoid_codec::percent::encode(address, &kernoid_codec::percent::FORM)))
    };
    format!("<meta charset=\"utf-8\">{}", to_safe_html(html, &mut link, image))
}

/// A blob to send, as it is read: from byte `start` to `end` (exclusive) of `size`.
pub struct Download {
    pub size: u64,
    pub start: u64,
    pub end: u64,
    pub kind: Option<String>,
    pub content: std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, kernoid_store::BlobError>> + Send>>,
}

impl std::fmt::Debug for Download {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Download")
            .field("size", &self.size)
            .field("start", &self.start)
            .field("end", &self.end)
            .finish()
    }
}

impl Download {
    /// The bytes, read to the end – for what is known to be small.
    pub async fn collect(mut self) -> Result<Bytes, kernoid_store::BlobError> {
        use futures_util::StreamExt;
        let mut out = Vec::with_capacity((self.end - self.start) as usize);
        while let Some(part) = self.content.next().await {
            out.extend_from_slice(&part?);
        }
        Ok(Bytes::from(out))
    }

    pub(crate) fn whole(content: Bytes, kind: Option<String>, range: Option<(u64, Option<u64>)>) -> Self {
        let size = content.len() as u64;
        let (start, end) = bounds(size, range);
        let part = content.slice(start as usize..end as usize);
        Self { size, start, end, kind, content: Box::pin(stream::once(async move { Ok(part) })) }
    }
}

/// The bytes a range asks for – from `start` to an inclusive end, or to the end – within `size`; all without one.
pub(crate) fn bounds(size: u64, range: Option<(u64, Option<u64>)>) -> (u64, u64) {
    match range {
        Some((start, last)) => {
            let end = last.map_or(size, |last| last.saturating_add(1)).min(size);
            (start.min(end), end)
        }
        None => (0, size),
    }
}

/// What the caller may do in an account: with its mail, with its files, with its calendars and address books.
struct Reach {
    owner: Uuid,
    mail: Option<Access>,
    files: Option<kernoid_files::FileAccess>,
    /// Something of them is shared with the caller, and whether they may write in it.
    groupware: Option<bool>,
}

/// Whether the caller may upload to the account: change its mail, add to or write its files, or write in one of its
/// calendars, task lists or address books.
fn takes_uploads(caller: &Caller, reach: &Reach) -> bool {
    let writes_files = reach.files.as_ref().is_some_and(|access| {
        let writing = |rights: kernoid_files::Rights| {
            rights.contains(kernoid_files::Rights::ADD) || rights.contains(kernoid_files::Rights::WRITE)
        };
        access.owned || writing(access.store) || access.nodes.values().any(|rights| writing(*rights))
    });
    reach.owner == caller.account
        || writes_files
        || reach.groupware == Some(true)
        || reach.mail.as_ref().is_some_and(Access::may_change)
}

impl Jmap {
    /// Whether the caller may upload to an account they reach; [`BlobError::Forbidden`] if they do not reach it.
    pub(crate) async fn takes_uploads(&self, caller: &Caller, account: Uuid) -> Result<bool, BlobError> {
        Ok(takes_uploads(caller, &self.reach(caller, &account.to_string()).await?))
    }

    /// The bytes the quotas of an account leave: for its mail, events and contacts, or for its files, whichever is more.
    pub(crate) async fn room(&self, account: Uuid) -> Result<u64, BlobError> {
        let left = |(used, quota): (u64, Option<u64>)| quota.map_or(u64::MAX, |quota| quota.saturating_sub(used));
        let room = left(self.mail().usage(account).await?);
        match self.files() {
            Some(files) => Ok(room.max(left(files.usage(account).await?))),
            None => Ok(room),
        }
    }

    /// The account the caller names, if it is theirs or something in it is shared with them.
    async fn reach(&self, caller: &Caller, account: &str) -> Result<Reach, BlobError> {
        let owner = Uuid::parse_str(account).map_err(|_| BlobError::Forbidden)?;
        let mail = match caller.mail {
            true => Some(self.mail().access(caller.account, owner).await?).filter(Access::any),
            false => None,
        };
        let files = self.file_access(caller, owner).await?;
        let own = owner == caller.account && (caller.mail || caller.files || caller.calendars);
        let groupware = if own { None } else { self.shared_groupware(caller, owner).await? };
        if mail.is_none() && files.is_none() && groupware.is_none() && !own {
            return Err(BlobError::Forbidden);
        }
        Ok(Reach { owner, mail, files, groupware })
    }

    /// Whether another account shares calendars, task lists or address books with the caller – with a login for tasks
    /// alone, only task lists count –, and whether the caller may write in one.
    async fn shared_groupware(&self, caller: &Caller, owner: Uuid) -> Result<Option<bool>, BlobError> {
        let Some(groupware) = self.groupware.as_ref().filter(|_| caller.calendars) else { return Ok(None) };
        let failed = |error: kernoid_groupware::GroupwareError| match error {
            kernoid_groupware::GroupwareError::Store(error) => BlobError::Mail(error.into()),
            kernoid_groupware::GroupwareError::Mail(error) => BlobError::Mail(error),
            _ => BlobError::Forbidden,
        };
        let access = groupware.access(caller.account, owner).await.map_err(failed)?;
        let mut shared = access.readable();
        if caller.tasks_only && !shared.is_empty() {
            let lists = groupware.task_lists(access.viewer()).await.map_err(failed)?;
            shared.retain(|id| lists.iter().any(|list| list.id == *id));
        }
        let writes = shared.iter().any(|id| access.allows(*id, kernoid_groupware::Level::Write));
        Ok((!shared.is_empty()).then_some(writes))
    }

    /// Whether the caller may read email `id` of the store: it is in a mailbox they may read.
    pub(crate) async fn may_read(&self, access: &Access, id: Uuid) -> Result<bool, kernoid_mail::MailError> {
        if access.owned {
            return Ok(true);
        }
        Ok(self.mail().emails(access.owner, &[id]).await?.first().is_some_and(|email| readable(email, access)))
    }

    /// A blob, or the part of it `range` asks for (from a start to an inclusive end, or to the end), and its type
    /// where kernoid knows it.
    pub async fn download(
        &self,
        caller: &Caller,
        account: &str,
        blob: &str,
        range: Option<(u64, Option<u64>)>,
    ) -> Result<Download, BlobError> {
        let reach = self.reach(caller, account).await?;
        let account = reach.owner;
        let not_found = |error: kernoid_mail::MailError| match error {
            kernoid_mail::MailError::NotFound(_) => BlobError::NotFound,
            other => BlobError::Mail(other),
        };
        let blob = BlobId::parse(blob).ok_or(BlobError::NotFound)?;
        // With a login for tasks alone, only what was uploaded or is attached to tasks is there (KPR 0004, 13.6).
        if caller.tasks_only && !matches!(blob, BlobId::Upload(_) | BlobId::Attachment(_) | BlobId::Inline(..)) {
            return Err(BlobError::NotFound);
        }
        let mail_access = || reach.mail.as_ref().ok_or(BlobError::NotFound);
        match blob {
            BlobId::Email(id) | BlobId::Part(id, _) if !self.may_read(mail_access()?, id).await? => {
                Err(BlobError::NotFound)
            }
            BlobId::Email(id) => {
                let raw = self.mail().raw_email(account, id).await.map_err(not_found)?;
                Ok(Download::whole(raw, Some("message/rfc822".into()), range))
            }
            BlobId::Part(id, part) => {
                let raw = self.mail().raw_email(account, id).await.map_err(not_found)?;
                Ok(Download::whole(part_content(&raw, part).ok_or(BlobError::NotFound)?, None, range))
            }
            BlobId::Upload(id) => {
                let upload = self.mail().upload_info(account, caller.account, id).await.map_err(not_found)?;
                let (start, end) = bounds(upload.stored.size, range);
                Ok(Download {
                    size: upload.stored.size,
                    start,
                    end,
                    content: self.mail().read_upload(&upload, start, end),
                    kind: Some(upload.content_type),
                })
            }
            BlobId::File(content) => match self.file_content(caller, account, content, range).await {
                Ok(download) => Ok(Download {
                    size: download.size,
                    start: download.start,
                    end: download.end,
                    kind: Some(download.media_type),
                    content: download.content,
                }),
                Err(kernoid_files::FilesError::NotFound(_)) => Err(BlobError::NotFound),
                Err(error) => Err(error.into()),
            },
            BlobId::Attachment(_) | BlobId::Inline(..) if caller.calendars => {
                // On the heap: every way that reads a blob holds this one's state.
                Box::pin(self.attached(caller.account, account, self.attached_to(caller), blob, range)).await
            }
            BlobId::Attachment(_) | BlobId::Inline(..) => Err(BlobError::NotFound),
        }
    }

    /// Stores an upload (RFC 8620, 6.1) as it arrives; the answer names its blob. Uploads go to an account the caller may
    /// write something in (`takes_uploads`).
    pub async fn upload<S, E>(&self, caller: &Caller, account: &str, kind: &str, content: S) -> Result<Value, BlobError>
    where
        S: Stream<Item = Result<Bytes, E>>,
        E: std::fmt::Display,
    {
        let reach = self.reach(caller, account).await?;
        if !takes_uploads(caller, &reach) {
            return Err(BlobError::Forbidden);
        }
        let account = reach.owner;
        let (id, size) =
            self.mail().put_upload(account, caller.account, kind, content, self.max_size).await.map_err(|error| {
                match error {
                    kernoid_mail::MailError::TooLarge { .. } => BlobError::TooLarge(error.to_string()),
                    kernoid_mail::MailError::Refused(refused) => BlobError::Refused(refused),
                    other => BlobError::Mail(other),
                }
            })?;
        Ok(
            json!({ "accountId": account.to_string(), "blobId": BlobId::Upload(id).to_string(), "type": kind, "size": size }),
        )
    }

    /// Stores an upload that is in memory already.
    pub async fn upload_bytes(
        &self,
        caller: &Caller,
        account: &str,
        kind: &str,
        content: Bytes,
    ) -> Result<Value, BlobError> {
        self.upload(caller, account, kind, stream::iter([Ok::<_, std::convert::Infallible>(content)])).await
    }

    /// The HTML part `blob` of an email the caller may read, as a page of its own (`email_view`).
    pub async fn email_view(&self, caller: &Caller, account: &str, blob: &str) -> Result<String, BlobError> {
        // Whether the caller may read it, as for a download.
        self.download(caller, account, blob, Some((0, Some(0)))).await?;
        let Some(BlobId::Part(id, index)) = BlobId::parse(blob) else { return Err(BlobError::NotFound) };
        let owner = Uuid::parse_str(account).map_err(|_| BlobError::NotFound)?;
        let raw = self.mail().raw_email(owner, id).await.map_err(|_| BlobError::NotFound)?;
        email_view(&raw, index).ok_or(BlobError::NotFound)
    }

    /// The raw content of a blob the caller may use as a message or attach to one (`Email/set`, `/import`, `/parse`):
    /// up to the size of a message, however large files and uploads may be.
    pub(crate) async fn blob_bytes(&self, access: &Access, blob: &str) -> Result<Bytes, BlobError> {
        let limit = self.mail().max_message_size();
        let too_large = || BlobError::TooLarge(format!("larger than {limit} bytes, the largest message"));
        let failed = |error: kernoid_mail::MailError| match error {
            kernoid_mail::MailError::NotFound(_) => BlobError::NotFound,
            kernoid_mail::MailError::TooLarge { .. } => too_large(),
            other => BlobError::Mail(other),
        };
        let account = access.owner;
        let blob = BlobId::parse(blob).ok_or(BlobError::NotFound)?;
        if let BlobId::Email(id) | BlobId::Part(id, _) = blob
            && !self.may_read(access, id).await?
        {
            return Err(BlobError::NotFound);
        }
        match blob {
            BlobId::Email(id) => self.mail().raw_email(account, id).await.map_err(failed),
            BlobId::Part(id, part) => {
                let raw = self.mail().raw_email(account, id).await.map_err(failed)?;
                part_content(&raw, part).ok_or(BlobError::NotFound)
            }
            BlobId::Upload(id) => Ok(self.mail().upload(account, access.user, id).await.map_err(failed)?.0),
            BlobId::File(content) if access.owned => {
                let files = self.files().ok_or(BlobError::NotFound)?;
                let readable = files.readable(&kernoid_files::FileAccess::own(account), content).await;
                let readable = readable.map_err(|error| match error {
                    kernoid_files::FilesError::NotFound(_) => BlobError::NotFound,
                    other => other.into(),
                })?;
                if readable.content.stored.size > limit {
                    return Err(too_large());
                }
                Ok(files.read_all(&readable.content, limit).await?)
            }
            BlobId::Attachment(_) | BlobId::Inline(..) if access.owned => {
                let found = Box::pin(self.attached(account, account, AttachedTo::ANY, blob, None)).await?;
                if found.size > limit { Err(too_large()) } else { Ok(found.collect().await?) }
            }
            BlobId::File(_) | BlobId::Attachment(_) | BlobId::Inline(..) => Err(BlobError::NotFound),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_html_part_with_its_embedded_images() {
        let raw = "From: a@x.example\r\nTo: b@x.example\r\nSubject: News\r\nMIME-Version: 1.0\r\n\
            Content-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
            <p style=\"color:red\">Grüße <img src=\"cid:logo@x\"> <img src=\"https://tracker.example/p.gif\"></p>\r\n\
            --b\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\n\
            iVBORw0KGgo=\r\n--b--\r\n";
        let view = email_view(raw.as_bytes(), 1).unwrap();
        assert_eq!(
            view.trim_end(),
            "<meta charset=\"utf-8\"><p style=\"color:red\">Grüße <img src=\"data:image/png;base64,iVBORw0KGgo=\"> <img></p>"
        );
        assert_eq!(email_view(raw.as_bytes(), 2), None, "not an HTML part");
    }

    #[test]
    fn the_view_of_an_html_part_leads_nowhere_by_itself() {
        let raw = "From: a@x.example\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
            <link rel=preconnect href=https://x.example><iframe srcdoc=\"<link rel=preconnect href=https://x.example>\"></iframe>\
            <style>@import 'https://x.example';</style><a href=\"https://x.example/ä?a=1&amp;b=2\" title=Bank>x</a>";
        assert_eq!(
            email_view(raw.as_bytes(), 0).unwrap(),
            "<meta charset=\"utf-8\"><style>@none \"\";</style>\
             <a href=\"/app/leave.html#https%3A%2F%2Fx.example%2F%C3%A4%3Fa%3D1%26b%3D2\" title=\"https://x.example/ä?a=1&amp;b=2\" \
             target=\"_blank\" rel=\"noopener noreferrer nofollow\">x</a>"
        );
    }

    /// An image shown many times counts each time: a small email must not become a page of gigabytes.
    #[test]
    fn embedded_images_are_limited_together() {
        let image = kernoid_codec::base64::STANDARD.encode(vec![0; 3 * 1024 * 1024]);
        let raw = format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n\
             {}\r\n--b\r\nContent-Type: image/png\r\nContent-ID: <i@x>\r\nContent-Transfer-Encoding: base64\r\n\r\n{image}\r\n--b--\r\n",
            "<img src=\"cid:i@x\">".repeat(50)
        );
        let view = email_view(raw.as_bytes(), 1).unwrap();
        assert_eq!(view.matches("src=").count(), 6);
        assert!(view.len() < MAX_EMBEDDED_ALL * 3 / 2, "{}", view.len());
    }

    #[test]
    fn blob_ids_round_trip() {
        let id = Uuid::now_v7();
        for blob in [
            BlobId::Email(id),
            BlobId::Part(id, 3),
            BlobId::Upload(id),
            BlobId::File(id),
            BlobId::Attachment(id),
            BlobId::Inline(id, [7; 16]),
        ] {
            assert_eq!(BlobId::parse(&blob.to_string()), Some(blob));
        }
        for wrong in ["x-1", "a-1", "i-1-07", &format!("i-{id}-07"), &format!("i-{id}")] {
            assert_eq!(BlobId::parse(wrong), None, "{wrong}");
        }
    }
}
