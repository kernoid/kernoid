// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Email/set` and `Email/import` (RFC 8621, 4.6 and 4.8): new emails – built with kernoid-mime from JSON, or
//! imported from a blob – keywords and mailboxes changed, emails destroyed.

use std::collections::BTreeSet;

use bytes::Bytes;
use jiff::Timestamp;
use kernoid_mail::{Access, EmailInfo, Imported, Keyword, Mail, MailError, NewEmail, Rights};
use kernoid_mime::{DateTime, MessageBuilder, build::Address};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    blob::{BlobError, BlobId},
    method::{Object, Set, SetError},
    request::{Context, MethodError, MethodResult},
};

/// A keyword a client sets or removes: `$deleted` is none (RFC 8621, 4.1.1: JMAP has no delete and expunge).
fn keyword(name: &str) -> Result<Keyword, String> {
    let keyword = Keyword::parse(name).map_err(|error| error.to_string())?;
    if keyword.as_str() == Keyword::DELETED {
        return Err("$deleted is IMAP's; destroy the email, or take it out of a mailbox".into());
    }
    Ok(keyword)
}

fn keyword_list(value: &Value) -> Result<Vec<Keyword>, String> {
    let map = value.as_object().ok_or("keywords is an object")?;
    map.iter().filter(|(_, set)| set.as_bool() == Some(true)).map(|(name, _)| keyword(name)).collect()
}

fn received_at(value: Option<&Value>) -> Result<Option<Timestamp>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(date)) => {
            date.parse::<jiff::Timestamp>().map(Some).map_err(|_| "receivedAt is a UTCDate".into())
        }
        Some(_) => Err("receivedAt is a UTCDate".into()),
    }
}

fn addresses(value: Option<&Value>) -> Result<Option<Vec<Address>>, String> {
    let Some(Value::Array(list)) = value else { return Ok(None) };
    let mut out = Vec::new();
    for entry in list {
        let email = entry.get("email").and_then(Value::as_str).ok_or("an address needs email")?.to_owned();
        let name = entry.get("name").and_then(Value::as_str).map(str::to_owned);
        out.push(Address::new(name, email));
    }
    Ok(if out.is_empty() { None } else { Some(out) })
}

impl Context<'_> {
    fn mailbox_set_of(&self, value: Option<&Value>) -> Result<Vec<Uuid>, String> {
        let map = value.and_then(Value::as_object).ok_or("mailboxIds is required")?;
        map.iter()
            .filter(|(_, set)| set.as_bool() == Some(true))
            .map(|(id, _)| self.id(id).ok_or_else(|| format!("no mailbox {id}")))
            .collect()
    }

    /// The raw message for an `Email/set` create (RFC 8621, 4.6).
    async fn build(&self, access: &Access, object: &Object) -> Result<Vec<u8>, SetError> {
        let mut builder = MessageBuilder::new();
        if let Some(from) = addresses(object.get("from")).map_err(SetError::invalid)? {
            builder = builder.from_list(from);
        }
        if let Some(to) = addresses(object.get("to")).map_err(SetError::invalid)? {
            builder = builder.to(to);
        }
        if let Some(cc) = addresses(object.get("cc")).map_err(SetError::invalid)? {
            builder = builder.cc(cc);
        }
        if let Some(bcc) = addresses(object.get("bcc")).map_err(SetError::invalid)? {
            builder = builder.bcc(bcc);
        }
        if let Some(reply_to) = addresses(object.get("replyTo")).map_err(SetError::invalid)? {
            builder = builder.reply_to(reply_to);
        }
        if let Some(sender) = addresses(object.get("sender")).map_err(SetError::invalid)? {
            builder = builder.sender(sender);
        }
        if let Some(subject) = object.get("subject").and_then(Value::as_str) {
            builder = builder.subject(subject);
        }
        let sent = match object.get("sentAt").and_then(Value::as_str) {
            Some(date) => {
                date.parse::<jiff::Timestamp>().map_err(|_| SetError::invalid("sentAt is a date"))?.as_second()
            }
            None => Timestamp::now().as_second(),
        };
        builder = builder.date(DateTime::from_timestamp(sent));
        let ids = |key: &str| -> Vec<String> {
            object
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        };
        match ids("messageId").first() {
            Some(id) => builder = builder.message_id(id.clone()),
            None => builder = builder.message_id(format!("{}@kernoid", Uuid::now_v7())),
        }
        if let Some(id) = ids("inReplyTo").first() {
            builder = builder.in_reply_to([id.clone()]);
        }
        let references = ids("references");
        if !references.is_empty() {
            builder = builder.references(references);
        }
        let values = object.get("bodyValues").and_then(Value::as_object);
        let value_of = |part: &Value| -> Result<String, String> {
            let id = part.get("partId").and_then(Value::as_str).ok_or("a body part needs partId")?;
            values
                .and_then(|values| values.get(id))
                .and_then(|value| value.get("value"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("no bodyValue {id}"))
        };
        if let Some(part) = object.get("textBody").and_then(Value::as_array).and_then(|list| list.first()) {
            builder = builder.text_body(value_of(part).map_err(SetError::invalid)?);
        }
        if let Some(part) = object.get("htmlBody").and_then(Value::as_array).and_then(|list| list.first()) {
            builder = builder.html_body(value_of(part).map_err(SetError::invalid)?);
        }
        // RFC 8621, 4.6: `maxSizeAttachmentsPerEmail`, counted with every copy of the same blob.
        let limit = self.jmap.mail().max_message_size();
        let mut attached = 0u64;
        for attachment in object.get("attachments").and_then(Value::as_array).into_iter().flatten() {
            let blob = attachment.get("blobId").and_then(Value::as_str);
            let blob = blob.ok_or_else(|| SetError::invalid("an attachment needs blobId"))?;
            let content = self.jmap.blob_bytes(access, &self.created_or(blob)).await.map_err(|error| match error {
                BlobError::TooLarge(why) => SetError::new("tooLarge", format!("{blob}: {why}")),
                _ => SetError::invalid(format!("no blob {blob}")),
            })?;
            attached += content.len() as u64;
            if attached > limit {
                return Err(SetError::new(
                    "tooLarge",
                    format!("the attachments of an email have at most {limit} bytes"),
                ));
            }
            self.budget.hold(content.len())?;
            let kind = attachment.get("type").and_then(Value::as_str).unwrap_or("application/octet-stream").to_owned();
            let name = attachment.get("name").and_then(Value::as_str).unwrap_or("attachment").to_owned();
            match attachment.get("cid").and_then(Value::as_str) {
                Some(cid) if attachment.get("disposition").and_then(Value::as_str) == Some("inline") => {
                    builder = builder.inline(kind, cid.to_owned(), content.to_vec());
                }
                _ => builder = builder.attachment(kind, name, content.to_vec()),
            }
        }
        // Without text, HTML or attachments the body is empty text.
        Ok(builder.write())
    }

    pub async fn email_set(&mut self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let (mut set, mail) = Set::of_mail(&args, account, self.jmap.mail()).await?;
        for (creation, object) in set.creates() {
            let result = self.create_email(&mail, &access, &object).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = async {
                let email = self.id(&id).ok_or_else(SetError::not_found)?;
                self.update_email(&mail, &access, email, &patch).await
            };
            let result = result.await;
            set.updated(id, result);
        }
        for id in set.destroys() {
            let result = async {
                let email = self.id(&id).ok_or_else(SetError::not_found)?;
                if !self.removable(&access, email).await? {
                    return Err(SetError::forbidden("no right to delete this email"));
                }
                Ok(mail.destroy_email(account, email).await?)
            };
            let result = result.await;
            set.destroyed(id, result);
        }
        set.finish("Email/set", mail.state(account).await?)
    }

    async fn create_email(&self, mail: &Mail, access: &Access, object: &Object) -> Result<Value, SetError> {
        let mut new = self.new_email(object).map_err(SetError::invalid)?;
        if let Some(mailbox) = new.mailbox_ids.iter().find(|m| !access.mailbox(**m).contains(Rights::INSERT)) {
            return Err(SetError::invalid(format!("no right to add emails to mailbox {mailbox}")));
        }
        new.keywords = allowed_keywords(new.keywords, &new.mailbox_ids, access);
        let before = self.budget.held();
        let raw = self.build(access, object).await;
        // The attachments are in the message now.
        self.budget.back_to(before);
        let raw = raw?;
        let imported = mail.import_email(access.owner, Bytes::from(raw), new).await?;
        Ok(made(&imported))
    }

    /// Where a new email goes, and with which keywords and date: the same for `Email/set` and `Email/import`.
    fn new_email(&self, object: &Object) -> Result<NewEmail, String> {
        Ok(NewEmail {
            mailbox_ids: self.mailbox_set_of(object.get("mailboxIds"))?,
            keywords: object.get("keywords").map_or_else(|| Ok(Vec::new()), keyword_list)?,
            received_at: received_at(object.get("receivedAt"))?,
        })
    }

    /// A patch of keywords and mailboxes (RFC 8620, 5.3 and RFC 8621, 4.6); other properties are immutable.
    async fn update_email(&self, mail: &Mail, access: &Access, email: Uuid, patch: &Object) -> Result<(), SetError> {
        let account = access.owner;
        // What others may do depends on the mailboxes the email is in (KPR 0002, 12.2).
        let current = if access.owned {
            None
        } else {
            let info = mail.email(account, email).await?;
            if !crate::blob::readable(&info, access) {
                return Err(SetError::not_found());
            }
            Some(info)
        };
        let (mut add, mut remove, mut keywords) = (Vec::new(), Vec::new(), None);
        let mut mailboxes: Option<BTreeSet<Uuid>> = None;
        let mut mailbox_patch: Vec<(Uuid, bool)> = Vec::new();
        for (key, value) in patch {
            if key == "keywords" {
                keywords = Some(keyword_list(value).map_err(SetError::invalid)?);
            } else if let Some(keyword) = key.strip_prefix("keywords/") {
                let keyword = self::keyword(keyword).map_err(SetError::invalid)?;
                match value {
                    Value::Bool(true) => add.push(keyword),
                    Value::Null | Value::Bool(false) => remove.push(keyword),
                    _ => return Err(SetError::of("invalidPatch")),
                }
            } else if key == "mailboxIds" {
                mailboxes = Some(self.mailbox_set_of(Some(value)).map_err(SetError::invalid)?.into_iter().collect());
            } else if let Some(mailbox) = key.strip_prefix("mailboxIds/") {
                let mailbox = self.id(mailbox).ok_or_else(|| SetError::invalid(format!("no mailbox {mailbox}")))?;
                mailbox_patch.push((mailbox, value.as_bool() == Some(true)));
            } else {
                return Err(SetError::invalid(format!("{key} cannot be changed")));
            }
        }
        if let Some(info) = &current {
            let rights = email_rights(info, access);
            let before: BTreeSet<&str> = info.keywords.iter().map(String::as_str).collect();
            let changed: Vec<&str> = match &keywords {
                Some(keywords) => {
                    let after: BTreeSet<&str> = keywords.iter().map(Keyword::as_str).collect();
                    before.symmetric_difference(&after).copied().collect()
                }
                None => add.iter().chain(&remove).map(Keyword::as_str).collect(),
            };
            if let Some(keyword) = changed.iter().find(|keyword| !rights.contains(keyword_right(keyword))) {
                return Err(SetError::forbidden(format!("no right to change {keyword}")));
            }
        }
        if let Some(keywords) = keywords {
            mail.set_keywords(account, email, &keywords).await?;
        }
        if !add.is_empty() || !remove.is_empty() {
            mail.update_keywords(account, email, &add, &remove).await?;
        }
        if mailboxes.is_some() || !mailbox_patch.is_empty() {
            let mut set = match mailboxes {
                Some(set) => set,
                None => mail.email(account, email).await?.mailboxes.into_iter().map(|(id, _)| id).collect(),
            };
            for (mailbox, keep) in mailbox_patch {
                if keep {
                    set.insert(mailbox);
                } else {
                    set.remove(&mailbox);
                }
            }
            if let Some(info) = &current {
                let before: BTreeSet<Uuid> = info.mailboxes.iter().map(|(id, _)| *id).collect();
                let entering = set.difference(&before).find(|m| !access.mailbox(**m).contains(Rights::INSERT));
                let leaving =
                    before.difference(&set).find(|m| !access.mailbox(**m).contains(Rights::DELETE | Rights::EXPUNGE));
                if entering.is_some() || leaving.is_some() {
                    return Err(SetError::forbidden("no right to move the email there"));
                }
            }
            let set: Vec<Uuid> = set.into_iter().collect();
            mail.set_mailboxes(account, email, &set).await?;
        }
        Ok(())
    }

    /// Whether the caller may destroy an email: it may remove it from every mailbox it is in.
    async fn removable(&self, access: &Access, email: Uuid) -> Result<bool, MailError> {
        if access.owned {
            return Ok(true);
        }
        let info = self.jmap.mail().email(access.owner, email).await?;
        Ok(crate::blob::readable(&info, access)
            && info
                .mailboxes
                .iter()
                .all(|(mailbox, _)| access.mailbox(*mailbox).contains(Rights::DELETE | Rights::EXPUNGE)))
    }

    pub async fn email_import(&mut self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let Some(Value::Object(emails)) = args.get("emails") else {
            return Err(MethodError::invalid("emails is required"));
        };
        // An import is a set that only creates (RFC 8621, 4.8).
        let mut import = args.clone();
        import.retain(|key, _| key == "ifInState");
        import.insert("create".into(), Value::Object(emails.clone()));
        let (mut set, mail) = Set::of_mail(&import, account, self.jmap.mail()).await?;
        for (creation, object) in set.creates() {
            let result = self.import_email(&mail, &access, &object).await;
            set.created(&mut self.created, creation, result);
        }
        let mut responses = set.finish("Email/import", mail.state(account).await?)?;
        if let Some(response) = responses[0].1.as_object_mut() {
            response.retain(|key, _| !matches!(key.as_str(), "updated" | "notUpdated" | "destroyed" | "notDestroyed"));
        }
        Ok(responses)
    }

    async fn import_email(&self, mail: &Mail, access: &Access, object: &Object) -> Result<Value, SetError> {
        let blob = object.get("blobId").and_then(Value::as_str).unwrap_or_default();
        let blob = self.created_or(blob);
        let raw = self.jmap.blob_bytes(access, &blob).await.map_err(|error| match error {
            BlobError::TooLarge(why) => SetError::new("tooLarge", why),
            _ => SetError::of("blobNotFound").with("notFound", json!([blob])),
        })?;
        let mut new = self.new_email(object).map_err(SetError::invalid)?;
        if new.mailbox_ids.iter().any(|mailbox| !access.mailbox(*mailbox).contains(Rights::INSERT)) {
            return Err(SetError::forbidden("no right to add emails to these mailboxes"));
        }
        new.keywords = allowed_keywords(new.keywords, &new.mailbox_ids, access);
        // An app that stores mail it encrypted itself brings its summary encrypted too (KPR 0006, 5.2).
        let summary = match object.get("kernoid:encryptedSummary") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(|value| kernoid_codec::base64::STANDARD.decode(value).ok())
                    .ok_or_else(|| SetError::invalid("kernoid:encryptedSummary is base64"))?,
            ),
        };
        Ok(made(&mail.import_email_with(access.owner, raw, new, summary).await?))
    }
}

/// What is told of a new email.
fn made(imported: &Imported) -> Value {
    json!({
        "id": imported.id.to_string(),
        "blobId": BlobId::Email(imported.id).to_string(),
        "threadId": imported.thread_id.to_string(),
        "size": imported.size,
    })
}

/// The right a keyword needs (RFC 4314, 4): `s` for `$seen`, `t` for `$deleted`, `w` for the others.
fn keyword_right(keyword: &str) -> Rights {
    match keyword {
        Keyword::SEEN => Rights::SEEN,
        "$deleted" => Rights::DELETE,
        _ => Rights::WRITE,
    }
}

/// The caller's rights on an email: those of the mailboxes it is in, together.
fn email_rights(email: &EmailInfo, access: &Access) -> Rights {
    email.mailboxes.iter().fold(Rights::NONE, |rights, (mailbox, _)| rights | access.mailbox(*mailbox))
}

/// The keywords a new email keeps: those the caller may set in its mailboxes (IMAP `APPEND` drops the others).
fn allowed_keywords(keywords: Vec<Keyword>, mailboxes: &[Uuid], access: &Access) -> Vec<Keyword> {
    let rights = mailboxes.iter().fold(Rights::NONE, |rights, mailbox| rights | access.mailbox(*mailbox));
    keywords.into_iter().filter(|keyword| rights.contains(keyword_right(keyword.as_str()))).collect()
}
