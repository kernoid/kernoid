// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Email/set` and `Email/import` (RFC 8621, 4.6 and 4.8): new emails – composed from JSON, or imported from a blob –,
//! keywords and mailboxes changed, emails destroyed.

use std::collections::BTreeSet;

use bytes::Bytes;
use jiff::Timestamp;
use kernoid_mail::{Access, EmailInfo, Imported, Keyword, Mail, MailError, NewEmail, Rights};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    blob::{BlobError, BlobId},
    compose::bad,
    method::{Object, Set, SetError},
    request::{Context, MethodError, MethodResult},
};

/// A keyword a client sets or removes: `$deleted` is none (RFC 8621, 4.1.1: JMAP has no delete and expunge).
fn keyword(name: &str) -> Result<Keyword, SetError> {
    let keyword = Keyword::parse(name).map_err(|error| bad("keywords", format!("cannot have {name:?}: {error}")))?;
    if keyword.as_str() == Keyword::DELETED {
        return Err(bad(
            "keywords",
            "cannot have $deleted, which is IMAP's; destroy the email, or take it out of a mailbox",
        ));
    }
    Ok(keyword)
}

/// The keys of a set: an object whose values are all `true` (RFC 8621, 4.1.1).
fn members<'v>(property: &str, value: &'v Value) -> Result<impl Iterator<Item = &'v String>, SetError> {
    let map = value.as_object().filter(|map| map.values().all(|set| *set == true));
    map.map(Object::keys).ok_or_else(|| bad(property, "is an object whose values are true"))
}

fn keyword_list(value: &Value) -> Result<Vec<Keyword>, SetError> {
    members("keywords", value)?.map(|name| keyword(name)).collect()
}

fn received_at(value: Option<&Value>) -> Result<Option<Timestamp>, SetError> {
    let Some(value) = value.filter(|value| !value.is_null()) else { return Ok(None) };
    let date = value.as_str().and_then(|date| date.parse().ok());
    date.map(Some).ok_or_else(|| bad("receivedAt", "is a UTCDate"))
}

impl Context<'_> {
    fn mailbox_set_of(&self, value: Option<&Value>) -> Result<Vec<Uuid>, SetError> {
        let mailboxes = members("mailboxIds", value.unwrap_or(&Value::Null))?;
        mailboxes.map(|id| self.id(id).ok_or_else(|| bad("mailboxIds", format!("has {id}, which is none")))).collect()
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
        let mut new = self.new_email(object)?;
        if let Some(mailbox) = new.mailbox_ids.iter().find(|m| !access.mailbox(**m).contains(Rights::INSERT)) {
            return Err(bad("mailboxIds", format!("has {mailbox}, where you may not add emails")));
        }
        let kept = keep_allowed(&mut new, access);
        let before = self.budget.held();
        let raw = self.compose(access, object).await;
        // The attachments are in the message now.
        self.budget.back_to(before);
        let raw = raw?;
        let imported = mail.import_email(access.owner, Bytes::from(raw), new).await?;
        Ok(made(&imported, kept))
    }

    /// Where a new email goes, and with which keywords and date: the same for `Email/set` and `Email/import`.
    fn new_email(&self, object: &Object) -> Result<NewEmail, SetError> {
        Ok(NewEmail {
            mailbox_ids: self.mailbox_set_of(object.get("mailboxIds"))?,
            keywords: match object.get("keywords") {
                None | Some(Value::Null) => Vec::new(),
                Some(keywords) => keyword_list(keywords)?,
            },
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
                keywords = Some(keyword_list(value)?);
            } else if let Some(keyword) = key.strip_prefix("keywords/") {
                let keyword = self::keyword(keyword)?;
                match value {
                    Value::Bool(true) => add.push(keyword),
                    Value::Null | Value::Bool(false) => remove.push(keyword),
                    _ => return Err(SetError::of("invalidPatch")),
                }
            } else if key == "mailboxIds" {
                mailboxes = Some(self.mailbox_set_of(Some(value))?.into_iter().collect());
            } else if let Some(mailbox) = key.strip_prefix("mailboxIds/") {
                let mailbox = self.id(mailbox).ok_or_else(|| bad(key, "is no mailbox"))?;
                match value {
                    Value::Bool(keep) => mailbox_patch.push((mailbox, *keep)),
                    Value::Null => mailbox_patch.push((mailbox, false)),
                    _ => return Err(SetError::of("invalidPatch")),
                }
            } else {
                return Err(bad(key, "cannot be changed"));
            }
        }
        // A property and a part of it cannot change in one patch (RFC 8620, 5.3).
        if keywords.is_some() && !(add.is_empty() && remove.is_empty())
            || mailboxes.is_some() && !mailbox_patch.is_empty()
        {
            return Err(SetError::of("invalidPatch"));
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
        let known = ["blobId", "mailboxIds", "keywords", "receivedAt", "kernoid:encryptedSummary"];
        SetError::only(object, &known)?;
        let blob = object.get("blobId").and_then(Value::as_str).unwrap_or_default();
        let blob = self.created_or(blob);
        let raw = self.jmap.blob_bytes(access, &blob).await.map_err(|error| match error {
            BlobError::TooLarge(why) => SetError::new("tooLarge", why),
            _ => SetError::of("blobNotFound").with("notFound", json!([blob])),
        })?;
        let mut new = self.new_email(object)?;
        if new.mailbox_ids.iter().any(|mailbox| !access.mailbox(*mailbox).contains(Rights::INSERT)) {
            return Err(SetError::forbidden("no right to add emails to these mailboxes"));
        }
        let kept = keep_allowed(&mut new, access);
        // An app that stores mail it encrypted itself brings its summary encrypted too (KPR 0006, 5.2).
        let summary = match object.get("kernoid:encryptedSummary") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(|value| kernoid_codec::base64::STANDARD.decode(value).ok())
                    .ok_or_else(|| bad("kernoid:encryptedSummary", "is base64"))?,
            ),
        };
        Ok(made(&mail.import_email_with(access.owner, raw, new, summary).await?, kept))
    }
}

/// What is told of a new email: also its keywords, where they are not those asked for.
fn made(imported: &Imported, kept: Option<Value>) -> Value {
    let mut made = json!({
        "id": imported.id.to_string(),
        "blobId": BlobId::Email(imported.id).to_string(),
        "threadId": imported.thread_id.to_string(),
        "size": imported.size,
    });
    if let Some(kept) = kept {
        made["keywords"] = kept;
    }
    made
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

/// Leaves a new email the keywords the caller may set in its mailboxes (IMAP `APPEND` drops the others), and tells them
/// if some went.
fn keep_allowed(new: &mut NewEmail, access: &Access) -> Option<Value> {
    let rights = new.mailbox_ids.iter().fold(Rights::NONE, |rights, mailbox| rights | access.mailbox(*mailbox));
    let asked = new.keywords.len();
    new.keywords.retain(|keyword| rights.contains(keyword_right(keyword.as_str())));
    (new.keywords.len() < asked).then(|| new.keywords.iter().map(|k| (k.as_str().to_owned(), json!(true))).collect())
}
