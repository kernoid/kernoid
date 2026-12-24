// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Email/get` and `Email/parse` (RFC 8621, 4.2 and 4.9): what PostgreSQL holds of an email, and – for the body and
//! headers – the raw message, read with kernoid-mime.

use std::collections::BTreeMap;

use kernoid_mail::{AddressInfo, EmailInfo};
use kernoid_mime::{AddressList, Header, Kind, Mailbox, Message, PartRef};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    blob::{BlobError, BlobId, part_at, part_index},
    budget::{Budget, Exceeded},
    mailbox::mailbox_ids,
    method::{Found, Object, all_ids, ids, properties_or, respond},
    request::{Context, MethodError, MethodResult},
};

pub(crate) const PROPERTIES: [&str; 24] = [
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

pub(crate) const BODY_PROPERTIES: [&str; 10] =
    ["partId", "blobId", "size", "name", "type", "charset", "disposition", "cid", "language", "location"];

/// Properties only the raw message can answer.
fn needs_message(property: &str) -> bool {
    matches!(property, "bodyStructure" | "bodyValues" | "textBody" | "htmlBody" | "attachments" | "headers")
        || property.starts_with("header:")
}

/// How much of the body `Email/get` returns.
pub(crate) struct BodyOptions<'a> {
    /// What the answer holds is counted as it is made: a client may ask for one header in many forms.
    pub budget: &'a Budget,
    pub properties: Vec<String>,
    pub text: bool,
    pub html: bool,
    pub all: bool,
    pub max_bytes: usize,
}

impl<'a> BodyOptions<'a> {
    pub fn new(args: &Object, budget: &'a Budget) -> Result<Self, MethodError> {
        Ok(Self {
            budget,
            properties: properties_or(args, "bodyProperties", &BODY_PROPERTIES)?,
            text: args.get("fetchTextBodyValues").and_then(Value::as_bool).unwrap_or(false),
            html: args.get("fetchHTMLBodyValues").and_then(Value::as_bool).unwrap_or(false),
            all: args.get("fetchAllBodyValues").and_then(Value::as_bool).unwrap_or(false),
            max_bytes: args.get("maxBodyValueBytes").and_then(Value::as_u64).unwrap_or(0) as usize,
        })
    }
}

/// The addresses of a field; `null` without the field (RFC 8621, 4.1.2.3).
fn address_list(list: &[AddressInfo]) -> Value {
    if list.is_empty() {
        return Value::Null;
    }
    json!(list.iter().map(|address| json!({ "name": address.name, "email": address.email })).collect::<Vec<_>>())
}

fn mailboxes<'x>(mailboxes: impl Iterator<Item = &'x Mailbox>) -> Value {
    json!(
        mailboxes.filter_map(|addr| Some(json!({ "name": addr.name(), "email": addr.address()? }))).collect::<Vec<_>>()
    )
}

fn parsed_addresses(address: Option<AddressList>) -> Value {
    address.map_or(Value::Null, |address| mailboxes(address.mailboxes()))
}

fn text_list(list: Vec<String>) -> Value {
    if list.is_empty() { Value::Null } else { json!(list) }
}

fn nonempty(list: &[String]) -> Value {
    if list.is_empty() { Value::Null } else { json!(list) }
}

fn keywords(list: &[String]) -> Value {
    Value::Object(list.iter().map(|keyword| (keyword.clone(), Value::Bool(true))).collect())
}

/// A header's value as it is written, without the line break that ends it and without NUL (RFC 8621, 4.1.2.1).
fn raw_form(header: &Header<'_>) -> Value {
    let raw = String::from_utf8_lossy(header.raw_value()).replace('\0', "");
    let raw = raw.strip_suffix('\n').unwrap_or(&raw);
    json!(raw.strip_suffix('\r').unwrap_or(raw))
}

/// A header's value in one of the forms of RFC 8621, 4.1.2.
fn header_form(part: &PartRef<'_>, property: &str) -> Value {
    let mut pieces = property.splitn(4, ':').skip(1);
    let name = pieces.next().unwrap_or_default();
    let mut form = "asRaw";
    let mut all = false;
    for piece in pieces {
        if piece == "all" {
            all = true;
        } else {
            form = piece;
        }
    }
    let values: Vec<Value> = part
        .headers()
        .iter()
        .filter(|header| header.is(name))
        .map(|header| match form {
            "asRaw" => raw_form(&header),
            "asText" => json!(header.text()),
            "asAddresses" => mailboxes(header.addresses().mailboxes()),
            "asGroupedAddresses" => json!(
                header
                    .addresses()
                    .groups()
                    .into_iter()
                    .map(|(name, members)| json!({ "name": name, "addresses": mailboxes(members.into_iter()) }))
                    .collect::<Vec<_>>()
            ),
            "asMessageIds" => text_list(header.message_ids()),
            "asDate" => header.date().map_or(Value::Null, |date| json!(date.to_rfc3339())),
            "asURLs" => text_list(header.urls()),
            _ => Value::Null,
        })
        .collect();
    if all { json!(values) } else { values.into_iter().last().unwrap_or(Value::Null) }
}

/// One body part (RFC 8621, 4.1.4) with the properties asked for.
fn body_part(
    message: &Message<'_>,
    part: PartRef<'_>,
    email: Option<Uuid>,
    options: &BodyOptions<'_>,
) -> Result<Value, Exceeded> {
    let Some(index) = part_index(message, &part) else { return Ok(Value::Null) };
    let multipart = part.is_multipart();
    let mut out = Map::new();
    for property in &options.properties {
        let value = match property.as_str() {
            "partId" if !multipart => json!(index.to_string()),
            "blobId" if !multipart => email.map_or(Value::Null, |email| json!(BlobId::Part(email, index).to_string())),
            "size" => json!(part.decoded_len()),
            "headers" => headers(&part),
            "name" => json!(part.attachment_name()),
            "type" => json!(match part.content_type() {
                Some(kind) => format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or("plain")).to_lowercase(),
                None if multipart => "multipart/mixed".into(),
                None => "text/plain".into(),
            }),
            "charset" => match part.content_type().and_then(|kind| kind.attribute("charset")) {
                Some(charset) => json!(charset),
                None if part.is_text() => json!("us-ascii"),
                None => Value::Null,
            },
            "disposition" => json!(part.content_disposition().map(|disposition| disposition.ctype())),
            "cid" => json!(part.content_id()),
            "language" => text_list(part.content_language()),
            "location" => json!(part.content_location()),
            "subParts" if multipart => Value::Null,
            property if property.starts_with("header:") => header_form(&part, property),
            _ => continue,
        };
        options.budget.hold_value(&value)?;
        out.insert(property.clone(), value);
    }
    if multipart {
        let parts = part.children().map(|child| body_part(message, child, email, options));
        out.insert("subParts".into(), Value::Array(parts.collect::<Result<_, _>>()?));
    }
    Ok(Value::Object(out))
}

/// The text of a part for `bodyValues`, its lines ended by LF (RFC 8621, 4.1.4), cut at `max` bytes (on a character boundary) when `max` is set.
fn body_value(part: &PartRef<'_>, max: usize) -> Value {
    let (text, problems) = match part.kind() {
        Kind::Text | Kind::Html => part
            .text_checked()
            .map_or_else(|| (String::new(), true), |(text, problems)| (text.replace("\r\n", "\n"), problems)),
        _ => (String::new(), false),
    };
    let truncated = max > 0 && text.len() > max;
    let value = if truncated {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].to_owned()
    } else {
        text
    };
    json!({ "value": value, "isEncodingProblem": problems, "isTruncated": truncated })
}

/// The header fields of a part as written (RFC 8621, 4.1.3).
fn headers(part: &PartRef<'_>) -> Value {
    json!(
        part.headers()
            .iter()
            .map(|header| json!({
                "name": header.name(),
                "value": raw_form(&header),
            }))
            .collect::<Vec<_>>()
    )
}

/// The properties of an email that come from its raw message; `None` for one that is not known.
pub(crate) fn from_message(
    raw: &[u8],
    message: &Message<'_>,
    email: Option<Uuid>,
    property: &str,
    options: &BodyOptions<'_>,
) -> Result<Option<Value>, Exceeded> {
    let list = |parts: Vec<PartRef<'_>>| {
        let parts = parts.into_iter().map(|part| body_part(message, part, email, options));
        parts.collect::<Result<_, _>>().map(Value::Array)
    };
    let root = message.root();
    let value = match property {
        "bodyStructure" => body_part(message, root.root_part(), email, options)?,
        "textBody" => list(root.text_body())?,
        "htmlBody" => list(root.html_body())?,
        "attachments" => list(root.attachments())?,
        "headers" => headers(&root.root_part()),
        "bodyValues" => {
            let mut wanted: BTreeMap<usize, ()> = BTreeMap::new();
            let mut want = |parts: Vec<PartRef<'_>>| {
                wanted.extend(parts.iter().filter_map(|part| part_index(message, part)).map(|index| (index, ())));
            };
            if options.text || options.all {
                want(root.text_body());
            }
            if options.html || options.all {
                want(root.html_body());
            }
            Value::Object(
                wanted
                    .keys()
                    .filter_map(|index| {
                        let part = part_at(message, *index)?;
                        part.is_text().then(|| (index.to_string(), body_value(&part, options.max_bytes)))
                    })
                    .collect(),
            )
        }
        "messageId" => root.message_id().map_or(Value::Null, |id| json!([id])),
        "inReplyTo" => text_list(root.in_reply_to()),
        "references" => text_list(root.references()),
        "sender" => parsed_addresses(root.sender()),
        "from" => parsed_addresses(root.from()),
        "to" => parsed_addresses(root.to()),
        "cc" => parsed_addresses(root.cc()),
        "bcc" => parsed_addresses(root.bcc()),
        "replyTo" => parsed_addresses(root.reply_to()),
        "subject" => json!(root.subject()),
        "sentAt" => root.date().map_or(Value::Null, |date| json!(date.to_rfc3339())),
        "hasAttachment" => json!(root.has_attachments()),
        "preview" => {
            json!(root.body_preview(256).map(|preview| preview.split_whitespace().collect::<Vec<_>>().join(" ")))
        }
        "size" => json!(raw.len()),
        property if property.starts_with("header:") => header_form(&root.root_part(), property),
        _ => return Ok(None),
    };
    options.budget.hold_value(&value)?;
    Ok(Some(value))
}

/// The properties of a stored email.
fn email_object(
    info: &EmailInfo,
    properties: &[String],
    raw: Option<(&[u8], &Message<'_>)>,
    options: &BodyOptions<'_>,
) -> Result<Value, Exceeded> {
    let mut out = Map::new();
    for property in properties {
        let value = match property.as_str() {
            "id" => json!(info.id.to_string()),
            "blobId" => json!(BlobId::Email(info.id).to_string()),
            "threadId" => json!(info.thread_id.to_string()),
            "mailboxIds" => mailbox_ids(&info.mailboxes),
            "keywords" => keywords(&info.keywords),
            "size" => json!(info.size),
            "receivedAt" => json!(format!("{:.0}", info.received_at)),
            "messageId" => info.message_id.as_ref().map_or(Value::Null, |id| json!([id])),
            "inReplyTo" => nonempty(&info.in_reply_to),
            "references" => nonempty(&info.references),
            "sender" => address_list(&info.sender),
            "from" => address_list(&info.from),
            "to" => address_list(&info.to),
            "cc" => address_list(&info.cc),
            "bcc" => address_list(&info.bcc),
            "replyTo" => address_list(&info.reply_to),
            "subject" => json!(info.subject),
            "sentAt" => info.sent_at.map_or(Value::Null, |at| json!(format!("{:.0}", at))),
            "hasAttachment" => json!(info.has_attachment),
            "preview" => json!(info.preview),
            // kernoid's own (KPR 0006, 5.2): whether the message is end-to-end encrypted, and its summary encrypted to
            // the same keys.
            "kernoid:encrypted" => json!(info.encrypted),
            "kernoid:encryptedSummary" => info
                .encrypted_summary
                .as_deref()
                .map_or(Value::Null, |s| json!(kernoid_codec::base64::STANDARD.encode(s))),
            property => match raw {
                Some((raw, message)) => match from_message(raw, message, Some(info.id), property, options)? {
                    Some(value) => value,
                    None => continue,
                },
                None => continue,
            },
        };
        out.insert(property.clone(), value);
    }
    out.insert("id".into(), json!(info.id.to_string()));
    Ok(Value::Object(out))
}

impl Context<'_> {
    pub async fn email_get(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let mail = self.jmap.mail();
        let get = self.get(&args)?;
        let properties = get.properties_or(&PROPERTIES);
        let wanted = match get.ids {
            Some(ids) => ids,
            None => all_ids(mail.email_ids(account).await?)?,
        };
        let options = BodyOptions::new(&args, &self.budget)?;
        let parse = properties.iter().any(|property| needs_message(property));
        let resolved: Vec<(String, Option<Uuid>)> = wanted.into_iter().map(|id| (id.clone(), self.id(&id))).collect();
        let mut found = mail.emails(account, &resolved.iter().filter_map(|(_, id)| *id).collect::<Vec<_>>()).await?;
        // Others see the emails of mailboxes they may read, in the mailboxes they may see.
        if !access.owned {
            found.retain(|email| crate::blob::readable(email, &access));
            for email in &mut found {
                email.mailboxes.retain(|(mailbox, _)| access.mailbox(*mailbox).contains(kernoid_mail::Rights::LOOKUP));
            }
        }
        let mut answer = Found::default();
        for (asked, id) in resolved {
            let Some(info) = id.and_then(|id| found.iter().find(|info| info.id == id)) else {
                answer.not_found.push(asked);
                continue;
            };
            if parse {
                let raw = mail.raw_email(account, info.id).await?;
                let message =
                    Message::parse(&raw[..]).ok_or_else(|| MethodError::server_fail("an unparsable message"))?;
                answer.list.push(email_object(info, &properties, Some((&raw, &message)), &options)?);
            } else {
                answer.list.push(email_object(info, &properties, None, &options)?);
            }
        }
        answer.answer("Email/get", account, mail.state(account).await?)
    }

    pub async fn email_parse(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let blobs = ids(&args, "blobIds")?;
        let properties = properties_or(
            &args,
            "properties",
            &[
                "messageId",
                "inReplyTo",
                "references",
                "sender",
                "from",
                "to",
                "cc",
                "bcc",
                "replyTo",
                "subject",
                "sentAt",
                "hasAttachment",
                "preview",
                "bodyValues",
                "textBody",
                "htmlBody",
                "attachments",
            ],
        )?;
        let options = BodyOptions::new(&args, &self.budget)?;
        let (mut parsed, mut not_parsable, mut not_found) = (Map::new(), Vec::new(), Vec::new());
        for blob in blobs {
            let blob = self.created_or(&blob);
            let raw = match self.jmap.blob_bytes(&access, &blob).await {
                Ok(raw) => raw,
                Err(BlobError::TooLarge(_)) => {
                    not_parsable.push(blob);
                    continue;
                }
                Err(_) => {
                    not_found.push(blob);
                    continue;
                }
            };
            let Some(message) = Message::parse(&raw[..]) else {
                not_parsable.push(blob);
                continue;
            };
            let mut out = Map::new();
            for property in &properties {
                if let Some(value) = from_message(&raw, &message, None, property, &options)? {
                    out.insert(property.clone(), value);
                } else if matches!(
                    property.as_str(),
                    "id" | "threadId" | "mailboxIds" | "keywords" | "receivedAt" | "blobId"
                ) {
                    out.insert(property.clone(), if property == "blobId" { json!(blob) } else { Value::Null });
                }
            }
            parsed.insert(blob, Value::Object(out));
        }
        respond(
            "Email/parse",
            json!({ "accountId": account.to_string(), "parsed": parsed, "notParsable": not_parsable, "notFound": not_found }),
        )
    }
}
