// SPDX-License-Identifier: AGPL-3.0-or-later
//! The message of an `Email/set` create (RFC 8621, 4.6): header fields and body parts read from JSON, checked, and
//! written with kernoid-mime. What the message would not say as it was given is refused with the property's name –
//! nothing is left out.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use kernoid_mail::Access;
use kernoid_mime::{
    DateTime, MessageBuilder, Part,
    build::{Address, Value as Field},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    blob::BlobError,
    method::{Object, SetError},
    request::Context,
};

/// How deep multiparts nest, and how many parts an email has, multiparts included.
const MAX_DEPTH: usize = 16;
const MAX_PARTS: usize = 1000;
/// The longest line of a header (RFC 5322, 2.1.1).
const MAX_LINE: usize = 998;

/// The properties of an email that are a header field in one of its forms (RFC 8621, 4.1.2 and 4.1.3).
const CONVENIENT: [(&str, &str, Form); 11] = [
    ("sender", "Sender", Form::Addresses),
    ("from", "From", Form::Addresses),
    ("replyTo", "Reply-To", Form::Addresses),
    ("to", "To", Form::Addresses),
    ("cc", "Cc", Form::Addresses),
    ("bcc", "Bcc", Form::Addresses),
    ("subject", "Subject", Form::Text),
    ("sentAt", "Date", Form::Date),
    ("messageId", "Message-ID", Form::Ids),
    ("inReplyTo", "In-Reply-To", Form::Ids),
    ("references", "References", Form::Ids),
];
/// Where a new email goes, read by whoever stores it, and its body.
const OTHERS: [&str; 8] =
    ["mailboxIds", "keywords", "receivedAt", "bodyStructure", "bodyValues", "textBody", "htmlBody", "attachments"];

/// A property that cannot be as it was given: `at` is its name, or the path to a part of it.
pub(crate) fn bad(at: &str, why: impl std::fmt::Display) -> SetError {
    let property = if at.starts_with("header:") { at } else { at.split('/').next().unwrap_or(at) };
    SetError::invalid(format!("{at} {why}")).with("properties", json!([property]))
}

/// The forms of a header field (RFC 8621, 4.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Raw,
    Text,
    Addresses,
    Groups,
    Ids,
    Date,
    Urls,
}

impl Form {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "asRaw" => Self::Raw,
            "asText" => Self::Text,
            "asAddresses" => Self::Addresses,
            "asGroupedAddresses" => Self::Groups,
            "asMessageIds" => Self::Ids,
            "asDate" => Self::Date,
            "asURLs" => Self::Urls,
            _ => return None,
        })
    }

    /// Whether the field `name` (in lower case) may have this form.
    fn suits(self, name: &str) -> bool {
        match name {
            "subject" | "comments" | "keywords" | "list-id" => matches!(self, Self::Raw | Self::Text),
            "from" | "sender" | "reply-to" | "to" | "cc" | "bcc" | "resent-from" | "resent-sender"
            | "resent-reply-to" | "resent-to" | "resent-cc" | "resent-bcc" => {
                matches!(self, Self::Raw | Self::Addresses | Self::Groups)
            }
            "message-id" | "in-reply-to" | "references" | "resent-message-id" => matches!(self, Self::Raw | Self::Ids),
            "date" | "resent-date" => matches!(self, Self::Raw | Self::Date),
            "list-help" | "list-unsubscribe" | "list-subscribe" | "list-post" | "list-owner" | "list-archive" => {
                matches!(self, Self::Raw | Self::Urls)
            }
            "return-path" | "received" => self == Self::Raw,
            _ => true,
        }
    }

    /// `value` in this form; `None` for a field without content.
    fn read(self, at: &str, value: &Value) -> Result<Option<Field>, SetError> {
        Ok(match self {
            Self::Raw => {
                let raw = text(at, value)?;
                let mut lines = raw.strip_suffix("\r\n").unwrap_or(raw).split("\r\n");
                let whole = |line: &str| {
                    line.len() < MAX_LINE - at.len() && line.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
                };
                if !(lines.next().is_some_and(whole)
                    && lines.all(|line| whole(line) && line.starts_with([' ', '\t']) && !line.trim().is_empty()))
                {
                    return Err(bad(at, "is ASCII in lines that are folded and not too long; asText encodes text"));
                }
                Some(Field::Raw(raw.to_owned()))
            }
            Self::Text => Some(Field::Text(text(at, value)?.to_owned())),
            Self::Addresses => {
                let list = addresses(at, value)?;
                (!list.is_empty()).then_some(Field::Addresses(list))
            }
            Self::Groups => {
                let mut groups = Vec::new();
                for (i, group) in list(at, value)?.iter().enumerate() {
                    let at = format!("{at}/{i}");
                    let group = object(&at, group, &["name", "addresses"])?;
                    let members =
                        addresses(&format!("{at}/addresses"), group.get("addresses").unwrap_or(&Value::Null))?;
                    let name = optional_text(&format!("{at}/name"), group.get("name"))?;
                    groups.push((name.map(str::to_owned), members));
                }
                (!groups.is_empty()).then_some(Field::Groups(groups))
            }
            Self::Ids => {
                let ids = texts(at, value)?;
                if let Some(id) = ids.iter().find(|id| !is_id(id)) {
                    return Err(bad(
                        at,
                        format!("holds message ids without angle brackets and white space, not {id:?}"),
                    ));
                }
                (!ids.is_empty()).then_some(Field::Ids(ids))
            }
            Self::Date => {
                let date = text(at, value)?;
                let read = date.parse::<jiff::Timestamp>().ok().and_then(|_| kernoid_mime::date::parse(date));
                Some(Field::Date(read.ok_or_else(|| bad(at, "is a date with its time and zone (RFC 3339)"))?))
            }
            Self::Urls => {
                let urls = texts(at, value)?;
                if let Some(url) = urls.iter().find(|url| !is_id(url) || !url.is_ascii()) {
                    return Err(bad(at, format!("holds URLs, not {url:?}")));
                }
                (!urls.is_empty()).then_some(Field::Urls(urls))
            }
        })
    }
}

/// Whether `id` stays what it is between angle brackets.
fn is_id(id: &str) -> bool {
    !id.is_empty() && !id.contains(|c: char| c == '>' || c.is_whitespace() || c.is_control())
}

fn text<'v>(at: &str, value: &'v Value) -> Result<&'v str, SetError> {
    value.as_str().ok_or_else(|| bad(at, "is a string"))
}

fn optional_text<'v>(at: &str, value: Option<&'v Value>) -> Result<Option<&'v str>, SetError> {
    value.filter(|value| !value.is_null()).map(|value| text(at, value)).transpose()
}

fn list<'v>(at: &str, value: &'v Value) -> Result<&'v [Value], SetError> {
    value.as_array().map(Vec::as_slice).ok_or_else(|| bad(at, "is a list"))
}

fn texts(at: &str, value: &Value) -> Result<Vec<String>, SetError> {
    list(at, value)?.iter().map(|item| text(at, item).map(str::to_owned)).collect()
}

/// An object with no other members than `known`.
fn object<'v>(at: &str, value: &'v Value, known: &[&str]) -> Result<&'v Object, SetError> {
    let object = value.as_object().ok_or_else(|| bad(at, "is an object"))?;
    match object.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => Err(bad(&format!("{at}/{key}"), "is not known")),
        None => Ok(object),
    }
}

fn addresses(at: &str, value: &Value) -> Result<Vec<Address>, SetError> {
    let mut out = Vec::new();
    for (i, entry) in list(at, value)?.iter().enumerate() {
        let at = format!("{at}/{i}");
        let entry = object(&at, entry, &["name", "email"])?;
        let name = optional_text(&format!("{at}/name"), entry.get("name"))?.filter(|name| !name.trim().is_empty());
        let email = entry.get("email").ok_or_else(|| bad(&at, "needs email"))?;
        let email = text(&format!("{at}/email"), email)?.trim();
        let parts = |c: char| c.is_control() || (!email.starts_with('"') && "<>,; ".contains(c));
        if email.contains(parts) || (email.is_empty() && name.is_none()) {
            return Err(bad(&format!("{at}/email"), "is not one address"));
        }
        out.push(Address::new(name.map(str::to_owned), email));
    }
    Ok(out)
}

/// The header fields given for an email or one of its parts, and which they are, so that none is given twice.
#[derive(Debug, Default)]
struct Fields {
    named: BTreeSet<String>,
    list: Vec<(String, Field)>,
}

impl Fields {
    /// Takes the field `name` for the property `at`.
    fn claim(&mut self, at: &str, name: &str) -> Result<(), SetError> {
        if self.named.insert(name.to_ascii_lowercase()) {
            Ok(())
        } else {
            Err(bad(at, format!("gives the header field {name} a second time")))
        }
    }

    /// A `header:Name[:asForm][:all]` property (RFC 8621, 4.1.3): the field's name in lower case and its values.
    fn read(&mut self, at: &str, property: &str, value: &Value) -> Result<(String, Vec<Field>), SetError> {
        let mut pieces = property.split(':').skip(1).peekable();
        let name = pieces.next().unwrap_or_default();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) || name.len() > 100 {
            return Err(bad(at, "names no header field"));
        }
        let form = pieces.peek().and_then(|form| Form::parse(form));
        if form.is_some() {
            pieces.next();
        }
        let all = pieces.next_if_eq(&"all").is_some();
        if pieces.next().is_some() {
            return Err(bad(at, "is no form of a header field"));
        }
        let (form, lower) = (form.unwrap_or(Form::Raw), name.to_ascii_lowercase());
        if !form.suits(&lower) {
            return Err(bad(at, format!("is no form of {name}")));
        }
        let values: Vec<Field> = match value {
            Value::Null if !all => Vec::new(),
            value if !all => form.read(at, value)?.into_iter().collect(),
            value => {
                let values = list(at, value)?.iter().map(|value| form.read(at, value));
                values.collect::<Result<Vec<_>, _>>()?.into_iter().flatten().collect()
            }
        };
        let once = lower == "content-type" || CONVENIENT.iter().any(|(_, field, _)| field.eq_ignore_ascii_case(&lower));
        if once && values.len() > 1 {
            return Err(bad(at, "is there once at most"));
        }
        if !values.is_empty() {
            self.claim(at, name)?;
        }
        Ok((lower, values))
    }

    fn add(&mut self, property: &str, values: Vec<Field>) {
        let name = property.split(':').nth(1).unwrap_or_default();
        self.list.extend(values.into_iter().map(|value| (name.to_owned(), value)));
    }
}

/// The header fields of the email.
fn header(email: &Object) -> Result<Vec<(String, Field)>, SetError> {
    let mut fields = Fields::default();
    for (property, name, form) in CONVENIENT {
        let Some(value) = email.get(property).filter(|value| !value.is_null()) else { continue };
        if let Some(field) = form.read(property, value)? {
            fields.claim(property, name)?;
            if matches!(&field, Field::Ids(ids) if name == "Message-ID" && ids.len() > 1) {
                return Err(bad(property, "is one id: a message has one"));
            }
            fields.list.push((name.to_owned(), field));
        }
    }
    for (property, value) in email {
        if !property.starts_with("header:") {
            if !OTHERS.contains(&property.as_str()) && !CONVENIENT.iter().any(|(name, ..)| name == property) {
                return Err(bad(property, "cannot be set"));
            }
            continue;
        }
        let (name, values) = fields.read(property, property, value)?;
        if name.starts_with("content-") {
            return Err(bad(property, "belongs to a body part"));
        }
        if name == "mime-version" {
            return Err(bad(property, "is the server's to write"));
        }
        fields.add(property, values);
    }
    Ok(fields.list)
}

/// What a part of the body holds.
#[derive(Debug)]
enum Content {
    Text(String),
    /// The blob of this number.
    Blob(usize),
    Parts(Vec<Node>),
}

/// A part of the body before its blob is there.
#[derive(Debug)]
struct Node {
    media_type: String,
    parameters: Vec<(String, String)>,
    name: Option<String>,
    disposition: Option<String>,
    cid: Option<String>,
    fields: Vec<(String, Field)>,
    content: Content,
}

impl Node {
    fn multipart(subtype: &str, parts: Vec<Self>) -> Self {
        Self::of(format!("multipart/{subtype}"), Content::Parts(parts))
    }

    fn of(media_type: String, content: Content) -> Self {
        Self {
            media_type,
            parameters: Vec::new(),
            name: None,
            disposition: None,
            cid: None,
            fields: Vec::new(),
            content,
        }
    }

    /// Whether the HTML body shows it.
    fn is_shown(&self) -> bool {
        self.cid.is_some() && self.disposition.as_deref().is_some_and(|kind| kind.eq_ignore_ascii_case("inline"))
    }

    fn into_part(self, blobs: &mut [Bytes]) -> Part {
        let mut part = match self.content {
            Content::Text(text) => Part::text(self.media_type, text),
            Content::Blob(blob) => Part::binary(self.media_type, std::mem::take(&mut blobs[blob])),
            Content::Parts(parts) => {
                let parts = parts.into_iter().map(|part| part.into_part(blobs)).collect();
                Part::new(self.media_type, kernoid_mime::Body::Multipart(parts))
            }
        };
        for (name, value) in self.parameters {
            part = part.parameter(name, value);
        }
        part = match (self.disposition, self.name) {
            (Some(kind), name) => part.disposition(kind, name),
            (None, Some(name)) => part.named(name),
            (None, None) => part,
        };
        if let Some(cid) = self.cid {
            part = part.content_id(cid);
        }
        self.fields.into_iter().fold(part, |part, (name, value)| part.field(name, value))
    }
}

/// What a list or a structure of parts is given for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Structure,
    Root,
    /// The only part of `textBody` or `htmlBody`, of this type.
    Body(&'static str),
    Attachment,
}

/// Reads the body of an email.
struct Parts<'v> {
    values: BTreeMap<&'v str, &'v str>,
    used: BTreeSet<&'v str>,
    /// The blobs the parts take, once for each part.
    blobs: Vec<&'v str>,
    count: usize,
    /// The bytes of `values` the parts copy.
    copied: usize,
}

fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

fn is_media_type(text: &str) -> bool {
    text.split_once('/').is_some_and(|(kind, subtype)| is_token(kind) && is_token(subtype))
}

fn is_kind(media_type: &str, kind: &str) -> bool {
    media_type.split('/').next().is_some_and(|found| found.eq_ignore_ascii_case(kind))
}

impl<'v> Parts<'v> {
    fn new(values: Option<&'v Value>) -> Result<Self, SetError> {
        let mut read = BTreeMap::new();
        if let Some(values) = values.filter(|values| !values.is_null()) {
            for (id, value) in values.as_object().ok_or_else(|| bad("bodyValues", "is an object"))? {
                let at = format!("bodyValues/{id}");
                let value = object(&at, value, &["value", "isEncodingProblem", "isTruncated"])?;
                for flag in ["isEncodingProblem", "isTruncated"] {
                    if value.get(flag).is_some_and(|set| set != false) {
                        return Err(bad(&format!("{at}/{flag}"), "is false for text to write"));
                    }
                }
                let text = text(&at, value.get("value").ok_or_else(|| bad(&at, "needs value"))?)?;
                read.insert(id.as_str(), text);
            }
        }
        Ok(Self { values: read, used: BTreeSet::new(), blobs: Vec::new(), count: 0, copied: 0 })
    }

    /// The body: `bodyStructure`, or text, HTML and attachments put together.
    fn body(&mut self, email: &'v Object) -> Result<Node, SetError> {
        let given = |property: &str| email.get(property).filter(|value| !value.is_null());
        let body = if let Some(structure) = given("bodyStructure") {
            if let Some(other) = ["textBody", "htmlBody", "attachments"].into_iter().find(|p| given(p).is_some()) {
                return Err(bad(other, "cannot be given with bodyStructure"));
            }
            self.part("bodyStructure", structure, Role::Root, 0)?
        } else {
            let mut only = |property: &str, kind| -> Result<Option<Node>, SetError> {
                let Some(value) = given(property) else { return Ok(None) };
                match list(property, value)? {
                    [part] => self.part(&format!("{property}/0"), part, Role::Body(kind), 0).map(Some),
                    _ => Err(bad(property, format!("has exactly one part, of type {kind}"))),
                }
            };
            let (text, html) = (only("textBody", "text/plain")?, only("htmlBody", "text/html")?);
            let mut attachments = Vec::new();
            if let Some(value) = given("attachments") {
                for (i, part) in list("attachments", value)?.iter().enumerate() {
                    attachments.push(self.part(&format!("attachments/{i}"), part, Role::Attachment, 0)?);
                }
            }
            assemble(text, html, attachments)
        };
        match self.values.keys().find(|id| !self.used.contains(*id)) {
            Some(id) => Err(bad(&format!("bodyValues/{id}"), "belongs to no part")),
            None => Ok(body),
        }
    }

    fn part(&mut self, at: &str, value: &'v Value, role: Role, depth: usize) -> Result<Node, SetError> {
        self.count += 1;
        if self.count > MAX_PARTS {
            return Err(bad(at, format!("is one too many: an email has at most {MAX_PARTS} parts")));
        }
        if depth > MAX_DEPTH {
            return Err(bad(at, format!("is too deep: parts nest at most {MAX_DEPTH} times")));
        }
        let part = value.as_object().ok_or_else(|| bad(at, "is an object"))?;
        let path = |property: &str| format!("{at}/{property}");
        let given = |property: &str| part.get(property).filter(|value| !value.is_null());
        let string = |property: &str| optional_text(&path(property), part.get(property));
        let (part_id, blob_id, sub_parts) = (string("partId")?, string("blobId")?, given("subParts"));

        let mut fields = Fields::default();
        let (mut media_type, mut parameters, mut disposition, mut name) = (None, Vec::new(), None, None);
        for (property, value) in part {
            let here = path(property);
            match property.as_str() {
                "partId" | "blobId" | "subParts" | "type" | "charset" | "name" | "disposition" | "cid" | "language"
                | "location" => {}
                // The size of a blob is what it is.
                "size" if value.is_null() || (blob_id.is_some() && value.is_u64()) => {}
                property if property.starts_with("header:") => {
                    let (field, mut values) = fields.read(&here, property, value)?;
                    if field == "content-transfer-encoding" {
                        return Err(bad(&here, "is the server's to choose"));
                    }
                    if field == "mime-version" {
                        return Err(bad(&here, "is the server's to write"));
                    }
                    // These two carry properties of the part and are written with them.
                    if !values.is_empty() && matches!(field.as_str(), "content-type" | "content-disposition") {
                        let Some(Field::Raw(raw)) = values.pop() else {
                            return Err(bad(&here, "is given as it is written: asRaw"));
                        };
                        let with_subtype = field == "content-type";
                        let read = kernoid_mime::params::parse(&raw, with_subtype).filter(|_| values.is_empty());
                        let read = read.ok_or_else(|| bad(&here, "cannot be read"))?;
                        if with_subtype {
                            media_type = Some(read.media_type());
                            parameters = read.attributes().map(|(n, v)| (n.to_owned(), v.to_owned())).collect();
                        } else {
                            disposition = Some(read.ctype().to_owned());
                            name = read.attribute("filename").map(str::to_owned);
                            if read.attributes().any(|(name, _)| !name.eq_ignore_ascii_case("filename")) {
                                return Err(bad(&here, "has no other parameters than filename"));
                            }
                        }
                        continue;
                    }
                    fields.add(property, values);
                }
                _ => return Err(bad(&here, "cannot be set")),
            }
        }

        if let Some(given) = string("type")? {
            fields.claim(&path("type"), "Content-Type")?;
            media_type = Some(given.to_owned());
        }
        let default = match role {
            Role::Body(kind) => kind,
            _ if sub_parts.is_some() => "multipart/mixed",
            _ if part_id.is_some() => "text/plain",
            _ => "application/octet-stream",
        };
        let media_type = media_type.unwrap_or_else(|| default.to_owned());
        let (is_text, is_multipart) = (is_kind(&media_type, "text"), is_kind(&media_type, "multipart"));
        if !is_media_type(&media_type) {
            return Err(bad(&path("type"), "is a media type"));
        }
        if let Role::Body(kind) = role
            && !media_type.eq_ignore_ascii_case(kind)
        {
            return Err(bad(&path("type"), format!("is {kind} here")));
        }
        for (parameter, _) in &parameters {
            if !is_token(parameter) || parameter.eq_ignore_ascii_case("boundary") {
                return Err(bad(&path("header:Content-Type"), format!("cannot have the parameter {parameter}")));
            }
        }
        let has = |parameters: &[(String, String)], name: &str| {
            parameters.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, value)| value.clone())
        };
        if let Some(charset) = string("charset")? {
            if part_id.is_some() || is_multipart {
                return Err(bad(&path("charset"), "is given for a blob only"));
            }
            if !is_token(charset) || has(&parameters, "charset").is_some() {
                return Err(bad(&path("charset"), "is the name of one charset"));
            }
            parameters.push(("charset".into(), charset.to_owned()));
        }
        if part_id.is_some() && has(&parameters, "charset").is_some_and(|c| !c.eq_ignore_ascii_case("utf-8")) {
            return Err(bad(&path("header:Content-Type"), "has the charset utf-8: that of what is given as a value"));
        }

        if let Some(kind) = string("disposition")? {
            fields.claim(&path("disposition"), "Content-Disposition")?;
            if !is_token(kind) {
                return Err(bad(&path("disposition"), "is a word, such as inline or attachment"));
            }
            disposition = Some(kind.to_owned());
        } else if disposition.is_none() && role == Role::Attachment {
            disposition = Some("attachment".to_owned());
        }
        if disposition.as_deref().is_some_and(|kind| !is_token(kind)) {
            return Err(bad(&path("header:Content-Disposition"), "cannot be read"));
        }
        if let Some(given) = string("name")? {
            if name.is_some() || has(&parameters, "name").is_some() {
                return Err(bad(&path("name"), "is given a second time"));
            }
            if given.contains(char::is_control) {
                return Err(bad(&path("name"), "is one line"));
            }
            name = Some(given.to_owned());
        }
        let cid = string("cid")?;
        if let Some(cid) = cid {
            fields.claim(&path("cid"), "Content-ID")?;
            if !is_id(cid) || !cid.is_ascii() {
                return Err(bad(&path("cid"), "is an id without angle brackets and white space"));
            }
        }
        if let Some(languages) = given("language") {
            let here = path("language");
            let languages = texts(&here, languages)?;
            if languages
                .iter()
                .any(|tag| tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            {
                return Err(bad(&here, "is a list of language tags"));
            }
            if !languages.is_empty() {
                fields.claim(&here, "Content-Language")?;
                fields.list.push(("Content-Language".into(), Field::Text(languages.join(", "))));
            }
        }
        if let Some(location) = string("location")? {
            fields.claim(&path("location"), "Content-Location")?;
            if !is_id(location) || !location.is_ascii() {
                return Err(bad(&path("location"), "is a URL"));
            }
            fields.list.push(("Content-Location".into(), Field::Raw(location.to_owned())));
        }

        let content = match (part_id, blob_id, sub_parts) {
            (None, None, Some(parts)) if is_multipart => {
                if role != Role::Root && role != Role::Structure {
                    return Err(bad(&path("subParts"), "belongs into bodyStructure"));
                }
                let mut read = Vec::new();
                for (i, part) in list(&path("subParts"), parts)?.iter().enumerate() {
                    read.push(self.part(&format!("{at}/subParts/{i}"), part, Role::Structure, depth + 1)?);
                }
                if read.is_empty() {
                    return Err(bad(&path("subParts"), "has at least one part"));
                }
                Content::Parts(read)
            }
            _ if is_multipart || sub_parts.is_some() => {
                return Err(bad(at, "is either a multipart with subParts or a part with partId or blobId"));
            }
            (Some(id), None, None) => {
                let (id, text) =
                    self.values.get_key_value(id).ok_or_else(|| bad(&path("partId"), "has no bodyValue"))?;
                if !is_text {
                    return Err(bad(&path("type"), "is of text for a bodyValue; other content is a blob"));
                }
                self.used.insert(id);
                self.copied = self.copied.saturating_add(text.len());
                Content::Text((*text).to_owned())
            }
            (None, Some(blob), None) => {
                self.blobs.push(blob);
                Content::Blob(self.blobs.len() - 1)
            }
            _ => return Err(bad(at, "needs either partId or blobId")),
        };
        let cid = cid.map(str::to_owned);
        Ok(Node { media_type, parameters, name, disposition, cid, fields: fields.list, content })
    }
}

/// Text, HTML with what it shows, and attachments as one body; without any of them empty text.
fn assemble(text: Option<Node>, html: Option<Node>, attachments: Vec<Node>) -> Node {
    let (shown, attached): (Vec<_>, Vec<_>) =
        attachments.into_iter().partition(|part| html.is_some() && part.is_shown());
    let html = html.map(|html| {
        if shown.is_empty() { html } else { Node::multipart("related", std::iter::once(html).chain(shown).collect()) }
    });
    let content = match (text, html) {
        (Some(text), Some(html)) => Some(Node::multipart("alternative", vec![text, html])),
        (text, html) => text.or(html),
    };
    match content {
        Some(content) if attached.is_empty() => content,
        None if attached.is_empty() => Node::of("text/plain".into(), Content::Text(String::new())),
        content => Node::multipart("mixed", content.into_iter().chain(attached).collect()),
    }
}

impl Context<'_> {
    /// The raw message for an `Email/set` create. What it holds of blobs and values draws on the request's budget; the
    /// caller gives it back.
    pub(crate) async fn compose(&self, access: &Access, email: &Object) -> Result<Vec<u8>, SetError> {
        let fields = header(email)?;
        let mut parts = Parts::new(email.get("bodyValues"))?;
        let body = parts.body(email)?;
        self.budget.hold(parts.copied)?;
        // The fields of the outermost part are in the header of the email.
        let mut given = fields.iter().map(|(name, _)| name);
        if let Some(name) = given.find(|name| body.fields.iter().any(|(field, _)| field.eq_ignore_ascii_case(name))) {
            return Err(bad("bodyStructure", format!("gives the header field {name} a second time")));
        }
        let has = |name: &str| fields.iter().chain(&body.fields).any(|(field, _)| field.eq_ignore_ascii_case(name));
        let mut builder = MessageBuilder::new();
        if !has("Date") {
            builder = builder.date(DateTime::now());
        }
        if !has("Message-ID") {
            builder = builder.message_id(format!("{}@kernoid", Uuid::now_v7()));
        }
        builder = fields.into_iter().fold(builder, |builder, (name, value)| builder.field(name, value));

        // RFC 8621, 4.6: `maxSizeAttachmentsPerEmail`, counted with every copy of the same blob.
        let limit = self.jmap.mail().max_message_size();
        let (mut blobs, mut missing, mut attached) = (Vec::new(), Vec::new(), 0u64);
        for blob in parts.blobs {
            let content = match self.jmap.blob_bytes(access, &self.created_or(blob)).await {
                Ok(content) => content,
                Err(BlobError::TooLarge(why)) => return Err(SetError::new("tooLarge", format!("{blob}: {why}"))),
                Err(BlobError::NotFound | BlobError::Forbidden) => {
                    if !missing.contains(&blob) {
                        missing.push(blob);
                    }
                    continue;
                }
                Err(other) => return Err(SetError::internal(&other)),
            };
            attached += content.len() as u64;
            if attached > limit {
                return Err(SetError::new(
                    "tooLarge",
                    format!("the attachments of an email have at most {limit} bytes"),
                ));
            }
            self.budget.hold(content.len())?;
            blobs.push(content);
        }
        if !missing.is_empty() {
            return Err(SetError::of("blobNotFound").with("notFound", json!(missing)));
        }
        Ok(builder.body(body.into_part(&mut blobs)).write())
    }
}
