// SPDX-License-Identifier: AGPL-3.0-or-later
//! What is attached to events and tasks, and the pictures of contacts (KPR 0004, 20): contents of any size in object
//! storage, named in an object's text by a URI of kernoid's own – [`reference()`] – in the place where another one
//! would stand.
//!
//! **The text is what counts.** Every write of an object counts anew what its text names, in the same transaction and
//! under the store's row. A content is stored first ([`Groupware::store_attachment`]) and belongs to nobody until an
//! object names it; from then on it counts against the store's quota, once, and it goes with the last object that names
//! it. Two accounts may share the parts of a content ([`Groupware::take_attachment`]), never the row.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use bytes::Bytes;
use futures_util::Stream;
use jiff::Timestamp;
use kernoid_mail::{Recipient, StoreChange};
use kernoid_pim::{Component, Property, ical, vcard};
use kernoid_store::{
    BlobError, garbage,
    parts::{self, Stored},
};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Groupware, GroupwareError, Level, Result, Viewer, contact_path, event_path, scheduling::ItipMessage};

/// Most attachments one object names.
pub const MAX_ATTACHMENTS: usize = 20;

/// The most bytes of contents that go out in one invitation (KPR 0004, 20).
const MAX_SENT: u64 = 5 * 1024 * 1024;

/// The largest object that is taken with contents in it, which go into object storage where they are too large for its
/// text ([`Groupware::received`]).
pub const MAX_RECEIVED: usize = 8 * 1024 * 1024;

/// The scheme of the URI that names a content in a stored object. It is never sent: each protocol above puts its own
/// address in its place.
const SCHEME: &str = "kernoid-blob:";

/// The properties whose value may name a content.
const NAMING: [&str; 7] = ["ATTACH", "IMAGE", "LINK", "URL", "PHOTO", "LOGO", "SOUND"];

/// A content that events, tasks or contacts of an account name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub id: Uuid,
    pub account: Uuid,
    pub media_type: String,
    pub size: u64,
    tenant: Uuid,
    prefix: String,
    stored: Stored,
}

/// The kinds of objects whose attachments are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachedTo {
    pub events: bool,
    pub tasks: bool,
    pub contacts: bool,
}

impl AttachedTo {
    pub const ANY: Self = Self { events: true, tasks: true, contacts: true };
    /// What a login for tasks alone reaches (KPR 0004, 13.6).
    pub const TASKS: Self = Self { events: false, tasks: true, contacts: false };
}

/// The object whose text is counted.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Object {
    Event(Uuid),
    Contact(Uuid),
}

impl Object {
    fn ids(self) -> (Option<Uuid>, Option<Uuid>) {
        match self {
            Self::Event(id) => (Some(id), None),
            Self::Contact(id) => (None, Some(id)),
        }
    }
}

/// The URI that names a content in an object's text.
pub fn reference(id: Uuid) -> String {
    format!("{SCHEME}{id}")
}

/// The content a URI names, if it is one of kernoid's.
pub fn referenced(uri: &str) -> Option<Uuid> {
    uri.trim().strip_prefix(SCHEME).and_then(|id| Uuid::parse_str(id).ok())
}

/// The content a property names. Texts may say what they like: only what holds a URI names one.
pub fn named_by(property: &Property) -> Option<Uuid> {
    if NAMING.iter().any(|name| property.is(name)) { referenced(&property.value) } else { None }
}

/// The contents an iCalendar object names – in its events and tasks, not in their alarms, which each person has of
/// their own.
fn named_in(object: &Component) -> BTreeSet<Uuid> {
    object.schedulable().flat_map(|component| &component.properties).filter_map(named_by).collect()
}

/// The contents an iCalendar object or a vCard names.
pub fn named(text: &str) -> BTreeSet<Uuid> {
    // Most name none, and reading them again is saved. A line may be folded within the scheme.
    if !text.contains("kernoid") && !text.contains("\n ") && !text.contains("\n\t") {
        return BTreeSet::new();
    }
    if let Ok(object) = ical::parse(text) {
        return named_in(&object);
    }
    let cards = vcard::parse_all(text).unwrap_or_default();
    cards.iter().flat_map(|card| &card.properties).filter_map(named_by).collect()
}

/// How a property is written where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Calendar,
    /// vCard 3.0, and what came before it.
    Card3,
    Card4,
}

/// Calls `change` with each property of an object that may name or hold a content – not those of alarms – and leaves out
/// those it answers `false` for; `None` for a text that is neither iCalendar nor vCard.
fn every(text: &str, mut change: impl FnMut(&mut Property, Format) -> bool) -> Option<String> {
    let naming = |property: &Property| NAMING.iter().any(|name| property.is(name));
    if let Ok(mut object) = ical::parse(text) {
        for component in object.schedulable_mut() {
            component.properties.retain_mut(|property| !naming(property) || change(property, Format::Calendar));
        }
        return Some(object.to_string());
    }
    let mut cards = vcard::parse_all(text).ok()?;
    let mut out = String::new();
    for card in &mut cards {
        let format = if card.version == vcard::Version::V4_0 { Format::Card4 } else { Format::Card3 };
        card.properties.retain_mut(|property| !naming(property) || change(property, format));
        out.push_str(&card.to_string());
    }
    Some(out)
}

/// Shows `look` the properties [`every`] changes, in the same order.
fn each(text: &str, mut look: impl FnMut(&Property, Format)) {
    let naming = |property: &&Property| NAMING.iter().any(|name| property.is(name));
    if let Ok(object) = ical::parse(text) {
        for component in object.schedulable() {
            component.properties.iter().filter(naming).for_each(|property| look(property, Format::Calendar));
        }
        return;
    }
    for card in vcard::parse_all(text).unwrap_or_default() {
        let format = if card.version == vcard::Version::V4_0 { Format::Card4 } else { Format::Card3 };
        card.properties.iter().filter(naming).for_each(|property| look(property, format));
    }
}

/// Whether an object has a property that may name or hold a content.
pub fn may_hold(text: &str) -> bool {
    let mut any = false;
    each(text, |_, _| any = true);
    any
}

/// An iCalendar object or a vCard with other properties in the place of those that name contents – as `change` leaves
/// them, or without them where it answers `false`; `None` if it names none.
pub(crate) fn rewritten(text: &str, mut change: impl FnMut(&mut Property, Uuid, Format) -> bool) -> Option<String> {
    if named(text).is_empty() {
        return None;
    }
    every(text, |property, format| match named_by(property) {
        Some(id) => change(property, id, format),
        None => true,
    })
}

/// An object without what names contents: a text from outside names none of ours.
pub(crate) fn without(text: &str) -> Option<String> {
    rewritten(text, |_, _, _| false)
}

/// A property with the content in it, as its format has it (RFC 5545, 3.8.1.1; RFC 2426, 3.1.4; RFC 6350, 6.2.4).
fn embed(property: &mut Property, content: &[u8], media_type: &str, format: Format) {
    let data = kernoid_codec::base64::STANDARD.encode(content);
    property.remove_param("VALUE");
    match format {
        Format::Calendar => {
            if !property.is("ATTACH") && !property.is("IMAGE") {
                // A LINK holds no content.
                property.name = "ATTACH".into();
                property.remove_param("LINKREL");
            }
            property.set_param("FMTTYPE", media_type);
            property.set_param("ENCODING", "BASE64");
            property.set_param("VALUE", "BINARY");
            property.value = data;
        }
        Format::Card3 => {
            property.remove_param("MEDIATYPE");
            property.set_param("ENCODING", "b");
            property.set_param("TYPE", media_type.rsplit('/').next().unwrap_or_default().to_ascii_uppercase());
            property.value = data;
        }
        Format::Card4 => property.value = format!("data:{media_type};base64,{data}"),
    }
}

/// The type and the base64 of a content that is in a property.
fn inline(property: &Property, format: Format) -> Option<(String, Cow<'_, str>)> {
    if let Some((kind, data)) = property.value.trim().strip_prefix("data:").and_then(|rest| rest.split_once(";base64,"))
    {
        return Some((kind.to_owned(), data.into()));
    }
    let encoded = ["b", "BASE64"].iter().any(|encoding| property.has_param_value("ENCODING", encoding));
    if !encoded && !property.has_param_value("VALUE", "BINARY") {
        return None;
    }
    let kind = match format {
        Format::Calendar => property.param("FMTTYPE").map(str::to_owned),
        _ => property.param("TYPE").map(|kind| match (kind.contains('/'), property.is("SOUND")) {
            (true, _) => kind.to_ascii_lowercase(),
            (false, true) => format!("audio/{}", kind.to_ascii_lowercase()),
            (false, false) => format!("image/{}", kind.to_ascii_lowercase()),
        }),
    };
    let data = match property.value.contains(char::is_whitespace) {
        true => property.value.chars().filter(|c| !c.is_whitespace()).collect::<String>().into(),
        false => property.value.as_str().into(),
    };
    Some((kind.unwrap_or_else(|| "application/octet-stream".into()), data))
}

/// Names a content in a property that held it, or its address.
fn refer(property: &mut Property, attachment: &Attachment, format: Format) {
    if property.param("ENCODING").is_some() && format == Format::Card3 {
        property.remove_param("TYPE");
    }
    for param in ["ENCODING", "VALUE", "MANAGED-ID"] {
        property.remove_param(param);
    }
    property.value = reference(attachment.id);
    match format {
        Format::Calendar if property.is("URL") => {}
        Format::Calendar => {
            property.set_param("FMTTYPE", attachment.media_type.as_str());
            property.set_param("SIZE", attachment.size.to_string());
        }
        _ => property.set_param("MEDIATYPE", attachment.media_type.as_str()),
    }
}

/// The name of a file that a property names: of an `ATTACH` its `FILENAME`, of a `LINK` its `LABEL`.
pub fn title(property: &Property) -> &str {
    property.param("FILENAME").or(property.param("LABEL")).unwrap_or("attachment")
}

/// The type of a picture by its first bytes, whatever is said of it: those that people's programs show.
pub fn picture_type(content: &[u8]) -> Option<&'static str> {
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
pub fn media_type(kind: &str) -> Option<String> {
    let kind = kind.split(';').next()?.trim().to_ascii_lowercase();
    let token =
        |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    let (main, sub) = kind.split_once('/')?;
    (kind.len() <= 127 && token(main) && token(sub)).then_some(kind)
}

/// What an export does with contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contents {
    /// They are in the file, up to this many bytes in all; more is refused.
    Within(u64),
    /// They are left out.
    LeftOut,
}

/// Holds, until the transaction ends, what decides whether parts are still named: the rows of several accounts may
/// share them, and each store is changed under its own row alone. Taken at once and in order.
async fn lock_prefixes(connection: &mut PgConnection, prefixes: &[String]) -> Result<()> {
    /// Tells these locks from other advisory locks of two numbers.
    const CLASS: i32 = 0x6b67_7078;
    if prefixes.is_empty() {
        return Ok(());
    }
    sqlx::query!(
        r#"SELECT 1 AS "locked!" FROM (SELECT DISTINCT hashtext(p) & 1023 AS key FROM unnest($2::text[]) p
                                       ORDER BY key OFFSET 0) k, LATERAL pg_advisory_xact_lock($1::int, k.key)"#,
        CLASS,
        prefixes,
    )
    .fetch_all(connection)
    .await?;
    Ok(())
}

async fn shared(connection: &mut PgConnection, prefix: &str) -> Result<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM groupware_blobs WHERE prefix = $1 AND staged_by IS NULL) AS "shared!""#,
        prefix,
    )
    .fetch_one(connection)
    .await?)
}

/// Removes contents of the account no object names any more – those of `ids`, or any – and hands parts nobody shares to
/// the garbage; returns the bytes that count no longer. The store's row is taken.
pub(crate) async fn release(
    connection: &mut PgConnection,
    tenant: Uuid,
    account: Uuid,
    ids: Option<&[Uuid]>,
) -> Result<i64> {
    let unnamed = sqlx::query!(
        "SELECT b.id, b.prefix, b.parts, b.size FROM groupware_blobs b
         WHERE b.account_id = $1 AND b.staged_by IS NULL AND ($2::uuid[] IS NULL OR b.id = ANY($2))
           AND NOT EXISTS (SELECT 1 FROM groupware_blob_uses u WHERE u.blob_id = b.id)",
        account,
        ids as Option<&[Uuid]>,
    )
    .fetch_all(&mut *connection)
    .await?;
    if unnamed.is_empty() {
        return Ok(0);
    }
    let prefixes: Vec<String> = unnamed.iter().map(|blob| blob.prefix.clone()).collect();
    lock_prefixes(connection, &prefixes).await?;
    let gone: Vec<Uuid> = unnamed.iter().map(|blob| blob.id).collect();
    sqlx::query!("DELETE FROM groupware_blobs WHERE id = ANY($1)", &gone).execute(&mut *connection).await?;
    let mut freed = 0;
    for blob in unnamed {
        freed += blob.size;
        if !shared(connection, &blob.prefix).await? {
            parts::mark_now(connection, tenant, &blob.prefix, blob.parts as u32).await?;
        }
    }
    Ok(freed)
}

/// [`release`] in a change of the store, whose quota gets the room back.
pub(crate) async fn release_all(change: &mut StoreChange) -> Result<()> {
    let (tenant, account) = (change.tenant(), change.account());
    let freed = release(change.connection(), tenant, account, None).await?;
    if freed > 0 {
        change.charge(-freed).await?;
    }
    Ok(())
}

/// Counts what an object names, in the change that wrote it, after its row: what is stored and waiting is taken, what
/// it named before and names no more is given up. A content that is there already is named by the account itself; a
/// guest names what the object had, or what was stored for them. `before` is the text that was replaced: what it named
/// although it is gone may stay named.
pub(crate) async fn count(
    change: &mut StoreChange,
    viewer: Viewer,
    object: Object,
    modseq: i64,
    named: &BTreeSet<Uuid>,
    before: Option<&str>,
) -> Result<()> {
    let (event, contact) = object.ids();
    let (tenant, account) = (change.tenant(), change.account());
    let known: BTreeSet<Uuid> = sqlx::query_scalar!(
        "SELECT blob_id FROM groupware_blob_uses WHERE event_id = $1 OR contact_id = $2",
        event,
        contact,
    )
    .fetch_all(change.connection())
    .await?
    .into_iter()
    .collect();
    if named.is_empty() && known.is_empty() {
        return Ok(());
    }
    if named.len() > MAX_ATTACHMENTS {
        return Err(GroupwareError::Invalid(format!("an object has at most {MAX_ATTACHMENTS} attachments")));
    }
    let added: Vec<Uuid> = named.difference(&known).copied().collect();
    let left: Vec<Uuid> = known.difference(named).copied().collect();
    let found = sqlx::query!(
        r#"SELECT id, prefix, parts, size, staged_by, created_at > now() - make_interval(secs => $3) AS "fresh!"
           FROM groupware_blobs WHERE account_id = $1 AND id = ANY($2)"#,
        account,
        &added,
        garbage::PENDING.as_secs() as f64,
    )
    .fetch_all(change.connection())
    .await?;
    let (mut names, mut taken, mut missing) = (named.intersection(&known).copied().collect::<Vec<_>>(), vec![], vec![]);
    for id in added {
        match found.iter().find(|blob| blob.id == id) {
            Some(blob) if blob.staged_by.is_some() && blob.staged_by == Some(viewer.user()) && blob.fresh => {
                taken.push(blob);
                names.push(id);
            }
            Some(blob) if blob.staged_by.is_none() && viewer.is_owner() => names.push(id),
            _ => missing.push(id),
        }
    }
    if !missing.is_empty() {
        let before = before.map(self::named).unwrap_or_default();
        if missing.iter().any(|id| !before.contains(id)) {
            return Err(GroupwareError::NoAttachment);
        }
    }
    // Everything this may give up or take, locked at once, so that two changes cannot wait for each other.
    let mut prefixes: Vec<String> = taken.iter().map(|blob| blob.prefix.clone()).collect();
    prefixes.extend(
        sqlx::query_scalar!("SELECT prefix FROM groupware_blobs WHERE id = ANY($1)", &left)
            .fetch_all(change.connection())
            .await?,
    );
    lock_prefixes(change.connection(), &prefixes).await?;
    for blob in taken {
        change.charge(blob.size).await?;
        let connection = change.connection();
        // Parts another content names are kept already; new ones are taken back from the garbage.
        if !shared(connection, &blob.prefix).await?
            && !parts::keep(connection, tenant, &blob.prefix, blob.parts as u32).await?
        {
            return Err(GroupwareError::NoAttachment);
        }
        sqlx::query!("UPDATE groupware_blobs SET staged_by = NULL WHERE id = $1", blob.id).execute(connection).await?;
    }
    sqlx::query!("DELETE FROM groupware_blob_uses WHERE (event_id = $1 OR contact_id = $2)", event, contact,)
        .execute(change.connection())
        .await?;
    sqlx::query!(
        "INSERT INTO groupware_blob_uses (blob_id, event_id, contact_id, modseq) SELECT b, $2, $3, $4 FROM unnest($1::uuid[]) b",
        &names,
        event,
        contact,
        modseq,
    )
    .execute(change.connection())
    .await?;
    if !left.is_empty() {
        let freed = release(change.connection(), tenant, account, Some(&left)).await?;
        if freed > 0 {
            change.charge(-freed).await?;
        }
    }
    Ok(())
}

impl From<parts::PartsError> for GroupwareError {
    fn from(error: parts::PartsError) -> Self {
        match kernoid_mail::MailError::from(error) {
            kernoid_mail::MailError::TooLarge { limit } => Self::TooLarge { limit },
            other => other.into(),
        }
    }
}

impl Groupware {
    /// Stores a content for an object of `account`'s store that `user` writes next, naming it by [`reference()`]; one
    /// nobody names within the hour is gone. What it is allowed to be is for the caller to say, up to `limit` bytes.
    pub async fn store_attachment<S, E>(
        &self,
        user: Uuid,
        account: Uuid,
        media_type: &str,
        content: S,
        limit: u64,
    ) -> Result<Attachment>
    where
        S: Stream<Item = std::result::Result<Bytes, E>>,
        E: std::fmt::Display,
    {
        let read = self.read(account).await?;
        let tenant = read.tenant();
        read.finish().await?;
        let id = Uuid::now_v7();
        let prefix = format!("groupware/{account}/{id}");
        let due = Timestamp::now() + garbage::PENDING;
        let stored = parts::put(self.mail().blobs(), self.pool(), tenant, &prefix, content, limit, due).await?;
        let media_type = media_type.to_owned();
        self.stage(user, Attachment { id, account, media_type, size: stored.size, tenant, prefix, stored }).await
    }

    /// Notes a content that waits for `user` to name it.
    async fn stage(&self, user: Uuid, attachment: Attachment) -> Result<Attachment> {
        sqlx::query!(
            "INSERT INTO groupware_blobs (id, account_id, prefix, parts, size, sha256, media_type, staged_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            attachment.id,
            attachment.account,
            attachment.prefix,
            attachment.stored.parts as i32,
            attachment.stored.size as i64,
            &attachment.stored.sha256[..],
            attachment.media_type,
            user,
        )
        .execute(self.pool())
        .await?;
        Ok(attachment)
    }

    /// A content of `account` that `user` may read: some object that names it – of the kinds in `of` – is shown to them
    /// with it. An attachment is as closed as what it is attached to.
    pub async fn attachment(&self, user: Uuid, account: Uuid, id: Uuid, of: AttachedTo) -> Result<Attachment> {
        const MISSING: GroupwareError = GroupwareError::NoAttachment;
        let found = self.held(account, &[id].into()).await?.remove(&id).ok_or(MISSING)?;
        if self.uses(user, account, id, of, true).await?.is_empty() {
            return Err(MISSING);
        }
        Ok(found)
    }

    /// The contents of `account` with these ids; whether they may be read is asked elsewhere.
    async fn held(&self, account: Uuid, ids: &BTreeSet<Uuid>) -> Result<BTreeMap<Uuid, Attachment>> {
        if ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let rows = sqlx::query!(
            "SELECT b.id, b.media_type, b.size, b.parts, b.prefix, b.sha256, a.tenant_id
             FROM groupware_blobs b JOIN accounts a ON a.id = b.account_id
             WHERE b.id = ANY($1) AND b.account_id = $2 AND b.staged_by IS NULL",
            &ids.iter().copied().collect::<Vec<_>>(),
            account,
        )
        .fetch_all(self.pool())
        .await?;
        let mut held = BTreeMap::new();
        for row in rows {
            let sha256 = row.sha256.as_slice().try_into().map_err(|_| GroupwareError::Unreadable)?;
            let stored = Stored { parts: row.parts as u32, size: row.size as u64, sha256 };
            let attachment = Attachment {
                id: row.id,
                account,
                media_type: row.media_type,
                size: row.size as u64,
                tenant: row.tenant_id,
                prefix: row.prefix,
                stored,
            };
            held.insert(row.id, attachment);
        }
        Ok(held)
    }

    /// The objects of `account` that name a content and are shown to `user` with it, of the kinds in `of`, each with its
    /// JMAP type.
    pub async fn attached_to(
        &self,
        user: Uuid,
        account: Uuid,
        id: Uuid,
        of: AttachedTo,
    ) -> Result<Vec<(Uuid, &'static str)>> {
        self.uses(user, account, id, of, false).await
    }

    /// [`Self::attached_to`], or only the first of them.
    async fn uses(
        &self,
        user: Uuid,
        account: Uuid,
        id: Uuid,
        of: AttachedTo,
        first: bool,
    ) -> Result<Vec<(Uuid, &'static str)>> {
        let uses = sqlx::query!(
            r#"SELECT u.event_id, u.contact_id, coalesce(e.component, '') AS "component!",
                      coalesce(e.calendar_id, c.addressbook_id) AS "collection!"
               FROM groupware_blob_uses u JOIN groupware_blobs b ON b.id = u.blob_id
               LEFT JOIN calendar_events e ON e.id = u.event_id LEFT JOIN contacts c ON c.id = u.contact_id
               WHERE u.blob_id = $1 AND b.account_id = $2 ORDER BY u.event_id, u.contact_id"#,
            id,
            account,
        )
        .fetch_all(self.pool())
        .await?;
        let access = self.access(user, account).await?;
        let mut shown = Vec::new();
        for used in uses {
            let (object, kind, wanted) = match (used.event_id, used.contact_id) {
                (Some(task), _) if used.component == "VTODO" => (task, "Task", of.tasks),
                (Some(event), _) => (event, "CalendarEvent", of.events),
                (None, Some(contact)) => (contact, "ContactCard", of.contacts),
                (None, None) => continue,
            };
            if !wanted || !access.allows(used.collection, Level::Read) {
                continue;
            }
            // Others' events may be shown without it (KPR 0004, 9.1).
            if used.event_id.is_some() && !access.owned {
                let found = self.event_data(access.viewer(), &[object]).await?.pop();
                if !found.is_some_and(|(_, text)| named(&text).contains(&id)) {
                    continue;
                }
            }
            shown.push((object, kind));
            if first {
                break;
            }
        }
        Ok(shown)
    }

    /// The bytes of a content from `start` to `end` (exclusive), as they are read.
    pub fn read_attachment(
        &self,
        attachment: &Attachment,
        start: u64,
        end: u64,
    ) -> impl Stream<Item = std::result::Result<Bytes, BlobError>> + Send + 'static {
        let Attachment { tenant, prefix, stored, .. } = attachment;
        parts::read(self.mail().blobs(), *tenant, prefix, stored.parts, start, end.min(stored.size))
    }

    /// A content whole, in memory – for what is known to be small.
    pub async fn attachment_bytes(&self, attachment: &Attachment) -> Result<Bytes> {
        let Attachment { tenant, prefix, stored, .. } = attachment;
        parts::read_all(self.mail().blobs(), *tenant, prefix, stored.parts, stored.size)
            .await
            .map_err(|error| kernoid_mail::MailError::from(error).into())
    }

    /// The id by which `writer` names a content they may read in an object of the store they write to: the content's own if
    /// it is theirs, else that of another row over the same parts, waiting to be named.
    pub async fn take_attachment(&self, writer: Viewer, attachment: &Attachment) -> Result<Uuid> {
        let account = writer.account();
        if account == attachment.account && writer.is_owner() {
            return Ok(attachment.id);
        }
        if writer.is_owner()
            && let Some(own) = sqlx::query_scalar!(
                "SELECT id FROM groupware_blobs WHERE account_id = $1 AND prefix = $2 AND media_type = $3
                   AND staged_by IS NULL LIMIT 1",
                account,
                attachment.prefix,
                attachment.media_type,
            )
            .fetch_optional(self.pool())
            .await?
        {
            return Ok(own);
        }
        let read = self.read(account).await?;
        let tenant = read.tenant();
        read.finish().await?;
        if tenant != attachment.tenant {
            // Sealed with another key: a copy.
            let content = self.read_attachment(attachment, 0, attachment.size);
            let (user, media_type) = (writer.user(), &attachment.media_type);
            return Ok(self.store_attachment(user, account, media_type, content, attachment.size).await?.id);
        }
        let taken = Attachment { id: Uuid::now_v7(), account, ..attachment.clone() };
        Ok(self.stage(writer.user(), taken).await?.id)
    }

    /// An object `reader` reads in an account's store as `writer` writes it into another's: with the attachments as
    /// contents of that one. What `reader` may not read, or what is gone, is left out.
    pub async fn with_attachments_taken(&self, reader: Viewer, writer: Viewer, text: String) -> Result<String> {
        let mut taken = BTreeMap::new();
        for id in named(&text) {
            match self.attachment(reader.user(), reader.account(), id, AttachedTo::ANY).await {
                Ok(attachment) => {
                    taken.insert(id, self.take_attachment(writer, &attachment).await?);
                }
                Err(GroupwareError::NoAttachment) => {}
                Err(error) => return Err(error),
            }
        }
        let rewritten = rewritten(&text, |property, id, _| match taken.get(&id) {
            Some(id) => {
                property.value = reference(*id);
                true
            }
            None => false,
        });
        Ok(rewritten.unwrap_or(text))
    }

    /// Whether invitations can be sent with what is attached: whoever is not of this installation gets the contents in
    /// the message. Asked before the change is made that sends them.
    pub(crate) async fn check_sent(&self, messages: &[ItipMessage]) -> Result<()> {
        for message in messages {
            let ids: Vec<Uuid> = named_in(&message.message).into_iter().collect();
            if ids.is_empty() || self.sizes(&ids).await? <= MAX_SENT {
                continue;
            }
            for to in &message.to {
                if matches!(self.mail().resolve_recipient(&to.to_lowercase()).await?, Recipient::NotLocal) {
                    return Err(GroupwareError::InvitationTooLarge);
                }
            }
        }
        Ok(())
    }

    async fn sizes(&self, ids: &[Uuid]) -> Result<u64> {
        let sum = sqlx::query_scalar!(
            r#"SELECT coalesce(sum(size), 0)::bigint AS "sum!" FROM groupware_blobs WHERE id = ANY($1)"#,
            ids,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(sum as u64)
    }

    /// An object of the account as it goes out by mail: with the contents in it, or without them if they are too large –
    /// [`Self::check_sent`] sees to it that nobody misses them.
    pub(crate) async fn with_contents(&self, account: Uuid, text: &str) -> Result<String> {
        let ids: Vec<Uuid> = named(text).into_iter().collect();
        if ids.is_empty() {
            return Ok(text.to_owned());
        }
        let mut most = if self.sizes(&ids).await? <= MAX_SENT { MAX_SENT } else { 0 };
        let sent = self.given_out(account, text.to_owned(), &mut most, |_, _| {}).await?;
        // What could not be put in is named still.
        Ok(without(&sent).unwrap_or(sent))
    }

    /// An object of `account`, or several, as others read it: with the contents in it as long as they are no more than
    /// `most` bytes, which gets less by each, and what `name` puts in the place of the others.
    pub async fn given_out(
        &self,
        account: Uuid,
        text: String,
        most: &mut u64,
        mut name: impl FnMut(&mut Property, &Attachment) + Send,
    ) -> Result<String> {
        let mut times: BTreeMap<Uuid, u64> = BTreeMap::new();
        if !named(&text).is_empty() {
            each(&text, |property, _| {
                named_by(property).inspect(|id| *times.entry(*id).or_default() += 1);
            });
        }
        if times.is_empty() {
            return Ok(text);
        }
        let held = self.held(account, &times.keys().copied().collect()).await?;
        let mut contents = BTreeMap::new();
        for (id, attachment) in &held {
            let bytes = attachment.size.saturating_mul(times[id]);
            if bytes > *most {
                continue;
            }
            match self.attachment_bytes(attachment).await {
                Ok(content) => {
                    *most -= bytes;
                    contents.insert(*id, content);
                }
                Err(error) => tracing::warn!(%error, %account, attachment = %id, "an attachment cannot be read"),
            }
        }
        let given = rewritten(&text, |property, id, format| match (contents.get(&id), held.get(&id)) {
            (Some(content), Some(attachment)) => {
                embed(property, content, &attachment.media_type, format);
                true
            }
            (None, Some(attachment)) => {
                name(property, attachment);
                true
            }
            _ => false,
        });
        Ok(given.unwrap_or(text))
    }

    /// Whole collections as a file has them.
    pub(crate) async fn exported(&self, account: Uuid, text: String, contents: Contents) -> Result<String> {
        let Contents::Within(limit) = contents else { return Ok(without(&text).unwrap_or(text)) };
        let (mut most, mut left_out) = (limit, 0_u64);
        let given = self.given_out(account, text, &mut most, |_, attachment| left_out += attachment.size).await?;
        match left_out {
            0 => Ok(given),
            // It would have had room: it cannot be read.
            size if size <= most => Err(GroupwareError::Unreadable),
            _ => Err(GroupwareError::ExportTooLarge { limit }),
        }
    }

    /// An object from outside that `viewer` stores, with names in the place of contents kernoid has already – by their
    /// `address`, or as they are in the object it replaces (`before`) – and of those that make its text too large;
    /// `None` if there are none.
    pub async fn received(
        &self,
        viewer: Viewer,
        before: Option<&str>,
        text: &str,
        address: impl Fn(&str) -> Option<(Uuid, Uuid)>,
    ) -> Result<Option<String>> {
        self.received_within(viewer, before, text, address, MAX_RECEIVED).await
    }

    /// The same for a text of up to `most` bytes: an object of a file may have in it what an export put there.
    pub(crate) async fn received_within(
        &self,
        viewer: Viewer,
        before: Option<&str>,
        text: &str,
        address: impl Fn(&str) -> Option<(Uuid, Uuid)>,
        most: usize,
    ) -> Result<Option<String>> {
        enum Found {
            Address(Uuid, Uuid),
            Content { kind: String, content: Bytes, picture: bool },
        }
        /// What is smaller stays in a text that is too large: it is not what makes it so.
        const SMALL: usize = 16 * 1024;
        if text.len() > most {
            return Ok(None);
        }
        // The names are never sent: one that comes from outside is no name.
        let stripped = without(text);
        let text = stripped.as_deref().unwrap_or(text);
        let account = viewer.account();
        let large = text.len() > crate::ical::MAX_OBJECT_SIZE;
        let known = match before {
            Some(before) => self.held(account, &named(before)).await?,
            None => BTreeMap::new(),
        };
        let mut found = Vec::new();
        each(text, |property, format| {
            found.push(match address(&property.value) {
                Some((account, id)) => Some(Found::Address(account, id)),
                None if large || !known.is_empty() => inline(property, format).and_then(|(kind, data)| {
                    let content = Bytes::from(kernoid_codec::base64::STANDARD.decode(data.as_ref()).ok()?);
                    let same = known.values().any(|known| known.size == content.len() as u64);
                    let picture = property.is("PHOTO") || property.is("LOGO");
                    (same || large && content.len() > SMALL).then_some(Found::Content { kind, content, picture })
                }),
                None => None,
            });
        });
        let mut taken: Vec<Option<Attachment>> = Vec::with_capacity(found.len());
        for found in found {
            taken.push(match found {
                None => None,
                Some(Found::Address(owner, id)) => match known.get(&id).filter(|_| owner == account) {
                    Some(known) => Some(known.clone()),
                    None => match self.attachment(viewer.user(), owner, id, AttachedTo::ANY).await {
                        Ok(found) => Some(Attachment { id: self.take_attachment(viewer, &found).await?, ..found }),
                        // Someone else's, or gone: a link like any other.
                        Err(GroupwareError::NoAttachment | GroupwareError::NotFound(_)) => None,
                        Err(error) => return Err(error),
                    },
                },
                Some(Found::Content { kind, content, picture }) => {
                    let digest: [u8; 32] = Sha256::digest(&content).into();
                    let same = known.values().find(|known| known.stored.sha256 == digest);
                    let kind = if picture { picture_type(&content).map(str::to_owned) } else { media_type(&kind) };
                    match (same, kind) {
                        (Some(same), _) => Some(same.clone()),
                        (None, None) if picture => None,
                        (None, kind) if large => {
                            let kind = kind.unwrap_or_else(|| "application/octet-stream".into());
                            let content = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(content)]);
                            let limit = most as u64;
                            Some(self.store_attachment(viewer.user(), account, &kind, content, limit).await?)
                        }
                        _ => None,
                    }
                }
            });
        }
        if taken.iter().all(Option::is_none) {
            return Ok(stripped);
        }
        // What the object had already is written as it was: a program sends back what it was given, not what is stored.
        let mut stored: BTreeMap<Uuid, Property> = BTreeMap::new();
        if let Some(before) = before {
            each(before, |property, _| {
                named_by(property).inspect(|id| drop(stored.insert(*id, property.clone())));
            });
        }
        let mut taken = taken.into_iter();
        Ok(every(text, |property, format| {
            if let Some(attachment) = taken.next().flatten() {
                match stored.get(&attachment.id).filter(|stored| stored.is(&property.name)) {
                    Some(stored) => {
                        let titles = ["FILENAME", "LABEL"].map(|name| property.param(name).map(str::to_owned));
                        *property = Property { group: property.group.clone(), ..stored.clone() };
                        for (name, title) in ["FILENAME", "LABEL"].into_iter().zip(titles) {
                            if let Some(title) = title {
                                property.set_param(name, title);
                            }
                        }
                    }
                    None => refer(property, &attachment, format),
                }
            }
            true
        }))
    }

    /// Counts again what objects name that a process of an earlier version changed, gives up what no object names, and
    /// forgets what was stored and never named; for the worker. Returns how many objects and contents it dealt with.
    pub async fn tidy_attachments(&self, limit: i64) -> Result<u64> {
        let changed = sqlx::query!(
            r#"SELECT DISTINCT b.account_id, u.event_id, u.contact_id
               FROM groupware_blob_uses u JOIN groupware_blobs b ON b.id = u.blob_id
               LEFT JOIN calendar_events e ON e.id = u.event_id LEFT JOIN contacts c ON c.id = u.contact_id
               WHERE u.modseq <> coalesce(e.modseq, c.modseq) LIMIT $1"#,
            limit,
        )
        .fetch_all(self.pool())
        .await?;
        let mut done = changed.len() as u64;
        for row in changed {
            let Some(object) = row.event_id.map(Object::Event).or(row.contact_id.map(Object::Contact)) else {
                continue;
            };
            self.recount(row.account_id, object).await?;
        }
        let unnamed = sqlx::query_scalar!(
            "SELECT DISTINCT b.account_id FROM groupware_blobs b WHERE b.staged_by IS NULL
               AND NOT EXISTS (SELECT 1 FROM groupware_blob_uses u WHERE u.blob_id = b.id) LIMIT $1",
            limit,
        )
        .fetch_all(self.pool())
        .await?;
        done += unnamed.len() as u64;
        for account in unnamed {
            let mut change = self.change(account).await?;
            release_all(&mut change).await?;
            change.commit().await?;
        }
        done += sqlx::query!(
            "DELETE FROM groupware_blobs WHERE staged_by IS NOT NULL AND created_at < now() - make_interval(secs => $1)",
            garbage::PENDING.as_secs() as f64,
        )
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(done)
    }

    async fn recount(&self, account: Uuid, object: Object) -> Result<()> {
        let mut change = self.change(account).await?;
        let tenant = change.tenant();
        let (event, contact) = object.ids();
        let row = sqlx::query!(
            r#"SELECT data AS "data!", modseq AS "modseq!" FROM calendar_events WHERE id = $1
               UNION ALL SELECT data, modseq FROM contacts WHERE id = $2"#,
            event,
            contact,
        )
        .fetch_optional(change.connection())
        .await?;
        // Gone in the meantime, and what it named with it.
        let Some(row) = row else { return Ok(()) };
        let path = match object {
            Object::Event(id) => event_path(tenant, account, id),
            Object::Contact(id) => contact_path(tenant, account, id),
        };
        match self.open(tenant, &path, &row.data).await {
            Ok(text) => {
                let viewer = Viewer::owner(account);
                count(&mut change, viewer, object, row.modseq, &named(&text), Some(&text)).await?;
            }
            // What cannot be read keeps what it named.
            Err(error) => {
                tracing::warn!(%error, %account, ?object, "counting attachments");
                sqlx::query!(
                    "UPDATE groupware_blob_uses SET modseq = $3 WHERE event_id = $1 OR contact_id = $2",
                    event,
                    contact,
                    row.modseq,
                )
                .execute(change.connection())
                .await?;
            }
        }
        change.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_text_names() {
        let id = Uuid::from_u128(7);
        let reference = reference(id);
        let event = format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDESCRIPTION:{reference}\r\n\
             ATTACH;FMTTYPE=text/plain:{}\r\n {}\r\nATTACH:https://x.example/a\r\n\
             BEGIN:VALARM\r\nATTACH:kernoid-blob:{}\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            &reference[..5],
            &reference[5..],
            Uuid::from_u128(8),
        );
        assert_eq!(named(&event), [id].into());
        let other = Uuid::from_u128(9);
        let moved = rewritten(&event, |property, _, _| {
            property.value = self::reference(other);
            true
        });
        assert_eq!(named(&moved.unwrap()), [other].into());
        let without = rewritten(&event, |_, _, _| false).unwrap();
        assert!(without.contains("https://x.example/a") && !without.contains("FMTTYPE"), "{without}");

        let card = format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:a\r\nFN:A\r\nitem1.PHOTO:{reference}\r\nEND:VCARD\r\n");
        assert_eq!(named(&card), [id].into());
        // In the text, as each format has it, and back.
        let attachment = Attachment {
            id,
            account: other,
            media_type: "image/png".into(),
            size: 2,
            tenant: other,
            prefix: String::new(),
            stored: Stored { parts: 1, size: 2, sha256: [0; 32] },
        };
        let card3 = card.replace("4.0", "3.0");
        for (text, written, format) in [
            (&card, "PHOTO:data:image/png;base64,aGk=", Format::Card4),
            (&card3, "PHOTO;ENCODING=b;TYPE=PNG:aGk=", Format::Card3),
            (&event, "ATTACH;FMTTYPE=image/png;ENCODING=BASE64;VALUE=BINARY:aGk=", Format::Calendar),
        ] {
            let held = rewritten(text, |property, _, found| {
                assert_eq!(found, format);
                embed(property, b"hi", "image/png", found);
                true
            });
            let held = held.unwrap().replace("\r\n ", "");
            assert!(held.contains(written), "{held}");
            assert!(named(&held).is_empty());
            let back = every(&held, |property, format| {
                if let Some((kind, data)) = inline(property, format) {
                    assert_eq!((kind.as_str(), &*data), ("image/png", "aGk="));
                    refer(property, &attachment, format);
                }
                true
            });
            let back = back.unwrap();
            assert_eq!(named(&back), [id].into(), "{back}");
            assert!(!back.contains("ENCODING") && !back.contains("BINARY"), "{back}");
        }
        assert!(named("BEGIN:VCARD\r\nVERSION:4.0\r\nNOTE:kernoid-blob:x\r\nEND:VCARD\r\n").is_empty());
        assert_eq!(rewritten("BEGIN:VCARD\r\nEND:VCARD\r\n", |_, _, _| false), None);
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
