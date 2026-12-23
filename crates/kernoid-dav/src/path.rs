// SPDX-License-Identifier: AGPL-3.0-or-later
//! Paths below `/dav/` (KPR 0004, 8.1): principals, the calendar and address book homes with their collections and
//! objects. Segments are percent-encoded in hrefs and decoded when read.

use kernoid_codec::percent::{self, AsciiSet, NOT_UNRESERVED};
use uuid::Uuid;

/// Where kernoid serves DAV.
pub const BASE: &str = "/dav";

/// What a path names, before it is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Root,
    Principals,
    Principal(Uuid),
    CalendarHome(Uuid),
    /// A calendar, `inbox` or `outbox`, or `shared-<id>`, by its segment.
    Calendar(Uuid, String),
    CalendarObject(Uuid, String, String),
    AddressbookHome(Uuid),
    Addressbook(Uuid, String),
    Contact(Uuid, String, String),
    /// A content that an object of an account names (KPR 0004, 20); what stands behind its id is for people.
    Attachment(Uuid, Uuid),
}

/// Reads a request path; `None` if it is not below [`BASE`] or not a path kernoid knows.
pub fn parse(path: &str) -> Option<Target> {
    let rest = path.strip_prefix(BASE)?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    let segments: Vec<String> =
        rest.split('/').filter(|segment| !segment.is_empty()).map(decode).collect::<Option<_>>()?;
    let id = |segment: &String| Uuid::parse_str(segment).ok();
    Some(match segments.as_slice() {
        [] => Target::Root,
        [kind] if kind == "principals" => Target::Principals,
        [kind, account] if kind == "principals" => Target::Principal(id(account)?),
        [kind, account] if kind == "calendars" => Target::CalendarHome(id(account)?),
        [kind, account, collection] if kind == "calendars" => Target::Calendar(id(account)?, collection.clone()),
        [kind, account, collection, object] if kind == "calendars" => {
            Target::CalendarObject(id(account)?, collection.clone(), object.clone())
        }
        [kind, account] if kind == "addressbooks" => Target::AddressbookHome(id(account)?),
        [kind, account, collection] if kind == "addressbooks" => Target::Addressbook(id(account)?, collection.clone()),
        [kind, account, collection, object] if kind == "addressbooks" => {
            Target::Contact(id(account)?, collection.clone(), object.clone())
        }
        [kind, account, attachment, ..] if kind == "attachments" && segments.len() <= 4 => {
            Target::Attachment(id(account)?, id(attachment)?)
        }
        _ => return None,
    })
}

/// The address of an attachment, below the origin; a program shows its last segment.
pub fn attachment(account: Uuid, id: Uuid, name: &str) -> String {
    format!("{BASE}/attachments/{account}/{id}/{}", encode(&name.replace('/', "_")))
}

/// The account and the id of an attachment by the address given out for it at `origin`.
pub fn attachment_at(origin: &str, uri: &str) -> Option<(Uuid, Uuid)> {
    match parse(uri.trim().strip_prefix(origin)?)? {
        Target::Attachment(account, id) => Some((account, id)),
        _ => None,
    }
}

/// The path of a `Destination` header (COPY, MOVE): an absolute URL or a path.
pub fn destination(value: &str) -> Option<Target> {
    let path = match value.find("://") {
        Some(scheme) => &value[value[scheme + 3..].find('/').map(|slash| scheme + 3 + slash)?..],
        None => value,
    };
    parse(path)
}

fn decode(segment: &str) -> Option<String> {
    let decoded = String::from_utf8(percent::decode_strict(segment).ok()?).ok()?;
    (!decoded.contains('/')).then_some(decoded)
}

/// A segment for an href: everything but unreserved characters and a few safe ones percent-encoded.
pub fn encode(segment: &str) -> String {
    percent::encode(segment, &SEGMENT)
}

/// What an href's segment escapes: all but RFC 3986's unreserved characters and `@`, `+`, `=`, `,`.
const SEGMENT: AsciiSet = NOT_UNRESERVED.remove(b'@').remove(b'+').remove(b'=').remove(b',');

pub fn principal(account: Uuid) -> String {
    format!("{BASE}/principals/{account}/")
}

pub fn calendar_home(account: Uuid) -> String {
    format!("{BASE}/calendars/{account}/")
}

pub fn addressbook_home(account: Uuid) -> String {
    format!("{BASE}/addressbooks/{account}/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_read_and_written() {
        let account = Uuid::from_u128(7);
        assert_eq!(parse("/dav"), Some(Target::Root));
        assert_eq!(parse("/dav/"), Some(Target::Root));
        assert_eq!(parse("/davx"), None);
        assert_eq!(parse(&principal(account)), Some(Target::Principal(account)));
        let object = format!("{}work/{}", calendar_home(account), encode("a b%.ics"));
        assert_eq!(object, format!("/dav/calendars/{account}/work/a%20b%25.ics"));
        assert_eq!(parse(&object), Some(Target::CalendarObject(account, "work".into(), "a b%.ics".into())));
        assert_eq!(parse("/dav/calendars/not-a-uuid/"), None);
        let (id, origin) = (Uuid::from_u128(8), "https://login.example");
        let uri = format!("{origin}{}", attachment(account, id, "a/b ü.pdf"));
        assert_eq!(uri, format!("{origin}/dav/attachments/{account}/{id}/a_b%20%C3%BC.pdf"));
        assert_eq!(attachment_at(origin, &uri), Some((account, id)));
        assert_eq!(attachment_at("https://other.example", &uri), None);
        assert_eq!(attachment_at(origin, &format!("{origin}/dav/calendars/{account}/{id}/x")), None);
        assert_eq!(parse(&format!("/dav/calendars/{account}/a%2Fb/")), None);
        assert_eq!(
            destination(&format!("https://login.example/dav/addressbooks/{account}/home/x.vcf")),
            Some(Target::Contact(account, "home".into(), "x.vcf".into()))
        );
    }
}
