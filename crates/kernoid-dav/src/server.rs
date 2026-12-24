// SPDX-License-Identifier: AGPL-3.0-or-later
//! The CalDAV and CardDAV server (KPR 0004, 8.1): one request in, one response out. Logging in is the caller's – it
//! hands over the account; this decides by the account's own homes and the levels shared with it.

use std::collections::HashMap;

use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use kernoid_groupware::holder::{CALENDARS, CONTACTS};
use kernoid_groupware::{
    AddressBookUpdate, Attempts, CalendarUpdate, EventInfo, Expect, Groupware, GroupwareError, Level, NewAddressBook,
    NewCalendar, PrincipalInfo, ScheduleRefusal, Viewer,
    attachments::{self, Attachment},
    ical,
};
use uuid::Uuid;

use crate::{
    node::{Collection, Node},
    path::{self, Target},
    props::{Content, parse_sync_token, sync_token},
    proto::{
        Depth, RequestHeaders,
        schema::{
            property::{
                CalDavName, CalDavProperty, CardDavName, CardDavProperty, DavProperty, DavPropertyValue, DavValue,
                ResourceType, WebDavProperty,
            },
            request::{MkCol, MultiGet, PropFind, PropertyUpdate, Report},
            response::{
                Condition, ErrorResponse, MkColResponse, MultiStatus, PrincipalSearchPropertySet, PropStat, Response,
            },
        },
        types::{DeadProperties, TimeRange},
    },
    query,
};

/// One DAV request of a logged-in account.
#[derive(Debug)]
pub struct DavRequest {
    pub method: Method,
    /// The request's path, percent-encoded as received.
    pub path: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub account: Uuid,
    /// The instance's address – `https://login.example` –, where attachments are.
    pub origin: String,
}

pub type DavResponse = http::Response<Vec<u8>>;

#[derive(Debug)]
pub(crate) enum Error {
    NotFound,
    Forbidden,
    Status(StatusCode),
    Condition(StatusCode, Condition),
    Groupware(GroupwareError),
    Other(String),
}

impl Error {
    pub(crate) fn other(error: impl std::fmt::Display) -> Self {
        Self::Other(error.to_string())
    }
}

impl From<crate::proto::Error> for Error {
    fn from(error: crate::proto::Error) -> Self {
        match error {
            crate::proto::Error::UnsupportedReport => {
                Self::Condition(StatusCode::FORBIDDEN, Condition::SupportedReport)
            }
            _ => Self::Status(StatusCode::BAD_REQUEST),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Dav {
    pub(crate) groupware: Groupware,
}

/// What the server offers (`DAV` header of `OPTIONS`).
const COMPLIANCE: &str = "1, 3, access-control, calendar-access, calendar-schedule, calendar-auto-schedule, \
                          addressbook, extended-mkcol, calendarserver-principal-property-search";
/// How many bytes of pictures one answer has in it; more are named by their addresses.
const PICTURES_WITHIN: u64 = 32 * 1024 * 1024;

/// The same for an account without mail, which has no scheduling (KPR 0004, 7).
const COMPLIANCE_WITHOUT_MAIL: &str = "1, 3, access-control, calendar-access, addressbook, extended-mkcol, \
                                       calendarserver-principal-property-search";

fn xml(status: StatusCode, body: impl std::fmt::Display) -> DavResponse {
    let mut response = http::Response::new(body.to_string().into_bytes());
    *response.status_mut() = status;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml; charset=utf-8"));
    response
}

fn status(status: StatusCode) -> DavResponse {
    let mut response = http::Response::new(Vec::new());
    *response.status_mut() = status;
    response
}

/// An answer that says in words what no condition of the protocols says.
fn text(code: StatusCode, text: &str) -> DavResponse {
    let mut response = http::Response::new(text.as_bytes().to_vec());
    *response.status_mut() = code;
    response.headers_mut().insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}

fn condition(code: StatusCode, condition: Condition) -> DavResponse {
    xml(code, ErrorResponse(condition))
}

/// The ETag of an event: a guest's reduced copy (KPR 0004, 9.1) is not the owner's.
pub(crate) fn event_etag(event: &EventInfo) -> String {
    format!("\"{}{}\"", event.modseq, if event.reduced { "-r" } else { "" })
}

/// The ETag header value of an object or collection.
fn etag(modseq: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{modseq}\"")).expect("digits")
}

/// Whether one of the entity tags of a header is that of `current`, or `*` and there is something (RFC 9110, 13.1);
/// `None` without the header. Weak tags count too: what stands between compresses and weakens them.
fn names(headers: &HeaderMap, name: header::HeaderName, current: Option<i64>) -> Option<bool> {
    let mut values = headers.get_all(name).iter().peekable();
    values.peek()?;
    let current = current.map(|modseq| format!("\"{modseq}\""));
    Some(values.any(|value| {
        value.to_str().unwrap_or_default().split(',').map(str::trim).any(|tag| {
            let tag = tag.trim_start_matches("W/");
            current.as_deref().is_some_and(|current| tag == "*" || tag == current || tag == current.trim_matches('"'))
        })
    }))
}

/// `If-Match` and `If-None-Match` of a write (RFC 9110, 13.1.1 and 13.1.2) of what now is at `current`. What holds is
/// checked once more under the store's lock, by the version it was found at.
fn expect(headers: &HeaderMap, current: Option<i64>) -> Result<Expect, Error> {
    let wanted = names(headers, header::IF_MATCH, current);
    let unwanted = names(headers, header::IF_NONE_MATCH, current);
    if wanted == Some(false) || unwanted == Some(true) {
        return Err(Error::Status(StatusCode::PRECONDITION_FAILED));
    }
    Ok(match current {
        _ if wanted.is_none() && unwanted.is_none() => Expect::Any,
        Some(version) => Expect::Version(version),
        None => Expect::New,
    })
}

impl Dav {
    pub fn new(groupware: Groupware) -> Self {
        Self { groupware }
    }

    pub fn groupware(&self) -> &Groupware {
        &self.groupware
    }

    pub async fn handle(&self, request: DavRequest) -> DavResponse {
        let is_calendar_path = request.path.contains("/calendars/");
        match self.dispatch(&request).await {
            Ok(response) => response,
            Err(Error::NotFound) => status(StatusCode::NOT_FOUND),
            Err(Error::Forbidden) => condition(StatusCode::FORBIDDEN, Condition::NeedPrivileges),
            Err(Error::Status(code)) => status(code),
            Err(Error::Condition(code, condition_)) => condition(code, condition_),
            Err(Error::Groupware(error)) => match error {
                GroupwareError::NotFound(_) => status(StatusCode::NOT_FOUND),
                GroupwareError::PreconditionFailed | GroupwareError::Changed => status(StatusCode::PRECONDITION_FAILED),
                GroupwareError::Component(_) => condition(StatusCode::FORBIDDEN, Condition::SupportedCalendarComponent),
                GroupwareError::Invalid(_) if is_calendar_path => {
                    condition(StatusCode::FORBIDDEN, Condition::ValidCalendarObjectResource)
                }
                GroupwareError::Invalid(_) => condition(StatusCode::FORBIDDEN, Condition::ValidAddressData),
                GroupwareError::TooLarge { .. } if is_calendar_path => {
                    condition(StatusCode::FORBIDDEN, Condition::MaxResourceSize(true))
                }
                GroupwareError::TooLarge { .. } => condition(StatusCode::FORBIDDEN, Condition::MaxResourceSize(false)),
                GroupwareError::OverQuota => condition(StatusCode::INSUFFICIENT_STORAGE, Condition::QuotaNotExceeded),
                GroupwareError::UidConflict(_) if is_calendar_path => {
                    condition(StatusCode::FORBIDDEN, Condition::NoUidConflict(true, None))
                }
                GroupwareError::UidConflict(_) => {
                    condition(StatusCode::FORBIDDEN, Condition::NoUidConflict(false, None))
                }
                GroupwareError::IsDefault
                | GroupwareError::NotEmpty
                | GroupwareError::Private
                | GroupwareError::GuestPrivacy => status(StatusCode::FORBIDDEN),
                error @ (GroupwareError::Held | GroupwareError::NoAttachment | GroupwareError::InvitationTooLarge) => {
                    text(StatusCode::FORBIDDEN, &error.to_string())
                }
                GroupwareError::CannotCalculateChanges => condition(StatusCode::FORBIDDEN, Condition::ValidSyncToken),
                other => {
                    tracing::warn!(error = %other, "dav request failed");
                    status(StatusCode::INTERNAL_SERVER_ERROR)
                }
            },
            Err(Error::Other(error)) => {
                tracing::warn!(%error, "dav request failed");
                status(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }

    async fn dispatch(&self, request: &DavRequest) -> Result<DavResponse, Error> {
        let user = self.groupware.principal(request.account).await.map_err(|_| Error::Forbidden)?;
        let target = path::parse(&request.path).ok_or(Error::NotFound)?;
        let headers = RequestHeaders::from_map(&request.headers);
        let body = &request.body;
        let origin = request.origin.as_str();
        match request.method.as_str() {
            "OPTIONS" => Ok(self.options(&user)),
            "PROPFIND" => {
                let node = self.resolve(&user, &target).await?;
                let propfind = PropFind::parse(body)?;
                self.propfind(&user, origin, node, headers.depth, propfind).await
            }
            "REPORT" => {
                let node = self.resolve(&user, &target).await?;
                let report = Report::parse(body).map_err(|error| match error {
                    crate::proto::Error::UnsupportedCollation => Error::Condition(
                        StatusCode::FORBIDDEN,
                        Condition::SupportedCollation(request.path.contains("/calendars/")),
                    ),
                    other => other.into(),
                })?;
                self.report(&user, origin, node, report).await
            }
            "GET" | "HEAD" => {
                let node = self.resolve(&user, &target).await?;
                self.get(&user, origin, node, request.method == Method::HEAD).await
            }
            "PUT" => self.put(&user, origin, &target, &request.headers, body).await,
            "DELETE" => {
                let node = self.resolve(&user, &target).await?;
                self.delete(&user, node, &request.headers).await
            }
            "MKCALENDAR" | "MKCOL" => {
                let mkcol = if body.is_empty() { None } else { Some(MkCol::parse(body)?) };
                self.mkcol(&user, &target, request.method.as_str() == "MKCALENDAR", mkcol).await
            }
            "PROPPATCH" => {
                let node = self.resolve(&user, &target).await?;
                let update = PropertyUpdate::parse(body)?;
                self.proppatch(&user, node, update).await
            }
            "COPY" | "MOVE" => {
                let node = self.resolve(&user, &target).await?;
                let destination = request
                    .headers
                    .get("destination")
                    .and_then(|value| value.to_str().ok())
                    .and_then(path::destination)
                    .ok_or(Error::Status(StatusCode::BAD_REQUEST))?;
                let overwrite = request.headers.get("overwrite").is_none_or(|value| value.as_bytes() != b"F");
                self.copy_move(&user, node, destination, overwrite, request.method.as_str() == "MOVE").await
            }
            "POST" => {
                let node = self.resolve(&user, &target).await?;
                self.post(&user, node, body).await
            }
            "LOCK" | "UNLOCK" | "ACL" => Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED)),
            _ => Err(Error::Status(StatusCode::NOT_IMPLEMENTED)),
        }
    }

    fn options(&self, user: &PrincipalInfo) -> DavResponse {
        let mut response = status(StatusCode::OK);
        let headers = response.headers_mut();
        headers.insert("dav", HeaderValue::from_static(if user.mail { COMPLIANCE } else { COMPLIANCE_WITHOUT_MAIL }));
        headers.insert(
            header::ALLOW,
            HeaderValue::from_static(
                "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MKCALENDAR, COPY, MOVE, REPORT, POST",
            ),
        );
        response
    }

    /// The children of a node for depth 1.
    async fn children(&self, user: &PrincipalInfo, node: &Node) -> Result<Vec<Node>, Error> {
        Ok(match node {
            Node::Root => vec![Node::Principals, Node::CalendarHome, Node::AddressbookHome],
            Node::Principals => vec![Node::Principal(user.clone())],
            Node::CalendarHome => self.home_collections(user, true).await?.into_iter().map(Node::Collection).collect(),
            Node::AddressbookHome => {
                self.home_collections(user, false).await?.into_iter().map(Node::Collection).collect()
            }
            Node::Collection(collection @ Collection::Calendar { info, .. }) => self
                .groupware
                .events(collection.viewer(user.id), info.id)
                .await?
                .into_iter()
                .map(|event| Node::Event(collection.clone(), event))
                .collect(),
            Node::Collection(collection @ Collection::Addressbook { owner, info, .. }) => self
                .groupware
                .contacts(*owner, Some(info.id))
                .await?
                .into_iter()
                .map(|contact| Node::Contact(collection.clone(), contact))
                .collect(),
            _ => Vec::new(),
        })
    }

    /// The content of objects that a set of properties needs: calendar or address data.
    async fn contents(
        &self,
        user: &PrincipalInfo,
        nodes: &[Node],
        propfind: &PropFind,
    ) -> Result<HashMap<Uuid, Content>, Error> {
        let wants_data = propfind.properties().iter().any(|prop| {
            matches!(
                prop,
                DavProperty::CalDav(CalDavProperty::CalendarData(_))
                    | DavProperty::CardDav(CardDavProperty::AddressData(_))
            )
        });
        let mut contents = HashMap::new();
        if !wants_data {
            return Ok(contents);
        }
        let mut events: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        let mut contacts: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for node in nodes {
            match node {
                Node::Event(collection, event) => events.entry(collection.owner()).or_default().push(event.id),
                Node::Contact(collection, contact) => contacts.entry(collection.owner()).or_default().push(contact.id),
                _ => {}
            }
        }
        for (owner, ids) in events {
            for (event, text) in self.groupware.event_data(Viewer::of(user.id, owner), &ids).await? {
                contents.insert(event.id, Content { text: Some(text), instances: None });
            }
        }
        for (owner, ids) in contacts {
            for (contact, text) in self.groupware.contact_data(owner, &ids).await? {
                contents.insert(contact.id, Content { text: Some(text), instances: None });
            }
        }
        Ok(contents)
    }

    /// An object as a program gets it (KPR 0004, 8.1): attachments of events and tasks by addresses that it asks with
    /// the same login, pictures in the card, where every program looks for them – up to `pictures` bytes.
    async fn shown(&self, origin: &str, owner: Uuid, text: String, pictures: &mut u64) -> Result<String, Error> {
        let name = |property: &mut kernoid_pim::Property, attachment: &Attachment| {
            property.value =
                format!("{origin}{}", path::attachment(owner, attachment.id, attachments::title(property)));
        };
        let mut none = 0;
        let within = if text.trim_start().starts_with("BEGIN:VCARD") { pictures } else { &mut none };
        Ok(self.groupware.given_out(owner, text, within, name).await?)
    }

    /// An object that a program sends, with what kernoid keeps as an attachment named (KPR 0004, 20); `None` for one
    /// that stays as it was sent.
    async fn taken(
        &self,
        viewer: Viewer,
        origin: &str,
        old: Option<Uuid>,
        text: &str,
    ) -> Result<Option<String>, Error> {
        if !attachments::may_hold(text) {
            return Ok(None);
        }
        let before = match old {
            Some(id) => self.groupware.object_text(viewer, id).await?,
            None => None,
        };
        let address = |uri: &str| path::attachment_at(origin, uri);
        Ok(self.groupware.received(viewer, before.as_deref(), text, address).await?)
    }

    async fn multistatus(
        &self,
        user: &PrincipalInfo,
        origin: &str,
        nodes: Vec<Node>,
        propfind: &PropFind,
        mut contents: HashMap<Uuid, Content>,
    ) -> Result<MultiStatus, Error> {
        let mut multistatus = MultiStatus::new(Vec::with_capacity(nodes.len()));
        let mut instances_limit = ical::MAX_INSTANCES;
        let mut pictures = PICTURES_WITHIN;
        for node in &nodes {
            let object = match node {
                Node::Event(collection, event) => Some((collection.owner(), event.id)),
                Node::Contact(collection, contact) => Some((collection.owner(), contact.id)),
                _ => None,
            };
            let mut content = object.and_then(|(_, id)| contents.remove(&id)).unwrap_or_default();
            if let (Some((owner, _)), Some(text)) = (object, content.text.take()) {
                content.text = Some(self.shown(origin, owner, text, &mut pictures).await?);
            }
            multistatus.add_response(self.response(user, node, propfind, &content, &mut instances_limit).await?);
        }
        Ok(multistatus)
    }

    async fn propfind(
        &self,
        user: &PrincipalInfo,
        origin: &str,
        node: Node,
        depth: Depth,
        propfind: PropFind,
    ) -> Result<DavResponse, Error> {
        let mut nodes = vec![node.clone()];
        if node.is_collection() && !matches!(depth, Depth::Zero) {
            nodes.extend(self.children(user, &node).await?);
        }
        let contents = self.contents(user, &nodes, &propfind).await?;
        let multistatus = self.multistatus(user, origin, nodes, &propfind, contents).await?;
        Ok(xml(StatusCode::MULTI_STATUS, multistatus))
    }

    async fn get(&self, user: &PrincipalInfo, origin: &str, node: Node, head: bool) -> Result<DavResponse, Error> {
        let (text, tag, content_type, schedule_tag) = match &node {
            Node::Event(collection, event) => {
                // What was read with the content: it may have changed since the name was looked up.
                let (event, text) = self
                    .groupware
                    .event_data(collection.viewer(user.id), &[event.id])
                    .await?
                    .pop()
                    .ok_or(Error::NotFound)?;
                (text, event_etag(&event), "text/calendar; charset=utf-8", Some(event.schedule_tag))
            }
            Node::Contact(collection, contact) => {
                let (_, text) = self
                    .groupware
                    .contact_data(collection.owner(), &[contact.id])
                    .await?
                    .pop()
                    .ok_or(Error::NotFound)?;
                (text, format!("\"{}\"", contact.modseq), "text/vcard; charset=utf-8", None)
            }
            _ => return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED)),
        };
        let owner = match &node {
            Node::Event(collection, _) | Node::Contact(collection, _) => collection.owner(),
            _ => user.id,
        };
        let mut pictures = PICTURES_WITHIN;
        let text = self.shown(origin, owner, text, &mut pictures).await?;
        let length = text.len();
        let mut response = http::Response::new(if head { Vec::new() } else { text.into_bytes() });
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(header::ETAG, HeaderValue::from_str(&tag).expect("digits"));
        if head {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        if let Some(tag) = schedule_tag {
            headers.insert("schedule-tag", etag(tag));
        }
        Ok(response)
    }

    async fn put(
        &self,
        user: &PrincipalInfo,
        origin: &str,
        target: &Target,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<DavResponse, Error> {
        let text = std::str::from_utf8(body).map_err(|_| match target {
            Target::CalendarObject(..) => Error::Condition(StatusCode::FORBIDDEN, Condition::SupportedCalendarData),
            _ => Error::Condition(StatusCode::FORBIDDEN, Condition::SupportedAddressData),
        })?;
        let (status_code, modseq, schedule_tag, changed) = match target {
            Target::CalendarObject(home, segment, name) => {
                if *home != user.id {
                    return Err(Error::Forbidden);
                }
                let collection = self.calendar_collection(user.id, segment).await?;
                let Collection::Calendar { info, level, .. } = &collection else {
                    return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED));
                };
                let viewer = collection.viewer(user.id);
                if *level < Level::Write {
                    return Err(Error::Forbidden);
                }
                let old = self.groupware.event_by_name(viewer, info.id, name).await?;
                let mut expect = expect(headers, old.as_ref().map(|event| event.modseq))?;
                if old.as_ref().is_some_and(|event| event.reduced) {
                    return Err(GroupwareError::Private.into());
                }
                if let Some(wanted) = headers.get("if-schedule-tag-match").and_then(|value| value.to_str().ok()) {
                    let tag = wanted.trim().trim_matches('"').parse().unwrap_or(-1_i64);
                    if old.as_ref().is_none_or(|event| event.schedule_tag != tag) {
                        return Err(Error::Status(StatusCode::PRECONDITION_FAILED));
                    }
                    // Checked once more under the store's lock; an ETag beside it already names one version.
                    if expect == Expect::Any {
                        expect = Expect::ScheduleTag(tag);
                    }
                }
                let taken = self.taken(viewer, origin, old.map(|event| event.id), text).await?;
                let text = taken.as_deref().unwrap_or(text);
                // Scheduling (KPR 0004, 7): invitations, updates and answers go out by mail.
                let scheduled = match self.groupware.put_event_scheduled(viewer, info.id, name, text, expect).await? {
                    Ok(scheduled) => scheduled,
                    Err(ScheduleRefusal::OrganizerChange) => {
                        return Err(Error::Condition(StatusCode::FORBIDDEN, Condition::SameOrganizerInAllComponents));
                    }
                    Err(ScheduleRefusal::AttendeeChange) => {
                        return Err(Error::Condition(StatusCode::FORBIDDEN, Condition::AllowedAttendeeObjectChange));
                    }
                };
                let written = scheduled.written;
                let code = if written.created { StatusCode::CREATED } else { StatusCode::NO_CONTENT };
                (code, written.event.modseq, Some(written.event.schedule_tag), scheduled.changed || taken.is_some())
            }
            Target::Contact(home, segment, name) => {
                if *home != user.id {
                    return Err(Error::Forbidden);
                }
                let collection = self.addressbook_collection(user.id, segment).await?;
                let Collection::Addressbook { info, level, .. } = &collection else {
                    return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED));
                };
                if *level < Level::Write {
                    return Err(Error::Forbidden);
                }
                let viewer = collection.viewer(user.id);
                let old = self.groupware.contact_by_name(viewer.account(), info.id, name).await?;
                let expect = expect(headers, old.as_ref().map(|contact| contact.modseq))?;
                let taken = self.taken(viewer, origin, old.map(|contact| contact.id), text).await?;
                let text = taken.as_deref().unwrap_or(text);
                let (contact, created) = self.groupware.put_contact(viewer, info.id, name, text, expect).await?;
                let code = if created { StatusCode::CREATED } else { StatusCode::NO_CONTENT };
                (code, contact.modseq, None, taken.is_some())
            }
            _ => return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED)),
        };
        let mut response = status(status_code);
        // Stored as sent, the ETag is that of what the client has; changed by scheduling or with an attachment taken
        // out of it, there is none, so that the
        // client fetches it again (RFC 4791, 5.3.4).
        if !changed {
            response.headers_mut().insert(header::ETAG, etag(modseq));
        }
        if let Some(tag) = schedule_tag {
            response.headers_mut().insert("schedule-tag", etag(tag));
        }
        Ok(response)
    }

    async fn delete(&self, user: &PrincipalInfo, node: Node, headers: &HeaderMap) -> Result<DavResponse, Error> {
        match node {
            Node::Event(collection, event) => {
                if collection.level() < Level::Write {
                    return Err(Error::Forbidden);
                }
                let expect = expect(headers, Some(event.modseq))?;
                // `Schedule-Reply: F` keeps an attendee's removal quiet (RFC 6638, 8.1).
                if headers.get("schedule-reply").is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"F")) {
                    self.groupware.destroy_event(collection.viewer(user.id), event.id, expect).await?;
                } else {
                    self.groupware.destroy_event_scheduled(collection.viewer(user.id), event.id, expect).await?;
                }
            }
            Node::Contact(collection, contact) => {
                if collection.level() < Level::Write {
                    return Err(Error::Forbidden);
                }
                let expect = expect(headers, Some(contact.modseq))?;
                self.groupware.destroy_contact(collection.owner(), contact.id, expect).await?;
            }
            Node::Collection(Collection::Calendar { owner, info, level, .. }) => {
                // Removing a collection someone shared would remove it for its owner (OPEN: leaving a share).
                if level < Level::Admin || owner != info.account {
                    return Err(Error::Forbidden);
                }
                self.groupware.destroy_calendar(Viewer::of(user.id, owner), info.id, true).await?;
            }
            Node::Collection(Collection::Addressbook { owner, info, level, .. }) => {
                if level < Level::Admin || owner != info.account {
                    return Err(Error::Forbidden);
                }
                self.groupware.destroy_addressbook(owner, info.id, true).await?;
            }
            _ => return Err(Error::Forbidden),
        }
        Ok(status(StatusCode::NO_CONTENT))
    }

    async fn mkcol(
        &self,
        user: &PrincipalInfo,
        target: &Target,
        is_mkcalendar: bool,
        mkcol: Option<MkCol>,
    ) -> Result<DavResponse, Error> {
        let props = mkcol.as_ref().map(|mkcol| mkcol.props.clone()).unwrap_or_default();
        let wants_calendar = is_mkcalendar
            || props.iter().any(|prop| {
                matches!(&prop.property, DavProperty::WebDav(WebDavProperty::ResourceType))
                    && matches!(&prop.value, DavValue::ResourceTypes(types) if types.contains(&ResourceType::Calendar))
            });
        match target {
            Target::Calendar(home, segment) if *home == user.id => {
                if !wants_calendar {
                    return Err(Error::Condition(StatusCode::FORBIDDEN, Condition::ValidResourceType));
                }
                if self.groupware.calendar_by_name(user.id, segment).await?.is_some() {
                    return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED));
                }
                // As with PROPPATCH: a zone kernoid cannot tell is not passed over.
                if props.iter().any(is_unknown_zone) {
                    return Err(Error::Condition(StatusCode::FORBIDDEN, Condition::ValidCalendarData));
                }
                let mut new =
                    NewCalendar { resource_name: Some(segment.clone()), name: segment.clone(), ..Default::default() };
                let mut dead = DeadProperties::default();
                for prop in &props {
                    apply_calendar_prop(prop, &mut new, &mut dead);
                }
                let id = self.groupware.create_calendar(user.id, new).await?;
                if !dead.is_empty() {
                    let update = CalendarUpdate { dead_properties: Some(dead.to_stored()), ..Default::default() };
                    self.groupware.update_calendar(user.id, id, update).await?;
                }
            }
            Target::Addressbook(home, segment) if *home == user.id => {
                let wants_addressbook = props.iter().any(|prop| {
                    matches!(&prop.value, DavValue::ResourceTypes(types) if types.contains(&ResourceType::AddressBook))
                });
                if is_mkcalendar || !wants_addressbook {
                    return Err(Error::Condition(StatusCode::FORBIDDEN, Condition::ValidResourceType));
                }
                if self.groupware.addressbook_by_name(user.id, segment).await?.is_some() {
                    return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED));
                }
                let mut new = NewAddressBook {
                    resource_name: Some(segment.clone()),
                    name: segment.clone(),
                    ..Default::default()
                };
                let mut dead = DeadProperties::default();
                for prop in &props {
                    match (&prop.property, &prop.value) {
                        (DavProperty::Dead(name), DavValue::Xml(xml)) => dead.set(&name.ns, &name.name, xml.clone()),
                        (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => {
                            new.name = name.clone();
                        }
                        (
                            DavProperty::CardDav(CardDavProperty::Named(CardDavName::AddressbookDescription)),
                            DavValue::String(description),
                        ) => {
                            new.description = Some(description.clone());
                        }
                        _ => {}
                    }
                }
                let id = self.groupware.create_addressbook(user.id, new).await?;
                if !dead.is_empty() {
                    let update = AddressBookUpdate { dead_properties: Some(dead.to_stored()), ..Default::default() };
                    self.groupware.update_addressbook(user.id, id, update).await?;
                }
            }
            Target::Calendar(..) | Target::Addressbook(..) => return Err(Error::Forbidden),
            _ => return Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED)),
        }
        if is_mkcalendar || mkcol.is_none() {
            return Ok(status(StatusCode::CREATED));
        }
        let accepted: Vec<DavPropertyValue> =
            props.into_iter().map(|prop| DavPropertyValue::empty(prop.property)).collect();
        Ok(xml(StatusCode::CREATED, MkColResponse(vec![PropStat::new_list(accepted)])))
    }

    async fn proppatch(&self, user: &PrincipalInfo, node: Node, update: PropertyUpdate) -> Result<DavResponse, Error> {
        let href = node.href(user.id);
        let set = update.set.iter().map(|prop| (&prop.property, true));
        let named: Vec<_> = set.chain(update.remove.iter().map(|prop| (prop, false))).collect();
        // All or nothing (RFC 4918, 9.2): one that cannot be changed, and the others stay as they are too.
        let (kept, others): (Vec<_>, Vec<_>) =
            named.iter().partition(|(property, is_set)| !changeable(&node, property, *is_set));
        let list = |properties: Vec<&(&DavProperty, bool)>| {
            PropStat::new_list(
                properties.into_iter().map(|(property, _)| DavPropertyValue::empty((*property).clone())).collect(),
            )
        };
        let refuse = |kept, others: Vec<_>, condition| {
            let mut refused = list(kept).with_status(StatusCode::FORBIDDEN);
            refused.error = Some(condition);
            let mut stats = vec![refused];
            if !others.is_empty() {
                stats.push(list(others).with_status(StatusCode::FAILED_DEPENDENCY));
            }
            Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(vec![Response::new_propstat(href.clone(), stats)])))
        };
        if !kept.is_empty() {
            return refuse(kept, others, Condition::CannotModifyProtectedProperty);
        }
        // A zone kernoid cannot tell is not set (RFC 4791, 5.2.2), and neither is anything else.
        let (kept, others): (Vec<_>, Vec<_>) = named.iter().partition(|(property, is_set)| {
            *is_set && update.set.iter().any(|prop| prop.property == **property && is_unknown_zone(prop))
        });
        if !kept.is_empty() {
            return refuse(kept, others, Condition::ValidCalendarData);
        }
        match node {
            Node::Collection(Collection::Calendar { owner, info, level, .. }) => {
                if level < Level::Admin {
                    return Err(Error::Forbidden);
                }
                let mut new = NewCalendar {
                    name: info.name.clone(),
                    description: info.description.clone(),
                    color: info.color.clone(),
                    sort_order: info.sort_order,
                    timezone: info.timezone.clone(),
                    ..Default::default()
                };
                let mut dead = DeadProperties::from_stored(&info.dead_properties);
                for prop in &update.set {
                    apply_calendar_prop(prop, &mut new, &mut dead);
                }
                for prop in &update.remove {
                    match prop {
                        DavProperty::CalDav(CalDavProperty::Named(CalDavName::CalendarDescription)) => {
                            new.description = None;
                        }
                        DavProperty::CalDav(CalDavProperty::Named(
                            CalDavName::TimezoneId | CalDavName::CalendarTimezone,
                        )) => new.timezone = None,
                        DavProperty::Dead(name) => {
                            dead.remove(&name.ns, &name.name);
                            if name.name == "calendar-color" {
                                new.color = None;
                            }
                        }
                        _ => {}
                    }
                }
                let update = CalendarUpdate {
                    name: Some(new.name),
                    description: Some(new.description),
                    color: Some(new.color),
                    sort_order: Some(new.sort_order),
                    timezone: Some(new.timezone),
                    dead_properties: Some(dead.to_stored()),
                    ..Default::default()
                };
                self.groupware.update_calendar(owner, info.id, update).await?;
            }
            Node::Collection(Collection::Addressbook { owner, info, level, .. }) => {
                if level < Level::Admin {
                    return Err(Error::Forbidden);
                }
                let mut update_ = AddressBookUpdate::default();
                let mut dead = DeadProperties::from_stored(&info.dead_properties);
                for prop in &update.set {
                    match (&prop.property, &prop.value) {
                        (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => {
                            update_.name = Some(name.clone());
                        }
                        (
                            DavProperty::CardDav(CardDavProperty::Named(CardDavName::AddressbookDescription)),
                            DavValue::String(description),
                        ) => {
                            update_.description = Some(Some(description.clone()));
                        }
                        (DavProperty::Dead(name), DavValue::Xml(xml)) => dead.set(&name.ns, &name.name, xml.clone()),
                        _ => {}
                    }
                }
                for prop in &update.remove {
                    match prop {
                        DavProperty::CardDav(CardDavProperty::Named(CardDavName::AddressbookDescription)) => {
                            update_.description = Some(None);
                        }
                        DavProperty::Dead(name) => dead.remove(&name.ns, &name.name),
                        _ => {}
                    }
                }
                update_.dead_properties = Some(dead.to_stored());
                self.groupware.update_addressbook(owner, info.id, update_).await?;
            }
            _ => return Err(Error::Forbidden),
        }
        let response = Response::new_propstat(href, vec![list(others)]);
        Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(vec![response])))
    }

    async fn copy_move(
        &self,
        user: &PrincipalInfo,
        node: Node,
        destination: Target,
        overwrite: bool,
        is_move: bool,
    ) -> Result<DavResponse, Error> {
        let (from, to_segment, to_name, is_event) = match (&node, &destination) {
            (Node::Event(collection, _), Target::CalendarObject(home, segment, name)) if *home == user.id => {
                (collection, segment, name, true)
            }
            (Node::Contact(collection, _), Target::Contact(home, segment, name)) if *home == user.id => {
                (collection, segment, name, false)
            }
            _ => return Err(Error::Status(StatusCode::FORBIDDEN)),
        };
        let to = if is_event {
            self.calendar_collection(user.id, to_segment).await?
        } else {
            self.addressbook_collection(user.id, to_segment).await?
        };
        if to.level() < Level::Write || from.level() < if is_move { Level::Write } else { Level::Read } {
            return Err(Error::Forbidden);
        }
        let (to_owner, to_id) = (to.owner(), to.id().ok_or(Error::Forbidden)?);
        let (source, target) = (from.viewer(user.id), to.viewer(user.id));
        if let Node::Event(_, event) = &node
            && is_move
        {
            // Before anything is replaced or copied.
            self.groupware.check_writable(source, event.id).await?;
        }
        // Whether something is there already, and replacing it is allowed.
        let existing = if is_event {
            self.groupware.event_by_name(target, to_id, to_name).await?.map(|event| event.id)
        } else {
            self.groupware.contact_by_name(to_owner, to_id, to_name).await?.map(|contact| contact.id)
        };
        if existing.is_some() && !overwrite {
            return Err(Error::Status(StatusCode::PRECONDITION_FAILED));
        }
        let same_store = from.owner() == to_owner;
        match &node {
            Node::Event(_, event) if is_move && same_store => {
                if let Some(existing) = existing.filter(|id| *id != event.id) {
                    self.groupware.destroy_event(target, existing, Expect::Any).await?;
                }
                self.groupware.move_event(source, event.id, to_id, Some(to_name)).await?;
            }
            Node::Contact(_, contact) if is_move && same_store => {
                if let Some(existing) = existing.filter(|id| *id != contact.id) {
                    self.groupware.destroy_contact(to_owner, existing, Expect::Any).await?;
                }
                self.groupware.move_contact(to_owner, contact.id, to_id, Some(to_name)).await?;
            }
            Node::Event(_, event) => {
                let mut attempts = Attempts::default();
                loop {
                    let found = self.groupware.event_data(source, &[event.id]).await?.pop();
                    let (event, text) = found.ok_or(Error::NotFound)?;
                    if is_move {
                        self.groupware.refuse_held(from.owner(), CALENDARS, event.calendar, event.id).await?;
                    }
                    let text = self.groupware.with_attachments_taken(source, target, text).await?;
                    self.groupware.put_copy(target, to_id, to_name, &text).await?;
                    if !is_move {
                        break;
                    }
                    // Changed since it was read, it is copied again: only what was copied goes.
                    match self.groupware.destroy_event(source, event.id, Expect::Version(event.modseq)).await {
                        Err(GroupwareError::Changed) if attempts.again().await => {}
                        result => break drop(result?),
                    }
                }
            }
            Node::Contact(_, contact) => {
                let mut attempts = Attempts::default();
                loop {
                    let found = self.groupware.contact_data(from.owner(), &[contact.id]).await?.pop();
                    let (contact, text) = found.ok_or(Error::NotFound)?;
                    if is_move {
                        self.groupware.refuse_held(from.owner(), CONTACTS, contact.addressbook, contact.id).await?;
                    }
                    let text = self.groupware.with_attachments_taken(source, target, text).await?;
                    self.groupware.put_contact(target, to_id, to_name, &text, Expect::Any).await?;
                    if !is_move {
                        break;
                    }
                    let read = Expect::Version(contact.modseq);
                    match self.groupware.destroy_contact(from.owner(), contact.id, read).await {
                        Err(GroupwareError::Changed) if attempts.again().await => {}
                        result => break drop(result?),
                    }
                }
            }
            _ => return Err(Error::Forbidden),
        }
        Ok(status(if existing.is_some() { StatusCode::NO_CONTENT } else { StatusCode::CREATED }))
    }

    async fn report(
        &self,
        user: &PrincipalInfo,
        origin: &str,
        node: Node,
        report: Report,
    ) -> Result<DavResponse, Error> {
        match report {
            Report::CalendarQuery(query) => {
                let Node::Collection(collection @ Collection::Calendar { info, .. }) = &node else {
                    return Err(Error::Status(StatusCode::FORBIDDEN));
                };
                let viewer = collection.viewer(user.id);
                let default_tz =
                    query::parse_tz(&query.timezone).unwrap_or_else(|| ical::time_zone(info.timezone.as_deref()));
                let filter_range = query::filter_range(&query);
                let data_range = query::data_range(&query.properties, filter_range);
                let candidates = match filter_range {
                    Some(range) => {
                        self.groupware
                            .events_between(viewer, Some(info.id), timestamp(range.start), timestamp(range.end))
                            .await?
                    }
                    None => self.groupware.events(viewer, info.id).await?,
                };
                let ids: Vec<Uuid> = candidates.iter().map(|event| event.id).collect();
                let data: HashMap<Uuid, String> = self
                    .groupware
                    .event_data(viewer, &ids)
                    .await?
                    .into_iter()
                    .map(|(event, text)| (event.id, text))
                    .collect();
                let mut nodes = Vec::new();
                let mut contents = HashMap::new();
                for event in candidates {
                    let Some(text) = data.get(&event.id) else { continue };
                    let Ok(parsed) = kernoid_pim::ical::parse(text) else { continue };
                    let instances = query::instances(&parsed, default_tz.clone(), data_range);
                    if !query::calendar_matches(&parsed, &query.filters, &instances, default_tz.clone()) {
                        continue;
                    }
                    let instances = Some((instances, default_tz.clone()));
                    contents.insert(event.id, Content { text: Some(text.clone()), instances });
                    nodes.push(Node::Event(collection.clone(), event));
                }
                let multistatus = self.multistatus(user, origin, nodes, &query.properties, contents).await?;
                Ok(xml(StatusCode::MULTI_STATUS, multistatus))
            }
            Report::AddressbookQuery(query) => {
                let Node::Collection(collection @ Collection::Addressbook { owner, info, .. }) = &node else {
                    return Err(Error::Status(StatusCode::FORBIDDEN));
                };
                let contacts = self.groupware.contacts(*owner, Some(info.id)).await?;
                let ids: Vec<Uuid> = contacts.iter().map(|contact| contact.id).collect();
                let data: HashMap<Uuid, String> = self
                    .groupware
                    .contact_data(*owner, &ids)
                    .await?
                    .into_iter()
                    .map(|(contact, text)| (contact.id, text))
                    .collect();
                let mut nodes = Vec::new();
                let mut contents = HashMap::new();
                let limit = query.limit.map_or(usize::MAX, |limit| limit as usize);
                for contact in contacts {
                    if nodes.len() >= limit {
                        break;
                    }
                    let Some(text) = data.get(&contact.id) else { continue };
                    let Ok(card) = kernoid_pim::vcard::parse(text) else { continue };
                    if !query::vcard_matches(&card, &query.filters) {
                        continue;
                    }
                    contents.insert(contact.id, Content { text: Some(text.clone()), instances: None });
                    nodes.push(Node::Contact(collection.clone(), contact));
                }
                let multistatus = self.multistatus(user, origin, nodes, &query.properties, contents).await?;
                Ok(xml(StatusCode::MULTI_STATUS, multistatus))
            }
            Report::CalendarMultiGet(multiget) | Report::AddressbookMultiGet(multiget) => {
                self.multiget(user, origin, multiget).await
            }
            Report::SyncCollection(sync) => {
                let Node::Collection(collection) = &node else { return Err(Error::Status(StatusCode::FORBIDDEN)) };
                let Some(id) = collection.id() else { return Err(Error::Status(StatusCode::FORBIDDEN)) };
                let viewer = collection.viewer(user.id);
                let since = match sync.sync_token.as_deref() {
                    Some(token) => parse_sync_token(token)
                        .ok_or(Error::Condition(StatusCode::FORBIDDEN, Condition::ValidSyncToken))?,
                    None => 0,
                };
                let changes = self.groupware.sync(viewer, id, since).await?;
                let mut nodes = Vec::new();
                let mut removed = Vec::new();
                for name in &changes.changed {
                    let found = match collection {
                        Collection::Calendar { info, .. } => self
                            .groupware
                            .event_by_name(viewer, info.id, name)
                            .await?
                            .map(|event| Node::Event(collection.clone(), event)),
                        Collection::Addressbook { owner, info, .. } => self
                            .groupware
                            .contact_by_name(*owner, info.id, name)
                            .await?
                            .map(|contact| Node::Contact(collection.clone(), contact)),
                        _ => None,
                    };
                    match found {
                        Some(node) => nodes.push(node),
                        None => removed.push(name.clone()),
                    }
                }
                removed.extend(changes.removed);
                let contents = self.contents(user, &nodes, &sync.properties).await?;
                let mut multistatus = self.multistatus(user, origin, nodes, &sync.properties, contents).await?;
                for name in removed {
                    multistatus.add_response(Response::new_status(
                        [format!("{}{}", collection.href(user.id), path::encode(&name))],
                        StatusCode::NOT_FOUND,
                    ));
                }
                multistatus.set_sync_token(sync_token(changes.token));
                Ok(xml(StatusCode::MULTI_STATUS, multistatus))
            }
            Report::FreeBusyQuery { range } => {
                let Node::Collection(Collection::Calendar { owner, info, level, .. }) = &node else {
                    return Err(Error::Status(StatusCode::FORBIDDEN));
                };
                if *level < Level::Freebusy {
                    return Err(Error::Forbidden);
                }
                let range = range.ok_or(Error::Status(StatusCode::BAD_REQUEST))?;
                let object = self.freebusy(Viewer::of(user.id, *owner), Some(vec![info.id]), range, Vec::new()).await?;
                let mut response = http::Response::new(object.to_string().into_bytes());
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/calendar; charset=utf-8"));
                Ok(response)
            }
            Report::ExpandProperty { properties } => {
                // The properties asked for on the node itself; hrefs are not expanded further (OPEN).
                let propfind = PropFind::Prop(properties);
                let response = self.response(user, &node, &propfind, &Content::default(), &mut 0).await?;
                Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(vec![response])))
            }
            Report::PrincipalPropertySearch(search) => {
                let text =
                    search.searches.iter().map(|(_, text)| text.trim()).find(|text| !text.is_empty()).unwrap_or("");
                let principals = self.groupware.search_principals(user.tenant, text, 50).await?;
                let propfind = PropFind::Prop(search.properties);
                let nodes = principals.into_iter().map(Node::Principal).collect();
                let multistatus = self.multistatus(user, origin, nodes, &propfind, HashMap::new()).await?;
                Ok(xml(StatusCode::MULTI_STATUS, multistatus))
            }
            Report::PrincipalMatch { properties } => {
                let propfind = PropFind::Prop(properties);
                let multistatus = self
                    .multistatus(user, origin, vec![Node::Principal(user.clone())], &propfind, HashMap::new())
                    .await?;
                Ok(xml(StatusCode::MULTI_STATUS, multistatus))
            }
            Report::AclPrincipalPropSet { .. } => Ok(xml(StatusCode::MULTI_STATUS, MultiStatus::new(Vec::new()))),
            Report::PrincipalSearchPropertySet => {
                let set = PrincipalSearchPropertySet(vec![
                    (WebDavProperty::DisplayName.into(), "Name"),
                    (CalDavName::CalendarUserAddressSet.into(), "Address"),
                ]);
                Ok(xml(StatusCode::OK, set))
            }
        }
    }

    async fn multiget(&self, user: &PrincipalInfo, origin: &str, multiget: MultiGet) -> Result<DavResponse, Error> {
        let mut nodes = Vec::new();
        let mut missing = Vec::new();
        for href in &multiget.hrefs {
            let path = match href.find("://") {
                Some(_) => path::destination(href),
                None => path::parse(href),
            };
            let node = match path {
                Some(target @ (Target::CalendarObject(..) | Target::Contact(..))) => {
                    self.resolve(user, &target).await.ok()
                }
                _ => None,
            };
            match node {
                Some(node) => nodes.push(node),
                None => missing.push(href.clone()),
            }
        }
        let contents = self.contents(user, &nodes, &multiget.properties).await?;
        let mut multistatus = self.multistatus(user, origin, nodes, &multiget.properties, contents).await?;
        for href in missing {
            multistatus.add_response(Response::new_status([href], StatusCode::NOT_FOUND));
        }
        Ok(xml(StatusCode::MULTI_STATUS, multistatus))
    }

    /// Free/busy of an account's calendars – `calendars`, or all – over `range` (RFC 4791, 7.10), as the viewer sees
    /// it: a guest is not told of confidential events.
    pub(crate) async fn freebusy(
        &self,
        viewer: Viewer,
        calendars: Option<Vec<Uuid>>,
        range: TimeRange,
        extra: Vec<kernoid_pim::Property>,
    ) -> Result<kernoid_pim::Component, Error> {
        let zones: HashMap<Uuid, Option<String>> = self
            .groupware
            .calendars(viewer.account())
            .await?
            .into_iter()
            .map(|info| (info.id, info.timezone))
            .collect();
        let calendars = calendars.unwrap_or_else(|| zones.keys().copied().collect());
        let mut busy = query::Busy::new();
        for calendar in calendars {
            let candidates = self
                .groupware
                .events_between(viewer, Some(calendar), timestamp(range.start), timestamp(range.end))
                .await?;
            let ids: Vec<Uuid> = candidates.iter().map(|event| event.id).collect();
            let tz = ical::time_zone(zones.get(&calendar).cloned().flatten().as_deref());
            for (_, text) in self.groupware.event_data(viewer, &ids).await? {
                let Ok(parsed) = kernoid_pim::ical::parse(&text) else { continue };
                let instances = query::instances(&parsed, tz.clone(), Some(range));
                query::busy_times(&parsed, &instances, &range, &mut busy);
            }
        }
        Ok(query::freebusy_object(&range, busy, extra))
    }

    async fn post(&self, user: &PrincipalInfo, node: Node, body: &[u8]) -> Result<DavResponse, Error> {
        match node {
            Node::Collection(Collection::Outbox { owner }) if owner == user.id => {
                crate::schedule::outbox_post(self, user, body).await
            }
            _ => Err(Error::Status(StatusCode::METHOD_NOT_ALLOWED)),
        }
    }
}

/// A Unix time as a date, for the store's time ranges; the open ends of a range stay open.
fn timestamp(value: i64) -> Option<jiff::Timestamp> {
    if value == i64::MIN || value == i64::MAX { None } else { jiff::Timestamp::from_second(value).ok() }
}

/// Whether `PROPPATCH` may set (or else remove) a property of what `node` is: what kernoid does not know, and of a
/// collection what belongs to its owner.
fn changeable(node: &Node, property: &DavProperty, is_set: bool) -> bool {
    match (node, property) {
        (Node::Collection(Collection::Calendar { .. } | Collection::Addressbook { .. }), DavProperty::Dead(_)) => true,
        // It always has a name.
        (
            Node::Collection(Collection::Calendar { .. } | Collection::Addressbook { .. }),
            DavProperty::WebDav(WebDavProperty::DisplayName),
        ) => is_set,
        (Node::Collection(Collection::Calendar { .. }), DavProperty::CalDav(CalDavProperty::Named(name))) => {
            matches!(name, CalDavName::CalendarDescription | CalDavName::CalendarTimezone | CalDavName::TimezoneId)
        }
        (Node::Collection(Collection::Addressbook { .. }), DavProperty::CardDav(CardDavProperty::Named(name))) => {
            matches!(name, CardDavName::AddressbookDescription)
        }
        _ => false,
    }
}

/// The IANA name of the zone an iCalendar object describes.
fn zone_of(text: &str) -> Option<String> {
    let calendar = kernoid_pim::ical::parse(text).ok()?;
    let name = calendar.components("VTIMEZONE").find_map(|zone| zone.text("TZID"))?;
    kernoid_pim::tz::Zones::of(&calendar).iana_name(&name)
}

/// Whether this is a calendar's `calendar-timezone` without a zone kernoid can tell.
fn is_unknown_zone(prop: &DavPropertyValue) -> bool {
    matches!(prop.property, DavProperty::CalDav(CalDavProperty::Named(CalDavName::CalendarTimezone)))
        && !matches!(&prop.value, DavValue::Data(text) if zone_of(text).is_some())
}

/// A property of `MKCALENDAR` or `PROPPATCH` on a calendar: the known ones change the calendar, the rest are kept
/// as dead properties. Apple's colour and order also set the calendar's own.
fn apply_calendar_prop(prop: &DavPropertyValue, new: &mut NewCalendar, dead: &mut DeadProperties) {
    match (&prop.property, &prop.value) {
        (DavProperty::WebDav(WebDavProperty::DisplayName), DavValue::String(name)) => new.name = name.clone(),
        (DavProperty::CalDav(CalDavProperty::Named(name)), value) => match (name, value) {
            (CalDavName::CalendarDescription, DavValue::String(description)) => {
                new.description = Some(description.clone());
            }
            (CalDavName::TimezoneId, DavValue::String(tz)) => new.timezone = Some(tz.trim().to_owned()),
            (CalDavName::CalendarTimezone, DavValue::Data(text)) => {
                if let Some(tz) = zone_of(text) {
                    new.timezone = Some(tz);
                }
            }
            (CalDavName::SupportedCalendarComponentSet, DavValue::Components(components)) => {
                new.components = components.clone();
            }
            _ => {}
        },
        (DavProperty::Dead(name), DavValue::Xml(xml)) => {
            dead.set(&name.ns, &name.name, xml.clone());
            let text = dead.get(&name.ns, &name.name).and_then(|property| property.text());
            match (name.name.as_str(), text) {
                ("calendar-color", Some(color)) => new.color = Some(color),
                ("calendar-order", Some(order)) => new.sort_order = order.parse().unwrap_or(new.sort_order),
                _ => {}
            }
        }
        _ => {}
    }
}
