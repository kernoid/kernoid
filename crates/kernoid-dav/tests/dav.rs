// SPDX-License-Identifier: AGPL-3.0-or-later
//! CalDAV and CardDAV as clients use them, against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use http::{HeaderMap, HeaderValue, Method, StatusCode};
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup, role::Principal};
use kernoid_dav::{Dav, DavRequest, DavResponse};
use kernoid_groupware::{
    Expect, Groupware, Viewer,
    attachments::{named, reference},
};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::PgPool;
use uuid::Uuid;

const ORIGIN: &str = "https://login.firma.example";
const WHO: &str = "operator";

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

struct Setup {
    identity: Identity,
    dav: Dav,
    tenant: Uuid,
}

async fn setup(pool: PgPool) -> Setup {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance =
        identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    let domain = DomainName::parse("firma.example").unwrap();
    let token = identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    let dns = FakeDns::default();
    dns.0
        .lock()
        .unwrap()
        .insert(format!("{CHALLENGE_LABEL}.firma.example"), vec![format!("kernoid-verification={token}")]);
    identity.verify_tenant_domain(instance, tenant, &domain, &dns, WHO).await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys.clone());
    let mail = Mail::new(pool, blobs, Limits::default());
    Setup { identity, dav: Dav::new(Groupware::new(mail, keys)), tenant }
}

impl Setup {
    async fn account(&self, local: &str) -> Uuid {
        let address = Address::parse(&format!("{local}@firma.example")).unwrap();
        self.identity.add_account(self.tenant, &address, local, WHO).await.unwrap()
    }

    async fn request(
        &self,
        account: Uuid,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> DavResponse {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), HeaderValue::from_str(value).unwrap());
        }
        self.dav
            .handle(DavRequest {
                method: Method::from_bytes(method.as_bytes()).unwrap(),
                path: path.into(),
                headers: map,
                body: body.as_bytes().to_vec(),
                account,
                origin: ORIGIN.into(),
            })
            .await
    }
}

fn text(response: &DavResponse) -> String {
    String::from_utf8_lossy(response.body()).into_owned()
}

fn event(uid: &str, start: &str, rule: &str, summary: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         DTSTART:{start}\r\nDURATION:PT1H\r\n{rule}SUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

const PROPFIND_DISCOVERY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:A="urn:ietf:params:xml:ns:carddav">
  <D:prop><D:current-user-principal/><C:calendar-home-set/><A:addressbook-home-set/><C:calendar-user-address-set/></D:prop>
</D:propfind>"#;

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_client_discovers_creates_writes_queries_and_syncs(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let home = format!("/dav/calendars/{alice}/");

    // Discovery: the root names the principal, the principal the homes.
    let response = setup.request(alice, "PROPFIND", "/dav/", &[("depth", "0")], PROPFIND_DISCOVERY).await;
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    assert!(text(&response).contains(&format!("/dav/principals/{alice}/")), "{}", text(&response));
    let response = setup
        .request(alice, "PROPFIND", &format!("/dav/principals/{alice}/"), &[("depth", "0")], PROPFIND_DISCOVERY)
        .await;
    let body = text(&response);
    assert!(body.contains(&home), "{body}");
    assert!(body.contains("mailto:alice@firma.example"), "{body}");

    // The home lists the default calendar, inbox and outbox.
    let response = setup
        .request(alice, "PROPFIND", &home, &[("depth", "1")], r#"<propfind xmlns="DAV:"><prop><resourcetype/><displayname/><getctag xmlns="http://calendarserver.org/ns/"/></prop></propfind>"#)
        .await;
    let body = text(&response);
    assert!(body.contains("Calendar") && body.contains("inbox/") && body.contains("schedule-outbox"), "{body}");

    // MKCALENDAR with Apple's colour.
    let work = format!("{home}work/");
    let response = setup
        .request(
            alice,
            "MKCALENDAR",
            &work,
            &[],
            r#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:A="http://apple.com/ns/ical/">
                 <D:set><D:prop><D:displayname>Work</D:displayname><A:calendar-color>#3DDC97FF</A:calendar-color>
                 <C:calendar-timezone-id>Europe/Berlin</C:calendar-timezone-id></D:prop></D:set></C:mkcalendar>"#,
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED, "{}", text(&response));
    let response = setup
        .request(alice, "PROPFIND", &work, &[("depth", "0")], r#"<propfind xmlns="DAV:" xmlns:A="http://apple.com/ns/ical/"><prop><displayname/><A:calendar-color/></prop></propfind>"#)
        .await;
    let body = text(&response);
    assert!(body.contains("Work") && body.contains("#3DDC97FF"), "{body}");

    // PUT: created with an ETag, If-None-Match refuses a second time.
    let weekly = event("weekly@firma", "20261005T090000Z", "RRULE:FREQ=WEEKLY\r\n", "Weekly");
    let response = setup.request(alice, "PUT", &format!("{work}weekly.ics"), &[("if-none-match", "*")], &weekly).await;
    assert_eq!(response.status(), StatusCode::CREATED, "{}", text(&response));
    let etag = response.headers().get("etag").unwrap().to_str().unwrap().to_owned();
    let response = setup.request(alice, "PUT", &format!("{work}weekly.ics"), &[("if-none-match", "*")], &weekly).await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let response = setup.request(alice, "PUT", &format!("{work}other.ics"), &[], &weekly).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(text(&response).contains("no-uid-conflict"), "{}", text(&response));
    let once = event("once@firma", "20261102T140000Z", "", "Once");
    setup.request(alice, "PUT", &format!("{work}once.ics"), &[], &once).await;

    let response = setup.request(alice, "GET", &format!("{work}weekly.ics"), &[], "").await;
    assert_eq!(text(&response), weekly);
    assert_eq!(response.headers().get("etag").unwrap().to_str().unwrap(), etag);

    // calendar-query with a time range in December: only the weekly event, expanded on request.
    let query = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:prop><D:getetag/><C:calendar-data><C:expand start="20261201T000000Z" end="20261215T000000Z"/></C:calendar-data></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:time-range start="20261201T000000Z" end="20261215T000000Z"/></C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let response = setup.request(alice, "REPORT", &work, &[("depth", "1")], query).await;
    let body = text(&response);
    assert!(body.contains("weekly.ics") && !body.contains("once.ics"), "{body}");
    assert_eq!(body.matches("RECURRENCE-ID").count(), 2, "{body}");

    // A text match on SUMMARY.
    let query = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:prop-filter name="SUMMARY"><C:text-match>onc</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let body = text(&setup.request(alice, "REPORT", &work, &[("depth", "1")], query).await);
    assert!(body.contains("once.ics") && !body.contains("weekly.ics"), "{body}");

    // multiget, with an unknown href.
    let multiget = format!(
        r#"<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
        <D:href>{work}once.ics</D:href><D:href>{work}missing.ics</D:href></C:calendar-multiget>"#
    );
    let body = text(&setup.request(alice, "REPORT", &work, &[], &multiget).await);
    assert!(body.contains("SUMMARY:Once") && body.contains("404"), "{body}");

    // sync-collection: everything first, then only the change.
    let sync = |token: &str| {
        format!(
            r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token>{token}</D:sync-token><D:sync-level>1</D:sync-level>
            <D:prop><D:getetag/></D:prop></D:sync-collection>"#
        )
    };
    let body = text(&setup.request(alice, "REPORT", &work, &[], &sync("")).await);
    assert!(body.contains("weekly.ics") && body.contains("once.ics"), "{body}");
    let token = body.split("<D:sync-token>").nth(1).and_then(|rest| rest.split('<').next()).unwrap().to_owned();
    let response = setup.request(alice, "DELETE", &format!("{work}once.ics"), &[], "").await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let body = text(&setup.request(alice, "REPORT", &work, &[], &sync(&token)).await);
    assert!(body.contains("once.ics") && body.contains("404") && !body.contains("weekly.ics"), "{body}");
    let body = text(&setup.request(alice, "REPORT", &work, &[], &sync("urn:kernoid:sync:999999")).await);
    assert!(body.contains("valid-sync-token"), "{body}");

    // free-busy-query: the weekly event's December instances.
    let freebusy = r#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
      <C:time-range start="20261207T000000Z" end="20261208T000000Z"/></C:free-busy-query>"#;
    let body = text(&setup.request(alice, "REPORT", &work, &[], freebusy).await).replace("\r\n ", "");
    assert!(body.contains("FREEBUSY;FBTYPE=BUSY:20261207T090000Z/20261207T100000Z"), "{body}");

    // Another account sees nothing of Alice's home.
    let bob = setup.account("bob").await;
    let response = setup.request(bob, "PROPFIND", &home, &[("depth", "0")], "").await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn contacts_and_shared_calendars(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let books = format!("/dav/addressbooks/{alice}/");

    // The default address book, a contact, a query.
    let body = text(&setup.request(alice, "PROPFIND", &books, &[("depth", "1")], "").await);
    let book = body
        .split("<D:href>")
        .filter_map(|part| part.split('<').next())
        .find(|href| href.len() > books.len() && href.starts_with(&books))
        .unwrap()
        .to_owned();
    let card =
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:carol\r\nFN:Carol Example\r\nEMAIL:carol@example.org\r\nEND:VCARD\r\n";
    let response = setup.request(alice, "PUT", &format!("{book}carol.vcf"), &[], card).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let query = r#"<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
      <D:prop><D:getetag/><C:address-data><C:prop name="FN"/></C:address-data></D:prop>
      <C:filter><C:prop-filter name="EMAIL"><C:text-match match-type="starts-with">carol</C:text-match></C:prop-filter></C:filter>
    </C:addressbook-query>"#;
    let body = text(&setup.request(alice, "REPORT", &book, &[("depth", "1")], query).await);
    assert!(body.contains("FN:Carol Example") && !body.contains("EMAIL"), "{body}");
    let response = setup.request(alice, "PUT", &format!("{book}bad.vcf"), &[], "not a card").await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Alice shares her default calendar with Bob for reading: it appears in his home, read-only.
    let groupware = &setup.dav;
    let _ = groupware;
    let calendars = format!("/dav/calendars/{alice}/");
    let body = text(&setup.request(alice, "PROPFIND", &calendars, &[("depth", "1")], "").await);
    let default = body
        .split("<D:href>")
        .filter_map(|part| part.split('<').next())
        .find(|href| {
            href.starts_with(&calendars)
                && href.len() > calendars.len()
                && !href.ends_with("inbox/")
                && !href.ends_with("outbox/")
        })
        .unwrap()
        .to_owned();
    let calendar_id = default.trim_end_matches('/').rsplit('/').next().unwrap().parse::<Uuid>().unwrap();
    setup
        .request(alice, "PUT", &format!("{default}a.ics"), &[], &event("a@firma", "20261110T100000Z", "", "Shared"))
        .await;
    setup.identity.share_collection(alice, alice, calendar_id, Principal::Account(bob), "read").await.unwrap();

    let bob_home = format!("/dav/calendars/{bob}/");
    let body = text(&setup.request(bob, "PROPFIND", &bob_home, &[("depth", "1")], "").await);
    let shared = format!("{bob_home}shared-{calendar_id}/");
    assert!(body.contains(&shared), "{body}");
    let response = setup.request(bob, "GET", &format!("{shared}a.ics"), &[], "").await;
    assert!(text(&response).contains("SUMMARY:Shared"));
    let response = setup
        .request(bob, "PUT", &format!("{shared}b.ics"), &[], &event("b@firma", "20261111T100000Z", "", "No"))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Free/busy through Bob's outbox for Alice: allowed, since he may read her calendar.
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb1\r\n\
         DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T000000Z\r\nDTEND:20261111T000000Z\r\n\
         ORGANIZER:mailto:bob@firma.example\r\nATTENDEE:mailto:alice@firma.example\r\nATTENDEE:mailto:nobody@else.example\r\n\
         END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let response = setup.request(bob, "POST", &format!("{bob_home}outbox/"), &[], request).await;
    let body = text(&response).replace("\r\n ", "");
    assert!(body.contains("2.0;Success") && body.contains("20261110T100000Z/20261110T110000Z"), "{body}");
    assert!(body.contains("3.7;Invalid calendar user"), "{body}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn properties_reports_and_refused_bodies(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let home = format!("/dav/calendars/{alice}/");
    let books = format!("/dav/addressbooks/{alice}/");

    // An address book by extended MKCOL, answered with an mkcol-response.
    let response = setup
        .request(
            alice,
            "MKCOL",
            &format!("{books}team/"),
            &[],
            r#"<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:set><D:prop>
                 <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype><D:displayname>Team</D:displayname>
                 <C:addressbook-description>Colleagues</C:addressbook-description></D:prop></D:set></D:mkcol>"#,
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED, "{}", text(&response));
    assert!(text(&response).contains("mkcol-response"), "{}", text(&response));

    // A property of the client's own, set, read, listed by allprop and propname, removed.
    let calendar = format!("{home}work/");
    setup.request(alice, "MKCALENDAR", &calendar, &[], "").await;
    let set = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:x" xmlns:A="http://apple.com/ns/ical/">
        <D:set><D:prop><X:note><X:b>bold &amp; more</X:b></X:note><A:calendar-order>3</A:calendar-order></D:prop></D:set></D:propertyupdate>"#;
    let response = setup.request(alice, "PROPPATCH", &calendar, &[], set).await;
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    assert!(text(&response).contains("200 OK"), "{}", text(&response));
    let get = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:x" xmlns:A="http://apple.com/ns/ical/"><D:prop><X:note/><A:calendar-order/><X:missing/></D:prop></D:propfind>"#;
    let body = text(&setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], get).await);
    assert!(
        body.contains("<x:note xmlns:x=\"urn:example:x\"><b xmlns=\"urn:example:x\">bold &amp; more</b></x:note>"),
        "{body}"
    );
    assert!(body.contains("<A:calendar-order>3</A:calendar-order>") && body.contains("404 Not Found"), "{body}");
    let all = r#"<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;
    let body = text(&setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], all).await);
    assert!(body.contains("bold &amp; more") && body.contains("<D:displayname>work</D:displayname>"), "{body}");
    let names = r#"<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>"#;
    let body = text(&setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], names).await);
    assert!(body.contains("<D:sync-token/>") && body.contains("<CS:getctag/>"), "{body}");
    let remove = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:x"><D:remove><D:prop><X:note/></D:prop></D:remove></D:propertyupdate>"#;
    setup.request(alice, "PROPPATCH", &calendar, &[], remove).await;
    let body = text(&setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], get).await);
    assert!(!body.contains("bold"), "{body}");

    // ACL properties and the reports a calendar supports.
    let acl = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-privilege-set/><D:supported-report-set/><D:acl/><D:supported-privilege-set/></D:prop></D:propfind>"#;
    let body = text(&setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], acl).await);
    assert!(body.contains("<D:privilege><D:write-content/></D:privilege>"), "{body}");
    assert!(body.contains("<D:report><C:calendar-query/></D:report>") && body.contains("<D:protected/>"), "{body}");

    // expand-property and principal-property-search.
    let expand = r#"<D:expand-property xmlns:D="DAV:"><D:property name="current-user-principal"/></D:expand-property>"#;
    let body = text(&setup.request(alice, "REPORT", &format!("/dav/principals/{alice}/"), &[], expand).await);
    assert!(body.contains(&format!("<D:current-user-principal><D:href>/dav/principals/{alice}/</D:href>")), "{body}");
    let search = r#"<D:principal-property-search xmlns:D="DAV:"><D:property-search><D:prop><D:displayname/></D:prop>
        <D:match>ali</D:match></D:property-search><D:prop><D:displayname/></D:prop></D:principal-property-search>"#;
    let body = text(&setup.request(alice, "REPORT", "/dav/principals/", &[], search).await);
    assert!(body.contains(&format!("/dav/principals/{alice}/")), "{body}");

    // A report kernoid does not know, a document type, a body that is not XML.
    let response = setup.request(alice, "REPORT", &calendar, &[], r#"<D:version-tree xmlns:D="DAV:"/>"#).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(text(&response).contains("supported-report"));
    let doctype =
        r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY e "x">]><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;
    let response = setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], doctype).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = setup.request(alice, "PROPFIND", &calendar, &[("depth", "0")], "<D:propfind").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_override_of_an_endless_series_is_expanded(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let work = format!("/dav/calendars/{alice}/work/");
    let made = setup
        .request(alice, "MKCALENDAR", &work, &[], r#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>Work</D:displayname></D:prop></D:set></C:mkcalendar>"#)
        .await;
    assert_eq!(made.status(), StatusCode::CREATED, "{}", text(&made));
    let series = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:s@firma\r\nDTSTAMP:20261001T080000Z\r\n\
        DTSTART;TZID=Europe/Berlin:20261121T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY\r\nSUMMARY:Serie\r\nEND:VEVENT\r\n\
        BEGIN:VEVENT\r\nUID:s@firma\r\nDTSTAMP:20261001T080000Z\r\nRECURRENCE-ID;TZID=Europe/Berlin:20261121T090000\r\n\
        DTSTART;TZID=Europe/Berlin:20261121T090000\r\nDURATION:PT1H\r\nSUMMARY:Einmal\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let put = setup.request(alice, "PUT", &format!("{work}s.ics"), &[], series).await;
    assert_eq!(put.status(), StatusCode::CREATED, "{}", text(&put));
    // A time range open to the end: the series alone gives every instance there is.
    let query = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:prop><C:calendar-data><C:expand start="20261120T000000Z" end="20261206T000000Z"/></C:calendar-data></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:time-range start="20261120T000000Z"/></C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let body = text(&setup.request(alice, "REPORT", &work, &[("depth", "1")], query).await).replace("\r\n ", "");
    assert_eq!(body.matches("SUMMARY:Einmal").count(), 1, "{body}");
    assert_eq!(body.matches("SUMMARY:Serie").count(), 2, "{body}");
    assert!(body.contains("RECURRENCE-ID:20261121T080000Z"), "{body}");
}

/// Dates of all-day events are those of the calendar, whatever its zone is to UTC.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn all_day_events_are_expanded_on_their_days(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    for (name, zone) in [("berlin", "Europe/Berlin"), ("york", "America/New_York")] {
        let path = format!("/dav/calendars/{alice}/{name}/");
        assert_eq!(setup.request(alice, "MKCALENDAR", &path, &[], "").await.status(), StatusCode::CREATED);
        let set = format!(
            r#"<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop>
               <C:calendar-timezone-id>{zone}</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>"#
        );
        let set = setup.request(alice, "PROPPATCH", &path, &[], &set).await;
        assert!(text(&set).contains("200 OK"), "{}", text(&set));
        let day = event("day", "20261224T000000Z", "", "Eve").replace(
            "DTSTART:20261224T000000Z\r\nDURATION:PT1H",
            "DTSTART;VALUE=DATE:20261224\r\nDTEND;VALUE=DATE:20261225",
        );
        let put = setup.request(alice, "PUT", &format!("{path}day.ics"), &[], &day).await;
        assert_eq!(put.status(), StatusCode::CREATED, "{}", text(&put));
        let data = r#"<D:prop><C:calendar-data><C:expand start="20261201T000000Z" end="20270101T000000Z"/></C:calendar-data></D:prop>"#;
        let query = format!(
            r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">{data}
               <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
               <C:time-range start="20261201T000000Z" end="20270101T000000Z"/></C:comp-filter></C:comp-filter></C:filter>
               </C:calendar-query>"#
        );
        let get = format!(
            r#"<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">{data}
               <D:href>{path}day.ics</D:href></C:calendar-multiget>"#
        );
        for report in [query, get] {
            let body = text(&setup.request(alice, "REPORT", &path, &[("depth", "1")], &report).await);
            assert!(body.contains("DTSTART;VALUE=DATE:20261224"), "{zone}: {body}");
            assert!(body.contains("DTEND;VALUE=DATE:20261225"), "{zone}: {body}");
        }
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn conditions_name_any_of_several_versions(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let calendar = format!("/dav/calendars/{alice}/work/");
    setup.request(alice, "MKCALENDAR", &calendar, &[], "").await;
    let at = format!("{calendar}e.ics");
    let body = event("e", "20261224T090000Z", "", "One");
    let put = async |name: &str, value: &str| {
        let response = setup.request(alice, "PUT", &at, &[(name, value)], &body).await;
        (response.status(), response.headers().get("etag").map(|tag| tag.to_str().unwrap().to_owned()))
    };
    // Nothing is there yet that could match.
    assert_eq!(put("if-match", "*").await.0, StatusCode::PRECONDITION_FAILED);
    let (status, tag) = put("if-none-match", "*").await;
    assert_eq!(status, StatusCode::CREATED);
    let tag = tag.unwrap();
    assert_eq!(put("if-none-match", &tag).await.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(put("if-none-match", &format!("\"x\", {tag}")).await.0, StatusCode::PRECONDITION_FAILED);
    assert_eq!(put("if-match", "\"999\", \"998\"").await.0, StatusCode::PRECONDITION_FAILED);
    let (status, _) = put("if-match", &format!("\"999\", W/{tag}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, tag) = put("if-none-match", "\"999\"").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(put("if-match", "*").await.0, StatusCode::NO_CONTENT);
    let stale = tag.unwrap();
    let gone = setup.request(alice, "DELETE", &at, &[("if-match", &stale)], "").await;
    assert_eq!(gone.status(), StatusCode::PRECONDITION_FAILED);
    let (_, tag) = put("if-match", "*").await;
    let list = format!("{stale}, {}", tag.unwrap());
    let gone = setup.request(alice, "DELETE", &at, &[("if-match", &list)], "").await;
    assert_eq!(gone.status(), StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn protected_properties_are_refused_with_all_others(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let calendar = format!("/dav/calendars/{alice}/work/");
    let book = format!("/dav/addressbooks/{alice}/people/");
    setup.request(alice, "MKCALENDAR", &calendar, &[], "").await;
    let made = r#"<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:set><D:prop>
        <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype></D:prop></D:set></D:mkcol>"#;
    assert_eq!(setup.request(alice, "MKCOL", &book, &[], made).await.status(), StatusCode::CREATED);
    for path in [&calendar, &book] {
        let update = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:x"><D:set><D:prop>
            <D:displayname>Renamed</D:displayname><X:note>kept</X:note><D:getetag>"1"</D:getetag></D:prop></D:set>
            <D:remove><D:prop><D:resourcetype/></D:prop></D:remove></D:propertyupdate>"#;
        let response = setup.request(alice, "PROPPATCH", path, &[], update).await;
        assert_eq!(response.status(), StatusCode::MULTI_STATUS);
        let body = text(&response);
        let (refused, others) = body.split_once("</D:propstat>").unwrap();
        assert!(refused.contains("<D:getetag/><D:resourcetype/>") && refused.contains("403 Forbidden"), "{body}");
        assert!(refused.contains("<D:cannot-modify-protected-property/>"), "{body}");
        assert!(others.contains("<D:displayname/>") && others.contains("424 Failed Dependency"), "{body}");
        let get = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:x"><D:prop><D:displayname/><X:note/></D:prop></D:propfind>"#;
        let body = text(&setup.request(alice, "PROPFIND", path, &[("depth", "0")], get).await);
        assert!(!body.contains("Renamed") && !body.contains("kept"), "{body}");
        // Without them the others are set.
        let update = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:x"><D:set><D:prop>
            <D:displayname>Renamed</D:displayname><X:note>kept</X:note></D:prop></D:set></D:propertyupdate>"#;
        let body = text(&setup.request(alice, "PROPPATCH", path, &[], update).await);
        assert!(body.contains("200 OK") && !body.contains("403"), "{body}");
        let body = text(&setup.request(alice, "PROPFIND", path, &[("depth", "0")], get).await);
        assert!(body.contains("Renamed") && body.contains("kept"), "{body}");
    }
}

/// What is answered as set is set: a zone that says nothing is refused, and a new address book keeps what it is given.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn nothing_is_said_to_be_set_that_is_not(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let calendar = format!("/dav/calendars/{alice}/work/");
    setup.request(alice, "MKCALENDAR", &calendar, &[], "").await;
    let set = |zone: &str| {
        format!(
            "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>\
             <D:displayname>Renamed</D:displayname><C:calendar-timezone>{zone}</C:calendar-timezone></D:prop></D:set>\
             </D:propertyupdate>"
        )
    };
    let zone = |name: &str| {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//EN\r\nBEGIN:VTIMEZONE\r\nTZID:{name}\r\nBEGIN:STANDARD\r\n\
             DTSTART:20200101T000000\r\nTZOFFSETFROM:+0137\r\nTZOFFSETTO:+0137\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n\
             END:VCALENDAR\r\n"
        )
    };
    for bad in ["nonsense".to_owned(), zone("Nowhere")] {
        let body = text(&setup.request(alice, "PROPPATCH", &calendar, &[], &set(&bad)).await);
        assert!(body.contains("valid-calendar-data") && body.contains("403") && body.contains("424"), "{body}");
        assert!(!body.contains("200 OK"), "{body}");
    }
    let body = text(&setup.request(alice, "PROPPATCH", &calendar, &[], &set(&zone("Europe/Berlin"))).await);
    assert!(body.contains("200 OK") && !body.contains("403"), "{body}");

    // A calendar made with one is not made.
    let made = format!("/dav/calendars/{alice}/made/");
    let types = "<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>";
    for (method, root, types) in [("MKCALENDAR", "C:mkcalendar", ""), ("MKCOL", "D:mkcol", types)] {
        let body = |zone: &str| {
            format!(
                "<{root} xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>{types}\
                 <C:calendar-timezone>{zone}</C:calendar-timezone></D:prop></D:set></{root}>"
            )
        };
        for bad in ["nonsense".to_owned(), zone("Nowhere")] {
            let response = setup.request(alice, method, &made, &[], &body(&bad)).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method}");
            assert!(text(&response).contains("valid-calendar-data"), "{}", text(&response));
        }
        // It would be 405 if one of them were there.
        let response = setup.request(alice, method, &made, &[], &body(&zone("Europe/Berlin"))).await;
        assert_eq!(response.status(), StatusCode::CREATED, "{method}: {}", text(&response));
        assert_eq!(setup.request(alice, "DELETE", &made, &[], "").await.status(), StatusCode::NO_CONTENT);
    }

    let book = format!("/dav/addressbooks/{alice}/people/");
    let made = r#"<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav" xmlns:X="urn:example:x"><D:set><D:prop>
        <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype><X:note>kept</X:note></D:prop></D:set></D:mkcol>"#;
    assert_eq!(setup.request(alice, "MKCOL", &book, &[], made).await.status(), StatusCode::CREATED);
    let get = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:x"><D:prop><X:note/></D:prop></D:propfind>"#;
    let body = text(&setup.request(alice, "PROPFIND", &book, &[("depth", "0")], get).await);
    assert!(body.contains("kept"), "{body}");
}

/// An event with details in every place one can hide them, of the given `CLASS`.
fn classified(uid: &str, start: &str, class: &str, summary: &str) -> String {
    event(uid, start, "", summary).replace(
        "END:VEVENT",
        &format!(
            "CLASS:{class}\r\nLOCATION:Clinic\r\nDESCRIPTION:Bring the papers\r\nATTENDEE:mailto:doctor@else.example\r\n\
             ATTACH:https://else.example/report.pdf\r\nX-NOTE:Results\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n\
             TRIGGER:-PT5M\r\nDESCRIPTION:Leave now\r\nEND:VALARM\r\nEND:VEVENT"
        ),
    )
}

const DETAILS: [&str; 7] = ["Surgery", "Clinic", "papers", "doctor", "report.pdf", "Results", "Leave now"];

/// KPR 0004, 9.1: whoever a calendar is shared with – at any level – sees of a private event only its time, and
/// nothing at all of a confidential one, through every method and report; neither can be written.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn private_and_confidential_events_stay_the_owners(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let groupware = setup.dav.groupware().clone();
    let calendar = groupware.default_calendar(alice).await.unwrap();
    let own = format!("/dav/calendars/{alice}/{}/", calendar.resource_name);
    let shared = format!("/dav/calendars/{bob}/shared-{}/", calendar.id);
    let private = classified("private@firma", "20261110T100000Z", "PRIVATE", "Surgery");
    let secret = classified("secret@firma", "20261110T140000Z", "CONFIDENTIAL", "Surgery");
    // A class nobody knows counts as private (RFC 5545, 3.8.1.3).
    let odd = classified("odd@firma", "20261110T160000Z", "X-INNER-CIRCLE", "Surgery");
    for (name, text) in [("private.ics", &private), ("secret.ics", &secret), ("odd.ics", &odd)] {
        let response = setup.request(alice, "PUT", &format!("{own}{name}"), &[], text).await;
        assert_eq!(response.status(), StatusCode::CREATED, "{}", self::text(&response));
    }
    // A series in public with one instance of its own class each.
    let series = event("series@firma", "20261102T080000Z", "RRULE:FREQ=DAILY;COUNT=4\r\n", "Standup").replace(
        "END:VCALENDAR",
        "BEGIN:VEVENT\r\nUID:series@firma\r\nDTSTAMP:20261001T080000Z\r\nRECURRENCE-ID:20261103T080000Z\r\n\
         DTSTART:20261103T090000Z\r\nDURATION:PT1H\r\nCLASS:PRIVATE\r\nSUMMARY:Surgery\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:series@firma\r\nDTSTAMP:20261001T080000Z\r\nRECURRENCE-ID:20261104T080000Z\r\n\
         DTSTART:20261104T100000Z\r\nDURATION:PT1H\r\nCLASS:CONFIDENTIAL\r\nSUMMARY:Surgery\r\nEND:VEVENT\r\n\
         END:VCALENDAR",
    );
    setup.request(alice, "PUT", &format!("{own}series.ics"), &[], &series).await;

    let get = async |account, path: String| setup.request(account, "GET", &path, &[], "").await;
    let report = async |body: &str| text(&setup.request(bob, "REPORT", &shared, &[("depth", "1")], body).await);
    let sync = |token: &str| {
        format!(
            r#"<D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:sync-token>{token}</D:sync-token>
            <D:sync-level>1</D:sync-level><D:prop><D:getetag/><C:calendar-data/></D:prop></D:sync-collection>"#
        )
    };
    let token = |body: &str| body.split("<D:sync-token>").nth(1).unwrap().split('<').next().unwrap().to_owned();
    // The highest level is still not the owner's.
    for level in ["read", "admin"] {
        setup.identity.share_collection(alice, alice, calendar.id, Principal::Account(bob), level).await.unwrap();

        let response = get(bob, format!("{shared}private.ics")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let etag = response.headers()["etag"].to_str().unwrap().to_owned();
        let body = text(&response);
        for detail in DETAILS {
            assert!(!body.contains(detail), "{detail} in {body}");
        }
        assert!(body.contains("DTSTART:20261110T100000Z") && body.contains("DURATION:PT1H"), "{body}");
        assert!(body.contains("UID:private@firma") && body.contains("CLASS:PRIVATE"), "{body}");
        let body = text(&get(bob, format!("{shared}odd.ics")).await);
        assert!(body.contains("DTSTART:20261110T160000Z") && !body.contains("Surgery"), "{body}");
        assert_eq!(get(bob, format!("{shared}secret.ics")).await.status(), StatusCode::NOT_FOUND);
        let head = setup.request(bob, "HEAD", &format!("{shared}secret.ics"), &[], "").await;
        assert_eq!(head.status(), StatusCode::NOT_FOUND);
        let body = text(&get(bob, format!("{shared}series.ics")).await);
        assert!(
            body.contains("SUMMARY:Standup") && !body.contains("Surgery") && !body.contains("20261104T10"),
            "{body}"
        );
        assert!(body.contains("EXDATE:20261104T080000Z") && body.contains("DTSTART:20261103T090000Z"), "{body}");

        // Listed, synced, fetched by name, queried: the same.
        let list = r#"<propfind xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><prop><getetag/><getcontentlength/><C:calendar-data/></prop></propfind>"#;
        let listed = text(&setup.request(bob, "PROPFIND", &shared, &[("depth", "1")], list).await);
        let synced = report(&sync("")).await;
        let multiget = report(&format!(
            r#"<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
            <D:href>{shared}private.ics</D:href><D:href>{shared}secret.ics</D:href></C:calendar-multiget>"#
        ))
        .await;
        let query = |filter: &str| {
            format!(
                r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>
                <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{filter}</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#
            )
        };
        let queried = report(&query("")).await;
        for body in [&listed, &synced, &multiget, &queried] {
            for detail in DETAILS {
                assert!(!body.contains(detail), "{detail} in {body}");
            }
            assert!(body.contains("private.ics") && !body.contains("secret@firma"), "{body}");
        }
        for body in [&listed, &synced, &queried] {
            assert!(!body.contains("secret.ics"), "{body}");
        }
        assert!(!listed.contains(&format!("<D:getcontentlength>{}<", private.len())), "{listed}");
        // Nor does a search tell what is hidden, or where a hidden instance is.
        for name in ["SUMMARY", "LOCATION", "DESCRIPTION"] {
            for word in ["Surgery", "Clinic", "papers"] {
                let body = report(&query(&format!(
                    r#"<C:prop-filter name="{name}"><C:text-match>{word}</C:text-match></C:prop-filter>"#
                )))
                .await;
                assert!(!body.contains(".ics"), "{body}");
            }
        }
        let body = report(&query(r#"<C:time-range start="20261110T140000Z" end="20261110T150000Z"/>"#)).await;
        assert!(!body.contains(".ics"), "{body}");
        let body = report(&query(r#"<C:time-range start="20261104T000000Z" end="20261105T000000Z"/>"#)).await;
        assert!(!body.contains(".ics"), "{body}");

        // Busy with what is private; nothing of what is confidential.
        let freebusy = r#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
          <C:time-range start="20261110T000000Z" end="20261111T000000Z"/></C:free-busy-query>"#;
        let busy = report(freebusy).await.replace("\r\n ", "");
        assert!(busy.contains("20261110T100000Z/20261110T110000Z") && !busy.contains("20261110T14"), "{busy}");

        // Not changed, moved, deleted, nor overwritten with the copy that lacks the details.
        let copy = text(&get(bob, format!("{shared}private.ics")).await);
        for (name, condition) in [("private.ics", etag.as_str()), ("private.ics", "*")] {
            let response =
                setup.request(bob, "PUT", &format!("{shared}{name}"), &[("if-match", condition)], &copy).await;
            assert!(response.status().is_client_error(), "{}", response.status());
        }
        let overwrite = event("secret@firma", "20261110T140000Z", "", "Mine");
        for path in ["secret.ics", "series.ics", "private.ics"] {
            let response = setup.request(bob, "PUT", &format!("{shared}{path}"), &[], &overwrite).await;
            assert!(response.status().is_client_error(), "{}", response.status());
            let response = setup.request(bob, "DELETE", &format!("{shared}{path}"), &[], "").await;
            assert!(response.status().is_client_error(), "{}", response.status());
            let bobs = groupware.default_calendar(bob).await.unwrap().resource_name;
            let to = format!("/dav/calendars/{bob}/{bobs}/taken.ics");
            let response =
                setup.request(bob, "MOVE", &format!("{shared}{path}"), &[("destination", to.as_str())], "").await;
            assert!(response.status().is_client_error(), "{}", response.status());
            assert_eq!(get(bob, to).await.status(), StatusCode::NOT_FOUND);
        }
        // Nor does a guest make what the owner's other guests could not see (draft-ietf-jmap-calendars, 5.9).
        let hidden = classified("bobs@firma", "20261112T100000Z", "PRIVATE", "Bob's");
        let response = setup.request(bob, "PUT", &format!("{shared}bobs.ics"), &[], &hidden).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    // A guest does not remove a calendar with events only its owner may delete.
    assert!(setup.request(bob, "DELETE", &shared, &[], "").await.status().is_client_error());

    // The owner has everything, as it was written.
    assert_eq!(text(&get(alice, format!("{own}private.ics")).await), private);
    assert_eq!(text(&get(alice, format!("{own}secret.ics")).await), secret);
    assert_eq!(text(&get(alice, format!("{own}series.ics")).await), series);

    // What becomes confidential goes for the guest, what is so already never shows in a sync.
    let before = token(&report(&sync("")).await);
    setup.request(alice, "PUT", &format!("{own}secret.ics"), &[], &secret.replace("Clinic", "Hospital")).await;
    let body = report(&sync(&before)).await;
    assert!(!body.contains(".ics"), "{body}");
    setup.request(alice, "PUT", &format!("{own}private.ics"), &[], &private.replace("PRIVATE", "CONFIDENTIAL")).await;
    let body = report(&sync(&before)).await;
    assert!(body.contains("private.ics") && body.contains("404") && !body.contains("calendar-data"), "{body}");
    let before = token(&body);
    setup.request(alice, "DELETE", &format!("{own}secret.ics"), &[], "").await;
    let body = report(&sync(&before)).await;
    assert!(!body.contains(".ics"), "{body}");
    setup.request(alice, "PUT", &format!("{own}private.ics"), &[], &private.replace("PRIVATE", "PUBLIC")).await;
    let body = report(&sync(&before)).await;
    assert!(body.contains("private.ics") && body.contains("Clinic"), "{body}");
}

fn task(uid: &str, lines: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VTODO\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         SUMMARY:{uid}\r\n{lines}END:VTODO\r\nEND:VCALENDAR\r\n"
    )
}

/// KPR 0004, 11 to 13: tasks have a collection of their own, which a client finds by its component set.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tasks_have_their_own_collection(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let home = format!("/dav/calendars/{alice}/");
    let groupware = setup.dav.groupware().clone();
    let calendar = format!("{home}{}/", groupware.default_calendar(alice).await.unwrap().resource_name);
    let list = format!("{home}{}/", groupware.default_task_list(alice).await.unwrap().resource_name);
    let components = r#"<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:supported-calendar-component-set/></D:prop></D:propfind>"#;
    let set = async |path: &str| text(&setup.request(alice, "PROPFIND", path, &[("depth", "0")], components).await);
    let (of_calendar, of_list) = (set(&calendar).await, set(&list).await);
    assert!(of_calendar.contains("VEVENT") && !of_calendar.contains("VTODO"), "{of_calendar}");
    assert!(of_list.contains("VTODO") && !of_list.contains("VEVENT"), "{of_list}");

    // Neither takes the other's.
    let paint = task("paint", "DUE:20261105T170000Z\r\nX-OTHER;X-P=1:kept\r\n");
    let once = event("once", "20261102T140000Z", "", "Once");
    for (path, body) in [(&calendar, &paint), (&list, &once)] {
        let response = setup.request(alice, "PUT", &format!("{path}x.ics"), &[], body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(text(&response).contains("supported-calendar-component"), "{}", text(&response));
    }
    let paint_at = format!("{list}paint.ics");
    let response = setup.request(alice, "PUT", &paint_at, &[], &paint).await;
    assert_eq!(response.status(), StatusCode::CREATED, "{}", text(&response));
    // Stored as sent: it has an ETag, and reads as it was written.
    let tag = response.headers().get("etag").unwrap().to_str().unwrap().to_owned();
    assert_eq!(text(&setup.request(alice, "GET", &paint_at, &[], "").await), paint);
    let moved = setup
        .request(
            alice,
            "MOVE",
            &paint_at,
            &[("destination", &format!("https://login.firma.example{calendar}p.ics"))],
            "",
        )
        .await;
    assert_eq!(moved.status(), StatusCode::FORBIDDEN, "{}", text(&moved));

    // What is still to do, as clients ask for it (RFC 4791, 7.8.9).
    let done = task("done", "STATUS:COMPLETED\r\nCOMPLETED:20261103T100000Z\r\nPERCENT-COMPLETE:100\r\n");
    setup.request(alice, "PUT", &format!("{list}done.ics"), &[], &done).await;
    let open = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO">
        <C:prop-filter name="COMPLETED"><C:is-not-defined/></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let body = text(&setup.request(alice, "REPORT", &list, &[("depth", "1")], open).await);
    assert!(body.contains("paint.ics") && !body.contains("done.ics"), "{body}");
    let range = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO">
        <C:time-range start="20261105T000000Z" end="20261106T000000Z"/></C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let body = text(&setup.request(alice, "REPORT", &list, &[("depth", "1")], range).await);
    assert!(body.contains("paint.ics"), "{body}");

    // Ticked off over CalDAV with the ETag, it is so for everyone; a stale one is refused.
    let ticked = paint.replace("END:VTODO", "STATUS:COMPLETED\r\nCOMPLETED:20261104T100000Z\r\nEND:VTODO");
    let response = setup.request(alice, "PUT", &paint_at, &[("if-match", &tag)], &ticked).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = setup.request(alice, "PUT", &paint_at, &[("if-match", &tag)], &paint).await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);

    // A collection made without saying is for both.
    setup.request(alice, "MKCALENDAR", &format!("{home}both/"), &[], "").await;
    let both = set(&format!("{home}both/")).await;
    assert!(both.contains("VTODO") && both.contains("VEVENT"), "{both}");
    for (name, body) in [("t.ics", &task("t", "")), ("e.ics", &once)] {
        let response = setup.request(alice, "PUT", &format!("{home}both/{name}"), &[], body).await;
        assert_eq!(response.status(), StatusCode::CREATED, "{}", text(&response));
    }
}

/// KPR 0004, 14: a guest's categories and alarms are theirs, in CalDAV as in JMAP.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_shared_task_has_everybodys_own_alarms(pool: PgPool) {
    const ALARM: &str = "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:x\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n";
    let setup = setup(pool).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let list = setup.dav.groupware().default_task_list(alice).await.unwrap();
    setup.identity.share_collection(alice, alice, list.id, Principal::Account(bob), "write").await.unwrap();
    let own = format!("/dav/calendars/{alice}/{}/paint.ics", list.resource_name);
    let shared = format!("/dav/calendars/{bob}/shared-{}/paint.ics", list.id);
    let hers = task("paint", &format!("DUE:20261105T170000Z\r\nCATEGORIES:hers\r\n{ALARM}"));
    setup.request(alice, "PUT", &own, &[], &hers).await;
    let get = async |account, path: &str| text(&setup.request(account, "GET", path, &[], "").await);
    let seen = get(bob, &shared).await;
    assert!(seen.contains("SUMMARY:paint") && !seen.contains("hers") && !seen.contains("VALARM"), "{seen}");

    // Bob adds an alarm and a category, and nothing else: what is stored is not his text, so there is no ETag.
    let mine = seen.replace("END:VTODO", &format!("CATEGORIES:mine\r\n{ALARM}END:VTODO"));
    let response = setup.request(bob, "PUT", &shared, &[], &mine).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT, "{}", text(&response));
    assert!(response.headers().get("etag").is_none());
    let seen = get(bob, &shared).await;
    assert!(seen.contains("CATEGORIES:mine") && seen.contains("VALARM"), "{seen}");
    assert_eq!(get(alice, &own).await, hers);
    // Bob ticks it off; Alice keeps her own.
    let done = seen.replace("SUMMARY:paint", "SUMMARY:paint\r\nSTATUS:COMPLETED");
    setup.request(bob, "PUT", &shared, &[], &done).await;
    let now = get(alice, &own).await;
    assert!(now.contains("STATUS:COMPLETED") && now.contains("CATEGORIES:hers") && now.contains("VALARM"), "{now}");
    assert!(!now.contains("mine"), "{now}");
}

/// Two programs that saw the same version write at the same moment: one of them is told to read it again.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_version_is_replaced_once(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let codes = |responses: [DavResponse; 4]| {
        let mut codes = responses.map(|response| response.status().as_u16());
        codes.sort_unstable();
        codes
    };
    let work = format!("/dav/calendars/{alice}/work/");
    setup.request(alice, "MKCALENDAR", &work, &[], "").await;
    let path = format!("{work}once.ics");
    let made = setup.request(alice, "PUT", &path, &[], &event("once", "20270101T090000Z", "", "a")).await;
    let etag = made.headers()["etag"].to_str().unwrap().to_owned();
    let bodies = ["b", "c", "d", "e"].map(|summary| event("once", "20270101T090000Z", "", summary));
    let matching = [("if-match", etag.as_str())];
    let [a, b, c, d] = bodies.each_ref().map(|body| setup.request(alice, "PUT", &path, &matching, body));
    let (a, b, c, d) = tokio::join!(a, b, c, d);
    assert_eq!(codes([a, b, c, d]), [204, 412, 412, 412]);

    // The same for the schedule tag of a meeting (RFC 6638, 3.2.10), which each of these changes.
    let people = "ORGANIZER:mailto:alice@firma.example\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@firma.example\r\n\
                  ATTENDEE:mailto:carol@example.org\r\n";
    let path = format!("{work}meeting.ics");
    let made = setup.request(alice, "PUT", &path, &[], &event("meeting", "20270101T090000Z", people, "a")).await;
    let tag = made.headers()["schedule-tag"].to_str().unwrap().to_owned();
    let bodies = ["10", "11", "12", "13"].map(|hour| event("meeting", &format!("20270101T{hour}0000Z"), people, "a"));
    let matching = [("if-schedule-tag-match", tag.as_str())];
    let [a, b, c, d] = bodies.each_ref().map(|body| setup.request(alice, "PUT", &path, &matching, body));
    let (a, b, c, d) = tokio::join!(a, b, c, d);
    assert_eq!(codes([a, b, c, d]), [204, 412, 412, 412]);
}

/// Without mail there is no scheduling: a client is told so, and stores what it writes.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_mail_there_is_no_scheduling(pool: PgPool) {
    use kernoid_accounts::services::Service;
    let setup = setup(pool).await;
    let guest = Some(("erika@elsewhere.example", true));
    let erika = setup.identity.add_external_account(setup.tenant, "Erika", guest, WHO).await.unwrap();
    setup.identity.grant_service(erika, Service::Calendars, WHO).await.unwrap();
    let home = format!("/dav/calendars/{erika}/");
    let options = setup.request(erika, "OPTIONS", &home, &[], "").await;
    let classes = options.headers()["dav"].to_str().unwrap();
    assert!(classes.contains("calendar-access") && !classes.contains("schedule"), "{classes}");
    let discovery =
        PROPFIND_DISCOVERY.replace("<D:current", "<C:schedule-outbox-URL/><C:schedule-inbox-URL/><D:current");
    let principal = format!("/dav/principals/{erika}/");
    let body = text(&setup.request(erika, "PROPFIND", &principal, &[("depth", "0")], &discovery).await);
    assert!(body.contains(&home) && !body.contains("mailto:") && !body.contains("outbox/"), "{body}");
    let all = r#"<propfind xmlns="DAV:"><prop><displayname/></prop></propfind>"#;
    let body = text(&setup.request(erika, "PROPFIND", &home, &[("depth", "1")], all).await);
    assert!(body.contains("Calendar") && body.contains("Tasks") && !body.contains("box/"), "{body}");
}

/// A hold in the tenant of `account`, as an administrator sets it (KPR 0020, 5.3).
async fn hold(pool: &PgPool, account: Uuid, covers: &str, id: &str) {
    let set = sqlx::query!(
        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, set_by, set_at)
         SELECT gen_random_uuid(), t.instance_id, t.id, $2, $3, 'a dispute', 'test', now()
         FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
        account,
        covers,
        id,
    );
    assert_eq!(set.execute(pool).await.unwrap().rows_affected(), 1);
}

async fn lift(pool: &PgPool) {
    sqlx::query!("UPDATE privacy_holds SET lifted_at = now()").execute(pool).await.unwrap();
}

/// CalDAV and CardDAV delete nothing a hold keeps; what is held may still be changed (KPR 0020, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_entries(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.account("alice").await;
    let home = format!("/dav/calendars/{alice}/");
    let mkcalendar = r#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"/>"#;
    for name in ["work", "play"] {
        let made = setup.request(alice, "MKCALENDAR", &format!("{home}{name}/"), &[], mkcalendar).await;
        assert_eq!(made.status(), StatusCode::CREATED, "{}", text(&made));
    }
    let (one, two) = (format!("{home}work/one.ics"), format!("{home}play/two.ics"));
    for (path, uid) in [(&one, "one@firma"), (&two, "two@firma")] {
        let put = setup.request(alice, "PUT", path, &[], &event(uid, "20261102T140000Z", "", "Once")).await;
        assert_eq!(put.status(), StatusCode::CREATED);
    }
    let work = sqlx::query_scalar!("SELECT calendar_id FROM calendar_events WHERE uid = 'one@firma'");
    let work = work.fetch_one(&pool).await.unwrap();
    hold(&pool, alice, "object", &work.to_string()).await;

    let refused = setup.request(alice, "DELETE", &one, &[], "").await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(&refused).contains("a hold is in force") && !text(&refused).contains("dispute"), "{}", text(&refused));
    assert_eq!(setup.request(alice, "DELETE", &format!("{home}work/"), &[], "").await.status(), StatusCode::FORBIDDEN);
    let changed = event("one@firma", "20261102T140000Z", "", "Later");
    assert_eq!(setup.request(alice, "PUT", &one, &[], &changed).await.status(), StatusCode::NO_CONTENT);
    // Moved into another calendar it stays held; what lies there of its own is free.
    let to = format!("https://login.firma.example{home}play/one.ics");
    let moved = setup.request(alice, "MOVE", &one, &[("destination", &to)], "").await;
    assert_eq!(moved.status(), StatusCode::CREATED, "{}", text(&moved));
    let one = format!("{home}play/one.ics");
    assert_eq!(setup.request(alice, "DELETE", &one, &[], "").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(setup.request(alice, "DELETE", &two, &[], "").await.status(), StatusCode::NO_CONTENT);
    lift(&pool).await;
    assert_eq!(setup.request(alice, "DELETE", &one, &[], "").await.status(), StatusCode::NO_CONTENT);

    // Contacts, by their kind; the calendars are another.
    let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c@firma\r\nFN:Carol\r\nEND:VCARD\r\n";
    let book = sqlx::query_scalar!("SELECT resource_name FROM addressbooks WHERE account_id = $1 LIMIT 1", alice);
    setup.request(alice, "PROPFIND", &format!("/dav/addressbooks/{alice}/"), &[("depth", "1")], "").await;
    let carol = format!("/dav/addressbooks/{alice}/{}/carol.vcf", book.fetch_one(&pool).await.unwrap());
    assert_eq!(setup.request(alice, "PUT", &carol, &[], card).await.status(), StatusCode::CREATED);
    hold(&pool, alice, "kind", "contacts").await;
    assert_eq!(setup.request(alice, "DELETE", &carol, &[], "").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(setup.request(alice, "DELETE", &format!("{home}play/"), &[], "").await.status(), StatusCode::NO_CONTENT);
    lift(&pool).await;
    assert_eq!(setup.request(alice, "DELETE", &carol, &[], "").await.status(), StatusCode::NO_CONTENT);
}

const DATA: &[u8] = b"the minutes of the meeting";

impl Setup {
    /// A content that `account` stored for itself, not named yet.
    async fn store(&self, account: Uuid, kind: &str) -> Uuid {
        let content = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(bytes::Bytes::from_static(DATA))]);
        self.dav.groupware().store_attachment(account, account, kind, content, 1000).await.unwrap().id
    }

    /// The text of the one event of a calendar, as it is stored.
    async fn stored(&self, account: Uuid, calendar: Uuid) -> String {
        let (groupware, viewer) = (self.dav.groupware(), Viewer::owner(account));
        let id = groupware.events(viewer, calendar).await.unwrap()[0].id;
        unfold(&groupware.object_text(viewer, id).await.unwrap().unwrap())
    }
}

fn unfold(text: &str) -> String {
    text.replace("\r\n ", "")
}

/// Attachments of events have an address over CalDAV, and come back by it (KPR 0004, 8.1 and 20).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn attachments_go_out_by_address_and_come_back(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let groupware = setup.dav.groupware();
    let calendar = groupware.default_calendar(alice).await.unwrap();
    let id = setup.store(alice, "text/plain").await;
    let line = format!("ATTACH;FMTTYPE=text/plain;SIZE=26;FILENAME=The minutes.txt:{}\r\n", reference(id));
    let path = format!("/dav/calendars/{alice}/{}/one.ics", calendar.resource_name);
    let text_ = event("one", "20261110T100000Z", &line, "Meeting");
    groupware.put_event(Viewer::owner(alice), calendar.id, "one.ics", &text_, Expect::Any).await.unwrap();

    let address = format!("{ORIGIN}/dav/attachments/{alice}/{id}/The%20minutes.txt");
    let response = setup.request(alice, "GET", &path, &[], "").await;
    let got = text(&response);
    assert!(unfold(&got).contains(&format!("FILENAME=The minutes.txt:{address}")), "{got}");
    let report = format!(
        r#"<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data/></D:prop><D:href>{path}</D:href></C:calendar-multiget>"#
    );
    let home = format!("/dav/calendars/{alice}/{}/", calendar.resource_name);
    let body = text(&setup.request(alice, "REPORT", &home, &[("depth", "1")], &report).await);
    let query = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>"#;
    let queried = text(&setup.request(alice, "REPORT", &home, &[("depth", "1")], query).await);
    for body in [body, queried] {
        assert!(body.contains(&format!("/dav/attachments/{alice}/")) && !body.contains("kernoid-blob"), "{body}");
    }

    // Sent back with another title – by a program that drops parameters it does not know –, it is the same.
    let back = got.replace("SUMMARY:Meeting", "SUMMARY:Moved").replace(";SIZE=26", "");
    let response = setup.request(alice, "PUT", &path, &[], &back).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT, "{}", text(&response));
    // It is not stored as it was sent, so there is no ETag (RFC 4791, 5.3.4).
    assert!(!response.headers().contains_key("etag"));
    let stored = setup.stored(alice, calendar.id).await;
    assert!(stored.contains("SUMMARY:Moved") && stored.contains(line.trim_end()), "{stored}");

    // Someone else's address is a link like any other: it says nothing, and gives nothing.
    let his = groupware.default_calendar(bob).await.unwrap();
    let theirs = format!("/dav/calendars/{bob}/{}/one.ics", his.resource_name);
    let response = setup.request(bob, "PUT", &theirs, &[], &got).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert!(setup.stored(bob, his.id).await.contains(&address));
    // A name of the store is none, whoever sends it.
    let response = setup.request(bob, "PUT", &theirs, &[], &text_).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(!setup.stored(bob, his.id).await.contains("ATTACH"));

    // Who may read the event may have it in their own calendar, as a content of their own.
    setup.identity.share_collection(alice, alice, calendar.id, Principal::Account(bob), "read").await.unwrap();
    let response = setup.request(bob, "PUT", &theirs, &[], &got).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let stored = setup.stored(bob, his.id).await;
    let own = named(&stored);
    assert!(own.len() == 1 && !own.contains(&id), "{stored}");

    // Left out, it is gone; a small one in the text stays there, a large one does not.
    let small = event("one", "20261110T100000Z", "ATTACH;ENCODING=BASE64;VALUE=BINARY:aGk=\r\n", "Small");
    let response = setup.request(alice, "PUT", &path, &[], &small).await;
    assert!(response.headers().contains_key("etag"));
    assert!(setup.stored(alice, calendar.id).await.contains("BINARY:aGk="));
    let large = "QUJD".repeat(500_000);
    let line = format!("ATTACH;ENCODING=BASE64;VALUE=BINARY;FMTTYPE=application/pdf;X-FILENAME=a.pdf:{large}\r\n");
    let response = setup.request(alice, "PUT", &path, &[], &event("one", "20261110T100000Z", &line, "Large")).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT, "{}", text(&response));
    let got = unfold(&text(&setup.request(alice, "GET", &path, &[], "").await));
    assert!(got.contains(&format!("{ORIGIN}/dav/attachments/{alice}/")) && got.contains("SIZE=1500000"), "{got}");
    let words = event("one", "20261110T100000Z", &format!("DESCRIPTION:{large}\r\n"), "Words");
    assert_eq!(setup.request(alice, "PUT", &path, &[], &words).await.status(), StatusCode::FORBIDDEN);
}

/// Pictures are in the card, where every program looks for them, in the way of its version.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn pictures_are_in_the_card_and_stay_the_same(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let (groupware, me) = (setup.dav.groupware(), Viewer::owner(alice));
    let book = groupware.addressbooks(alice).await.unwrap().remove(0);
    let data = "dGhlIG1pbnV0ZXMgb2YgdGhlIG1lZXRpbmc=";
    for (version, photo) in
        [("4.0", format!("PHOTO:data:image/png;base64,{data}")), ("3.0", format!("PHOTO;ENCODING=b;TYPE=PNG:{data}"))]
    {
        let id = setup.store(alice, "image/png").await;
        let card = |photo: &str| {
            format!("BEGIN:VCARD\r\nVERSION:{version}\r\nUID:{version}\r\nFN:C\r\nN:C;;;;\r\n{photo}\r\nEND:VCARD\r\n")
        };
        let name = format!("{version}.vcf");
        let named_ = card(&format!("PHOTO:{}", reference(id)));
        let (contact, _) = groupware.put_contact(me, book.id, &name, &named_, Expect::Any).await.unwrap();
        let path = format!("/dav/addressbooks/{alice}/{}/{name}", book.resource_name);
        let got = text(&setup.request(alice, "GET", &path, &[], "").await);
        assert!(unfold(&got).contains(&photo), "{got}");

        let back = got.replace("FN:C", "FN:Dora");
        assert_eq!(setup.request(alice, "PUT", &path, &[], &back).await.status(), StatusCode::NO_CONTENT);
        let stored = groupware.object_text(me, contact.id).await.unwrap().unwrap();
        assert!(stored.contains("FN:Dora") && named(&stored) == [id].into(), "{stored}");

        // Another picture takes its place.
        let other = photo.replace(data, "aGk=");
        assert_eq!(setup.request(alice, "PUT", &path, &[], &card(&other)).await.status(), StatusCode::NO_CONTENT);
        let stored = groupware.object_text(me, contact.id).await.unwrap().unwrap();
        assert!(unfold(&stored).contains(&other) && named(&stored).is_empty(), "{stored}");
    }
}
