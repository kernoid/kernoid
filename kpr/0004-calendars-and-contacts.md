<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0004 – Calendars and contacts

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines how kernoid stores calendars, events, address books and contacts, how invitations travel
(iTIP over iMIP), how programs reach them (CalDAV, CardDAV, JMAP for Calendars and Contacts), and how they are shared
and administered. iCalendar and vCard objects are kept as clients wrote them, sealed with the tenant's key; PostgreSQL
holds only what finding them needs.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Formats

iCalendar and vCard are parsed, written, expanded (recurrences) and converted to JSCalendar (RFC 8984) and JSContact
(RFC 9553) by one library, `kernoid-pim`, used by the server and the SDK alike, so that both see the same objects. No
other parser of these formats is used.

## 2. Data, not events; the account's store

Calendars and contacts are data, like mail (KPR 0002). Sharing (section 9) is events.

- Every account with the service `mail` (KPR 0003) has calendars and contacts: invitations need an address and arrive
  in the mailbox.
- They live in the account's mail store (`mail_accounts`, KPR 0002): changes take its row first, take its next
  `modseq` and count towards its quota – one quota for mail, calendars and contacts. The first use creates a calendar
  "Calendar" and an address book "Contacts", each the account's default.
- **Changes** are journaled in `groupware_changes`: `(account, modseq, type, id, collection, resource name,
  created/updated/destroyed)`, type being `calendar`, `event`, `notification`, `addressbook` or `contact`. Collection
  and resource name are kept so that a sync of one collection finds what left it. Rows age out with the mail journal
  (`mail.changes_kept_days`, `changes_floor`), and every change notifies `kernoid_mail` (KPR 0002).

## 3. Content

An event's iCalendar object and a contact's vCard are **sealed in PostgreSQL** with the tenant's key – the sealing of
KPR 0001, bound to `tenants/<tenant>/calendar/<account>/<id>` or `…/contacts/<account>/<id>`. A sealed value names its
key, so key rotation leaves it readable.

PostgreSQL holds in the clear only what finding needs:

- **events:** the `UID`, the kind of component (`VEVENT`, `VTODO`), the **span** – from the start of the first
  instance to the end of the last, open-ended for a recurrence without end – as a `tstzrange` with a GiST index, and
  whether the account organizes it;
- **contacts:** the `UID`, the kind (`individual`, `group`, …) and the email addresses (lower case).

Everything else – text matches, exact times of recurring instances – is decided after opening the candidates the
index finds. Recurrences are expanded in the calendar's time zone for floating times.

Limits: 1 MiB per object; at most 3 000 instances of a recurrence are expanded for one query (later ones are not
matched).

## 4. Calendars and events

| Calendar | Notes |
|---|---|
| `id` | UUIDv7, the JMAP id |
| `resource_name` | its name in the calendar home, as `MKCALENDAR` chose it; the id when made otherwise. `inbox`, `outbox` and `shared-…` are reserved |
| `name`, `description`, `color`, `sort_order` | JMAP; CalDAV `displayname`, `calendar-description`, and `calendar-color`, `calendar-order` (namespace `http://apple.com/ns/ical/`) |
| `timezone` | an IANA name, the default for floating times (`calendar-timezone`) |
| `components` | `VEVENT`, `VTODO` or both (`supported-calendar-component-set`) |
| `is_default` | the calendar invitations land in; exactly one per account |
| `is_subscribed`, `is_visible` | the owner's display settings (JMAP) |
| `dead_properties` | WebDAV properties kernoid does not know, kept as they are; `calendar-color` and `calendar-order` also set `color` and `sort_order` |

| Event | Notes |
|---|---|
| `id` | UUIDv7, the JMAP id |
| `calendar_id` | exactly one calendar; JMAP `calendarIds` with more than one is refused |
| `resource_name` | its name in the CalDAV collection, as the client chose it (`<uid>.ics` when made through JMAP); unique in the calendar |
| `uid` | unique per calendar; a recurring event and its exceptions are one object |
| `data` | the sealed iCalendar object |
| `span`, `component`, `organized` | the index of section 3 |
| `schedule_tag` | RFC 6638's `Schedule-Tag`, changed when scheduling changes the event |

An event's **ETag** is the `modseq` of its last change.

## 5. Address books and contacts

| Address book | Notes |
|---|---|
| `id`, `resource_name` | as for calendars |
| `name`, `description`, `sort_order`, `dead_properties` | |
| `is_default` | exactly one per account |
| `is_subscribed` | |

| Contact | Notes |
|---|---|
| `id`, `addressbook_id`, `resource_name`, `uid` | as for events |
| `data` | the sealed vCard (version 3 or 4, as the client sent it) |
| `kind`, `emails` | the index of section 3 |

## 6. Notifications

When scheduling changes an event (section 7), a **notification** records it for the account – which event, what
changed, by whom – as JMAP's `CalendarEventNotification`. The account destroys notifications; they are removed after
30 days.

## 7. Scheduling

Invitations follow iTIP (RFC 5546) carried by mail, iMIP (RFC 6047). The server schedules, as CalDAV scheduling
(RFC 6638) and JMAP (`sendSchedulingMessages`) expect.

- **Sending.** When an account creates, changes or deletes an event it organizes, or answers one as an attendee,
  through CalDAV or JMAP, kernoid derives the iTIP messages (`REQUEST`, `CANCEL`, `REPLY`, …) and sends each as an
  email from the account's address through the queue (KPR 0002): a text part, the iTIP object as
  `text/calendar; method=…`, and the same as the attachment `invite.ics`. An attendee or organizer with
  `SCHEDULE-AGENT=CLIENT` is left to the client. Recipients that are accounts of the installation get the email
  delivered at once and the message applied to their calendars.
- **Receiving.** A delivered email (KPR 0002) with a `text/calendar` part carrying a method is applied to the
  recipient's calendars only if **the sender is who the iTIP message names**: the `From` address is the organizer
  (`REQUEST`, `ADD`, `CANCEL`) or the answering attendee (`REPLY`), and the email passed DMARC for that address or was
  sent by an account of the instance. Then:
  - a `REQUEST` for an unknown event adds it to the default calendar with the recipient's participation
    `NEEDS-ACTION`; for a known one it updates it;
  - a `REPLY` updates that attendee's participation in the organizer's event;
  - a `CANCEL` marks the event or instance cancelled.

  Each such change writes a notification. The email stays in the mailbox either way.
- **Schedule-Tag** (RFC 6638, 3.2) changes whenever scheduling changes an event, so that a client's change based on an
  older version is refused (`If-Schedule-Tag-Match`).
- **Free/busy:** CalDAV's `free-busy-query` report on one's own calendars, and the scheduling outbox's free/busy request
  for accounts of the same tenant whose free/busy the asking account may see (section 9).
- **Language:** subject and text of an invitation email are in the sender's language – the account's, else its
  tenant's, else English (KPR 0003).

## 8. Access protocols

All protocols log in like mail programs (KPR 0002): an app password, or the account's password if it needs no second
factor; JMAP also takes a kernoid session. The login name is an address, or a username or verified contact address
where the tenant allows them (KPR 0003). A request without a login is asked for HTTP Basic – unless it comes from a
page's script (`Sec-Fetch-Mode` other than `navigate`, or the header `kernoid-csrf`), which is asked for `Bearer`.

### 8.1 CalDAV and CardDAV

At `/dav/` of every instance host, with `/.well-known/caldav` and `/.well-known/carddav` pointing there (RFC 6764);
HTTP Basic over HTTPS.

- **Paths:** `/dav/principals/<account>/`, the calendar home `/dav/calendars/<account>/` with one collection per
  calendar and `inbox/` and `outbox/` for scheduling, and the address book home `/dav/addressbooks/<account>/` –
  `<account>` being the account's id.
- **Methods:** `OPTIONS`, `PROPFIND`, `PROPPATCH`, `MKCOL` (extended, RFC 5689), `MKCALENDAR`, `GET`, `HEAD`, `PUT`,
  `DELETE`, `COPY`, `MOVE`, `REPORT`, and `POST` to the outbox.
- **Reports:** `calendar-query`, `calendar-multiget`, `free-busy-query`, `addressbook-query`, `addressbook-multiget`,
  `sync-collection` (RFC 6578), `expand-property`, `principal-match`, `principal-property-search`,
  `acl-principal-prop-set`.
- **Tags:** an ETag is the `modseq` of the resource's last change; a collection's sync token is
  `urn:kernoid:sync:<modseq>`, its `getctag` the same number. A sync reads `groupware_changes` from the token; a token
  older than the journal answers `valid-sync-token` and the client starts over.
- **Rights** show as WebDAV ACL (RFC 3744) properties (`current-user-privilege-set`, `acl`), read-only: sharing is
  changed through JMAP, the web app or the administration API.
- No locks (`LOCK`, class 2).
- Request bodies are parsed with DTDs refused and size and depth bounded.

### 8.2 JMAP

The capabilities `urn:ietf:params:jmap:calendars` and `urn:ietf:params:jmap:contacts` join mail's (KPR 0002), with the
same state (one `modseq` per account) and push.

- **Contacts (RFC 9610):** `AddressBook/get`, `/changes`, `/set`; `ContactCard/get`, `/changes`, `/query`,
  `/queryChanges` (answers `cannotCalculateChanges`), `/set`, `/copy`. Contacts are stored as vCard and converted.
- **Calendars (draft-ietf-jmap-calendars):** `Calendar/get`, `/changes`, `/set`; `CalendarEvent/get`, `/changes`,
  `/query`, `/set`, `/parse`; `CalendarEventNotification/get`, `/changes`, `/set` (destroy only);
  `ParticipantIdentity/get` (the account's addresses). `CalendarEvent/query` expands recurrences when asked
  (`expandRecurrences`), within the limit of section 3. Events are stored as iCalendar and converted. Deviations from
  the draft:
  - Objects are JSCalendar 2.0: a recurrence is `recurrenceRule` (one rule; `recurrenceRules` is also read), the
    organizer `organizerCalendarAddress`, a participant's address `calendarAddress`. What has no JSCalendar property
    is kept in `iCalProps` (properties as written) and `iCalComponents` (their text), so that it goes back unchanged.
    A time zone only the calendar's `VTIMEZONE` defines is shown in UTC.
  - With `expandRecurrences`, each instance has the id `<event id>.<start in seconds since 1970>`;
    `CalendarEvent/get` answers it with the event's properties, its override applied, `recurrenceId`, `baseEventId`,
    `utcStart` and `utcEnd`. Instances are read-only; one instance is changed through the event's
    `recurrenceOverrides` (an excluded override deletes it, RFC 8984, 4.3.5).
  - An instance an override moved keeps the recurrence id it was moved from, not its new start.
  - An override is written back as a whole component (the series with the patch applied); one without an end of its
    own lasts as long as its series.
  - A video meeting (module `jitsi`) is a `virtualLocations` entry, iCalendar `CONFERENCE`.
  - `shareWith` is null: sharing is changed through the administration API (section 9).

## 9. Sharing and administration

Grants on calendars and address books are events on the owning account (`account.collection_access_set`,
`account.collection_access_removed`), projected into `collection_access`. A grant names

- the **grantee:** an account or a group of the same tenant;
- the **collection:** one calendar or address book;
- the **level**, each including the ones before:
  - calendars: `freebusy` (see when the owner is busy), `read`, `rsvp` (also answer invitations the owner received),
    `write` (change events), `admin` (also share, rename or delete the calendar);
  - address books: `read`, `write`, `admin`.

JMAP's `myRights` follow from the level (`mayReadFreeBusy`, `mayReadItems`, `mayRSVP`, `mayWriteAll` and
`mayWriteOwn`, `mayUpdatePrivate`, `mayAdmin`, `mayDelete`; for address books `mayRead`, `mayWrite`, `mayAdmin`,
`mayDelete`). A user's level on a collection is the highest of the grants to them and their groups; the owner has
`admin`.

- **Who may grant:** the owner and grantees with `admin`, for that collection; administrators with `accounts.manage`,
  for any account of the tenant.
- **How it shows:** JMAP lists the owner's account in the session with only the shared collections. CalDAV and
  CardDAV show shared collections in the grantee's own home as `shared-<collection id>/`. A calendar shared at
  `freebusy` counts in free/busy requests, and nothing else of it is visible.
- **Administration API and CLI** (`accounts.manage`): listing an account's calendars and address books, grants, and
  import and export of whole collections as iCalendar (`.ics`) and vCard (`.vcf`) files.
- **Principals:** `Principal/get` and `Principal/query` (RFC 9670) list the people and groups of the caller's tenant.

### 9.1 Events that are not public

`CLASS` (iCalendar), `privacy` (JSCalendar) says what everyone but the owner sees of an event or task in a shared
calendar – at every level, `admin` included. The store applies it, in one place, before any protocol, search or
expansion of recurrences sees the object.

| `CLASS` | `privacy` | A guest sees |
|---|---|---|
| none, `PUBLIC` | `public` | everything |
| `PRIVATE`, any unknown value | `private` | when it is, and nothing else |
| `CONFIDENTIAL` | `secret` | nothing: the event does not exist for it |

- **Private** keeps the properties RFC 8984, 4.4.3 allows: start, end or duration, due, recurrence, time zone, UID,
  sequence, created and changed, `CLASS`, and whether the time is free (`TRANSP`; a cancelled event is free). Title,
  description, place, participants, alarms, attachments, categories, status and anything unknown are left out.
- **Each instance** of a series has its own class, never looser than the series'. A confidential instance appears as
  an exception (`EXDATE`), so a guest sees that the series does not take place then. If it stands for all that follow
  (`RANGE=THISANDFUTURE`), the whole object is hidden.
- **Only the owner writes** an object in which anything is not public: a guest's change, move or removal would replace
  what it was not shown. It is refused – JMAP `forbidden`, DAV 403; for a confidential event as if it were not there,
  except that its name and UID are taken. A guest neither creates events that are not public (JMAP
  `invalidProperties`, DAV 403) nor removes a calendar that holds some.
- **Search** and filters look at what the guest sees; so do copies. **Free/busy** counts private events as busy and
  leaves confidential ones out. A guest's ETag of a reduced object is not the owner's.
- **Changes:** the journal says of each change what it is to guests: an event that becomes confidential is destroyed,
  one shown again is created, one that stays confidential is not mentioned. JMAP's `*/changes` tell a guest only of
  collections it may read. That *something* in the account changed – its state, a calendar's CTag – is not hidden.
- **Administrators** with `accounts.manage` export calendars whole, and erasure and export of a person's data include
  every event.

## Security considerations

- Invitations change a recipient's calendar only when the sender is authenticated as the organizer or attendee the
  iTIP message names (DMARC pass or a local account); otherwise the email is only mail.
- Content is sealed with the tenant's key; only the index fields of section 3 are in the clear in the database.
- Private and confidential events are withheld by the server, not left to clients (section 9.1). An object that cannot
  be read counts as confidential.
- Expansion of recurrences and object size are bounded (section 3); DAV request bodies are bounded and refuse DTDs.

## Open questions

- Calendars and contacts for accounts without a mailbox (a service of their own).
- Default names of the first calendar and address book in the tenant's language.
- An event in more than one calendar (JMAP `calendarIds`).
- JMAP `timeZones` for zones only a `VTIMEZONE` defines; changing a single expanded instance directly.
- Answers by link in the email (RSVP over HTTP); the scheduling inbox listing received messages; alarms by email
  (`VALARM` with `ACTION:EMAIL`).
- CalDAV scheduling inbox items; the `calendarserver-sharing` extension; managed attachments (RFC 8607).
- JMAP Sharing for calendars and address books.
- The tenant's directory as a read-only address book; free/busy visible to the whole tenant by default; resources
  (rooms) that accept invitations on their own.

## References

- RFC 3744 – WebDAV Access Control Protocol
- RFC 4791 – CalDAV
- RFC 5545 – iCalendar; RFC 5546 – iTIP; RFC 6047 – iMIP
- RFC 5689 – Extended MKCOL for WebDAV
- RFC 6350 – vCard 4.0
- RFC 6352 – CardDAV
- RFC 6578 – Collection Synchronization for WebDAV
- RFC 6638 – Scheduling Extensions to CalDAV
- RFC 6764 – Locating CalDAV and CardDAV Services
- RFC 8984 – JSCalendar; RFC 9553 – JSContact
- RFC 9610 – JMAP for Contacts
- RFC 9670 – JMAP Sharing
- draft-ietf-jmap-calendars – JMAP for Calendars
- KPR 0001, KPR 0002, KPR 0003, KPR 0006
