<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0004 – Calendars, contacts and tasks

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines how kernoid stores calendars, events, address books, contacts, task lists and tasks, how
invitations travel (iTIP over iMIP), how programs reach them (CalDAV, CardDAV, JMAP for Calendars, Contacts and Task
Lists), and how they are shared and administered. iCalendar and vCard objects are kept as clients wrote them, sealed
with the tenant's key; PostgreSQL holds only what finding them needs. A task list is a collection that takes `VTODO`;
sections 10 to 21 add what tasks need and separate them from events in JMAP. Section 18 says what of it is not built.
Section 23 defines the same objects without a server's store: as collections of an end-to-end encrypted space.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Collection**: a row of `calendars` (section 4), whatever it takes.
- **Calendar**: a collection whose `components` contain `VEVENT`. **Task list**: one whose `components` contain
  `VTODO`. A collection MAY be both.
- **Task**: a `VTODO` with its exceptions, one object. **Instance**: one occurrence of a recurring task.
- **The draft**: draft-ietf-jmap-tasks-07.

## 1. Formats

iCalendar and vCard are parsed, written, expanded (recurrences) and converted to JSCalendar (RFC 8984) and JSContact
(RFC 9553) by one library, `kernoid-pim`, used by the server and the SDK alike, so that both see the same objects. No
other parser of these formats is used.

## 2. Data, not events; the account's store

Calendars and contacts are data, like mail (KPR 0002). Sharing (section 9) is events.

- Accounts of people and shared mailboxes with the service `calendars` (KPR 0003, 4) have calendars, tasks and contacts,
  where the installation and the tenant have it (KPR 0008, 4); they do not need the service `mail`. Invitations travel by
  mail: an account without `mail` neither sends nor receives them (section 7), and every other rule of this document holds
  for it.
- They live in the account's mail store (`mail_accounts`, KPR 0002): changes take its row first, take its next
  `modseq` and count towards its quota – one quota for mail, calendars and contacts. The first use creates a calendar
  "Calendar" and an address book "Contacts", each the account's default.
- **Changes** are journaled in `groupware_changes`: `(account, modseq, type, id, collection, resource name,
  created/updated/destroyed)`, type being `calendar`, `event`, `notification`, `addressbook` or `contact`. Collection
  and resource name are kept so that a sync of one collection finds what left it. Rows age out with the mail journal
  (`mail.changes_kept_days`, `changes_floor`), and every change notifies `kernoid_mail` (KPR 0002).

## 3. Content

An event's iCalendar object and a contact's vCard are **sealed in PostgreSQL** with the tenant's key – the sealing of
KPR 0001, 6, bound to `tenants/<tenant>/calendar/<account>/<id>` or `…/contacts/<account>/<id>`. A sealed value names
its key, so key rotation leaves it readable.

PostgreSQL holds in the clear only what finding needs:

- **events:** the `UID`, the kind of component (`VEVENT`, `VTODO`), the **span** – from the start of the first
  instance to the end of the last, open-ended for a recurrence without end – as a `tstzrange` with a GiST index, and
  whether the account organizes it;
- **contacts:** the `UID`, the kind (`individual`, `group`, …) and the email addresses (lower case).

A resource keeps its `UID` and its kind: an event does not become a task, nor the other way round.

Everything else – text matches, exact times of recurring instances – is decided after opening the candidates the index
finds. Recurrences are expanded in the calendar's time zone for floating times. An override with `RANGE=THISANDFUTURE`
changes its instance and all later ones without an override of their own: they are moved by as much as it is – on the clock,
in its time zone – and last as long. JSCalendar has no word for it: the override keeps the `RECURRENCE-ID` in its
`iCalProps`, so that it goes back unchanged, and instances asked for over JMAP (`expandRecurrences`, an instance's id) have
it applied. A cancellation with the range calls off all of them.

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
30 days, which `CalendarEventNotification/changes` tells like any other destruction.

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
  recipient's calendars only if the sender is authenticated – the email passed DMARC for its `From` address, or was sent
  by an account of the instance – and **may do what the message asks**. What the account has stored decides that, never
  what the message says of itself:

  | Method | Without a stored copy | With one |
  |---|---|---|
  | `REQUEST` | the organizer the message names | the stored organizer |
  | `ADD` | nobody | the stored organizer |
  | `CANCEL` | nobody | the stored organizer |
  | `REPLY`, `REFRESH` | nobody | a stored attendee, if the account organizes the event |

  - A message is about one UID, one kind of component and one organizer; any other is refused.
  - A stored copy keeps its organizer. An event the account organizes itself, or one without an organizer, is never
    replaced or cancelled by a message.
  - Any address of an account of the installation stands for the account: an attendee may answer from an alias, and an
    organizer write from another of its addresses.
  - `SENT-BY` counts only where the stored event already names it: a message cannot appoint its own sender. A first
    invitation sent on somebody's behalf therefore stays an email.
  - A message older than what is stored – by `SEQUENCE`, then by `DTSTAMP` (RFC 5546, 2.1.5) – changes nothing. For
    answers, the `DTSTAMP` of an attendee's last one is kept as the parameter `X-KERNOID-ANSWERED` of their `ATTENDEE`
    in the organizer's copy; it is not sent to others.

  Then:
  - a `REQUEST` for an unknown event adds it to the default calendar with the recipient's participation
    `NEEDS-ACTION`, if it **names the account**: an `ATTENDEE` is one of its addresses – aliases and subaddresses
    included; for a shared mailbox, one of the mailbox's – or the address of a group it is a member of at that moment. The
    server looks that up; what the message says of a group does not count. Any other `REQUEST` for an unknown event –
    forwarded, from a mailing list elsewhere, unasked for – changes nothing and writes no notification;
  - a `REQUEST` for a known event updates it, whether it names the account or not. The recipient's participation is theirs: a message neither answers
    for them nor changes an answer they gave to the same version. So are alarms – those of a message are dropped –,
    `TRANSP` and `CATEGORIES`; and `CLASS` never becomes less strict than what is stored;
  - an `ADD` adds instances, a `CANCEL` marks the event or instance cancelled;
  - a `REPLY` updates that attendee's participation in the organizer's event – for one instance only if the series has
    it;
  - a `REFRESH` is answered with what of the event the asking attendee attends.

  Each such change writes a notification. The email stays in the mailbox either way. Messages between accounts of the
  installation, delivered at once, follow the same rules.
- **Adding by hand.** A client may show the event of an email (`CalendarEvent/parse`) and add it when asked to
  (`CalendarEvent/set`). Adding tells nobody and makes nobody an attendee: an event whose organizer is somebody else and
  that does not name the account sends no message when it is created, changed or destroyed, whatever
  `sendSchedulingMessages` says, and a scheduled change that makes the account its organizer is refused. Its organizer's
  updates and cancellations are applied as to any stored event. A client that adds one:
  - leaves out `method` and `alerts`, and sets the account's own participation, if it is named, to `needs-action`;
  - leaves out organizer and participants – also of `recurrenceOverrides` – if the organizer is one of the account's own
    addresses (`ParticipantIdentity/get`) or missing: with them it would be a meeting of the account's, which it never
    made and whose changes would go out to whoever the email names;
  - adds nothing whose `uid` the account has, and offers it neither for a cancellation, an answer or another method than
    `REQUEST` and `PUBLISH`, nor for an end-to-end encrypted email, whose content the server is not to read.
- **Without `mail`** an account has no address to be invited at. Others who name one of its addresses do not reach its
  calendars. CalDAV shows it no scheduling – neither the compliance classes, the inbox and the outbox nor
  `calendar-user-address-set` – and keeps what a client writes, participants included, without a message. JMAP refuses a
  change with `sendSchedulingMessages` that would need one – it names other participants than before, or the account by
  one of its own addresses – with the SetError `noSupportedScheduleMethods`, and keeps nothing of it; without
  `sendSchedulingMessages`, and for events of one's own, it changes what it is asked to.
- **Schedule-Tag** (RFC 6638, 3.2) changes whenever scheduling changes an event, so that a client's change based on an
  older version is refused (`If-Schedule-Tag-Match`). Like `If-Match`, it is checked in the transaction of the change: of
  two writes that name the same version, one is refused with 412, and only the other sends messages.
- **Free/busy:** CalDAV's `free-busy-query` report on one's own calendars, and the scheduling outbox's free/busy request
  for accounts of the same tenant whose free/busy the asking account may see (section 9).
- **Language:** subject and text of an invitation email are in the sender's language – the account's, else its
  tenant's, else English (KPR 0003).

## 8. Access protocols

All protocols log in as KPR 0002, 11 says for programs over HTTP.

### 8.1 CalDAV and CardDAV

At `/dav/` of every instance host, with `/.well-known/caldav` and `/.well-known/carddav` pointing there (RFC 6764);
HTTP Basic over HTTPS.

- **Paths:** `/dav/principals/<account>/`, the calendar home `/dav/calendars/<account>/` with one collection per
  calendar and `inbox/` and `outbox/` for scheduling, and the address book home `/dav/addressbooks/<account>/` –
  `<account>` being the account's id.
- **Methods:** `OPTIONS`, `PROPFIND`, `PROPPATCH`, `MKCOL` (extended, RFC 5689), `MKCALENDAR`, `GET`, `HEAD`, `PUT`,
  `DELETE`, `COPY`, `MOVE`, `REPORT`, and `POST` to the outbox.
- **A `calendar-timezone`** whose zone has no IANA name is refused (403, `valid-calendar-data`), whether set with
  `PROPPATCH` or on a calendar to be made.
- **Reports:** `calendar-query`, `calendar-multiget`, `free-busy-query`, `addressbook-query`, `addressbook-multiget`,
  `sync-collection` (RFC 6578), `expand-property`, `principal-match`, `principal-property-search`,
  `acl-principal-prop-set`. Searching for people, and sharing with an address, finds who JMAP's principals show, by what
  they show (KPR 0003, 2): who has no address here by the username, else by the contact address – to share, a confirmed
  one.
- **Tags:** an ETag is the `modseq` of the resource's last change; a collection's sync token is
  `urn:kernoid:sync:<modseq>`, its `getctag` the same number. A sync reads `groupware_changes` from the token; a token
  older than the journal answers `valid-sync-token` and the client starts over.
- **Conditions:** `If-Match` and `If-None-Match` take `*` and lists of tags, weak ones too; what held is checked again in
  the transaction of the change.
- **Properties:** `PROPPATCH` changes a collection's name, description, time zone and what kernoid does not know, all or
  nothing: with one that is protected or cannot be removed (`cannot-modify-protected-property`), the others answer 424.
- **Expanded** calendar data (`expand`) has dates for all-day events, those of the calendar's time zone, and UTC for the
  rest.
- **Rights** show as WebDAV ACL (RFC 3744) properties (`current-user-privilege-set`, `acl`), read-only: sharing is
  changed through JMAP, the web app or the administration API.
- **Attachments** (section 20) go out by an address, `/dav/attachments/<account>/<id>/<file name>` at the instance's host,
  as the value of `ATTACH` or `LINK`: `GET` and `HEAD`, with ranges, for whoever may read an object that names the content,
  with the login of CalDAV. Pictures of contacts go out in the card, where every program looks for them – as a `data:` URI
  (vCard 4) or `ENCODING=b` (vCard 3) –, up to 32 MiB in one answer; further ones by their address.
- **Coming back** in a `PUT`, the address stands for the content, and so does the same content in the text; the parameters
  a program left out are put back. The address of a content the caller may read elsewhere gives the object a content of
  its own; any other is a link to somewhere. A content in the text stays there, unless the text is larger than 1 MiB
  with it: then it is stored as an attachment. What is not stored as it was sent is answered without an `ETag` (RFC 4791,
  5.3.4). An object may be up to 8 MiB large as sent (`max-resource-size`), its text 1 MiB.
- Managed attachments (RFC 8607) are not offered: `POST` with an `action` is refused. A program attaches a file as a binary
  value.
- No locks (`LOCK`, class 2).
- Request bodies are parsed with DTDs refused and size and depth bounded.

### 8.2 JMAP

The capabilities `urn:ietf:params:jmap:calendars` and `urn:ietf:params:jmap:contacts` join mail's (KPR 0002), with the
same state (one `modseq` per account) and push, which names only the types that changed (KPR 0019, 10.2).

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
    What iCalendar and vCard have no property for – an unknown or a vendor's property of an event or a contact – is kept
    in `JSPROP` (RFC 9555, 3.2.1). OPEN: such a property inside an entry of a map, a location for example, is not.
  - A time zone only the calendar's `VTIMEZONE` defines is the IANA zone whose clocks change at the same moments, from
    the first start on. Without one, it is shown in UTC, and an event or task that repeats in it is read-only over
    JMAP (`forbidden`): in UTC the series would be another one.
  - `after` and `before` of `CalendarEvent/query` are `LocalDateTime`s in the argument `timeZone` (without it UTC), as
    the draft has them, or instants (`2026-10-05T09:00:00Z`); so are those of `Task/query`.
  - With `expandRecurrences`, each instance has the id `<event id>_<recurrence id>`, the recurrence id written
    `YYYYMMDDThhmmss` in the event's time zone – only characters an `Id` may have (RFC 8620, 1.2).
    `CalendarEvent/get` answers it with the event's properties, its override applied, `recurrenceId`, `baseEventId`, `utcStart` and `utcEnd`. Instances are
    read-only; one instance is changed through the event's `recurrenceOverrides` (an excluded override deletes it, RFC
    8984, 4.3.5).
  - An instance an override moved keeps the recurrence id it was moved from, not its new start.
  - An override is written back as a whole component (the series with the patch applied); one without an end of its
    own lasts as long as its series.
  - `links` and `media` have a `blobId` for contents kernoid keeps, and take one (section 20). The entries of `links` keep
    their ids, in `JSID` as those of tasks.
  - A video meeting (module `jitsi`) is a `virtualLocations` entry, iCalendar `CONFERENCE`.
  - `shareWith` on `Calendar` and `AddressBook` reads and writes the grants of section 9 with principals (RFC 9670). It is
    shown to, and changed by, the owner and grantees with `admin`; others see null. A set of rights is refused with
    `invalidProperties` unless it is that of a level – a client may leave out what is false –, as are the owner, unknown
    principals and those of another tenant. The whole of a change is checked before any of it is written.
- **Changes at the same moment.** A patch is applied to the version of the object it was read as, and stored only if that
  version is still there; otherwise the object is read again and the patch applied anew. So patches of different
  properties are all kept, of the same property the later one stays, and a change of an object that was destroyed in
  the meantime is `notFound`. This holds for events, contacts and tasks, for the instances of a series, which are one
  object with it, and for received invitations and answers (section 7). A change of the content and of the collection
  in one patch is one change; with `sendSchedulingMessages` the object is moved first, then changed, and a change that
  scheduling refuses leaves it moved. An object others change without end answers `stateMismatch` in `notUpdated` or
  `notDestroyed`. `ifInState`, for a call as a whole, is
  checked with its first change (KPR 0002, 11.1).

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
`mayWriteOwn`, `mayUpdatePrivate`, `mayAdmin`, `mayDelete`; for address books `mayRead`, `mayWrite`, `mayShare`,
`mayDelete`). A user's level on a collection is the highest of the grants to them and their groups; the owner has
`admin`.

- **Who may grant:** the owner and grantees with `admin`, for that collection; administrators with `accounts.manage`,
  for any account of the tenant that holds no permission they lack (KPR 0002, 12.3).
- **How it shows:** JMAP lists the owner's account in the session with only the shared collections. CalDAV and
  CardDAV show shared collections in the grantee's own home as `shared-<collection id>/`. A calendar shared at
  `freebusy` counts in free/busy requests, and nothing else of it is visible.
- **Administration API and CLI** (`accounts.manage`): listing an account's calendars and address books, grants, and
  import and export of whole collections as iCalendar (`.ics`) and vCard (`.vcf`) files. Giving access, importing and
  exporting need every permission the account holds as well (KPR 0002, 12.3).
- **Principals** are those of KPR 0002, 12.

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
- **Administrators** who may (section 9) export calendars whole, and erasure and export of a person's data include
  every event.

## 10. Tasks: version of the formats

The draft takes the type `Task` from JSCalendar 2.0 as draft-ietf-calext-jscalendarbis-23 defined it. Later versions
of that document (from -24) reserve the type and no longer define it. kernoid therefore fixes its own reference:

- A Task is the object of **draft-ietf-calext-jscalendarbis-23**, sections 12 and 13.2, with `version` `"2.0"`.
- It is converted to and from iCalendar as **draft-ietf-calext-jscalendar-icalendar-30** says for `VTODO`.
- When the IETF publishes a definition of `Task`, this document is changed to it.

`kernoid-pim` converts, for the server and the SDK alike (section 1). For tasks, with one deviation – a `VTODO`'s
`DURATION` becomes part of `due`, since a Task has no property `duration`:

| Task | `VTODO` |
|---|---|
| `start`, `due`, `timeZone` | `DTSTART`, `DUE`. If both exist in different zones, `due` is given in the zone of `start` |
| `estimatedDuration` | `ESTIMATED-DURATION` (RFC 10051), never `DURATION` |
| – | `DTSTART` with `DURATION` is a window: it is read as `due` = `start` + duration. It is written back as `DURATION` while neither `start` nor `due` changed, else as `DUE` |
| `progress` | `STATUS`, including `FAILED` (RFC 10051); absent, the default of jscalendarbis-23, 4.2.5 |
| `percentComplete`, `priority` | `PERCENT-COMPLETE`, `PRIORITY` |
| `sortOrder` | `X-APPLE-SORT-ORDER`; absent or outside `0 … 2³¹−1`, it reads as 0 and the property is kept |
| `relatedTo` | `RELATED-TO` (section 19): subtasks are tasks of their own that name their parent |
| `categories`, `links`, `kernoid:refIds`, `kernoid:external` | section 20 |
| the ids of participants, links, alerts and locations | `JSID` |
| what has no property or parameter of its own | `JSPROP` |

`DUE` and `DURATION` MUST NOT be written into the same `VTODO` (RFC 5545, 3.6.2).

**Completion time.** When `progress` becomes `completed` and the client gave no `COMPLETED`, the server writes
`COMPLETED` with its own time; when `progress` leaves `completed`, it removes the property. `percentComplete` is not
touched: a client that shows it sets it.

## 11. Task lists

A task list's id is its collection's id; name, description, colour, order and time zone are the collection's.

- **Made through JMAP:** `TaskList/set` makes a collection with `components` `{VTODO}`, `Calendar/set` one with
  `{VEVENT}`. `MKCALENDAR` decides through `supported-calendar-component-set`, both by default.
- **Both at once:** a collection that takes events and tasks is a Calendar and a TaskList with the same id. A change to
  its name or colour through one is a change of both.
- **Destroying one side:** destroying the TaskList of such a collection removes its tasks and takes `VTODO` out of
  `components`; events and calendar stay. Destroying the Calendar does the same with events. Only when nothing is left
  in `components` is the collection removed. The check for contents (`taskListHasTask`, `calendarHasEvent`) counts only
  that side's objects.
- **Default list:** `is_default_tasks`, at most one per account, a task list. It is separate from `is_default`, the
  calendar invitations land in. An account's first use makes "Calendar" (`{VEVENT}`) and "Tasks" (`{VTODO}`), each a
  default.
- **`VJOURNAL`** is neither: a collection that takes only journals is reached through CalDAV alone.

## 12. Tasks

A task's row is an event's (section 4) with `component` `VTODO`; its JMAP id is the row's id.

**One list per task.** `maxTaskListsPerTask` is 1: a CalDAV resource lies in one collection. A `taskListIds` with
another number of lists is refused with `invalidProperties`; one with a different list moves the task.

**Uid.** `Task/set` refuses, with `invalidProperties`, to create a task whose `uid` the account already has. CalDAV
requires uniqueness only within a collection (RFC 4791, 4.1), so a copy made there can leave two tasks with one `uid`
in two lists. Both are shown, each with its own id; this deviates from the draft (1.4.1).

**Index.** To what section 3 keeps in the clear, tasks add one flag, `open`: false exactly when the task does not
recur and its progress is `completed`, `failed` or `cancelled`. It narrows the most frequent query – what is still to
do – and tells which tasks have alerts to come. Progress itself, dates beyond the span, titles and priorities stay
sealed. A task with neither `start` nor `due` has no span.

**Journal.** `groupware_changes` gets the types `tasklist`, `task` and `tasknotification`. An object is journaled as
`task` or as `event`, a collection as `calendar`, as `tasklist` or – being both – as each. `sync-collection` reads
`task` and `event` together. Taking `VTODO` in or out of `components` creates or destroys the `tasklist`.

## 13. JMAP for tasks

### 13.1 Capabilities

`urn:ietf:params:jmap:tasks` and `urn:ietf:params:jmap:tasks:parse`, for every account that has calendars (section 2)
and for accounts that share a task list with the caller:

| Property | Value |
|---|---|
| `maxTaskListsPerTask` | 1 |
| `minDateTime`, `maxDateTime`, `maxExpandedQueryDuration` | as for calendars |
| `mayCreateTaskList` | true for the own account |

State is the account's `modseq`, as for calendars and contacts. `StateChange` names `TaskList`, `Task` and
`TaskNotification`. `TaskAlert` (section 15) is a type for push alone.

### 13.2 Separation from calendars

- `Calendar/*` answers with calendars only, `TaskList/*` with task lists only.
- `CalendarEvent/*` neither returns nor accepts tasks: a `@type` other than `Event` is refused with
  `invalidProperties`. `Task/*` accepts only `Task`.
- `CalendarEvent/parse` returns the `VEVENT`s of a blob, `Task/parse` its `VTODO`s.

### 13.3 Methods

`TaskList/get`, `/changes`, `/set` (`onDestroyRemoveTasks`, `onSuccessSetIsDefault`); `Task/get`, `/changes`, `/set`,
`/copy`, `/query`, `/queryChanges` (answers `cannotCalculateChanges`), `/parse`; `TaskNotification/get`, `/changes`,
`/set` (destroy only), `/query`, `/queryChanges` – as the draft defines them, with these rules:

- **Dates in filters** are `LocalDateTime`s in the argument `timeZone`, or instants in UTC. `after` compares the due instant, or without
  one the start; `before` the start instant, or without one the due. Tasks without either match neither.
- **`progress`** is compared after opening the candidates. If the filter's values are all among `needs-action` and
  `in-process`, only rows with `open` are opened.
- **Instances.** With `expandRecurrences`, each instance is held against the filter by itself. Without it, a recurring
  task matches if each condition holds for one of its instances, not necessarily the same one for all. A rule that
  cannot be followed to the end of the range asked for answers `cannotCalculateOccurrences`.
- **Sorting** by `id`, `uid`, `due`, `start`, `sortOrder`, `priority`, `progress`, `percentComplete`, `created` and
  `updated`. Tasks without the property come last in both directions. Any other property answers `unsupportedSort`,
  any other filter `unsupportedFilter`; neither is ignored. A `priority` of 0 is none.
- **Server-set:** `uid`, `created`, `updated`, `@type` and `version` as the draft says (4.6).
- **`method`** is refused, and so is an alert relative to a `start` or `due` the task does not have.

### 13.4 Recurring tasks

Ticking off one occurrence is the ordinary use of a recurring task, so instances MUST be writable.

- `Task/query` with `expandRecurrences` gives each instance the id `<task id>_<recurrence id>`, the recurrence id
  written `YYYYMMDDThhmmss` in the task's time zone. It holds only characters an `Id` may have (RFC 8620, 1.2) and
  stays the same when an override moves the instance.
- `Task/set` with such an id changes the instance's entry in `recurrenceOverrides`; destroying it excludes the
  instance. The properties the draft or JSCalendar allows only on the base object – `taskListIds`, `privacy`, `uid`,
  the recurrence itself – are refused with `invalidProperties`.
- An update of a task and of one of its instances in the same call is refused with `invalidProperties` for the
  instance.
- An instance's `due` lies as far from its start as the task's does from the task's `start`, unless the override says
  otherwise. `Task/set` refuses a recurrence without a `start`; a
  `VTODO` that recurs with a `DUE` alone recurs from that.
- The server does not end or advance a series by itself: whether a series is finished is the client's decision.

### 13.5 No scheduling

`Task/set` sends no iTIP messages. Participants are kept as data. What CalDAV does with a `VTODO` that has attendees
stays as section 7 defines it.

### 13.6 A scope for tasks alone

The scope **`urn:kernoid:data:tasks`** lets an access token reach an account's tasks over JMAP and nothing else, so
that a task program does not get mail, calendars, contacts and files with them.

- Its session object lists the core, the capabilities of section 13.1, principals (for `shareWith`), blobs and the
  WebSocket; its accounts are the own one and those that share a task list.
- Every method of another data type answers `accountNotSupportedByMethod`. Of a collection that is both, it sees the
  TaskList.
- It uploads blobs and downloads those it uploaded and those attached to tasks; a blob id of mail, files, events or
  contacts is `notFound`.
- Push names only the types of section 13.1, `TaskAlert` among them, and only when something of theirs changed: that
  something else did, which moves the state of the store too (section 2), is not told.
- CalDAV, CardDAV, WebDAV and the account's settings refuse it. It is asked for and consented to like
  `urn:kernoid:data` (KPR 0023, 1); a token with both scopes has the rights of the wider one.

## 14. Sharing task lists

A task list is shared by the grants of section 9 on its collection. A grant covers the collection: on one that is
both, calendar and list. The levels mean for tasks:

| Level | Rights |
|---|---|
| `freebusy` | none – the list is not shown |
| `read`, `rsvp` | `mayReadItems`, `mayUpdatePrivate` |
| `write` | also `mayWrite` |
| `admin` | also `mayShare` |
| owner | also `mayDelete` |

- **`shareWith`** is read and written with principals (RFC 9670). A set of rights that is not a row of this table is
  refused with `invalidProperties`. A change writes the events of section 9. Nobody gives a right they do not have.
  A grant of `freebusy` or `rsvp` is not changed by setting other principals.
- **`privacy`** is enforced as section 9.1 says, over JMAP and CalDAV alike: of a `private` task they get only
  what jscalendarbis-23, 3.4.3 allows, and cannot change it; a `secret` one does not exist for them. A value kernoid
  does not know counts as `private`. Only the owner sets anything but `public`.
- **Per person** – `keywords`, `color`, `alerts` and `useDefaultAlerts` of a task; name, colour, order, visibility,
  time zone and default alerts of a list – the owner's values are the object's and the collection's. A grantee's are
  kept apart in `task_personal` and `tasklist_personal`, sealed with the tenant's key, and removed with the object, or
  by the worker once no grant covers them any more. CalDAV shows a grantee the object without the owner's alarms and with their own.

## 15. Alerts of tasks

The worker (KPR 0018) looks each minute which alerts are due, of tasks with `open` set, for everyone who subscribes to
the list: its owner, and each grantee with their own alerts (section 14) as long as they may read the task's details. An
account that is not active or has no calendars is told nothing.

- `task_alerts` holds one row per task that has something to come: the next instant an alert of anybody is due, and
  since when it has been looked at – nothing about the content, nor for whom. A change of the task, of somebody's own
  lines of it or of somebody's view of the list clears the instant in the same transaction, and the worker computes it
  anew. What was due before the change is still set off; what the change moves into the past is not.
- Default alerts, `acknowledged` and snoozing are the draft's: with `useDefaultAlerts` the list's defaults
  take the place of the task's own alerts, except for snoozes and what was acknowledged. An offset counts from the start
  or due time in the task's time zone, else the list's, else UTC. Each instance of a series has its alerts.
- An alert that is due is pushed as the draft's `TaskAlert` over the event source (event `taskAlert`) and the WebSocket to
  whoever is connected, and to push subscriptions (KPR 0019, 10): to those that name no types and those that name
  `TaskAlert`. It carries ids, never a title. It has no state: who was not connected and has no push subscription does
  not hear of it later.
- An alert with the action `email` is pushed likewise and also sends a notice of kernoid's kind `task.alert` (KPR 0019),
  with the title and the time of the task: a message to the account's own address and to no other. Without the service
  `notifications` there is no such message.
- Taking an alert and handing it on is one transaction: it is set off once, whatever fails. What was missed by more than
  a day, after an outage, is not set off any more; of a series, of the instances missed only the last is told for each
  alert.

## 16. Notifications of tasks

When someone else creates, changes or destroys a task in a list a person subscribes to, a `TaskNotification` records
it, kept 30 days like those of section 6. It never contains personal properties; a change of only those makes none.
For `private` and `secret` tasks only the owner gets one.

A person has at most 1000 per account; the oldest go first; `TaskNotification/changes` tells of all that go. A notification whose task or patch would be larger than
128 KiB says who changed which task, and leaves out how.

## 17. Encrypted task lists

An encrypted collection (KPR 0006, 7) MAY be a task list. Its tasks are `SealedItem`s, `Task/*` does not show them, and
the server neither filters nor alerts for them. It is made with `kernoid:newEncrypted`, as an encrypted calendar is, and a
plain task is refused there. Its tasks have no attachments (section 20). The TaskList carries `kernoid:collectionKey` so that an app which has the key finds it.

A token with the scope of section 13.6 sees such a list, but does not reach its contents: `SealedItem/*` and
`CollectionKey/*` are refused. This is on purpose. The list's key is wrapped to the account's OpenPGP key, so whoever
opens the list holds the secret key that opens the account's encrypted mail and vaults as well: an app given that is
not limited to tasks, whatever its token says. An app that is to open encrypted lists asks for `urn:kernoid:data`.

## 18. What is not built

**OPEN:** alarms of events: a program sets them off itself, as calendar programs do; `calendarAlert` is not pushed. A
person cannot say which of their devices an alert goes to, other than by the types of its subscription.

## 19. Relations between tasks

A task's `relatedTo` maps the `uid` of another object to a relation: a set of types and, for a type in time, a `gap`.
It stands for `RELATED-TO` with the types of RFC 9253, each written in lower case.

| Types | Read as | Written in |
|---|---|---|
| `parent`, `child`, `sibling` | the other object is this one's parent, child, sibling | a subtask names its `parent` |
| `finishtostart`, `finishtofinish`, `starttostart`, `starttofinish` | **the other object follows this one**: it may start (finish) once this one has finished (started) | the **predecessor**, naming the successor |
| `depends-on` | **this object depends on the other** | the **dependent**, naming what it needs |
| `first`, `next` | the other object is the first, the next of a series | |
| `refid`, `concept` | the key is a group's name or a concept's URI, not a `uid` | |

- **Two directions.** The four types in time and `depends-on` point opposite ways: "B can start once A is finished" is
  `finishtostart` on A naming B, or `depends-on` on B naming A. kernoid keeps what a client wrote and never writes the
  other side.
- **`gap`** is a signed duration: positive, the lag between the two instants; negative, an overlap. It is allowed only
  with one of the four types in time (`GAP`, RFC 9253, 6.2); elsewhere `Task/set` answers `invalidProperties`.
- One relation has one `gap`. An iCalendar object may name one target twice with different gaps; the relation then shows
  none, and its lines are kept as they are until the client changes that relation.
- A target MAY be missing, in another list, or in another account. kernoid does not check it, removes nothing when a
  target is destroyed, moves no dates and refuses no progress because of a relation: what follows from a dependency is
  the program's decision.
- Values that are not a `uid` (`VALUE=URI`, or text for `refid` and `concept`) are kept with their value type.

A **project** is a task list; a **milestone** is a subtask with a `due` and no `estimatedDuration` (RFC 10051, 5.2).

## 20. References and a program's own data

| Property | iCalendar | Holds |
|---|---|---|
| `categories` | `CONCEPT` (RFC 9253) | a set of URIs naming what kind of thing the task is |
| `links` | `LINK`, `ATTACH`, `URL` | per link `href` or `blobId` (see below), `rel` (`LINKREL`), `contentType` (`FMTTYPE`), `size` (`SIZE`, RFC 8607), `title` (`LABEL`). A `LINK` to a `uid` or an XML reference is kept, not shown |
| `kernoid:refIds` | `REFID` | a set of names; tasks with one in common belong together. At most 32, each up to 255 characters |
| `kernoid:external` | `X-KERNOID-EXTERNAL` | what programs keep about the task, below |

**Attachments.** A `Link` of an event or a task has a `blobId` instead of a `href` (draft-ietf-jmap-calendars-26, 5.3), a
`Media` object of a contact one instead of a `uri` (RFC 9610, 3): a content that lives with the object, not somewhere else.
`Task/set`, `CalendarEvent/set` and `ContactCard/set` take any blob the caller may read in the account – an upload, a file,
a part of an email, another attachment –, also in the override of an instance. The content becomes the object's own: it is
copied, so that what becomes of the upload or the file does not matter to it.

- **In the store.** `groupware_blobs` holds a row per content: the owning account, where its sealed parts are (KPR 0002, 7),
  size, SHA-256, media type. The object's text names it by a URI, `kernoid-blob:<id>`, as the value of `ATTACH`, `LINK`,
  `PHOTO`, `LOGO` or `SOUND`, with its type and size as parameters. That URI stays inside: every protocol puts its own
  address or the content in its place, and one that comes from outside is refused, or left out of a message by mail.
- **The text is what counts.** Each write, by whatever protocol, counts anew what the text names (`groupware_blob_uses`), in
  the transaction that takes the store's row. What is named by nothing any more is garbage (KPR 0002, 7) – so an
  attachment a client leaves out is gone, and one it sends back stays. A content that no object names within an hour of
  being stored is gone, too.
- **Whom it belongs to.** The account of the collection: a content counts against its quota, once, however many objects name
  it. An object copied to another account (`Task/copy`, `COPY`, an invitation to an account of the installation) names a
  content of that account, which counts there and may share the parts, as files that share content do.
- **Who may read it.** The blob id is `a-<id>`, and it is answered to whoever may read an object that names the content: the
  objects are looked up, the id is not trusted. An attachment is as closed as what it is attached to: a private event
  shows others none (9.1), and gives them none; a token for tasks alone (13.6) reaches those of tasks. A guest names in an
  object what it had, what they stored for it, or what they may read; anything else is a blob that does not exist.
- **In another account** a blob id names nothing: whoever moves an object there with `*/set` copies what is attached first
  (`Blob/copy`, KPR 0005, 5).
- **Contents in the text.** A content inside an object – a photo as a `data:` URI, an `ATTACH` with a binary value, as other
  programs write them – is answered as a blob as well, `i-<object>-<digest>`, never as a URI with everything in it. It
  stays where it is until it is changed.
- **In files.** An export (section 9) has the contents in it: binary values in iCalendar, pictures as vCard has them; over
  HTTP up to 64 MiB in all, more is refused, and `attachments=false` leaves them out. A person's archive (KPR 0020, 4.2)
  has the attachments of events and tasks as files of their own, which the `.ics` names by their paths, and pictures in
  the `.vcf` up to 16 MiB, the others as files. In an object that comes in – over CalDAV or CardDAV, in an invitation, in a
  file – a content stays in the text; when the text gets larger than 1 MiB with it, the contents above 16 KiB are taken
  out and stored as attachments. An object has at most 8 MiB then, one of a file that is imported what the file may have:
  what was exported is taken back.
- **Bounds.** At most 20 contents per object, each up to `maxSizeUpload`; a picture or sound of a contact up to 5 MiB. A photo
  or logo must be a PNG, JPEG, GIF, WebP, AVIF or HEIC, which its first bytes say, not the client.
- **Malware.** A content is scanned when it is stored, like every other (KPR 0005, 5), and not again later.
- **Encrypted collections** (section 17, KPR 0006) take none: the server sees no text there that could name one, and what
  nothing names is gone. A program puts the content into a sealed file and links that.

**Attachments in invitations.** Accounts of the installation get a content of their own with the invitation, or the
invitation without it if their quota has no room. Whoever is elsewhere cannot fetch a blob here, so the message has the
contents in it, as binary values – up to 5 MiB in all. More is refused, before anything is stored, with
`invalidProperties` for `links` that says so: nothing is left out unsaid. Links to a URI go out as they are.

**`kernoid:external`** lets a program that manages tasks elsewhere – a tracker, a forge – find its own again. It maps
the id of the program's project (KPR 0001, 7.5) to an entry:

| Member | Type | Bound |
|---|---|---|
| `id` | String | required; at most 255 characters: the task's id in the program |
| `status` | String\|null | at most 64 characters: the program's own state |
| `url` | String\|null | at most 2048 characters, `https` |
| `values` | String[String\|Number\|Boolean] | at most 32; names of `a-z`, `0-9`, `_`, at most 64 characters; texts at most 1024 characters |

- An entry is at most 8 KiB as JSON; a task has at most 8. Beyond a bound `Task/set` answers `invalidProperties`.
- An access token writes only the entry of its application's project. Whoever may write the task may remove an entry
  with any login, and set none. Everyone who may read the task reads all entries: no secret belongs there.
- **iCalendar:** one line per entry, `X-KERNOID-EXTERNAL;X-PROGRAM=<project id>:<text>`, the text being the entry as
  canonical JSON (RFC 8785), escaped as `TEXT`. A CalDAV client that changes such a line has it put back as it was; one
  that drops it, as clients without knowledge of it may, does not remove the entry – over CalDAV entries are kept.
- It is the task's data: it is shared, copied to another list of the same tenant, exported and erased with the task. A
  copy to another tenant leaves it out.

Workflows, definitions of fields, time tracking, boards and comments are the program's. Kept here, they would be a
second home for its data that calendar programs cannot show.

## 21. Finding tasks by relation

`Task/query` takes, besides the filters of section 13.3:

| Filter | Matches |
|---|---|
| `uid` | the task with exactly this `uid` |
| `relatedTo` | `{uid, relation?}` – tasks whose own `relatedTo` names this `uid`, with this type if given |
| `external` | `{program, id?}` – tasks with an entry of this program, with this id if given |

`uid` is answered from the index; the others after opening the candidates, like `progress`. They look at what the task
itself says: to find what depends on A, ask for `depends-on` A and read the types in time on A.

## 22. Decisions

- An event, a contact and a task lie in exactly one collection: a CalDAV resource does.
- Calendars are shared through JMAP and WebDAV ACL; the extension `calendarserver-sharing` is not offered.
- Browsers reach calendars and tasks over JMAP; CalDAV has no CORS.

## 23. Collections of a space

Without a server's store, calendars, task lists and address books are kept in a **space** (KPR 0012): end to end
encrypted, and in every mode of KPR 0025 but *server* – over a relay, among peers, on one device, offline. The objects
are those of the sections before: JSCalendar `Event` and `Task`, JSContact `Card`, checked and converted by
`kernoid-pim`. Nothing of KPR 0012 changes: collections are events of a program in its streams, and the space may hold
a vault (KPR 0006, 10) as well. `kernoid_spaces::collections` implements this section, `kernoid_client::collections`
offers it to apps with the types and names of the calls to a server. A server's encrypted calendars and address books are
something else: they are KPR 0006, 7.

**A collection is one stream.** It is linked below the space stream, for everyone in the space, or shown to persons one
by one (KPR 0012, 3). It says itself what it is; no list names it; only its removal is noted beside it. A stream per object was rejected: thousands of
contacts would be thousands of streams to follow and to give new keys, and a relay would see each object's size and
times. The price: one object cannot be removed from the devices and the relay by itself, only with its collection.

### 23.1 Events

| Kind | Members |
|---|---|
| `collection` | `key` with the first; `seen`, `set` – the collection's own properties: `name`, `takes` (a set of `Event`, `Task`, `Card`), `color`, `description`, `timeZone` |
| `collection_removed` | in the space stream: `stream`, `key` |
| `collection_change` | `objects`: a list of changes, each `uid`, `seen`, and `set` or `gone`; `new` with the first |

- A stream with a `collection` event is a collection. `takes` is given when it is made; an object of another `@type` is
  not shown.
- **Removing** a collection writes `collection_removed` into the space stream, then purges the collection's stream: a relay
  forgets a purged stream without telling the devices that have it. `key` is a random value that is in the collection's
  first event. A `collection_removed` counts only with it, so nobody hides a collection they do not see.
- **An object is known by its `uid`** within its collection, so that the same file read on two devices makes one object.
  Its id towards programs is the first 128 bits, in hexadecimal, of the SHA-256 of the collection's stream, a line feed
  and the uid: the same on every device, another one in another collection. That of an instance is as in section 8.2.
- **`set`** maps places in the object to values, `null` for none. A place is a property, `title`, or an entry of a property
  that is a map, `participants/p1` – never deeper –, written like the keys of a `PatchObject` (RFC 8620, 5.3), without a
  leading `/`. A value with a number that canonical JSON of a space does not have (a fraction) goes into `text`
  instead, as JSON text.
- **`seen`** names the events with the last changes to this object its author had before it: those no other change it had
  names. It orders changes by cause, which no clock does.
- **`new`** says that `set` is the whole object: what its author had seen of an object with this uid, a deleted one, no
  longer counts.
- An event has at most one change of an object, a change at most 64 `seen`, a uid at most 1024 bytes. A change that does not keep
  to this is passed over by itself and counted; the others of the event, and of the stream, are taken.
- `links` and `media` have URIs: a `blobId` is refused, since a space has no blobs.
- `id`, `updated`, the collections' properties (`calendarIds`, …) and what a server computes are not written. `updated` is
  the time of the last change taken, `created`, if the object has none, that of the first.

### 23.2 Merging

The state of an object follows from the set of its changes alone, so that every device comes to the same, whatever the
order of arrival.

1. A write to a place is **followed** by a later one – one whose author had seen it – to the same place or to the whole
   property. Of the writes to a place that none follows, the **last** in the order of the log (KPR 0012, 12) counts.
   Entries lie over a property written as a whole.
2. The other unfollowed writes with another value are **conflicts**. They are shown with the object – place, value, device,
   time – until a change that has seen them writes the place, or confirms what is there (`settle`). So of two simultaneous
   changes to different properties both hold, and of two to the same one, one holds and the other is shown.
3. **A change beats a deletion.** An object is gone if each last change of it is a deletion. Changed on another device by
   someone who had not seen the deletion, it stays, whole, and the deletion is shown as a conflict.

What belongs together is written together: a change to one of `start`, `due`, `timeZone`, `duration`, `showWithoutTime`,
`recurrenceRule` or `excludedRecurrenceRules` writes all of them, so that a time is never put together from two
people's. The maps written entry by entry are those in which JSCalendar and JSContact key independent things –
participants, locations, links, alerts, relations, keywords, overrides, email addresses, phone numbers and the like. Which these
are is the writer's matter: a change names its places, so readers of different versions agree.

A program changes **what it showed**: a form is held against the object it was opened with, only what the user changed is
written, and `seen` is that object's. Something that arrived while the form was open is thereby neither undone nor
overwritten without notice.

**Recurrence.** A series is one object, and the override of one instance is one entry. So two instances can be changed at the same time,
or one instance and the title of the series. Two changes to the same instance are a conflict, a leaving out
and a change too. Whoever moves a series while another changes one of its instances finds that instance beside the series, at its
old time: nothing is lost, and it is left to them.

**Moving** to another collection, of the same space or another one, writes the object there and deletes it here, in
this order. Changed here by someone who did not know, it is in both. A move that stopped in between is made again:
what is there already as it is here is only deleted here; what is there with other contents stays in both, and that is
said. Its id is another one there, its uid the same, so relations hold. Conflicts are not carried along.

### 23.3 Rights

- Rights are the space's (KPR 0012, 6): who has `write` changes every collection they see, who has not reads. Nobody
  can be given one collection to read and another to write. Removing a collection needs `purge` and wins
  over changes made meanwhile. Who has only `write` and sees the collection can hide it, too, with an event made up for
  that – as they can delete each object in it.
- **There are no private objects.** Who sees a collection sees all of it. `privacy` is kept as data, and says nothing about who
  may read; sections 9.1 and 14 do not apply. What is for some only belongs in a collection shown only to them. Nor are there
  levels like `freebusy`, or values of one's own for keywords, colours and alerts.
- A person is taken out of one collection only by leaving the space, or with a new collection. A person removed keeps what
  their devices have, and reads nothing written later.

### 23.4 Limits, and what others learn

An object is at most 1 MiB, as on the server; larger ones are refused when written. Simultaneous additions can bring one
above it: it is shown, and refused when it is next changed without getting smaller. An event of several changes is at most about 1 MiB. At most 3 000
instances are expanded for one query.

**A relay** learns that there is a stream, its size, when which device writes how much, and which devices follow it –
not that it is a calendar, how many objects it has, or which one changed. **A peer** is a member: it reads the
collections shown to it, and of others learns that something was sealed to a person (KPR 0012, 22). Every device keeps every change, and with them
what was deleted, until the collection is purged. Peers then drop it; a device that followed it over a relay no longer
shows it, but still has it in its store.

A member can write what it likes with a `seen` it made up: at worst it overwrites without a conflict being shown, or
brings a deleted object back. The changes stay in the log with their author.

### 23.5 To and from a server

There is no synchronisation between a server's collection and one of a space, and no CalDAV or CardDAV for the latter. Objects are
copied: read from the server as JSCalendar and JSContact, or from an iCalendar or vCard file, and made in the other. The uid
stays; what is there already, by uid, is refused and named. Invitations (section 7) are not sent or received for a space:
participants are data. Nobody but the program sets off alerts.

**OPEN:** kernoid's apps do not show collections of a space yet; removing one object's history for good; shortening a collection's
log (KPR 0013, 2.1) once it is long; clearing a removed collection from the stores of devices behind a relay.

## Security considerations

- **In a space nobody is kept from anything by the program:** a member who sees a collection reads all of it, `private`
  events included, and may claim to have seen changes it did not (section 23.4). Rights are the space's keys and roster.
- Invitations change a recipient's calendar only when the sender is authenticated (DMARC pass or a local account) and
  is the organizer or attendee of the event **as it is stored** (section 7); otherwise the email is only mail. A UID is
  no secret – every attendee knows it –, so knowing it gives no right to the event.
- An attachment is given only to whoever may read an object that names it, asked at each download; knowing its id, or
  writing it into an object of one's own, opens nothing (section 20).
- Content is sealed with the tenant's key; only the index fields of section 3 are in the clear in the database.
- Private and confidential events are withheld by the server, not left to clients (section 9.1). An object that cannot
  be read counts as confidential.
- Expansion of recurrences and object size are bounded (section 3); DAV request bodies are bounded and refuse DTDs.
- Task lists tell what people plan, for whom and until when. In the clear are only the fields of section 3 and the
  flag `open`, with alerts (section 15) also the next instant of an alert.
- `privacy` protects against grantees, not against administrators or the operator; encrypted lists do (section 17).
- An access token with the scope `urn:kernoid:data` (KPR 0023, 1) reaches all of an account's data. A program that
  only needs tasks SHOULD ask for `urn:kernoid:data:tasks` (section 13.6). What that token may reach is a list of what
  is allowed, never of what is not, so that a data type added later stays closed to it.
- Expansion, object size and request size are bounded as in section 3. `maxExpandedQueryDuration` is checked before
  anything is expanded.
- Emails for alerts go only to the account's own address – its mailbox, or without `mail` the contact address it
  confirmed –, so that a shared task cannot send mail to others. A grantee's
  alerts are their own: who writes to a shared task cannot set off an alert for somebody else, except by moving its time.

- `kernoid:external` is written by programs and shown to everyone who may read the task: clients MUST treat its texts as
  untrusted and its `url` like any link in content.

## Open questions

- Where and when the IETF defines the type `Task` again, and with which properties; whether it names `gap`, or kernoid's
  property needs a prefix of its own.
- Which CalDAV clients read and write `X-APPLE-SORT-ORDER`, and with which values; which keep lines they do not know.

## References

- RFC 3744 – WebDAV Access Control Protocol
- RFC 4791 – CalDAV
- RFC 5545 – iCalendar; RFC 5546 – iTIP; RFC 6047 – iMIP
- RFC 5689 – Extended MKCOL for WebDAV
- RFC 6578 – Collection Synchronization for WebDAV
- RFC 6638 – Scheduling Extensions to CalDAV
- RFC 6764 – Locating CalDAV and CardDAV Services
- RFC 8620 – JMAP
- RFC 8984 – JSCalendar; RFC 9553 – JSContact
- RFC 9610 – JMAP for Contacts
- RFC 9670 – JMAP Sharing
- RFC 10051 – Task Extensions to iCalendar
- draft-ietf-jmap-calendars – JMAP for Calendars
- draft-ietf-jmap-tasks-07 – JMAP for Task Lists (19 November 2026)
- draft-ietf-calext-jscalendarbis-23 – JSCalendar 2.0, the last version that defines `Task`
- draft-ietf-calext-jscalendar-icalendar-30 – JSCalendar: Converting from and to iCalendar
- KPR 0001, KPR 0002, KPR 0003, KPR 0006, KPR 0008, KPR 0012, KPR 0013, KPR 0018, KPR 0019, KPR 0023, KPR 0025
- RFC 9253 – iCalendar relationships
- RFC 8785 – JSON Canonicalization Scheme
