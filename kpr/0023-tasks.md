<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0023 – Tasks

- **Type:** Standards
- **Status:** Proposed

## Abstract

This document defines tasks: how kernoid stores task lists and tasks, how programs reach them – JMAP for Task Lists
(draft-ietf-jmap-tasks-07) and CalDAV (`VTODO`) on the same data –, and how they are shared. A task list is a
collection of KPR 0004 that takes `VTODO`; a task is an iCalendar object in it. This document adds to KPR 0004 what
tasks need and separates tasks from events in JMAP. Section 9 says in which stages it is built.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Collection**: a row of `calendars` (KPR 0004, 4), whatever it takes.
- **Calendar**: a collection whose `components` contain `VEVENT`. **Task list**: one whose `components` contain
  `VTODO`. A collection MAY be both.
- **Task**: a `VTODO` with its exceptions, one object. **Instance**: one occurrence of a recurring task.
- **The draft**: draft-ietf-jmap-tasks-07.

## 1. Version of the formats

The draft takes the type `Task` from JSCalendar 2.0 as draft-ietf-calext-jscalendarbis-23 defined it. Later versions
of that document (from -24) reserve the type and no longer define it. kernoid therefore fixes its own reference:

- A Task is the object of **draft-ietf-calext-jscalendarbis-23**, sections 3 and 4.2, with `version` `"2.0"`.
- It is converted to and from iCalendar as **draft-ietf-calext-jscalendar-icalendar-30** says for `VTODO`.
- When the IETF publishes a definition of `Task`, this document is changed to it.

`kernoid-pim` converts, for the server and the SDK alike (KPR 0004, 1). For tasks, with one deviation – a `VTODO`'s
`DURATION` becomes part of `due`, since a Task has no property `duration`:

| Task | `VTODO` |
|---|---|
| `start`, `due`, `timeZone` | `DTSTART`, `DUE`. If both exist in different zones, `due` is given in the zone of `start` |
| `estimatedDuration` | `ESTIMATED-DURATION` (RFC 10051), never `DURATION` |
| – | `DTSTART` with `DURATION` is a window: it is read as `due` = `start` + duration. It is written back as `DURATION` while neither `start` nor `due` changed, else as `DUE` |
| `progress` | `STATUS`, including `FAILED` (RFC 10051); absent, the default of jscalendarbis-23, 4.2.5 |
| `percentComplete`, `priority` | `PERCENT-COMPLETE`, `PRIORITY` |
| `sortOrder` | `X-APPLE-SORT-ORDER`; absent or outside `0 … 2³¹−1`, it reads as 0 and the property is kept |
| `relatedTo` | `RELATED-TO`: subtasks are tasks of their own that name their parent |

`DUE` and `DURATION` MUST NOT be written into the same `VTODO` (RFC 5545, 3.6.2).

**Completion time.** When `progress` becomes `completed` and the client gave no `COMPLETED`, the server writes
`COMPLETED` with its own time; when `progress` leaves `completed`, it removes the property. `percentComplete` is not
touched: a client that shows it sets it.

## 2. Task lists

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
  default. Collections of accounts made before keep their `components`; for them, the default calendar becomes the
  default list if it holds a task, otherwise "Tasks" is made at the first use of tasks.
- **`VJOURNAL`** is neither: a collection that takes only journals is reached through CalDAV alone.

## 3. Tasks

A task's row is an event's (KPR 0004, 4) with `component` `VTODO`; its JMAP id is the row's id.

**One list per task.** `maxTaskListsPerTask` is 1: a CalDAV resource lies in one collection. A `taskListIds` with
another number of lists is refused with `invalidProperties`; one with a different list moves the task.

**Uid.** `Task/set` refuses, with `invalidProperties`, to create a task whose `uid` the account already has. CalDAV
requires uniqueness only within a collection (RFC 4791, 4.1), so a copy made there can leave two tasks with one `uid`
in two lists. Both are shown, each with its own id; this deviates from the draft (1.4.1).

**Index.** To what KPR 0004, 3 keeps in the clear, tasks add one flag, `open`: false exactly when the task does not
recur and its progress is `completed`, `failed` or `cancelled`. It narrows the most frequent query – what is still to
do – and tells which tasks have alerts to come. Progress itself, dates beyond the span, titles and priorities stay
sealed. A task with neither `start` nor `due` has no span.

**Journal.** `groupware_changes` gets the types `tasklist`, `task` and `tasknotification`. An object is journaled as
`task` or as `event`, a collection as `calendar`, as `tasklist` or – being both – as each. `sync-collection` reads
`task` and `event` together. Taking `VTODO` in or out of `components` creates or destroys the `tasklist`.

**Migration.** Existing `VTODO` rows were journaled as events and shown as `CalendarEvent`. The migration writes for
each, at the account's next `modseq`, `event` *destroyed* and `task` *created*, and likewise for collections that
change sides, so that JMAP clients drop them from their calendars. ETags do not change, so CalDAV clients fetch nothing
again; a sync reports a resource by whether it exists now.

## 4. JMAP

### 4.1 Capabilities

`urn:ietf:params:jmap:tasks` and `urn:ietf:params:jmap:tasks:parse`, for every account that has calendars (KPR 0004,
2) and for accounts that share a task list with the caller:

| Property | Value |
|---|---|
| `maxTaskListsPerTask` | 1 |
| `minDateTime`, `maxDateTime`, `maxExpandedQueryDuration` | as for calendars |
| `mayCreateTaskList` | true for the own account |

State is the account's `modseq`, as for all of KPR 0004. `StateChange` names `TaskList`, `Task` and
`TaskNotification`.

### 4.2 Separation from calendars

- `Calendar/*` answers with calendars only, `TaskList/*` with task lists only.
- `CalendarEvent/*` neither returns nor accepts tasks: a `@type` other than `Event` is refused with
  `invalidProperties`. `Task/*` accepts only `Task`.
- `CalendarEvent/parse` returns the `VEVENT`s of a blob, `Task/parse` its `VTODO`s.

### 4.3 Methods

`TaskList/get`, `/changes`, `/set` (`onDestroyRemoveTasks`, `onSuccessSetIsDefault`); `Task/get`, `/changes`, `/set`,
`/copy`, `/query`, `/queryChanges` (answers `cannotCalculateChanges`), `/parse`; `TaskNotification/get`, `/changes`,
`/set` (destroy only), `/query`, `/queryChanges` – as the draft defines them, with these rules:

- **Dates in filters** are `LocalDateTime`s in the argument `timeZone`. `after` compares the due instant, or without
  one the start; `before` the start instant, or without one the due. Tasks without either match neither.
- **`progress`** is compared after opening the candidates. If the filter's values are all among `needs-action` and
  `in-process`, only rows with `open` are opened.
- **Sorting** by `id`, `uid`, `due`, `start`, `sortOrder`, `priority`, `progress`, `percentComplete`, `created` and
  `updated`. Tasks without the property come last in both directions. Any other property answers `unsupportedSort`,
  any other filter `unsupportedFilter`; neither is ignored.
- **Server-set:** `uid`, `created`, `updated`, `@type` and `version` as the draft says (4.6).
- **`method`** is refused, and so is an alert relative to a `start` or `due` the task does not have.

### 4.4 Recurring tasks

Ticking off one occurrence is the ordinary use of a recurring task, so instances MUST be writable.

- `Task/query` with `expandRecurrences` gives each instance the id `<task id>_<recurrence id>`, the recurrence id
  written `YYYYMMDDThhmmss` in the task's time zone. It holds only characters an `Id` may have (RFC 8620, 1.2) and
  stays the same when an override moves the instance.
- `Task/set` with such an id changes the instance's entry in `recurrenceOverrides`; destroying it excludes the
  instance. The properties the draft or JSCalendar allows only on the base object – `taskListIds`, `privacy`, `uid`,
  the recurrence itself – are refused with `invalidProperties`.
- An update of a task and of one of its instances in the same call is refused with `invalidProperties` for the
  instance.
- The server does not end or advance a series by itself: whether a series is finished is the client's decision.

### 4.5 No scheduling

`Task/set` sends no iTIP messages. Participants are kept as data. What CalDAV does with a `VTODO` that has attendees
stays as KPR 0004, 7 defines it.

### 4.6 A scope for tasks alone

The scope **`urn:kernoid:data:tasks`** lets an access token reach an account's tasks over JMAP and nothing else, so
that a task program does not get mail, calendars, contacts and files with them.

- Its session object lists the core, the capabilities of section 4.1, principals (for `shareWith`), blobs and the
  WebSocket; its accounts are the own one and those that share a task list.
- Every method of another data type answers `accountNotSupportedByMethod`. Of a collection that is both, it sees the
  TaskList.
- It uploads blobs and downloads those it uploaded; a blob id of mail or files is `notFound`.
- Push names only the types of section 4.1.
- CalDAV, CardDAV, WebDAV and the account's settings refuse it. It is asked for and consented to like
  `urn:kernoid:data` (KPR 0001, 7.2); a token with both scopes has the rights of the wider one.

## 5. Sharing

A task list is shared by the grants of KPR 0004, 9 on its collection. A grant covers the collection: on one that is
both, calendar and list. The levels mean for tasks:

| Level | Rights |
|---|---|
| `freebusy` | none – the list is not shown |
| `read`, `rsvp` | `mayReadItems`, `mayUpdatePrivate` |
| `write` | also `mayWrite` |
| `admin` | also `mayShare` |
| owner | also `mayDelete` |

- **`shareWith`** is read and written with principals (RFC 9670). A set of rights that is not a row of this table is
  refused with `invalidProperties`. A change writes the events of KPR 0004, 9. Nobody gives a right they do not have.
  A grant of `freebusy` or `rsvp` is not changed by setting other principals.
- **`privacy`** is enforced for everyone but the owner, over JMAP and CalDAV alike: of a `private` task they get only
  what jscalendarbis-23, 3.4.3 allows, and cannot change it; a `secret` one does not exist for them. A value kernoid
  does not know counts as `private`. Only the owner sets anything but `public`.
- **Per person** – `keywords`, `color`, `alerts` and `useDefaultAlerts` of a task; name, colour, order, visibility,
  time zone and default alerts of a list – the owner's values are the object's and the collection's. A grantee's are
  kept apart in `task_personal` and `tasklist_personal`, sealed with the tenant's key, and removed with the grant or
  the object. CalDAV shows a grantee the object without the owner's alarms and with their own.

## 6. Alerts

The worker (KPR 0018) triggers alerts for tasks with `open` set, in lists the person subscribes to.

- `task_alerts` holds, per task and person, the next instant an alert is due and nothing about its content. Every
  change of the task, its list or the person's alerts recomputes the row.
- A due alert is pushed as `TaskAlert` over event source and WebSocket and to push subscriptions (KPR 0007). It carries
  ids, never a title.
- An alert with the action `email` sends a message to the account's own address and to no other.
- `acknowledged` and snoozing follow the draft (5.2, 5.3). An alert missed by more than a day, after an outage, is not
  sent any more.

## 7. Notifications

When someone else creates, changes or destroys a task in a list a person subscribes to, a `TaskNotification` records
it, kept 30 days like those of KPR 0004, 6. It never contains personal properties; a change of only those makes none.
For `private` and `secret` tasks only the owner gets one.

## 8. Encrypted lists

An encrypted collection (KPR 0006, 7) MAY be a task list. Its tasks are `SealedItem`s, `Task/*` does not show them, and
the server neither filters nor alerts for them. The TaskList carries `kernoid:collectionKey` so that an app which has
the key finds it.

## 9. Stages

1. **Own tasks:** sections 1 to 4 without `TaskNotification/*`, and section 5 with `privacy` but without personal
   properties: a grantee's `mayUpdatePrivate` equals `mayWrite`, `shareWith` is read-only.
2. **Working together:** personal properties, `shareWith`, section 7.
3. **Alerts:** section 6.

The draft makes notifications and the push of alerts part of `urn:ietf:params:jmap:tasks`. The capability is announced
from stage 1; until stage 3 this document and `docs/calendars.md` name what is missing.

## Security considerations

- Task lists tell what people plan, for whom and until when. In the clear are only the fields of KPR 0004, 3 and the
  flag `open`, with stage 3 also the next instant of an alert.
- `privacy` protects against grantees, not against administrators or the operator; encrypted lists do (section 8).
- An access token with the scope `urn:kernoid:data` (KPR 0001, 7.2) reaches all of an account's data. A program that
  only needs tasks SHOULD ask for `urn:kernoid:data:tasks` (section 4.6). What that token may reach is a list of what
  is allowed, never of what is not, so that a data type added later stays closed to it.
- Expansion, object size and request size are bounded as in KPR 0004, 3. `maxExpandedQueryDuration` is checked before
  anything is expanded.
- Emails for alerts go only to the account's own address, so that a shared task cannot send mail to others.

## Open questions

- **Accounts without a mailbox:** calendars, and so tasks, need the service `mail` (KPR 0004, 2). Tasks have no
  invitations and would not need it.
- **The type `Task`:** where and when the IETF defines it again, and with which properties.
- Which CalDAV clients read and write `X-APPLE-SORT-ORDER`, and with which values: to be tested before stage 1.
- A task in more than one list.
- Browser access to CalDAV (CORS); not needed once JMAP serves tasks.
- Assigning tasks between accounts of a tenant, once the IETF defines it.

## References

- draft-ietf-jmap-tasks-07 – JMAP for Task Lists (19 November 2026)
- draft-ietf-calext-jscalendarbis-23 – JSCalendar 2.0, the last version that defines `Task`
- draft-ietf-calext-jscalendar-icalendar-30 – JSCalendar: Converting from and to iCalendar
- RFC 4791 – CalDAV
- RFC 5545 – iCalendar
- RFC 8620 – JMAP
- RFC 9670 – JMAP Sharing
- RFC 10051 – Task Extensions to iCalendar
- KPR 0001, KPR 0004, KPR 0006, KPR 0007, KPR 0018
