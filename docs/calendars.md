---
title: Calendars, tasks and contacts
nav_order: 5.8
permalink: /calendars/
---

# Calendars, tasks and contacts

Every account with the service `calendars` has calendars, task lists and address books – by default whoever has mail; a tenant
can give them to [everybody]({{ '/administration/' | relative_url }}#who-has-mail-calendars-and-files), also to people without
a mailbox here: a calendar "Calendar", a task
list "Tasks" and an address book "Contacts" exist from the first use, and the account makes more as it likes. Programs reach them over CalDAV
and CardDAV. The design is [KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md).

## Connecting a program

Calendar and address book programs find kernoid by the instance's host name: `/.well-known/caldav` and
`/.well-known/carddav` lead to `/dav/`. Log in with the account's address and an **app password** (`kernoid account
app-password add`, or `POST /v1/account/app-passwords`) – or the account's password if it needs no second factor.

| Program | What to enter |
|---|---|
| Apple Calendar and Contacts (macOS, iOS) | account type CalDAV or CardDAV, "manual"; server: the instance's host name, e.g. `login.example.org` |
| Thunderbird | new calendar → on the network → the address and `https://login.example.org/`; it lists the calendars to add |
| DAVx⁵ (Android) | "login with URL and user name": `https://login.example.org/` |
| Others | the calendar home `https://login.example.org/dav/calendars/<account id>/`, the address book home `https://login.example.org/dav/addressbooks/<account id>/` |

## JMAP

The same calendars and contacts are in JMAP – the session at `/.well-known/jmap` lists the capabilities
`urn:ietf:params:jmap:calendars` and `urn:ietf:params:jmap:contacts`: `AddressBook`, `ContactCard` (JSContact,
[RFC 9610](https://www.rfc-editor.org/rfc/rfc9610)), `Calendar`, `CalendarEvent` (JSCalendar, the draft
[JMAP for Calendars](https://datatracker.ietf.org/doc/draft-ietf-jmap-calendars/)), `CalendarEventNotification` and
`ParticipantIdentity`. `CalendarEvent/query` expands recurring events into their instances on request
(`expandRecurrences` with `after` and `before`). Accounts that share calendars or address books with the user appear
as accounts of their own. With `sendSchedulingMessages`, changes send invitations as CalDAV's do.
Invitations are email: for an account without mail, a change that would send one is refused
(`noSupportedScheduleMethods`); without `sendSchedulingMessages` it is kept, and nobody is told. The clients and SDKs of
kernoid tell from the session whether an account can invite (`canInvite`). Calendars and address books are shared through
`shareWith`, by the owner and by whom they gave the right to share.

## Tasks

A task list is a calendar that takes tasks instead of events. Calendar programs that know tasks (`VTODO`)
find it over CalDAV; programs that speak JMAP use the capability
`urn:ietf:params:jmap:tasks`: `TaskList`, `Task` and `TaskNotification`, the draft
[JMAP for Tasks](https://datatracker.ietf.org/doc/draft-ietf-jmap-tasks/) as KPR 0004, 10 to 21, takes it. The
[SDKs](https://kernoid.dev/connect-your-app/) have them.

- **An app for tasks alone** asks for the scope `urn:kernoid:data:tasks`: it reaches tasks over JMAP and nothing else –
  no mail, no calendar, no file, and not CalDAV.
- **Subtasks and dependencies** are relations between tasks (`relatedTo`), kept as `RELATED-TO` for calendar programs.
- **Tasks that repeat** are ticked off one by one; the series goes on.
- **Shared lists** have the levels of calendars (below). Keywords, colour and alerts of a task are everyone's own, and
  so are a list's name, colour and order as someone sees it. Who subscribes to a list is told what others changed in it.
- **Alerts** of tasks are set off by kernoid's worker, for everyone who subscribes to the list: as a push to connected
  apps and to devices with a push subscription, and, for an alert that says so (`email`), as a message to one's own
  address, without a mailbox here to the contact address one confirmed – that needs the service `notifications`. Calendar programs set off the alarms they know themselves.

The [web app]({{ '/app/' | relative_url }}) shows all lists, [encrypted](#encrypted-calendars-task-lists-and-address-books)
ones once the account's key is unlocked. So does the
[terminal app]({{ '/tui/' | relative_url }}).

kernoid's app for phones and computers shows lists of one's own and shared ones, subtasks, tasks that
repeat, priorities and reminders – these while the app is open. Tasks of an encrypted list show there once the account's
key is unlocked; kernoid cannot remind of them, and they do not move to another list.

## What is there

- **CalDAV** ([RFC 4791](https://www.rfc-editor.org/rfc/rfc4791)) and **CardDAV**
  ([RFC 6352](https://www.rfc-editor.org/rfc/rfc6352)): creating, renaming and deleting calendars and address books,
  events, tasks and contacts, queries by time and text, `multiget`, `free-busy-query`, and synchronisation by token
  ([RFC 6578](https://www.rfc-editor.org/rfc/rfc6578)).
- Colours and order set by Apple's programs are kept; any other property a program sets is kept as it is.
- **Attachments** of events and tasks and pictures of contacts, kept by kernoid (JMAP: a `blobId` in `links` and `media`): up
  to 20 per object, each as large as an upload may be, pictures up to 5 MiB (PNG, JPEG, GIF, WebP, AVIF, HEIC). They are as
  open, or closed, as what they belong to, and go with it. Over CalDAV a program gets a link to them, which it opens with the
  same login; over CardDAV pictures are in the contact. What a program attaches itself is kept, too.
- **Time zones:** a calendar can name one; times without a zone are read in it. A zone that a program defines itself is
  taken for the known one with the same clock changes. Where there is none, what repeats in it is changed over CalDAV
  only, not over JMAP and in kernoid's apps; the apps do not import it from a file, and say so by its title.
- **Limits:** 1 MiB per event or contact, and up to 8 MiB with what a program sends in it; at most 3 000 instances of a recurring event per query.
- **Quota:** events, tasks, contacts and what is attached to them count towards the account's quota, with its mail.
- **Content** – the events, tasks and contacts themselves – is encrypted with the tenant's key in the database.

## Sharing

A calendar, task list or address book can be shared with another account or a group of the tenant, at one level: for calendars
`freebusy`, `read`, `rsvp`, `write` or `admin`; for address books `read`, `write` or `admin`. Shared collections
appear in the other account's own home as `shared-<id>`; programs that see only one home find them there.
Free/busy requests of a program's scheduling outbox answer for accounts whose calendars the asking account may see.

Events marked **private** show others only their time, **confidential** ones nothing at all – at every level, and only
the owner changes them.

Calendars and task lists are shared in the web app by their owner and whoever has them with `admin`, all collections
through JMAP (`shareWith`), the administration API and the CLI (`accounts.manage`, and for a person's own every
permission that person holds); CalDAV's
own ACL method is not offered – programs show the access but do not change it.

### Changing a whole series

In kernoid's web app, the terminal app and the app for phones and computers, what single events or tasks of a series
have of their own – changed, ticked off, removed or added one by one – goes along when the series is moved to another
date or time. So does the one weekday or day of the month its rule names: what was every Monday is every Tuesday then. A
rule with several days, or a position such as "the first Monday", stays as it is; its events keep their days and take
the new time of day. A series that ends on a day keeps as many events as it had, or, where the rule stays, its last one.
A task ticked off that moves to a time still to come is to do again.

What belongs to no event of the series any more is lost: all of it if the series repeats otherwise – weekly instead of
daily –, and what falls on a day the rule leaves out. The apps say how much it is and ask before they save.

## Encrypted calendars, task lists and address books

A calendar, task list or address book can be made **encrypted** in the web app (New encrypted calendar, New encrypted
address book, or a choice in the dialog of a new task list; the account's key unlocked, the tenant allowing it): its
events, tasks and contacts only its members can read
([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md)). The app makes the
collection's own key; kernoid keeps its public key, its secret key wrapped for each member, and each entry as an
OpenPGP message it cannot read.

- **What it costs:** CalDAV and CardDAV do not show such collections; the server cannot search them, tell free/busy
  times, send invitations or remind of a task, and nothing can be attached – the apps hide participants and reminders for them. Of a repeating event,
  the web app and the terminal app find the instances of a rule that says how often, until when or how many times, and
  those changed, removed or added one by one.
- **In kernoid's app** encrypted calendars and task lists show once the key is unlocked, and the calendar
  page says which are locked; encrypted address books too. One event of a series can be changed or deleted there.
- **In the [terminal app]({{ '/tui/' | relative_url }})** all three are read, written and made. One event of
  a series can be changed or deleted there, as in the web app.
- **JMAP** (`https://kernoid.dev/jmap/openpgp`): `kernoid:collectionKey` on calendars, task lists and address books;
  `kernoid:newEncrypted` (`publicKey`, `sealed`) on a new one; `SealedItem/get` and `SealedItem/set` (`collectionId`,
  entries with `data`) for its entries, `CollectionKey/get` and `/set` (`members/<account id>`) for its key. A plain
  event, task or contact is refused there.
- **Sharing** one in the web app (the share button beside its name) also gives everyone it is shared
  with its key, wrapped for theirs, each member of a group too; for that, your key is unlocked. Who has no key of their
  own yet waits, and gets it when you share it again. Taking someone out ends their access and removes their wrapped
  key. The collection keeps its key: what they read before, or a key a program of theirs kept, is not taken back – but
  kernoid gives them no entry any more.

{: .note }
OPEN: a new key for an encrypted collection once someone is taken out, invitations sent by the app, rules such as "the
first Monday" in the web app.

## Calendars, contacts and tasks without a server

Programs can keep the same events, tasks and contacts in an end-to-end encrypted **space** – over a relay, among devices
that reach each other, or on one device ([Building on kernoid]({{ '/building-on-kernoid/#calendars-contacts-and-tasks-in-a-space' | relative_url }})).
Everyone who sees such a collection sees all of it, private events included, and it sends no invitations.

{: .note }
OPEN: kernoid's web app, terminal app and apps do not show these collections yet.

## Invitations

When an account creates, changes or deletes an event it organizes – or answers one it is invited to – kernoid sends
the invitation, update, cancellation or answer by email from the account's address (iTIP over iMIP,
[RFC 6047](https://www.rfc-editor.org/rfc/rfc6047)): a short text, the event for calendar programs, and the same as an
attachment `invite.ics`. Accounts of the same installation get it at once. The text is in the language of the
emails kernoid writes for the sending account – German or English, see
[Administration]({{ '/administration/#the-language-of-kernoids-emails' | relative_url }}).

What is attached goes along: accounts of the same installation get it with the event, others in the email – up to 5 MiB
in all. An invitation with more to someone elsewhere is refused; a link to a file does it then.

Invitations that arrive by email are applied to the recipient's calendars – a new event lands in the default
calendar, an answer updates the organizer's event, a cancellation marks the event cancelled – but only when the
sender is who the invitation says and that is shown: the message passed DMARC, or a logged-in account sent it. The
email stays in the mailbox either way.

A new event is added by itself only if the invitation names the account: one of its addresses, or that of a group it is
a member of. An invitation that was forwarded, came over a mailing list elsewhere or was sent to many stays an email. The web app
shows its event with the email, and **Add to my calendar** puts it into a calendar of your choice. Nobody is told of
that, nor of what you do with the event later; you are not invited by it either. When its organizer changes or cancels the
event and you get that email, your calendar follows. If the email names you as the organizer of an event that is not in your
calendar, it is added without its participants. Events of end-to-end encrypted emails are not offered, since the
server would have to read them, and an encrypted calendar takes none.

Forwarding an invitation invites nobody. To bring somebody in, the organizer adds them to the event's participants: they get
an invitation of their own, which they can answer. The web app says so when an organizer forwards an email about their
event, and opens the event.

{: .note }
OPEN: invitation texts in languages other than German and English, answers by link in the email, adding the event of an email
in the terminal app and in the apps.
