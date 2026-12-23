<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0020 – Inventory, export, erasure, retention and holds

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines technical functions to know, hand over, erase, keep and stop using data about a person across
kernoid's services and the programs built on it: inventory, export, erasure, restriction, retention periods, holds and
consents, each with a record. It defines **erasable payloads**, which make personal data in append-only and signed logs
erasable by destroying a key, and the flows of requests on a server. It names no law: which rules an operator follows,
and how periods and holds are configured to follow them, is the operator's. The kit crate `kernoid-privacy` (MIT)
holds the rules, the payload format and the export archive; the feature `privacy` of `kernoid-platform` (AGPL) holds
requests, flows, keys and reports.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Subject**: whom data is about – an account, a person of a space (KPR 0012), or an identifier a program gives for
  someone without an account.
- **Holder**: a service or program that keeps data and implements the trait of section 3.

## 1. Functions

| Function | What it does |
|---|---|
| **inventory** | which kinds of data a holder keeps, for what purpose, on what basis (as the program states it), where (`server`, `device`, or `end_to_end` – on the server, but encrypted end to end), for how long |
| **export** | everything kept about a subject, as an archive in open formats with a manifest |
| **erase** | a subject's data removed or made unreadable for good (section 2), with a record that holds no personal data |
| **restrict** | a subject's data kept but no longer used – not shown, searched or processed – until erased or released |
| **retention** | how long a kind of data is kept at least and at most, per tenant |
| **hold** | an object, a kind or a subject that must not be erased until a given end, with a reason |
| **consent** | a versioned text, and who agreed or withdrew when |

## 2. Erasable payloads

### 2.1 The rule

An append-only log and erasure contradict each other. Therefore personal data MUST NOT stand in a log entry in the
clear. It stands in an **erasable payload**: sealed under a key of its subject (the **subject key**), kept apart from
the log, and referenced from the entry by the hash of its sealed bytes. Erasure destroys the subject key and the
sealed payloads. The entry, its hash, its signature and every chain through it stay valid (KPR 0013); what it said
about the person can no longer be read.

### 2.2 Format (`kernoid_privacy::erasable`)

A member of an event or log entry that holds personal data is written as:

```json
{"erasable": {"subject": "<subject id>", "key": <key number>, "hash": "<sha256 of the sealed bytes, hex>"}}
```

The sealed bytes are XChaCha20-Poly1305 under subject key number `key`, with a random nonce (`kernoid_crypt::seal`: the
nonce, then the ciphertext and its tag), over the member's
canonical JSON value, with the associated data

```
"kernoid erasable v1\0" ‖ len(log id) ‖ log id ‖ len(entry id) ‖ entry id ‖ len(name) ‖ name
```

where each `len` is four bytes, big-endian, so that the log, the entry and the member's name are bound and cannot run
into each other.

The hash is over the **sealed** bytes, not the value, so that after erasure nobody can test guesses against the entry.

- **Subject keys** are 32 random bytes per subject and number. Rotation adds a number; old payloads keep theirs.
- **On a server**, subject keys are wrapped with the tenant's key in a table of their own and never written into
  events.
- **On devices**, a person's subject key is sealed into the person's stream (KPR 0012), readable by the person's devices
  and by whoever the program shares it with, and erased by a purge of that stream.
- **Erased** means: the subject key is deleted, the sealed payloads are deleted where they are kept, and the subject is
  entered in the list of erased subjects (section 4.4). A reader that meets an erasable member without its key reads it
  as erased (`{"erased": true}`) and does not fail.

### 2.3 Erasable members in an event store

An event type names its erasable members and what a reader takes for an erased one – a value the payload still decodes
with (an erased address reads `erased@erased.invalid`). An event store with an erasure seals those members in the
transaction that writes the event – the subject is the aggregate, the log is the instance, the entry is
`<aggregate type>/<aggregate id>/<sequence>` – and opens them when it reads. A store without one writes them as they
are and refuses to read sealed ones. Read models stay plain tables that can be updated and erased.

The erasable members of account events are: addresses, display names, usernames, contact addresses, the subjects of
linked providers, external ids, and names of passkeys and app passwords (`kernoid_accounts::account::ERASABLE`).
Changing the list raises the event type's revision. The event `account.erased` (no payload) clears the account's read
models, logins and credentials; its id stays.

**Moving stored events.** Events written before their members became erasable are rewritten once, by the owner role,
in batches: each batch is one transaction that disables the append-only trigger and enables it again inside the same
transaction, decodes each event (upcasting it), encodes, seals and writes it back with its new revision, then reads it
back, opens it and compares it with what was meant. Members of a subject erased before stay erased. A second run
changes nothing. This is the only change ever made to stored events. It needs the main key, so it runs as code in
`kernoid migrate` (and when kernoid is embedded), after the schema migrations.

## 3. Holders

Every service and program implements one trait per kind of data it keeps:

A `Holder` has a name and answers these about a subject:

- **inventory** – what it keeps: kinds, purposes and bases as the program states them, places, retention;
- **export** – everything about the subject, as entries of the archive (section 4.2);
- **erase** – erase what is not held, and report what was held back and why;
- **restrict** – stop using, or use again, what is kept about the subject;
- **objects** – which of the objects a hold names are the subject's, and of which kind each is;
- **kind_of** – whether an object is there in a tenant, and of which kind: what a hold set through the API is checked by;
- **objection** – whether there is a reason, whatever holds say, not to erase or restrict the subject at all.

The server keeps a registry of holders; a program registers its own, which are asked after kernoid's, each under a name of
its own (KPR 0008, 9). kernoid's are, in this order: accounts,
notifications (KPR 0019), calendars and contacts, mail, files, and the relay's spaces. They are asked also where the
service is switched off: what it kept is still there. Search on devices (KPR 0017) keeps its index on the device and
ends with it.

### 3.1 Whose data it is

Erasing a person MUST NOT take anything from somebody else. What decides is whose store something lies in, not who
wrote it or whom it speaks of:

- **The person's own stores** go, with everything in them and whoever they are shared with: the mailbox, its scripts,
  settings, uploads and what still waits to be sent; calendars, task lists, address books and other collections; files with their
  versions, trash, vaults and links; notifications and preferences; push subscriptions; logins, sessions, keys, consents to
  applications. With a task list goes what others keep for themselves about it and its tasks, and what anybody was told of
  them (KPR 0004, 14 and 16). Those they were shared with have the grace period to copy what they need.
- **What lies in the stores of others** stays: files the person put on a drive or in a colleague's folder, mail in a
  shared mailbox, mail the person sent to others, entries in the calendars, task lists and address books of others, notices to others – also those that tell of a task the
  person changed.
  Mail waiting to be sent in the name of a shared mailbox or a group is that mailbox's.
- **What connects the person to others** goes from both sides: memberships, roles, grants given and received, locks held in
  the stores of others, copies of keys sealed for the person, what the person keeps for themselves about the task lists and
  tasks of others and was told of them, what devices of others were last told of the person's stores.
- **Content that several files share** (a copy names the same object) is removed with the last file that names it.
- **A space of the relay** the person founded goes if nobody else is in its roster, nobody waits to join it, and it is no
  vault in somebody else's file store. Otherwise it stays and forgets who founded it. A space whose roster the server
  cannot read stays. The roster of a space of others names persons by an account id, signed by those others: it stays.

The id of the account, which is random, remains where it says that something happened: in events, requests, issued
credentials, notices to others, the names of shared objects, and the log of **webhooks**. What a webhook tells holds ids
and nothing else about a person (KPR 0024, 3), so an erasure takes nothing back from its deliveries: they go after 30
days like all of them, and `account.erased` is one – by it a service outside learns that it has to erase, too.

Only a person can be asked to be erased. Shared mailboxes, drives and service accounts belong to the tenant: as long as they
exist, the holders MUST refuse them, as they refuse an account that is not of the tenant the request names. Once such an
account is deleted, or its tenant (KPR 0024, 4), what it kept is erased by the same holders. The last account that
can administer the tenant or the instance is refused, too, until another can (the objection of accounts).

## 4. Flows

### 4.1 Requests

A **request** has a subject, a kind (`export`, `erase`, `restrict`, `release`), who asked, and a due date computed from
a period per request kind that the tenant sets. The server warns before the due date passes and shows overdue requests
to the tenant's administrators.

Over kernoid's API a subject is the account of a person in the tenant; programs with subjects of their own use the crate.

- **For oneself**, an account MAY ask for an export and for its erasure, over REST and GraphQL. Asking and fetching the
  archive require a login not older than 15 minutes that meets the tenant's rules for data (a second factor). It MAY
  withdraw what it asked for itself while it can still log in: once an erasure waits, the account is out of use, and only
  the administrators withdraw it.
- **A tenant MAY switch off** that its people ask for their own erasure; unless it does, they may. It is a setting of its
  own (`privacy.manage`), checked in the transaction that writes the request. The refusal says that the administrators are
  the ones to ask (`own-erasure-off`, KPR 0024, 10.5), and the account can see beforehand whether it may ask. An export
  MUST stay available to the person. Requests made before run on and can be withdrawn as ever, and administrators erase
  as before.
- **For someone else**, every kind requires the permission `privacy.manage` in the tenant and every permission the subject
  holds (KPR 0001, 7.4) – to ask, to withdraw and to fetch the archive, which for a person also needs a login not older
  than 15 minutes. Service accounts may do the same (KPR 0024, 6).

For one subject, **one request of a kind** is open at a time: a second is refused, also one made in the same moment. A
request says whether it can still be withdrawn (`can_withdraw`), and `GET /v1/account/privacy` how many days an erasure
could be (`grace_days`).

Requests, holds, retention rules, periods, what people may ask for themselves, and consents are reached through REST (`/v1/privacy/…`,
`/v1/account/privacy/…`), GraphQL and the command `kernoid privacy`, and are events of their own aggregates with inline
read models. Every command is checked in the transaction that writes it. Fetching an archive is an event, too.
The worker carries a request forward as soon as it is made or a hold is lifted, as far as it goes: the subject of an erasure
or a restriction is out of use first, before anything that takes long. The schedule `kernoid.privacy.requests` (KPR 0018)
looks every five minutes for what has become due and for what was interrupted.

### 4.2 Export

1. Every holder is asked for its entries.
2. They are written into one archive: per service in open formats where they exist – mbox, iCalendar, vCard, files as
   they are – and JSON for the rest. At the top is a **manifest**: every entry with its size and SHA-256, the holders
   asked, and what each held back and why. The request records the SHA-256 of the canonical manifest;
   `kernoid_privacy::archive::verify` checks an archive against its manifest.
3. The archive is a ZIP (stored and deflate, ZIP64 for large archives; APPNOTE 6.3.10, RFC 1951). It is kept in object
   storage, sealed like any content.
   The archive is written and stored piece by piece, so its size is not bounded by memory. What cannot be read is
   named in it instead of failing the whole.
4. The subject downloads it through a link that expires (7 days by default) and works only after a fresh login.
5. End-to-end encrypted data – spaces, vaults, encrypted mail – the server can export only as ciphertext. A device
   writes the same archive format in the clear from its own data (`kernoid_privacy::export`).

### 4.3 Erasure

```
requested → checked → waiting (grace) → erasing → done
                    ↘ restricted (hold) → erasing (when the hold ends) → done
              ↘ withdrawn (during waiting)
```

1. **checked**: no holder objects (section 3); an objection refuses the request when it is made, and keeps it here, with
   the reason shown, if it arose since. What is under a hold is found (section 5.2).
2. **waiting**: a grace period the tenant sets (default 14 days; 0 allowed), in which the request can be withdrawn.
   The account is deactivated meanwhile. **With a period of 0 there is nothing to withdraw**: the erasure begins with the
   request, and a withdrawal is refused even if no holder was asked yet. An administrator who sets the period to 0 is
   told so.
3. **erasing**: each holder's `erase` runs, then the subject keys are destroyed (section 2), then the subject is entered
   in the list of erased subjects. Each holder's step is retried until it succeeds; one that cannot finish is shown to
   the administrators. Objections and holds are asked for again before anything is erased, and exports of the subject
   made before go, too. An erasure is done only once the list with the subject is stored (section 4.4); until then it is
   carried on. Objects are handed to the garbage collection of object storage and gone within a quarter of an
   hour.
4. Data under a hold is **restricted** instead (section 5.3) and erased when the hold ends; kinds no
   hold covers are erased at once.
   A hold on one object holds back the kind it is of, for the subject it belongs to.
   **An account that is deleted** (KPR 0024, 4) begins here, in the transaction that deletes it: its deactivation was the
   grace period, and a hold on it or on a kind of data in the tenant refuses the deletion as a whole; a hold
   on an object does not, but keeps its kind as in step 4. The request, under the
   name of who deleted the account, takes over an open one for the account's erasure and can no longer be withdrawn. A hold set
   afterwards keeps what is left, as in step 4. The accounts of a deleted tenant, drives among them, follow as the
   worker reaches them; when all are done, it removes what the tenant itself still has.
5. **done**: an **erasure record** is kept: a keyed hash of the subject's identifier (HMAC-SHA256 with an instance
   secret, so it cannot be computed from a guessed identifier without the secret), the kinds erased, the kinds held back
   with reason and end, and when. It holds no personal data.

### 4.4 Backups

A backup restored from before an erasure would bring the subject back. The **list of erased subjects** – their keyed
hashes and when – is kept apart from the database, in object storage, sealed with the main key
(`tenants/<instance>/privacy/erased-subjects.json`). It carries the sealed instance secret, so that a restore older than
the secret can still compute the hashes. One write MAY enter many subjects: a store is asked for no more than one a
minute while many are erased. After a restore, `kernoid migrate` (and the worker on start) applies every
erasure on the list that the restored data does not show as done, before the process serves – through every holder, without a grace period. A hold the restore
brought back is respected. **A deleted tenant** is on the list, too, under its id: the worker deletes it
again, with everything the backup brought back, as soon as nothing refuses it – a hold that came back does, until it is
lifted. A subject erased once is not erased by a second request.

Who restores a backup **to have an erased person or a deleted tenant back** takes them off the list, after the restore and before `kernoid migrate`, while nothing else runs:
`kernoid privacy bring-back <account or tenant>`. A tenant comes with those of its people who were erased since. The
command needs the role of `kernoid migrate`; it is refused for who is not on the list, whose tenant is on it, or has an
erasure open, and it is an event of the tenant (`privacy.brought_back`) that names keyed hashes only.

### 4.5 Programs without kernoid

The feature `privacy` of `kernoid-platform` works for a program that has no installation of kernoid, in PostgreSQL and in
SQLite (KPR 0025, 2), with the same functions, flows and tables (`Privacy::alone`). Different are:

| | with kernoid | alone |
|---|---|---|
| requests, holds, rules, periods, consents | events of the instance's event store | entries of an append-only log of the part's own (`privacy_log`), numbered per aggregate |
| subject keys | wrapped with the tenant's key | wrapped with the program's main key |
| who may ask | checked by kernoid in the transaction | the program's matter: it calls these functions itself |
| conditions of the caller in the transaction (`guarded`) | yes | refused |
| archives and the list of erased subjects | kernoid's object storage | any storage the program gives; without one, no export, and no list – a restored backup brings subjects back |
| changing the main key | `kernoid keys rewrap` | `Privacy::rewrap` |

kernoid's event store itself is PostgreSQL's (KPR 0001) and is not needed here. The program declares its holders at start
and calls `run_due` on a schedule, and `apply_erased_list` before it serves.

## 5. Retention and holds

### 5.1 Retention

Per tenant and kind of data: a **minimum** (kept at least this long; erasure waits) and a **maximum** (removed after
this long). Starting points are the holder's, as its inventory states them. Retention of trash and junk (KPR 0002,
KPR 0005) are retention rules of their kinds – `mail.trash`, `mail.junk` and `files.trash`, with a maximum only –, and
the same settings wherever they are changed. kernoid's stores apply no other rule, and the API refuses one for their
kinds; rules of other kinds are those of programs, which read and apply them. A rule is 1 to 3650 days.

### 5.2 Holds

A hold names what it covers (an object, a kind in a tenant, or a subject), a reason in words, an end or none until it
is lifted, and who set it. kernoid's stores know all three; a hold on a kind none of them keeps is refused, as it would hold nothing.

**An object** is named by the id its store gives it, which is the one JMAP shows: an email, a thread, a mailbox; a file, a
folder, a vault (its node or its space); a calendar, a task list, an address book; an event, a task, a contact, an entry
of an encrypted collection; a space of the relay. The API sets a hold on one only if it is there in the tenant (404 otherwise); a
program's own objects are held through `kernoid_platform::privacy`. A hold on a container covers what is in it
while the hold is in force – also what is moved out of it meanwhile, into the trash for instance –, and one on a thread its emails; one
on a mailbox does not cover the mailboxes below it. With the hold the kind the object is of is kept and shown; its name
and whose it is are not: who sets holds is not to read what people have. Setting and lifting holds requires `privacy.manage` and is an event of the tenant.

### 5.3 Effects

- Erasing what a hold covers is refused – by a person, a program, a retention maximum or an erasure request. A retention
  maximum passes over the object that is held, and the directories it lies in.
- **Deleting for good is refused in every protocol; moving to the trash is not.** The refusal says that a hold is in force,
  and nothing of its reason, its end or who set it:

  | | what is refused | answer |
  |---|---|---|
  | JMAP | destroying an object; a mailbox, calendar or folder with something held in it, as a whole | `forbidden` with a description |
  | IMAP | `EXPUNGE`: what is not held goes, what is stays; `DELETE` of a mailbox as above | `NO` |
  | IMAP `CLOSE` | as `EXPUNGE`, but the protocol has no answer for it | silent |
  | POP3 | `QUIT` after `DELE`: as `EXPUNGE` | `-ERR` |
  | CalDAV, CardDAV, WebDAV | `DELETE`; `COPY` and `MOVE` onto something held | 403 with a text |
  | Relay | purging a stream, the end of the space of a deleted vault | `forbidden`; the space stays until the hold ends |

  Moving something held into the store of another account is refused, since it would be deleted here.
- Under a hold on a person or a kind, containers with nothing in them may go; held themselves, they may not.
- **Files that are overwritten** keep the version there was: while a file is held, no version is removed for being too old
  or too many. They count towards the quota, and those beyond `files.versions_kept` go with the first write after the
  hold.
- **Events, tasks and contacts that are changed do not keep what they were**: a hold keeps the entry with what is
  attached to it, not its earlier states. Who
  needs the state of a moment exports it when the hold is set. A draft of an email is replaced by a new one, so under a
  hold the old one stays, too.
- Not covered are what stores make and remove themselves: notices of changes to calendars, alerts, Sieve scripts, the
  queue of mail to be sent. Mail that is held is not encrypted afterwards (KPR 0006), as that replaces it.
- A look for holds is part of the query that opens or locks the store, so it costs no round trip where there is none. A
  hold set in the same moment as a deletion MAY miss it: setting one takes no store, so a deletion that looked before does
  not wait for it. To close this, setting a hold would have to wait for every store of the tenant.
- A request on held data restricts it: the holders' `restrict` hides it from the subject's views, search and
  processing. Only an administrator's export for the reason of the hold reads it.
- When the hold ends, scheduled erasures run.
- Restricted and deactivated are two states of an account (events `account.restricted`, `account.restriction_lifted`
  beside `account.deactivated`, `account.reactivated`): in either it cannot log in, and ending one leaves the other. An
  administrator or a directory cannot lift a restriction by reactivating the account; an account deactivated before or
  during a restriction stays so after it.
- A subject is restricted as long as **anything** restricts it: the last restriction asked for on its own and not
  released, or an erasure that is not finished or withdrawn. Withdrawing one leaves the others.

### 5.4 Evaluation

`retained(kind, created, rules, holds, now) -> Keep | Remove | Restrict` is a pure function, so that a program enforces
the same rules on devices as on a server; `erasure` turns an erasure under a hold into a restriction until the hold
ends. On devices, rules and holds of a space travel as events of the space stream.

## 6. Consents

A **consent text** is versioned: an id, a version, the text in each language, and what it covers (kinds of data,
purposes). A version is never changed. A **consent** records who (a subject, and optionally who gave it for them, such as a parent for a child),
which text and version, given or withdrawn, and when. Withdrawing stops what it covered; whether data must then be
erased is expressed as retention. Consents are events, with the subject's name in an erasable payload.

## 7. Out of scope

- The rules an operator has to follow and the texts it shows.
- Logs outside kernoid (proxies, systems, containers).
- What others hold: mail sent to outside addresses, copies on other people's devices.

## Security considerations

- Every request, hold and export is in the tenant's audit log.
- Exports are downloaded only after a fresh login and through a link that expires.
- Erasure is irreversible once the grace period ends; this is said where erasure is requested.
- Subject keys never leave the server or the subject's devices unsealed. A backup restored without the list of erased
  subjects would hold keys again; the list is therefore kept apart (section 4.4).
- Instance secrets for keyed hashes are sealed with the main key.
- Erasable payloads are hashed after sealing, so erased entries cannot be tested against guesses.

## Open questions

- Telling administrators of a new request by a notice (KPR 0019) rather than only in the list.
- Erasable members of group, invitation and registration events that name a person.
- Applying a retention minimum to erasure requests.
- Where object storage is the database itself, the list of erased subjects is in the backup, too: the operator has to save
  it before a restore and put it back (operations).
- Objects in object storage that no row names (a crash between the two) are found by nothing: there is no sweep by
  prefix.
- Erasure of a person in a space whose other members keep copies of what the person wrote.
- Credentials issued to an account (KPR 0022) are revoked for good while it is inactive, so also in a grace period that
  ends with a withdrawal.
- Whether destroying keys counts as erasure is for each operator to review.
- The default periods (grace 14 days, download links 7 days) are not measured.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 1951 – DEFLATE; PKWARE APPNOTE.TXT 6.3.10 – ZIP.
- RFC 2104 – HMAC; RFC 8439 and draft-irtf-cfrg-xchacha – (X)ChaCha20-Poly1305.
- KPR 0002, KPR 0005, KPR 0012, KPR 0013, KPR 0015, KPR 0017, KPR 0018, KPR 0019
