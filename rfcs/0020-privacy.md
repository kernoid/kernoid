<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# RFC 0020 – Inventory, export, erasure, retention and holds

- **Status:** accepted in discussion with the maintainer on 2026-12-19; steps 1 and 3 and the core of step 2 of the
  plan (section 10) implemented – what that settled is in section 13, what is left in section 12. Building block F of
  the building blocks for programs ([0014](0014-building-blocks-for-programs.md)).
- **Scope:** the technical functions a person or an operator needs to know, hand over, erase, keep and stop using
  personal data across kernoid's services and the programs built on it: inventory, export, erasure, restriction,
  retention periods, holds, consents and records of each. The pieces:
  - a kit crate `kernoid-retention` (MIT): the rules, the erasable payloads, the export format and its archive writer;
  - a server crate `kernoid-privacy` (AGPL): requests, flows, inventory, reports.
- **Neutral by decision.** The maintainer decided (2026-12-19) that no law, article or legal category appears in code,
  API or this RFC. The building block offers general functions; which rules an operator must follow, and how they
  configure periods and holds to follow them, is theirs.

## 1. Why

Every program has built some of this, each differently:

- **aktujo** has:
  - purges ([0012](0012-streams.md), 6),
  - a person who leaves or is "forgotten" – the name kept in a stream of its own that can be erased,
  - locks, lock rules by time, retention rules per folder (`aktujo/crates/aktujo-sdk/src/locks.rs`, aktujo RFC 0007),
  - a full export to a folder or ZIP (`aktujo-sdk/src/exporting.rs`).
- **notenwart** has an export per person and erasure (`notenwart/crates/notenwart-app/src/privacy.rs`), and a log of
  erasures as proof (migration `0011_deletion_log.sql`); consent for minors is OPEN there.
- **librotenado** documents retention periods of years and states that "the protocol never deletes"; how an erasure
  is recorded is OPEN (`librotenado/spec/0010-audit.md`).
- **spezado** exports per organisation.
- **kernoid** itself:
  - retention of the trash and junk ([0002](0002-mail-data-model.md), [0005](0005-files.md)), mbox export, the
    audit log of an account;
  - **but an account cannot be erased**, only deactivated (`account.deactivated`).

  Its identity events carry the address and the display name (`account.added { address, display_name, … }`,
  `account.renamed`, the alias events – `crates/kernoid-identity/src/account.rs`, lines 30–43), and the table
  `events` refuses updates and deletes by trigger (migration `0001_events.sql`).

The last point is the general problem: **an append-only log and erasure contradict each other**. That holds for
kernoid's event store, for kernoid-log and streams, for librotenado's log, and for any log that is signed or chained
([0013](0013-signed-events.md)). Section 3 resolves it once for all of them.

## 2. Functions

| Function | What it does |
|---|---|
| **inventory** | which kinds of data a service or program keeps, for what purpose, on what basis (as the program states it), where (server, device, end-to-end encrypted), for how long |
| **export** | everything kept about a subject, as an archive in open formats with a manifest |
| **erase** | a subject's data removed, or made unreadable for good (section 3), with a record that holds no personal data |
| **restrict** | a subject's data kept but no longer used – not shown, not searched, not processed – until it is erased or released |
| **retention** | how long a kind of data is kept at least and at most, per tenant |
| **hold** | an object, a kind or a subject that must not be erased until a given end, with a reason |
| **consent** | a versioned text, and who agreed or withdrew when |

A **subject** is an account, a person of a space ([0012](0012-streams.md), 4), or an identifier a program gives for
someone who has no account (a member of an association, a contact).

## 3. Erasing in logs: erasable payloads

### 3.1 The rule

Personal data never stands in a log entry in the clear. It stands in an **erasable payload**:

- sealed under a key of its subject – the **subject key**;
- kept apart from the log;
- referenced from the entry by the hash of its sealed bytes.

Erasure destroys the subject key and the sealed payloads. The entry, its hash, its signature and every chain
through it stay valid; what it said about the person can no longer be read.

### 3.2 Format (kit, `kernoid_retention::erasable`)

A member of an event or a log entry that holds personal data is written as:

```json
{"erasable": {"subject": "<subject id>", "key": <key number>, "hash": "<sha256 of the sealed bytes, hex>"}}
```

The sealed bytes:

- are XChaCha20-Poly1305 under the subject key `key`, with a random nonce;
- carry associated data that binds them to the log, the entry and the member's name (`kernoid erasable v1\0` ‖ log
  id ‖ entry id ‖ name, each of the three preceded by its length as four bytes, big-endian, so that no two of them
  run into each other);
- hold the member's canonical JSON value.

The hash is over the **sealed** bytes, not the value: after erasure nobody can test guesses ("was it Anna Müller?")
against the entry.

- **Subject keys:** 32 random bytes per subject and number. Rotation adds a number; old payloads keep theirs.
- **On the server**, subject keys are wrapped with the tenant's key (`kernoid_store::TenantKeys`) in a table of their
  own (`privacy_subject_keys`) and never in events. The rule *credentials never go into events* holds for them as for any
  key.
- **On devices**, a person's subject key is sealed into the person's stream ([0012](0012-streams.md), 4) – readable
  by the person's devices and by whoever the program shares it with – and erased by a purge of that stream.
- **Erased** means:
  - the subject key is deleted (its row, or the stream that held it),
  - the sealed payloads are deleted where they are kept,
  - the subject is entered in the list of erased subjects (section 5.4).

  A reader that meets an `erasable` member without its key shows it as erased; it does not fail.

The pattern is general – aktujo's "forgotten" person becomes one use of it, librotenado can take the format, and
kernoid's event store and kernoid-log use it themselves.

### 3.3 kernoid's identity events

kernoid's events change to this format: `address`, `display_name` and the alias addresses of the account events, and
the same fields of groups, invitations and registrations that name a person. Each such event type gets a new
`revision` (the column of migration `0001_events.sql` exists for this). Read models (`accounts`, `addresses`) stay
plain: they are tables that can be updated and erased.

Existing events are moved by **one migration that rewrites `payload` and `revision` of the affected rows**:

- It is the only change to `events` that is ever allowed. It disables the append-only trigger for its own
  transaction alone and enables it again before it ends.
- It writes the subject keys and payloads in the same transaction.
- It changes nothing but the fields named above, and checks that every rewritten row reads back to the same values.

It is its own step of the plan (section 10, step 3), with a review of its own before it is merged.

## 4. Interfaces

Every service and every program implements one trait per kind of data it keeps:

```rust
pub trait Holder: Send + Sync {
    /// What it keeps: kinds, purposes and bases as the program states them, places, retention.
    fn inventory(&self) -> Vec<DataKind>;
    /// Everything about the subject, as entries of the archive (section 5.2).
    fn export(&self, subject: &Subject, out: &mut dyn ArchiveWriter) -> BoxFuture<'_, Result<(), HolderError>>;
    /// Erase what is not held; report what was held back and why.
    fn erase(&self, subject: &Subject, scope: &Scope) -> BoxFuture<'_, Result<Erased, HolderError>>;
    /// Stop using – or use again – what is kept about the subject.
    fn restrict(&self, subject: &Subject, on: bool) -> BoxFuture<'_, Result<(), HolderError>>;
}
```

kernoid's services – identity, mail, calendars, contacts, files, relay, notifications ([0019](0019-notifications.md)),
search on devices ([0017](0017-search.md)) – each implement it.

`kernoid-privacy` holds the registry of holders. A program registers its own when it embeds the building block or
calls kernoid's API.

## 5. Flows

### 5.1 Requests

A **request** has a subject, a kind (`export`, `erase`, `restrict`, `release`), who asked, and when it is due.

- The due date comes from a period per request kind that the tenant sets. The building block tracks it, warns before
  it passes ([0019](0019-notifications.md)) and shows overdue requests to the tenant's administrators.
- A request by the subject themself needs a fresh login, as linking providers does
  ([0003](0003-accounts-logins-services.md)). A request on someone else's behalf needs the permission `privacy.manage`
  in the tenant.

### 5.2 Export

1. A job ([0018](0018-jobs.md)) asks every holder for its entries.
2. They are written into **one archive**:
   - per service, open formats where they exist – mbox, iCalendar, vCard, the files as they are – and JSON for the
     rest;
   - at the top, a **manifest**: every entry with its size and SHA-256, the holders asked, what each held back and
     why.
3. The manifest is an **evidence package** ([0015](0015-evidence.md)): signed by the instance, with a timestamp if
   the operator configured one. It shows later what was handed over and when.
4. The archive is a ZIP written by kernoid's own writer (stored and deflate, ZIP64 for large archives; deflate
   written from RFC 1951 – no dependency, by the rule *own code before dependencies*). It lies in object storage,
   sealed like any content.
5. The subject is told ([0019](0019-notifications.md)) and downloads it through a link that expires (7 days by
   default) and works after a fresh login only.
6. **End-to-end encrypted data** – spaces, vaults, encrypted mail – the server can only export as ciphertext. The
   apps export it in the clear on the device: `kernoid_retention::export` in the kit writes the same archive format
   from a device's spaces, and the apps offer it in the account.

### 5.3 Erasure

The states of an erasure request:

```
requested → checked → waiting (grace) → erasing → done
                    ↘ restricted (hold) → erasing (when the hold ends) → done
              ↘ withdrawn (during waiting)
```

1. **checked:** every holder reports what is under a hold (section 6.2).
2. **waiting:** a grace period the tenant sets (default 14 days, 0 allowed), in which the request can be withdrawn.
   The account is deactivated meanwhile.
3. **erasing:** a job runs each holder's `erase`, then destroys the subject keys (section 3), then enters the
   subject in the list of erased subjects. Each holder's step is retried until it succeeds; one that cannot finish
   is shown to the administrators.
4. Data under a hold is **restricted** instead (section 6.3). A job scheduled for the hold's end erases it then.
5. **done:** an **erasure record** is kept. It holds a hash of the subject's identifier (keyed with an instance
   secret, so it cannot be computed from a guessed identifier without it), the kinds erased, the kinds held back with
   their reason and end, and when. It holds no personal data.

### 5.4 Backups

A backup restored from before an erasure would bring the person back. The **list of erased subjects** – their keyed
hashes and when – is kept apart from the database's backups (exported with every erasure into object storage, and
read from there). After a restore, `kernoid migrate` (and the worker on start) applies every erasure on the list that
the restored data does not show as done, before the process serves.

## 6. Retention and holds

### 6.1 Retention

Per tenant and kind of data:

- a **minimum** – kept at least this long, erasure waits;
- a **maximum** – removed after this long, by a job.

Starting points are the program's (as `inventory` states them). Today's settings of the trash and junk
([0002](0002-mail-data-model.md), [0005](0005-files.md)) become retention rules of their kinds.

### 6.2 Holds

A hold names:

- what it covers: an object, a kind (in a tenant) or a subject;
- a reason in words;
- an end, or none until it is lifted;
- who set it.

Setting and lifting holds needs `privacy.manage` and is an event of the tenant (an administrator's decision).

### 6.3 Effects

- Erasing what a hold covers is refused – by a person, a program, a retention maximum or an erasure request.
- A request on held data **restricts** it: the holders' `restrict` hides it from the subject's views, search and
  processing. Only an administrator's export for the reason of the hold reads it.
- When the hold ends, scheduled erasures run.

### 6.4 On devices

The evaluation – `retained(kind, created, rules, holds, now) -> Keep | Remove | Restrict` – is a pure function in
`kernoid_retention`, so that a program enforces the same rules on devices that it enforces on a server. aktujo's lock
and retention rules are the first user. Rules and holds of a space travel as events of the space stream.

## 7. Consents

A **consent text** is versioned: an id, a version, the text in each language, and what it covers (kinds of data,
purposes). A consent is:

- who: a subject, and optionally who gave it for them (a parent for a minor – notenwart);
- which text and version;
- given or withdrawn, and when.

Withdrawing stops what it covered. Whether data must then be erased is the program's rule, expressed as retention.
Consents are events (the record of who agreed is the point), with the subject's name in an erasable payload.

## 8. Security

- Every request, hold and export is in the tenant's audit log.
- Exports are only downloaded after a fresh login and through a link that expires.
- Erasure is irreversible once the grace period ends, and the building block says so where it is asked.
- Subject keys never leave the server or the subject's devices unsealed. Erasure destroys them; with them goes any
  copy kept in a backup that is restored without the list of erased subjects – which is why that list is kept apart
  (section 5.4).
- Instance secrets for keyed hashes are sealed with the main key (`MainKeys::seal_secret`).

## 9. Tests

- **Erasable payloads:**
  - seal, read, erase; an erased member reads as erased;
  - signatures and hash chains of [0013](0013-signed-events.md) still verify after erasure;
  - a wrong subject key is refused.
- **The migration of identity events:** against a database with events of every affected type and revision; every
  row reads back to the same values; the trigger is enabled again afterwards (`scripts/upgrade-check.sh` with a
  release before it).
- **Flows:** export of an account with mail, files, calendars and contacts; erasure with and without a hold;
  withdrawal in the grace period; restore of a backup before an erasure re-applies it.
- **Retention:** table tests of `retained`.
- **ZIP:**
  - archives readable by the `unzip` of Info-ZIP and by Python's `zipfile`;
  - deflate against the test vectors of RFC 1951's examples and round trips with random data;
  - ZIP64 above 4 GiB.

## 10. Implementation plan

1. `kernoid-retention` in the kit: erasable payloads, retention evaluation, the archive writer (ZIP, deflate), the
   manifest as an evidence package ([0015](0015-evidence.md)).
2. `kernoid-privacy`: requests, holds, consents, the flows on [0018](0018-jobs.md), the list of erased subjects,
   REST and GraphQL, the account's and the administration's views in the web app and the terminal app.
3. **kernoid's identity events moved to erasable payloads** (section 3.3) – its own step, its own review, its own
   release note.
4. Holders for every service of kernoid; account erasure becomes possible.
5. Device-side export and retention in the apps; aktujo's "forgotten" and lock rules on the building block (aktujo's
   to plan).

## 11. Not part of it

- What rules an operator has to follow, and the texts they show – the operator's.
- Logs outside kernoid: the operator's proxy, system and container logs. The documentation names them.
- Erasing what others hold: mail sent to outside addresses, copies on other devices than the subject's own.

## 12. Open

- **OPEN:** the manifest as an evidence package of [0015](0015-evidence.md): `kernoid-proof` is not on this branch
  yet; until it is, the request records the SHA-256 of the canonical manifest (`export_manifest`) and
  `kernoid_retention::archive::verify` checks an archive against its manifest.
- **OPEN:** the flows run as one scheduled job of [0018](0018-jobs.md) (`kernoid.privacy.requests`, every five
  minutes, `Privacy::run_due`), not yet as a job per request and step, nor a job at a hold's end.
- **OPEN:** REST and GraphQL, the permission `privacy.manage`, the views of the web app and the terminal app, and the
  notifications of [0019](0019-notifications.md) (due dates, finished exports).
- **OPEN:** the holders of mail, calendars, contacts, files and the relay (step 4); identity's holder is in. Until
  they are, an account's erasure erases its identity data and leaves what those services keep.
- **OPEN:** the members of events of groups, invitations and registrations that name a person (section 3.3): only
  account events are erasable so far.
- **OPEN:** the minimum of a retention rule is not yet applied to erasure requests (a holder's own rule).
- **OPEN:** with `[blob] kind = "database"` the list of erased subjects lies in the database it should outlive.
- **OPEN:** exports are written in memory; streaming them through `kernoid_store::parts` is to come.
- **OPEN:** lifting a restriction reactivates the account even if an administrator had deactivated it before.
- **OPEN:** device-side export and retention (step 5).

- **OPEN:** whether destroying keys (section 3) counts as erasure is for each operator to review for the rules they
  follow.
- **OPEN:** logs of the operator outside kernoid – only documented.
- **OPEN:** the starting values (grace period 14 days, download links 7 days) are not measured.
- **OPEN:** erasure of a person in a space whose other members keep copies of what the person wrote: the person's
  name goes with their subject key; what they wrote stays the space's (the program decides).

## 13. As implemented (2026-12-19)

- **Kit, `kernoid-retention`:** `erasable` (subject keys, seal and open, references, the erased mark
  `{"erased": true}`), `retention` (`retained`, `erasure`: a hold turns an erasure into a restriction until it ends),
  `request` (kinds, states and which moves are allowed, periods with due dates, grace, link expiry and warnings),
  `consent`, `holder` (the trait of section 4 with `name`), `archive` (manifest, `ExportWriter`, `verify`) and `zip`
  (writer, deflate, a reader for checking).
- **The event store** (`kernoid_events::erasure`): an event type names its erasable members
  (`DomainEvent::erasable`) and what a reader takes for an erased one (`DomainEvent::erased`, a value the payload still
  decodes with – an erased address reads `erased@erased.invalid`). A store with an `Erasure` seals those members in
  the transaction that writes the event – the subject is the aggregate, the log the instance, the entry
  `<aggregate type>/<aggregate id>/<sequence>` – and opens them when it reads; a store without one writes them as they
  are and refuses to read sealed ones. kernoid's processes always set one (kernoid-privacy's `EventErasure`).
- **Identity's events:** the members named in `kernoid_identity::account::ERASABLE` – addresses, display names,
  usernames, contact addresses, the subjects of linked providers, external ids, names of passkeys and app passwords;
  `account.added` went to revision 3, the others to 2. `account.erased` (no payload) clears the read models, the
  logins and the credentials of the account; its id stays.
- **The migration** (`kernoid_events::erasure::rewrite`, `kernoid_identity::erasable::migrate`) runs in
  `kernoid migrate` after the schema, and in `Embedded::start`: it needs the main key, so it is code, not SQL. Each
  batch is one transaction of the owner role: the trigger is disabled and enabled again inside it, each event is
  decoded (upcast), encoded, sealed and written back, then read back and opened in the same transaction and compared
  with what was meant. Members of a subject erased before stay erased. A second run changes nothing.
- **The server, `kernoid-privacy`:** subject keys wrapped with the tenant's key; the keyed hash is HMAC-SHA256 with an
  instance secret sealed with the main key; requests, holds, rules, periods and consents are events of their own
  aggregates with inline read models (migration `0100_privacy.sql`); the list of erased subjects is sealed with the
  main key in object storage (`tenants/<instance>/privacy/erased-subjects.json`) and carries the sealed instance
  secret, so that a restore older than the secret can still compute the hashes. The role `worker` carries the requests
  on in the schedule `kernoid.privacy.requests` of kernoid-queue.
